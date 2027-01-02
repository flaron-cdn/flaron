package speed

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultInterval   = 5 * time.Minute
	defaultMaxWorkers = 25
	defaultTimeout    = 3 * time.Second

	latencyWeight = 0.70
	lossWeight    = 0.30
)

// blockedAnycastASNs lists global Anycast CDN/edge ASNs excluded from unicast
// country-level RTT probes so measurements reflect physical distance.
var blockedAnycastASNs = map[uint]bool{
	42:     true,
	3856:   true,
	13335:  true,
	15169:  true,
	16625:  true,
	19551:  true,
	20940:  true,
	32787:  true,
	54113:  true,
	209242: true,
	396982: true,
}

type Config struct {
	EdgeLocation     string
	Interval         time.Duration
	MaxWorkers       int
	OutputDir        string
	ProbeTimeout     time.Duration
	GeoCountryLookup func(ip net.IP) string
	ASNLookup        func(ip net.IP) uint
	ResolveFunc      func(ctx context.Context, host string) ([]net.IP, error)
	DialFunc         func(ctx context.Context, addr string, timeout time.Duration) (float64, error)
}

func (c Config) WithDefaults() Config {
	if c.Interval == 0 {
		c.Interval = defaultInterval
	}
	if c.MaxWorkers == 0 {
		c.MaxWorkers = defaultMaxWorkers
	}
	if c.ProbeTimeout == 0 {
		c.ProbeTimeout = defaultTimeout
	}
	return c
}

type Country struct {
	Code      string
	Name      string
	Capital   string
	Lat       float64
	Lon       float64
	CcTLD     string
	Fallbacks []string
}

type ProbeResult struct {
	CountryCode   string   `json:"country_code"`
	CountryName   string   `json:"country_name"`
	Capital       string   `json:"capital"`
	Lat           float64  `json:"lat"`
	Lon           float64  `json:"lon"`
	Target        string   `json:"target"`
	LatencyMS     *float64 `json:"latency_ms"`
	PacketLossPct float64  `json:"packet_loss_pct"`
	QualityScore  *float64 `json:"quality_score"`
	Timestamp     float64  `json:"timestamp"`
	Edge          string   `json:"edge"`
}

type CountryResult struct {
	Code       string   `json:"code"`
	Name       string   `json:"name"`
	Capital    string   `json:"capital"`
	Lat        float64  `json:"lat"`
	Lon        float64  `json:"lon"`
	LatencyMS  *float64 `json:"latency_ms"`
	PacketLoss float64  `json:"packet_loss_pct"`
	Quality    *float64 `json:"quality"`
	Target     string   `json:"target"`
}

type Summary struct {
	Total     int `json:"total"`
	Reachable int `json:"reachable"`
	Excellent int `json:"excellent"`
	Good      int `json:"good"`
	Poor      int `json:"poor"`
}

type ResultsOutput struct {
	Edge           string          `json:"edge"`
	GeneratedAt    float64         `json:"generated_at"`
	GeneratedAtISO string          `json:"generated_at_iso"`
	Countries      []CountryResult `json:"countries"`
	Summary        Summary         `json:"summary"`
}

// CalculateQualityScore computes a 0-100 quality score from latency and packet loss.
// Latency uses logarithmic scaling: sub-ms=100, 1ms≈95, 10ms≈85, 100ms≈65, 500ms≈45.
// Packet loss has harsh penalties: 0%=100, 1%=80, 5%=20, >10%=0.
func CalculateQualityScore(latencyMS *float64, packetLossPct float64) *float64 {
	if latencyMS == nil {
		return nil
	}

	var latencyScore float64
	if *latencyMS <= 0.1 {
		latencyScore = 100
	} else {
		latencyScore = math.Max(0, 100-15*math.Log10(*latencyMS*10))
	}

	var lossScore float64
	switch {
	case packetLossPct == 0:
		lossScore = 100
	case packetLossPct <= 1:
		lossScore = 90 - packetLossPct*10
	case packetLossPct <= 5:
		lossScore = 80 - (packetLossPct-1)*15
	case packetLossPct <= 10:
		lossScore = 20 - (packetLossPct-5)*4
	default:
		lossScore = 0
	}

	quality := latencyScore*latencyWeight + lossScore*lossWeight
	quality = math.Round(quality*10) / 10
	return &quality
}

// TCPProbe measures TCP connection latency to a host:port.
func TCPProbe(ctx context.Context, addr string, timeout time.Duration) (float64, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("tcp probe %s: %w", addr, err)
	}

	dialer := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, fmt.Errorf("tcp probe %s: %w", addr, err)
	}
	latency := float64(time.Since(start).Microseconds()) / 1000.0
	_ = conn.Close()
	return math.Round(latency*100) / 100, nil
}

// ProbeCountry probes a country using the provided target list.
// Tries each target via TCP on port 443, returns first success.
func ProbeCountry(ctx context.Context, country Country, targets []string, edge string) ProbeResult {
	now := float64(time.Now().Unix())
	fail := ProbeResult{
		CountryCode:   country.Code,
		CountryName:   country.Name,
		Capital:       country.Capital,
		Lat:           country.Lat,
		Lon:           country.Lon,
		Target:        "",
		LatencyMS:     nil,
		PacketLossPct: 100,
		QualityScore:  nil,
		Timestamp:     now,
		Edge:          edge,
	}

	for _, target := range targets {
		if ctx.Err() != nil {
			return fail
		}

		latency, err := TCPProbe(ctx, target, defaultTimeout)
		if err != nil {
			continue
		}

		quality := CalculateQualityScore(&latency, 0)
		return ProbeResult{
			CountryCode:   country.Code,
			CountryName:   country.Name,
			Capital:       country.Capital,
			Lat:           country.Lat,
			Lon:           country.Lon,
			Target:        target,
			LatencyMS:     &latency,
			PacketLossPct: 0,
			QualityScore:  quality,
			Timestamp:     now,
			Edge:          edge,
		}
	}

	return fail
}

// buildTargets constructs the probe target list for a country, preferring
// curated in-country unicast hosts on :443 before registry web/DNS endpoints.
func buildTargets(country Country) []string {
	targets := make([]string, 0, len(country.Fallbacks)+4)
	for _, fb := range country.Fallbacks {
		targets = append(targets, fb+":443")
	}
	targets = append(targets,
		fmt.Sprintf("www.nic.%s:443", country.CcTLD),
		fmt.Sprintf("nic.%s:443", country.CcTLD),
		fmt.Sprintf("ns1.nic.%s:53", country.CcTLD),
		fmt.Sprintf("a.nic.%s:53", country.CcTLD),
	)
	return targets
}

func isValidPublicUnicastIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		if v4[0] == 0 || v4[0] >= 240 || (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) {
			return false
		}
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	return true
}

// ProbeCountry probes a country using this Runner's configured DNS resolver,
// Anycast ASN filter, GeoIP country verification, and TCP dialer.
func (r *Runner) ProbeCountry(ctx context.Context, country Country, targets []string) ProbeResult {
	now := float64(time.Now().Unix())
	fail := ProbeResult{
		CountryCode:   country.Code,
		CountryName:   country.Name,
		Capital:       country.Capital,
		Lat:           country.Lat,
		Lon:           country.Lon,
		Target:        "",
		LatencyMS:     nil,
		PacketLossPct: 100,
		QualityScore:  nil,
		Timestamp:     now,
		Edge:          r.cfg.EdgeLocation,
	}

	resolveFn := r.cfg.ResolveFunc
	if resolveFn == nil {
		resolveFn = func(resolveCtx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(resolveCtx, "ip", host)
		}
	}
	dialFn := r.cfg.DialFunc
	if dialFn == nil {
		dialFn = TCPProbe
	}
	timeout := r.cfg.ProbeTimeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	for _, target := range targets {
		if ctx.Err() != nil {
			return fail
		}
		host, port, err := net.SplitHostPort(target)
		if err != nil || host == "" || port == "" {
			continue
		}

		var ips []net.IP
		if literal := net.ParseIP(host); literal != nil {
			ips = []net.IP{literal}
		} else {
			resolveCtx, cancel := context.WithTimeout(ctx, timeout)
			ips, err = resolveFn(resolveCtx, host)
			cancel()
			if err != nil || len(ips) == 0 {
				continue
			}
		}

		for _, ip := range ips {
			if ctx.Err() != nil {
				return fail
			}
			if !isValidPublicUnicastIP(ip) {
				continue
			}
			if r.cfg.ASNLookup != nil {
				if asn := r.cfg.ASNLookup(ip); blockedAnycastASNs[asn] {
					continue
				}
			}
			if r.cfg.GeoCountryLookup != nil {
				gotCC := strings.TrimSpace(r.cfg.GeoCountryLookup(ip))
				if !strings.EqualFold(gotCC, country.Code) {
					continue
				}
			}

			latency, dialErr := dialFn(ctx, net.JoinHostPort(ip.String(), port), timeout)
			if dialErr != nil {
				continue
			}

			quality := CalculateQualityScore(&latency, 0)
			return ProbeResult{
				CountryCode:   country.Code,
				CountryName:   country.Name,
				Capital:       country.Capital,
				Lat:           country.Lat,
				Lon:           country.Lon,
				Target:        target,
				LatencyMS:     &latency,
				PacketLossPct: 0,
				QualityScore:  quality,
				Timestamp:     now,
				Edge:          r.cfg.EdgeLocation,
			}
		}
	}

	return fail
}

// ProbeFunc is the signature for a country probe function, used for testing.
type ProbeFunc func(ctx context.Context, country Country, targets []string, edge string) ProbeResult

// RunProbesWithFunc runs probes for all countries using a bounded worker pool.
func RunProbesWithFunc(ctx context.Context, countries []Country, maxWorkers int, edge string, fn ProbeFunc) []ProbeResult {
	if maxWorkers <= 0 {
		maxWorkers = defaultMaxWorkers
	}

	sem := make(chan struct{}, maxWorkers)
	resultsCh := make(chan ProbeResult, len(countries))

	var wg sync.WaitGroup
	for _, c := range countries {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(country Country) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}

			targets := buildTargets(country)
			resultsCh <- fn(ctx, country, targets, edge)
		}(c)
	}

	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	results := make([]ProbeResult, 0, len(countries))
	for r := range resultsCh {
		results = append(results, r)
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].CountryCode < results[j].CountryCode
	})

	return results
}

// BuildResultsJSON creates the JSON output structure from probe results.
func BuildResultsJSON(results []ProbeResult, edge string) ResultsOutput {
	now := time.Now()
	countries := make([]CountryResult, 0, len(results))
	var reachable, excellent, good, poor int

	for _, r := range results {
		countries = append(countries, CountryResult{
			Code:       r.CountryCode,
			Name:       r.CountryName,
			Capital:    r.Capital,
			Lat:        r.Lat,
			Lon:        r.Lon,
			LatencyMS:  r.LatencyMS,
			PacketLoss: r.PacketLossPct,
			Quality:    r.QualityScore,
			Target:     r.Target,
		})

		if r.LatencyMS != nil {
			reachable++
		}
		if r.QualityScore != nil {
			switch {
			case *r.QualityScore >= 80:
				excellent++
			case *r.QualityScore >= 60:
				good++
			default:
				poor++
			}
		}
	}

	return ResultsOutput{
		Edge:           edge,
		GeneratedAt:    float64(now.Unix()),
		GeneratedAtISO: now.UTC().Format(time.RFC3339),
		Countries:      countries,
		Summary: Summary{
			Total:     len(results),
			Reachable: reachable,
			Excellent: excellent,
			Good:      good,
			Poor:      poor,
		},
	}
}

// AggregateBestEdge picks the best edge for each country based on quality score.
func AggregateBestEdge(edgeResults map[string][]ProbeResult) map[string]string {
	type bestEntry struct {
		edge    string
		quality float64
	}

	best := make(map[string]bestEntry)

	for _, results := range edgeResults {
		for _, r := range results {
			if r.QualityScore == nil {
				continue
			}
			existing, ok := best[r.CountryCode]
			if !ok || *r.QualityScore > existing.quality {
				best[r.CountryCode] = bestEntry{edge: r.Edge, quality: *r.QualityScore}
			}
		}
	}

	out := make(map[string]string, len(best))
	for code, entry := range best {
		out[code] = entry.edge
	}
	return out
}

// Runner manages periodic speed probes.
type Runner struct {
	cfg        Config
	mu         sync.RWMutex
	results    []ProbeResult
	intervalCh chan time.Duration
}

func NewRunner(cfg Config) *Runner {
	cfg = cfg.WithDefaults()
	return &Runner{
		cfg:        cfg,
		intervalCh: make(chan time.Duration, 1),
	}
}

// SetInterval updates the probe interval live while Start is running.
func (r *Runner) SetInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	r.mu.Lock()
	r.cfg.Interval = d
	r.mu.Unlock()
	select {
	case r.intervalCh <- d:
	default:
		select {
		case <-r.intervalCh:
		default:
		}
		select {
		case r.intervalCh <- d:
		default:
		}
	}
}

// SetResults stores probe results (used by tests and the probe loop).
func (r *Runner) SetResults(results []ProbeResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.results = results
}

// Results returns a copy of the current results.
func (r *Runner) Results() []ProbeResult {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ProbeResult, len(r.results))
	copy(out, r.results)
	return out
}

// ResultsHandler returns an HTTP handler serving probe results as JSON.
func (r *Runner) ResultsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		results := r.Results()
		output := BuildResultsJSON(results, r.cfg.EdgeLocation)

		data, err := json.Marshal(output)
		if err != nil {
			http.Error(w, "failed to encode results", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(append(data, '\n'))
	})
}

// Start runs the probe loop until ctx is cancelled.
func (r *Runner) Start(ctx context.Context) {
	r.runOnce(ctx)

	r.mu.RLock()
	iv := r.cfg.Interval
	r.mu.RUnlock()
	ticker := time.NewTicker(iv)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case newIv := <-r.intervalCh:
			if newIv > 0 {
				ticker.Reset(newIv)
			}
		case <-ticker.C:
			r.runOnce(ctx)
		}
	}
}

func (r *Runner) runOnce(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	countries := Countries()
	results := RunProbesWithFunc(ctx, countries, r.cfg.MaxWorkers, r.cfg.EdgeLocation, func(probeCtx context.Context, c Country, targets []string, _ string) ProbeResult {
		return r.ProbeCountry(probeCtx, c, targets)
	})
	r.SetResults(results)
}
