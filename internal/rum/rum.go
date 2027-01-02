package rum

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	latencyBuckets    = []float64{5, 10, 25, 50, 100, 150, 200, 300, 500, 1000}
	throughputBuckets = []float64{1, 5, 10, 25, 50, 100, 250, 500, 1000}
)

const (
	maxRequestBody      = 64 << 10 // 64KB
	maxEdgeReportBody   = 4 << 10  // 4KB
	ipHashSalt          = "flaron-rum-salt-2026"
	maxLimiterSize      = 10000
	maxResultsPerReport = 32
	maxFallbackEdges    = 64
	maxUniqueIPsPerKey  = 100000
	maxLatencyMs        = 60000.0
	maxPageLoadMs       = 120000.0
	maxThroughputMbps   = 100000.0
)

// GeoResolver resolves an IP to country and city.
type GeoResolver interface {
	Lookup(ip net.IP) (countryCode, cityName string)
}

// Recorder feeds RUM data into the analytics engine.
type Recorder interface {
	RecordRUM(edge, country, city string, latencyMs, throughputMbps float64)
}

// PageRUMRecorder feeds same-origin page-load and RTT RUM beacons from /.edge/probe-report.
type PageRUMRecorder interface {
	RecordPageRUM(domain, edge, country string, rttMs, ttfbMs, domLoadMs, pageLoadMs float64)
}

// EdgeProbeReport is the JSON body of a same-origin /.edge/probe-report beacon.
type EdgeProbeReport struct {
	RTTMs      float64 `json:"rtt_ms,omitempty"`
	TTFBMs     float64 `json:"ttfb_ms,omitempty"`
	DOMLoadMs  float64 `json:"dom_load_ms,omitempty"`
	PageLoadMs float64 `json:"page_load_ms,omitempty"`
}

// ProbeReport is the JSON body of a RUM beacon POST.
type ProbeReport struct {
	Results []EdgeResult `json:"results"`
}

// EdgeResult is a single latency/throughput measurement from a client.
type EdgeResult struct {
	Edge           string  `json:"edge"`
	LatencyMs      float64 `json:"latency_ms"`
	ThroughputMbps float64 `json:"throughput_mbps,omitempty"`
	Success        bool    `json:"success"`
}

// Config configures the RUM handler.
type Config struct {
	Geo             GeoResolver
	Recorder        Recorder
	PageRecorder    PageRUMRecorder
	EdgeID          string
	AllowedEdges    func(edge string) bool
	Registry        prometheus.Registerer
	RateLimitPerIP  int
	RateLimitWindow time.Duration
	Logger          *slog.Logger
}

type locationKey struct {
	edge    string
	country string
}

// Handler handles RUM beacon collection at POST /probe/report and POST /.edge/probe-report.
type Handler struct {
	geo          GeoResolver
	recorder     Recorder
	pageRecorder atomic.Pointer[PageRUMRecorder]
	edgeID       string
	allowedEdges func(edge string) bool
	logger       *slog.Logger

	latency     *prometheus.HistogramVec
	throughput  *prometheus.HistogramVec
	uniqueUsers *prometheus.GaugeVec
	reports     prometheus.Counter

	limiter *ipRateLimiter

	mu             sync.Mutex
	seenEdges      map[string]struct{}
	uniqueIPs      map[locationKey]map[string]struct{}
	uniqueResetAt  time.Time
	uniqueResetTTL time.Duration
}

// NewHandler creates a RUM collection handler.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	latency := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "flaron_rum_latency_ms",
		Help:    "Real user latency measurements in milliseconds.",
		Buckets: latencyBuckets,
	}, []string{"edge", "country"})

	throughput := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "flaron_rum_throughput_mbps",
		Help:    "Real user throughput measurements in Mbps.",
		Buckets: throughputBuckets,
	}, []string{"edge", "country"})

	uniqueUsers := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "flaron_rum_unique_users",
		Help: "Approximate unique users by hashed IP.",
	}, []string{"edge", "country"})

	reports := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "flaron_rum_reports_total",
		Help: "Total probe reports received.",
	})

	for _, c := range []prometheus.Collector{latency, throughput, uniqueUsers, reports} {
		if err := cfg.Registry.Register(c); err != nil {
			return nil, fmt.Errorf("register prometheus collector: %w", err)
		}
	}

	h := &Handler{
		geo:            cfg.Geo,
		recorder:       cfg.Recorder,
		edgeID:         cfg.EdgeID,
		allowedEdges:   cfg.AllowedEdges,
		logger:         cfg.Logger,
		latency:        latency,
		throughput:     throughput,
		uniqueUsers:    uniqueUsers,
		reports:        reports,
		limiter:        newIPRateLimiter(cfg.RateLimitPerIP, cfg.RateLimitWindow),
		seenEdges:      make(map[string]struct{}),
		uniqueIPs:      make(map[locationKey]map[string]struct{}),
		uniqueResetAt:  time.Now().Add(time.Hour),
		uniqueResetTTL: time.Hour,
	}
	if cfg.PageRecorder != nil {
		pr := cfg.PageRecorder
		h.pageRecorder.Store(&pr)
	}
	return h, nil
}

// SetPageRecorder sets or clears the PageRUMRecorder used by ServeEdgeReport.
func (h *Handler) SetPageRecorder(rec PageRUMRecorder) {
	if h == nil {
		return
	}
	if rec == nil {
		h.pageRecorder.Store(nil)
		return
	}
	h.pageRecorder.Store(&rec)
}

func isValidMetricRange(v, maxVal float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= maxVal
}

// ServeEdgeReport handles same-origin POST /.edge/probe-report beacons for a
// server-validated domain using the authoritative edge ID and r.RemoteAddr geo lookup.
func (h *Handler) ServeEdgeReport(w http.ResponseWriter, r *http.Request, domain string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientIP := extractClientIP(r)
	if !h.limiter.allow(clientIP) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	var report EdgeProbeReport
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEdgeReportBody))
	if err := dec.Decode(&report); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	if !isValidMetricRange(report.RTTMs, maxLatencyMs) ||
		!isValidMetricRange(report.TTFBMs, maxLatencyMs) ||
		!isValidMetricRange(report.DOMLoadMs, maxPageLoadMs) ||
		!isValidMetricRange(report.PageLoadMs, maxPageLoadMs) {
		http.Error(w, "metric out of range", http.StatusBadRequest)
		return
	}
	if report.RTTMs <= 0 && report.TTFBMs <= 0 && report.DOMLoadMs <= 0 && report.PageLoadMs <= 0 {
		http.Error(w, "no positive metric", http.StatusBadRequest)
		return
	}

	ip := net.ParseIP(clientIP)
	country, city := "XX", "Unknown"
	if ip != nil && h.geo != nil {
		country, city = h.geo.Lookup(ip)
	}

	edge := strings.TrimSpace(h.edgeID)
	if edge == "" {
		edge = "unknown"
	}

	if report.RTTMs > 0 {
		h.latency.With(prometheus.Labels{"edge": edge, "country": country}).Observe(report.RTTMs)
	}
	h.reports.Inc()
	h.trackUniqueUser(locationKey{edge: edge, country: country}, hashIP(clientIP))

	if pr := h.pageRecorder.Load(); pr != nil && *pr != nil {
		(*pr).RecordPageRUM(domain, edge, country, report.RTTMs, report.TTFBMs, report.DOMLoadMs, report.PageLoadMs)
	}
	if h.recorder != nil && report.RTTMs > 0 {
		h.recorder.RecordRUM(edge, country, city, report.RTTMs, 0)
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodOptions:
		h.writeCORS(w)
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
		// handled below
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientIP := extractClientIP(r)

	if !h.limiter.allow(clientIP) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	var report ProbeReport
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err := dec.Decode(&report); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	if len(report.Results) > maxResultsPerReport {
		http.Error(w, "too many results", http.StatusBadRequest)
		return
	}

	ip := net.ParseIP(clientIP)
	country, city := "XX", "Unknown"
	if ip != nil && h.geo != nil {
		country, city = h.geo.Lookup(ip)
	}

	hashed := hashIP(clientIP)

	for _, result := range report.Results {
		if !result.Success {
			continue
		}
		edge := strings.TrimSpace(result.Edge)
		if !h.isAllowedEdge(edge) {
			continue
		}

		latValid := !math.IsNaN(result.LatencyMs) && !math.IsInf(result.LatencyMs, 0) &&
			result.LatencyMs > 0 && result.LatencyMs <= maxLatencyMs
		tpValid := !math.IsNaN(result.ThroughputMbps) && !math.IsInf(result.ThroughputMbps, 0) &&
			result.ThroughputMbps > 0 && result.ThroughputMbps <= maxThroughputMbps

		labels := prometheus.Labels{"edge": edge, "country": country}

		if latValid {
			h.latency.With(labels).Observe(result.LatencyMs)
		}
		if tpValid {
			h.throughput.With(labels).Observe(result.ThroughputMbps)
		}

		key := locationKey{edge: edge, country: country}
		h.trackUniqueUser(key, hashed)

		if h.recorder != nil && (latValid || tpValid) {
			lat := 0.0
			if latValid {
				lat = result.LatencyMs
			}
			tp := 0.0
			if tpValid {
				tp = result.ThroughputMbps
			}
			h.recorder.RecordRUM(edge, country, city, lat, tp)
		}
	}

	h.reports.Inc()

	h.writeCORS(w)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (h *Handler) isAllowedEdge(edge string) bool {
	if !isValidEdgeLabel(edge) {
		return false
	}
	if h.allowedEdges != nil {
		return h.allowedEdges(edge)
	}
	// Fallback bound when no cluster AllowedEdges validator is configured so
	// arbitrary untrusted labels cannot cause unbounded Prometheus cardinality.
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.seenEdges[edge]; ok {
		return true
	}
	if len(h.seenEdges) >= maxFallbackEdges {
		return false
	}
	h.seenEdges[edge] = struct{}{}
	return true
}

func isValidEdgeLabel(edge string) bool {
	if edge == "" || len(edge) > 64 {
		return false
	}
	for i := 0; i < len(edge); i++ {
		c := edge[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func (h *Handler) trackUniqueUser(key locationKey, hashed string) {
	h.mu.Lock()
	defer h.mu.Unlock()

	now := time.Now()
	if now.After(h.uniqueResetAt) {
		h.uniqueIPs = make(map[locationKey]map[string]struct{})
		h.uniqueUsers.Reset()
		h.uniqueResetAt = now.Add(h.uniqueResetTTL)
	}

	ips, ok := h.uniqueIPs[key]
	if !ok {
		ips = make(map[string]struct{})
		h.uniqueIPs[key] = ips
	}

	if _, exists := ips[hashed]; !exists && len(ips) < maxUniqueIPsPerKey {
		ips[hashed] = struct{}{}
	}
	h.uniqueUsers.With(prometheus.Labels{"edge": key.edge, "country": key.country}).Set(float64(len(ips)))
}

func (h *Handler) writeCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
}

func hashIP(ip string) string {
	h := sha256.Sum256([]byte(ip + ipHashSalt))
	return hex.EncodeToString(h[:16])
}

func extractClientIP(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

// SetUniqueResetTTL configures the unique IP counter reset interval (for testing).
func (h *Handler) SetUniqueResetTTL(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.uniqueResetTTL = d
	h.uniqueResetAt = time.Now().Add(d)
}

// UniqueIPCount calls fn with the total unique IP count across all location keys (for testing).
func (h *Handler) UniqueIPCount(fn func(int)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	total := 0
	for _, ips := range h.uniqueIPs {
		total += len(ips)
	}
	fn(total)
}

// ipRateLimiter enforces a per-IP request limit within a fixed time window.
type ipRateLimiter struct {
	mu        sync.Mutex
	counters  map[string]*rateBucket
	limit     int
	window    time.Duration
	lastSweep time.Time
}

type rateBucket struct {
	count   int
	expires time.Time
}

func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	return &ipRateLimiter{
		counters: make(map[string]*rateBucket),
		limit:    limit,
		window:   window,
	}
}

func (l *ipRateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	if len(l.counters) >= maxLimiterSize && now.Sub(l.lastSweep) >= l.window/2 {
		l.sweep(now)
		l.lastSweep = now
	}

	b, ok := l.counters[ip]
	if !ok || now.After(b.expires) {
		if !ok && len(l.counters) >= maxLimiterSize {
			// Hard cap reached under active flood; reject new untracked IPs
			// rather than allowing unbounded heap growth or O(N) scans per request.
			return false
		}
		l.counters[ip] = &rateBucket{count: 1, expires: now.Add(l.window)}
		return true
	}
	b.count++
	return b.count <= l.limit
}

func (l *ipRateLimiter) sweep(now time.Time) {
	for ip, b := range l.counters {
		if now.After(b.expires) {
			delete(l.counters, ip)
		}
	}
}
