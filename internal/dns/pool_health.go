package dns

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/proxy"
	"github.com/miekg/dns"
)

const (
	defaultPoolCheckInterval  = 15 * time.Second
	defaultPoolCheckTimeout   = 5 * time.Second
	defaultPoolFailureThresh  = 2
	defaultPoolExpectedStatus = 200
)

// EndpointHealth reports the live health state of a single DNSPool endpoint.
type EndpointHealth struct {
	ID          string    `json:"id"`
	Address     string    `json:"address"`
	Healthy     bool      `json:"healthy"`
	LatencyMs   int64     `json:"latency_ms,omitempty"`
	LastChecked time.Time `json:"last_checked,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
}

// PoolHealthSummary aggregates live endpoint health for a DNSPool.
type PoolHealthSummary struct {
	HealthyCount int              `json:"healthy_count"`
	TotalCount   int              `json:"total_count"`
	Endpoints    []EndpointHealth `json:"endpoints"`
}

type endpointProbeState struct {
	healthy       bool
	consecFails   int
	latencyMs     int64
	lastChecked   time.Time
	lastError     string
	hasBeenProbed bool
}

// PoolHealthMonitor runs background HTTP/HTTPS/TCP health probes for all
// DNSPools in config.Store and feeds live health status to POOL DNS resolution
// and the Admin REST API.
type PoolHealthMonitor struct {
	store         *config.Store
	originCATrust *proxy.OriginCATrustStore
	logger        *slog.Logger

	mu     sync.RWMutex
	states map[string]map[string]*endpointProbeState // poolName -> endpointKey -> state

	rrCounter atomic.Uint64

	cancelMu sync.Mutex
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewPoolHealthMonitor constructs a PoolHealthMonitor backed by store.
func NewPoolHealthMonitor(store *config.Store, originCATrust *proxy.OriginCATrustStore, logger *slog.Logger) *PoolHealthMonitor {
	if logger == nil {
		logger = slog.Default()
	}
	return &PoolHealthMonitor{
		store:         store,
		originCATrust: originCATrust,
		logger:        logger,
		states:        make(map[string]map[string]*endpointProbeState),
	}
}

// Start launches the background health-checking loop until ctx is canceled or Stop is called.
func (m *PoolHealthMonitor) Start(ctx context.Context) {
	m.cancelMu.Lock()
	if m.cancel != nil {
		m.cancelMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.wg.Add(1)
	m.cancelMu.Unlock()

	go m.loop(runCtx)
}

// Stop terminates background health probing and waits for in-flight probes to finish.
func (m *PoolHealthMonitor) Stop() {
	m.cancelMu.Lock()
	cancel := m.cancel
	m.cancel = nil
	m.cancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
}

func (m *PoolHealthMonitor) loop(ctx context.Context) {
	defer m.wg.Done()
	lastRun := make(map[string]time.Time)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	runDue := func() {
		pools := m.store.ListDNSPools()
		active := make(map[string]struct{}, len(pools))
		now := time.Now()
		for _, pool := range pools {
			if pool == nil || pool.Name == "" {
				continue
			}
			active[pool.Name] = struct{}{}
			if !poolHasActiveHealthCheck(pool) {
				continue
			}
			interval := time.Duration(pool.HealthCheck.IntervalSeconds) * time.Second
			if interval <= 0 {
				interval = defaultPoolCheckInterval
			}
			if prev, ok := lastRun[pool.Name]; ok && now.Sub(prev) < interval {
				continue
			}
			lastRun[pool.Name] = now
			m.ProbePool(ctx, pool)
		}

		// Prune removed pools from state map.
		m.mu.Lock()
		for name := range m.states {
			if _, ok := active[name]; !ok {
				delete(m.states, name)
				delete(lastRun, name)
			}
		}
		m.mu.Unlock()
	}

	runDue()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runDue()
		}
	}
}

// ProbePool synchronously runs one health check cycle across all enabled
// endpoints of pool. Exported for deterministic testing and immediate refresh.
func (m *PoolHealthMonitor) ProbePool(ctx context.Context, pool *pb.DNSPool) {
	if pool == nil || !poolHasActiveHealthCheck(pool) {
		return
	}
	hc := pool.HealthCheck
	thresh := int(hc.FailureThreshold)
	if thresh <= 0 {
		thresh = defaultPoolFailureThresh
	}

	var wg sync.WaitGroup
	for _, ep := range pool.Endpoints {
		if ep == nil || !ep.Enabled || strings.TrimSpace(ep.Address) == "" {
			continue
		}
		ep := ep
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			err := m.probeEndpoint(ctx, ep.Address, hc)
			latMs := time.Since(start).Milliseconds()
			now := time.Now().UTC()
			key := endpointKey(ep)

			m.mu.Lock()
			poolMap := m.states[pool.Name]
			if poolMap == nil {
				poolMap = make(map[string]*endpointProbeState)
				m.states[pool.Name] = poolMap
			}
			st := poolMap[key]
			if st == nil {
				st = &endpointProbeState{healthy: true}
				poolMap[key] = st
			}
			st.hasBeenProbed = true
			st.lastChecked = now
			st.latencyMs = latMs
			if err == nil {
				st.consecFails = 0
				st.healthy = true
				st.lastError = ""
			} else {
				st.consecFails++
				st.lastError = err.Error()
				if st.consecFails >= thresh {
					st.healthy = false
				}
			}
			m.mu.Unlock()
		}()
	}
	wg.Wait()
}

func (m *PoolHealthMonitor) probeEndpoint(ctx context.Context, address string, hc *pb.DNSPoolHealthCheck) error {
	proto := strings.ToLower(strings.TrimSpace(hc.Protocol))
	timeout := time.Duration(hc.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = defaultPoolCheckTimeout
	}
	port := int(hc.Port)
	if port <= 0 {
		switch proto {
		case "https":
			port = 443
		default:
			port = 80
		}
	}
	hostPort := net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(port))

	switch proto {
	case "tcp":
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := dialer.DialContext(ctx, "tcp", hostPort)
		if err != nil {
			return err
		}
		_ = conn.Close()
		return nil

	case "http", "https":
		pathStr := strings.TrimSpace(hc.Path)
		if pathStr == "" {
			pathStr = "/"
		} else if !strings.HasPrefix(pathStr, "/") {
			pathStr = "/" + pathStr
		}
		targetURL := fmt.Sprintf("%s://%s%s", proto, hostPort, pathStr)
		var tlsCfg *tls.Config
		if proto == "https" {
			sni := strings.TrimSpace(hc.HostHeader)
			if sni == "" {
				sni = strings.Trim(address, "[]")
			}
			verifyMode := hc.TlsVerifyMode
			if verifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED {
				verifyMode = pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT
			}
			if m.originCATrust != nil {
				tlsCfg = m.originCATrust.TLSConfigForOrigin(proxy.OriginTLSOptions{
					OriginHost:    hostPort,
					ServerName:    sni,
					VerifyMode:    verifyMode,
					CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_AND_CLUSTER,
				})
			} else {
				tlsCfg = &tls.Config{
					ServerName:         sni,
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: verifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_INSECURE, //nolint:gosec // explicit pool health check mode
				}
			}
		}

		tr := &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
			TLSClientConfig:       tlsCfg,
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
		}
		defer tr.CloseIdleConnections()

		client := &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return err
		}
		if hc.HostHeader != "" {
			req.Host = hc.HostHeader
		}
		req.Header.Set("User-Agent", "Flaron-DNS-PoolHealth/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		expected := int(hc.ExpectedStatus)
		if expected <= 0 {
			expected = defaultPoolExpectedStatus
		}
		if resp.StatusCode != expected {
			return fmt.Errorf("unexpected status %d (want %d)", resp.StatusCode, expected)
		}
		return nil

	default:
		return nil
	}
}

// IsEndpointHealthy reports whether an endpoint in pool is currently healthy.
// Endpoints in pools without an active health check (or not yet failed past
// threshold) default to healthy so DNS never drops traffic on startup.
func (m *PoolHealthMonitor) IsEndpointHealthy(pool *pb.DNSPool, ep *pb.DNSPoolEndpoint) bool {
	if pool == nil || ep == nil || !ep.Enabled {
		return false
	}
	if !poolHasActiveHealthCheck(pool) {
		return true
	}
	m.mu.RLock()
	poolMap := m.states[pool.Name]
	var st *endpointProbeState
	if poolMap != nil {
		st = poolMap[endpointKey(ep)]
	}
	m.mu.RUnlock()
	if st == nil || !st.hasBeenProbed {
		return true
	}
	return st.healthy
}

// GetPoolHealth returns a live health summary for poolName (matching Admin REST contract).
func (m *PoolHealthMonitor) GetPoolHealth(poolName string) *PoolHealthSummary {
	pool, ok := m.store.GetDNSPool(poolName)
	if !ok || pool == nil {
		return nil
	}
	m.mu.RLock()
	poolMap := m.states[pool.Name]
	summary := &PoolHealthSummary{
		TotalCount: len(pool.Endpoints),
		Endpoints:  make([]EndpointHealth, 0, len(pool.Endpoints)),
	}
	for _, ep := range pool.Endpoints {
		if ep == nil {
			continue
		}
		eh := EndpointHealth{
			ID:      ep.Id,
			Address: ep.Address,
			Healthy: ep.Enabled,
		}
		if ep.Enabled && poolHasActiveHealthCheck(pool) && poolMap != nil {
			if st := poolMap[endpointKey(ep)]; st != nil && st.hasBeenProbed {
				eh.Healthy = st.healthy
				eh.LatencyMs = st.latencyMs
				eh.LastChecked = st.lastChecked
				eh.LastError = st.lastError
			}
		}
		if eh.Healthy {
			summary.HealthyCount++
		}
		summary.Endpoints = append(summary.Endpoints, eh)
	}
	m.mu.RUnlock()
	return summary
}

func poolHasActiveHealthCheck(pool *pb.DNSPool) bool {
	if pool == nil || pool.HealthCheck == nil {
		return false
	}
	p := strings.ToLower(strings.TrimSpace(pool.HealthCheck.Protocol))
	return p == "http" || p == "https" || p == "tcp"
}

func endpointKey(ep *pb.DNSPoolEndpoint) string {
	if ep.Id != "" {
		return ep.Id
	}
	return ep.Address
}

// handlePOOL resolves a POOL record into A or AAAA records according to the
// referenced DNSPool's strategy (FAILOVER, WEIGHTED, GEO_PROXIMITY) and live
// endpoint health.
func (h *Handler) handlePOOL(
	m *dns.Msg,
	zoneClean string,
	record *pb.DNSRecord,
	rrName string,
	qtype uint16,
	w dns.ResponseWriter,
	ecs *dns.EDNS0_SUBNET,
) {
	if record == nil || (qtype != dns.TypeA && qtype != dns.TypeAAAA) {
		return
	}
	poolName := strings.TrimSpace(record.GetValue())
	if poolName == "" {
		return
	}
	pool, ok := h.store.GetDNSPool(poolName)
	if !ok || pool == nil {
		return
	}

	var geo *GeoResult
	if pool.Strategy == pb.DNSPoolStrategy_DNS_POOL_GEO_PROXIMITY && h.geo != nil {
		clientIP, skipGeo := extractClientIP(w, ecs)
		if !skipGeo && clientIP != nil {
			geo = h.geo.Lookup(clientIP)
		}
	}

	var seed uint64
	if h.poolHealth != nil {
		seed = h.poolHealth.rrCounter.Add(1)
	} else {
		seed = h.poolSeq.Add(1)
	}

	selected := h.selectPoolIPs(pool, qtype, geo, seed)
	ttl := h.effectiveTTLForZone(zoneClean, record.Ttl)
	for _, rawIP := range selected {
		parsed := net.ParseIP(rawIP)
		if parsed == nil {
			continue
		}
		if qtype == dns.TypeA && parsed.To4() != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   parsed.To4(),
			})
		} else if qtype == dns.TypeAAAA && parsed.To4() == nil {
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: rrName, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: parsed,
			})
		}
	}
}

func (h *Handler) selectPoolIPs(pool *pb.DNSPool, qtype uint16, geo *GeoResult, seed uint64) []string {
	var (
		healthy []*pb.DNSPoolEndpoint
		enabled []*pb.DNSPoolEndpoint
	)
	for _, ep := range pool.Endpoints {
		if ep == nil || !ep.Enabled {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(ep.Address))
		if ip == nil {
			continue
		}
		if qtype == dns.TypeA && ip.To4() == nil {
			continue
		}
		if qtype == dns.TypeAAAA && ip.To4() != nil {
			continue
		}
		enabled = append(enabled, ep)
		isHealthy := true
		if h.poolHealth != nil {
			isHealthy = h.poolHealth.IsEndpointHealthy(pool, ep)
		}
		if isHealthy {
			healthy = append(healthy, ep)
		}
	}

	candidates := healthy
	if len(candidates) == 0 {
		// All endpoints unhealthy -> use fallback_addresses if configured for qtype.
		if fb := familyIPs(pool.FallbackAddresses, qtype); len(fb) > 0 {
			return fb
		}
		// Last resort: return enabled endpoints rather than empty NODATA.
		candidates = enabled
	}
	if len(candidates) == 0 {
		return nil
	}

	switch pool.Strategy {
	case pb.DNSPoolStrategy_DNS_POOL_FAILOVER:
		minPrio := candidates[0].Priority
		for _, ep := range candidates[1:] {
			if ep.Priority < minPrio {
				minPrio = ep.Priority
			}
		}
		out := make([]string, 0, len(candidates))
		for _, ep := range candidates {
			if ep.Priority == minPrio {
				out = append(out, ep.Address)
			}
		}
		return out

	case pb.DNSPoolStrategy_DNS_POOL_WEIGHTED:
		var totalWeight uint64
		for _, ep := range candidates {
			w := uint64(ep.Weight)
			if w == 0 {
				w = 1
			}
			totalWeight += w
		}
		if totalWeight == 0 {
			return []string{candidates[0].Address}
		}
		slot := (seed - 1) % totalWeight
		var acc uint64
		for _, ep := range candidates {
			w := uint64(ep.Weight)
			if w == 0 {
				w = 1
			}
			acc += w
			if slot < acc {
				return []string{ep.Address}
			}
		}
		return []string{candidates[len(candidates)-1].Address}

	case pb.DNSPoolStrategy_DNS_POOL_GEO_PROXIMITY:
		if geo != nil && (geo.Latitude != 0 || geo.Longitude != 0) {
			type distEp struct {
				ep   *pb.DNSPoolEndpoint
				dist float64
			}
			scored := make([]distEp, 0, len(candidates))
			for _, ep := range candidates {
				d := math.MaxFloat64
				if ep.Lat != 0 || ep.Lon != 0 {
					d = haversineKm(geo.Latitude, geo.Longitude, ep.Lat, ep.Lon)
				}
				scored = append(scored, distEp{ep: ep, dist: d})
			}
			sort.SliceStable(scored, func(i, j int) bool {
				return scored[i].dist < scored[j].dist
			})
			bestDist := scored[0].dist
			out := make([]string, 0, len(scored))
			for _, s := range scored {
				if math.Abs(s.dist-bestDist) < 1e-6 {
					out = append(out, s.ep.Address)
				}
			}
			return out
		}
		// Fallback when geo coords are unavailable: match region/continent if set, else return all healthy.
		if geo != nil {
			var reg []string
			for _, ep := range candidates {
				if ep.Region != "" && (strings.EqualFold(ep.Region, geo.CountryCode) || strings.EqualFold(ep.Region, geo.Continent)) {
					reg = append(reg, ep.Address)
				}
			}
			if len(reg) > 0 {
				return reg
			}
		}
		out := make([]string, 0, len(candidates))
		for _, ep := range candidates {
			out = append(out, ep.Address)
		}
		return out

	default:
		out := make([]string, 0, len(candidates))
		for _, ep := range candidates {
			out = append(out, ep.Address)
		}
		return out
	}
}

func haversineKm(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusKm = 6371.0
	dLat := (lat2 - lat1) * math.Pi / 180.0
	dLon := (lon2 - lon1) * math.Pi / 180.0
	radLat1 := lat1 * math.Pi / 180.0
	radLat2 := lat2 * math.Pi / 180.0

	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(radLat1)*math.Cos(radLat2)*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return earthRadiusKm * c
}
