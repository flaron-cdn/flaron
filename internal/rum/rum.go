package rum

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	latencyBuckets    = []float64{5, 10, 25, 50, 100, 150, 200, 300, 500, 1000}
	throughputBuckets = []float64{1, 5, 10, 25, 50, 100, 250, 500, 1000}
)

const (
	maxRequestBody = 64 << 10 // 64KB
	ipHashSalt     = "flaron-rum-salt-2026"
	maxLimiterSize = 10000
)

// GeoResolver resolves an IP to country and city.
type GeoResolver interface {
	Lookup(ip net.IP) (countryCode, cityName string)
}

// Recorder feeds RUM data into the analytics engine.
type Recorder interface {
	RecordRUM(edge, country, city string, latencyMs, throughputMbps float64)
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
	EdgeID          string
	Registry        prometheus.Registerer
	RateLimitPerIP  int
	RateLimitWindow time.Duration
	Logger          *slog.Logger
}

type locationKey struct {
	edge    string
	country string
}

// Handler handles RUM beacon collection at POST /probe/report.
type Handler struct {
	geo      GeoResolver
	recorder Recorder
	edgeID   string
	logger   *slog.Logger

	latency     *prometheus.HistogramVec
	throughput  *prometheus.HistogramVec
	uniqueUsers *prometheus.GaugeVec
	reports     prometheus.Counter

	limiter *ipRateLimiter

	mu             sync.Mutex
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

	return &Handler{
		geo:            cfg.Geo,
		recorder:       cfg.Recorder,
		edgeID:         cfg.EdgeID,
		logger:         cfg.Logger,
		latency:        latency,
		throughput:     throughput,
		uniqueUsers:    uniqueUsers,
		reports:        reports,
		limiter:        newIPRateLimiter(cfg.RateLimitPerIP, cfg.RateLimitWindow),
		uniqueIPs:      make(map[locationKey]map[string]struct{}),
		uniqueResetAt:  time.Now().Add(time.Hour),
		uniqueResetTTL: time.Hour,
	}, nil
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

		labels := prometheus.Labels{"edge": result.Edge, "country": country}

		if result.LatencyMs > 0 {
			h.latency.With(labels).Observe(result.LatencyMs)
		}
		if result.ThroughputMbps > 0 {
			h.throughput.With(labels).Observe(result.ThroughputMbps)
		}

		key := locationKey{edge: result.Edge, country: country}
		h.trackUniqueUser(key, hashed)

		if h.recorder != nil {
			h.recorder.RecordRUM(result.Edge, country, city, result.LatencyMs, result.ThroughputMbps)
		}
	}

	h.reports.Inc()

	h.writeCORS(w)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (h *Handler) trackUniqueUser(key locationKey, hashed string) {
	h.mu.Lock()
	defer h.mu.Unlock()

	now := time.Now()
	if now.After(h.uniqueResetAt) {
		h.uniqueIPs = make(map[locationKey]map[string]struct{})
		h.uniqueResetAt = now.Add(h.uniqueResetTTL)
	}

	ips, ok := h.uniqueIPs[key]
	if !ok {
		ips = make(map[string]struct{})
		h.uniqueIPs[key] = ips
	}

	ips[hashed] = struct{}{}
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
	mu       sync.Mutex
	counters map[string]*rateBucket
	limit    int
	window   time.Duration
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

	if len(l.counters) > maxLimiterSize {
		l.sweep()
	}

	now := time.Now()
	b, ok := l.counters[ip]
	if !ok || now.After(b.expires) {
		l.counters[ip] = &rateBucket{count: 1, expires: now.Add(l.window)}
		return true
	}
	b.count++
	return b.count <= l.limit
}

func (l *ipRateLimiter) sweep() {
	now := time.Now()
	for ip, b := range l.counters {
		if now.After(b.expires) {
			delete(l.counters, ip)
		}
	}
}
