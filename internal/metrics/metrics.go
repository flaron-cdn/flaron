package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Collector struct {
	requests         *prometheus.CounterVec
	errors           *prometheus.CounterVec
	latency          *prometheus.HistogramVec
	connections      *prometheus.GaugeVec
	shieldRequests   *prometheus.CounterVec
	shieldAuthVerify *prometheus.CounterVec
	shieldPoW        *prometheus.CounterVec
}

func NewCollector(reg prometheus.Registerer) *Collector {
	c := &Collector{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "flaron_requests_total",
			Help: "Total requests processed per subsystem.",
		}, []string{"subsystem"}),

		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "flaron_request_errors_total",
			Help: "Total request errors per subsystem.",
		}, []string{"subsystem"}),

		latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "flaron_request_duration_seconds",
			Help:    "Request duration in seconds per subsystem.",
			Buckets: prometheus.DefBuckets,
		}, []string{"subsystem"}),

		connections: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "flaron_active_connections",
			Help: "Currently active connections per subsystem.",
		}, []string{"subsystem"}),

		shieldRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "flaron_shield_requests_total",
			Help: "Total requests evaluated by Shield, labeled by action.",
		}, []string{"action"}),

		shieldAuthVerify: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "flaron_shield_auth_verify_total",
			Help: "Total Shield session/token verifications, labeled by outcome.",
		}, []string{"outcome"}),

		shieldPoW: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "flaron_shield_pow_total",
			Help: "Total Shield proof-of-work challenge events, labeled by outcome.",
		}, []string{"outcome"}),
	}

	reg.MustRegister(
		c.requests,
		c.errors,
		c.latency,
		c.connections,
		c.shieldRequests,
		c.shieldAuthVerify,
		c.shieldPoW,
	)

	// Initialize all subsystem labels so they appear in Gather() immediately.
	for _, sub := range []string{"dns", "proxy", "admin", "raft"} {
		c.requests.WithLabelValues(sub)
		c.errors.WithLabelValues(sub)
		c.latency.WithLabelValues(sub)
		c.connections.WithLabelValues(sub)
	}
	for _, action := range []string{"pass", "drop", "ratelimit", "challenge", "auth_bypass"} {
		c.shieldRequests.WithLabelValues(action)
	}
	for _, outcome := range []string{"valid", "invalid", "error", "cache_hit", "rate_limited"} {
		c.shieldAuthVerify.WithLabelValues(outcome)
	}
	for _, outcome := range []string{"issued", "passed", "failed"} {
		c.shieldPoW.WithLabelValues(outcome)
	}

	return c
}

func (c *Collector) IncRequests(subsystem string) {
	c.requests.WithLabelValues(subsystem).Inc()
}

func (c *Collector) IncErrors(subsystem string) {
	c.errors.WithLabelValues(subsystem).Inc()
}

func (c *Collector) ObserveLatency(subsystem string, seconds float64) {
	c.latency.WithLabelValues(subsystem).Observe(seconds)
}

func (c *Collector) SetActiveConnections(subsystem string, count float64) {
	c.connections.WithLabelValues(subsystem).Set(count)
}

func (c *Collector) IncShieldRequests(action string) {
	c.shieldRequests.WithLabelValues(action).Inc()
}

func (c *Collector) IncShieldAuthVerify(outcome string) {
	c.shieldAuthVerify.WithLabelValues(outcome).Inc()
}

func (c *Collector) IncShieldPoW(outcome string) {
	c.shieldPoW.WithLabelValues(outcome).Inc()
}

func Handler(gatherer prometheus.Gatherer) http.Handler {
	return promhttp.HandlerFor(gatherer, promhttp.HandlerOpts{})
}
