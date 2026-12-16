package pipeline

import "github.com/prometheus/client_golang/prometheus"

// Metrics is the set of Prometheus collectors exposed by the pipeline. A
// nil Metrics disables metric emission (no-op). All vectors are safe to
// pass to prometheus.Registerer.MustRegister.
type Metrics struct {
	Registered         *prometheus.CounterVec
	Fired              *prometheus.CounterVec
	Skipped            *prometheus.CounterVec
	Panics             *prometheus.CounterVec
	Errors             *prometheus.CounterVec
	Duration           *prometheus.HistogramVec
	DrainDuration      *prometheus.HistogramVec
	Generator          *prometheus.CounterVec
	BodyBufferOverflow *prometheus.CounterVec
}

// NewMetrics allocates and registers the pipeline metric collectors against
// reg. Passing a nil registerer returns unregistered collectors suitable
// for tests.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Registered: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "flaron",
				Subsystem: "pipeline",
				Name:      "hook_registered_total",
				Help:      "Count of hook registrations by owner, name, phase, and priority.",
			},
			[]string{"owner", "name", "phase", "priority"},
		),
		Fired: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "flaron",
				Subsystem: "pipeline",
				Name:      "hook_fired_total",
				Help:      "Count of hook invocations that ran to completion.",
			},
			[]string{"owner", "name", "phase"},
		),
		Skipped: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "flaron",
				Subsystem: "pipeline",
				Name:      "hook_skipped_total",
				Help:      "Count of hook invocations skipped by their condition predicate.",
			},
			[]string{"owner", "name", "phase"},
		),
		Panics: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "flaron",
				Subsystem: "pipeline",
				Name:      "hook_panics_total",
				Help:      "Count of hook panics recovered by the pipeline.",
			},
			[]string{"owner", "name", "phase"},
		),
		Errors: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "flaron",
				Subsystem: "pipeline",
				Name:      "hook_errors_total",
				Help:      "Count of hook invocations that returned a non-nil error.",
			},
			[]string{"owner", "name", "phase"},
		),
		Duration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Namespace: "flaron",
				Subsystem: "pipeline",
				Name:      "hook_duration_seconds",
				Help:      "Per-hook execution duration.",
				Buckets:   prometheus.ExponentialBuckets(0.0000005, 4, 10),
			},
			[]string{"owner", "name", "phase"},
		),
		DrainDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Namespace: "flaron",
				Subsystem: "pipeline",
				Name:      "drain_duration_seconds",
				Help:      "Total duration of draining all hooks for a given phase.",
				Buckets:   prometheus.ExponentialBuckets(0.0000005, 4, 10),
			},
			[]string{"phase"},
		),
		Generator: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "flaron",
				Subsystem: "pipeline",
				Name:      "generator_total",
				Help:      "Count of responses labelled by generator middleware.",
			},
			[]string{"generator"},
		),
		BodyBufferOverflow: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "flaron",
				Subsystem: "pipeline",
				Name:      "body_buffer_overflow_total",
				Help:      "Count of responses that exceeded the body staging buffer cap, causing body hooks to be skipped.",
			},
			[]string{"generator"},
		),
	}

	if reg != nil {
		reg.MustRegister(
			m.Registered,
			m.Fired,
			m.Skipped,
			m.Panics,
			m.Errors,
			m.Duration,
			m.DrainDuration,
			m.Generator,
			m.BodyBufferOverflow,
		)
	}

	return m
}
