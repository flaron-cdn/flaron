package pipeline

import (
	"log/slog"
	"net/http"
)

// DefaultBodyBufferLimit is the per-request staging buffer cap used by
// PhaseResponseBody hooks. Configurable via WithBodyBufferLimit.
const DefaultBodyBufferLimit = 32 << 20 // 32 MiB

// Pipeline composes an ordered list of HTTP middlewares and injects the
// per-request State that hooks register against. It is the single point of
// response-drain orchestration in the flaron request lifecycle.
type Pipeline struct {
	stages          []Stage
	staticHooks     []hookEntry
	staticSeq       int
	logger          *slog.Logger
	metrics         *Metrics
	bodyBufferLimit int
}

// Stage is a single middleware slot in the pipeline. The Name is recorded
// for observability; Wrap is the middleware constructor.
type Stage struct {
	Name string
	Wrap func(http.Handler) http.Handler
}

// Option configures a pipeline at construction time.
type Option func(*Pipeline)

// WithLogger sets the slog.Logger used by the pipeline and its hooks.
func WithLogger(l *slog.Logger) Option {
	return func(p *Pipeline) {
		if l != nil {
			p.logger = l
		}
	}
}

// WithMetrics sets the metric collectors used by the pipeline and hooks.
// Passing nil disables metrics.
func WithMetrics(m *Metrics) Option {
	return func(p *Pipeline) {
		p.metrics = m
	}
}

// WithStaticHook pre-registers a hook that runs on every request. Static
// hooks are appended to the per-request registry at request start with a
// reserved sequence space so they tie-break FIFO regardless of priority
// bucket. Use for infrastructure hooks (security headers, unconditional
// analytics capture) that must not be subject to flare ordering.
func WithStaticHook(h Hook) Option {
	return func(p *Pipeline) {
		if h.Fn == nil || h.Name == "" || h.Owner == "" {
			return
		}
		if h.Phase != PhaseResponseHeaders && h.Phase != PhaseResponseBody && h.Phase != PhaseResponseDone {
			return
		}
		p.staticSeq++
		p.staticHooks = append(p.staticHooks, hookEntry{
			name:     h.Name,
			owner:    h.Owner,
			phase:    h.Phase,
			priority: h.Priority,
			cond:     h.Cond,
			fn:       h.Fn,
			seq:      p.staticSeq,
			isStatic: true,
		})
	}
}

// WithBodyBufferLimit sets the cap (in bytes) for the body staging buffer
// used by PhaseResponseBody hooks. Values <= 0 restore the default (32 MiB).
func WithBodyBufferLimit(limit int) Option {
	return func(p *Pipeline) {
		if limit <= 0 {
			limit = DefaultBodyBufferLimit
		}
		p.bodyBufferLimit = limit
	}
}

// New constructs a Pipeline with the supplied stages and options. Stages
// are applied outermost-first: the first stage wraps the last, matching
// the conventional middleware composition order (caller wraps callee).
func New(stages []Stage, opts ...Option) *Pipeline {
	p := &Pipeline{
		stages:          append([]Stage(nil), stages...),
		logger:          slog.Default(),
		bodyBufferLimit: DefaultBodyBufferLimit,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Handler returns an http.Handler that dispatches through the pipeline,
// attaches the per-request State to the request context, wraps the
// ResponseWriter with a responseRouter, and drains PhaseResponseDone once
// the inner handler returns.
func (p *Pipeline) Handler(terminal http.Handler) http.Handler {
	if terminal == nil {
		terminal = http.NotFoundHandler()
	}
	wrapped := terminal
	for i := len(p.stages) - 1; i >= 0; i-- {
		if p.stages[i].Wrap == nil {
			continue
		}
		wrapped = p.stages[i].Wrap(wrapped)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := newState(r, p.logger, p.metrics, p.bodyBufferLimit)

		for i := range p.staticHooks {
			state.addStatic(p.staticHooks[i])
		}

		router := newResponseRouter(w, state)
		ctx := withState(r.Context(), state)

		defer func() {
			if !router.wroteHeader {
				router.WriteHeader(http.StatusBadGateway)
				_, _ = router.Write([]byte("pipeline: generator returned without writing"))
			}
			router.finish()
			state.drainPhase(PhaseResponseDone)
			state.runCleanups()
		}()

		wrapped.ServeHTTP(router, r.WithContext(ctx))
	})
}
