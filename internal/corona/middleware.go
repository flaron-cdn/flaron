package corona

import (
	"errors"
	"log/slog"
	"net/http"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/pipeline"
)

// Middleware intercepts HTTP requests matching deployed flares and executes
// the Wasm handler. Sits after Auroras in the pipeline.
type Middleware struct {
	runtime *Runtime
	store   *FlareStore
	nodeID  string
	logger  *slog.Logger
}

// NewMiddleware creates corona middleware. nodeID is stamped into the
// X-Spark-Node header on responses where the flare touched Spark KV.
func NewMiddleware(rt *Runtime, store *FlareStore, nodeID string, logger *slog.Logger) *Middleware {
	if logger == nil {
		logger = slog.Default()
	}
	return &Middleware{
		runtime: rt,
		store:   store,
		nodeID:  nodeID,
		logger:  logger,
	}
}

// Handler returns an http.Handler that wraps the next handler in the chain.
func (m *Middleware) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain := myhttp.StripPort(r.Host)
		cfg := m.store.MatchRoute(domain, r.URL.Path, r.Method)
		if cfg == nil {
			next.ServeHTTP(w, r)
			return
		}

		if !cfg.Enabled {
			next.ServeHTTP(w, r)
			return
		}

		// Node-level execution limit
		if !m.runtime.AcquireGlobal() {
			m.logger.Warn("corona: global execution limit reached",
				"flare", cfg.Name, "domain", domain)
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
		defer m.runtime.ReleaseGlobal()

		cf, ok := m.runtime.GetModule(cfg.Name)
		if !ok {
			m.logger.Warn("corona: compiled module not found", "flare", cfg.Name)
			next.ServeHTTP(w, r)
			return
		}

		invCtx, err := NewInvocationContext(r, cfg)
		if err != nil {
			m.logger.Error("corona: create invocation context failed",
				"flare", cfg.Name, "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		invCtx.PipelineState = pipeline.FromContext(r.Context())

		execCtx := WithInvocationContext(r.Context(), invCtx)

		// Transform mode: the flare runs as a PhaseResponseBody hook
		// against the origin response. DispatchTransform instantiates
		// the module, registers the hook, and hands off instance
		// teardown to state.AddCleanup. The request then continues to
		// the origin via next.ServeHTTP; on the way back, the pipeline
		// drains PhaseResponseBody which re-enters the flare wasm and
		// calls handle_response.
		if cfg.Mode == FlareModeTransform {
			if invCtx.PipelineState == nil {
				m.logger.Warn("corona: transform flare without active pipeline, passing through",
					"flare", cfg.Name, "domain", domain)
				next.ServeHTTP(w, r)
				return
			}
			if err := cf.DispatchTransform(execCtx, r, invCtx); err != nil {
				if errors.Is(err, ErrConcurrencyLimit) {
					m.logger.Warn("corona: per-flare concurrency limit",
						"flare", cfg.Name, "domain", domain)
					w.Header().Set("X-Flare-Error", "concurrency-limit")
					http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
					return
				}
				m.logger.Error("corona: transform dispatch failed",
					"flare", cfg.Name, "domain", domain, "error", err)
				next.ServeHTTP(w, r)
				return
			}
			invCtx.PipelineState.MarkCurrent("corona")
			next.ServeHTTP(w, r)
			return
		}

		result, err := cf.Invoke(execCtx, r, invCtx)
		if err != nil {
			if errors.Is(err, ErrConcurrencyLimit) {
				m.logger.Warn("corona: per-flare concurrency limit",
					"flare", cfg.Name, "domain", domain)
				w.Header().Set("X-Flare-Error", "concurrency-limit")
				http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
				return
			}
			m.logger.Error("corona: execution failed",
				"flare", cfg.Name, "domain", domain, "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}

		switch result.Action {
		case FlareActionRespond:
			// Intercept mode: write response directly, skip origin
			if state := pipeline.FromContext(r.Context()); state != nil {
				state.MarkCurrent("corona")
			}
			for k, v := range result.Headers {
				w.Header().Set(k, v)
			}
			if invCtx.SparkUsed && m.nodeID != "" {
				w.Header().Set("X-Spark-Node", m.nodeID)
			}
			w.WriteHeader(result.Status)
			if len(result.Body) > 0 {
				_, _ = w.Write(result.Body)
			}

		case FlareActionPassThrough:
			// Observer mode: continue pipeline unchanged
			next.ServeHTTP(w, r)

		case FlareActionTransform:
			// Transform is rejected at admission above — reaching this case
			// means a flare returned the action from a non-Transform mode.
			// Fall through conservatively.
			m.logger.Warn("corona: transform action from non-transform flare",
				"flare", cfg.Name, "domain", domain)
			next.ServeHTTP(w, r)

		default:
			next.ServeHTTP(w, r)
		}
	})
}
