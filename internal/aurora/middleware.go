package aurora

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/edgeops"
	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/flaron-cdn/flaron/internal/quasar/backend"
	"github.com/flaron-cdn/flaron/internal/secrets"
)

// DomainResolver looks up which domain a request is for.
type DomainResolver interface {
	ResolveDomain(host string) (domain string, ok bool)
}

// DomainConfigStore resolves a domain name to its full DomainConfig.
// Implemented by *config.Store; injected via WithQuasar.
type DomainConfigStore interface {
	GetDomain(domain string) (*pb.DomainConfig, bool)
}

// GeoResolver looks up country and continent for a client IP.
type GeoResolver interface {
	Lookup(ip string) (country, continent string)
}

// Middleware evaluates Aurora rules for each request.
type Middleware struct {
	store            *Store
	domains          DomainResolver
	geo              GeoResolver
	timeFn           func() time.Time
	secrets          secrets.Reader
	snowflake        *edgeops.SnowflakeGenerator
	logger           *slog.Logger
	domainCfgs       DomainConfigStore
	quasarDispatcher *backend.Dispatcher
}

// MiddlewareOption configures the Aurora middleware.
type MiddlewareOption func(*Middleware)

// WithTimeFunc overrides the clock for testing.
func WithTimeFunc(fn func() time.Time) MiddlewareOption {
	return func(m *Middleware) { m.timeFn = fn }
}

// WithSecrets configures the domain secrets reader.
func WithSecrets(s secrets.Reader) MiddlewareOption {
	return func(m *Middleware) { m.secrets = s }
}

// WithSnowflake configures the snowflake ID generator.
func WithSnowflake(gen *edgeops.SnowflakeGenerator) MiddlewareOption {
	return func(m *Middleware) { m.snowflake = gen }
}

// WithLogger configures structured logging for action errors.
func WithLogger(l *slog.Logger) MiddlewareOption {
	return func(m *Middleware) { m.logger = l }
}

// WithQuasar wires Quasar storage dispatch into the middleware. cfgs resolves
// domain names to their full DomainConfig (for bucket binding lookups);
// dispatcher resolves bucket IDs to their Backend.
func WithQuasar(cfgs DomainConfigStore, dispatcher *backend.Dispatcher) MiddlewareOption {
	return func(m *Middleware) {
		m.domainCfgs = cfgs
		m.quasarDispatcher = dispatcher
	}
}

// NewMiddleware creates an Aurora middleware.
func NewMiddleware(store *Store, domains DomainResolver, geo GeoResolver, opts ...MiddlewareOption) *Middleware {
	m := &Middleware{
		store:   store,
		domains: domains,
		geo:     geo,
		timeFn:  time.Now,
	}
	for _, o := range opts {
		o(m)
	}
	return m
}

// Wrap returns an http.Handler that evaluates Aurora rules before calling next.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain, ok := m.domains.ResolveDomain(r.Host)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}

		rs, ok := m.store.GetRuleSet(domain)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}

		ip := clientIP(r)
		var country, continent string
		if m.geo != nil {
			country, continent = m.geo.Lookup(ip)
		}

		now := m.timeFn().UTC()
		ctx := &EvalContext{
			Request:   r,
			Country:   country,
			Continent: continent,
			Maps:      m.store.GetMaps(domain),
			TimeHour:  now.Hour(),
			Weekday:   int(now.Weekday()),
			Secrets:   m.secrets,
			Domain:    domain,
			Vars:      make(map[string]string),
		}

		result := Evaluate(rs, ctx)
		if !result.Matched {
			next.ServeHTTP(w, r)
			return
		}

		execCfg := &ExecutorConfig{
			Snowflake: m.snowflake,
			Logger:    m.logger,
		}

		for _, a := range result.NonTerminalActions {
			executeNonTerminal(w, r, &a, ctx, execCfg)
		}

		if result.TerminalAction != nil {
			if state := pipeline.FromContext(r.Context()); state != nil {
				state.MarkCurrent("aurora")
			}
			var domainCfg *pb.DomainConfig
			if m.domainCfgs != nil {
				domainCfg, _ = m.domainCfgs.GetDomain(domain)
			}
			executeTerminal(w, r, result.TerminalAction, next, domainCfg, m.quasarDispatcher, m.logger)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func executeTerminal(w http.ResponseWriter, r *http.Request, a *Action, next http.Handler, domainCfg *pb.DomainConfig, dispatcher *backend.Dispatcher, logger *slog.Logger) {
	switch a.Type {
	case ActionRedirect:
		status := a.Status
		if status == 0 {
			status = http.StatusFound
		}
		target := substituteURL(a.URL, r)
		if !isSafeRedirectURL(target) {
			if logger != nil {
				logger.Warn("aurora blocked unsafe redirect target", "target", target)
			}
			http.Error(w, "Invalid redirect target", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, target, status)

	case ActionBlock:
		status := a.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		if a.Body != "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(a.Body))
		} else {
			http.Error(w, http.StatusText(status), status)
		}

	case ActionRespond:
		ct := a.ContentType
		if ct == "" {
			ct = "text/plain; charset=utf-8"
		}
		status := a.Status
		if status == 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(a.Body))

	case ActionRoute:
		dispatchRouteTarget(w, r, a, next, domainCfg, dispatcher, logger)
	}
}

// substituteURL replaces $path, $query, $host placeholders in redirect URLs.
func substituteURL(tmpl string, r *http.Request) string {
	s := tmpl
	if idx := indexOf(s, "$path"); idx >= 0 {
		s = s[:idx] + r.URL.Path + s[idx+5:]
	}
	if idx := indexOf(s, "$query"); idx >= 0 {
		q := r.URL.RawQuery
		if q != "" {
			q = "?" + q
		}
		s = s[:idx] + q + s[idx+6:]
	}
	if idx := indexOf(s, "$host"); idx >= 0 {
		s = s[:idx] + r.Host + s[idx+5:]
	}
	if idx := indexOf(s, "$scheme"); idx >= 0 {
		scheme := "https"
		if r.TLS == nil {
			scheme = r.URL.Scheme
		}
		s = s[:idx] + scheme + s[idx+7:]
	}
	if idx := indexOf(s, "$status"); idx >= 0 {
		s = s[:idx] + strconv.Itoa(http.StatusOK) + s[idx+7:]
	}
	return s
}

func indexOf(s, substr string) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}
