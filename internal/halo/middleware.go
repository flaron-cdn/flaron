package halo

import (
	"crypto/subtle"
	"net/http"
	"path"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/pipeline"
)

// markGenerator records halo as the generating middleware for the pipeline
// state attached to r. Safe to call when no pipeline state is present.
func markGenerator(r *http.Request) {
	if state := pipeline.FromContext(r.Context()); state != nil {
		state.MarkCurrent("halo")
	}
}

const (
	haloUserHeader = "X-Halo-User"
	loginPath      = "/__halo/login"
	defaultTTLDays = 365
)

// Middleware gates requests behind per-domain Halo authentication.
type Middleware struct {
	store   *Store
	timeFn  func() time.Time
	limiter *rateLimiter
}

// Option configures the Halo middleware.
type Option func(*Middleware)

// WithTimeFunc overrides the clock for testing.
func WithTimeFunc(fn func() time.Time) Option {
	return func(m *Middleware) { m.timeFn = fn }
}

// WithRateLimiter overrides the rate limiter for testing.
func WithRateLimiter(rl *rateLimiter) Option {
	return func(m *Middleware) { m.limiter = rl }
}

// NewMiddleware creates a Halo authentication middleware.
func NewMiddleware(store *Store, opts ...Option) *Middleware {
	m := &Middleware{
		store:   store,
		timeFn:  time.Now,
		limiter: newRateLimiter(),
	}
	for _, o := range opts {
		o(m)
	}
	return m
}

// Wrap returns an http.Handler that enforces Halo auth before calling next.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := myhttp.NormalizeHost(r.Host)
		cfg, ok := m.store.Get(host)
		if !ok || !cfg.Enabled {
			next.ServeHTTP(w, r)
			return
		}

		cleanPath := cleanRequestPath(r.URL.Path)

		if !hasAmbiguousPathEncoding(r) && isExcluded(cleanPath, cfg.ExcludePathPrefixes) && isExcluded(r.URL.Path, cfg.ExcludePathPrefixes) {
			next.ServeHTTP(w, r)
			return
		}

		if r.Method == http.MethodPost && cleanPath == loginPath {
			m.handleLogin(w, r, host, cfg)
			return
		}

		cname := cookieName(cfg.CookieName)
		cookie, err := r.Cookie(cname)
		if err == nil {
			if m.validateSession(w, r, next, host, cookie.Value, cfg) {
				return
			}
		}

		markGenerator(r)
		if wantsHTML(r) {
			serveLoginForm(w, host, r.URL.RequestURI(), http.StatusOK)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"authentication required"}`))
	})
}

// validateSession checks the cookie and passes through if valid. Returns true if handled.
func (m *Middleware) validateSession(w http.ResponseWriter, r *http.Request, next http.Handler, host, cookieValue string, cfg *pb.HaloConfig) bool {
	domain, username, derivative, issuedAt, err := validateCookie(cookieValue, cfg.CookieSigningKey)
	if err != nil {
		return false
	}

	if domain != host {
		return false
	}

	ttl := int(cfg.SessionTtlDays)
	if ttl <= 0 {
		ttl = defaultTTLDays
	}
	if m.timeFn().Sub(issuedAt) > time.Duration(ttl)*24*time.Hour {
		return false
	}

	var found bool
	for _, u := range cfg.Users {
		if u.Username == username {
			expected := hashDerivative(cfg.CookieSigningKey, u.PasswordHash)
			if subtle.ConstantTimeCompare([]byte(derivative), []byte(expected)) == 1 {
				found = true
			}
			break
		}
	}
	if !found {
		return false
	}

	r.Header.Set(haloUserHeader, username)
	next.ServeHTTP(w, r)
	return true
}

func cleanRequestPath(raw string) string {
	if raw == "" {
		return "/"
	}
	cleaned := path.Clean(raw)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

// hasAmbiguousPathEncoding rejects path-exclusion matches when the request URL
// contains encoded slash/backslash/dot traversal sequences or backslashes that
// could be interpreted differently by downstream routers/origins.
func hasAmbiguousPathEncoding(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return true
	}
	if strings.Contains(r.URL.Path, "\\") || strings.Contains(r.URL.Path, "..") {
		return true
	}
	raw := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") || strings.Contains(raw, "%2e") {
		return true
	}
	return false
}

func isExcluded(reqPath string, prefixes []string) bool {
	for _, prefix := range prefixes {
		cleanPrefix := path.Clean(prefix)
		if reqPath == cleanPrefix {
			return true
		}
		if strings.HasPrefix(reqPath, cleanPrefix+"/") {
			return true
		}
	}
	return false
}

func wantsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/html")
}
