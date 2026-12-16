package admin

import (
	"net/http"
	"sync"
	"time"
)

// MiddlewareConfig holds middleware configuration.
type MiddlewareConfig struct {
	RateLimit       int
	RateLimitWindow time.Duration
}

// Middleware provides HTTP middleware for auth, CSRF, rate limiting, and security headers.
type Middleware struct {
	auth    *Service
	session *SessionManager
	config  MiddlewareConfig

	rateMu     sync.Mutex
	rateCounts map[string]*rateBucket
}

type rateBucket struct {
	count    int
	windowAt time.Time
}

func NewMiddleware(auth *Service, session *SessionManager, cfg MiddlewareConfig) *Middleware {
	return &Middleware{
		auth:       auth,
		session:    session,
		config:     cfg,
		rateCounts: make(map[string]*rateBucket),
	}
}

// RequireAuth checks session cookie or X-API-Key header and populates the request context.
func (m *Middleware) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var info AuthInfo
		var authenticated bool

		if cookie, err := r.Cookie(SessionCookieName); err == nil {
			if ai, err := m.session.Verify(cookie.Value); err == nil {
				info = ai
				authenticated = true
			}
		}

		if !authenticated {
			if apiKey := r.Header.Get("X-API-Key"); apiKey != "" {
				if ai, err := m.auth.VerifyAPIKey(apiKey); err == nil {
					info = ai
					authenticated = true
				}
			}
		}

		if !authenticated {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		ctx := SetAuthInfo(r.Context(), info)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireCSRF checks that the X-Flaron-Admin: 1 header is present on state-changing requests.
// Safe methods (GET, HEAD, OPTIONS) are allowed without the header.
func (m *Middleware) RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}

		if r.Header.Get("X-Flaron-Admin") != "1" {
			http.Error(w, "X-Flaron-Admin: 1 header required", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// SecurityHeaders adds security response headers to all admin responses.
func (m *Middleware) SecurityHeaders(next http.Handler) http.Handler {
	return addSecurityHeaders(next)
}

func addSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")

		next.ServeHTTP(w, r)
	})
}

// RateLimit enforces per-user request rate limiting.
// Requires RequireAuth to have populated the context first.
func (m *Middleware) RateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := GetAuthInfo(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if !m.allowRequest(info.Username) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// RequireDomainAccess returns middleware that checks if the authenticated user
// can access the specified domain. Returns 404 (not 403) to avoid leaking domain existence.
func (m *Middleware) RequireDomainAccess(domain string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := GetAuthInfo(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if !info.CanAccessDomain(domain) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (m *Middleware) allowRequest(username string) bool {
	m.rateMu.Lock()
	defer m.rateMu.Unlock()

	now := time.Now()

	// Sweep stale buckets to prevent unbounded map growth.
	for user, b := range m.rateCounts {
		if now.Sub(b.windowAt) >= m.config.RateLimitWindow {
			delete(m.rateCounts, user)
		}
	}

	bucket, exists := m.rateCounts[username]
	if !exists {
		m.rateCounts[username] = &rateBucket{count: 1, windowAt: now}
		return true
	}

	bucket.count++
	return bucket.count <= m.config.RateLimit
}
