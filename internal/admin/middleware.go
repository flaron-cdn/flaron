package admin

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	inlineScriptTagRe = regexp.MustCompile(`(?is)<script(\s+[^>]*)?>([\s\S]*?)</script>`)
	scriptSrcAttrRe   = regexp.MustCompile(`(?i)\bsrc\s*=`)
	adminCSP          = buildAdminCSPFromEmbedded()
)

func buildAdminCSPFromEmbedded() string {
	indexHTML, err := fs.ReadFile(distFS, "dist/index.html")
	if err != nil {
		return buildAdminCSP(nil)
	}
	return buildAdminCSP(indexHTML)
}

// buildAdminCSP builds the strict Content-Security-Policy header for the Admin
// SPA, hashing any inline <script> blocks in index.html (such as SvelteKit's
// bootstrap loader) with SHA-256 instead of allowing 'unsafe-inline' or 'unsafe-eval'.
func buildAdminCSP(indexHTML []byte) string {
	scriptSrc := []string{"'self'"}
	if len(indexHTML) > 0 {
		matches := inlineScriptTagRe.FindAllSubmatch(indexHTML, -1)
		seen := make(map[string]struct{}, len(matches))
		for _, m := range matches {
			attrs := m[1]
			body := m[2]
			if len(attrs) > 0 && scriptSrcAttrRe.Match(attrs) {
				continue
			}
			if len(body) == 0 {
				continue
			}
			// HTML5 parser normalizes CRLF / CR line endings before CSP hash evaluation.
			normalized := strings.ReplaceAll(string(body), "\r\n", "\n")
			normalized = strings.ReplaceAll(normalized, "\r", "\n")
			sum := sha256.Sum256([]byte(normalized))
			token := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
			if _, dup := seen[token]; !dup {
				seen[token] = struct{}{}
				scriptSrc = append(scriptSrc, token)
			}
		}
	}
	return "default-src 'self'; script-src " + strings.Join(scriptSrc, " ") + "; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-src 'self'; child-src 'self'; base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'"
}

// MiddlewareConfig holds middleware configuration.
type MiddlewareConfig struct {
	RateLimit       int
	RateLimitWindow time.Duration
}

// Middleware provides HTTP middleware for auth, CSRF, rate limiting, and security headers.
type Middleware struct {
	auth    *Service
	session *SessionManager

	rateMu     sync.Mutex
	config     MiddlewareConfig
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

// UpdateConfig hot-reloads middleware rate-limit configuration.
func (m *Middleware) UpdateConfig(cfg MiddlewareConfig) {
	m.rateMu.Lock()
	defer m.rateMu.Unlock()
	if cfg.RateLimit > 0 {
		m.config.RateLimit = cfg.RateLimit
	}
	if cfg.RateLimitWindow > 0 {
		m.config.RateLimitWindow = cfg.RateLimitWindow
	}
}

// SetRateLimit hot-reloads the per-window admin API rate limit.
func (m *Middleware) SetRateLimit(limit int) {
	m.UpdateConfig(MiddlewareConfig{RateLimit: limit})
}

// extractAPIKey extracts an explicit API key from X-API-Key or Authorization: Bearer <key>.
func extractAPIKey(r *http.Request) string {
	if k := strings.TrimSpace(r.Header.Get("X-API-Key")); k != "" {
		return k
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

func isMFAEnrollmentPath(method, urlPath string) bool {
	if method != http.MethodPost {
		return false
	}
	switch urlPath {
	case "/api/v1/me/totp/begin",
		"/api/v1/me/totp/confirm",
		"/api/v1/me/passkeys/begin",
		"/api/v1/me/passkeys/finish":
		return true
	default:
		return false
	}
}

// RequireAuth checks session cookie, explicit API key header (X-API-Key or
// Authorization: Bearer), or forced inline MFA enrollment cookie (strictly
// scoped to the 4 enrollment POST endpoints), and populates the request context.
func (m *Middleware) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var info AuthInfo
		var authenticated bool

		if cookie, err := r.Cookie(SessionCookieName); err == nil {
			if ai, err := m.session.Verify(cookie.Value); err == nil {
				if m.auth != nil {
					if validated, vErr := m.auth.ValidateSession(ai); vErr == nil {
						info = validated
						authenticated = true
					}
				} else {
					info = ai
					authenticated = true
				}
			}
		}

		if !authenticated {
			if apiKey := extractAPIKey(r); apiKey != "" && m.auth != nil {
				if ai, err := m.auth.VerifyAPIKey(apiKey); err == nil {
					info = ai
					authenticated = true
				}
			}
		}

		if !authenticated && m.session != nil && isMFAEnrollmentPath(r.Method, r.URL.Path) {
			if pendingCookie, err := r.Cookie(MFAPendingCookieName); err == nil {
				if pending, vErr := m.session.VerifyMFAPending(pendingCookie.Value); vErr == nil && pending.Purpose == mfaPendingPurposeEnroll {
					if m.auth != nil && m.auth.users != nil {
						if u, ok := m.auth.users.GetUser(pending.Username); ok {
							curFP := PasswordFingerprint(u.PasswordHash)
							epochOK := pending.SessionEpoch == u.SessionEpoch
							fpOK := pending.PasswordFingerprint != "" && pending.PasswordFingerprint == curFP
							if epochOK && fpOK && !userHasMFA(u) && !m.auth.LockoutStatus(u.Username).Locked {
								info = AuthInfo{
									Username:            u.Username,
									Role:                u.Role,
									AllowedDomains:      u.AllowedDomains,
									PasswordFingerprint: curFP,
									SessionEpoch:        u.SessionEpoch,
									EnrollmentOnly:      true,
								}
								authenticated = true
							}
						}
					}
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
// Safe methods (GET, HEAD, OPTIONS) and explicit API-key requests without a browser session
// cookie are allowed without the browser CSRF header.
func (m *Middleware) RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}

		if extractAPIKey(r) != "" {
			_, hasSess := r.Cookie(SessionCookieName)
			_, hasPending := r.Cookie(MFAPendingCookieName)
			if hasSess != nil && hasPending != nil {
				next.ServeHTTP(w, r)
				return
			}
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
		if w.Header().Get("Cache-Control") == "" {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", adminCSP)

		next.ServeHTTP(w, r)
	})
}

// RateLimit enforces per-user request rate limiting.
// Requires RequireAuth to have populated the context first.
// GET /api/v1/me is exempt so session-verification checks never hit 429 (BUG-06).
func (m *Middleware) RateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := GetAuthInfo(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/me" {
			next.ServeHTTP(w, r)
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
	window := m.config.RateLimitWindow
	if window <= 0 {
		window = time.Minute
	}
	limit := m.config.RateLimit
	if limit <= 0 {
		return true
	}

	// Sweep stale buckets to prevent unbounded map growth.
	for user, b := range m.rateCounts {
		if now.Sub(b.windowAt) >= window {
			delete(m.rateCounts, user)
		}
	}

	bucket, exists := m.rateCounts[username]
	if !exists {
		m.rateCounts[username] = &rateBucket{count: 1, windowAt: now}
		return true
	}

	bucket.count++
	return bucket.count <= limit
}
