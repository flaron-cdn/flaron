package admin_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func authedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := admin.GetAuthInfoFromRequest(r)
		if !ok {
			http.Error(w, "no auth info", http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Test-User", info.Username)
		w.WriteHeader(http.StatusOK)
	})
}

func newTestMiddleware(t *testing.T) (*admin.Middleware, *admin.SessionManager) {
	t.Helper()
	svc, _, _ := newTestService(t)
	sm := admin.NewSessionManager(testSigningKey(), 4*time.Hour)
	mw := admin.NewMiddleware(svc, sm, admin.MiddlewareConfig{
		RateLimit:       20,
		RateLimitWindow: time.Minute,
	})
	return mw, sm
}

func TestMiddleware_RequireAuth_SessionCookie(t *testing.T) {
	mw, sm := newTestMiddleware(t)

	info := admin.AuthInfo{
		Username:       "alice",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}
	cookie, err := sm.Create(info)
	if err != nil {
		t.Fatalf("Create cookie: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/domains", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()

	mw.RequireAuth(authedHandler()).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Test-User") != "alice" {
		t.Errorf("X-Test-User = %q, want alice", rec.Header().Get("X-Test-User"))
	}
}

func TestMiddleware_RequireAuth_APIKey(t *testing.T) {
	mw, _ := newTestMiddleware(t)

	req := httptest.NewRequest(http.MethodGet, "/api/domains", nil)
	req.Header.Set("X-API-Key", "k1.super-secret-key-value")
	rec := httptest.NewRecorder()

	mw.RequireAuth(authedHandler()).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Test-User") != "bob" {
		t.Errorf("X-Test-User = %q, want bob", rec.Header().Get("X-Test-User"))
	}
}

func TestMiddleware_RequireAuth_NoCreds(t *testing.T) {
	mw, _ := newTestMiddleware(t)

	req := httptest.NewRequest(http.MethodGet, "/api/domains", nil)
	rec := httptest.NewRecorder()

	mw.RequireAuth(authedHandler()).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestMiddleware_RequireAuth_ExpiredSession(t *testing.T) {
	svc, _, _ := newTestService(t)
	sm := admin.NewSessionManager(testSigningKey(), 10*time.Millisecond)
	mw := admin.NewMiddleware(svc, sm, admin.MiddlewareConfig{
		RateLimit:       20,
		RateLimitWindow: time.Minute,
	})

	info := admin.AuthInfo{
		Username:       "alice",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}
	cookie, err := sm.Create(info)
	if err != nil {
		t.Fatalf("Create cookie: %v", err)
	}

	time.Sleep(50 * time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/api/domains", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()

	mw.RequireAuth(authedHandler()).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired session, got %d", rec.Code)
	}
}

func TestMiddleware_RequireCSRF_Present(t *testing.T) {
	mw, _ := newTestMiddleware(t)

	req := httptest.NewRequest(http.MethodPost, "/api/domains", nil)
	req.Header.Set("X-Flaron-Admin", "1")
	rec := httptest.NewRecorder()

	handler := mw.RequireCSRF(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestMiddleware_RequireCSRF_Missing(t *testing.T) {
	mw, _ := newTestMiddleware(t)

	req := httptest.NewRequest(http.MethodPost, "/api/domains", nil)
	rec := httptest.NewRecorder()

	handler := mw.RequireCSRF(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing CSRF header, got %d", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "X-Flaron-Admin: 1") {
		t.Fatalf("expected error body to mention header name, got %q", body)
	}
}

func TestMiddleware_RequireCSRF_SafeMethodsSkipped(t *testing.T) {
	mw, _ := newTestMiddleware(t)

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/api/domains", nil)
			rec := httptest.NewRecorder()

			handler := mw.RequireCSRF(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 for safe method %s, got %d", method, rec.Code)
			}
		})
	}
}

func TestMiddleware_SecurityHeaders(t *testing.T) {
	mw, _ := newTestMiddleware(t)

	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	rec := httptest.NewRecorder()

	handler := mw.SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(rec, req)

	tests := []struct {
		header string
		want   string
	}{
		{"Cache-Control", "no-store"},
		{"X-Frame-Options", "DENY"},
		{"X-Content-Type-Options", "nosniff"},
		{"Referrer-Policy", "strict-origin-when-cross-origin"},
	}

	for _, tc := range tests {
		t.Run(tc.header, func(t *testing.T) {
			got := rec.Header().Get(tc.header)
			if got != tc.want {
				t.Errorf("%s = %q, want %q", tc.header, got, tc.want)
			}
		})
	}

	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("Content-Security-Policy header missing")
	}

	cspTests := []struct {
		name     string
		contains string
	}{
		{"strict script-src self with sha256 hash", "script-src 'self' 'sha256-"},
		{"style-src allows inline", "style-src 'self' 'unsafe-inline'"},
		{"connect-src self", "connect-src 'self'"},
		{"frame-src allows self for sandboxed srcdoc preview", "frame-src 'self'"},
		{"frame-ancestors denied", "frame-ancestors 'none'"},
		{"default-src self", "default-src 'self'"},
	}
	for _, tc := range cspTests {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(csp, tc.contains) {
				t.Errorf("CSP missing %q, got: %s", tc.contains, csp)
			}
		})
	}
	if strings.Contains(csp, "'unsafe-eval'") {
		t.Errorf("CSP must not contain 'unsafe-eval', got: %s", csp)
	}
	// Ensure script-src specifically does NOT allow 'unsafe-inline'
	for _, dir := range strings.Split(csp, ";") {
		dir = strings.TrimSpace(dir)
		if strings.HasPrefix(dir, "script-src ") && strings.Contains(dir, "'unsafe-inline'") {
			t.Errorf("script-src must not allow 'unsafe-inline', got: %s", dir)
		}
	}
}

func TestMiddleware_RateLimit(t *testing.T) {
	mw, sm := newTestMiddleware(t)

	info := admin.AuthInfo{
		Username:       "alice",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}
	cookie, err := sm.Create(info)
	if err != nil {
		t.Fatalf("Create cookie: %v", err)
	}

	handler := mw.RequireAuth(mw.RateLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	// First 20 requests should succeed
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, rec.Code)
		}
	}

	// 21st request should be rate limited
	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for rate-limited request, got %d", rec.Code)
	}

	// GET /api/v1/me is exempt from rate limiting even when the user's bucket is full (BUG-06)
	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	meReq.AddCookie(cookie)
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for exempt GET /api/v1/me, got %d", meRec.Code)
	}
}

func TestMiddleware_RateLimit_PerUser(t *testing.T) {
	mw, sm := newTestMiddleware(t)

	aliceCookie, _ := sm.Create(admin.AuthInfo{
		Username:       "alice",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	})
	bobCookie, _ := sm.Create(admin.AuthInfo{
		Username:       "bob",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com"},
	})

	handler := mw.RequireAuth(mw.RateLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	// Exhaust alice's rate limit
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
		req.AddCookie(aliceCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}

	// Bob should still be able to make requests
	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.AddCookie(bobCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("bob should not be rate limited by alice's requests, got %d", rec.Code)
	}
}

func TestMiddleware_DomainScoping_UserACannotSeeUserBDomains(t *testing.T) {
	mw, sm := newTestMiddleware(t)

	bobCookie, _ := sm.Create(admin.AuthInfo{
		Username:       "bob",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com", "test.org"},
	})

	handler := mw.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, _ := admin.GetAuthInfoFromRequest(r)
		if info.CanAccessDomain("secret.internal") {
			t.Error("bob should NOT be able to access secret.internal")
		}
		if !info.CanAccessDomain("example.com") {
			t.Error("bob should be able to access example.com")
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/domains", nil)
	req.AddCookie(bobCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestMiddleware_ForbiddenDomainReturns404(t *testing.T) {
	mw, sm := newTestMiddleware(t)

	bobCookie, _ := sm.Create(admin.AuthInfo{
		Username:       "bob",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com"},
	})

	handler := mw.RequireAuth(mw.RequireDomainAccess("secret.internal", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	req := httptest.NewRequest(http.MethodGet, "/api/domains/secret.internal", nil)
	req.AddCookie(bobCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// Returns 404, not 403 — don't leak existence
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for forbidden domain (not 403), got %d", rec.Code)
	}
}
