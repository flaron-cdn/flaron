package halo

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
)

func testHaloConfig(t *testing.T) *pb.HaloConfig {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("correcthorse"), bcryptMinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	return &pb.HaloConfig{
		Enabled:             true,
		CookieName:          "__Host-halo",
		CookieSigningKey:    key,
		SessionTtlDays:      365,
		ExcludePathPrefixes: []string{"/healthz", "/api/public"},
		Users: []*pb.HaloUser{
			{Username: "admin", PasswordHash: hash},
		},
	}
}

func TestMiddleware_Passthrough_NoDomain(t *testing.T) {
	s := NewStore()
	mw := NewMiddleware(s)

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "https://unknown.com/page", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if !called {
		t.Error("next should be called for unknown domain")
	}
}

func TestMiddleware_Passthrough_Disabled(t *testing.T) {
	s := NewStore()
	s.Sync("example.com", &pb.HaloConfig{Enabled: false})
	mw := NewMiddleware(s)

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if !called {
		t.Error("next should be called for disabled halo")
	}
}

func TestMiddleware_Passthrough_ExcludedPath(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	tests := []struct {
		name string
		path string
	}{
		{"exact match", "/healthz"},
		{"with trailing slash", "/healthz/"},
		{"sub-path", "/api/public/v1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			})

			req := httptest.NewRequest(http.MethodGet, "https://example.com"+tc.path, nil)
			w := httptest.NewRecorder()
			mw.Wrap(next).ServeHTTP(w, req)

			if !called {
				t.Errorf("next should be called for excluded path %s", tc.path)
			}
		})
	}
}

func TestMiddleware_Passthrough_ExcludedPathEncoded(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/%68ealthz", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if !called {
		t.Error("next should be called for percent-encoded excluded path")
	}
}

func TestMiddleware_Gate_NoAuth_HTML(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("next should not be called")
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/secret", nil)
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (login form)", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "halo-login") {
		t.Error("expected login form HTML")
	}
	if !strings.Contains(body, "Protected by") || !strings.Contains(body, "FLARON") {
		t.Error("expected FLARON footer")
	}
}

func TestMiddleware_Gate_NoAuth_JSON(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("next should not be called")
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/secret", nil)
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content-type = %q, want application/json", ct)
	}
}

func TestMiddleware_ValidCookie_PassesThrough(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)

	now := time.Date(2026, 4, 7, 12, 0, 0, 0, time.UTC)
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }))

	cookieValue := signCookie("example.com", "admin", cfg.Users[0].PasswordHash, cfg.CookieSigningKey, now.Add(-1*time.Hour))

	var capturedUser string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		capturedUser = r.Header.Get(haloUserHeader)
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/secret", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-halo", Value: cookieValue})
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if capturedUser != "admin" {
		t.Errorf("X-Halo-User = %q, want admin", capturedUser)
	}
}

func TestMiddleware_ExpiredCookie_Gate(t *testing.T) {
	cfg := testHaloConfig(t)
	cfg.SessionTtlDays = 1
	s := NewStore()
	s.Sync("example.com", cfg)

	now := time.Date(2026, 4, 7, 12, 0, 0, 0, time.UTC)
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }))

	cookieValue := signCookie("example.com", "admin", cfg.Users[0].PasswordHash, cfg.CookieSigningKey, now.Add(-48*time.Hour))

	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("next should not be called for expired cookie")
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/secret", nil)
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: "__Host-halo", Value: cookieValue})
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestMiddleware_WrongDomain_Cookie_Gate(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	s.Sync("other.com", cfg)

	now := time.Date(2026, 4, 7, 12, 0, 0, 0, time.UTC)
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }))

	cookieValue := signCookie("other.com", "admin", cfg.Users[0].PasswordHash, cfg.CookieSigningKey, now)

	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("next should not be called for wrong domain cookie")
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/secret", nil)
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: "__Host-halo", Value: cookieValue})
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestMiddleware_HostWithPort(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	req := httptest.NewRequest(http.MethodGet, "https://example.com:8443/secret", nil)
	req.Host = "example.com:8443"
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()

	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("next should not be called")
	})
	mw.Wrap(next).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (login form)", w.Code)
	}
}

func TestMiddleware_PasswordChanged_InvalidatesCookie(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)

	now := time.Date(2026, 4, 7, 12, 0, 0, 0, time.UTC)
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }))

	oldHash := cfg.Users[0].PasswordHash
	cookieValue := signCookie("example.com", "admin", oldHash, cfg.CookieSigningKey, now)

	newHash, _ := bcrypt.GenerateFromPassword([]byte("newpassword"), bcryptMinCost)
	updatedCfg := &pb.HaloConfig{
		Enabled:          true,
		CookieName:       "__Host-halo",
		CookieSigningKey: cfg.CookieSigningKey,
		SessionTtlDays:   365,
		Users:            []*pb.HaloUser{{Username: "admin", PasswordHash: newHash}},
	}
	s.Sync("example.com", updatedCfg)

	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("next should not be called after password change")
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/secret", nil)
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: "__Host-halo", Value: cookieValue})
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 after password change", w.Code)
	}
}

func TestIsExcluded(t *testing.T) {
	prefixes := []string{"/healthz", "/api/public"}
	tests := []struct {
		path string
		want bool
	}{
		{"/healthz", true},
		{"/healthz/", true},
		{"/healthz/deep", true},
		{"/healthzz", false},
		{"/api/public", true},
		{"/api/public/v1", true},
		{"/api/private", false},
		{"/secret", false},
		{"/", false},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			if got := isExcluded(tc.path, prefixes); got != tc.want {
				t.Errorf("isExcluded(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestIsValidNextURL(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{"/dashboard", true},
		{"/", true},
		{"/a/b/c?query=1", true},
		{"", false},
		{"https://evil.com/", false},
		{"//evil.com/path", false},
		{"relative/path", false},
		{"javascript:alert(1)", false},
	}

	for _, tc := range tests {
		t.Run(tc.url, func(t *testing.T) {
			if got := isValidNextURL(tc.url); got != tc.want {
				t.Errorf("isValidNextURL(%q) = %v, want %v", tc.url, got, tc.want)
			}
		})
	}
}

func TestLogin_Success(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)

	now := time.Date(2026, 4, 7, 12, 0, 0, 0, time.UTC)
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }))

	csrfToken := "test-csrf-token"
	form := url.Values{
		"username": {"admin"},
		"password": {"correcthorse"},
		"_csrf":    {csrfToken},
		"next":     {"/dashboard"},
	}

	req := httptest.NewRequest(http.MethodPost, "https://example.com/__halo/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "1.2.3.4:1234"
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want 303", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/dashboard" {
		t.Errorf("Location = %q, want /dashboard", loc)
	}

	var foundHaloCookie bool
	for _, c := range w.Result().Cookies() {
		if c.Name == "__Host-halo" {
			foundHaloCookie = true
			if !c.HttpOnly {
				t.Error("cookie should be HttpOnly")
			}
			if !c.Secure {
				t.Error("cookie should be Secure")
			}
			if c.SameSite != http.SameSiteLaxMode {
				t.Errorf("SameSite = %v, want Lax", c.SameSite)
			}
		}
	}
	if !foundHaloCookie {
		t.Error("expected __Host-halo cookie in response")
	}
}

func TestLogin_WrongPassword(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	csrfToken := "test-csrf"
	form := url.Values{
		"username": {"admin"},
		"password": {"wrongpassword"},
		"_csrf":    {csrfToken},
	}

	req := httptest.NewRequest(http.MethodPost, "https://example.com/__halo/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "1.2.3.4:1234"
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 (login form with error)", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "Invalid username or password") {
		t.Error("expected generic error message")
	}
}

func TestLogin_NonexistentUser(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	csrfToken := "test-csrf"
	form := url.Values{
		"username": {"nobody"},
		"password": {"password"},
		"_csrf":    {csrfToken},
	}

	req := httptest.NewRequest(http.MethodPost, "https://example.com/__halo/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "1.2.3.4:5678"
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	body := w.Body.String()
	if !strings.Contains(body, "Invalid username or password") {
		t.Error("expected generic error for nonexistent user")
	}
}

func TestLogin_CSRFMissing(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	form := url.Values{
		"username": {"admin"},
		"password": {"correcthorse"},
		"_csrf":    {"token"},
	}

	req := httptest.NewRequest(http.MethodPost, "https://example.com/__halo/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "1.2.3.4:1234"
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for missing CSRF cookie", w.Code)
	}
}

func TestLogin_CSRFMismatch(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	form := url.Values{
		"username": {"admin"},
		"password": {"correcthorse"},
		"_csrf":    {"form-token"},
	}

	req := httptest.NewRequest(http.MethodPost, "https://example.com/__halo/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "1.2.3.4:1234"
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "cookie-token"})
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for CSRF mismatch", w.Code)
	}
}

func TestLogin_RateLimiting(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)

	now := time.Date(2026, 4, 7, 12, 0, 0, 0, time.UTC)
	rl := newRateLimiter()
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }), WithRateLimiter(rl))

	csrfToken := "csrf"

	for i := range rateLimitMax {
		form := url.Values{
			"username": {"admin"},
			"password": {"wrong"},
			"_csrf":    {csrfToken},
		}
		req := httptest.NewRequest(http.MethodPost, "https://example.com/__halo/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "1.2.3.4:1234"
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
		w := httptest.NewRecorder()
		mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("rate limited too early at attempt %d", i+1)
		}
	}

	form := url.Values{
		"username": {"admin"},
		"password": {"wrong"},
		"_csrf":    {csrfToken},
	}
	req := httptest.NewRequest(http.MethodPost, "https://example.com/__halo/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "1.2.3.4:1234"
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429 after %d failed attempts", w.Code, rateLimitMax)
	}
	if ra := w.Header().Get("Retry-After"); ra != "900" {
		t.Errorf("Retry-After = %q, want 900", ra)
	}
}

func TestLogin_InvalidNextURL_DefaultsToRoot(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)

	now := time.Date(2026, 4, 7, 12, 0, 0, 0, time.UTC)
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }))

	csrfToken := "csrf"
	form := url.Values{
		"username": {"admin"},
		"password": {"correcthorse"},
		"_csrf":    {csrfToken},
		"next":     {"https://evil.com/steal"},
	}

	req := httptest.NewRequest(http.MethodPost, "https://example.com/__halo/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "1.2.3.4:1234"
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want 303", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/" {
		t.Errorf("Location = %q, want / for invalid next URL", loc)
	}
}
