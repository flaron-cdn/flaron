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

	req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/login", strings.NewReader(form.Encode()))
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

func TestLogin_RememberMeAndCookieNotice(t *testing.T) {
	cfg := testHaloConfig(t)
	cfg.SessionTtlDays = 10
	s := NewStore()
	s.Sync("example.com", cfg)

	now := time.Date(2026, 4, 7, 12, 0, 0, 0, time.UTC)
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }))
	handler := mw.Wrap(http.NotFoundHandler())

	// GET login form includes unchecked remember_me and cookie notice.
	getReq := httptest.NewRequest(http.MethodGet, "https://example.com/.edge/login", nil)
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	body := getRec.Body.String()
	if !strings.Contains(body, `name="remember_me"`) || strings.Contains(body, `name="remember_me" type="checkbox" value="1" checked`) {
		t.Fatalf("legacy login form must include unchecked remember_me checkbox")
	}
	if !strings.Contains(body, "Signing in uses a cookie.") {
		t.Fatalf("legacy login form missing cookie notice")
	}

	postLogin := func(remember string) *http.Cookie {
		csrfToken := "csrf-legacy-rm"
		form := url.Values{
			"username": {"admin"},
			"password": {"correcthorse"},
			"_csrf":    {csrfToken},
			"next":     {"/dashboard"},
		}
		if remember != "" {
			form.Set("remember_me", remember)
		}
		req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "1.2.3.4:1234"
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("login remember=%q status=%d, want 303", remember, rec.Code)
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == defaultCookieName {
				return c
			}
		}
		t.Fatalf("missing session cookie for remember=%q", remember)
		return nil
	}

	sessCookie := postLogin("")
	if sessCookie.MaxAge != 0 {
		t.Fatalf("default login cookie MaxAge = %d, want 0 (session cookie)", sessCookie.MaxAge)
	}
	if strings.Contains(strings.ToLower(sessCookie.Raw), "max-age=") {
		t.Fatalf("default login cookie must omit Max-Age attribute: %q", sessCookie.Raw)
	}

	persistCookie := postLogin("1")
	if persistCookie.MaxAge != 10*86400 {
		t.Fatalf("remember_me=1 cookie MaxAge = %d, want %d", persistCookie.MaxAge, 10*86400)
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

	req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/login", strings.NewReader(form.Encode()))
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

	req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/login", strings.NewReader(form.Encode()))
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

	req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/login", strings.NewReader(form.Encode()))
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

	req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/login", strings.NewReader(form.Encode()))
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
		req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/login", strings.NewReader(form.Encode()))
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
	req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/login", strings.NewReader(form.Encode()))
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

	req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/login", strings.NewReader(form.Encode()))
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

func TestMiddleware_NoLegacyHaloPathAlias(t *testing.T) {
	cfg := testHaloConfig(t)
	s := NewStore()
	s.Sync("example.com", cfg)
	mw := NewMiddleware(s)

	req := httptest.NewRequest(http.MethodPost, "https://example.com/__halo/login", nil)
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("legacy /__halo/login should not be handled as login endpoint, got status %d", w.Code)
	}
}

func TestMiddleware_RealmPassthroughRBAC_JWT_JWKS_And_LogoutAll(t *testing.T) {
	s := NewStore()
	signingKey, err := GenerateSigningKey(JWTAlgES256)
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	cookieKey := testSigningKey(t)
	pwHash, err := bcrypt.GenerateFromPassword([]byte("super-secure-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}

	realm := &pb.HaloRealm{
		Id:               "realm-1",
		DisplayName:      "Example Realm",
		CookieSigningKey: cookieKey,
		SessionTtlDays:   7,
		JwtAlgorithm:     JWTAlgES256,
		JwtTtlSeconds:    300,
		JwtHeaderName:    "X-Halo-JWT",
		JwtIssuer:        "https://example.com",
		JwtAudience:      "app-api",
		SigningKeys:      []*pb.HaloSigningKey{signingKey},
		Theme: &pb.HaloThemeConfig{
			Assets: map[string]*pb.ShieldAsset{
				"logo.svg": {ContentType: "image/svg+xml", Data: []byte("<svg/>")},
			},
		},
	}
	user := &pb.HaloUserRecord{
		Id:            "usr_01",
		RealmId:       "realm-1",
		Username:      "alice",
		Email:         "alice@example.com",
		EmailVerified: true,
		PasswordHash:  pwHash,
		Roles:         []string{"member"},
		Groups:        []string{"eng"},
		SessionEpoch:  1,
	}
	cfg := &pb.HaloConfig{
		Enabled:          true,
		RealmId:          "realm-1",
		Mode:             "passthrough",
		ExposeRootRoutes: true,
		ProtectedRules: []*pb.HaloPathRule{
			{PathPrefix: "/admin", Methods: []string{"GET", "POST"}, RequiredRoles: []string{"admin"}, RequireMfa: true},
			{PathPrefix: "/secure", RequireMfa: true},
			{PathPrefix: "/portal"},
		},
	}
	s.Sync("example.com", cfg)
	s.SyncRealm(realm)
	s.SyncUser(user)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	proposer := &fakeProposer{}
	mut := NewLocalMutator(s, proposer, nil)
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }), WithMutator(mut))

	var lastHeaders http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	})
	h := mw.Wrap(next)

	// 0. Realm login fails closed (503) when FlowHandler is not attached.
	{
		csrf := "tok123"
		form := url.Values{"username": {"alice"}, "password": {"super-secure-password"}, "_csrf": {csrf}}
		reqFailClosed := httptest.NewRequest(http.MethodPost, "https://example.com/login", strings.NewReader(form.Encode()))
		reqFailClosed.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqFailClosed.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		recFailClosed := httptest.NewRecorder()
		h.ServeHTTP(recFailClosed, reqFailClosed)
		if recFailClosed.Code != http.StatusServiceUnavailable {
			t.Fatalf("realm login without flowHandler: want 503, got %d", recFailClosed.Code)
		}
	}
	mw.SetFlowHandler(NewFlowHandler().ServeRoute)

	// 1. Public page passes through unauthenticated in passthrough mode
	recPub := httptest.NewRecorder()
	h.ServeHTTP(recPub, httptest.NewRequest(http.MethodGet, "https://example.com/blog", nil))
	if recPub.Code != http.StatusOK || lastHeaders.Get(haloUserHeader) != "" {
		t.Fatalf("public passthrough failed: code=%d user=%q", recPub.Code, lastHeaders.Get(haloUserHeader))
	}

	// 2. JWKS served at both /.edge/jwks.json and /.well-known/jwks.json
	for _, p := range []string{EndpointJWKS, EndpointWellKnownJWKS} {
		recJWKS := httptest.NewRecorder()
		h.ServeHTTP(recJWKS, httptest.NewRequest(http.MethodGet, "https://example.com"+p, nil))
		if recJWKS.Code != http.StatusOK || !strings.Contains(recJWKS.Body.String(), signingKey.Kid) {
			t.Fatalf("JWKS %s failed: code=%d body=%s", p, recJWKS.Code, recJWKS.Body.String())
		}
	}

	// 3. Realm static asset served under /.edge/halo-assets/logo.svg
	recAsset := httptest.NewRecorder()
	h.ServeHTTP(recAsset, httptest.NewRequest(http.MethodGet, "https://example.com/.edge/halo-assets/logo.svg", nil))
	if recAsset.Code != http.StatusOK || recAsset.Body.String() != "<svg/>" {
		t.Fatalf("realm asset failed: code=%d body=%q", recAsset.Code, recAsset.Body.String())
	}

	// 4. Protected rule blocks unauthenticated caller
	recUnauth := httptest.NewRecorder()
	reqUnauth := httptest.NewRequest(http.MethodGet, "https://example.com/portal/home", nil)
	reqUnauth.Header.Set("Accept", "application/json")
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("protected /portal unauth: want 401, got %d", recUnauth.Code)
	}

	// 5. Login via root alias POST /login (ExposeRootRoutes=true)
	csrf := "tok123"
	form := url.Values{"username": {"alice"}, "password": {"super-secure-password"}, "_csrf": {csrf}, "next": {"/portal/home"}}
	reqLogin := httptest.NewRequest(http.MethodPost, "https://example.com/login", strings.NewReader(form.Encode()))
	reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLogin.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusSeeOther {
		t.Fatalf("realm /login status = %d, want 303", recLogin.Code)
	}
	var sessionCookie *http.Cookie
	for _, c := range recLogin.Result().Cookies() {
		if c.Name == "__Host-halo" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected __Host-halo cookie after realm login")
	}

	// 6. Authenticated request to /portal succeeds with full X-Halo-* headers + valid JWT
	reqPortal := httptest.NewRequest(http.MethodGet, "https://example.com/portal/home", nil)
	reqPortal.AddCookie(sessionCookie)
	recPortal := httptest.NewRecorder()
	h.ServeHTTP(recPortal, reqPortal)
	if recPortal.Code != http.StatusOK {
		t.Fatalf("/portal authenticated: want 200, got %d", recPortal.Code)
	}
	if lastHeaders.Get(haloUserHeader) != "alice" ||
		lastHeaders.Get(haloUserIDHeader) != "usr_01" ||
		lastHeaders.Get(haloEmailHeader) != "alice@example.com" ||
		lastHeaders.Get(haloRolesHeader) != "member" ||
		lastHeaders.Get(haloGroupsHeader) != "eng" ||
		lastHeaders.Get(haloRealmHeader) != "realm-1" {
		t.Fatalf("unexpected stamped headers: %v", lastHeaders)
	}
	jwtStr := lastHeaders.Get("X-Halo-JWT")
	claims, err := VerifyJWT(jwtStr, realm, now)
	if err != nil || claims["sub"] != "usr_01" {
		t.Fatalf("VerifyJWT failed: err=%v claims=%v", err, claims)
	}
	if !mw.IsAuthenticatedRequest(reqPortal) {
		t.Fatal("expected IsAuthenticatedRequest == true")
	}

	// 7. RBAC: /admin requires role "admin" -> 403; /secure requires MFA -> 403 for pwd-only session
	reqAdmin := httptest.NewRequest(http.MethodGet, "https://example.com/admin/panel", nil)
	reqAdmin.AddCookie(sessionCookie)
	recAdmin := httptest.NewRecorder()
	h.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusForbidden {
		t.Fatalf("/admin missing role: want 403, got %d", recAdmin.Code)
	}

	reqSecure := httptest.NewRequest(http.MethodGet, "https://example.com/secure/vault", nil)
	reqSecure.AddCookie(sessionCookie)
	recSecure := httptest.NewRecorder()
	h.ServeHTTP(recSecure, reqSecure)
	if recSecure.Code != http.StatusForbidden {
		t.Fatalf("/secure without MFA AMR: want 403, got %d", recSecure.Code)
	}

	// Session with MFA AMR passes /secure
	mfaCookieVal := SignCookieV2(SessionClaimsV2{
		RealmID:      "realm-1",
		Host:         "example.com",
		UserID:       "usr_01",
		SessionEpoch: 1,
		AMR:          []string{"pwd", "totp"},
		IssuedAt:     now,
	}, pwHash, cookieKey)
	reqSecureMFA := httptest.NewRequest(http.MethodGet, "https://example.com/secure/vault", nil)
	reqSecureMFA.AddCookie(&http.Cookie{Name: "__Host-halo", Value: mfaCookieVal})
	recSecureMFA := httptest.NewRecorder()
	h.ServeHTTP(recSecureMFA, reqSecureMFA)
	if recSecureMFA.Code != http.StatusOK {
		t.Fatalf("/secure with MFA AMR: want 200, got %d", recSecureMFA.Code)
	}

	// 8. POST /.edge/logout?all=1 bumps session_epoch and invalidates existing cookies
	reqLogout := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/logout?all=1", nil)
	reqLogout.AddCookie(sessionCookie)
	reqLogout.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "logout-csrf"})
	reqLogout.Header.Set(csrfHeaderName, "logout-csrf")
	recLogout := httptest.NewRecorder()
	h.ServeHTTP(recLogout, reqLogout)
	if recLogout.Code != http.StatusOK {
		t.Fatalf("POST /.edge/logout?all=1 status = %d, want 200 (%s)", recLogout.Code, recLogout.Body.String())
	}
	if mw.IsAuthenticatedRequest(reqPortal) {
		t.Fatal("existing session cookie should be invalidated after logout?all=1 session_epoch bump")
	}

	// 9. Pluggable hook setters dispatch cleanly
	var hitFlow, hitAcct, hitWA, hitTOTP bool
	mw.SetFlowHandler(func(w http.ResponseWriter, _ *http.Request, _ *RouteContext) {
		hitFlow = true
		w.WriteHeader(http.StatusOK)
	})
	mw.SetAccountHandler(func(w http.ResponseWriter, _ *http.Request, _ *RouteContext) {
		hitAcct = true
		w.WriteHeader(http.StatusOK)
	})
	mw.SetWebAuthnHandler(func(w http.ResponseWriter, _ *http.Request, _ *RouteContext) {
		hitWA = true
		w.WriteHeader(http.StatusOK)
	})
	mw.SetTOTPHandler(func(w http.ResponseWriter, _ *http.Request, _ *RouteContext) {
		hitTOTP = true
		w.WriteHeader(http.StatusOK)
	})

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://example.com/register", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://example.com/account", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "https://example.com/.edge/webauthn/login/begin", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://example.com/.edge/mfa", nil))
	if !hitFlow || !hitAcct || !hitWA || !hitTOTP {
		t.Fatalf("expected all pluggable hooks invoked: flow=%v acct=%v wa=%v totp=%v", hitFlow, hitAcct, hitWA, hitTOTP)
	}
}

func TestMiddleware_SecurityAuditRemediations(t *testing.T) {
	// 1. [P0-2d] hasMFAInAMR rejects bare "hwk", "passkey", "webauthn", "pwd", "uv"
	for _, weak := range [][]string{{"pwd"}, {"hwk"}, {"passkey"}, {"webauthn"}, {"uv"}, {"pwd", "hwk"}} {
		if hasMFAInAMR(weak) {
			t.Errorf("hasMFAInAMR(%v) = true, want false", weak)
		}
	}
	for _, strong := range [][]string{{"mfa"}, {"pwd", "mfa"}, {"pwd", "totp"}, {"hwk", "uv"}, {"HWK", "UV"}} {
		if !hasMFAInAMR(strong) {
			t.Errorf("hasMFAInAMR(%v) = false, want true", strong)
		}
	}

	// 2. [P1-9] Empty-label wildcard ".example.com" must not match "*.example.com"
	s := NewStore()
	s.Sync("*.example.com", &pb.HaloConfig{Enabled: true})
	if _, ok := s.Get(".example.com"); ok {
		t.Fatal("Store.Get(\".example.com\") must not match *.example.com")
	}

	// 3. Setup realm with custom JwtHeaderName, CookieDomain, and overlapping RBAC rules.
	cookieKey := testSigningKey(t)
	pwHash := []byte("$2a$12$examplehashforsecuritytests00000000000000000000000000")
	realm := &pb.HaloRealm{
		Id:               "realm-sec",
		CookieSigningKey: cookieKey,
		CookieDomain:     ".example.com",
		JwtHeaderName:    "X-Custom-JWT",
		Theme: &pb.HaloThemeConfig{
			Assets: map[string]*pb.ShieldAsset{
				"logo.svg": {ContentType: "image/svg+xml", Data: []byte("<svg/>")},
			},
		},
	}
	user := &pb.HaloUserRecord{
		Id:           "u1",
		RealmId:      "realm-sec",
		Username:     "bob",
		PasswordHash: pwHash,
		Roles:        []string{"user"},
		SessionEpoch: 1,
	}
	adminUser := &pb.HaloUserRecord{
		Id:           "u2",
		RealmId:      "realm-sec",
		Username:     "alice",
		PasswordHash: pwHash,
		Roles:        []string{"user", "admin"},
		SessionEpoch: 1,
	}
	cfg := &pb.HaloConfig{
		Enabled:             true,
		RealmId:             "realm-sec",
		Mode:                "passthrough",
		ExcludePathPrefixes: []string{"/public"},
		ProtectedRules: []*pb.HaloPathRule{
			{PathPrefix: "/api", RequiredRoles: []string{"user"}},
			{PathPrefix: "/api/admin", RequiredRoles: []string{"admin"}, RequireMfa: true},
		},
	}
	s.Sync("app.example.com", cfg)
	s.Sync("evil.other.org", cfg)
	s.SyncRealm(realm)
	s.SyncUser(user)
	s.SyncUser(adminUser)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	mw := NewMiddleware(s, WithTimeFunc(func() time.Time { return now }))

	var gotHeaders http.Header
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))

	// 4. [P1-5] Forged custom JwtHeaderName and X-Halo-* stripped on passthrough, excluded, and MintJWT-missing paths.
	for _, targetPath := range []string{"/blog", "/public/info"} {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+targetPath, nil)
		req.Header.Set("X-Custom-JWT", "forged.jwt.token")
		req.Header.Set("X-Halo-User", "forged")
		req.Header.Set("X-Halo-Roles", "admin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: want 200, got %d", targetPath, rec.Code)
		}
		if gotHeaders.Get("X-Custom-JWT") != "" || gotHeaders.Get("X-Halo-User") != "" || gotHeaders.Get("X-Halo-Roles") != "" {
			t.Fatalf("forged headers leaked on %s: %v", targetPath, gotHeaders)
		}
	}

	// Authenticated request when realm has no signing keys (MintJWT fails): forged X-Custom-JWT still stripped.
	userCookie := &http.Cookie{
		Name: onionSessionName,
		Value: SignCookieV2(SessionClaimsV2{
			RealmID:      "realm-sec",
			Host:         "app.example.com",
			UserID:       "u1",
			SessionEpoch: 1,
			AMR:          []string{"pwd"},
			IssuedAt:     now,
		}, pwHash, cookieKey),
	}
	reqAuthNoKey := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/items", nil)
	reqAuthNoKey.AddCookie(userCookie)
	reqAuthNoKey.Header.Set("X-Custom-JWT", "forged.jwt.token")
	recAuthNoKey := httptest.NewRecorder()
	h.ServeHTTP(recAuthNoKey, reqAuthNoKey)
	if recAuthNoKey.Code != http.StatusOK || gotHeaders.Get("X-Custom-JWT") != "" || gotHeaders.Get("X-Halo-User") != "bob" {
		t.Fatalf("authenticated without signing keys: code=%d jwt=%q user=%q", recAuthNoKey.Code, gotHeaders.Get("X-Custom-JWT"), gotHeaders.Get("X-Halo-User"))
	}

	// 5. [P1-8] Broader /api rule must NOT shadow narrower /api/admin rule.
	reqShadowUser := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/admin/users", nil)
	reqShadowUser.AddCookie(userCookie)
	recShadowUser := httptest.NewRecorder()
	h.ServeHTTP(recShadowUser, reqShadowUser)
	if recShadowUser.Code != http.StatusForbidden {
		t.Fatalf("non-admin on /api/admin shadowed by /api: want 403, got %d", recShadowUser.Code)
	}
	if recShadowUser.Header().Get("Cache-Control") != "no-store" || recShadowUser.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("writeHaloJSON missing security headers: %v", recShadowUser.Header())
	}

	// Admin with bare "hwk" (no "uv") still rejected by /api/admin require_mfa.
	adminNoUVCookie := &http.Cookie{
		Name: onionSessionName,
		Value: SignCookieV2(SessionClaimsV2{
			RealmID:      "realm-sec",
			Host:         "app.example.com",
			UserID:       "u2",
			SessionEpoch: 1,
			AMR:          []string{"hwk"},
			IssuedAt:     now,
		}, pwHash, cookieKey),
	}
	reqAdminNoUV := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/admin/users", nil)
	reqAdminNoUV.Header.Set("Accept", "text/html")
	reqAdminNoUV.AddCookie(adminNoUVCookie)
	recAdminNoUV := httptest.NewRecorder()
	h.ServeHTTP(recAdminNoUV, reqAdminNoUV)
	if recAdminNoUV.Code != http.StatusForbidden {
		t.Fatalf("admin bare hwk on /api/admin: want 403, got %d", recAdminNoUV.Code)
	}
	if recAdminNoUV.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("serveForbidden HTML response missing Content-Security-Policy")
	}

	// Admin with ["hwk", "uv"] passes both /api and /api/admin rules!
	adminUVCookie := &http.Cookie{
		Name: onionSessionName,
		Value: SignCookieV2(SessionClaimsV2{
			RealmID:      "realm-sec",
			Host:         "app.example.com",
			UserID:       "u2",
			SessionEpoch: 1,
			AMR:          []string{"hwk", "uv"},
			IssuedAt:     now,
		}, pwHash, cookieKey),
	}
	reqAdminUV := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/admin/users", nil)
	reqAdminUV.AddCookie(adminUVCookie)
	recAdminUV := httptest.NewRecorder()
	h.ServeHTTP(recAdminUV, reqAdminUV)
	if recAdminUV.Code != http.StatusOK {
		t.Fatalf("admin hwk+uv on /api/admin: want 200, got %d", recAdminUV.Code)
	}

	// 6. [P1-9] Cross-domain CookieDomain reuse rejected when either host or claims.Host is outside CookieDomain.
	reqWrongHost := httptest.NewRequest(http.MethodGet, "https://evil.other.org/api/items", nil)
	reqWrongHost.AddCookie(userCookie)
	recWrongHost := httptest.NewRecorder()
	h.ServeHTTP(recWrongHost, reqWrongHost)
	if recWrongHost.Code != http.StatusUnauthorized {
		t.Fatalf("cookie from app.example.com accepted on evil.other.org: want 401, got %d", recWrongHost.Code)
	}
	badOriginCookie := &http.Cookie{
		Name: onionSessionName,
		Value: SignCookieV2(SessionClaimsV2{
			RealmID:      "realm-sec",
			Host:         "evil.other.org",
			UserID:       "u1",
			SessionEpoch: 1,
			AMR:          []string{"pwd"},
			IssuedAt:     now,
		}, pwHash, cookieKey),
	}
	reqBadClaimsHost := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/items", nil)
	reqBadClaimsHost.AddCookie(badOriginCookie)
	recBadClaimsHost := httptest.NewRecorder()
	h.ServeHTTP(recBadClaimsHost, reqBadClaimsHost)
	if recBadClaimsHost.Code != http.StatusUnauthorized {
		t.Fatalf("cookie with claims.Host=evil.other.org accepted on app.example.com: want 401, got %d", recBadClaimsHost.Code)
	}

	// 7. [P1-13] serveRealmAsset includes sandbox CSP header.
	recAsset := httptest.NewRecorder()
	h.ServeHTTP(recAsset, httptest.NewRequest(http.MethodGet, "https://app.example.com/.edge/halo-assets/logo.svg", nil))
	if recAsset.Code != http.StatusOK || recAsset.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
		t.Fatalf("serveRealmAsset CSP missing: code=%d csp=%q", recAsset.Code, recAsset.Header().Get("Content-Security-Policy"))
	}

	// 8. [P1-11, P1-12] Logout accepts csrf_token form field and clears pending TOTP cookie.
	logoutForm := url.Values{"csrf_token": {"csrf-val"}}
	reqLogout := httptest.NewRequest(http.MethodPost, "https://app.example.com/.edge/logout", strings.NewReader(logoutForm.Encode()))
	reqLogout.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLogout.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-val"})
	recLogout := httptest.NewRecorder()
	h.ServeHTTP(recLogout, reqLogout)
	if recLogout.Code != http.StatusOK {
		t.Fatalf("logout with csrf_token form field: want 200, got %d (%s)", recLogout.Code, recLogout.Body.String())
	}
	clearedTOTP := false
	for _, c := range recLogout.Result().Cookies() {
		if c.Name == acctTOTPCookieName && c.MaxAge < 0 {
			clearedTOTP = true
		}
	}
	if !clearedTOTP {
		t.Fatalf("logout did not clear pending TOTP cookie %q: %+v", acctTOTPCookieName, recLogout.Result().Cookies())
	}
}
