package halo

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestSecurity_HaloWildcardAndHostNormalization(t *testing.T) {
	store := NewStore()
	store.Sync("*.example.com", &pb.HaloConfig{
		Enabled:             true,
		CookieSigningKey:    []byte("0123456789abcdef0123456789abcdef"),
		ExcludePathPrefixes: []string{"/public"},
	})

	mw := NewMiddleware(store)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Subdomain under *.example.com (mixed case, port, trailing dot) MUST require auth.
	for _, host := range []string{"sub.example.com", "SUB.EXAMPLE.COM:443", "sub.example.com."} {
		req := httptest.NewRequest(http.MethodGet, "https://sub.example.com/secret", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("host %q: expected 401 under wildcard Halo, got %d", host, rec.Code)
		}
	}

	// Legitimate excluded path passes.
	reqPub := httptest.NewRequest(http.MethodGet, "https://sub.example.com/public/health", nil)
	reqPub.Host = "sub.example.com"
	recPub := httptest.NewRecorder()
	handler.ServeHTTP(recPub, reqPub)
	if recPub.Code != http.StatusOK {
		t.Fatalf("expected 200 on excluded path, got %d", recPub.Code)
	}

	// Double-encoded traversal targeting excluded prefix MUST NOT bypass Halo.
	reqTrav := httptest.NewRequest(http.MethodGet, "https://sub.example.com/protected/..%252fpublic/x", nil)
	reqTrav.Host = "sub.example.com"
	recTrav := httptest.NewRecorder()
	handler.ServeHTTP(recTrav, reqTrav)
	if recTrav.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on double-encoded traversal bypass attempt, got %d", recTrav.Code)
	}
}

func TestSecurity_HaloNextURLAndClickjackingHeaders(t *testing.T) {
	badNext := []string{
		"",
		"https://evil.example/phish",
		"//evil.example/phish",
		`/\evil.example/phish`,
		"/ok\r\nSet-Cookie: a=b",
	}
	for _, next := range badNext {
		if isValidNextURL(next) {
			t.Errorf("isValidNextURL(%q) = true, want false", next)
		}
	}
	if !isValidNextURL("/dashboard?tab=1") {
		t.Errorf("isValidNextURL(/dashboard?tab=1) = false, want true")
	}

	rec := httptest.NewRecorder()
	serveLoginForm(rec, "app.example.com", "/", http.StatusOK)
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("expected X-Frame-Options: DENY, got %q", rec.Header().Get("X-Frame-Options"))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("expected X-Content-Type-Options: nosniff, got %q", rec.Header().Get("X-Content-Type-Options"))
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'nonce-") {
		t.Errorf("expected script-src nonce in CSP, got %q", csp)
	}
	body := rec.Body.String()
	if strings.Contains(body, "onclick=") {
		t.Errorf("login HTML must not contain inline onclick= handlers")
	}
	if !strings.Contains(body, `action="/.edge/login"`) {
		t.Errorf("login HTML must post to /.edge/login")
	}
	// Extract nonce from CSP and confirm script tag matches
	idx := strings.Index(csp, "'nonce-")
	end := strings.Index(csp[idx+7:], "'")
	nonce := csp[idx+7 : idx+7+end]
	if nonce == "" || !strings.Contains(body, `<script nonce="`+nonce+`">`) {
		t.Errorf("CSP nonce %q does not match <script nonce=...> in HTML", nonce)
	}
}
