package aurora

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSecurity_ActionRedirectBlocksUnsafeTargets(t *testing.T) {
	unsafeTargets := []string{
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"//evil.example/phish",
		`/\evil.example/phish`,
		"/ok\r\nX-Injected: 1",
		"ftp://example.com/file",
	}
	for _, target := range unsafeTargets {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/test", nil)
		rec := httptest.NewRecorder()
		executeTerminal(rec, req, &Action{Type: ActionRedirect, URL: target, Status: http.StatusFound}, http.NotFoundHandler(), nil, nil, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("unsafe redirect %q: expected 400, got %d (Location=%q)", target, rec.Code, rec.Header().Get("Location"))
		}
	}

	safeTargets := []string{
		"/new/path?x=1",
		"https://safe.example.com/landing",
		"http://safe.example.com/legacy",
	}
	for _, target := range safeTargets {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/test", nil)
		rec := httptest.NewRecorder()
		executeTerminal(rec, req, &Action{Type: ActionRedirect, URL: target, Status: http.StatusMovedPermanently}, http.NotFoundHandler(), nil, nil, nil)
		if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != target {
			t.Errorf("safe redirect %q: expected 301->%q, got %d->%q", target, target, rec.Code, rec.Header().Get("Location"))
		}
	}
}
