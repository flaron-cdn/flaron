package probe_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/probe"
)

type mockProbeConfig struct {
	enabled         map[string]bool
	excludePrefixes map[string][]string
	globalEnabled   bool
}

func (m *mockProbeConfig) ProbeInjectEnabled(domain string) bool {
	if !m.globalEnabled {
		return false
	}
	enabled, ok := m.enabled[domain]
	if !ok {
		return m.globalEnabled
	}
	return enabled
}

func (m *mockProbeConfig) ProbeExcludePrefixes(domain string) []string {
	return m.excludePrefixes[domain]
}

func htmlOrigin(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
	})
}

func jsonOrigin() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
}

func TestInject_HTMLResponse_GetsScriptTag(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(htmlOrigin("<html><head><title>Test</title></head><body>Hello</body></html>"))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, `<script src="https://speed.probe.test/js/probe.js" defer></script>`) {
		t.Errorf("expected probe.js script tag in response body, got:\n%s", body)
	}
}

func TestInject_HTMLResponse_InsertsBeforeCloseHead(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(htmlOrigin("<html><head><title>Test</title></head><body>Hello</body></html>"))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	scriptIdx := strings.Index(body, `<script src="https://speed.probe.test/js/probe.js" defer></script>`)
	headCloseIdx := strings.Index(body, "</head>")

	if scriptIdx == -1 || headCloseIdx == -1 {
		t.Fatalf("missing script tag or </head>:\n%s", body)
	}
	if scriptIdx > headCloseIdx {
		t.Errorf("script tag should appear before </head>")
	}
}

func TestInject_NonHTMLResponse_Untouched(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(jsonOrigin())
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/api", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if body != `{"status":"ok"}` {
		t.Errorf("non-HTML response modified, got: %q", body)
	}
	if strings.Contains(body, "probe.js") {
		t.Error("probe.js injected into non-HTML response")
	}
}

func TestInject_DisabledDomain_NoInjection(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": false},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(htmlOrigin("<html><head></head><body>Hello</body></html>"))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if strings.Contains(body, "probe.js") {
		t.Error("probe.js injected on disabled domain")
	}
}

func TestInject_GlobalDisabled_NoInjection(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: false,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(htmlOrigin("<html><head></head><body>Hello</body></html>"))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if strings.Contains(body, "probe.js") {
		t.Error("probe.js injected when globally disabled")
	}
}

func TestInject_ExcludedURIPrefix_NoInjection(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled:   true,
		enabled:         map[string]bool{"example.com": true},
		excludePrefixes: map[string][]string{"example.com": {"/api/", "/admin/"}},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(htmlOrigin("<html><head></head><body>API docs</body></html>"))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/api/docs", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if strings.Contains(body, "probe.js") {
		t.Error("probe.js injected on excluded URI prefix /api/")
	}
}

func TestInject_NonExcludedURI_GetsInjection(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled:   true,
		enabled:         map[string]bool{"example.com": true},
		excludePrefixes: map[string][]string{"example.com": {"/api/"}},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(htmlOrigin("<html><head></head><body>Public page</body></html>"))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/about", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "probe.js") {
		t.Error("probe.js NOT injected on non-excluded URI")
	}
}

func TestInject_CSPHeader_Modified(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; connect-src 'self'")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<html><head></head><body>CSP page</body></html>")
	}))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "speed.probe.test") {
		t.Errorf("CSP header not modified, got: %q", csp)
	}
	if !strings.Contains(csp, "script-src") {
		t.Errorf("script-src missing from modified CSP: %q", csp)
	}
}

func TestInject_CSPHeader_NoExistingCSP_NoCSPAdded(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(htmlOrigin("<html><head></head><body>No CSP</body></html>"))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	if csp != "" {
		t.Errorf("unexpected CSP header added: %q", csp)
	}
}

func TestInject_NoHeadTag_InsertsBeforeBodyClose(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(htmlOrigin("<html><body>No head tag</body></html>"))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "probe.js") {
		t.Error("probe.js not injected when no </head> tag present")
	}
}

func TestInject_LargeResponse_SkipsInjection(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", "2000000")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<html><head></head><body>Large</body></html>")
	}))
	defer origin.Close()

	handler := middleware.Wrap(proxyTo(origin))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/big", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	body := rec.Body.String()
	if strings.Contains(body, "probe.js") {
		t.Error("probe.js should NOT be injected for responses with Content-Length > 1MB")
	}
}

func proxyTo(origin *httptest.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyReq, _ := http.NewRequestWithContext(r.Context(), r.Method, origin.URL+r.URL.Path, r.Body)
		proxyReq.Host = r.Host
		for k, vv := range r.Header {
			for _, v := range vv {
				proxyReq.Header.Add(k, v)
			}
		}

		resp, err := http.DefaultClient.Do(proxyReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()

		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
}
