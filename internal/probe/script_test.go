package probe_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/probe"
)

func TestSameOriginProbeScriptAndInjection(t *testing.T) {
	script := probe.ScriptBytes()
	if len(script) == 0 {
		t.Fatal("expected non-empty embedded probe.js")
	}
	if !strings.Contains(string(script), probe.EndpointPing) || !strings.Contains(string(script), probe.EndpointProbeReport) {
		t.Fatal("embedded probe.js missing /.edge/ping or /.edge/probe-report")
	}
	// Mutating returned copy must not affect future calls.
	script[0] = 'X'
	if probe.ScriptBytes()[0] == 'X' {
		t.Fatal("ScriptBytes must return a copy")
	}

	cfg := &mockProbeConfig{
		globalEnabled:   true,
		enabled:         map[string]bool{"example.com": true},
		excludePrefixes: map[string][]string{"example.com": {"/admin"}},
	}
	inj := probe.NewInjector(cfg, "")

	t.Run("same-origin injection preserves CSP and stamps script-src nonce", func(t *testing.T) {
		const csp = "default-src 'self'; script-src 'self' 'nonce-xyz789'; connect-src 'self'"
		h := inj.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", csp)
			_, _ = io.WriteString(w, "<html><head><title>App</title></head><body>ok</body></html>")
		}))

		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		req.Host = "example.com"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if got := rec.Header().Get("Content-Security-Policy"); got != csp {
			t.Fatalf("same-origin mode must not rewrite CSP: got %q, want %q", got, csp)
		}
		wantTag := `<script src="/.edge/probe.js" nonce="xyz789" defer></script></head>`
		if !strings.Contains(rec.Body.String(), wantTag) {
			t.Fatalf("expected %q in body, got %s", wantTag, rec.Body.String())
		}
	})

	t.Run("deduplicates existing src attribute but not plain text", func(t *testing.T) {
		hDup := inj.Wrap(htmlOrigin(`<html><head><script src="/.edge/probe.js" defer></script></head><body>ok</body></html>`))
		recDup := httptest.NewRecorder()
		hDup.ServeHTTP(recDup, httptest.NewRequest(http.MethodGet, "https://example.com/", nil))
		if got := strings.Count(recDup.Body.String(), probe.EndpointProbeJS); got != 1 {
			t.Fatalf("expected dedup to keep 1 probe.js src, got %d", got)
		}

		hText := inj.Wrap(htmlOrigin(`<html><head></head><body>docs mention /.edge/probe.js</body></html>`))
		recText := httptest.NewRecorder()
		hText.ServeHTTP(recText, httptest.NewRequest(http.MethodGet, "https://example.com/", nil))
		if !strings.Contains(recText.Body.String(), `<script src="/.edge/probe.js" defer></script></head>`) {
			t.Fatalf("plain text mention must not suppress injection: %s", recText.Body.String())
		}
	})

	t.Run("invalid non-empty probeHost remains disabled", func(t *testing.T) {
		badInj := probe.NewInjector(cfg, "bad host/evil")
		h := badInj.Wrap(htmlOrigin("<html><head></head><body>ok</body></html>"))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/", nil))
		if strings.Contains(rec.Body.String(), "probe.js") {
			t.Fatalf("invalid non-empty probeHost must disable injection: %s", rec.Body.String())
		}
	})
}

func TestProbeJSNodeSuite(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping probe_test.mjs")
	}
	scriptPath := filepath.Join("assets", "probe_test.mjs")
	cmd := exec.Command(nodePath, "--test", scriptPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node --test %s failed: %v\n%s", scriptPath, err, string(out))
	}
}
