package probe_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/probe"
)

func TestSecurity_MultiCSPAndExactDirectivesAndUTF8AndReadFromCap(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled:   true,
		enabled:         map[string]bool{"example.com": true},
		excludePrefixes: map[string][]string{"example.com": {"/admin"}},
	}
	inj := probe.NewInjector(cfg, "speed.probe.test")

	// 1. Multiple CSP headers are preserved, exact script-src/connect-src matched case-insensitively,
	// script-src-attr is NOT modified, and https:// scheme is emitted.
	originCSP := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Add("Content-Security-Policy", "default-src 'self'; SCRIPT-SRC 'self'; script-src-attr 'none'")
		w.Header().Add("Content-Security-Policy", "connect-src 'self'; frame-ancestors 'none'")
		// Include U+0130 ('İ') whose bytes.ToLower expands from 2 bytes to 3 bytes!
		_, _ = io.WriteString(w, "<html><head><title>İstanbul İİİ</title></HEAD><body>ok</body></html>")
	})

	req := httptest.NewRequest(http.MethodGet, "https://EXAMPLE.COM/", nil)
	req.Host = "EXAMPLE.COM"
	rec := httptest.NewRecorder()
	inj.Wrap(originCSP).ServeHTTP(rec, req)

	csps := rec.Header().Values("Content-Security-Policy")
	if len(csps) != 2 {
		t.Fatalf("expected both CSP headers preserved, got %d: %v", len(csps), csps)
	}
	if !strings.Contains(csps[0], "SCRIPT-SRC 'self' https://speed.probe.test") {
		t.Errorf("first CSP did not add https:// probe origin to SCRIPT-SRC: %q", csps[0])
	}
	if strings.Contains(csps[0], "script-src-attr 'none' https://") {
		t.Errorf("script-src-attr was erroneously modified: %q", csps[0])
	}
	if !strings.Contains(csps[1], "connect-src 'self' https://speed.probe.test") || !strings.Contains(csps[1], "frame-ancestors 'none'") {
		t.Errorf("second CSP header corrupted or dropped: %q", csps[1])
	}

	// Verify UTF-8 HTML was NOT corrupted by bytes.ToLower offset drift.
	body := rec.Body.String()
	wantFrag := `<title>İstanbul İİİ</title><script src="https://speed.probe.test/js/probe.js" defer></script></HEAD>`
	if !strings.Contains(body, wantFrag) {
		t.Fatalf("UTF-8 injection offset corrupted body: %q", body)
	}

	// 2. Large chunked HTML written via io.Copy must stream passthrough without injecting (enforces 1 MiB cap).
	large := append([]byte("<html><head></head><body>"), bytes.Repeat([]byte("A"), 1<<20+4096)...)
	large = append(large, []byte("</body></html>")...)
	originLarge := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.Copy(w, bytes.NewReader(large))
	})
	recLarge := httptest.NewRecorder()
	inj.Wrap(originLarge).ServeHTTP(recLarge, httptest.NewRequest(http.MethodGet, "https://example.com/big", nil))
	if strings.Contains(recLarge.Body.String(), "probe.js") {
		t.Fatal("oversized chunked HTML should switch to passthrough and not buffer/inject")
	}
	if recLarge.Body.Len() != len(large) {
		t.Fatalf("oversized body truncated: got %d, want %d", recLarge.Body.Len(), len(large))
	}

	// 3. Path traversal /foo/../admin must honor /admin exclude prefix.
	recExcl := httptest.NewRecorder()
	inj.Wrap(originCSP).ServeHTTP(recExcl, httptest.NewRequest(http.MethodGet, "https://example.com/foo/../admin/panel", nil))
	if strings.Contains(recExcl.Body.String(), "probe.js") {
		t.Fatal("excluded prefix bypassed via /foo/../admin")
	}
}
