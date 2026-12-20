package probe_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/probe"
)

func TestInject_StripsAcceptEncodingUpstream(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	var upstreamAcceptEncoding string
	// Simulate a downstream handler (like proxy.HTTPSHandler) that gzips when
	// Accept-Encoding: gzip is present.
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAcceptEncoding = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(upstreamAcceptEncoding, "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			gz := gzip.NewWriter(w)
			_, _ = io.WriteString(gz, "<html><head></head><body>Compressed</body></html>")
			_ = gz.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<html><head></head><body>Plain HTML</body></html>")
	})

	handler := middleware.Wrap(downstream)

	req := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	req.Host = "example.com"
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if upstreamAcceptEncoding != "" {
		t.Errorf("expected upstream Accept-Encoding to be stripped, got %q", upstreamAcceptEncoding)
	}
	// Original caller request header should remain untouched.
	if req.Header.Get("Accept-Encoding") != "gzip, deflate, br" {
		t.Errorf("original request Accept-Encoding mutated: %q", req.Header.Get("Accept-Encoding"))
	}
	if rec.Header().Get("Content-Encoding") != "" {
		t.Errorf("unexpected Content-Encoding: %q", rec.Header().Get("Content-Encoding"))
	}
	body := rec.Body.String()
	if !strings.Contains(body, "probe.js") || !strings.Contains(body, "Plain HTML") {
		t.Errorf("expected injected HTML body, got: %q", body)
	}
}

func TestInject_PreCompressedOriginNotCorrupted(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	// Origin ignores missing Accept-Encoding and returns pre-compressed gzip anyway.
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = io.WriteString(gz, "<html><head></head><body>Pre-compressed</body></html>")
	_ = gz.Close()
	compressedBytes := gzBuf.Bytes()

	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(compressedBytes)
	})

	handler := middleware.Wrap(downstream)

	req := httptest.NewRequest(http.MethodGet, "https://example.com/static.html", nil)
	req.Host = "example.com"
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip preserved, got %q", rec.Header().Get("Content-Encoding"))
	}
	// Must still be valid gzip without corrupted trailing script bytes!
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip stream corrupted: %v", err)
	}
	defer func() { _ = gr.Close() }()
	decoded, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("reading gzip stream failed: %v", err)
	}
	if string(decoded) != "<html><head></head><body>Pre-compressed</body></html>" {
		t.Fatalf("unexpected decoded gzip body: %q", string(decoded))
	}
}

func TestInject_SSEStreamsThroughWithoutBuffering(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	flushed := false
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: ping\n\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
			flushed = true
		}
	})

	handler := middleware.Wrap(downstream)
	req := httptest.NewRequest(http.MethodGet, "https://example.com/events", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !flushed || !rec.Flushed {
		t.Fatal("expected SSE response to flush immediately through probe middleware")
	}
	if strings.Contains(rec.Body.String(), "probe.js") {
		t.Fatal("probe.js must not be injected into SSE stream")
	}
}

func TestInject_PreservesAcceptEncodingOnAssetsAndJSON(t *testing.T) {
	cfg := &mockProbeConfig{
		globalEnabled: true,
		enabled:       map[string]bool{"example.com": true},
	}
	middleware := probe.NewInjector(cfg, "speed.probe.test")

	cases := []struct {
		name   string
		method string
		path   string
		accept string
	}{
		{"js asset", http.MethodGet, "/assets/app.js", "*/*"},
		{"css asset", http.MethodGet, "/assets/app.css", "text/css,*/*;q=0.1"},
		{"json path", http.MethodGet, "/api/data.json", "*/*"},
		{"json accept header", http.MethodGet, "/api/v1/feed", "application/json"},
		{"post request", http.MethodPost, "/api/submit", "text/html"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotAE string
			downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAE = r.Header.Get("Accept-Encoding")
				w.Header().Set("Content-Type", "application/javascript")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "console.log('ok');")
			})

			req := httptest.NewRequest(tc.method, "https://example.com"+tc.path, nil)
			req.Host = "example.com"
			req.Header.Set("Accept-Encoding", "gzip, deflate, br")
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			rec := httptest.NewRecorder()
			middleware.Wrap(downstream).ServeHTTP(rec, req)

			if gotAE != "gzip, deflate, br" {
				t.Fatalf("expected Accept-Encoding preserved for %s, got %q", tc.name, gotAE)
			}
		})
	}
}
