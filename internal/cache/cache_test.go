package cache

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/pipeline"
)

type mockCacheChecker struct {
	enabled map[string]bool
}

func (m *mockCacheChecker) IsCacheEnabled(host string) bool {
	if m.enabled == nil {
		return true
	}
	return m.enabled[host]
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t}
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func makeOrigin(status int, contentType, cacheControl string, body []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		if cacheControl != "" {
			w.Header().Set("Cache-Control", cacheControl)
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// wrapWithPipeline wraps a cache middleware in a real pipeline so the hooks
// fire end-to-end. Returns the wrapped handler ready for ServeHTTP.
func wrapWithPipeline(c *Cache, checker DomainCacheChecker, origin http.Handler) http.Handler {
	stages := []pipeline.Stage{{
		Name: "cache",
		Wrap: func(next http.Handler) http.Handler {
			return c.Middleware(checker, next)
		},
	}}
	p := pipeline.New(stages, pipeline.WithLogger(quietLogger()))
	return p.Handler(origin)
}

func TestDefaultConfigSafeLimits(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.MaxEntrySize != 10<<20 {
		t.Fatalf("want DefaultMaxEntrySize 10 MiB, got %d", cfg.MaxEntrySize)
	}
	if cfg.MaxTotalSize != 128<<20 {
		t.Fatalf("want DefaultMaxTotalSize 128 MiB, got %d", cfg.MaxTotalSize)
	}
}

func TestCacheHitAfterMiss(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	clk := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	c.setClock(clk.Now)

	checker := &mockCacheChecker{}
	body := bytes.Repeat([]byte("p"), 1024)
	handler := wrapWithPipeline(c, checker, makeOrigin(200, "image/png", "public, max-age=300", body))

	req := httptest.NewRequest(http.MethodGet, "http://example.com/img.png", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Cache-Status"); got != "MISS" {
		t.Fatalf("first request: want X-Cache-Status MISS, got %q", got)
	}
	if !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatal("first request: body mismatch")
	}

	clk.Advance(12 * time.Second)

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://example.com/img.png", nil))

	if got := rec2.Header().Get("X-Cache-Status"); got != "HIT" {
		t.Fatalf("second request: want X-Cache-Status HIT, got %q", got)
	}
	if got := rec2.Header().Get("Age"); got != "12" {
		t.Fatalf("second request: want Age 12, got %q", got)
	}
	if !bytes.Equal(rec2.Body.Bytes(), body) {
		t.Fatal("second request: body mismatch")
	}
}

func TestCacheControlNoStore(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}
	handler := wrapWithPipeline(c, checker, makeOrigin(200, "image/png", "no-store", []byte("secret")))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/img.png", nil))

	if got := rec.Header().Get("X-Cache-Status"); got != "BYPASS" {
		t.Fatalf("want X-Cache-Status BYPASS, got %q", got)
	}
}

func TestCacheControlPrivate(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}
	handler := wrapWithPipeline(c, checker, makeOrigin(200, "image/png", "private, max-age=300", []byte("private")))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/img.png", nil))

	if got := rec.Header().Get("X-Cache-Status"); got != "BYPASS" {
		t.Fatalf("want X-Cache-Status BYPASS, got %q", got)
	}
}

func TestHTMLNotCached(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}
	handler := wrapWithPipeline(c, checker, makeOrigin(200, "text/html", "public, max-age=300", []byte("<html>page</html>")))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/index.html", nil))

	if got := rec.Header().Get("X-Cache-Status"); got != "BYPASS" {
		t.Fatalf("want X-Cache-Status BYPASS for HTML without policy, got %q", got)
	}

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://example.com/index.html", nil))

	if got := rec2.Header().Get("X-Cache-Status"); got == "HIT" {
		t.Fatal("HTML response should never be cached when CacheUnauthHTML is false")
	}
}

func TestStaticAssetsCached(t *testing.T) {
	types := []struct {
		name        string
		contentType string
	}{
		{"png", "image/png"},
		{"jpeg", "image/jpeg"},
		{"css", "text/css"},
		{"javascript", "application/javascript"},
		{"font-woff2", "font/woff2"},
		{"video-mp4", "video/mp4"},
		{"wasm", "application/wasm"},
	}

	for _, tc := range types {
		t.Run(tc.name, func(t *testing.T) {
			c := New(DefaultConfig())
			defer c.Close()
			checker := &mockCacheChecker{}
			body := bytes.Repeat([]byte("x"), 512)
			handler := wrapWithPipeline(c, checker, makeOrigin(200, tc.contentType, "public, max-age=60", body))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cdn.example.com/asset", nil))

			if got := rec.Header().Get("X-Cache-Status"); got != "MISS" {
				t.Fatalf("first request: want MISS, got %q", got)
			}

			rec2 := httptest.NewRecorder()
			handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://cdn.example.com/asset", nil))

			if got := rec2.Header().Get("X-Cache-Status"); got != "HIT" {
				t.Fatalf("second request: want HIT for %s, got %q", tc.contentType, got)
			}
		})
	}
}

func TestBodyExceedsMaxSize(t *testing.T) {
	c := New(Config{MaxEntrySize: 1024, MaxTotalSize: 10 << 20})
	defer c.Close()
	checker := &mockCacheChecker{}
	body := bytes.Repeat([]byte("x"), 2048)
	handler := wrapWithPipeline(c, checker, makeOrigin(200, "image/png", "public, max-age=300", body))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/big.png", nil))

	if !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatal("response body should still be passed through to client")
	}

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://example.com/big.png", nil))

	if got := rec2.Header().Get("X-Cache-Status"); got == "HIT" {
		t.Fatal("oversized response should not be cached")
	}
}

func TestDomainCacheDisabled(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{enabled: map[string]bool{"example.com": false}}
	handler := wrapWithPipeline(c, checker, makeOrigin(200, "image/png", "public, max-age=300", []byte("data")))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/img.png", nil))

	if got := rec.Header().Get("X-Cache-Status"); got != "BYPASS" {
		t.Fatalf("want X-Cache-Status BYPASS for disabled domain, got %q", got)
	}
}

func TestLRUEviction(t *testing.T) {
	c := New(Config{MaxEntrySize: 2048, MaxTotalSize: 2048})
	defer c.Close()
	checker := &mockCacheChecker{}

	bodyA := bytes.Repeat([]byte("a"), 1024)
	bodyB := bytes.Repeat([]byte("b"), 1024)
	bodyC := bytes.Repeat([]byte("c"), 1024)

	handlerA := wrapWithPipeline(c, checker, makeOrigin(200, "image/png", "public, max-age=300", bodyA))
	handlerB := wrapWithPipeline(c, checker, makeOrigin(200, "image/png", "public, max-age=300", bodyB))
	handlerC := wrapWithPipeline(c, checker, makeOrigin(200, "image/png", "public, max-age=300", bodyC))

	rec := httptest.NewRecorder()
	handlerA.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/a.png", nil))

	rec = httptest.NewRecorder()
	handlerB.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/b.png", nil))

	rec = httptest.NewRecorder()
	handlerC.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/c.png", nil))

	if c.CurrentSize() > 2048 {
		t.Fatalf("CurrentSize %d exceeded MaxTotalSize 2048", c.CurrentSize())
	}

	rec = httptest.NewRecorder()
	handlerA.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/a.png", nil))
	if got := rec.Header().Get("X-Cache-Status"); got == "HIT" {
		t.Fatal("entry A should have been evicted")
	}

	rec = httptest.NewRecorder()
	handlerC.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/c.png", nil))
	if got := rec.Header().Get("X-Cache-Status"); got != "HIT" {
		t.Fatalf("entry C should still be cached, got %q", got)
	}
}

func TestXCacheStatusPresent(t *testing.T) {
	tests := []struct {
		name         string
		method       string
		cacheEnabled bool
		contentType  string
		cacheControl string
		want         string
	}{
		{"cacheable GET", http.MethodGet, true, "image/png", "public, max-age=300", "MISS"},
		{"no-store", http.MethodGet, true, "image/png", "no-store", "BYPASS"},
		{"POST request", http.MethodPost, true, "image/png", "public, max-age=300", "BYPASS"},
		{"domain disabled", http.MethodGet, false, "image/png", "public, max-age=300", "BYPASS"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := New(DefaultConfig())
			defer c.Close()
			checker := &mockCacheChecker{enabled: map[string]bool{"example.com": tc.cacheEnabled}}
			handler := wrapWithPipeline(c, checker, makeOrigin(200, tc.contentType, tc.cacheControl, []byte("body")))

			req := httptest.NewRequest(tc.method, "http://example.com/test", nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			got := rec.Header().Get("X-Cache-Status")
			if got == "" {
				t.Fatal("X-Cache-Status header missing")
			}
			if got != tc.want {
				t.Fatalf("want X-Cache-Status %q, got %q", tc.want, got)
			}
		})
	}
}

func TestNonGetBypassed(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}
	handler := wrapWithPipeline(c, checker, makeOrigin(200, "image/png", "public, max-age=300", []byte("data")))

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		t.Run(method, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(method, "http://example.com/img.png", nil))

			if got := rec.Header().Get("X-Cache-Status"); got != "BYPASS" {
				t.Fatalf("want BYPASS for %s, got %q", method, got)
			}
		})
	}
}

func TestNon200NotCached(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}
	handler := wrapWithPipeline(c, checker, makeOrigin(404, "image/png", "public, max-age=300", []byte("not found")))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/missing.png", nil))

	if got := rec.Header().Get("X-Cache-Status"); got != "BYPASS" {
		t.Fatalf("want BYPASS for 404, got %q", got)
	}
}

// TestAcceptEncodingIsolation verifies that gzipped responses cached for gzip
// clients never poison identity clients (or gzip;q=0 clients) on the same URL.
func TestAcceptEncodingIsolation(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}

	plainBody := []byte(strings.Repeat("body { color: teal; }\n", 100))
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write(plainBody)
	_ = gzw.Close()
	gzippedBody := gzBuf.Bytes()

	var originCalls atomic.Int32
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls.Add(1)
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("Vary", "Accept-Encoding")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") &&
			!strings.Contains(r.Header.Get("Accept-Encoding"), "gzip;q=0") {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzippedBody)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(plainBody)
	})

	handler := wrapWithPipeline(c, checker, origin)

	// 1. Gzip client populates gzip variant.
	reqGz := httptest.NewRequest(http.MethodGet, "http://example.com/app.css", nil)
	reqGz.Header.Set("Accept-Encoding", "gzip, deflate, br")
	recGz := httptest.NewRecorder()
	handler.ServeHTTP(recGz, reqGz)
	if got := recGz.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("gzip 1st: want MISS, got %q", got)
	}
	if got := recGz.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("gzip 1st: want Content-Encoding gzip, got %q", got)
	}
	if !bytes.Equal(recGz.Body.Bytes(), gzippedBody) {
		t.Fatal("gzip 1st: body mismatch")
	}

	// 2. Non-gzip client MUST NOT receive gzipped bytes!
	reqPlain := httptest.NewRequest(http.MethodGet, "http://example.com/app.css", nil)
	recPlain := httptest.NewRecorder()
	handler.ServeHTTP(recPlain, reqPlain)
	if got := recPlain.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("identity 1st: want MISS (not poisoned by gzip), got %q", got)
	}
	if got := recPlain.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("identity 1st: unexpected Content-Encoding %q", got)
	}
	if !bytes.Equal(recPlain.Body.Bytes(), plainBody) {
		t.Fatal("identity 1st: body mismatch")
	}

	// 3. Second gzip client hits gzip entry; gzip;q=0 client hits identity entry.
	reqGz2 := httptest.NewRequest(http.MethodGet, "http://example.com/app.css", nil)
	reqGz2.Header.Set("Accept-Encoding", "gzip")
	recGz2 := httptest.NewRecorder()
	handler.ServeHTTP(recGz2, reqGz2)
	if got := recGz2.Header().Get("X-Cache-Status"); got != statusHIT {
		t.Fatalf("gzip 2nd: want HIT, got %q", got)
	}
	if !bytes.Equal(recGz2.Body.Bytes(), gzippedBody) {
		t.Fatal("gzip 2nd: body mismatch")
	}

	reqQ0 := httptest.NewRequest(http.MethodGet, "http://example.com/app.css", nil)
	reqQ0.Header.Set("Accept-Encoding", "gzip;q=0, identity")
	recQ0 := httptest.NewRecorder()
	handler.ServeHTTP(recQ0, reqQ0)
	if got := recQ0.Header().Get("X-Cache-Status"); got != statusHIT {
		t.Fatalf("gzip;q=0: want HIT on identity variant, got %q", got)
	}
	if !bytes.Equal(recQ0.Body.Bytes(), plainBody) {
		t.Fatal("gzip;q=0: body mismatch")
	}
	if got := originCalls.Load(); got != 2 {
		t.Fatalf("want 2 origin calls (1 gzip + 1 identity), got %d", got)
	}
}

// TestAcceptClassIsolation_ActivityPubVsHTMLVsJSON ensures ActivityPub
// (application/activity+json and application/ld+json), HTML, and JSON never
// collide on the same URL.
func TestAcceptClassIsolation_ActivityPubVsHTMLVsJSON(t *testing.T) {
	ps := NewPolicyStore()
	ps.Set("social.example.com", &Policy{
		CacheUnauthHTML:  true,
		CacheUnauthJSON:  true,
		DefaultUnauthTTL: 60 * time.Second,
	})
	c := New(Config{PolicyStore: ps})
	defer c.Close()
	checker := &mockCacheChecker{}

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept := r.Header.Get("Accept")
		w.Header().Set("Vary", "Accept")
		switch {
		case strings.Contains(accept, "activity+json") || strings.Contains(accept, "ld+json"):
			w.Header().Set("Content-Type", "application/activity+json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"Note","id":"ap"}`))
		case strings.Contains(accept, "text/html"):
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Note Page</body></html>`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"note":"plain-json"}`))
		}
	})

	handler := wrapWithPipeline(c, checker, origin)

	// HTML request
	reqHTML := httptest.NewRequest(http.MethodGet, "https://social.example.com/notes/123", nil)
	reqHTML.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	recHTML := httptest.NewRecorder()
	handler.ServeHTTP(recHTML, reqHTML)
	if got := recHTML.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("HTML 1st: want MISS, got %q", got)
	}

	// ActivityPub request on the exact same URL MUST NOT get cached HTML!
	reqAP := httptest.NewRequest(http.MethodGet, "https://social.example.com/notes/123", nil)
	reqAP.Header.Set("Accept", `application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams", text/html;q=0.1`)
	recAP := httptest.NewRecorder()
	handler.ServeHTTP(recAP, reqAP)
	if got := recAP.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("AP 1st: want MISS (not HTML hit), got %q", got)
	}
	if !strings.Contains(recAP.Body.String(), `"type":"Note"`) {
		t.Fatalf("AP 1st: unexpected body %q", recAP.Body.String())
	}

	// Plain JSON request on the exact same URL gets its own variant.
	reqJSON := httptest.NewRequest(http.MethodGet, "https://social.example.com/notes/123", nil)
	reqJSON.Header.Set("Accept", "application/json")
	recJSON := httptest.NewRecorder()
	handler.ServeHTTP(recJSON, reqJSON)
	if got := recJSON.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("JSON 1st: want MISS, got %q", got)
	}
	if !strings.Contains(recJSON.Body.String(), `"plain-json"`) {
		t.Fatalf("JSON 1st: unexpected body %q", recJSON.Body.String())
	}

	// Subsequent requests each HIT their own variant!
	for _, tc := range []struct {
		name   string
		accept string
		substr string
	}{
		{"HTML hit", "text/html,application/xhtml+xml,*/*;q=0.8", "<html>"},
		{"AP ld+json hit", `application/ld+json; profile="https://www.w3.org/ns/activitystreams"`, `"type":"Note"`},
		{"JSON hit", "application/json", `"plain-json"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://social.example.com/notes/123", nil)
			req.Header.Set("Accept", tc.accept)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if got := rec.Header().Get("X-Cache-Status"); got != statusHIT {
				t.Fatalf("want HIT, got %q", got)
			}
			if !strings.Contains(rec.Body.String(), tc.substr) {
				t.Fatalf("body %q missing %q", rec.Body.String(), tc.substr)
			}
		})
	}
}

func TestVaryHeaderHandling(t *testing.T) {
	tests := []struct {
		name       string
		varyValues []string
		wantFirst  string
		wantSecond string
	}{
		{"Vary star", []string{"*"}, statusBYPASS, statusBYPASS},
		{"Vary Cookie", []string{"Cookie"}, statusBYPASS, statusBYPASS},
		{"Vary Accept-Encoding, Cookie", []string{"Accept-Encoding, Cookie"}, statusBYPASS, statusBYPASS},
		{"Vary multi-header Cookie", []string{"Accept-Encoding", "cookie"}, statusBYPASS, statusBYPASS},
		{"Vary Authorization", []string{"Authorization"}, statusBYPASS, statusBYPASS},
		{"Vary Accept-Encoding", []string{"Accept-Encoding"}, statusMISS, statusHIT},
		{"Vary Accept", []string{"Accept"}, statusMISS, statusHIT},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := New(DefaultConfig())
			defer c.Close()
			checker := &mockCacheChecker{}

			origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "image/png")
				w.Header().Set("Cache-Control", "public, max-age=300")
				for _, v := range tc.varyValues {
					w.Header().Add("Vary", v)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("pngdata"))
			})
			handler := wrapWithPipeline(c, checker, origin)

			rec1 := httptest.NewRecorder()
			handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "http://example.com/v.png", nil))
			if got := rec1.Header().Get("X-Cache-Status"); got != tc.wantFirst {
				t.Fatalf("1st: want %q, got %q", tc.wantFirst, got)
			}

			rec2 := httptest.NewRecorder()
			handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://example.com/v.png", nil))
			if got := rec2.Header().Get("X-Cache-Status"); got != tc.wantSecond {
				t.Fatalf("2nd: want %q, got %q", tc.wantSecond, got)
			}
		})
	}
}

func TestUnsupportedContentEncodingBypass(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("Content-Encoding", "br")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("brotli-bytes"))
	})
	handler := wrapWithPipeline(c, checker, origin)

	req := httptest.NewRequest(http.MethodGet, "http://example.com/br.css", nil)
	req.Header.Set("Accept-Encoding", "gzip, br")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if got := rec.Header().Get("X-Cache-Status"); got != statusBYPASS {
		t.Fatalf("want BYPASS for unsupported Content-Encoding br, got %q", got)
	}
}

// TestZeroBodyCaptureOnBypass verifies the streaming/memory hazard fix:
// non-cacheable responses (no-store, private, Set-Cookie, Vary: Cookie/*,
// non-200, SSE, Content-Length > MaxEntrySize, excluded paths) MUST NOT enable
// pipeline body capture, capturing 0 bytes into RAM.
func TestZeroBodyCaptureOnBypass(t *testing.T) {
	largeBody := bytes.Repeat([]byte("Z"), 8192)

	tests := []struct {
		name   string
		path   string
		cookie string
		origin http.Handler
	}{
		{
			name:   "no-store",
			path:   "/img.png",
			origin: makeOrigin(200, "image/png", "no-store", largeBody),
		},
		{
			name:   "private",
			path:   "/img.png",
			origin: makeOrigin(200, "image/png", "private, max-age=300", largeBody),
		},
		{
			name: "Set-Cookie",
			path: "/img.png",
			origin: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "image/png")
				w.Header().Set("Cache-Control", "public, max-age=300")
				w.Header().Set("Set-Cookie", "sid=123; HttpOnly")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(largeBody)
			}),
		},
		{
			name: "Vary Cookie",
			path: "/img.png",
			origin: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "image/png")
				w.Header().Set("Cache-Control", "public, max-age=300")
				w.Header().Set("Vary", "Cookie")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(largeBody)
			}),
		},
		{
			name:   "404 status",
			path:   "/missing.png",
			origin: makeOrigin(404, "image/png", "public, max-age=300", largeBody),
		},
		{
			name:   "SSE text/event-stream",
			path:   "/events",
			origin: makeOrigin(200, "text/event-stream; charset=utf-8", "public, max-age=300", []byte("data: hi\n\n")),
		},
		{
			name: "Content-Length exceeds MaxEntrySize",
			path: "/download.mp4",
			origin: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "video/mp4")
				w.Header().Set("Cache-Control", "public, max-age=300")
				w.Header().Set("Content-Length", strconv.Itoa(len(largeBody)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(largeBody)
			}),
		},
		{
			name:   "policy-configured /_matrix/ path",
			path:   "/_matrix/client/v3/sync",
			origin: makeOrigin(200, "application/json", "public, max-age=300", largeBody),
		},
		{
			name:   "default excluded /auth/ path",
			path:   "/auth/login",
			origin: makeOrigin(200, "text/html", "public, max-age=300", largeBody),
		},
		{
			name:   "default excluded /login path",
			path:   "/login",
			origin: makeOrigin(200, "text/html", "public, max-age=300", largeBody),
		},
		{
			name:   "policy-configured /custom-auth/ path",
			path:   "/custom-auth/session",
			origin: makeOrigin(200, "text/html", "public, max-age=300", largeBody),
		},
		{
			name:   "default excluded /oauth/ path",
			path:   "/oauth/token",
			origin: makeOrigin(200, "application/json", "public, max-age=300", largeBody),
		},
		{
			name:   "default excluded /.edge/ path",
			path:   "/.edge/login",
			origin: makeOrigin(200, "application/json", "public, max-age=300", largeBody),
		},
		{
			name:   "Halo default __Host-halo cookie bypass",
			path:   "/dashboard",
			cookie: "__Host-halo=v2session",
			origin: makeOrigin(200, "text/html", "public, max-age=300", largeBody),
		},
		{
			name:   "Halo onion/SSO halo_session cookie bypass",
			path:   "/dashboard",
			cookie: "halo_session=v2session",
			origin: makeOrigin(200, "text/html", "public, max-age=300", largeBody),
		},
		{
			name:   "Halo flaron_halo cookie bypass",
			path:   "/dashboard",
			cookie: "flaron_halo=v2session",
			origin: makeOrigin(200, "text/html", "public, max-age=300", largeBody),
		},
		{
			name:   "traversal //auth/login bypass",
			path:   "//auth/login",
			origin: makeOrigin(200, "text/html", "public, max-age=300", largeBody),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ps := NewPolicyStore()
			ps.Set("example.com", &Policy{
				CacheUnauthHTML:    true,
				CacheUnauthJSON:    true,
				DefaultUnauthTTL:   60 * time.Second,
				BypassPathPrefixes: []string{"/_matrix/", "/custom-auth/"},
			})
			c := New(Config{
				MaxEntrySize: 1024,
				MaxTotalSize: 1 << 20,
				PolicyStore:  ps,
			})
			defer c.Close()
			checker := &mockCacheChecker{}

			var capturedLen int
			observerStage := pipeline.Stage{
				Name: "observer",
				Wrap: func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						state := pipeline.FromContext(r.Context())
						_ = state.RegisterHook(pipeline.Hook{
							Name:     "check_no_capture",
							Owner:    "test",
							Phase:    pipeline.PhaseResponseDone,
							Priority: 90,
							Fn: func(snap *pipeline.ResponseSnapshot) error {
								b, _ := snap.Body()
								capturedLen = len(b)
								return nil
							},
						})
						next.ServeHTTP(w, r)
					})
				},
			}

			handler := pipeline.New([]pipeline.Stage{
				observerStage,
				{
					Name: "cache",
					Wrap: func(next http.Handler) http.Handler {
						return c.Middleware(checker, next)
					},
				},
			}, pipeline.WithLogger(quietLogger())).Handler(tc.origin)

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "http://example.com"+tc.path, nil)
			if tc.cookie != "" {
				req.Header.Set("Cookie", tc.cookie)
			}
			handler.ServeHTTP(rec, req)

			if got := rec.Header().Get("X-Cache-Status"); got != statusBYPASS {
				t.Fatalf("want X-Cache-Status BYPASS, got %q", got)
			}
			if capturedLen != 0 {
				t.Fatalf("expected 0 captured bytes on BYPASS, got %d", capturedLen)
			}
			if rec.Body.Len() == 0 {
				t.Fatal("client should still receive full streamed body")
			}
			if c.Len() != 0 {
				t.Fatalf("expected 0 cached entries, got %d", c.Len())
			}
		})
	}
}

// TestAuthBypassSafetyInvariants validates all strict auth safety invariants
// for dynamic HTML and JSON caching.
func TestAuthBypassSafetyInvariants(t *testing.T) {
	ps := NewPolicyStore()
	ps.Set("social.example.com", &Policy{
		CacheUnauthHTML:  true,
		CacheUnauthJSON:  true,
		DefaultUnauthTTL: 60 * time.Second,
		AuthCookieNames:  []string{"custom_sid"},
	})

	var authHeaderFlag atomic.Bool
	c := New(Config{
		PolicyStore: ps,
		AuthChecker: func(r *http.Request) bool {
			return authHeaderFlag.Load() && r.Header.Get("X-Test-Authed") == "1"
		},
	})
	defer c.Close()
	checker := &mockCacheChecker{}

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feed":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Test-Authed") == "1" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>PRIVATE USER FEED</html>"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>PUBLIC ANON FEED</html>"))
		case "/api/v1/timeline":
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Test-Authed") == "1" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"user":"secret"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"public":true}`))
		case "/app.css":
			w.Header().Set("Content-Type", "text/css")
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("body{color:blue}"))
		}
	})

	handler := wrapWithPipeline(c, checker, origin)

	// 1. Prime unauth cache for HTML, JSON, and static CSS.
	for _, path := range []string{"/feed", "/api/v1/timeline", "/app.css"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://social.example.com"+path, nil))
		if got := rec.Header().Get("X-Cache-Status"); got != statusMISS {
			t.Fatalf("prime %s: want MISS, got %q", path, got)
		}
	}

	// 2. Unauth user carrying non-auth cookie (PoW clearance / theme) STILL gets HIT!
	reqClearance := httptest.NewRequest(http.MethodGet, "https://social.example.com/feed", nil)
	reqClearance.AddCookie(&http.Cookie{Name: "__Host-flaron-clearance", Value: "valid-pow"})
	reqClearance.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	recClearance := httptest.NewRecorder()
	handler.ServeHTTP(recClearance, reqClearance)
	if got := recClearance.Header().Get("X-Cache-Status"); got != statusHIT {
		t.Fatalf("non-auth clearance cookie: want HIT, got %q", got)
	}
	if !strings.Contains(recClearance.Body.String(), "PUBLIC ANON FEED") {
		t.Fatalf("unexpected body %q", recClearance.Body.String())
	}

	// 3. Every authenticated variant MUST bypass cached HTML & JSON and get private content!
	authVariants := []struct {
		name  string
		setup func(r *http.Request)
	}{
		{"Authorization Bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer tok123") }},
		{"Cookie jwt", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "jwt", Value: "a.b.c"}) }},
		{"Cookie remember_token", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "remember_token", Value: "rem"}) }},
		{"Cookie session", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "session", Value: "sid"}) }},
		{"Cookie __Host-flaron-auth", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__Host-flaron-auth", Value: "signed"}) }},
		{"Policy AuthCookieNames custom_sid", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "custom_sid", Value: "c1"}) }},
		{"AuthChecker callback", func(r *http.Request) {
			authHeaderFlag.Store(true)
			r.Header.Set("X-Test-Authed", "1")
		}},
	}

	for _, av := range authVariants {
		for _, path := range []string{"/feed", "/api/v1/timeline"} {
			t.Run(av.name+" "+path, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "https://social.example.com"+path, nil)
				av.setup(req)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if got := rec.Header().Get("X-Cache-Status"); got != statusBYPASS {
					t.Fatalf("want BYPASS, got %q", got)
				}
				if strings.Contains(rec.Body.String(), "PUBLIC ANON") || strings.Contains(rec.Body.String(), `"public":true`) {
					t.Fatalf("authenticated request leaked cached public content: %q", rec.Body.String())
				}
			})
		}
	}

	// 4. Cold miss by authenticated user MUST NOT poison cache with private content!
	c.PurgeAll()
	reqColdAuth := httptest.NewRequest(http.MethodGet, "https://social.example.com/feed", nil)
	reqColdAuth.AddCookie(&http.Cookie{Name: "session", Value: "alice"})
	recColdAuth := httptest.NewRecorder()
	handler.ServeHTTP(recColdAuth, reqColdAuth)
	if got := recColdAuth.Header().Get("X-Cache-Status"); got != statusBYPASS {
		t.Fatalf("cold auth miss: want BYPASS, got %q", got)
	}
	if !strings.Contains(recColdAuth.Body.String(), "PRIVATE USER FEED") {
		t.Fatalf("cold auth miss: got %q", recColdAuth.Body.String())
	}

	// Next anonymous user must NOT receive Alice's private feed!
	recAnon := httptest.NewRecorder()
	handler.ServeHTTP(recAnon, httptest.NewRequest(http.MethodGet, "https://social.example.com/feed", nil))
	if got := recAnon.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("anon after auth: want MISS, got %q", got)
	}
	if !strings.Contains(recAnon.Body.String(), "PUBLIC ANON FEED") {
		t.Fatalf("anon after auth leaked private content: %q", recAnon.Body.String())
	}

	// 5. Logged-in user with session cookie STILL gets HIT on public static CSS!
	recCSSPrime := httptest.NewRecorder()
	handler.ServeHTTP(recCSSPrime, httptest.NewRequest(http.MethodGet, "https://social.example.com/app.css", nil))
	reqCSSAuth := httptest.NewRequest(http.MethodGet, "https://social.example.com/app.css", nil)
	reqCSSAuth.AddCookie(&http.Cookie{Name: "session", Value: "alice"})
	recCSSAuth := httptest.NewRecorder()
	handler.ServeHTTP(recCSSAuth, reqCSSAuth)
	if got := recCSSAuth.Header().Get("X-Cache-Status"); got != statusHIT {
		t.Fatalf("auth user static CSS: want HIT, got %q", got)
	}
}

func TestSMaxAgeAndPathRuleOverrides(t *testing.T) {
	ps := NewPolicyStore()
	ps.Set("forum.example.com", &Policy{
		CacheUnauthHTML:  true,
		CacheUnauthJSON:  true,
		DefaultUnauthTTL: 30 * time.Second,
		PathRules: []PathRule{
			{PathPrefix: "/api/v1/", TTL: 60 * time.Second},
			{PathPrefix: "/api/v1/hot", TTL: 5 * time.Second},
			{PathPrefix: "/api/v1/private", Bypass: true},
		},
	})

	c := New(Config{PolicyStore: ps})
	defer c.Close()
	clk := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	c.setClock(clk.Now)
	checker := &mockCacheChecker{}

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/smaxage":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Cache-Control", "public, max-age=5, s-maxage=120")
			w.Header().Set("Age", "10")
		case "/smaxage-zero":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Cache-Control", "public, max-age=300, s-maxage=0")
		default:
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	handler := wrapWithPipeline(c, checker, origin)

	// s-maxage=120 overrides max-age=5, and Age adds origin Age (10).
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://forum.example.com/smaxage", nil))
	if got := rec.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("smaxage 1st: want MISS, got %q", got)
	}

	clk.Advance(30 * time.Second)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://forum.example.com/smaxage", nil))
	if got := rec.Header().Get("X-Cache-Status"); got != statusHIT {
		t.Fatalf("smaxage +30s: want HIT, got %q", got)
	}
	if got := rec.Header().Get("Age"); got != "40" {
		t.Fatalf("smaxage +30s: want Age 40 (origin 10 + elapsed 30), got %q", got)
	}

	// s-maxage=0 forbids shared caching.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://forum.example.com/smaxage-zero", nil))
	if got := rec.Header().Get("X-Cache-Status"); got != statusBYPASS {
		t.Fatalf("smaxage=0: want BYPASS, got %q", got)
	}

	// PathRule longest prefix: /api/v1/hot (5s) vs /api/v1/feed (60s) vs /api/v1/private (Bypass).
	for _, p := range []string{"/api/v1/hot", "/api/v1/feed"} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://forum.example.com"+p, nil))
		if got := rec.Header().Get("X-Cache-Status"); got != statusMISS {
			t.Fatalf("%s 1st: want MISS, got %q", p, got)
		}
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://forum.example.com/api/v1/private/me", nil))
	if got := rec.Header().Get("X-Cache-Status"); got != statusBYPASS {
		t.Fatalf("bypass path rule: want BYPASS, got %q", got)
	}

	clk.Advance(10 * time.Second)
	recHot := httptest.NewRecorder()
	handler.ServeHTTP(recHot, httptest.NewRequest(http.MethodGet, "https://forum.example.com/api/v1/hot", nil))
	if got := recHot.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("/api/v1/hot after 10s: want MISS (5s TTL), got %q", got)
	}
	recFeed := httptest.NewRecorder()
	handler.ServeHTTP(recFeed, httptest.NewRequest(http.MethodGet, "https://forum.example.com/api/v1/feed", nil))
	if got := recFeed.Header().Get("X-Cache-Status"); got != statusHIT {
		t.Fatalf("/api/v1/feed after 10s: want HIT (60s TTL), got %q", got)
	}
}

func TestStaleWhileRevalidateBackgroundRefresh(t *testing.T) {
	ps := NewPolicyStore()
	ps.Set("example.com", &Policy{
		CacheUnauthHTML:      true,
		DefaultUnauthTTL:     10 * time.Second,
		StaleWhileRevalidate: 30 * time.Second,
	})
	c := New(Config{PolicyStore: ps})
	defer c.Close()

	clk := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	c.setClock(clk.Now)
	checker := &mockCacheChecker{}

	var version atomic.Int32
	version.Store(1)
	var originCalls atomic.Int32
	revalGate := make(chan struct{})
	revalStarted := make(chan struct{}, 1)

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := originCalls.Add(1)
		if n == 2 {
			select {
			case revalStarted <- struct{}{}:
			default:
			}
			<-revalGate
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "v%d", version.Load())
	})

	handler := wrapWithPipeline(c, checker, origin)

	// 1. Prime cache with v1.
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "https://example.com/home", nil))
	if got := rec1.Header().Get("X-Cache-Status"); got != statusMISS || rec1.Body.String() != "v1" {
		t.Fatalf("prime: status=%q body=%q", rec1.Header().Get("X-Cache-Status"), rec1.Body.String())
	}

	// 2. Advance past TTL (10s) into SWR window (+15s) and bump origin to v2.
	clk.Advance(15 * time.Second)
	version.Store(2)

	// Fire 10 concurrent requests during SWR window -> all get STALE v1, only 1 bg refresh!
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/home", nil))
			if got := rec.Header().Get("X-Cache-Status"); got != statusSTALE {
				t.Errorf("swr request: want STALE, got %q", got)
			}
			if got := rec.Body.String(); got != "v1" {
				t.Errorf("swr request: want stale body v1, got %q", got)
			}
			if got := rec.Header().Get("Age"); got != "15" {
				t.Errorf("swr request: want Age 15, got %q", got)
			}
		}()
	}
	wg.Wait()

	<-revalStarted
	close(revalGate)
	c.WaitRevalidations()

	if got := originCalls.Load(); got != 2 {
		t.Fatalf("want exactly 2 origin calls (1 prime + 1 deduped bg refresh), got %d", got)
	}

	// 3. Subsequent request receives refreshed v2 as HIT with Age 0!
	recFresh := httptest.NewRecorder()
	handler.ServeHTTP(recFresh, httptest.NewRequest(http.MethodGet, "https://example.com/home", nil))
	if got := recFresh.Header().Get("X-Cache-Status"); got != statusHIT {
		t.Fatalf("post-swr: want HIT, got %q", got)
	}
	if got := recFresh.Body.String(); got != "v2" {
		t.Fatalf("post-swr: want body v2, got %q", got)
	}
	if got := recFresh.Header().Get("Age"); got != "0" {
		t.Fatalf("post-swr: want Age 0, got %q", got)
	}

	// 4. Advance past TTL + SWR (+45s) -> hard MISS, synchronous v3.
	clk.Advance(45 * time.Second)
	version.Store(3)
	recExpired := httptest.NewRecorder()
	handler.ServeHTTP(recExpired, httptest.NewRequest(http.MethodGet, "https://example.com/home", nil))
	if got := recExpired.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("past swr window: want MISS, got %q", got)
	}
	if got := recExpired.Body.String(); got != "v3" {
		t.Fatalf("past swr window: want v3, got %q", got)
	}
}

func TestStaleWhileRevalidateEvictsOnNoStoreAndKeepsOn500(t *testing.T) {
	ps := NewPolicyStore()
	ps.Set("example.com", &Policy{
		CacheUnauthHTML:      true,
		DefaultUnauthTTL:     10 * time.Second,
		StaleWhileRevalidate: 30 * time.Second,
	})
	c := New(Config{PolicyStore: ps})
	defer c.Close()

	clk := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	c.setClock(clk.Now)
	checker := &mockCacheChecker{}

	var mode atomic.Int32 // 0 = ok, 1 = 500, 2 = no-store
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("err"))
		case 2:
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("now-private"))
		default:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("cached-v1"))
		}
	})
	handler := wrapWithPipeline(c, checker, origin)

	// Prime cache.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/doc", nil))
	if rec.Header().Get("X-Cache-Status") != statusMISS {
		t.Fatalf("prime failed: %q", rec.Header().Get("X-Cache-Status"))
	}

	// SWR with 500 -> stale entry preserved.
	clk.Advance(15 * time.Second)
	mode.Store(1)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/doc", nil))
	if rec.Header().Get("X-Cache-Status") != statusSTALE {
		t.Fatalf("want STALE, got %q", rec.Header().Get("X-Cache-Status"))
	}
	c.WaitRevalidations()

	// Entry still exists for SWR -> now origin returns no-store, which MUST evict it.
	mode.Store(2)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/doc", nil))
	if rec.Header().Get("X-Cache-Status") != statusSTALE {
		t.Fatalf("want STALE before eviction, got %q", rec.Header().Get("X-Cache-Status"))
	}
	c.WaitRevalidations()

	// Next request sees eviction and gets BYPASS with new no-store response.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/doc", nil))
	if got := rec.Header().Get("X-Cache-Status"); got != statusBYPASS {
		t.Fatalf("after no-store eviction: want BYPASS, got %q", got)
	}
	if rec.Body.String() != "now-private" {
		t.Fatalf("want now-private, got %q", rec.Body.String())
	}
}

func TestSingleflightMissCoalescing(t *testing.T) {
	ps := NewPolicyStore()
	ps.Set("example.com", &Policy{
		CacheUnauthHTML:  true,
		DefaultUnauthTTL: 60 * time.Second,
	})
	c := New(Config{PolicyStore: ps})
	defer c.Close()
	checker := &mockCacheChecker{}

	var originCalls atomic.Int32
	inOrigin := make(chan struct{})
	releaseOrigin := make(chan struct{})

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if originCalls.Add(1) == 1 {
			close(inOrigin)
			<-releaseOrigin
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>coalesced</html>"))
	})

	handler := wrapWithPipeline(c, checker, origin)

	const concurrency = 24
	var (
		wg       sync.WaitGroup
		misses   atomic.Int32
		hits     atomic.Int32
		mismatch atomic.Int32
	)

	// Start leader first so we deterministically hold it inside origin.
	wg.Add(1)
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/hot", nil))
		switch rec.Header().Get("X-Cache-Status") {
		case statusMISS:
			misses.Add(1)
		case statusHIT:
			hits.Add(1)
		}
		if rec.Body.String() != "<html>coalesced</html>" {
			mismatch.Add(1)
		}
	}()

	<-inOrigin

	// Launch followers while leader is in flight.
	followersReady := make(chan struct{}, concurrency-1)
	for i := 0; i < concurrency-1; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			followersReady <- struct{}{}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/hot", nil))
			switch rec.Header().Get("X-Cache-Status") {
			case statusMISS:
				misses.Add(1)
			case statusHIT:
				hits.Add(1)
			}
			if rec.Body.String() != "<html>coalesced</html>" {
				mismatch.Add(1)
			}
		}()
	}
	for i := 0; i < concurrency-1; i++ {
		<-followersReady
	}
	time.Sleep(25 * time.Millisecond)
	close(releaseOrigin)
	wg.Wait()

	if got := originCalls.Load(); got != 1 {
		t.Fatalf("singleflight coalescing failed: want 1 origin call, got %d", got)
	}
	if misses.Load() != 1 || hits.Load() != concurrency-1 {
		t.Fatalf("want 1 MISS and %d HITs, got %d MISS / %d HIT", concurrency-1, misses.Load(), hits.Load())
	}
	if mismatch.Load() != 0 {
		t.Fatalf("body mismatch on %d responses", mismatch.Load())
	}
}

// TestSingleflightReleasesFollowersOnUncacheableStream ensures a long-lived
// non-cacheable stream (SSE / no-store) releases waiting singleflight peers
// immediately at response header time rather than blocking them until stream end.
func TestSingleflightReleasesFollowersOnUncacheableStream(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}

	leaderInOrigin := make(chan struct{})
	sendLeaderHeaders := make(chan struct{})
	finishLeaderBody := make(chan struct{})
	var calls atomic.Int32

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			close(leaderInOrigin)
			<-sendLeaderHeaders
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: 1\n\n"))
			<-finishLeaderBody
			_, _ = w.Write([]byte("data: 2\n\n"))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: follower\n\n"))
	})

	handler := wrapWithPipeline(c, checker, origin)

	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/stream", nil))
	}()

	<-leaderInOrigin

	followerDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/stream", nil))
		followerDone <- rec
	}()

	time.Sleep(15 * time.Millisecond)
	close(sendLeaderHeaders)

	// Follower MUST finish while leader's body stream is STILL open!
	select {
	case rec := <-followerDone:
		if got := rec.Header().Get("X-Cache-Status"); got != statusBYPASS {
			t.Fatalf("follower: want BYPASS, got %q", got)
		}
		if rec.Body.String() != "data: follower\n\n" {
			t.Fatalf("follower: unexpected body %q", rec.Body.String())
		}
	case <-time.After(2 * time.Second):
		close(finishLeaderBody)
		t.Fatal("follower blocked waiting for leader's uncacheable stream body to finish")
	}

	close(finishLeaderBody)
	<-leaderDone
}

func TestSingleflightAuthNeverCoalescesWithUnauth(t *testing.T) {
	ps := NewPolicyStore()
	ps.Set("example.com", &Policy{
		CacheUnauthHTML:  true,
		DefaultUnauthTTL: 60 * time.Second,
	})
	c := New(Config{PolicyStore: ps})
	defer c.Close()
	checker := &mockCacheChecker{}

	unauthInOrigin := make(chan struct{})
	releaseUnauth := make(chan struct{})

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if _, err := r.Cookie("session"); err == nil {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("auth-response"))
			return
		}
		close(unauthInOrigin)
		<-releaseUnauth
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("unauth-response"))
	})

	handler := wrapWithPipeline(c, checker, origin)

	unauthDone := make(chan struct{})
	go func() {
		defer close(unauthDone)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/page", nil))
	}()

	<-unauthInOrigin

	// Authenticated request arrives while unauth leader is blocked -> must NOT wait or coalesce!
	reqAuth := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	reqAuth.AddCookie(&http.Cookie{Name: "session", Value: "user1"})
	recAuth := httptest.NewRecorder()

	authDone := make(chan struct{})
	go func() {
		defer close(authDone)
		handler.ServeHTTP(recAuth, reqAuth)
	}()

	select {
	case <-authDone:
		if got := recAuth.Header().Get("X-Cache-Status"); got != statusBYPASS {
			t.Fatalf("auth request: want BYPASS, got %q", got)
		}
		if recAuth.Body.String() != "auth-response" {
			t.Fatalf("auth request: want auth-response, got %q", recAuth.Body.String())
		}
	case <-time.After(2 * time.Second):
		close(releaseUnauth)
		t.Fatal("authenticated request blocked on unauthenticated singleflight")
	}

	close(releaseUnauth)
	<-unauthDone
}

func TestSingleflightFollowerContextCancel(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}

	leaderInOrigin := make(chan struct{})
	releaseLeader := make(chan struct{})
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(leaderInOrigin)
		<-releaseLeader
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("img"))
	})
	handler := wrapWithPipeline(c, checker, origin)

	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/slow.png", nil))
	}()
	<-leaderInOrigin

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "https://example.com/slow.png", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	followerDone := make(chan struct{})
	go func() {
		defer close(followerDone)
		handler.ServeHTTP(rec, req)
	}()

	time.Sleep(15 * time.Millisecond)
	cancel()

	select {
	case <-followerDone:
		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("want 504 on canceled follower, got %d", rec.Code)
		}
	case <-time.After(2 * time.Second):
		close(releaseLeader)
		t.Fatal("canceled follower did not unblock")
	}

	close(releaseLeader)
	<-leaderDone
}

func TestPolicyStoreConcurrentAccessAndMemoryEvictionStress(t *testing.T) {
	ps := NewPolicyStore()
	ps.Set("example.com", &Policy{
		CacheUnauthHTML:  true,
		CacheUnauthJSON:  true,
		DefaultUnauthTTL: 30 * time.Second,
	})

	const maxTotal = 4096
	c := New(Config{
		MaxEntrySize: 1024,
		MaxTotalSize: maxTotal,
		PolicyStore:  ps,
	})
	defer c.Close()
	checker := &mockCacheChecker{}

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), 512))
	})
	handler := wrapWithPipeline(c, checker, origin)

	var wg sync.WaitGroup
	// Concurrent policy writer
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			prefixes := []string{"/admin/"}
			ps.Sync("example.com", &Policy{
				CacheUnauthHTML:    true,
				CacheUnauthJSON:    true,
				DefaultUnauthTTL:   30 * time.Second,
				BypassPathPrefixes: prefixes,
			})
			prefixes[0] = "/mutated/" // must not race with store readers
		}
	}()

	// Concurrent request workers across many keys to force LRU evictions
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				url := fmt.Sprintf("https://example.com/item/%d", (id*7+i)%25)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, url, nil))
				if rec.Code != http.StatusOK {
					t.Errorf("unexpected status %d", rec.Code)
				}
			}
		}(g)
	}

	// Concurrent host purge
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			c.Purge("example.com")
			time.Sleep(time.Millisecond)
		}
	}()

	wg.Wait()

	if sz := c.CurrentSize(); sz > maxTotal {
		t.Fatalf("CurrentSize %d exceeded MaxTotalSize %d", sz, maxTotal)
	}
}

// TestCache_MissPath_UsesHookNotResponseCapture is QA matrix test T1.27.
//
// It pins three properties of the P2 cache retrofit so a future regression
// cannot quietly reintroduce the legacy responseCapture path:
//
//  1. The cache writeback is driven by a PhaseResponseDone hook, not by
//     wrapping the ResponseWriter in a custom capture type.
//  2. The body the hook stores in the LRU is byte-identical to what the
//     generator wrote.
//  3. A second user-registered PhaseResponseDone hook at a higher priority
//     observes the same drain pass and runs after the cache hook in the
//     priority-low-first ordering required by the pipeline contract.
//
// The structural assertion at the end is the load-bearing one: if anyone
// reintroduces a responseCapture struct in the cache package the test fails
// even when behavior coincidentally still works.
func TestCache_MissPath_UsesHookNotResponseCapture(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()
	checker := &mockCacheChecker{}
	body := bytes.Repeat([]byte("X"), 2048)

	var (
		hookFired int32
		seenBody  []byte
		seenStat  int
	)

	probeStage := pipeline.Stage{
		Name: "probe_hook",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				if state == nil {
					t.Errorf("probe stage: pipeline state missing from context")
					next.ServeHTTP(w, r)
					return
				}
				err := state.RegisterHook(pipeline.Hook{
					Name:     "test_observer",
					Owner:    "test",
					Phase:    pipeline.PhaseResponseDone,
					Priority: 85,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						atomic.StoreInt32(&hookFired, 1)
						b, _ := snap.Body()
						captured := make([]byte, len(b))
						copy(captured, b)
						seenBody = captured
						seenStat = snap.Status()
						return nil
					},
				})
				if err != nil {
					t.Errorf("probe stage: register hook: %v", err)
				}
				next.ServeHTTP(w, r)
			})
		},
	}

	stages := []pipeline.Stage{
		probeStage,
		{
			Name: "cache",
			Wrap: func(next http.Handler) http.Handler {
				return c.Middleware(checker, next)
			},
		},
	}
	handler := pipeline.New(stages, pipeline.WithLogger(quietLogger())).
		Handler(makeOrigin(http.StatusOK, "image/png", "public, max-age=300", body))

	req := httptest.NewRequest(http.MethodGet, "http://example.com/asset.png", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Cache-Status"); got != statusMISS {
		t.Fatalf("want X-Cache-Status %q, got %q", statusMISS, got)
	}
	if !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatal("client body did not match generator body")
	}

	if atomic.LoadInt32(&hookFired) != 1 {
		t.Fatal("user-registered done-phase hook never fired")
	}
	if seenStat != http.StatusOK {
		t.Fatalf("user hook saw status %d, want 200", seenStat)
	}
	if !bytes.Equal(seenBody, body) {
		t.Fatal("user hook body snapshot did not match generator body")
	}

	stored, ok := c.get(buildCacheKey("example.com", "/asset.png", encIdentity, acceptOther))
	if !ok {
		t.Fatal("cache hook did not commit entry to LRU")
	}
	if !bytes.Equal(stored.body, body) {
		t.Fatal("LRU entry body did not match generator body")
	}
	if stored.status != http.StatusOK {
		t.Fatalf("LRU entry status = %d, want 200", stored.status)
	}

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://example.com/asset.png", nil))
	if got := rec2.Header().Get("X-Cache-Status"); got != statusHIT {
		t.Fatalf("second request: want HIT, got %q", got)
	}
	if !bytes.Equal(rec2.Body.Bytes(), body) {
		t.Fatal("HIT body did not match stored body")
	}

	// Structural guarantee: the legacy responseCapture type must not exist
	// in the cache package. If anyone reintroduces it (even alongside the
	// hook), this assertion fails and forces a code review of the regression.
	pkgDir := "."
	matches, err := scanForSymbol(pkgDir, "responseCapture", "_test.go")
	if err != nil {
		t.Fatalf("scan cache package: %v", err)
	}
	if len(matches) > 0 {
		t.Fatalf("responseCapture must not appear in cache package sources, found in: %v", matches)
	}
}

// scanForSymbol returns the list of .go files under dir that contain needle,
// excluding any file whose basename ends in skipSuffix. Used by structural
// assertions that pin removed code paths.
func scanForSymbol(dir, needle, skipSuffix string) ([]string, error) {
	var found []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		if skipSuffix != "" && strings.HasSuffix(path, skipSuffix) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(needle)) {
			found = append(found, path)
		}
		return nil
	})
	return found, err
}

func TestSingleflight_CanceledLeaderNeverWedgesKey(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "font/woff")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write([]byte("font-bytes"))
	})
	h := wrapWithPipeline(c, &mockCacheChecker{}, origin)

	// Hammer the exact same cache key with 500 iterations of pre-canceled and
	// racing-cancel contexts; the singleflight entry must NEVER become wedged.
	for i := 0; i < 500; i++ {
		c.PurgeAll()

		// 1. Pre-canceled request (must fast-path without wedging singleflight).
		ctxPre, cancelPre := context.WithCancel(context.Background())
		cancelPre()
		reqPre := httptest.NewRequest(http.MethodGet, "https://example.com/static/font.woff", nil).WithContext(ctxPre)
		reqPre.Header.Set("Accept-Encoding", "gzip")
		h.ServeHTTP(httptest.NewRecorder(), reqPre)

		// 2. Concurrent immediate cancel racing with DoChan startup / select.
		ctxRace, cancelRace := context.WithCancel(context.Background())
		go cancelRace()
		reqRace := httptest.NewRequest(http.MethodGet, "https://example.com/static/font.woff", nil).WithContext(ctxRace)
		reqRace.Header.Set("Accept-Encoding", "gzip")
		h.ServeHTTP(httptest.NewRecorder(), reqRace)

		// 3. Subsequent live request MUST return 200 OK immediately (never 504).
		ctxOK, cancelOK := context.WithTimeout(context.Background(), 2*time.Second)
		reqOK := httptest.NewRequest(http.MethodGet, "https://example.com/static/font.woff", nil).WithContext(ctxOK)
		reqOK.Header.Set("Accept-Encoding", "gzip")
		recOK := httptest.NewRecorder()
		h.ServeHTTP(recOK, reqOK)
		cancelOK()

		if recOK.Code != http.StatusOK || recOK.Body.String() != "font-bytes" {
			t.Fatalf("iter %d: key wedged after canceled leader: code=%d status=%q body=%q",
				i, recOK.Code, recOK.Header().Get(headerCacheStatus), recOK.Body.String())
		}
	}
}

func TestSingleflight_MidFlightLeaderCancelReleasesAllWaiters(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()

	leaderInOrigin := make(chan struct{})
	releaseOrigin := make(chan struct{})
	var calls atomic.Int32
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(leaderInOrigin)
			select {
			case <-r.Context().Done():
				return
			case <-releaseOrigin:
			}
		}
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write([]byte("console.log('ok')"))
	})
	h := wrapWithPipeline(c, &mockCacheChecker{}, origin)

	leaderCtx, leaderCancel := context.WithCancel(context.Background())
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		req := httptest.NewRequest(http.MethodGet, "https://example.com/static/app.js", nil).WithContext(leaderCtx)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}()

	<-leaderInOrigin

	// Launch N concurrent live waiters that coalesce onto the leader's flight.
	const numWaiters = 8
	type waiterRes struct {
		idx  int
		code int
		body string
	}
	results := make(chan waiterRes, numWaiters)
	for i := 0; i < numWaiters; i++ {
		idx := i
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req := httptest.NewRequest(http.MethodGet, "https://example.com/static/app.js", nil).WithContext(ctx)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			results <- waiterRes{idx: idx, code: rec.Code, body: rec.Body.String()}
		}()
	}

	// Allow waiters to park on singleflight, then disconnect the leader mid-flight.
	time.Sleep(25 * time.Millisecond)
	leaderCancel()

	timeout := time.After(4 * time.Second)
	for i := 0; i < numWaiters; i++ {
		select {
		case res := <-results:
			if res.code != http.StatusOK || res.body != "console.log('ok')" {
				close(releaseOrigin)
				t.Fatalf("waiter %d failed after leader cancel: code=%d body=%q", res.idx, res.code, res.body)
			}
		case <-timeout:
			close(releaseOrigin)
			t.Fatalf("waiter hung after leader cancel (completed %d/%d)", i, numWaiters)
		}
	}

	close(releaseOrigin)
	<-leaderDone
}

func TestCache_SkipFuncBypassesRAMCache(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()

	var originCalls atomic.Int32
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls.Add(1)
		w.Header().Set("Content-Type", "image/webp")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("X-Comet-Status", "HIT")
		_, _ = w.Write([]byte("media-bytes"))
	})
	h := wrapWithPipeline(c, &mockCacheChecker{}, origin)

	c.SetSkipFunc(func(r *http.Request) bool {
		return strings.HasPrefix(r.URL.Path, "/media/")
	})

	// Matching request skips RAM cache completely (no RAM store, no X-Cache-Status overwrite).
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/media/pic.webp", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "media-bytes" {
			t.Fatalf("iter %d: unexpected response code=%d body=%q", i, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get(headerCacheStatus); got != "" {
			t.Fatalf("iter %d: expected empty X-Cache-Status when skipped, got %q", i, got)
		}
		if got := rec.Header().Get("X-Comet-Status"); got != "HIT" {
			t.Fatalf("iter %d: expected X-Comet-Status=HIT, got %q", i, got)
		}
	}
	if originCalls.Load() != 2 {
		t.Fatalf("expected 2 origin calls for skipped route, got %d", originCalls.Load())
	}

	// Non-matching request still caches normally in RAM.
	recMiss := httptest.NewRecorder()
	h.ServeHTTP(recMiss, httptest.NewRequest(http.MethodGet, "https://example.com/static/a.webp", nil))
	recHit := httptest.NewRecorder()
	h.ServeHTTP(recHit, httptest.NewRequest(http.MethodGet, "https://example.com/static/a.webp", nil))
	if recMiss.Header().Get(headerCacheStatus) != statusMISS || recHit.Header().Get(headerCacheStatus) != statusHIT {
		t.Fatalf("non-skipped route should cache normally: miss=%q hit=%q",
			recMiss.Header().Get(headerCacheStatus), recHit.Header().Get(headerCacheStatus))
	}
}

func TestCache_PurgeMatchingSelectivelyEvictsExcludedHosts(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write([]byte("body{}"))
	})
	h := wrapWithPipeline(c, &mockCacheChecker{}, origin)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://excluded.example.test/a.css", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://kept.example.test/a.css", nil))

	removed := c.PurgeMatching(func(host string) bool { return host == "excluded.example.test" })
	if removed != 1 {
		t.Fatalf("PurgeMatching removed = %d, want 1", removed)
	}

	recEx := httptest.NewRecorder()
	h.ServeHTTP(recEx, httptest.NewRequest(http.MethodGet, "https://excluded.example.test/a.css", nil))
	recKept := httptest.NewRecorder()
	h.ServeHTTP(recKept, httptest.NewRequest(http.MethodGet, "https://kept.example.test/a.css", nil))
	if recEx.Header().Get(headerCacheStatus) != statusMISS || recKept.Header().Get(headerCacheStatus) != statusHIT {
		t.Fatalf("unexpected post-purge statuses: excluded=%q kept=%q",
			recEx.Header().Get(headerCacheStatus), recKept.Header().Get(headerCacheStatus))
	}
}
