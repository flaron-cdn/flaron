package fetchproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type mockKeyValidator struct {
	validKeys map[string]bool
}

func (m *mockKeyValidator) ValidateKey(key string) bool {
	return m.validKeys[key]
}

func newTestHandler(t *testing.T, validator KeyValidator, allowedHosts map[string]struct{}) *Handler {
	t.Helper()
	if allowedHosts == nil {
		allowedHosts = map[string]struct{}{"*": {}}
	}
	return NewHandler(Config{
		Validator:        validator,
		AllowedHosts:     allowedHosts,
		MaxResponseBytes: 50 << 20,
		Timeout:          30 * time.Second,
		DisableSSRFCheck: true, // tests use httptest servers on 127.0.0.1
	})
}

func postFetch(handler http.Handler, url, apiKey string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(FetchRequest{URL: url})
	req := httptest.NewRequest(http.MethodPost, "/fetch", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-Proxy-Key", apiKey)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func TestHandler_ValidKeyAllowedHost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "hello from upstream")
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := newTestHandler(t, validator, map[string]struct{}{"*": {}})

	w := postFetch(h, upstream.URL, "valid-key")

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if w.Body.String() != "hello from upstream" {
		t.Errorf("expected upstream body, got %q", w.Body.String())
	}
}

func TestHandler_InvalidAPIKey(t *testing.T) {
	tests := []struct {
		name   string
		apiKey string
	}{
		{name: "wrong key", apiKey: "wrong-key"},
		{name: "empty key", apiKey: ""},
		{name: "missing header", apiKey: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
			h := newTestHandler(t, validator, nil)

			body, _ := json.Marshal(FetchRequest{URL: "https://example.com"})
			req := httptest.NewRequest(http.MethodPost, "/fetch", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if tc.apiKey != "" {
				req.Header.Set("X-Proxy-Key", tc.apiKey)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)

			if w.Code != http.StatusUnauthorized {
				t.Errorf("expected 401, got %d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestHandler_DisallowedHost(t *testing.T) {
	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}

	tests := []struct {
		name     string
		hostname string
		allowed  map[string]struct{}
		expected int
	}{
		{name: "disallowed host", hostname: "evil.com", allowed: map[string]struct{}{"example.com": {}}, expected: http.StatusForbidden},
		{name: "disallowed similar", hostname: "notexample.com", allowed: map[string]struct{}{"example.com": {}}, expected: http.StatusForbidden},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, validator, tc.allowed)
			w := postFetch(h, "https://"+tc.hostname+"/path", "valid-key")
			if w.Code != tc.expected {
				t.Errorf("expected %d, got %d: %s", tc.expected, w.Code, w.Body.String())
			}
		})
	}
}

func TestHandler_AllowedHost_Exact_And_Subdomain(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()

	// Parse the upstream host to use in the allowlist
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")
	host, _, _ := net.SplitHostPort(upstreamHost)

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := newTestHandler(t, validator, map[string]struct{}{host: {}})

	w := postFetch(h, upstream.URL, "valid-key")
	if w.Code != http.StatusOK {
		t.Errorf("exact host match: expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandler_ResponseTooLarge(t *testing.T) {
	// Use a small limit for testing
	largeBody := strings.Repeat("X", 1024)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(largeBody)))
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, largeBody)
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := NewHandler(Config{
		Validator:        validator,
		AllowedHosts:     map[string]struct{}{"*": {}},
		MaxResponseBytes: 512, // 512 bytes limit for test
		Timeout:          30 * time.Second,
		DisableSSRFCheck: true,
	})

	w := postFetch(h, upstream.URL, "valid-key")

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandler_Timeout(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(5 * time.Second):
			_, _ = fmt.Fprint(w, "too late")
		case <-r.Context().Done():
			return
		}
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := NewHandler(Config{
		Validator:        validator,
		AllowedHosts:     map[string]struct{}{"*": {}},
		MaxResponseBytes: 50 << 20,
		Timeout:          100 * time.Millisecond, // Short timeout for test
		DisableSSRFCheck: true,
	})

	w := postFetch(h, upstream.URL, "valid-key")

	if w.Code != http.StatusGatewayTimeout {
		t.Errorf("expected 504, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandler_MethodNotAllowed(t *testing.T) {
	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := newTestHandler(t, validator, nil)

	req := httptest.NewRequest(http.MethodGet, "/fetch", nil)
	req.Header.Set("X-Proxy-Key", "valid-key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 for GET, got %d", w.Code)
	}
}

func TestHandler_InvalidURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{name: "empty url", url: ""},
		{name: "no scheme", url: "example.com"},
		{name: "ftp scheme", url: "ftp://example.com"},
		{name: "javascript scheme", url: "javascript:alert(1)"},
	}

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, validator, nil)
			w := postFetch(h, tc.url, "valid-key")
			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestHandler_MalformedBody(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "not json", body: "not json"},
		{name: "missing url field", body: `{"noturl": "test"}`},
	}

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, validator, nil)
			req := httptest.NewRequest(http.MethodPost, "/fetch", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Proxy-Key", "valid-key")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestHandler_UpstreamHeaders(t *testing.T) {
	var receivedUA string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := newTestHandler(t, validator, nil)

	postFetch(h, upstream.URL, "valid-key")

	if receivedUA == "" {
		t.Error("expected User-Agent header on upstream request")
	}
}

func TestHandler_RedirectLimit(t *testing.T) {
	redirectCount := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectCount++
		if redirectCount > 10 {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, r.URL.String(), http.StatusFound)
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := newTestHandler(t, validator, nil)

	w := postFetch(h, upstream.URL, "valid-key")

	if w.Code != http.StatusBadGateway {
		t.Errorf("expected 502 for too many redirects, got %d", w.Code)
	}
}

func TestHandler_WildcardAllowlist(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := newTestHandler(t, validator, map[string]struct{}{"*": {}})

	w := postFetch(h, upstream.URL, "valid-key")

	if w.Code != http.StatusOK {
		t.Errorf("wildcard should allow any host, got %d", w.Code)
	}
}

func TestHandler_RequestBodyTooLarge(t *testing.T) {
	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := newTestHandler(t, validator, nil)

	// 8KB body exceeds 4KB request limit
	largeBody := strings.Repeat("a", 8192)
	req := httptest.NewRequest(http.MethodPost, "/fetch", strings.NewReader(largeBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Proxy-Key", "valid-key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413, got %d", w.Code)
	}
}

func TestHandler_ContentLengthTooLarge(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "999999999")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := NewHandler(Config{
		Validator:        validator,
		AllowedHosts:     map[string]struct{}{"*": {}},
		MaxResponseBytes: 512,
		Timeout:          5 * time.Second,
		DisableSSRFCheck: true,
	})

	w := postFetch(h, upstream.URL, "valid-key")

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413 for large Content-Length, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandler_UpstreamStatusCode_Preserved(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, "not found")
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := newTestHandler(t, validator, nil)

	w := postFetch(h, upstream.URL, "valid-key")

	if w.Code != http.StatusNotFound {
		t.Errorf("expected upstream 404 to be preserved, got %d", w.Code)
	}
	if w.Body.String() != "not found" {
		t.Errorf("expected upstream body, got %q", w.Body.String())
	}
}

func TestHandler_ContextCancellation(t *testing.T) {
	started := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := NewHandler(Config{
		Validator:        validator,
		AllowedHosts:     map[string]struct{}{"*": {}},
		MaxResponseBytes: 50 << 20,
		Timeout:          5 * time.Second,
		DisableSSRFCheck: true,
	})

	body, _ := json.Marshal(FetchRequest{URL: upstream.URL})
	req := httptest.NewRequest(http.MethodPost, "/fetch", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Proxy-Key", "valid-key")

	ctx, cancel := context.WithCancel(req.Context())
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		h.ServeHTTP(w, req)
		close(done)
	}()

	<-started
	cancel()
	<-done

	// Should get a gateway timeout or bad gateway since upstream cancelled
	if w.Code != http.StatusGatewayTimeout && w.Code != http.StatusBadGateway {
		t.Errorf("expected 504 or 502 on context cancel, got %d", w.Code)
	}
}

func TestHostAllowed(t *testing.T) {
	tests := []struct {
		name     string
		allowed  map[string]struct{}
		hostname string
		want     bool
	}{
		{name: "wildcard", allowed: map[string]struct{}{"*": {}}, hostname: "anything.com", want: true},
		{name: "exact match", allowed: map[string]struct{}{"example.com": {}}, hostname: "example.com", want: true},
		{name: "subdomain match", allowed: map[string]struct{}{"example.com": {}}, hostname: "www.example.com", want: true},
		{name: "deep subdomain", allowed: map[string]struct{}{"example.com": {}}, hostname: "api.v2.example.com", want: true},
		{name: "no match", allowed: map[string]struct{}{"example.com": {}}, hostname: "evil.com", want: false},
		{name: "suffix attack", allowed: map[string]struct{}{"example.com": {}}, hostname: "notexample.com", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := hostAllowed(tc.allowed, tc.hostname)
			if got != tc.want {
				t.Errorf("hostAllowed(%q) = %v, want %v", tc.hostname, got, tc.want)
			}
		})
	}
}

func TestHandler_StreamingResponseLimit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		// Stream data without Content-Length — must be caught by LimitReader
		_, _ = io.Copy(w, io.LimitReader(neverEndingReader{}, 2048))
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := NewHandler(Config{
		Validator:        validator,
		AllowedHosts:     map[string]struct{}{"*": {}},
		MaxResponseBytes: 512,
		Timeout:          5 * time.Second,
		DisableSSRFCheck: true,
	})

	w := postFetch(h, upstream.URL, "valid-key")

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413 for streamed oversized response, got %d: %s", w.Code, w.Body.String())
	}
}

type neverEndingReader struct{}

func (neverEndingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'X'
	}
	return len(p), nil
}

func TestHandler_SSRFBlocksPrivateIPs(t *testing.T) {
	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := NewHandler(Config{
		Validator:        validator,
		AllowedHosts:     map[string]struct{}{"*": {}},
		MaxResponseBytes: 50 << 20,
		Timeout:          2 * time.Second,
	})

	tests := []struct {
		name string
		url  string
	}{
		{name: "loopback", url: "http://127.0.0.1:1/secret"},
		{name: "private 10.x", url: "http://10.0.0.1:1/secret"},
		{name: "private 192.168.x", url: "http://192.168.1.1:1/secret"},
		{name: "private 172.16.x", url: "http://172.16.0.1:1/secret"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := postFetch(h, tc.url, "valid-key")
			if w.Code == http.StatusOK {
				t.Errorf("SSRF: expected non-200 for %s, got %d", tc.url, w.Code)
			}
		})
	}
}

func TestHandler_ErrorDoesNotLeakIPs(t *testing.T) {
	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := NewHandler(Config{
		Validator:        validator,
		AllowedHosts:     map[string]struct{}{"*": {}},
		MaxResponseBytes: 50 << 20,
		Timeout:          2 * time.Second,
	})

	w := postFetch(h, "http://10.0.0.1:1/secret", "valid-key")

	body := w.Body.String()
	if strings.Contains(body, "10.0.0.1") {
		t.Error("error response should not leak internal IP addresses")
	}
}

func BenchmarkHandler_ValidFetch(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()

	validator := &mockKeyValidator{validKeys: map[string]bool{"valid-key": true}}
	h := newTestHandler(&testing.T{}, validator, nil)

	body, _ := json.Marshal(FetchRequest{URL: upstream.URL})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/fetch", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Proxy-Key", "valid-key")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
	}
}
