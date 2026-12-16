package proxy

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// withSecurityHeaders wraps a proxy handler in a pipeline that registers the
// SecurityHeadersHook static hook, mirroring the production wiring in main.go.
// Tests that need the security headers to be set must use this wrapper because
// the proxy itself no longer applies them via ModifyResponse: that responsibility
// moved to the pipeline as part of P2.
func withSecurityHeaders(inner http.Handler) http.Handler {
	chain := pipeline.New(
		[]pipeline.Stage{{
			Name: "proxy",
			Wrap: func(next http.Handler) http.Handler { return next },
		}},
		pipeline.WithStaticHook(SecurityHeadersHook()),
	)
	return chain.Handler(inner)
}

// --- Test helpers ---

type mockGeo struct {
	results map[string]*GeoResult
}

func (m *mockGeo) Lookup(ip net.IP) *GeoResult {
	if m.results == nil {
		return nil
	}
	return m.results[ip.String()]
}

type mockCertStore struct {
	certs map[string]*tls.Certificate
}

func (m *mockCertStore) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c, ok := m.certs[hello.ServerName]; ok {
		return c, nil
	}
	return nil, fmt.Errorf("no cert for %s", hello.ServerName)
}

type domainEntry struct {
	origin         string
	originAddr     string
	originPort     int32
	originTLS      bool
	websocket      bool
	maxBody        int64
	ipv6Pref       bool
	redirectTo     string
	redirectStatus int
	wildcard       bool
	extraPorts     []extraPort
}

type extraPort struct {
	port     int32
	protocol string
}

type mockDomainStore struct {
	domains map[string]domainEntry
	nodeID  string
}

func (s *mockDomainStore) LookupDomain(host string) (*DomainInfo, bool) {
	d, ok := s.domains[host]
	if !ok {
		return nil, false
	}
	info := &DomainInfo{
		Domain:         host,
		OriginAddr:     d.originAddr,
		OriginPort:     d.originPort,
		OriginTLS:      d.originTLS,
		Websocket:      d.websocket,
		MaxBodyBytes:   d.maxBody,
		IPv6Preferred:  d.ipv6Pref,
		RedirectTo:     d.redirectTo,
		RedirectStatus: d.redirectStatus,
		Wildcard:       d.wildcard,
		ExtraPorts:     make([]PortMapping, len(d.extraPorts)),
	}
	for i, ep := range d.extraPorts {
		info.ExtraPorts[i] = PortMapping{Port: ep.port, Protocol: ep.protocol}
	}
	return info, true
}

func newTestOrigin(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	return httptest.NewServer(handler)
}

func newTestServer(t *testing.T, store DomainStore, geo GeoResolver, nodeID string) *Server {
	t.Helper()
	srv, err := New(Config{
		Store:  store,
		Geo:    geo,
		NodeID: nodeID,
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	return srv
}

// --- Route tests ---

func TestRouteToCorrectOrigin(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "reached")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "origin response")
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://example.com/path", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	resp := rec.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "origin response" {
		t.Fatalf("expected 'origin response', got %q", string(body))
	}
}

func TestUnknownHostReturns421(t *testing.T) {
	store := &mockDomainStore{
		domains: map[string]domainEntry{},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://unknown.example.com/", nil)
	req.Host = "unknown.example.com"
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421, got %d", rec.Code)
	}
}

// --- Security headers ---

func TestSecurityHeadersPresent(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"secure.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")
	handler := withSecurityHeaders(srv.HTTPSHandler())

	req := httptest.NewRequest(http.MethodGet, "https://secure.example.com/", nil)
	req.Host = "secure.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	resp := rec.Result()
	defer resp.Body.Close()

	headers := map[string]string{
		"Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "SAMEORIGIN",
		"Referrer-Policy":           "strict-origin-when-cross-origin",
	}

	for name, want := range headers {
		got := resp.Header.Get(name)
		if got != want {
			t.Errorf("header %s: got %q, want %q", name, got, want)
		}
	}
}

// TestProxy_StaticSecurityHeadersHook is QA matrix test T1.29.
//
// It pins the wiring contract that the proxy's security headers ride on the
// pipeline as a static hook owned by the proxy package, not as ResponseWriter
// middleware on the proxy itself. The test fires several requests through
// a real chain to a stub origin and asserts:
//
//  1. Every response carries the four security headers.
//  2. The pipeline's hook_registered_total counter increments once per
//     request for owner=proxy,name=security_headers — proving the hook is
//     attached at chain-build time and never registered dynamically by
//     per-request code.
//  3. The pipeline's hook_fired_total counter for the same labels also
//     increments per request, proving the hook actually executes during
//     PhaseResponseHeaders rather than being silently dropped.
func TestProxy_StaticSecurityHeadersHook(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin"))
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"chain.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}
	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	reg := prometheus.NewRegistry()
	metrics := pipeline.NewMetrics(reg)

	chain := pipeline.New(
		[]pipeline.Stage{{
			Name: "proxy",
			Wrap: func(next http.Handler) http.Handler { return next },
		}},
		pipeline.WithStaticHook(SecurityHeadersHook()),
		pipeline.WithMetrics(metrics),
	)
	handler := chain.Handler(srv.HTTPSHandler())

	const requests = 5
	for i := 0; i < requests; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://chain.example.com/", nil)
		req.Host = "chain.example.com"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		resp := rec.Result()

		want := map[string]string{
			"Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
			"X-Content-Type-Options":    "nosniff",
			"X-Frame-Options":           "SAMEORIGIN",
			"Referrer-Policy":           "strict-origin-when-cross-origin",
		}
		for name, val := range want {
			if got := resp.Header.Get(name); got != val {
				t.Errorf("request %d: header %s: got %q, want %q", i, name, got, val)
			}
		}
		_ = resp.Body.Close()
	}

	gotRegistered := testutil.ToFloat64(metrics.Registered.WithLabelValues(
		"proxy", "security_headers", "response_headers", "99",
	))
	if int(gotRegistered) != requests {
		t.Errorf("hook_registered_total{owner=proxy,name=security_headers}: got %v, want %d", gotRegistered, requests)
	}

	gotFired := testutil.ToFloat64(metrics.Fired.WithLabelValues(
		"proxy", "security_headers", "response_headers",
	))
	if int(gotFired) != requests {
		t.Errorf("hook_fired_total{owner=proxy,name=security_headers}: got %v, want %d", gotFired, requests)
	}

	gotPanics := testutil.ToFloat64(metrics.Panics.WithLabelValues(
		"proxy", "security_headers", "response_headers",
	))
	if gotPanics != 0 {
		t.Errorf("hook_panics_total: got %v, want 0", gotPanics)
	}
}

// --- GeoIP headers ---

func TestGeoIPHeadersInjected(t *testing.T) {
	var capturedHeaders http.Header
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	geo := &mockGeo{
		results: map[string]*GeoResult{
			"203.0.113.1": {
				CountryCode: "AU",
				CityName:    "Sydney",
				Latitude:    -33.8688,
				Longitude:   151.2093,
			},
		},
	}

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"geo.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, geo, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://geo.example.com/", nil)
	req.Host = "geo.example.com"
	req.RemoteAddr = "203.0.113.1:12345"
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	wantHeaders := map[string]string{
		"X-Geo-Country":   "AU",
		"X-Geo-City":      "Sydney",
		"X-Geo-Lat":       "-33.8688",
		"X-Geo-Lon":       "151.2093",
		"X-Edge-Location": "edge-syd",
		"X-Real-Ip":       "203.0.113.1",
	}

	for name, want := range wantHeaders {
		got := capturedHeaders.Get(name)
		if got != want {
			t.Errorf("header %s: got %q, want %q", name, got, want)
		}
	}
}

// --- WebSocket upgrade ---

func TestWebSocketUpgradeDetected(t *testing.T) {
	var sawUpgrade bool
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			sawUpgrade = true
		}
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"ws.example.com": {
				originAddr: originAddr,
				originPort: originPort,
				websocket:  true,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://ws.example.com/ws", nil)
	req.Host = "ws.example.com"
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if !sawUpgrade {
		t.Fatal("origin did not see websocket Upgrade header")
	}
}

func TestWebSocketBypass_SkipsMiddleware(t *testing.T) {
	var sawUpgrade bool
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			sawUpgrade = true
		}
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"ws.example.com": {
				originAddr: originAddr,
				originPort: originPort,
				websocket:  true,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	// Simulate a middleware that wraps ResponseWriter without Hijack support.
	// This is what cache/probe middlewares do — they break WebSocket hijack.
	nonHijackMiddleware := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wrapper := &nonHijackableWriter{ResponseWriter: w}
			next.ServeHTTP(wrapper, r)
		})
	}

	// Without bypass: WebSocket through non-hijackable middleware would fail.
	// With bypass: WebSocket requests skip the middleware entirely.
	inner := nonHijackMiddleware(srv.HTTPSHandler())
	handler := srv.WithWebSocketBypass(inner)

	req := httptest.NewRequest(http.MethodGet, "https://ws.example.com/ws", nil)
	req.Host = "ws.example.com"
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !sawUpgrade {
		t.Fatal("origin did not see websocket Upgrade header through WithWebSocketBypass")
	}
}

func TestWebSocketBypass_NonWSRequestsPassThrough(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "normal response")
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"normal.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	var middlewareHit bool
	trackingMiddleware := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			middlewareHit = true
			next.ServeHTTP(w, r)
		})
	}

	inner := trackingMiddleware(srv.HTTPSHandler())
	handler := srv.WithWebSocketBypass(inner)

	req := httptest.NewRequest(http.MethodGet, "https://normal.example.com/page", nil)
	req.Host = "normal.example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !middlewareHit {
		t.Fatal("non-WebSocket request should pass through middleware")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

// nonHijackableWriter wraps ResponseWriter WITHOUT implementing http.Hijacker,
// simulating what cache/probe middlewares do.
type nonHijackableWriter struct {
	http.ResponseWriter
}

// --- HTTP→HTTPS redirect ---

func TestHTTPToHTTPSRedirect(t *testing.T) {
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"redirect.example.com": {},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	tests := []struct {
		name     string
		host     string
		path     string
		wantCode int
		wantLoc  string
	}{
		{
			name:     "basic redirect",
			host:     "redirect.example.com",
			path:     "/page",
			wantCode: http.StatusMovedPermanently,
			wantLoc:  "https://redirect.example.com/page",
		},
		{
			name:     "preserves query string",
			host:     "redirect.example.com",
			path:     "/search?q=test",
			wantCode: http.StatusMovedPermanently,
			wantLoc:  "https://redirect.example.com/search?q=test",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+tc.path, nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()

			srv.ServeHTTP(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d", tc.wantCode, rec.Code)
			}
			loc := rec.Header().Get("Location")
			if loc != tc.wantLoc {
				t.Fatalf("expected Location %q, got %q", tc.wantLoc, loc)
			}
		})
	}
}

// --- Body size limit ---

func TestBodySizeLimitEnforced(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"limited.example.com": {
				originAddr: originAddr,
				originPort: originPort,
				maxBody:    100,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	largeBody := strings.NewReader(strings.Repeat("x", 200))
	req := httptest.NewRequest(http.MethodPost, "https://limited.example.com/upload", largeBody)
	req.Host = "limited.example.com"
	req.ContentLength = 200
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}
}

func TestBodySizeAllowedWithinLimit(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"limited.example.com": {
				originAddr: originAddr,
				originPort: originPort,
				maxBody:    1000,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	body := strings.NewReader(strings.Repeat("x", 50))
	req := httptest.NewRequest(http.MethodPost, "https://limited.example.com/upload", body)
	req.Host = "limited.example.com"
	req.ContentLength = 50
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

// --- Domain redirect (e.g., www → apex) ---

func TestDomainRedirect(t *testing.T) {
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"www.example.com": {
				redirectTo: "example.com",
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://www.example.com/page", nil)
	req.Host = "www.example.com"
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("expected 301, got %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if loc != "https://example.com/page" {
		t.Fatalf("expected redirect to https://example.com/page, got %q", loc)
	}
}

func TestDomainRedirect_CustomStatus(t *testing.T) {
	tests := []struct {
		name           string
		redirectStatus int
		wantCode       int
	}{
		{
			name:           "zero defaults to 301",
			redirectStatus: 0,
			wantCode:       http.StatusMovedPermanently,
		},
		{
			name:           "explicit 301",
			redirectStatus: http.StatusMovedPermanently,
			wantCode:       http.StatusMovedPermanently,
		},
		{
			name:           "302 found",
			redirectStatus: http.StatusFound,
			wantCode:       http.StatusFound,
		},
		{
			name:           "307 temporary redirect",
			redirectStatus: http.StatusTemporaryRedirect,
			wantCode:       http.StatusTemporaryRedirect,
		},
		{
			name:           "308 permanent redirect",
			redirectStatus: http.StatusPermanentRedirect,
			wantCode:       http.StatusPermanentRedirect,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := &mockDomainStore{
				domains: map[string]domainEntry{
					"www.example.com": {
						redirectTo:     "example.com",
						redirectStatus: tc.redirectStatus,
					},
				},
			}

			srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

			req := httptest.NewRequest(http.MethodGet, "https://www.example.com/page?q=1", nil)
			req.Host = "www.example.com"
			rec := httptest.NewRecorder()

			srv.ServeHTTPS(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d", tc.wantCode, rec.Code)
			}
			loc := rec.Header().Get("Location")
			if loc != "https://example.com/page?q=1" {
				t.Fatalf("expected redirect to https://example.com/page?q=1, got %q", loc)
			}
		})
	}
}

// --- Wildcard domain matching ---

func TestWildcardDomainMatch(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "wildcard match")
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"*.example.com": {
				originAddr: originAddr,
				originPort: originPort,
				wildcard:   true,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://sub.example.com/", nil)
	req.Host = "sub.example.com"
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Result().Body)
	if string(body) != "wildcard match" {
		t.Fatalf("expected 'wildcard match', got %q", string(body))
	}
}

// --- Gzip compression ---

func TestGzipCompression(t *testing.T) {
	largeBody := strings.Repeat("Hello, this is compressible content! ", 100)
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, largeBody)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"compress.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://compress.example.com/", nil)
	req.Host = "compress.example.com"
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// Check headers on the recorder directly — rec.Result() applies
	// transport-level Content-Encoding handling that strips gzip headers.
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", rec.Header().Get("Content-Encoding"))
	}

	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("failed to create gzip reader: %v", err)
	}
	defer gr.Close()

	decoded, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("failed to read gzip: %v", err)
	}

	if string(decoded) != largeBody {
		t.Fatalf("decompressed body mismatch: got %d bytes, want %d", len(decoded), len(largeBody))
	}
}

func TestNoCompressionForSmallResponses(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "tiny")
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"small.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://small.example.com/", nil)
	req.Host = "small.example.com"
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Header().Get("Content-Encoding") == "gzip" {
		t.Fatal("should not gzip small responses")
	}
}

func TestNoCompressionWithoutAcceptEncoding(t *testing.T) {
	largeBody := strings.Repeat("Compressible content that should not be compressed ", 100)
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, largeBody)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"noaccept.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://noaccept.example.com/", nil)
	req.Host = "noaccept.example.com"
	// Deliberately NOT setting Accept-Encoding
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") == "gzip" {
		t.Fatal("must not compress when client does not send Accept-Encoding: gzip")
	}
	body, _ := io.ReadAll(rec.Body)
	if string(body) != largeBody {
		t.Fatalf("body mismatch: got %d bytes, want %d", len(body), len(largeBody))
	}
}

func TestNoCompressionForBinaryContent(t *testing.T) {
	binaryBody := strings.Repeat("\x00\x01\x02\x03", 200)
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, binaryBody)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"binary.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://binary.example.com/file", nil)
	req.Host = "binary.example.com"
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") == "gzip" {
		t.Fatal("must not compress non-compressible content types")
	}
}

// --- Integration test ---

func TestIntegrationProxyRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"host":%q,"path":%q}`, r.Host, r.URL.Path)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	geo := &mockGeo{
		results: map[string]*GeoResult{
			"127.0.0.1": {
				CountryCode: "DE",
				CityName:    "Frankfurt",
				Latitude:    50.1109,
				Longitude:   8.6821,
			},
		},
	}

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"app.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, geo, "edge-fra")
	handler := withSecurityHeaders(srv.HTTPSHandler())

	ts := httptest.NewServer(handler)
	defer ts.Close()

	client := ts.Client()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/data", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}
	req.Host = "app.example.com"

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Error("missing HSTS header")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing X-Content-Type-Options header")
	}

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "app.example.com") {
		t.Errorf("origin did not receive correct host, body: %s", body)
	}
}

// --- X-Real-IP from X-Forwarded-For ---

func TestXRealIPFromRemoteAddr(t *testing.T) {
	var capturedIP string
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedIP = r.Header.Get("X-Real-Ip")
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"ip.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://ip.example.com/", nil)
	req.Host = "ip.example.com"
	req.RemoteAddr = "198.51.100.42:9999"
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if capturedIP != "198.51.100.42" {
		t.Fatalf("expected X-Real-Ip '198.51.100.42', got %q", capturedIP)
	}
}

// --- Helpers ---

func parseHostPort(t *testing.T, rawURL string) (string, int32) {
	t.Helper()
	// rawURL is like "http://127.0.0.1:PORT"
	u := strings.TrimPrefix(rawURL, "http://")
	u = strings.TrimPrefix(u, "https://")
	host, portStr, err := net.SplitHostPort(u)
	if err != nil {
		t.Fatalf("failed to parse %q: %v", rawURL, err)
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	return host, int32(port)
}
