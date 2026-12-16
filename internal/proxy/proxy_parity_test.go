package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOriginURL_IPv6Formatting(t *testing.T) {
	tests := []struct {
		name     string
		addr     string
		port     int32
		tls      bool
		wantHost string
		wantURL  string
	}{
		{
			name:     "bare IPv6",
			addr:     "2001:db8:1::2",
			port:     443,
			tls:      true,
			wantHost: "[2001:db8:1::2]:443",
			wantURL:  "https://[2001:db8:1::2]:443",
		},
		{
			name:     "already bracketed IPv6",
			addr:     "[2001:db8::1]",
			port:     8080,
			tls:      false,
			wantHost: "[2001:db8::1]:8080",
			wantURL:  "http://[2001:db8::1]:8080",
		},
		{
			name:     "IPv6 loopback",
			addr:     "::1",
			port:     8448,
			tls:      true,
			wantHost: "[::1]:8448",
			wantURL:  "https://[::1]:8448",
		},
		{
			name:     "IPv4",
			addr:     "203.0.113.10",
			port:     80,
			tls:      false,
			wantHost: "203.0.113.10:80",
			wantURL:  "http://203.0.113.10:80",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := originURL(&DomainInfo{
				OriginAddr: tc.addr,
				OriginPort: tc.port,
				OriginTLS:  tc.tls,
			})
			if u.Host != tc.wantHost || u.String() != tc.wantURL {
				t.Fatalf("originURL = %s (Host=%s), want %s", u.String(), u.Host, tc.wantURL)
			}

			u2 := originInfoURL(&OriginInfo{
				Addr: tc.addr,
				Port: tc.port,
				TLS:  tc.tls,
			})
			if u2.Host != tc.wantHost || u2.String() != tc.wantURL {
				t.Fatalf("originInfoURL = %s (Host=%s), want %s", u2.String(), u2.Host, tc.wantURL)
			}
		})
	}
}

func TestProxy_IPv6LoopbackOriginRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ipv6-ok")
	}))
	origin.Listener = ln
	origin.Start()
	defer origin.Close()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"v6.example.com": {
				originAddr: "::1",
				originPort: int32(tcpAddr.Port),
				ipv6Pref:   true,
			},
		},
	}
	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://v6.example.com/test", nil)
	req.Host = "v6.example.com"
	rec := httptest.NewRecorder()
	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "ipv6-ok" {
		t.Fatalf("body = %q, want ipv6-ok", rec.Body.String())
	}
}

type deadlineTrackingWriter struct {
	*httptest.ResponseRecorder
	deadlineCalls int
	lastDeadline  time.Time
}

func (d *deadlineTrackingWriter) SetWriteDeadline(t time.Time) error {
	d.deadlineCalls++
	d.lastDeadline = t
	return nil
}

func TestProxy_SSEExtendsWriteDeadline(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "data: hello\n\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"sse.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}
	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	req := httptest.NewRequest(http.MethodGet, "https://sse.example.com/events", nil)
	req.Host = "sse.example.com"
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Accept-Encoding", "gzip")
	dtw := &deadlineTrackingWriter{ResponseRecorder: httptest.NewRecorder()}

	srv.ServeHTTPS(dtw, req)

	if dtw.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", dtw.Code)
	}
	if dtw.deadlineCalls == 0 {
		t.Fatal("expected SetWriteDeadline to be called via ResponseController for SSE")
	}
	if dtw.Header().Get("Content-Encoding") == "gzip" {
		t.Fatal("SSE response must not be gzip-encoded")
	}
	if !strings.Contains(dtw.Body.String(), "data: hello") {
		t.Fatalf("unexpected SSE body: %q", dtw.Body.String())
	}
}

func TestProxy_ChunkedMaxBodyBytesEnforced(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"chunked.example.com": {
				originAddr: originAddr,
				originPort: originPort,
				maxBody:    64,
			},
		},
	}
	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	// ContentLength == -1 simulates chunked transfer encoding where the client
	// does not declare Content-Length up front.
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte(strings.Repeat("a", 256)))
		_ = pw.Close()
	}()

	req := httptest.NewRequest(http.MethodPost, "https://chunked.example.com/upload", pr)
	req.Host = "chunked.example.com"
	req.ContentLength = -1
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for chunked upload exceeding MaxBodyBytes, got %d", rec.Code)
	}
}

func TestProxy_HeaderScrubbingAndEdgeHeaders(t *testing.T) {
	var upstreamHeaders http.Header
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHeaders = r.Header.Clone()
		w.Header().Set("Server", "origin-secret-httpd/2.4")
		w.Header().Set("X-Edge", "spoofed-origin-edge")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"headers.example.com": {
				originAddr: originAddr,
				originPort: originPort,
			},
		},
	}
	srv := newTestServer(t, store, &mockGeo{}, "edge-yyz")

	req := httptest.NewRequest(http.MethodGet, "https://headers.example.com/", nil)
	req.Host = "headers.example.com"
	req.Header.Set("X-Away-Bypass", "1")
	req.Header.Set("X-Away-User", "spoof")
	req.Header.Set("X-TLS-Fingerprint-JA3", "deadbeef")
	req.Header.Set("X-Legit-Header", "keep-me")
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	for _, forbidden := range []string{"X-Away-Bypass", "X-Away-User", "X-Tls-Fingerprint-Ja3"} {
		if got := upstreamHeaders.Get(forbidden); got != "" {
			t.Errorf("spoofed header %s leaked to origin: %q", forbidden, got)
		}
	}
	if upstreamHeaders.Get("X-Legit-Header") != "keep-me" {
		t.Errorf("legitimate header was stripped: %q", upstreamHeaders.Get("X-Legit-Header"))
	}
	if got := rec.Header().Get("Server"); got != "" {
		t.Errorf("upstream Server header was not stripped: %q", got)
	}
	edgeVals := rec.Header().Values("X-Edge")
	if len(edgeVals) != 1 || edgeVals[0] != "edge-yyz" {
		t.Errorf("X-Edge values = %v, want single value [edge-yyz]", edgeVals)
	}
}

func TestProxy_WildcardUpstreamTLSSNIAndHost(t *testing.T) {
	var seenSNI string
	var seenHost string

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			seenSNI = r.TLS.ServerName
		}
		seenHost = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "tls-wildcard-ok")
	}))
	defer origin.Close()

	originAddr, originPort := parseHostPort(t, origin.URL)
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"*.example.com": {
				originAddr: originAddr,
				originPort: originPort,
				originTLS:  true,
				wildcard:   true,
			},
		},
	}

	srv, err := New(Config{
		Store:                       store,
		Geo:                         &mockGeo{},
		NodeID:                      "edge-ams",
		OriginTLSInsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://tenant1.example.com/hello", nil)
	req.Host = "tenant1.example.com"
	rec := httptest.NewRecorder()

	srv.ServeHTTPS(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if seenSNI != "example.com" {
		t.Errorf("upstream TLS ServerName = %q, want %q", seenSNI, "example.com")
	}
	if seenHost != "tenant1.example.com" {
		t.Errorf("upstream Host = %q, want %q", seenHost, "tenant1.example.com")
	}

	// Ensure transport key uses TLS config with stripped SNI.
	tr := srv.transportForOrigin(originURL(&DomainInfo{OriginTLS: true, OriginAddr: originAddr, OriginPort: originPort}), "example.com", true)
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.ServerName != "example.com" || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("unexpected transport TLSClientConfig: %+v", tr.TLSClientConfig)
	}
}

func TestProxy_HealthEdgeInternalAndDrainToggle(t *testing.T) {
	srv := newTestServer(t, &mockDomainStore{domains: map[string]domainEntry{}}, &mockGeo{}, "edge-gru")

	// Normal healthy probe on :80 returns 200 OK (NOT 301 redirect).
	req := httptest.NewRequest(http.MethodGet, "http://health.edge.internal/", nil)
	req.Host = "health.edge.internal"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("healthy probe status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Location") != "" {
		t.Fatalf("health.edge.internal must not redirect, got Location=%q", rec.Header().Get("Location"))
	}

	// Enable drain -> returns 503 Service Unavailable.
	srv.SetDraining(true)
	if !srv.IsDraining() {
		t.Fatal("expected IsDraining() == true")
	}

	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("draining probe status = %d, want 503", rec2.Code)
	}

	// Re-enable healthy -> returns 200 OK again.
	srv.SetDraining(false)
	rec3 := httptest.NewRecorder()
	srv.ServeHTTP(rec3, req)
	if rec3.Code != http.StatusOK {
		t.Fatalf("recovered probe status = %d, want 200", rec3.Code)
	}
}

func TestProxy_ExtraPortMapping(t *testing.T) {
	mainOrigin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "main-origin")
	}))
	defer mainOrigin.Close()

	federationOrigin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "federation-8448")
	}))
	defer federationOrigin.Close()

	mainAddr, mainPort := parseHostPort(t, mainOrigin.URL)
	_, fedPort := parseHostPort(t, federationOrigin.URL)

	store := &extraPortDomainStore{
		info: &DomainInfo{
			Domain:     "chat.example.com",
			OriginAddr: mainAddr,
			OriginPort: mainPort,
			ExtraPorts: []PortMapping{
				{Port: 8448, OriginPort: fedPort, Protocol: "http"},
			},
		},
	}

	srv := newTestServer(t, store, &mockGeo{}, "edge-syd")

	// Normal :443 request routes to main origin.
	reqMain := httptest.NewRequest(http.MethodGet, "https://chat.example.com/_matrix/client/versions", nil)
	reqMain.Host = "chat.example.com"
	recMain := httptest.NewRecorder()
	srv.ServeHTTPS(recMain, reqMain)
	if recMain.Body.String() != "main-origin" {
		t.Fatalf("main port body = %q, want main-origin", recMain.Body.String())
	}

	// Extra port :8448 via WithListenerPort routes to federation origin.
	extraHandler := WithListenerPort(8448, srv.HTTPSHandler())
	reqFed := httptest.NewRequest(http.MethodGet, "https://chat.example.com:8448/_matrix/federation/v1/version", nil)
	reqFed.Host = "chat.example.com:8448"
	recFed := httptest.NewRecorder()
	extraHandler.ServeHTTP(recFed, reqFed)
	if recFed.Code != http.StatusOK || recFed.Body.String() != "federation-8448" {
		t.Fatalf("extra port response = %d %q, want 200 federation-8448", recFed.Code, recFed.Body.String())
	}

	// Extra port :8448 via Host header port alone (without WithListenerPort) also maps.
	reqFedHost := httptest.NewRequest(http.MethodGet, "https://chat.example.com:8448/_matrix/federation/v1/version", nil)
	reqFedHost.Host = "chat.example.com:8448"
	recFedHost := httptest.NewRecorder()
	srv.ServeHTTPS(recFedHost, reqFedHost)
	if recFedHost.Code != http.StatusOK || recFedHost.Body.String() != "federation-8448" {
		t.Fatalf("extra port via Host response = %d %q, want 200 federation-8448", recFedHost.Code, recFedHost.Body.String())
	}
}

func TestCompressWriter_UnwrapAndSSEImmediateStream(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://sse.example.com/events", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	// Deliberately omit Accept: text/event-stream so compressResponseWriter
	// must detect SSE from the response Content-Type header at WriteHeader time.
	dtw := &deadlineTrackingWriter{ResponseRecorder: httptest.NewRecorder()}

	cw := newCompressWriter(dtw, req, compressMinSize)
	rc := http.NewResponseController(cw)
	if err := rc.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("ResponseController.SetWriteDeadline through compressResponseWriter failed: %v", err)
	}
	if dtw.deadlineCalls != 1 {
		t.Fatalf("deadlineCalls = %d, want 1", dtw.deadlineCalls)
	}

	cw.Header().Set("Content-Type", "text/event-stream")
	cw.WriteHeader(http.StatusOK)
	_, _ = cw.Write([]byte("data: hi\n\n"))
	cw.Flush()
	// Small SSE chunk (<256 bytes) must be written immediately, not buffered until Close.
	if dtw.Body.String() != "data: hi\n\n" {
		t.Fatalf("expected immediate SSE write without buffering, got %q", dtw.Body.String())
	}
	cw.Close()
}

type extraPortDomainStore struct {
	info *DomainInfo
}

func (s *extraPortDomainStore) LookupDomain(host string) (*DomainInfo, bool) {
	if host == s.info.Domain {
		return s.info, true
	}
	return nil, false
}
