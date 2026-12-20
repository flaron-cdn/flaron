package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestSecurity_WebSocketPolicyAndNon101Rejection(t *testing.T) {
	// Origin returns 200 OK instead of 101 Switching Protocols.
	nonWSOrigin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("plain http response"))
	}))
	defer nonWSOrigin.Close()
	addr, port := parseHostPort(t, nonWSOrigin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"no-ws.example.com": {originAddr: addr, originPort: port, websocket: false},
			"ws.example.com":    {originAddr: addr, originPort: port, websocket: true},
		},
	}
	srv := newTestServer(t, store, &mockGeo{}, "edge-test")

	// 1. Bare Upgrade: websocket (not RFC 6455) must NOT bypass inner middleware.
	innerHit := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		innerHit = true
		w.WriteHeader(http.StatusTeapot)
	})
	handler := srv.WithWebSocketBypass(inner)

	bareReq := httptest.NewRequest(http.MethodPost, "https://ws.example.com/admin", strings.NewReader("payload"))
	bareReq.Host = "ws.example.com"
	bareReq.Header.Set("Upgrade", "websocket")
	bareRec := httptest.NewRecorder()
	handler.ServeHTTP(bareRec, bareReq)
	if !innerHit || bareRec.Code != http.StatusTeapot {
		t.Fatalf("bare Upgrade: websocket bypassed inner middleware: innerHit=%v code=%d", innerHit, bareRec.Code)
	}

	// 2. Valid RFC 6455 WS upgrade on domain with websocket=false must return 403.
	disabledReq := httptest.NewRequest(http.MethodGet, "https://no-ws.example.com/ws", nil)
	disabledReq.Host = "no-ws.example.com"
	disabledReq.Header.Set("Connection", "keep-alive, Upgrade")
	disabledReq.Header.Set("Upgrade", "websocket")
	disabledReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	disabledReq.Header.Set("Sec-WebSocket-Version", "13")
	disabledRec := httptest.NewRecorder()
	handler.ServeHTTP(disabledRec, disabledReq)
	if disabledRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when domain.Websocket=false, got %d", disabledRec.Code)
	}

	// 3. Valid RFC 6455 WS upgrade to origin returning 200 OK (not 101) must be rejected (426).
	non101Req := httptest.NewRequest(http.MethodGet, "https://ws.example.com/not-ws", nil)
	non101Req.Host = "ws.example.com"
	non101Req.Header.Set("Connection", "Upgrade")
	non101Req.Header.Set("Upgrade", "websocket")
	non101Req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	non101Req.Header.Set("Sec-WebSocket-Version", "13")
	non101Rec := httptest.NewRecorder()
	handler.ServeHTTP(non101Rec, non101Req)
	if non101Rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 when upstream returns non-101 to WS upgrade, got %d", non101Rec.Code)
	}
}

func TestSecurity_ConnectionHeaderCannotStripAuthoritativeHeaders(t *testing.T) {
	var gotShield, gotHalo, gotHaloJWT, gotHaloEmail, gotHaloRoles, gotHaloCSRF, gotRealIP, gotXFF, gotEdge string
	var middlewareSawCSRF string
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotShield = r.Header.Get("X-Flaron-Shield-Status")
		gotHalo = r.Header.Get("X-Halo-User")
		gotHaloJWT = r.Header.Get("X-Halo-JWT")
		gotHaloEmail = r.Header.Get("X-Halo-Email")
		gotHaloRoles = r.Header.Get("X-Halo-Roles")
		gotHaloCSRF = r.Header.Get("X-Halo-CSRF")
		gotRealIP = r.Header.Get("X-Real-Ip")
		gotXFF = r.Header.Get("X-Forwarded-For")
		gotEdge = r.Header.Get("X-Edge-Location")
		w.Header().Set("X-Flaron-Spoofed", "evil")
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()
	addr, port := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"app.example.com": {originAddr: addr, originPort: port},
		},
	}
	srv := newTestServer(t, store, &mockGeo{}, "edge-test")

	// Simulate ingress scrub -> authoritative middleware stamps -> proxy.
	handler := ScrubIngressHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Client-forged headers (including every X-Halo-* identity variant) must already be scrubbed before middleware runs.
		for _, hdr := range []string{
			"X-Halo-User", "X-Halo-User-ID", "X-Halo-JWT", "X-Halo-Email",
			"X-Halo-Roles", "X-Halo-Groups", "X-Halo-Realm",
			"X-Real-Ip", "X-Forwarded-For",
		} {
			if r.Header.Get(hdr) != "" {
				t.Errorf("untrusted ingress header %s survived ScrubIngressHeaders: %v", hdr, r.Header)
			}
		}
		// X-Halo-CSRF must pass through ingress scrub so Halo AJAX endpoints can verify it,
		// and must still be stripped before reaching the origin!
		middlewareSawCSRF = r.Header.Get("X-Halo-CSRF")
		// Simulate Flaron middlewares stamping authoritative headers.
		r.Header.Set("X-Flaron-Shield-Status", "passed")
		r.Header.Set("X-Halo-User", "alice")
		r.Header.Set("X-Halo-JWT", "eyJhbGciOiJFUzI1NiJ9.auth.sig")
		r.Header.Set("X-Halo-Email", "alice@example.com")
		srv.HTTPSHandler().ServeHTTP(w, r)
	}))

	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/data", nil)
	req.Host = "app.example.com"
	req.RemoteAddr = "198.51.100.77:54321"
	req.Header.Set("Connection", "keep-alive, X-Flaron-Shield-Status, X-Halo-User, X-Halo-JWT, X-Halo-Email, X-Real-Ip, X-Edge-Location")
	req.Header.Set("X-Halo-User", "forged-admin")
	req.Header.Set("X-Halo-User-ID", "usr_forged")
	req.Header.Set("X-Halo-JWT", "eyJmb3JnZWQiOnRydWV9.forged.sig")
	req.Header.Set("X-Halo-Email", "forged@example.com")
	req.Header.Set("X-Halo-Roles", "superadmin")
	req.Header.Set("X-Halo-Groups", "wheel")
	req.Header.Set("X-Halo-Realm", "default")
	req.Header.Set("X-Halo-CSRF", "client-csrf-token")
	req.Header.Set("X-Real-Ip", "1.1.1.1")
	req.Header.Set("X-Forwarded-For", "2.2.2.2")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if middlewareSawCSRF != "client-csrf-token" {
		t.Errorf("middlewareSawCSRF = %q, want client-csrf-token", middlewareSawCSRF)
	}
	if gotHaloCSRF != "" {
		t.Errorf("X-Halo-CSRF leaked to origin: %q", gotHaloCSRF)
	}
	if gotShield != "passed" {
		t.Errorf("X-Flaron-Shield-Status = %q, want passed", gotShield)
	}
	if gotHalo != "alice" {
		t.Errorf("X-Halo-User = %q, want alice", gotHalo)
	}
	if gotHaloJWT != "eyJhbGciOiJFUzI1NiJ9.auth.sig" {
		t.Errorf("X-Halo-JWT = %q, want authoritative token", gotHaloJWT)
	}
	if gotHaloEmail != "alice@example.com" {
		t.Errorf("X-Halo-Email = %q, want authoritative alice@example.com", gotHaloEmail)
	}
	if gotHaloRoles != "" {
		t.Errorf("forged X-Halo-Roles leaked to origin: %q", gotHaloRoles)
	}
	if gotRealIP != "198.51.100.77" {
		t.Errorf("X-Real-Ip = %q, want 198.51.100.77", gotRealIP)
	}
	if gotXFF != "198.51.100.77" {
		t.Errorf("X-Forwarded-For = %q, want 198.51.100.77", gotXFF)
	}
	if gotEdge != "edge-test" {
		t.Errorf("X-Edge-Location = %q, want edge-test", gotEdge)
	}
	if rec.Header().Get("X-Flaron-Spoofed") != "" {
		t.Errorf("origin-forged X-Flaron-Spoofed response header leaked to client")
	}
}

func TestSecurity_HTTPHandlerBlocksOpenRedirects(t *testing.T) {
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"known.example.com": {},
		},
	}
	srv, err := New(Config{
		Store:     store,
		AdminHost: "admin.example.com",
		NodeID:    "edge-test",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Unknown host -> 421 Misdirected Request.
	reqUnknown := httptest.NewRequest(http.MethodGet, "http://evil.example.net/login", nil)
	reqUnknown.Host = "evil.example.net"
	recUnknown := httptest.NewRecorder()
	srv.ServeHTTP(recUnknown, reqUnknown)
	if recUnknown.Code != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 for unknown host, got %d", recUnknown.Code)
	}

	// Configured adminHost is allowed to redirect to HTTPS.
	reqAdmin := httptest.NewRequest(http.MethodGet, "http://ADMIN.EXAMPLE.COM/dashboard", nil)
	reqAdmin.Host = "ADMIN.EXAMPLE.COM"
	recAdmin := httptest.NewRecorder()
	srv.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusMovedPermanently || recAdmin.Header().Get("Location") != "https://admin.example.com/dashboard" {
		t.Fatalf("expected 301 to admin host, got code=%d loc=%q", recAdmin.Code, recAdmin.Header().Get("Location"))
	}

	// Protocol-relative request URI -> 400 Bad Request.
	reqProtoRel := httptest.NewRequest(http.MethodGet, "http://known.example.com//evil.example/phish", nil)
	reqProtoRel.Host = "known.example.com"
	recProtoRel := httptest.NewRecorder()
	srv.ServeHTTP(recProtoRel, reqProtoRel)
	if recProtoRel.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for protocol-relative RequestURI, got %d", recProtoRel.Code)
	}
}

func TestSecurity_TraceIDValidation(t *testing.T) {
	handler := TraceID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Valid trace ID is preserved.
	reqOK := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOK.Header.Set("X-Trace-ID", "req-abc_123.xyz")
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if got := recOK.Header().Get("X-Trace-ID"); got != "req-abc_123.xyz" {
		t.Fatalf("expected valid trace ID preserved, got %q", got)
	}

	// Oversized / injected trace ID is replaced with a fresh generated ID.
	reqBad := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBad.Header.Set("X-Trace-ID", strings.Repeat("a", 200))
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	gotBad := recBad.Header().Get("X-Trace-ID")
	if len(gotBad) != 32 {
		t.Fatalf("expected regenerated 32-hex trace ID, got %q (len %d)", gotBad, len(gotBad))
	}
}

func TestProxy_OriginCATrustReloadFlushesTransportCache(t *testing.T) {
	// Generate private CA + origin server cert signed by it.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Private Origin Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "private-origin.example.test"},
		DNSNames:     []string{"private-origin.example.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("trusted-origin-ok"))
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	origin.StartTLS()
	defer origin.Close()

	addr, port := parseHostPort(t, origin.URL)
	trustStore := NewOriginCATrustStore("edge-test")
	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"private-origin.example.test": {
				originAddr: addr,
				originPort: port,
				originTLS:  true,
			},
		},
	}
	srv, err := New(Config{
		Store:         store,
		OriginCATrust: trustStore,
		NodeID:        "edge-test",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Before trusting CA: strict origin TLS fails with 502 and captures CA in rejected cache.
	req1 := httptest.NewRequest(http.MethodGet, "https://private-origin.example.test/", nil)
	req1.Host = "private-origin.example.test"
	rec1 := httptest.NewRecorder()
	srv.ServeHTTPS(rec1, req1)
	if rec1.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 before trusting private CA, got %d", rec1.Code)
	}
	if len(trustStore.ListRejected()) != 1 {
		t.Fatalf("expected 1 rejected CA recorded, got %d", len(trustStore.ListRejected()))
	}

	// Reload trust store with the private CA -> clears transport cache -> next request succeeds 200 OK!
	trustStore.Reload([]*pb.TrustedOriginCA{{Id: "ca-1", Name: "Private Root", Pem: caPEM}})
	if len(trustStore.ListRejected()) != 0 {
		t.Fatalf("expected rejected CA cleared on Reload, got %d", len(trustStore.ListRejected()))
	}

	req2 := httptest.NewRequest(http.MethodGet, "https://private-origin.example.test/", nil)
	req2.Host = "private-origin.example.test"
	rec2 := httptest.NewRecorder()
	srv.ServeHTTPS(rec2, req2)
	if rec2.Code != http.StatusOK || rec2.Body.String() != "trusted-origin-ok" {
		t.Fatalf("expected 200 trusted-origin-ok after trusting CA, got code=%d body=%q", rec2.Code, rec2.Body.String())
	}
}
