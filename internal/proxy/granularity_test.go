package proxy

import (
	"context"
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
	"net/url"
	"strings"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/pipeline"
)

func makeGranularityCAAndLeaf(t *testing.T, cn string, host string) (caPEM []byte, leafCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	certPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		caPEM...,
	)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load leaf keypair: %v", err)
	}
	return caPEM, pair
}

func startTLSBackend(t *testing.T, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestOriginCATrustStore_PinnedOnlySystemOnlyAndInsecure(t *testing.T) {
	caAPEM, leafA := makeGranularityCAAndLeaf(t, "Private CA A", "origin-a.example.test")
	caBPEM, leafB := makeGranularityCAAndLeaf(t, "Private CA B", "origin-b.example.test")

	srvA := startTLSBackend(t, leafA)
	srvB := startTLSBackend(t, leafB)

	store := NewOriginCATrustStore("edge-1")
	store.Reload([]*pb.TrustedOriginCA{
		{Id: "ca-a", Name: "CA A", Pem: string(caAPEM)},
		{Id: "ca-b", Name: "CA B", Pem: string(caBPEM)},
	})

	doGet := func(targetURL string, opts OriginTLSOptions) error {
		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: store.TLSConfigForOrigin(opts),
			},
		}
		resp, err := client.Get(targetURL)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		return nil
	}

	// PINNED_ONLY with ca-a accepts srvA and rejects srvB.
	if err := doGet(srvA.URL, OriginTLSOptions{
		OriginHost:    srvA.Listener.Addr().String(),
		ServerName:    "origin-a.example.test",
		VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
		CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY,
		TrustedCAIDs:  []string{"ca-a"},
	}); err != nil {
		t.Fatalf("expected PINNED_ONLY[ca-a] to accept srvA, got %v", err)
	}

	if err := doGet(srvB.URL, OriginTLSOptions{
		OriginHost:    srvB.Listener.Addr().String(),
		ServerName:    "origin-b.example.test",
		VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
		CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY,
		TrustedCAIDs:  []string{"ca-a"},
	}); err == nil {
		t.Fatalf("expected PINNED_ONLY[ca-a] to reject srvB")
	}

	// SYSTEM_ONLY rejects srvA even though ca-a is in the cluster trust store.
	if err := doGet(srvA.URL, OriginTLSOptions{
		OriginHost:    srvA.Listener.Addr().String(),
		ServerName:    "origin-a.example.test",
		VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
		CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_ONLY,
	}); err == nil {
		t.Fatalf("expected SYSTEM_ONLY to reject private CA srvA")
	}

	// Clear rejected list and verify INSECURE succeeds without recording a rejected CA.
	for _, rej := range store.ListRejected() {
		store.ClearRejected(rej.SHA256Fingerprint)
	}
	if err := doGet(srvB.URL, OriginTLSOptions{
		OriginHost:    srvB.Listener.Addr().String(),
		ServerName:    "origin-b.example.test",
		VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_INSECURE,
		CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_ONLY,
	}); err != nil {
		t.Fatalf("expected INSECURE mode to accept srvB, got %v", err)
	}
	if got := store.ListRejected(); len(got) != 0 {
		t.Fatalf("expected INSECURE mode not to record rejected CAs, got %d", len(got))
	}

	// PERMISSIVE_WARN accepts srvB AND records the observed issuer with permissive_warn mode.
	if err := doGet(srvB.URL, OriginTLSOptions{
		OriginHost:    srvB.Listener.Addr().String(),
		ServerName:    "origin-b.example.test",
		VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN,
		CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_ONLY,
	}); err != nil {
		t.Fatalf("expected PERMISSIVE_WARN mode to accept srvB, got %v", err)
	}
	rejected := store.ListRejected()
	if len(rejected) != 1 || rejected[0].Mode != OriginCAModePermissiveWarning {
		t.Fatalf("expected 1 permissive_warning rejected entry, got %+v", rejected)
	}
}

type stubSecHeadersDomainStore struct {
	domains map[string]*DomainInfo
}

func (s *stubSecHeadersDomainStore) LookupDomain(host string) (*DomainInfo, bool) {
	d, ok := s.domains[strings.ToLower(host)]
	return d, ok
}

func TestSecurityHeadersHookWithStore(t *testing.T) {
	store := &stubSecHeadersDomainStore{
		domains: map[string]*DomainInfo{
			"default.example.com": {Domain: "default.example.com"},
			"disabled.example.com": {
				Domain: "disabled.example.com",
				SecurityHeaders: &pb.SecurityHeadersConfig{
					Enabled: pb.TriState_TRI_STATE_DISABLED,
				},
			},
			"custom.example.com": {
				Domain: "custom.example.com",
				SecurityHeaders: &pb.SecurityHeadersConfig{
					Enabled:               pb.TriState_TRI_STATE_ENABLED,
					HstsMaxAgeSeconds:     604800,
					HstsIncludeSubdomains: pb.TriState_TRI_STATE_DISABLED,
					HstsPreload:           pb.TriState_TRI_STATE_ENABLED,
					XFrameOptions:         "DENY",
					ReferrerPolicy:        "no-referrer",
					Nosniff:               pb.TriState_TRI_STATE_DISABLED,
				},
			},
		},
	}

	chain := pipeline.New(nil, pipeline.WithStaticHook(SecurityHeadersHookWithStore(store)))
	handler := chain.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Default domain gets standard headers.
	reqDef := httptest.NewRequest(http.MethodGet, "https://default.example.com/", nil)
	recDef := httptest.NewRecorder()
	handler.ServeHTTP(recDef, reqDef)
	hdrDef := recDef.Header()
	if got := hdrDef.Get("Strict-Transport-Security"); got != "max-age=63072000; includeSubDomains; preload" {
		t.Errorf("default HSTS = %q", got)
	}
	if got := hdrDef.Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Errorf("default X-Frame-Options = %q", got)
	}
	if got := hdrDef.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("default X-Content-Type-Options = %q", got)
	}

	// Disabled domain gets no headers.
	reqDis := httptest.NewRequest(http.MethodGet, "https://disabled.example.com/", nil)
	recDis := httptest.NewRecorder()
	handler.ServeHTTP(recDis, reqDis)
	hdrDis := recDis.Header()
	if hdrDis.Get("Strict-Transport-Security") != "" || hdrDis.Get("X-Frame-Options") != "" || hdrDis.Get("X-Content-Type-Options") != "" {
		t.Errorf("expected no security headers when disabled, got %+v", hdrDis)
	}

	// Custom domain gets customized HSTS, X-Frame-Options, Referrer-Policy, and no nosniff.
	reqCust := httptest.NewRequest(http.MethodGet, "https://custom.example.com/", nil)
	recCust := httptest.NewRecorder()
	handler.ServeHTTP(recCust, reqCust)
	hdrCust := recCust.Header()
	if got := hdrCust.Get("Strict-Transport-Security"); got != "max-age=604800; preload" {
		t.Errorf("custom HSTS = %q, want %q", got, "max-age=604800; preload")
	}
	if got := hdrCust.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("custom X-Frame-Options = %q, want DENY", got)
	}
	if got := hdrCust.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("custom Referrer-Policy = %q, want no-referrer", got)
	}
	if got := hdrCust.Get("X-Content-Type-Options"); got != "" {
		t.Errorf("expected no X-Content-Type-Options when nosniff disabled, got %q", got)
	}
}

func TestTransportForOrigin_HTTPProtocolAndTimeouts(t *testing.T) {
	srv, err := New(Config{
		Store: &stubSecHeadersDomainStore{},
	})
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}

	targetURL, _ := url.Parse("https://127.0.0.1:8443")
	trH1 := srv.transportForOrigin(targetURL, upstreamTLSOpts{
		serverName:            "h1.example.com",
		dialTimeout:           5 * time.Second,
		tlsHandshakeTimeout:   4 * time.Second,
		responseHeaderTimeout: 12 * time.Second,
		idleConnTimeout:       45 * time.Second,
		maxIdleConnsPerHost:   32,
		httpProtocol:          pb.OriginHTTPProtocol_ORIGIN_HTTP_1_1,
	})
	if trH1.Proxy != nil {
		t.Errorf("expected Proxy=nil on origin transport")
	}
	if trH1.ForceAttemptHTTP2 {
		t.Errorf("expected ForceAttemptHTTP2=false for HTTP_1_1")
	}
	if trH1.TLSNextProto == nil {
		t.Errorf("expected non-nil empty TLSNextProto to disable ALPN h2 for HTTP_1_1")
	}
	if trH1.TLSHandshakeTimeout != 4*time.Second || trH1.ResponseHeaderTimeout != 12*time.Second ||
		trH1.IdleConnTimeout != 45*time.Second || trH1.MaxIdleConnsPerHost != 32 {
		t.Errorf("unexpected transport timeouts/pool: %+v", trH1)
	}

	trH2 := srv.transportForOrigin(targetURL, upstreamTLSOpts{
		serverName:   "h2.example.com",
		httpProtocol: pb.OriginHTTPProtocol_ORIGIN_HTTP_2,
	})
	if !trH2.ForceAttemptHTTP2 {
		t.Errorf("expected ForceAttemptHTTP2=true for HTTP_2")
	}
}

func TestHealthChecker_WithOriginCATrustAndPinnedCA(t *testing.T) {
	caAPEM, leafA := makeGranularityCAAndLeaf(t, "HC Private CA", "hc.example.test")
	backend := startTLSBackend(t, leafA)

	trustStore := NewOriginCATrustStore("edge-1")
	trustStore.Reload([]*pb.TrustedOriginCA{
		{Id: "ca-hc", Name: "HC CA", Pem: string(caAPEM)},
	})

	hc := NewHealthChecker(HealthCheckConfig{
		Interval:         30 * time.Millisecond,
		Timeout:          2 * time.Second,
		FailureThreshold: 1,
	})
	hc.SetOriginCATrust(trustStore)

	hc.AddOriginWithConfig("pinned-ok", backend.URL+"/health", HealthCheckConfig{
		Interval:         30 * time.Millisecond,
		Timeout:          2 * time.Second,
		FailureThreshold: 1,
		HostHeader:       "hc.example.test",
		TLSOpts: OriginTLSOptions{
			VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
			CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY,
			TrustedCAIDs:  []string{"ca-hc"},
		},
	})
	hc.AddOriginWithConfig("system-only-fail", backend.URL+"/health", HealthCheckConfig{
		Interval:         30 * time.Millisecond,
		Timeout:          2 * time.Second,
		FailureThreshold: 1,
		HostHeader:       "hc.example.test",
		TLSOpts: OriginTLSOptions{
			VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
			CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_ONLY,
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	go hc.Start(ctx)
	time.Sleep(180 * time.Millisecond)
	cancel()

	if !hc.IsHealthy("pinned-ok") {
		t.Errorf("expected pinned-ok origin to pass HTTPS health check with pinned private CA")
	}
	if hc.IsHealthy("system-only-fail") {
		t.Errorf("expected system-only-fail origin to fail HTTPS health check against private CA")
	}
}

func TestProxy_413IncludesCORSWhenOriginPresent(t *testing.T) {
	origin := newTestOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(origin.Close)
	addr, port := parseHostPort(t, origin.URL)

	store := &mockDomainStore{
		domains: map[string]domainEntry{
			"upload.example.com": {originAddr: addr, originPort: port, maxBody: 32},
		},
	}
	srv := newTestServer(t, store, &mockGeo{}, "edge-test")
	handler := srv.HTTPSHandler()

	// With Origin: emits ACAO: * and Vary: Origin.
	reqCORS := httptest.NewRequest(http.MethodPost, "https://upload.example.com/file", strings.NewReader(strings.Repeat("x", 128)))
	reqCORS.Host = "upload.example.com"
	reqCORS.Header.Set("Origin", "https://app.example.com")
	recCORS := httptest.NewRecorder()
	handler.ServeHTTP(recCORS, reqCORS)
	if recCORS.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", recCORS.Code)
	}
	if recCORS.Header().Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(recCORS.Header().Get("Vary"), "Origin") {
		t.Fatalf("expected ACAO: * and Vary: Origin, got ACAO=%q Vary=%q",
			recCORS.Header().Get("Access-Control-Allow-Origin"), recCORS.Header().Get("Vary"))
	}

	// Without Origin: omits ACAO.
	reqNoOrigin := httptest.NewRequest(http.MethodPost, "https://upload.example.com/file", strings.NewReader(strings.Repeat("x", 128)))
	reqNoOrigin.Host = "upload.example.com"
	recNoOrigin := httptest.NewRecorder()
	handler.ServeHTTP(recNoOrigin, reqNoOrigin)
	if recNoOrigin.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", recNoOrigin.Code)
	}
	if recNoOrigin.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected empty ACAO without Origin, got %q", recNoOrigin.Header().Get("Access-Control-Allow-Origin"))
	}
}
