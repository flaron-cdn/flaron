package proxy

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/pipeline"
)

// makeWildcardOnlyCAAndLeaf creates a private CA and leaf cert whose ONLY DNS
// SAN is "*.example.test" (explicitly excluding apex "example.test").
func makeWildcardOnlyCAAndLeaf(t *testing.T, wildcardSAN string) ([]byte, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Wildcard Test Root CA"},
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
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: wildcardSAN},
		DNSNames:     []string{wildcardSAN}, // Strictly wildcard-only (no apex SAN!)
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
	certPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load leaf keypair: %v", err)
	}
	return caPEM, pair
}

func TestWildcardUpstreamSNI_StrictTLSAgainstWildcardOnlyOrigin_HTTPAndWebSocket(t *testing.T) {
	caPEM, leafCert := makeWildcardOnlyCAAndLeaf(t, "*.example.test")

	originSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sni := ""
		if r.TLS != nil {
			sni = r.TLS.ServerName
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"X-Observed-SNI: " + sni + "\r\n\r\n")
			_ = rw.Flush()
			return
		}
		w.Header().Set("X-Observed-SNI", sni)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("sni=" + sni))
	}))
	originSrv.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	originSrv.StartTLS()
	defer originSrv.Close()

	host, portStr, err := net.SplitHostPort(originSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	trustStore := NewOriginCATrustStore("edge-1")
	trustStore.Reload([]*pb.TrustedOriginCA{
		{Id: "ca-wild", Name: "Wildcard Test CA", Pem: string(caPEM)},
	})

	domainStore := &stubSecHeadersDomainStore{
		domains: map[string]*DomainInfo{
			"*.example.test": {
				Domain:              "*.example.test",
				Wildcard:            true,
				Websocket:           true,
				OriginAddr:          host,
				OriginPort:          int32(port),
				OriginTLS:           true,
				OriginTLSVerifyMode: pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
				OriginCATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY,
				OriginTrustedCAIDs:  []string{"ca-wild"},
			},
		},
	}

	srv, err := New(Config{
		Store:                      domainStore,
		OriginCATrust:              trustStore,
		DefaultOriginTLSVerifyMode: pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	// 1. Standard HTTPS proxy request to wildcard subdomain succeeds under STRICT TLS
	//    against a wildcard-only origin cert (no apex SAN).
	req := httptest.NewRequest(http.MethodGet, "https://app.example.test/hello", nil)
	req.Host = "app.example.test"
	rec := httptest.NewRecorder()
	srv.HTTPSHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("wildcard HTTP proxy: expected 200 OK, got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Observed-SNI"); got != "app.example.test" {
		t.Fatalf("wildcard HTTP upstream SNI = %q, want %q", got, "app.example.test")
	}

	// 2. WebSocket upgrade to wildcard subdomain also uses the validated request host SNI.
	edgeSrv := httptest.NewServer(srv.WithWebSocketRouter(srv.HTTPSHandler(), srv.WebSocketOriginHandler()))
	defer edgeSrv.Close()

	conn, err := net.DialTimeout("tcp", edgeSrv.Listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial edge: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	rawWSReq := "GET /ws HTTP/1.1\r\n" +
		"Host: ws.example.test\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	if _, err := io.WriteString(conn, rawWSReq); err != nil {
		t.Fatalf("write ws upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read ws response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("wildcard WebSocket upgrade: expected 101, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Observed-SNI"); got != "ws.example.test" {
		t.Fatalf("wildcard WebSocket upstream SNI = %q, want %q", got, "ws.example.test")
	}
}

func TestWildcardUpstreamSNI_ExplicitOriginSNIOverridesRequestHost(t *testing.T) {
	caPEM, leafCert := makeWildcardOnlyCAAndLeaf(t, "*.example.test")
	originSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sni := ""
		if r.TLS != nil {
			sni = r.TLS.ServerName
		}
		w.Header().Set("X-Observed-SNI", sni)
		w.WriteHeader(http.StatusOK)
	}))
	originSrv.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	originSrv.StartTLS()
	defer originSrv.Close()

	host, portStr, _ := net.SplitHostPort(originSrv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	trustStore := NewOriginCATrustStore("edge-1")
	trustStore.Reload([]*pb.TrustedOriginCA{{Id: "ca-wild", Name: "Wildcard CA", Pem: string(caPEM)}})

	domainStore := &stubSecHeadersDomainStore{
		domains: map[string]*DomainInfo{
			"*.example.test": {
				Domain:              "*.example.test",
				Wildcard:            true,
				OriginAddr:          host,
				OriginPort:          int32(port),
				OriginTLS:           true,
				OriginSNI:           "pinned.example.test",
				OriginTLSVerifyMode: pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
			},
		},
	}

	srv, err := New(Config{
		Store:         domainStore,
		OriginCATrust: trustStore,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://random-sub.example.test/", nil)
	req.Host = "random-sub.example.test"
	rec := httptest.NewRecorder()
	srv.HTTPSHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if got := rec.Header().Get("X-Observed-SNI"); got != "pinned.example.test" {
		t.Fatalf("expected explicit OriginSNI pinned.example.test, got %q", got)
	}
	if got := srv.wildcardTransportCount(); got != 0 {
		t.Fatalf("expected explicit OriginSNI not to occupy wildcard LRU, got count=%d", got)
	}
}

func TestWildcardTransportCache_BoundedUnderRandomSubdomainFlood(t *testing.T) {
	srv, err := New(Config{
		Store: &stubSecHeadersDomainStore{},
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	domain := &DomainInfo{
		Domain:     "*.example.test",
		Wildcard:   true,
		OriginAddr: "127.0.0.1",
		OriginPort: 8443,
		OriginTLS:  true,
	}

	const floodCount = 220
	var wg sync.WaitGroup
	for i := 0; i < floodCount; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("https://sub%d.example.test/", idx), nil)
			req.Host = fmt.Sprintf("sub%d.example.test", idx)
			target, opts, ok := srv.resolveProxyTarget(req, domain)
			if !ok {
				t.Errorf("resolveProxyTarget failed for sub%d", idx)
				return
			}
			if !opts.wildcardSNI || opts.serverName != req.Host {
				t.Errorf("sub%d: got wildcardSNI=%v serverName=%q", idx, opts.wildcardSNI, opts.serverName)
				return
			}
			_ = srv.transportForOrigin(target, opts)
		}(i)
	}
	wg.Wait()

	if count := srv.wildcardTransportCount(); count > maxWildcardTransports {
		t.Fatalf("wildcard transport cache exceeded cap %d: got %d", maxWildcardTransports, count)
	}
	if count := srv.wildcardTransportCount(); count == 0 {
		t.Fatalf("expected wildcard transport cache to hold bounded entries, got 0")
	}

	srv.ClearTransports()
	if count := srv.wildcardTransportCount(); count != 0 {
		t.Fatalf("expected wildcard transport cache empty after ClearTransports, got %d", count)
	}
}

func TestSecurityHeadersHookWithStore_WildcardFallbackAndExactOverride(t *testing.T) {
	store := &stubSecHeadersDomainStore{
		domains: map[string]*DomainInfo{
			"*.example.test": {
				Domain:   "*.example.test",
				Wildcard: true,
				SecurityHeaders: &pb.SecurityHeadersConfig{
					Enabled:        pb.TriState_TRI_STATE_ENABLED,
					XFrameOptions:  "DENY",
					ReferrerPolicy: "no-referrer",
				},
			},
			"exact.example.test": {
				Domain: "exact.example.test",
				SecurityHeaders: &pb.SecurityHeadersConfig{
					Enabled: pb.TriState_TRI_STATE_DISABLED,
				},
			},
		},
	}

	chain := pipeline.New(nil, pipeline.WithStaticHook(SecurityHeadersHookWithStore(store)))
	handler := chain.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Wildcard subdomain inherits *.example.test SecurityHeaders.
	recSub := httptest.NewRecorder()
	handler.ServeHTTP(recSub, httptest.NewRequest(http.MethodGet, "https://sub.example.test/", nil))
	if got := recSub.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("wildcard subdomain X-Frame-Options = %q, want DENY", got)
	}
	if got := recSub.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("wildcard subdomain Referrer-Policy = %q, want no-referrer", got)
	}

	// Exact subdomain config overrides wildcard config.
	recExact := httptest.NewRecorder()
	handler.ServeHTTP(recExact, httptest.NewRequest(http.MethodGet, "https://exact.example.test/", nil))
	if got := recExact.Header().Get("X-Frame-Options"); got != "" {
		t.Errorf("exact subdomain should disable headers, got X-Frame-Options=%q", got)
	}
}
