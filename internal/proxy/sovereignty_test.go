package proxy

import (
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

type stubCertProvider struct {
	calls atomic.Int32
}

func (s *stubCertProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.calls.Add(1)
	return &tls.Certificate{}, nil
}

type stubDomainStore struct {
	domains map[string]*DomainInfo
}

func (s *stubDomainStore) LookupDomain(host string) (*DomainInfo, bool) {
	d, ok := s.domains[host]
	return d, ok
}

func TestSovereignty_HTTPMiddleware_WebSocket_AndTLSCertGuard(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us", Country: "US", Continent: "NA"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", Country: "DE", Continent: "EU"})

	store.SetDomain(&pb.DomainConfig{
		Domain:    "eu.example.test",
		Websocket: true,
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:                pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:           []string{"US"},
			StrictCertResidency: true,
		},
	})
	store.SetDomain(&pb.DomainConfig{
		Domain: "custom421.example.test",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:              pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:         []string{"US"},
			BlockedHttpStatus: 421,
		},
	})

	// 1. SovereigntyMiddleware blocks excluded edge-us with 451 before next runs, allows edge-eu.
	var nextHits atomic.Int32
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	mwUS := SovereigntyMiddleware(store, "edge-us", next)
	recUS := httptest.NewRecorder()
	mwUS.ServeHTTP(recUS, httptest.NewRequest(http.MethodGet, "https://eu.example.test/secret", nil))
	if recUS.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("excluded edge-us status = %d, want 451", recUS.Code)
	}
	if recUS.Header().Get(headerSovereignty) != "excluded-edge" {
		t.Fatalf("missing %s header: %q", headerSovereignty, recUS.Header().Get(headerSovereignty))
	}
	if nextHits.Load() != 0 {
		t.Fatalf("excluded request must not invoke downstream handler")
	}

	// Custom blocked_http_status (421).
	rec421 := httptest.NewRecorder()
	mwUS.ServeHTTP(rec421, httptest.NewRequest(http.MethodGet, "https://custom421.example.test/", nil))
	if rec421.Code != http.StatusMisdirectedRequest {
		t.Fatalf("custom blocked status = %d, want 421", rec421.Code)
	}

	// Compliant edge-eu passes through cleanly.
	mwEU := SovereigntyMiddleware(store, "edge-eu", next)
	recEU := httptest.NewRecorder()
	mwEU.ServeHTTP(recEU, httptest.NewRequest(http.MethodGet, "https://eu.example.test/ok", nil))
	if recEU.Code != http.StatusOK || nextHits.Load() != 1 {
		t.Fatalf("compliant edge-eu failed: code=%d hits=%d", recEU.Code, nextHits.Load())
	}

	// 2. WebSocket upgrades on excluded PoP are also rejected with 451.
	srv, err := New(Config{
		Store:       &stubDomainStore{domains: map[string]*DomainInfo{"eu.example.test": {Domain: "eu.example.test", Websocket: true}}},
		Sovereignty: store,
		NodeID:      "edge-us",
		Logger:      slog.Default(),
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	wsReq := httptest.NewRequest(http.MethodGet, "https://eu.example.test/ws", nil)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	recWS := httptest.NewRecorder()
	srv.WithWebSocketRouter(next, next).ServeHTTP(recWS, wsReq)
	if recWS.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("excluded WebSocket status = %d, want 451", recWS.Code)
	}

	// 3. SovereigntyCertProvider rejects TLS GetCertificate on excluded edge-us BEFORE calling inner.
	innerCerts := &stubCertProvider{}
	cpUS := SovereigntyCertProvider(innerCerts, store, "edge-us")
	_, tlsErr := cpUS.GetCertificate(&tls.ClientHelloInfo{ServerName: "eu.example.test"})
	if tlsErr == nil || !strings.Contains(tlsErr.Error(), "unrecognized_name") {
		t.Fatalf("expected unrecognized_name on excluded edge-us, got %v", tlsErr)
	}
	if innerCerts.calls.Load() != 0 {
		t.Fatalf("excluded TLS handshake must not touch inner certstore")
	}

	// Compliant edge-eu succeeds.
	cpEU := SovereigntyCertProvider(innerCerts, store, "edge-eu")
	if _, err := cpEU.GetCertificate(&tls.ClientHelloInfo{ServerName: "eu.example.test"}); err != nil {
		t.Fatalf("compliant edge-eu GetCertificate failed: %v", err)
	}
	if innerCerts.calls.Load() != 1 {
		t.Fatalf("expected 1 inner certstore call on compliant edge-eu, got %d", innerCerts.calls.Load())
	}
}
