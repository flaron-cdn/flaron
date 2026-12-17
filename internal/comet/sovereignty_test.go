package comet

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestComet_Sovereignty_CacheResidency_PeerCNBlock_AndActivePurge(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/webp")
		_, _ = w.Write([]byte("sovereign-media-bytes"))
	}))
	defer upstream.Close()

	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", Country: "DE", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us", Country: "US", Continent: "NA"})
	store.SetDomain(&pb.DomainConfig{
		Domain: "eu-media.example.test",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:                 pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:            []string{"US"},
			StrictCacheResidency: true,
		},
	})

	profile := &pb.CometProfile{
		Name:              "eu-media",
		Enabled:           true,
		UpstreamUrls:      []string{upstream.URL},
		PeerShieldEnabled: true,
	}

	// 1. Excluded edge-us refuses to match or cache eu-media.example.test.
	mgrUS := newTestManager(t, func(cfg *Config) {
		cfg.NodeID = "edge-us"
		cfg.Sovereignty = store
	})
	mgrUS.SetProfiles([]*pb.CometProfile{profile})
	mgrUS.SetDomainBindings([]DomainBinding{{Domain: "eu-media.example.test", Profile: "eu-media"}})

	reqUS := httptest.NewRequest(http.MethodGet, "https://eu-media.example.test/pic.webp", nil)
	if mgrUS.MatchesRequest(reqUS) {
		t.Fatal("excluded edge-us must not match restricted Comet route")
	}

	// 2. Compliant edge-eu caches normally, excludes edge-us from selectShieldPeers,
	//    and returns 403 Forbidden on ServeInternalBlob when caller CN is flaron-edge-us!
	mgrEU := newTestManager(t, func(cfg *Config) {
		cfg.NodeID = "edge-eu"
		cfg.Sovereignty = store
		cfg.PeerResolver = &stubPeerResolver{
			peers: []PeerNode{
				{ID: "edge-us", InternalAddr: "127.0.0.1:4648", ShieldEligible: true},
			},
		}
		cfg.PeerHTTPClient = &http.Client{}
	})
	mgrEU.SetProfiles([]*pb.CometProfile{profile})
	mgrEU.SetDomainBindings([]DomainBinding{{Domain: "eu-media.example.test", Profile: "eu-media"}})

	// selectShieldPeers must filter out excluded edge-us.
	key := CacheKey("eu-media", "/pic.webp")
	if peers := mgrEU.selectShieldPeers(profile, "eu-media.example.test", key); len(peers) != 0 {
		t.Fatalf("expected excluded edge-us omitted from shield peers, got %+v", peers)
	}

	// Warm blob on compliant edge-eu.
	recEU := httptest.NewRecorder()
	mgrEU.Middleware(http.NotFoundHandler()).ServeHTTP(recEU, httptest.NewRequest(http.MethodGet, "https://eu-media.example.test/pic.webp", nil))
	if recEU.Code != http.StatusOK || mgrEU.Stats().CachedFiles != 1 {
		t.Fatalf("edge-eu warm failed: code=%d files=%d", recEU.Code, mgrEU.Stats().CachedFiles)
	}

	// Internal peer pull from excluded caller CN edge-us.flaron.internal -> 403 Forbidden!
	reqPeerUS := httptest.NewRequest(http.MethodGet, InternalBlobPath+"?key="+key, nil)
	reqPeerUS.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "edge-us.flaron.internal"}}},
	}
	recPeerUS := httptest.NewRecorder()
	mgrEU.ServeInternalBlob(recPeerUS, reqPeerUS)
	if recPeerUS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for excluded peer CN, got %d", recPeerUS.Code)
	}

	// Internal peer pull from compliant caller CN edge-eu.flaron.internal -> 200 OK!
	reqPeerEU := httptest.NewRequest(http.MethodGet, InternalBlobPath+"?key="+key, nil)
	reqPeerEU.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "edge-eu.flaron.internal"}}},
	}
	recPeerEU := httptest.NewRecorder()
	mgrEU.ServeInternalBlob(recPeerEU, reqPeerEU)
	if recPeerEU.Code != http.StatusOK || recPeerEU.Body.String() != "sovereign-media-bytes" {
		t.Fatalf("expected 200 OK for compliant peer CN, got code=%d body=%q", recPeerEU.Code, recPeerEU.Body.String())
	}

	// 3. Policy flips to DENY DE -> PurgeExcludedDomains() immediately scrubs disk blobs on edge-eu!
	store.SetDomain(&pb.DomainConfig{
		Domain: "eu-media.example.test",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:                 pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:            []string{"DE"},
			StrictCacheResidency: true,
		},
	})
	if purged := mgrEU.PurgeExcludedDomains(); purged != 1 {
		t.Fatalf("PurgeExcludedDomains() = %d, want 1", purged)
	}
	if mgrEU.Stats().CachedFiles != 0 {
		t.Fatalf("expected 0 cached files after sovereignty purge, got %d", mgrEU.Stats().CachedFiles)
	}
}
