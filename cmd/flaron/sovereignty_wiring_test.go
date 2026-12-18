package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/cache"
	"github.com/flaron-cdn/flaron/internal/certstore"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/pipeline"
)

type staticCacheChecker struct{}

func (staticCacheChecker) IsCacheEnabled(string) bool    { return true }
func (staticCacheChecker) CacheTTL(string) time.Duration { return time.Minute }

func TestSovereigntyWiring_TLSProviderAndActiveReconciler(t *testing.T) {
	cfgStore := config.NewStore()
	cfgStore.SetEdgeNode(&pb.EdgeNode{Id: "edge-us-1", Country: "US", Continent: "NA"})
	cfgStore.SetEdgeNode(&pb.EdgeNode{Id: "edge-de-1", Country: "DE", Continent: "EU"})
	cfgStore.SetDNSZone(&pb.ZoneConfig{
		Zone: "example.org",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:                 pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:            []string{"US"},
			StrictCertResidency:  true,
			StrictCacheResidency: true,
			FailClosedUnknownGeo: true,
		},
	})
	cfgStore.SetDomain(&pb.DomainConfig{
		Domain: "public.example.net",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode: pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED,
		},
	})

	cs, err := certstore.NewStore(t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatalf("certstore.NewStore: %v", err)
	}
	iss := acme.NewSelfSignedIssuer(24 * time.Hour)
	restrictedBundle, err := iss.Issue(context.Background(), "vault.example.org", nil)
	if err != nil {
		t.Fatalf("Issue restricted: %v", err)
	}
	if _, err := cs.Put("vault.example.org", restrictedBundle); err != nil {
		t.Fatalf("Put restricted: %v", err)
	}
	publicBundle, err := iss.Issue(context.Background(), "public.example.net", nil)
	if err != nil {
		t.Fatalf("Issue public: %v", err)
	}
	if _, err := cs.Put("public.example.net", publicBundle); err != nil {
		t.Fatalf("Put public: %v", err)
	}

	// 1. TLS ClientHello SNI guard rejects excluded edge-us-1 before certstore lookup,
	//    while allowing compliant edge-de-1 and unrestricted domains.
	usProvider := &proxyCertProvider{store: cs, cfgStore: cfgStore, localNodeID: "edge-us-1"}
	if _, err := usProvider.GetCertificate(&tls.ClientHelloInfo{ServerName: "vault.example.org"}); err == nil || !strings.Contains(err.Error(), "unrecognized_name") {
		t.Fatalf("expected tls: unrecognized_name on excluded edge-us-1, got %v", err)
	}
	if _, err := usProvider.GetCertificate(&tls.ClientHelloInfo{ServerName: "public.example.net"}); err != nil {
		t.Fatalf("expected unrestricted cert allowed on edge-us-1, got %v", err)
	}
	deProvider := &proxyCertProvider{store: cs, cfgStore: cfgStore, localNodeID: "edge-de-1"}
	if _, err := deProvider.GetCertificate(&tls.ClientHelloInfo{ServerName: "vault.example.org"}); err != nil {
		t.Fatalf("expected restricted cert allowed on compliant edge-de-1, got %v", err)
	}

	// 2. Populate RAM cache with both a restricted host and an unrestricted host.
	rc := cache.New(cache.DefaultConfig())
	defer rc.Close()
	chain := pipeline.New([]pipeline.Stage{{
		Name: "cache",
		Wrap: func(next http.Handler) http.Handler {
			return rc.Middleware(staticCacheChecker{}, next)
		},
	}})
	mw := chain.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("cached-body"))
	}))
	for _, host := range []string{"vault.example.org", "public.example.net"} {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/asset.js", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
	}

	// 3. Reconciler on excluded edge-us-1 scrubs restricted cert & RAM cache while preserving public.example.net!
	reconciler := newSovereigntyResidencyReconciler(cfgStore, "edge-us-1", cs, rc, nil, nil, slog.Default())
	certsPurged, ramPurged, _ := reconciler.Reconcile()
	if certsPurged != 1 {
		t.Fatalf("expected 1 restricted cert purged on edge-us-1, got %d", certsPurged)
	}
	if ramPurged != 1 {
		t.Fatalf("expected 1 restricted RAM cache entry purged on edge-us-1, got %d", ramPurged)
	}
	if _, err := cs.Get("vault.example.org"); err != certstore.ErrNotFound {
		t.Fatalf("expected vault.example.org scrubbed from certstore, got %v", err)
	}
	if _, err := cs.Get("public.example.net"); err != nil {
		t.Fatalf("expected public.example.net preserved in certstore, got %v", err)
	}

	// 4. storeCertSovereigntyChecker matches Store evaluation.
	checker := &storeCertSovereigntyChecker{store: cfgStore}
	if !checker.StrictCertResidency("vault.example.org") || checker.AllowsCertNode("vault.example.org", "edge-us-1") || !checker.AllowsCertNode("vault.example.org", "edge-de-1") {
		t.Fatalf("storeCertSovereigntyChecker returned unexpected decisions")
	}
}
