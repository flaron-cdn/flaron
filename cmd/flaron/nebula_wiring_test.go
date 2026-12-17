package main

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/nebula"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
	"github.com/flaron-cdn/flaron/internal/proxy"
)

func TestEdgePipeline_NebulaStandaloneServesFilesAndSPAFallback(t *testing.T) {
	cfgStore := config.NewStore()
	blobStore, err := nebulastore.New(t.TempDir())
	if err != nil {
		t.Fatalf("nebulastore.New: %v", err)
	}

	helloBody := []byte("hello from nebula static site")
	indexBody := []byte("<!doctype html><html><body>SPA Shell</body></html>")
	helloSum := sha256.Sum256(helloBody)
	indexSum := sha256.Sum256(indexBody)
	helloHash := hex.EncodeToString(helloSum[:])
	indexHash := hex.EncodeToString(indexSum[:])

	if err := blobStore.PutBytes(helloHash, helloBody); err != nil {
		t.Fatalf("PutBytes hello: %v", err)
	}
	if err := blobStore.PutBytes(indexHash, indexBody); err != nil {
		t.Fatalf("PutBytes index: %v", err)
	}

	const site = "static.example.test"
	cfgStore.SetDomain(&pb.DomainConfig{
		Domain: site,
		Nebula: &pb.NebulaConfig{
			Enabled:         true,
			SpaFallbackPath: "/index.html",
		},
	})
	cfgStore.SetNebulaDeployment(&pb.NebulaDeployment{
		SiteId:       site,
		ManifestHash: "manifest-v1",
		Files: []*pb.NebulaFile{
			{RequestPath: "/hello.txt", ContentHash: helloHash, ContentType: "text/plain; charset=utf-8", Size: int64(len(helloBody))},
			{RequestPath: "/index.html", ContentHash: indexHash, ContentType: "text/html; charset=utf-8", Size: int64(len(indexBody))},
		},
	})

	proxySrv, err := proxy.New(proxy.Config{
		Store:  &proxyDomainStore{store: cfgStore},
		NodeID: "edge-test",
		Logger: slog.Default(),
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	nebulaMW := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfgStore,
		Blobs:  blobStore,
		Logger: slog.Default(),
	})

	handler := buildEdgePipelineFull(
		nil, nil, nil,
		nil, nil, nil, nil, nil,
		nil, nil,
		nebulaMW,
		nil,
		proxySrv.HTTPSHandler(),
		slog.Default(),
	)

	// 1. Direct static asset with non-443 Host port returns 200 OK (never hits proxy 502).
	reqHello := httptest.NewRequest(http.MethodGet, "https://static.example.test:18443/hello.txt", nil)
	reqHello.Host = "static.example.test:18443"
	recHello := httptest.NewRecorder()
	handler.ServeHTTP(recHello, reqHello)
	if recHello.Code != http.StatusOK || recHello.Body.String() != string(helloBody) {
		t.Fatalf("GET /hello.txt: got %d %q, want 200 %q", recHello.Code, recHello.Body.String(), string(helloBody))
	}

	// 2. Unknown nested path serves SPA fallback /index.html with 200 OK.
	reqSPA := httptest.NewRequest(http.MethodGet, "https://static.example.test:18443/dashboard/nested/route", nil)
	reqSPA.Host = "static.example.test:18443"
	recSPA := httptest.NewRecorder()
	handler.ServeHTTP(recSPA, reqSPA)
	if recSPA.Code != http.StatusOK || recSPA.Body.String() != string(indexBody) {
		t.Fatalf("GET /dashboard/nested/route: got %d %q, want 200 %q", recSPA.Code, recSPA.Body.String(), string(indexBody))
	}
}
