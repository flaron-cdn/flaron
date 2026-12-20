package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/flaron-cdn/flaron/internal/cache"
	"github.com/flaron-cdn/flaron/internal/comet"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestCometPipelineWiring_SkipsRAMCacheAndServesFromDisk(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fake-png-payload"))
	}))
	defer upstream.Close()

	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{
		Domain:            "media.example.com",
		CacheEnabled:      true,
		CometProfile:      "media-cdn",
		CometPathPrefixes: []string{"/files/"},
	})

	mgr, err := comet.NewManager(comet.Config{
		DataDir:          t.TempDir(),
		NodeID:           "edge-1",
		MaxBytes:         16 << 20,
		DisableSSRFCheck: true,
		Logger:           slog.Default(),
	})
	if err != nil {
		t.Fatalf("comet.NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	mgr.SetProfiles([]*pb.CometProfile{{
		Name:         "media-cdn",
		Enabled:      true,
		UpstreamUrls: []string{upstream.URL},
	}})
	mgr.SetDomainBindings([]comet.DomainBinding{{
		Domain:       "media.example.com",
		Profile:      "media-cdn",
		PathPrefixes: []string{"/files/"},
	}})

	ramCache := cache.New(cache.DefaultConfig())
	defer ramCache.Close()
	ramCache.SetSkipFunc(mgr.MatchesRequest)

	originFallbackHits := 0
	terminal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originFallbackHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-fallback"))
	})

	handler := buildEdgePipelineWithStore(
		nil, nil, nil, nil, nil, nil, nil, nil,
		ramCache,
		&storeCacheChecker{store: store},
		mgr,
		nil,
		nil,
		&proxyDomainStore{store: store},
		terminal,
		slog.Default(),
	)

	// 1. Comet-matched path bypasses RAM cache and serves MISS -> HIT from Comet disk store.
	for i, wantStatus := range []string{comet.StatusMISS, comet.StatusHIT} {
		req := httptest.NewRequest(http.MethodGet, "https://media.example.com/files/pic.png", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("req %d: expected 200, got %d", i, rec.Code)
		}
		if got := rec.Header().Get(comet.HeaderCometStatus); got != wantStatus {
			t.Fatalf("req %d: X-Comet-Status = %q, want %q", i, got, wantStatus)
		}
		if got := rec.Header().Get("X-Cache-Status"); got != "" {
			t.Fatalf("req %d: expected RAM cache skipped (empty X-Cache-Status), got %q", i, got)
		}
	}
	if upstreamHits != 1 || originFallbackHits != 0 {
		t.Fatalf("expected 1 Comet upstream hit and 0 terminal hits, got upstream=%d terminal=%d", upstreamHits, originFallbackHits)
	}

	// 2. Non-matching path falls through to terminal origin handler.
	reqOther := httptest.NewRequest(http.MethodGet, "https://media.example.com/api/info", nil)
	recOther := httptest.NewRecorder()
	handler.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK || originFallbackHits != 1 {
		t.Fatalf("expected non-Comet path to fall through to terminal, code=%d hits=%d", recOther.Code, originFallbackHits)
	}

	// 3. cometFanoutAdapter reports local stats and purges cleanly.
	fanout := buildCometFanout(nil, "edge-1", mgr, nil, nil)
	nodes, errs := fanout.QueryCometStats(context.Background(), "all")
	if len(errs) != 0 || len(nodes) != 1 || nodes[0].Hits != 1 || nodes[0].Misses != 1 {
		t.Fatalf("unexpected QueryCometStats: nodes=%+v errs=%+v", nodes, errs)
	}
	purged, edges, err := fanout.PurgeComet(context.Background(), "media-cdn", "/files/")
	if err != nil || purged != 1 || edges["edge-1"] != "ok (1)" {
		t.Fatalf("unexpected PurgeComet: purged=%d edges=%+v err=%v", purged, edges, err)
	}

	// 4. runtimeReloader updates Comet enabled + limits from GlobalSettings and EdgeNode live.
	reloader := &runtimeReloader{
		nodeID:           "edge-1",
		cometMgr:         mgr,
		envCometEnabled:  true,
		envCometMaxBytes: 16 << 20,
		logger:           slog.Default(),
	}
	reloader.ApplyEdgeNode(&pb.EdgeNode{
		Id:                 "edge-1",
		CometEnabled:       pb.TriState_TRI_STATE_DISABLED,
		CometCacheMaxBytes: 32 << 20,
		CometCacheMaxFiles: 500,
	})
	if mgr.Enabled() {
		t.Fatalf("expected Comet disabled after EdgeNode override")
	}
	gotBytes, gotFiles := mgr.Limits()
	if gotBytes != 32<<20 || gotFiles != 500 {
		t.Fatalf("expected Comet limits (32MiB, 500), got (%d, %d)", gotBytes, gotFiles)
	}
}
