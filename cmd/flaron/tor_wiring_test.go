package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/proxy"
	"github.com/flaron-cdn/flaron/internal/tor"
)

func TestTorWiring_ControllerAdapterAndPipelines(t *testing.T) {
	cfgStore := config.NewStore()
	cfgStore.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu-1", Country: "DE", Continent: "EU"})
	cfgStore.SetEdgeNode(&pb.EdgeNode{Id: "edge-us-1", Country: "US", Continent: "NA"})

	mgr, err := tor.NewManager(tor.ManagerConfig{
		DataDir:       t.TempDir(),
		NodeID:        "edge-eu-1",
		ClusterSecret: []byte("tor-wiring-test-secret-0123456789"),
		Store:         cfgStore,
		Logger:        slog.Default(),
	})
	if err != nil {
		t.Fatalf("tor.NewManager: %v", err)
	}

	ctrl := newTorControllerAdapter(cfgStore, "edge-eu-1", mgr, nil, nil)
	onionAddr, err := ctrl.GenerateAndStoreKey(context.Background(), &pb.OnionServiceConfig{
		Id:         "main-onion",
		BaseDomain: "example.com",
	})
	if err != nil {
		t.Fatalf("GenerateAndStoreKey: %v", err)
	}
	if !ctrl.HasKey("main-onion") {
		t.Fatalf("expected HasKey(main-onion) == true")
	}

	cfgStore.SetOnionService(&pb.OnionServiceConfig{
		Id:                     "main-onion",
		Name:                   "Example Onion",
		Enabled:                true,
		OnionAddress:           onionAddr,
		BaseDomain:             "example.com",
		AdvertiseOnionLocation: true,
		IncludeSubdomains:      true,
		KeyVersion:             1,
	})
	if active := ctrl.ActiveNodeID("main-onion"); active == "" {
		t.Fatalf("expected non-empty ActiveNodeID for main-onion")
	}

	// ResolveOnionBalanceNodes delegates to tor.Manager for auto & pinned lists.
	obAuto := ctrl.ResolveOnionBalanceNodes(&pb.OnionServiceConfig{
		Id:                  "main-onion",
		Enabled:             true,
		OnionbalanceEnabled: true,
	})
	if len(obAuto) != 2 {
		t.Fatalf("expected 2 auto OnionBalance backends, got %v", obAuto)
	}
	obPinned := ctrl.ResolveOnionBalanceNodes(&pb.OnionServiceConfig{
		Id:                  "main-onion",
		Enabled:             true,
		OnionbalanceEnabled: true,
		OnionbalanceNodes:   []string{"edge-us-1"},
	})
	if len(obPinned) != 1 || obPinned[0] != "edge-us-1" {
		t.Fatalf("expected pinned [edge-us-1], got %v", obPinned)
	}

	// convertTorNodeStatus maps OBBackendAddress and nested OnionBalance status.
	mapped := convertTorNodeStatus(tor.NodeStatus{
		NodeID:           "edge-eu-1",
		Connected:        true,
		OBBackendAddress: "backendexample234567234567234567234567234567234567234567.onion",
		ActiveServices: []tor.ActiveServiceStatus{
			{
				ID:           "main-onion",
				OnionAddress: onionAddr,
				Active:       true,
				OnionBalance: &tor.OnionBalanceStatus{
					Mode:              "onionbalance",
					CoordinatorNodeID: "edge-eu-1",
					BackendCount:      2,
					HealthyBackends:   2,
					IntroPointCount:   6,
					LastPublishedAt:   "2026-12-19T00:00:00Z",
					Backends: []tor.OnionBalanceBackendStatus{
						{
							NodeID:         "edge-eu-1",
							BackendAddress: "backendexample234567234567234567234567234567234567234567.onion",
							Healthy:        true,
							IntroPoints:    3,
							LastFetchedAt:  "2026-12-19T00:00:00Z",
						},
					},
				},
			},
		},
	})
	if mapped.OBBackendAddress == "" || len(mapped.ActiveServices) != 1 || mapped.ActiveServices[0].OnionBalance == nil {
		t.Fatalf("convertTorNodeStatus dropped OnionBalance fields: %+v", mapped)
	}
	if mapped.ActiveServices[0].OnionBalance.IntroPointCount != 6 || len(mapped.ActiveServices[0].OnionBalance.Backends) != 1 {
		t.Fatalf("convertTorNodeStatus dropped OnionBalance backends: %+v", mapped.ActiveServices[0].OnionBalance)
	}

	// FleetStatus returns local node status cleanly.
	fleet, err := ctrl.FleetStatus(context.Background(), "edge-eu-1")
	if err != nil || len(fleet.Nodes) != 1 || fleet.Nodes[0].NodeID != "edge-eu-1" {
		t.Fatalf("unexpected FleetStatus: %+v err=%v", fleet, err)
	}

	// Clearnet pipeline injects Onion-Location header on HTTPS GET and strips spoofed X-Flaron-Tor.
	eng := analytics.New(analytics.Config{NodeID: "edge-eu-1"})
	ts := time.Now().UTC()
	eng.SetNow(ts)

	var sawTorClearnet string
	clearnetH := buildEdgePipelineWithTor(
		eng, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, mgr, false,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawTorClearnet = r.Header.Get(tor.HeaderFlaronTor)
			w.WriteHeader(http.StatusOK)
		}),
		slog.Default(),
	)
	reqClear := httptest.NewRequest(http.MethodGet, "https://example.com/hello", nil)
	reqClear.Host = "example.com"
	reqClear.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	reqClear.Header.Set("X-Flaron-Tor", "onion") // spoof attempt must be stripped
	recClear := httptest.NewRecorder()
	clearnetH.ServeHTTP(recClear, reqClear)
	if sawTorClearnet != "" {
		t.Fatalf("spoofed X-Flaron-Tor header was not stripped on clearnet: %q", sawTorClearnet)
	}
	if gotLoc := recClear.Header().Get("Onion-Location"); gotLoc != "http://"+onionAddr+"/hello" {
		t.Fatalf("expected Onion-Location http://%s/hello, got %q", onionAddr, gotLoc)
	}

	// Loopback .onion pipeline preserves authoritative X-Flaron-Tor: onion across ScrubIngressHeaders
	// and increments analytics TorOnionRequests.
	var sawTorOnion, sawHost, sawProto string
	onionInner := buildEdgePipelineWithTor(
		eng, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, true,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawTorOnion = r.Header.Get(tor.HeaderFlaronTor)
			sawHost = r.Host
			sawProto = r.Header.Get("X-Forwarded-Proto")
			w.WriteHeader(http.StatusOK)
		}),
		slog.Default(),
	)
	onionH := proxy.ScrubIngressHeaders(mgr.OnionHandler(onionInner))
	reqOnion := httptest.NewRequest(http.MethodGet, "http://"+onionAddr+"/docs", nil)
	reqOnion.Host = onionAddr
	reqOnion.Header.Set("X-Flaron-Internal-Spoof", "bad")
	recOnion := httptest.NewRecorder()
	onionH.ServeHTTP(recOnion, reqOnion)
	if recOnion.Code != http.StatusOK || sawTorOnion != "onion" || sawHost != "example.com" || sawProto != "https" {
		t.Fatalf("unexpected onion inbound handling: code=%d tor=%q host=%q proto=%q",
			recOnion.Code, sawTorOnion, sawHost, sawProto)
	}
	eng.Flush()
	buckets := eng.Query(ts.Add(-time.Minute), ts.Add(time.Minute), analytics.Tier1Min)
	if len(buckets) == 0 || buckets[0].TorOnionRequests != 1 {
		t.Fatalf("expected TorOnionRequests=1 in analytics bucket, got %+v", buckets)
	}

	// Sovereignty reconciler immediately scrubs .onion private key when node becomes excluded.
	cfgStore.SetOnionService(&pb.OnionServiceConfig{
		Id:           "main-onion",
		Enabled:      true,
		OnionAddress: onionAddr,
		BaseDomain:   "example.com",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:                pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:           []string{"DE"},
			StrictCertResidency: true,
		},
	})
	rec := newSovereigntyResidencyReconciler(cfgStore, "edge-eu-1", nil, nil, nil, mgr, slog.Default())
	rec.Reconcile()
	if ctrl.HasKey("main-onion") {
		t.Fatalf("expected main-onion private key scrubbed when edge-eu-1 became excluded")
	}
}
