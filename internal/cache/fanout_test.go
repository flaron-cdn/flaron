package cache

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClusterFanout_PurgeDomain(t *testing.T) {
	var (
		mu          sync.Mutex
		purgedLocal []string
		purgedPeer1 []string
		purgedPeer2 []string
		allCount    atomic.Int32
	)

	peer1Srv := httptest.NewServer(NewInternalPurgeHandler(
		func(d string) {
			mu.Lock()
			purgedPeer1 = append(purgedPeer1, d)
			mu.Unlock()
		},
		func() { allCount.Add(1) },
	))
	defer peer1Srv.Close()

	peer2Srv := httptest.NewServer(NewInternalPurgeHandler(
		func(d string) {
			mu.Lock()
			purgedPeer2 = append(purgedPeer2, d)
			mu.Unlock()
		},
		func() { allCount.Add(1) },
	))
	defer peer2Srv.Close()

	// Closed server simulates unreachable peer.
	deadSrv := httptest.NewServer(http.NewServeMux())
	deadAddr := strings.TrimPrefix(deadSrv.URL, "http://")
	deadSrv.Close()

	fanout := NewClusterFanout(FanoutConfig{
		LocalNodeID: "edge-01",
		Scheme:      "http",
		Timeout:     2 * time.Second,
		Peers: func() []ClusterPeer {
			return []ClusterPeer{
				{NodeID: "edge-01", InternalAddr: "127.0.0.1:4648"},
				{NodeID: "edge-02", InternalAddr: strings.TrimPrefix(peer1Srv.URL, "http://")},
				{NodeID: "edge-03", InternalAddr: strings.TrimPrefix(peer2Srv.URL, "http://")},
				{NodeID: "edge-04", InternalAddr: deadAddr},
			}
		},
	})

	res := fanout.PurgeDomain(context.Background(), "example.com", func(d string) {
		mu.Lock()
		purgedLocal = append(purgedLocal, d)
		mu.Unlock()
	})

	if res.Domain != "example.com" {
		t.Fatalf("want domain example.com, got %q", res.Domain)
	}
	if len(res.Results) != 4 {
		t.Fatalf("want 4 peer results, got %d: %+v", len(res.Results), res.Results)
	}
	for _, r := range res.Results {
		switch r.NodeID {
		case "edge-01", "edge-02", "edge-03":
			if !r.OK {
				t.Errorf("peer %s expected OK, got error %q", r.NodeID, r.Error)
			}
		case "edge-04":
			if r.OK || r.Error == "" {
				t.Errorf("dead peer edge-04 expected error, got %+v", r)
			}
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(purgedLocal) != 1 || purgedLocal[0] != "example.com" ||
		len(purgedPeer1) != 1 || purgedPeer1[0] != "example.com" ||
		len(purgedPeer2) != 1 || purgedPeer2[0] != "example.com" {
		t.Fatalf("unexpected purge records: local=%v p1=%v p2=%v", purgedLocal, purgedPeer1, purgedPeer2)
	}

	// Wildcard "*" triggers purgeAll on peers.
	fanout.PurgeDomain(context.Background(), "*", nil)
	if got := allCount.Load(); got != 2 {
		t.Fatalf("expected 2 peer PurgeAll calls, got %d", got)
	}
}

func TestClusterFanout_NodeDrainGetAndSet(t *testing.T) {
	var localDraining atomic.Bool
	var peer2Draining atomic.Bool

	peer2Srv := httptest.NewServer(NewInternalDrainHandler(
		"edge-02",
		peer2Draining.Load,
		peer2Draining.Store,
	))
	defer peer2Srv.Close()

	fanout := NewClusterFanout(FanoutConfig{
		LocalNodeID: "edge-01",
		Scheme:      "http",
		Timeout:     2 * time.Second,
		Peers: func() []ClusterPeer {
			return []ClusterPeer{
				{NodeID: "edge-01", InternalAddr: "127.0.0.1:4648"},
				{NodeID: "edge-02", InternalAddr: strings.TrimPrefix(peer2Srv.URL, "http://")},
			}
		},
	})

	// Set local drain.
	st, err := fanout.SetNodeDrain(context.Background(), "edge-01", true, localDraining.Store)
	if err != nil || !st.Draining || !localDraining.Load() {
		t.Fatalf("local set drain failed: st=%+v err=%v", st, err)
	}

	// Set remote peer drain over internal HTTP.
	st, err = fanout.SetNodeDrain(context.Background(), "edge-02", true, localDraining.Store)
	if err != nil || st.NodeID != "edge-02" || !st.Draining || !peer2Draining.Load() {
		t.Fatalf("remote set drain failed: st=%+v err=%v", st, err)
	}

	// Get remote peer drain.
	st, err = fanout.GetNodeDrain(context.Background(), "edge-02", localDraining.Load)
	if err != nil || !st.Draining {
		t.Fatalf("remote get drain failed: st=%+v err=%v", st, err)
	}

	// Undrain remote peer.
	st, err = fanout.SetNodeDrain(context.Background(), "edge-02", false, localDraining.Store)
	if err != nil || st.Draining || peer2Draining.Load() {
		t.Fatalf("remote undrain failed: st=%+v err=%v", st, err)
	}

	// GetAllDrainStatuses reflects both nodes accurately.
	all := fanout.GetAllDrainStatuses(context.Background(), localDraining.Load)
	if len(all) != 2 || all[0].NodeID != "edge-01" || !all[0].Draining || all[1].NodeID != "edge-02" || all[1].Draining {
		t.Fatalf("unexpected GetAllDrainStatuses: %+v", all)
	}

	// Unknown peer returns ErrPeerNotFound.
	_, err = fanout.SetNodeDrain(context.Background(), "edge-missing", true, localDraining.Store)
	if !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound, got %v", err)
	}
}

func TestInternalHandlersValidation(t *testing.T) {
	purgeH := NewInternalPurgeHandler(nil, nil)
	rec := httptest.NewRecorder()
	purgeH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, InternalCachePurgePath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET purge: want 405, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	purgeH.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, InternalCachePurgePath, strings.NewReader(`{"domain":""}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty domain purge: want 400, got %d", rec.Code)
	}

	drainH := NewInternalDrainHandler("edge-01", nil, nil)
	rec = httptest.NewRecorder()
	drainH.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, InternalNodeDrainPath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE drain: want 405, got %d", rec.Code)
	}
}
