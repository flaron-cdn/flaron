package corona

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- WSConnManager ---

func TestWSConnManager_AcquireRelease(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "example.com", MaxWSConnections: 10}

	release, err := mgr.Acquire("example.com", fc)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}

	if mgr.NodeCount() != 1 {
		t.Errorf("node count: got %d, want 1", mgr.NodeCount())
	}
	if mgr.SiteCount("example.com") != 1 {
		t.Errorf("site count: got %d, want 1", mgr.SiteCount("example.com"))
	}

	release()

	if mgr.NodeCount() != 0 {
		t.Errorf("node count after release: got %d, want 0", mgr.NodeCount())
	}
	if mgr.SiteCount("example.com") != 0 {
		t.Errorf("site count after release: got %d, want 0", mgr.SiteCount("example.com"))
	}
}

func TestWSConnManager_DoubleRelease(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "example.com"}

	release, err := mgr.Acquire("example.com", fc)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}

	release()
	release() // should be safe

	if mgr.NodeCount() != 0 {
		t.Errorf("node count after double release: got %d, want 0", mgr.NodeCount())
	}
}

func TestWSConnManager_SiteLimit(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "example.com", MaxWSConnections: 3}

	releases := make([]func(), 0, 3)
	for i := 0; i < 3; i++ {
		rel, err := mgr.Acquire("example.com", fc)
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		releases = append(releases, rel)
	}

	_, err := mgr.Acquire("example.com", fc)
	if err != ErrWSSiteLimit {
		t.Fatalf("expected ErrWSSiteLimit, got %v", err)
	}

	// Other domain should still work
	fcOther := &FlareConfig{Domain: "other.com", MaxWSConnections: 10}
	rel, err := mgr.Acquire("other.com", fcOther)
	if err != nil {
		t.Fatalf("acquire other domain: %v", err)
	}
	rel()

	for _, r := range releases {
		r()
	}
}

func TestWSConnManager_NodeLimit(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 2})
	fc := &FlareConfig{Domain: "a.com", MaxWSConnections: 100}

	r1, err := mgr.Acquire("a.com", fc)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	r2, err := mgr.Acquire("a.com", fc)
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}

	_, err = mgr.Acquire("a.com", fc)
	if err != ErrWSNodeLimit {
		t.Fatalf("expected ErrWSNodeLimit, got %v", err)
	}

	// Different domain also blocked by node limit
	_, err = mgr.Acquire("b.com", fc)
	if err != ErrWSNodeLimit {
		t.Fatalf("expected ErrWSNodeLimit for different domain, got %v", err)
	}

	r1()
	r2()
}

func TestWSConnManager_DefaultLimits(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{})
	if mgr.nodeMax != defaultMaxWSPerNode {
		t.Errorf("node max: got %d, want %d", mgr.nodeMax, defaultMaxWSPerNode)
	}
}

func TestWSConnManager_ConcurrentAcquireRelease(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "example.com", MaxWSConnections: 50}

	var wg sync.WaitGroup
	var acquired atomic.Int32

	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := mgr.Acquire("example.com", fc)
			if err != nil {
				return
			}
			acquired.Add(1)
			time.Sleep(time.Millisecond)
			rel()
			acquired.Add(-1)
		}()
	}

	wg.Wait()

	if mgr.NodeCount() != 0 {
		t.Errorf("node count after all released: got %d, want 0", mgr.NodeCount())
	}
	if mgr.SiteCount("example.com") != 0 {
		t.Errorf("site count after all released: got %d, want 0", mgr.SiteCount("example.com"))
	}
}

func TestWSConnManager_SiteCountEmpty(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	if mgr.SiteCount("nonexistent.com") != 0 {
		t.Errorf("expected 0 for unknown domain, got %d", mgr.SiteCount("nonexistent.com"))
	}
}

func TestWSConnManager_DefaultSiteMax(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 10000})
	fc := &FlareConfig{Domain: "example.com"} // MaxWSConnections = 0 -> default

	if mgr.siteMaxConns(fc) != defaultMaxWSPerSite {
		t.Errorf("default site max: got %d, want %d", mgr.siteMaxConns(fc), defaultMaxWSPerSite)
	}
}

// --- WSSession ---

func TestWSSession_Close_ReleasesSlot(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{
		Domain:           "example.com",
		MaxWSConnections: 10,
	}

	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "conn-1",
		Domain:      "example.com",
		FlareName:   "test-flare",
		ConnMgr:     mgr,
		FlareConfig: fc,
	})
	if err != nil {
		t.Fatalf("new session: %v", err)
	}

	if mgr.SiteCount("example.com") != 1 {
		t.Errorf("site count: got %d, want 1", mgr.SiteCount("example.com"))
	}

	sess.Close()

	if mgr.SiteCount("example.com") != 0 {
		t.Errorf("site count after close: got %d, want 0", mgr.SiteCount("example.com"))
	}
}

func TestWSSession_DoubleClose(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "example.com", MaxWSConnections: 10}

	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "conn-1",
		Domain:      "example.com",
		FlareName:   "test-flare",
		ConnMgr:     mgr,
		FlareConfig: fc,
	})
	if err != nil {
		t.Fatalf("new session: %v", err)
	}

	sess.Close()
	sess.Close() // safe

	if mgr.NodeCount() != 0 {
		t.Errorf("node count after double close: got %d, want 0", mgr.NodeCount())
	}
}

func TestWSSession_HandleEvent_AfterClose(t *testing.T) {
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})
	fc := &FlareConfig{Domain: "example.com", MaxWSConnections: 10}

	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      "conn-1",
		Domain:      "example.com",
		FlareName:   "test-flare",
		ConnMgr:     mgr,
		FlareConfig: fc,
	})
	if err != nil {
		t.Fatalf("new session: %v", err)
	}

	sess.Close()

	err = sess.HandleEvent(context.Background(), WSEvent{
		Type: WSEventMessage,
		Data: []byte("hello"),
	})
	if err != ErrWSSessionExpiry {
		t.Fatalf("expected ErrWSSessionExpiry after close, got %v", err)
	}
}

// --- WSEvent types ---

func TestWSEventType_Values(t *testing.T) {
	tests := []struct {
		typ  WSEventType
		want string
	}{
		{WSEventOpen, "open"},
		{WSEventMessage, "message"},
		{WSEventClose, "close"},
	}
	for _, tc := range tests {
		if string(tc.typ) != tc.want {
			t.Errorf("WSEventType: got %q, want %q", tc.typ, tc.want)
		}
	}
}

// --- DispatchEvent ---

func TestDispatchEvent_FlareNotFound(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("new runtime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	err = DispatchEvent(context.Background(), rt, "nonexistent", WSEvent{
		Type: WSEventOpen,
	})
	if err != ErrFlareNotFound {
		t.Fatalf("expected ErrFlareNotFound, got %v", err)
	}
}

// --- Defaults and constants ---

func TestWSDefaults(t *testing.T) {
	if defaultMaxWSPerSite != 1000 {
		t.Errorf("defaultMaxWSPerSite: got %d, want 1000", defaultMaxWSPerSite)
	}
	if defaultMaxWSPerNode != 50000 {
		t.Errorf("defaultMaxWSPerNode: got %d, want 50000", defaultMaxWSPerNode)
	}
	if defaultWSSessionMax != 3600*time.Second {
		t.Errorf("defaultWSSessionMax: got %v, want 3600s", defaultWSSessionMax)
	}
	if defaultWSIdleTimeout != 300*time.Second {
		t.Errorf("defaultWSIdleTimeout: got %v, want 300s", defaultWSIdleTimeout)
	}
}
