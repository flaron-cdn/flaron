package corona

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestWSRouter_FallbackWhenNoFlare(t *testing.T) {
	store := NewFlareStore()
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})

	var fallbackCalled atomic.Bool
	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalled.Store(true)
		w.WriteHeader(http.StatusOK)
	})

	router := NewWSRouter(WSRouterConfig{
		Store:    store,
		ConnMgr:  mgr,
		Fallback: fallback,
	})

	req := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if !fallbackCalled.Load() {
		t.Fatal("expected fallback to be called when no flare matches")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status: got %d, want 200", rec.Code)
	}
}

func TestWSRouter_FallbackWhenFlareNotWS(t *testing.T) {
	store := NewFlareStore()
	store.SetFlare(&FlareConfig{
		Name:    "http-only",
		Domain:  "example.com",
		Enabled: true,
		Routes: []FlareRoute{
			{Path: "/ws", Method: "*"},
		},
		RequiresWebSocket: false, // not a WS flare
	})
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})

	var fallbackCalled atomic.Bool
	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalled.Store(true)
		w.WriteHeader(http.StatusOK)
	})

	router := NewWSRouter(WSRouterConfig{
		Store:    store,
		ConnMgr:  mgr,
		Fallback: fallback,
	})

	req := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if !fallbackCalled.Load() {
		t.Fatal("expected fallback when matching flare is not WS-capable")
	}
}

func TestWSRouter_FallbackWhenFlareDisabled(t *testing.T) {
	store := NewFlareStore()
	store.SetFlare(&FlareConfig{
		Name:    "ws-disabled",
		Domain:  "example.com",
		Enabled: false,
		Routes: []FlareRoute{
			{Path: "/ws", Method: "*"},
		},
		RequiresWebSocket: true,
	})
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})

	var fallbackCalled atomic.Bool
	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalled.Store(true)
	})

	router := NewWSRouter(WSRouterConfig{
		Store:    store,
		ConnMgr:  mgr,
		Fallback: fallback,
	})

	req := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if !fallbackCalled.Load() {
		t.Fatal("expected fallback when matching flare is disabled")
	}
}

func TestWSRouter_NotFoundWhenNoFallback(t *testing.T) {
	store := NewFlareStore()
	mgr := NewWSConnManager(WSConnManagerConfig{NodeMax: 100})

	router := NewWSRouter(WSRouterConfig{
		Store:   store,
		ConnMgr: mgr,
	})

	req := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status: got %d, want 404", rec.Code)
	}
}

func TestWSRouter_MatchFlare(t *testing.T) {
	store := NewFlareStore()
	wsFlare := &FlareConfig{
		Name:              "ws-flare",
		Domain:            "example.com",
		Enabled:           true,
		RequiresWebSocket: true,
		Routes: []FlareRoute{
			{Path: "/ws", Method: "GET"},
		},
	}
	store.SetFlare(wsFlare)

	router := NewWSRouter(WSRouterConfig{Store: store})

	if got := router.matchFlare("example.com", "/ws", "GET"); got == nil || got.Name != "ws-flare" {
		t.Errorf("matchFlare(/ws): got %v, want ws-flare", got)
	}
	if got := router.matchFlare("example.com", "/other", "GET"); got != nil {
		t.Errorf("matchFlare(/other): expected nil, got %v", got)
	}
	if got := router.matchFlare("other.com", "/ws", "GET"); got != nil {
		t.Errorf("matchFlare wrong domain: expected nil, got %v", got)
	}
}

func TestFormatConnID_UniqueAndFormatted(t *testing.T) {
	cases := []struct {
		n    uint64
		want string
	}{
		{0, "ws-0000000000000000"},
		{1, "ws-0000000000000001"},
		{0xff, "ws-00000000000000ff"},
		{0xdeadbeef, "ws-00000000deadbeef"},
		{0xffffffffffffffff, "ws-ffffffffffffffff"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			got := formatConnID(tc.n)
			if got != tc.want {
				t.Errorf("formatConnID(%d): got %q, want %q", tc.n, got, tc.want)
			}
			if !strings.HasPrefix(got, "ws-") {
				t.Errorf("formatConnID: missing ws- prefix: %q", got)
			}
			if len(got) != 19 {
				t.Errorf("formatConnID: length %d, want 19", len(got))
			}
		})
	}
}

func TestWSRouter_NewConnIDMonotonicAndUnique(t *testing.T) {
	r := &WSRouter{}
	const n = 1000
	seen := make(map[string]struct{}, n)
	for i := 0; i < n; i++ {
		id := r.newConnID()
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate conn id: %s", id)
		}
		seen[id] = struct{}{}
	}
}

func TestWSRouter_NewConnIDConcurrent(t *testing.T) {
	r := &WSRouter{}
	const goroutines = 16
	const perGoroutine = 200

	var mu sync.Mutex
	seen := make(map[string]struct{}, goroutines*perGoroutine)

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			ids := make([]string, perGoroutine)
			for j := 0; j < perGoroutine; j++ {
				ids[j] = r.newConnID()
			}
			mu.Lock()
			for _, id := range ids {
				if _, dup := seen[id]; dup {
					t.Errorf("duplicate conn id under concurrency: %s", id)
				}
				seen[id] = struct{}{}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()

	if len(seen) != goroutines*perGoroutine {
		t.Errorf("seen ids: got %d, want %d", len(seen), goroutines*perGoroutine)
	}
}
