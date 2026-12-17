package cache

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type alwaysEnabledChecker struct{}

func (alwaysEnabledChecker) IsCacheEnabled(string) bool { return true }

func TestSecurity_VaryOriginIsolationAndUnkeyedVaryBypass(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()

	ps := NewPolicyStore()
	ps.Set("api.example.com", &Policy{
		CacheUnauthJSON:  true,
		DefaultUnauthTTL: 60 * time.Second,
	})
	c.SetPolicyStore(ps)

	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cors":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Vary", "Origin")
			if o := r.Header.Get("Origin"); o != "" {
				w.Header().Set("Access-Control-Allow-Origin", o)
			}
			_, _ = w.Write([]byte(`{"origin":"` + r.Header.Get("Origin") + `"}`))
		case "/lang":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Vary", "Accept-Language")
			_, _ = w.Write([]byte(`{"lang":"` + r.Header.Get("Accept-Language") + `"}`))
		case "/rsc":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Vary", "Accept-Encoding, RSC")
			_, _ = w.Write([]byte(`{"rsc":true}`))
		}
	})

	h := wrapWithPipeline(c, alwaysEnabledChecker{}, originHandler)

	// Vary: Origin isolates per origin without cross-origin poisoning.
	reqA := httptest.NewRequest(http.MethodGet, "https://api.example.com/cors", nil)
	reqA.Header.Set("Origin", "https://a.example.com")
	recA := httptest.NewRecorder()
	h.ServeHTTP(recA, reqA)
	if recA.Header().Get(headerCacheStatus) != statusMISS || recA.Header().Get("Access-Control-Allow-Origin") != "https://a.example.com" {
		t.Fatalf("origin A miss failed: status=%s acao=%s", recA.Header().Get(headerCacheStatus), recA.Header().Get("Access-Control-Allow-Origin"))
	}

	reqB := httptest.NewRequest(http.MethodGet, "https://api.example.com/cors", nil)
	reqB.Header.Set("Origin", "https://b.example.com")
	recB := httptest.NewRecorder()
	h.ServeHTTP(recB, reqB)
	if recB.Header().Get(headerCacheStatus) != statusMISS || recB.Header().Get("Access-Control-Allow-Origin") != "https://b.example.com" {
		t.Fatalf("origin B poisoned by A: status=%s acao=%s", recB.Header().Get(headerCacheStatus), recB.Header().Get("Access-Control-Allow-Origin"))
	}

	// Second request from origin A hits A's isolated entry.
	recA2 := httptest.NewRecorder()
	h.ServeHTTP(recA2, reqA.Clone(context.Background()))
	if recA2.Header().Get(headerCacheStatus) != statusHIT || recA2.Header().Get("Access-Control-Allow-Origin") != "https://a.example.com" {
		t.Fatalf("origin A second request: status=%s acao=%s", recA2.Header().Get(headerCacheStatus), recA2.Header().Get("Access-Control-Allow-Origin"))
	}

	// Unkeyed Vary headers (Accept-Language, RSC) MUST bypass cache.
	for _, p := range []string{"/lang", "/rsc"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://api.example.com"+p, nil))
		if got := rec.Header().Get(headerCacheStatus); got != statusBYPASS {
			t.Fatalf("%s with unkeyed Vary: want BYPASS, got %q", p, got)
		}
	}
}

func TestSecurity_ListenerPortIsolation(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", "public, max-age=60")
		addr, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if addr != nil {
			_, _ = w.Write([]byte(addr.String()))
		} else {
			_, _ = w.Write([]byte("default"))
		}
	})
	h := wrapWithPipeline(c, alwaysEnabledChecker{}, origin)

	req443 := httptest.NewRequest(http.MethodGet, "https://app.example.com/style.css", nil)
	req443 = req443.WithContext(context.WithValue(req443.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}))
	rec443 := httptest.NewRecorder()
	h.ServeHTTP(rec443, req443)

	req8448 := httptest.NewRequest(http.MethodGet, "https://app.example.com/style.css", nil)
	req8448 = req8448.WithContext(context.WithValue(req8448.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8448}))
	rec8448 := httptest.NewRecorder()
	h.ServeHTTP(rec8448, req8448)

	if rec8448.Header().Get(headerCacheStatus) != statusMISS {
		t.Fatalf("expected port 8448 to miss port 443 entry, got %q", rec8448.Header().Get(headerCacheStatus))
	}
	if rec8448.Body.String() == rec443.Body.String() {
		t.Fatalf("port 8448 collided with port 443: %q", rec8448.Body.String())
	}
}

func TestSecurity_MultiHeaderCacheControlAndAuthStaticAndZeroTTL(t *testing.T) {
	c := New(DefaultConfig())
	defer c.Close()

	ps := NewPolicyStore()
	ps.Set("site.example.com", &Policy{
		CacheUnauthHTML:  true,
		DefaultUnauthTTL: 60 * time.Second,
		PathRules: []PathRule{
			{PathPrefix: "/forced", TTL: 300 * time.Second},
		},
	})
	c.SetPolicyStore(ps)

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/multi-nostore":
			w.Header().Set("Content-Type", "text/css")
			w.Header().Add("Cache-Control", "public, max-age=3600")
			w.Header().Add("Cache-Control", "no-store")
			_, _ = w.Write([]byte("secret-css"))
		case "/multi-private":
			w.Header().Set("Content-Type", "text/css")
			w.Header().Add("Cache-Control", "max-age=3600")
			w.Header().Add("Cache-Control", "private")
			_, _ = w.Write([]byte("private-css"))
		case "/forced/zero":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Cache-Control", "max-age=0")
			_, _ = w.Write([]byte("must-not-cache"))
		case "/forced/user.svg":
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write([]byte("<svg>private</svg>"))
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>ok</html>"))
		}
	})
	h := wrapWithPipeline(c, alwaysEnabledChecker{}, origin)

	for _, p := range []string{"/multi-nostore", "/multi-private", "/forced/zero"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://site.example.com"+p, nil))
		if got := rec.Header().Get(headerCacheStatus); got != statusBYPASS {
			t.Fatalf("%s: want BYPASS, got %q", p, got)
		}
	}

	// Authenticated request for static SVG without Cache-Control: public must NOT cache even under PathRule.TTL.
	reqSVG := httptest.NewRequest(http.MethodGet, "https://site.example.com/forced/user.svg", nil)
	reqSVG.AddCookie(&http.Cookie{Name: "PHPSESSID", Value: "abc"})
	recSVG := httptest.NewRecorder()
	h.ServeHTTP(recSVG, reqSVG)
	if got := recSVG.Header().Get(headerCacheStatus); got != statusBYPASS {
		t.Fatalf("authenticated static SVG without public: want BYPASS, got %q", got)
	}

	// Common framework session cookies bypass dynamic HTML cache.
	for _, cookieName := range []string{"PHPSESSID", "JSESSIONID", "connect.sid", "next-auth.session-token"} {
		req := httptest.NewRequest(http.MethodGet, "https://site.example.com/page", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: "val"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get(headerCacheStatus); got != statusBYPASS {
			t.Fatalf("cookie %s: want BYPASS, got %q", cookieName, got)
		}
	}
}

func TestSecurity_BypassPathNormalization(t *testing.T) {
	p := DefaultPolicy()
	for _, raw := range []string{"/Auth/login", "/AUTH/callback", "/auth;v=1/profile", "/login;jsessionid=1", `\\auth\secret`} {
		if !shouldBypassPath(raw, p) {
			t.Errorf("expected %q to match bypass prefixes", raw)
		}
	}
}

func TestSecurity_CleanRevalidateRequestDropsUnkeyedHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://site.example.com/feed?page=1", nil)
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "session=abc")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("X-Injected-Header", "poison")
	req.Header.Set("RSC", "1")

	bg := buildCleanRevalidateRequest(context.Background(), req, encGzip)
	if bg.Header.Get("Authorization") != "" || bg.Header.Get("Cookie") != "" ||
		bg.Header.Get("X-Injected-Header") != "" || bg.Header.Get("RSC") != "" {
		t.Fatalf("unkeyed/auth headers leaked into background SWR request: %+v", bg.Header)
	}
	if bg.Header.Get("Accept-Encoding") != "gzip" || bg.Header.Get("Accept") != "text/html" || bg.Header.Get("Origin") != "https://app.example.com" {
		t.Fatalf("keyed headers missing from background SWR request: %+v", bg.Header)
	}
}

func TestCache_SetLimitsLiveEvictionAndGlobalEnabled(t *testing.T) {
	c := New(Config{
		MaxTotalSize: 4096,
		MaxEntrySize: 1024,
	})
	defer c.Close()

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(make([]byte, 512))
	})
	h := wrapWithPipeline(c, alwaysEnabledChecker{}, origin)

	// Populate 4 entries of 512 bytes each (2048 bytes total).
	for _, p := range []string{"/a.css", "/b.css", "/c.css", "/d.css"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://site.example.com"+p, nil))
		if rec.Header().Get(headerCacheStatus) != statusMISS {
			t.Fatalf("prime %s: want MISS, got %q", p, rec.Header().Get(headerCacheStatus))
		}
	}
	if c.CurrentSize() != 2048 || c.Len() != 4 {
		t.Fatalf("expected 4 entries / 2048 bytes, got %d / %d", c.Len(), c.CurrentSize())
	}

	// Shrink MaxTotalSize to 1024 -> immediately evicts 2 oldest LRU entries.
	c.SetLimits(1024, 1024)
	if c.CurrentSize() > 1024 || c.Len() != 2 {
		t.Fatalf("after SetLimits(1024, 1024): expected <=1024 bytes / 2 entries, got %d / %d", c.CurrentSize(), c.Len())
	}
	if tot, ent := c.Limits(); tot != 1024 || ent != 1024 {
		t.Fatalf("Limits() = (%d, %d), want (1024, 1024)", tot, ent)
	}

	// Shrink MaxEntrySize below 512 -> immediately evicts remaining 512-byte entries.
	c.SetLimits(1024, 256)
	if c.Len() != 0 || c.CurrentSize() != 0 {
		t.Fatalf("after SetLimits(1024, 256): expected 0 entries, got %d (%d bytes)", c.Len(), c.CurrentSize())
	}

	// Restore larger limits and verify GlobalEnabled toggle.
	c.SetLimits(4096, 1024)
	c.SetGlobalEnabled(false)
	if c.GlobalEnabled() {
		t.Fatal("expected GlobalEnabled=false")
	}
	recBypass := httptest.NewRecorder()
	h.ServeHTTP(recBypass, httptest.NewRequest(http.MethodGet, "https://site.example.com/a.css", nil))
	if got := recBypass.Header().Get(headerCacheStatus); got != statusBYPASS {
		t.Fatalf("with GlobalEnabled=false: want BYPASS, got %q", got)
	}

	c.SetGlobalEnabled(true)
	recMiss := httptest.NewRecorder()
	h.ServeHTTP(recMiss, httptest.NewRequest(http.MethodGet, "https://site.example.com/a.css", nil))
	recHit := httptest.NewRecorder()
	h.ServeHTTP(recHit, httptest.NewRequest(http.MethodGet, "https://site.example.com/a.css", nil))
	if recMiss.Header().Get(headerCacheStatus) != statusMISS || recHit.Header().Get(headerCacheStatus) != statusHIT {
		t.Fatalf("after re-enabling cache: miss=%q hit=%q", recMiss.Header().Get(headerCacheStatus), recHit.Header().Get(headerCacheStatus))
	}
}
