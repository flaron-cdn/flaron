package shield

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSPABridgeEndpointAndPathRegistration(t *testing.T) {
	if !isShieldEdgePath(EndpointSPABridgeJS) {
		t.Fatalf("expected isShieldEdgePath(%q) to be true", EndpointSPABridgeJS)
	}

	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "app.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
	})
	themes, err := NewThemeManager()
	if err != nil {
		t.Fatalf("new theme manager: %v", err)
	}
	s := New(Config{
		Store:         store,
		Themes:        themes,
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("upstream handler must not be called for /.edge/spa-bridge.js")
	}))

	req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointSPABridgeJS, nil)
	req.RemoteAddr = "198.51.100.10:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Fatalf("content-type = %q, want application/javascript", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{"__flaronSPABridgeInstalled", "X-Flaron-Shield-Challenge", "__flaron_shield_reload_ts", "30000"} {
		if !strings.Contains(body, want) {
			t.Fatalf("spa-bridge.js missing %q", want)
		}
	}
}

func TestSPABridgeInjection_AuthDisabledAndAuthBypass(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	secret := []byte("0123456789abcdef0123456789abcdef")

	htmlDoc := "<!doctype html><html><head><title>SPA</title></head><body>app</body></html>"

	t.Run("injects when auth.enabled is false", func(t *testing.T) {
		store := NewStore()
		store.SyncConfig(&DomainShieldConfig{
			Domain:  "app.example.com",
			Enabled: true,
			Mode:    ModeEnforce,
			Auth: AuthConfig{
				Enabled:         false,
				InjectSPABridge: true,
			},
		})
		s := New(Config{
			Store:         store,
			ClusterSecret: secret,
			NowFunc:       func() time.Time { return now },
		})
		h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-abc123'")
			_, _ = w.Write([]byte(htmlDoc))
		}))

		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
		req.RemoteAddr = "198.51.100.11:1234"
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		wantTag := `<script src="/.edge/spa-bridge.js" nonce="abc123" defer></script></head>`
		if !strings.Contains(rec.Body.String(), wantTag) {
			t.Fatalf("missing expected tag %q in body: %s", wantTag, rec.Body.String())
		}
	})

	t.Run("injects on auth_bypass path", func(t *testing.T) {
		store := NewStore()
		store.SyncConfig(&DomainShieldConfig{
			Domain:  "app.example.com",
			Enabled: true,
			Mode:    ModeEnforce,
			Auth: AuthConfig{
				Enabled:         true,
				CookieName:      DefaultAuthCookieName,
				InjectSPABridge: true,
			},
		})
		s := New(Config{
			Store:         store,
			ClusterSecret: secret,
			NowFunc:       func() time.Time { return now },
		})
		var gotStatus string
		h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotStatus = r.Header.Get(HeaderShieldStatus)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(htmlDoc))
		}))

		authVal := s.signer.SignAuthCookie("app.example.com", "subhash1", "rule1", now, time.Hour)
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
		req.RemoteAddr = "198.51.100.12:1234"
		req.Header.Set("Accept", "text/html")
		req.AddCookie(&http.Cookie{Name: DefaultAuthCookieName, Value: authVal})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if gotStatus != "auth=pass" {
			t.Fatalf("X-Flaron-Shield-Status = %q, want auth=pass", gotStatus)
		}
		wantTag := `<script src="/.edge/spa-bridge.js" defer></script></head>`
		if !strings.Contains(rec.Body.String(), wantTag) {
			t.Fatalf("missing expected spa-bridge tag on auth_bypass: %s", rec.Body.String())
		}
	})
}

func TestSPABridgeInjection_CombinedWithPassiveSinglePassAndDedup(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:        "app.example.com",
		Enabled:       true,
		Mode:          ModeEnforce,
		ChallengeMode: ChallengeModePassive,
		Auth: AuthConfig{
			Enabled:         false,
			InjectSPABridge: true,
		},
		PoW: DomainPoWConfig{
			Enabled:    true,
			Difficulty: 12,
		},
	})
	s := New(Config{
		Store:         store,
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
		NowFunc:       func() time.Time { return now },
	})

	h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/dedup" {
			_, _ = w.Write([]byte(`<html><head><script src="/.edge/spa-bridge.js" defer></script></head><body>x</body></html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><head></head><body>x</body></html>`))
	}))

	// Single-pass combined injection.
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	req.RemoteAddr = "198.51.100.13:1234"
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	body := rec.Body.String()
	if got := strings.Count(body, EndpointPassiveJS); got != 1 {
		t.Fatalf("expected 1 passive.js reference, got %d: %s", got, body)
	}
	if got := strings.Count(body, EndpointSPABridgeJS); got != 1 {
		t.Fatalf("expected 1 spa-bridge.js reference, got %d: %s", got, body)
	}
	if !strings.Contains(body, `<script src="/.edge/passive.js" defer></script><script src="/.edge/spa-bridge.js" defer></script></head>`) {
		t.Fatalf("expected single-pass combined tags before </head>, got: %s", body)
	}

	// Dedup skips already-present spa-bridge.js while still injecting passive.js.
	req2 := httptest.NewRequest(http.MethodGet, "https://app.example.com/dedup", nil)
	req2.RemoteAddr = "198.51.100.14:1234"
	req2.Header.Set("Accept", "text/html")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)

	body2 := rec2.Body.String()
	if got := strings.Count(body2, EndpointPassiveJS); got != 1 {
		t.Fatalf("expected 1 passive.js reference on dedup page, got %d: %s", got, body2)
	}
	if got := strings.Count(body2, EndpointSPABridgeJS); got != 1 {
		t.Fatalf("expected 1 spa-bridge.js reference on dedup page, got %d: %s", got, body2)
	}

	// Plain text / UGC mentioning /.edge/spa-bridge.js must NOT suppress script injection.
	hUGC := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head></head><body><p>See /.edge/spa-bridge.js and /.edge/passive.js docs</p></body></html>`))
	}))
	req3 := httptest.NewRequest(http.MethodGet, "https://app.example.com/ugc", nil)
	req3.RemoteAddr = "198.51.100.20:1234"
	req3.Header.Set("Accept", "text/html")
	rec3 := httptest.NewRecorder()
	hUGC.ServeHTTP(rec3, req3)
	body3 := rec3.Body.String()
	if !strings.Contains(body3, `<script src="/.edge/passive.js" defer></script>`) ||
		!strings.Contains(body3, `<script src="/.edge/spa-bridge.js" defer></script>`) {
		t.Fatalf("plain text mentioning script URLs must not suppress injection, got: %s", body3)
	}
}

func TestSPABridgeInjection_AcceptEncodingAndGzip(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "app.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		Auth: AuthConfig{
			Enabled:         false,
			InjectSPABridge: true,
		},
	})
	s := New(Config{
		Store:         store,
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
	})

	cases := []struct {
		name           string
		inAE           string
		wantUpstreamAE string
		wantPresent    bool
	}{
		{name: "br deleted", inAE: "br", wantUpstreamAE: "", wantPresent: false},
		{name: "zstd deleted", inAE: "zstd", wantUpstreamAE: "", wantPresent: false},
		{name: "gzip;q=0 deleted", inAE: "gzip;q=0, br", wantUpstreamAE: "", wantPresent: false},
		{name: "gzip;q=0.000 deleted", inAE: "gzip; q=0.000, br", wantUpstreamAE: "", wantPresent: false},
		{name: "x-mygzip deleted", inAE: "x-mygzip, br", wantUpstreamAE: "", wantPresent: false},
		{name: "gzip;q=0.5 rewritten to gzip", inAE: "gzip;q=0.5, br", wantUpstreamAE: "gzip", wantPresent: true},
		{name: "x-gzip rewritten to gzip", inAE: "x-gzip, br", wantUpstreamAE: "gzip", wantPresent: true},
		{name: "gzip and br rewritten to gzip", inAE: "gzip, br", wantUpstreamAE: "gzip", wantPresent: true},
		{name: "empty unchanged", inAE: "", wantUpstreamAE: "", wantPresent: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotAE string
			var hasAE bool
			h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				vals, ok := r.Header["Accept-Encoding"]
				hasAE = ok
				if ok && len(vals) > 0 {
					gotAE = vals[0]
				}
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html><head></head><body>ok</body></html>"))
			}))

			req := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
			req.RemoteAddr = "198.51.100.15:1234"
			req.Header.Set("Accept", "text/html")
			if tc.inAE != "" {
				req.Header.Set("Accept-Encoding", tc.inAE)
			}
			origAE := req.Header.Get("Accept-Encoding")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if hasAE != tc.wantPresent || gotAE != tc.wantUpstreamAE {
				t.Fatalf("upstream Accept-Encoding present=%v val=%q, want present=%v val=%q", hasAE, gotAE, tc.wantPresent, tc.wantUpstreamAE)
			}
			if gotOrig := req.Header.Get("Accept-Encoding"); gotOrig != origAE {
				t.Fatalf("caller request Accept-Encoding was mutated from %q to %q", origAE, gotOrig)
			}
		})
	}

	// Gzip HTML injection round-trip.
	hGzip := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		_, _ = gw.Write([]byte("<html><head><title>GZ</title></head><body>hi</body></html>"))
		_ = gw.Close()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzBuf.Bytes())
	}))
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/gz", nil)
	req.RemoteAddr = "198.51.100.16:1234"
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Encoding", "gzip, br")
	rec := httptest.NewRecorder()
	hGzip.ServeHTTP(rec, req)

	gr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("decode gzip response: %v", err)
	}
	decoded, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatalf("read decoded gzip body: %v", err)
	}
	if !strings.Contains(string(decoded), EndpointSPABridgeJS) {
		t.Fatalf("gzipped html missing spa-bridge.js: %s", string(decoded))
	}
}

func TestSPABridgeInjection_SpilloverAndSkips(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:             "app.example.com",
		Enabled:            true,
		Mode:               ModeEnforce,
		ExemptStaticAssets: true,
		Auth: AuthConfig{
			Enabled:         false,
			InjectSPABridge: true,
		},
	})
	s := New(Config{
		Store:         store,
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
	})

	// 2 MiB spillover passes through unmodified.
	largeHTML := "<html><head></head><body>" + strings.Repeat("a", passiveMaxInjectBytes+100) + "</body></html>"
	hLarge := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(largeHTML))
	}))
	reqL := httptest.NewRequest(http.MethodGet, "https://app.example.com/large", nil)
	reqL.RemoteAddr = "198.51.100.17:1234"
	reqL.Header.Set("Accept", "text/html")
	recL := httptest.NewRecorder()
	hLarge.ServeHTTP(recL, reqL)
	if recL.Body.Len() != len(largeHTML) || strings.Contains(recL.Body.String(), EndpointSPABridgeJS) {
		t.Fatalf("expected >2MiB HTML spillover without injection, got len=%d want=%d", recL.Body.Len(), len(largeHTML))
	}

	// Skips: non-HTML, non-GET, static asset, fetch/non-HTML, monitor mode.
	smallHTML := "<html><head></head><body>ok</body></html>"
	h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(smallHTML))
	}))

	skipCases := []struct {
		name    string
		method  string
		path    string
		headers map[string]string
	}{
		{name: "non-html json", method: http.MethodGet, path: "/api/json", headers: map[string]string{"Accept": "text/html"}},
		{name: "non-get post", method: http.MethodPost, path: "/submit", headers: map[string]string{"Accept": "text/html"}},
		{name: "static asset", method: http.MethodGet, path: "/app.js", headers: map[string]string{"Accept": "*/*"}},
		{name: "fetch metadata empty", method: http.MethodGet, path: "/data", headers: map[string]string{"Accept": "*/*", "Sec-Fetch-Dest": "empty"}},
	}
	for _, tc := range skipCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "https://app.example.com"+tc.path, nil)
			req.RemoteAddr = "198.51.100.18:1234"
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if strings.Contains(rec.Body.String(), EndpointSPABridgeJS) {
				t.Fatalf("unexpected spa-bridge.js injection for %s", tc.name)
			}
		})
	}

	t.Run("monitor mode skips injection", func(t *testing.T) {
		mStore := NewStore()
		mStore.SyncConfig(&DomainShieldConfig{
			Domain:  "mon.example.com",
			Enabled: true,
			Mode:    ModeMonitor,
			Auth: AuthConfig{
				Enabled:         false,
				InjectSPABridge: true,
			},
		})
		ms := New(Config{
			Store:         mStore,
			ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
		})
		mh := ms.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(smallHTML))
		}))
		req := httptest.NewRequest(http.MethodGet, "https://mon.example.com/", nil)
		req.RemoteAddr = "198.51.100.19:1234"
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		mh.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), EndpointSPABridgeJS) {
			t.Fatalf("expected monitor mode to skip spa-bridge.js injection")
		}
	})
}

func TestSPABridgeJSNodeSuite(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping spa_bridge_test.mjs")
	}
	scriptPath := filepath.Join("assets", "spa_bridge_test.mjs")
	cmd := exec.Command(nodePath, "--test", scriptPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node --test %s failed: %v\n%s", scriptPath, err, string(out))
	}
}

type fakeHijackerWriter struct {
	*httptest.ResponseRecorder
	hijacked bool
	flushed  bool
}

func (f *fakeHijackerWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	f.hijacked = true
	return nil, nil, nil
}

func (f *fakeHijackerWriter) Flush() {
	f.flushed = true
}

type unwrapOnlyWriter struct {
	inner http.ResponseWriter
}

func (u *unwrapOnlyWriter) Header() http.Header         { return u.inner.Header() }
func (u *unwrapOnlyWriter) Write(b []byte) (int, error) { return u.inner.Write(b) }
func (u *unwrapOnlyWriter) WriteHeader(code int)        { u.inner.WriteHeader(code) }
func (u *unwrapOnlyWriter) Unwrap() http.ResponseWriter { return u.inner }

func TestSPABridge_UpgradeRequestBypassesInjectorAndPreservesAE(t *testing.T) {
	cases := []struct {
		name string
		cfg  *DomainShieldConfig
	}{
		{
			name: "spa bridge enabled",
			cfg: &DomainShieldConfig{
				Domain:  "app.example.com",
				Enabled: true,
				Mode:    ModeEnforce,
				Auth: AuthConfig{
					Enabled:         false,
					InjectSPABridge: true,
				},
			},
		},
		{
			name: "passive pow mode with spa bridge",
			cfg: &DomainShieldConfig{
				Domain:        "app.example.com",
				Enabled:       true,
				Mode:          ModeEnforce,
				ChallengeMode: ChallengeModePassive,
				Auth: AuthConfig{
					Enabled:         false,
					InjectSPABridge: true,
				},
				PoW: DomainPoWConfig{
					Enabled:    true,
					Difficulty: 12,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore()
			store.SyncConfig(tc.cfg)
			s := New(Config{
				Store:         store,
				ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
			})

			base := &fakeHijackerWriter{ResponseRecorder: httptest.NewRecorder()}
			var gotAE string
			var wrappedInInjector bool
			h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAE = r.Header.Get("Accept-Encoding")
				_, wrappedInInjector = w.(*htmlScriptInjector)
				if _, _, err := http.NewResponseController(w).Hijack(); err != nil {
					t.Fatalf("hijack failed on upgrade request: %v", err)
				}
			}))

			req := httptest.NewRequest(http.MethodGet, "https://app.example.com/streaming", nil)
			req.RemoteAddr = "198.51.100.25:1234"
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Accept", "*/*")
			req.Header.Set("Accept-Encoding", "gzip, br")

			h.ServeHTTP(base, req)

			if wrappedInInjector {
				t.Fatal("upgrade request must not be wrapped in htmlScriptInjector")
			}
			if gotAE != "gzip, br" {
				t.Fatalf("upgrade request Accept-Encoding = %q, want %q", gotAE, "gzip, br")
			}
			if !base.hijacked {
				t.Fatal("expected underlying hijacker to be invoked")
			}
		})
	}
}

func TestHTMLScriptInjector_HijackAndFlushUnwrapChain(t *testing.T) {
	base := &fakeHijackerWriter{ResponseRecorder: httptest.NewRecorder()}
	wrapped := &unwrapOnlyWriter{inner: base}
	inj := newHTMLScriptInjector(wrapped, EndpointSPABridgeJS)

	if _, _, err := inj.Hijack(); err != nil {
		t.Fatalf("expected Hijack to traverse Unwrap chain, got error: %v", err)
	}
	if !base.hijacked {
		t.Fatal("expected base hijacker to be called through Unwrap chain")
	}

	inj.Flush()
	if !base.flushed {
		t.Fatal("expected base flusher to be called through Unwrap chain")
	}
}

func TestClearanceStatusEndpoint(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	ttl := 10 * time.Hour
	ua := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
	uaFamily := ExtractUAFamily(ua)
	clientIP := "198.51.100.60"
	secret := []byte("0123456789abcdef0123456789abcdef")

	if !isShieldEdgePath(EndpointClearanceStatus) {
		t.Fatalf("expected isShieldEdgePath(%q) to be true", EndpointClearanceStatus)
	}

	makeShield := func(cfg *DomainShieldConfig) (*Shield, http.Handler) {
		store := NewStore()
		store.SyncConfig(cfg)
		s := New(Config{
			Store:         store,
			ClusterSecret: secret,
			NowFunc:       func() time.Time { return now },
		})
		h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("upstream handler must not be called for /.edge/clearance-status")
		}))
		return s, h
	}

	t.Run("405 on POST", func(t *testing.T) {
		_, h := makeShield(&DomainShieldConfig{
			Domain:  "app.example.com",
			Enabled: true,
			Mode:    ModeEnforce,
			PoW:     DomainPoWConfig{Enabled: true, ClearanceTTL: ttl},
		})
		req := httptest.NewRequest(http.MethodPost, "https://app.example.com"+EndpointClearanceStatus, nil)
		req.RemoteAddr = clientIP + ":1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "GET" {
			t.Fatalf("Allow = %q, want GET", allow)
		}
	})

	t.Run("404 when PoW disabled", func(t *testing.T) {
		_, h := makeShield(&DomainShieldConfig{
			Domain:  "app.example.com",
			Enabled: true,
			Mode:    ModeEnforce,
			PoW:     DomainPoWConfig{Enabled: false, ClearanceTTL: ttl},
		})
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointClearanceStatus, nil)
		req.RemoteAddr = clientIP + ":1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
	})

	t.Run("valid false for missing expired and tampered cookie", func(t *testing.T) {
		s, h := makeShield(&DomainShieldConfig{
			Domain:  "app.example.com",
			Enabled: true,
			Mode:    ModeEnforce,
			PoW:     DomainPoWConfig{Enabled: true, ClearanceTTL: ttl},
		})
		bindKey := CookieBindingKey(CookieBindNone, clientIP, "")
		expired := s.signer.SignClearanceCookieWithMeta("app.example.com", uaFamily, bindKey, 12, 0, nil, now.Add(-ttl-time.Minute), ttl)

		for _, tc := range []struct {
			name   string
			cookie string
		}{
			{name: "missing", cookie: ""},
			{name: "expired", cookie: expired},
			{name: "tampered", cookie: "v1.tampered.sig"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointClearanceStatus, nil)
				req.RemoteAddr = clientIP + ":1234"
				req.Header.Set("User-Agent", ua)
				if tc.cookie != "" {
					req.AddCookie(&http.Cookie{Name: DefaultClearanceCookieName, Value: tc.cookie})
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200", rec.Code)
				}
				if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
					t.Fatalf("Cache-Control = %q, want no-store", cc)
				}
				var body map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode json: %v", err)
				}
				if body["valid"] != false || body["renewed"] != false || int(body["remaining_seconds"].(float64)) != 0 || int(body["ttl_seconds"].(float64)) != int(ttl.Seconds()) {
					t.Fatalf("unexpected body: %v", body)
				}
				if len(body) != 4 {
					t.Fatalf("unexpected extra fields in response: %v", body)
				}
			})
		}
	})

	t.Run("valid true renewal matrix", func(t *testing.T) {
		cases := []struct {
			name          string
			age           time.Duration
			underAttack   bool
			strictRL      bool
			powBonus      uint8
			headlessScore int
			torPolicy     string
			torHeader     string
			mitAction     string
			wantRenewed   bool
		}{
			{name: "ge 50pct ttl no renew", age: 4 * time.Hour, wantRenewed: false},
			{name: "lt 50pct ttl renews", age: 6 * time.Hour, wantRenewed: true},
			{name: "under attack blocks renew", age: 6 * time.Hour, underAttack: true, wantRenewed: false},
			{name: "strictRL blocks renew", age: 6 * time.Hour, strictRL: true, wantRenewed: false},
			{name: "powBonus blocks renew", age: 6 * time.Hour, powBonus: 4, wantRenewed: false},
			{name: "high headless score blocks renew", age: 6 * time.Hour, headlessScore: 60, wantRenewed: false},
			{name: "tor challenge blocks renew", age: 6 * time.Hour, torPolicy: TorPolicyChallenge, torHeader: "exit", wantRenewed: false},
			{name: "mitigation challenge blocks renew", age: 6 * time.Hour, mitAction: MitigationChallenge, wantRenewed: false},
			{name: "mitigation ratelimit blocks renew", age: 6 * time.Hour, mitAction: MitigationRateLimit, wantRenewed: false},
			{name: "mitigation bump_pow blocks renew", age: 6 * time.Hour, mitAction: MitigationBumpPoW, wantRenewed: false},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s, h := makeShield(&DomainShieldConfig{
					Domain:        "app.example.com",
					Enabled:       true,
					Mode:          ModeEnforce,
					UnderAttack:   tc.underAttack,
					TorExitPolicy: tc.torPolicy,
					PoW: DomainPoWConfig{
						Enabled:           true,
						Difficulty:        12,
						ClearanceTTL:      ttl,
						HeadlessThreshold: 60,
					},
				})
				if tc.powBonus > 0 || tc.strictRL {
					s.suspicion.Mark(suspicionKey("app.example.com", clientIP), tc.powBonus, tc.strictRL, 15*time.Minute, now)
				}
				if tc.mitAction != "" {
					ms := NewMitigationStore()
					ms.Upsert(MitigationRule{
						ID:         "mit-1",
						Domain:     "app.example.com",
						MatchType:  MatchIP,
						MatchValue: clientIP,
						Action:     tc.mitAction,
					})
					s.SetMitigationStore(ms)
				}

				bindKey := CookieBindingKey(CookieBindNone, clientIP, "")
				cookie := s.signer.SignClearanceCookieWithMeta("app.example.com", uaFamily, bindKey, 16, tc.headlessScore, nil, now.Add(-tc.age), ttl)

				req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointClearanceStatus, nil)
				req.RemoteAddr = clientIP + ":1234"
				req.Header.Set("User-Agent", ua)
				if tc.torHeader != "" {
					req.Header.Set(HeaderFlaronTor, tc.torHeader)
				}
				req.AddCookie(&http.Cookie{Name: DefaultClearanceCookieName, Value: cookie})
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200", rec.Code)
				}
				var body map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode json: %v", err)
				}
				if body["valid"] != true || body["renewed"] != tc.wantRenewed {
					t.Fatalf("body = %v, want valid=true renewed=%v", body, tc.wantRenewed)
				}
				if len(body) != 4 {
					t.Fatalf("unexpected extra fields (must omit PII/score/diff): %v", body)
				}
				gotCookie := findClearanceCookie(rec.Result())
				if tc.wantRenewed {
					if gotCookie == nil {
						t.Fatal("expected Set-Cookie renewal")
					}
					if int(body["remaining_seconds"].(float64)) != int(ttl.Seconds()) {
						t.Fatalf("remaining_seconds = %v, want %d", body["remaining_seconds"], int(ttl.Seconds()))
					}
				} else if gotCookie != nil {
					t.Fatalf("unexpected Set-Cookie renewal: %+v", gotCookie)
				}
			})
		}
	})
}
