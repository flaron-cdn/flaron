package aurora

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/flaron-cdn/flaron/internal/routectx"
)

// newRouteTestMiddleware builds a Middleware wired to a single ActionRoute
// rule that always matches on "/" prefix. Used by the scheme dispatch tests.
func newRouteTestMiddleware(t *testing.T, target string) *Middleware {
	t.Helper()
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "route", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/"}},
			Actions:    []Action{{Type: ActionRoute, Target: target}},
		}},
	}); err != nil {
		t.Fatalf("SetRuleSet: %v", err)
	}
	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	return NewMiddleware(store, dr, nil)
}

func TestRouteDispatchOriginNamed(t *testing.T) {
	mw := newRouteTestMiddleware(t, "origin://api")
	var got *routectx.Directive
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = routectx.FromRequest(r)
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.com/v1", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if got == nil || !got.HasOrigin {
		t.Fatalf("directive = %+v, want HasOrigin", got)
	}
	if got.OriginName != "api" {
		t.Errorf("OriginName = %q, want %q", got.OriginName, "api")
	}
}

func TestRouteDispatchOriginDefault(t *testing.T) {
	mw := newRouteTestMiddleware(t, "origin://")
	var got *routectx.Directive
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = routectx.FromRequest(r)
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.com/v1", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if got == nil || !got.HasOrigin {
		t.Fatalf("directive = %+v, want HasOrigin", got)
	}
	if got.OriginName != "" {
		t.Errorf("OriginName = %q, want empty (default)", got.OriginName)
	}
}

func TestRouteDispatchRedirectAbsolute(t *testing.T) {
	mw := newRouteTestMiddleware(t, "redirect://301/https://new.example.com/")
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("next called, want redirect to handle directly")
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.com/old", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if w.Code != http.StatusMovedPermanently {
		t.Errorf("status = %d, want 301", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "https://new.example.com/" {
		t.Errorf("Location = %q, want https://new.example.com/", loc)
	}
}

func TestRouteDispatchRedirectWithPathSubst(t *testing.T) {
	mw := newRouteTestMiddleware(t, "redirect://302/https://new.example.com$path$query")
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("next called, want redirect to handle directly")
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.com/widgets?id=42", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Errorf("status = %d, want 302", w.Code)
	}
	wantLoc := "https://new.example.com/widgets?id=42"
	if loc := w.Header().Get("Location"); loc != wantLoc {
		t.Errorf("Location = %q, want %q", loc, wantLoc)
	}
}

// TestRouteDispatchRedirectURLSafety covers the url-shape safety checks that
// run at dispatch time after $path substitution. The config-load validator
// cannot reject these because a literal like "https://new.example.com$path"
// looks fine until runtime substitutes a malicious path. The full middleware
// chain is used because these targets are config-load-valid.
func TestRouteDispatchRedirectURLSafety(t *testing.T) {
	tests := []struct {
		name   string
		target string
	}{
		{"protocol relative triple slash", "redirect://302///evil.example.com/path"},
		{"javascript scheme", "redirect://302/javascript:alert(1)"},
		{"data scheme", "redirect://302/data:text/html,pwned"},
		{"file scheme", "redirect://302/file:///etc/passwd"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mw := newRouteTestMiddleware(t, tc.target)
			req := httptest.NewRequest(http.MethodGet, "https://example.com/foo", nil)
			w := httptest.NewRecorder()
			mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)
			if w.Code != http.StatusBadGateway {
				t.Errorf("status = %d, want 502 for %q", w.Code, tc.target)
			}
			if loc := w.Header().Get("Location"); loc != "" {
				t.Errorf("Location = %q, want empty", loc)
			}
		})
	}
}

// TestRouteDispatchRedirectMalformedDefenseInDepth covers the runtime 502
// path for redirect targets that would be rejected by the config-load
// validator. Calls dispatchRouteTarget directly to bypass CompileRule and
// exercise the defense-in-depth branch.
func TestRouteDispatchRedirectMalformedDefenseInDepth(t *testing.T) {
	tests := []struct {
		name   string
		target string
	}{
		{"status non 3xx", "redirect://200/https://new.example.com/"},
		{"status too high", "redirect://400/https://new.example.com/"},
		{"empty url", "redirect://302/"},
		{"missing slash", "redirect://302"},
		{"status garbage", "redirect://3x2/https://new.example.com/"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/foo", nil)
			w := httptest.NewRecorder()
			dispatchRouteTarget(w, req, &Action{Type: ActionRoute, Target: tc.target}, http.NotFoundHandler(), nil, nil, nil)
			if w.Code != http.StatusBadGateway {
				t.Errorf("status = %d, want 502 for %q", w.Code, tc.target)
			}
			if loc := w.Header().Get("Location"); loc != "" {
				t.Errorf("Location = %q, want empty", loc)
			}
		})
	}
}

func TestRouteDispatchRedirectHeaderInjection(t *testing.T) {
	// Craft a request whose Path contains CRLF. Go's URL parsing may encode
	// this, so we construct the request manually.
	mw := newRouteTestMiddleware(t, "redirect://302/https://example.com$path")
	req := httptest.NewRequest(http.MethodGet, "https://example.com/foo", nil)
	// Force a CRLF into the path by bypassing URL parsing.
	req.URL.Path = "/foo\r\nX-Evil: pwned"
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)
	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 for CRLF injection", w.Code)
	}
	if w.Header().Get("X-Evil") != "" {
		t.Errorf("X-Evil header was set; injection succeeded")
	}
}

func TestRouteDispatchFlareForced(t *testing.T) {
	mw := newRouteTestMiddleware(t, "flare://hello")
	var got *routectx.Directive
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = routectx.FromRequest(r)
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.com/api", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if got == nil || got.ForcedFlareName != "hello" {
		t.Errorf("directive = %+v, want ForcedFlareName=hello", got)
	}
	if got.HasOrigin {
		t.Errorf("HasOrigin = true, want false")
	}
}

// TestRouteDispatchFlareEmptyDefenseInDepth covers the runtime 502 path for
// an empty flare:// target. Config load rejects this, so we call
// dispatchRouteTarget directly.
func TestRouteDispatchFlareEmptyDefenseInDepth(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://example.com/api", nil)
	w := httptest.NewRecorder()
	dispatchRouteTarget(w, req, &Action{Type: ActionRoute, Target: "flare://"}, http.NotFoundHandler(), nil, nil, nil)
	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 for empty flare name", w.Code)
	}
}

func TestRouteDispatchNebulaPath(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		wantPath string
	}{
		{"absolute", "nebula:///index.html", "/index.html"},
		{"leading slash missing", "nebula://index.html", "/index.html"},
		{"nested", "nebula:///assets/app.js", "/assets/app.js"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mw := newRouteTestMiddleware(t, tc.target)
			var got *routectx.Directive
			next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = routectx.FromRequest(r)
			})
			req := httptest.NewRequest(http.MethodGet, "https://example.com/spa/deep/link", nil)
			w := httptest.NewRecorder()
			mw.Wrap(next).ServeHTTP(w, req)
			if got == nil {
				t.Fatal("directive = nil")
			}
			if got.NebulaPath != tc.wantPath {
				t.Errorf("NebulaPath = %q, want %q", got.NebulaPath, tc.wantPath)
			}
		})
	}
}

// TestRouteDispatchStorageWithoutDispatcherReturns502 verifies that storage://
// fails closed with 502 Bad Gateway when no domain config or Quasar dispatcher
// is configured.
func TestRouteDispatchStorageWithoutDispatcherReturns502(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("next called, want 502 from unconfigured storage scheme")
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.com/p/alice", nil)
	w := httptest.NewRecorder()
	dispatchRouteTarget(w, req, &Action{Type: ActionRoute, Target: "storage://user_profiles/alice.json"}, next, nil, nil, nil)
	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
}

// TestRouteDispatchUnknownSchemeDefenseInDepth covers the runtime 502 path
// for a scheme not in the allowlist. Config load rejects this, so we call
// dispatchRouteTarget directly.
func TestRouteDispatchUnknownSchemeDefenseInDepth(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://example.com/foo", nil)
	w := httptest.NewRecorder()
	dispatchRouteTarget(w, req, &Action{Type: ActionRoute, Target: "gopher://old.example.com"}, http.NotFoundHandler(), nil, nil, nil)
	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 for unknown scheme", w.Code)
	}
}

func TestIsSafeRedirectURL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"https absolute", "https://new.example.com/", true},
		{"http absolute", "http://new.example.com/", true},
		{"relative path", "/foo/bar", true},
		{"relative with query", "/foo?x=1", true},
		{"empty", "", false},
		{"crlf", "/foo\r\nX-Evil: pwned", false},
		{"lf", "/foo\nX-Evil: pwned", false},
		{"nul", "/foo\x00bar", false},
		{"protocol relative", "//evil.example.com/path", false},
		{"backslash slash", "/\\evil.example.com", false},
		{"backslash", "\\evil.example.com", false},
		{"javascript", "javascript:alert(1)", false},
		{"data uri", "data:text/html,pwned", false},
		{"file uri", "file:///etc/passwd", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSafeRedirectURL(tc.in); got != tc.want {
				t.Errorf("isSafeRedirectURL(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}
