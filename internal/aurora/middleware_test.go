package aurora

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/routectx"
)

type mockDomainResolver struct {
	domains map[string]string
}

func (m *mockDomainResolver) ResolveDomain(host string) (string, bool) {
	d, ok := m.domains[host]
	return d, ok
}

type mockGeoResolver struct {
	country   string
	continent string
}

func (m *mockGeoResolver) Lookup(_ string) (string, string) {
	return m.country, m.continent
}

func TestMiddlewarePassThrough(t *testing.T) {
	store := NewStore()
	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	mw := NewMiddleware(store, dr, nil)

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if !called {
		t.Error("next handler not called")
	}
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
}

func TestMiddlewareUnknownDomain(t *testing.T) {
	store := NewStore()
	dr := &mockDomainResolver{domains: map[string]string{}}
	mw := NewMiddleware(store, dr, nil)

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "https://unknown.com/", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if !called {
		t.Error("next should be called for unknown domain")
	}
}

func TestMiddlewareBlockAction(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "block-admin", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/admin"}},
			Actions:    []Action{{Type: ActionBlock, Status: 403, Body: "forbidden"}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	mw := NewMiddleware(store, dr, nil)

	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("next should not be called on block")
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/admin/users", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
	body, _ := io.ReadAll(w.Result().Body)
	if string(body) != "forbidden" {
		t.Errorf("body = %q, want %q", body, "forbidden")
	}
}

func TestMiddlewareRedirectAction(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "redirect", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/old"}},
			Actions:    []Action{{Type: ActionRedirect, URL: "/new", Status: 301}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	mw := NewMiddleware(store, dr, nil)

	req := httptest.NewRequest(http.MethodGet, "https://example.com/old", nil)
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusMovedPermanently {
		t.Errorf("status = %d, want 301", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/new" {
		t.Errorf("Location = %q, want /new", loc)
	}
}

func TestMiddlewareSetHeaderAction(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "headers", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/"}},
			Actions: []Action{
				{Type: ActionSetHeader, Headers: map[string]string{"X-Frame-Options": "DENY", "X-Custom": "val"}},
			},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	mw := NewMiddleware(store, dr, nil)

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if !called {
		t.Error("next should be called for non-terminal action")
	}
	if v := w.Header().Get("X-Frame-Options"); v != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", v)
	}
	if v := w.Header().Get("X-Custom"); v != "val" {
		t.Errorf("X-Custom = %q, want val", v)
	}
}

func TestMiddlewareRewriteAction(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "rewrite", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/old-path"}},
			Actions:    []Action{{Type: ActionRewrite, Path: "/new-path"}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	mw := NewMiddleware(store, dr, nil)

	var capturedPath string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/old-path", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if capturedPath != "/new-path" {
		t.Errorf("rewritten path = %q, want /new-path", capturedPath)
	}
}

func TestMiddlewareRespondAction(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "respond", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/health"}},
			Actions:    []Action{{Type: ActionRespond, Status: 200, Body: `{"status":"ok"}`, ContentType: "application/json"}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	mw := NewMiddleware(store, dr, nil)

	req := httptest.NewRequest(http.MethodGet, "https://example.com/health", nil)
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content-type = %q, want application/json", ct)
	}
	body, _ := io.ReadAll(w.Result().Body)
	if string(body) != `{"status":"ok"}` {
		t.Errorf("body = %q", body)
	}
}

func TestMiddlewareGeoBlocking(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "geo-block", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldCountry, Operator: OpNotIn, Value: "AU,NZ"}},
			Actions:    []Action{{Type: ActionBlock, Status: 403}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	geo := &mockGeoResolver{country: "US", continent: "NA"}
	mw := NewMiddleware(store, dr, geo)

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.RemoteAddr = "1.2.3.4:1234"
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for US visitor", w.Code)
	}
}

func TestMiddlewareRouteAction(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "route", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/api"}},
			Actions:    []Action{{Type: ActionRoute, Target: "origin://api-origin"}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	mw := NewMiddleware(store, dr, nil)

	var capturedDirective *routectx.Directive
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		capturedDirective = routectx.FromRequest(r)
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/api/v1", nil)
	w := httptest.NewRecorder()
	mw.Wrap(next).ServeHTTP(w, req)

	if capturedDirective == nil {
		t.Fatal("route directive = nil, want origin directive")
	}
	if !capturedDirective.HasOrigin {
		t.Errorf("HasOrigin = false, want true")
	}
	if capturedDirective.OriginName != "api-origin" {
		t.Errorf("OriginName = %q, want api-origin", capturedDirective.OriginName)
	}
}

func TestMiddlewareTimeFuncOverride(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "night-block", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldTimeHour, Operator: OpGte, Value: "22"}},
			Actions:    []Action{{Type: ActionBlock, Status: 503, Body: "maintenance"}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	fixedTime := time.Date(2026, 4, 6, 23, 0, 0, 0, time.UTC)
	mw := NewMiddleware(store, dr, nil, WithTimeFunc(func() time.Time { return fixedTime }))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	w := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503 during maintenance window", w.Code)
	}
}

func TestSubstituteURL(t *testing.T) {
	tests := []struct {
		name string
		tmpl string
		path string
		want string
	}{
		{"no placeholders", "/new", "/old", "/new"},
		{"path substitution", "https://new.com$path", "/api/v1", "https://new.com/api/v1"},
		{"query substitution", "/new$query", "/old?page=1", "/new?page=1"},
		{"host substitution", "https://$host/new", "/old", "https://example.com/new"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			url := "https://example.com" + tc.path
			if tc.name == "query substitution" {
				url = "https://example.com/old?page=1"
			}
			r := httptest.NewRequest(http.MethodGet, url, nil)
			got := substituteURL(tc.tmpl, r)
			if got != tc.want {
				t.Errorf("substituteURL(%q) = %q, want %q", tc.tmpl, got, tc.want)
			}
		})
	}
}

func BenchmarkMiddleware(b *testing.B) {
	store := NewStore()
	_ = store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{
			{
				ID: "r1", Position: 1, Enabled: true,
				Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/admin"}},
				Actions:    []Action{{Type: ActionBlock, Status: 403}},
			},
			{
				ID: "r2", Position: 2, Enabled: true,
				Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/"}},
				Actions:    []Action{{Type: ActionSetHeader, Headers: map[string]string{"X-Frame-Options": "DENY"}}},
			},
		},
	})

	dr := &mockDomainResolver{domains: map[string]string{"example.com": "example.com"}}
	mw := NewMiddleware(store, dr, nil)

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := mw.Wrap(next)

	req := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	req.RemoteAddr = "1.2.3.4:1234"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}
}
