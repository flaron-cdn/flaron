package admin_test

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

type mockRaftReader struct {
	localID    string
	state      string
	isLeader   bool
	leaderID   string
	term       uint64
	voterCount int
}

func (m *mockRaftReader) LocalID() string   { return m.localID }
func (m *mockRaftReader) RaftState() string { return m.state }
func (m *mockRaftReader) IsLeader() bool    { return m.isLeader }
func (m *mockRaftReader) LeaderID() string  { return m.leaderID }
func (m *mockRaftReader) RaftTerm() uint64  { return m.term }
func (m *mockRaftReader) VoterCount() int   { return m.voterCount }

func newTestStore() *config.Store {
	store := config.NewStore()

	store.SetDomain(&pb.DomainConfig{
		Domain:       "example.com",
		Origin:       "10.0.0.1",
		WafEnabled:   true,
		CacheEnabled: false,
		ProbeInject:  true,
	})
	store.SetDomain(&pb.DomainConfig{
		Domain:       "test.org",
		Origin:       "10.0.0.2",
		WafEnabled:   false,
		CacheEnabled: true,
		ProbeInject:  false,
		Wildcard:     true,
	})

	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "test.org"})

	store.SetEdgeNode(&pb.EdgeNode{
		Id:        "syd",
		Location:  "Sydney",
		PublicIp:  "1.2.3.4",
		Continent: "OC",
		Country:   "AU",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id:        "yyz",
		Location:  "Toronto",
		PublicIp:  "5.6.7.8",
		Continent: "NA",
		Country:   "CA",
	})

	store.SetRaftIndex(42)

	return store
}

func newTestUIServer(t *testing.T) *admin.UIServer {
	t.Helper()

	store := newTestStore()

	users := &mockUserReader{users: map[string]*pb.User{
		"admin": {
			Username:       "admin",
			PasswordHash:   hashPassword(t, "admin-password-12"),
			Role:           pb.UserRole_ADMIN,
			AllowedDomains: []string{"*"},
		},
		"operator": {
			Username:       "operator",
			PasswordHash:   hashPassword(t, "operator-pass-12"),
			Role:           pb.UserRole_OPERATOR,
			AllowedDomains: []string{"example.com"},
		},
	}}

	keys := &mockAPIKeyReader{keys: map[string]*pb.APIKey{}}

	authSvc := admin.NewService(users, keys, admin.ServiceConfig{
		LockoutThreshold: 10,
		LockoutDuration:  15 * time.Minute,
	})

	session := admin.NewSessionManager(testSigningKey(), 4*time.Hour)

	raft := &mockRaftReader{
		state:      "Leader",
		isLeader:   true,
		leaderID:   "syd",
		term:       5,
		voterCount: 3,
	}

	srv, err := admin.NewUIServer(admin.UIServerConfig{
		Store:     store,
		Auth:      authSvc,
		Session:   session,
		Raft:      raft,
		StartTime: time.Now().Add(-2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("NewUIServer: %v", err)
	}
	return srv
}

func loginCookie(t *testing.T, srv *admin.UIServer, username, password string) *http.Cookie {
	t.Helper()

	form := url.Values{}
	form.Set("username", username)
	form.Set("password", password)

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.SessionCookieName && c.Value != "" && c.MaxAge != -1 {
			return c
		}
	}
	t.Fatalf("no session cookie after login as %s (status %d)", username, rec.Code)
	return nil
}

func authedRequest(t *testing.T, srv *admin.UIServer, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	cookie := loginCookie(t, srv, "admin", "admin-password-12")
	req := httptest.NewRequest(method, path, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	return rec
}

// --- Template Parsing ---

func TestUIServer_New(t *testing.T) {
	srv := newTestUIServer(t)
	if srv == nil {
		t.Fatal("NewUIServer returned nil")
	}
}

// --- Login Page ---

func TestUIServer_LoginPage_RendersForm(t *testing.T) {
	srv := newTestUIServer(t)
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{
		`name="username"`,
		`name="password"`,
		`type="submit"`,
		"Flaron",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /login: body missing %q", want)
		}
	}
}

func TestUIServer_LoginPOST_Success_RedirectsToDashboard(t *testing.T) {
	srv := newTestUIServer(t)

	form := url.Values{}
	form.Set("username", "admin")
	form.Set("password", "admin-password-12")

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login success: status %d, want 303", rec.Code)
	}

	loc := rec.Header().Get("Location")
	if loc != "/dashboard" {
		t.Errorf("POST /login success: Location = %q, want /dashboard", loc)
	}

	var hasCookie bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.SessionCookieName && c.Value != "" {
			hasCookie = true
			break
		}
	}
	if !hasCookie {
		t.Error("POST /login success: no session cookie set")
	}
}

func TestUIServer_LoginPOST_Failure_ReRendersWithError(t *testing.T) {
	srv := newTestUIServer(t)

	form := url.Values{}
	form.Set("username", "admin")
	form.Set("password", "wrong-password-1234")

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /login fail: status %d, want 401", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "login__error") {
		t.Error("POST /login fail: body should contain error element")
	}
}

func TestUIServer_LoginPOST_HTMX_Failure_Returns200WithError(t *testing.T) {
	srv := newTestUIServer(t)

	form := url.Values{}
	form.Set("username", "admin")
	form.Set("password", "wrong-password-1234")

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /login htmx fail: status %d, want 200 (so htmx swaps the error)", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "login__error") {
		t.Error("POST /login htmx fail: body should contain error element")
	}
}

func TestUIServer_LoginPOST_HTMX_ReturnsFullPage(t *testing.T) {
	srv := newTestUIServer(t)

	form := url.Values{}
	form.Set("username", "admin")
	form.Set("password", "admin-password-12")

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /login htmx: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "sidebar") {
		t.Error("POST /login htmx: should return full dashboard page for outerHTML swap")
	}
}

// --- Logout ---

func TestUIServer_Logout_ClearsCookieAndRedirects(t *testing.T) {
	srv := newTestUIServer(t)
	cookie := loginCookie(t, srv, "admin", "admin-password-12")

	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /logout: status %d, want 303", rec.Code)
	}

	loc := rec.Header().Get("Location")
	if loc != "/login" {
		t.Errorf("POST /logout: Location = %q, want /login", loc)
	}

	var cleared bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.SessionCookieName && c.MaxAge == -1 {
			cleared = true
			break
		}
	}
	if !cleared {
		t.Error("POST /logout: session cookie not cleared")
	}
}

// --- Auth Required ---

func TestUIServer_Dashboard_RequiresAuth(t *testing.T) {
	srv := newTestUIServer(t)

	req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET /dashboard (no auth): status %d, want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/login" {
		t.Errorf("GET /dashboard (no auth): Location = %q, want /login", loc)
	}
}

func TestUIServer_Domains_RequiresAuth(t *testing.T) {
	srv := newTestUIServer(t)

	req := httptest.NewRequest(http.MethodGet, "/domains", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET /domains (no auth): status %d, want 303", rec.Code)
	}
}

// --- Root Redirect ---

func TestUIServer_Root_RedirectsToDashboard(t *testing.T) {
	srv := newTestUIServer(t)

	rec := authedRequest(t, srv, http.MethodGet, "/")

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET / (authed): status %d, want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/dashboard" {
		t.Errorf("GET / (authed): Location = %q, want /dashboard", loc)
	}
}

// --- Dashboard Page ---

func TestUIServer_Dashboard_RendersClusterData(t *testing.T) {
	srv := newTestUIServer(t)
	rec := authedRequest(t, srv, http.MethodGet, "/dashboard")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /dashboard: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{
		"sidebar",
		"Dashboard",
		"cluster-status",
		"cluster-metrics",
		"cluster-nodes",
		"raft-detail",
		"Sydney",
		"Toronto",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /dashboard: body missing %q", want)
		}
	}
}

// --- Dashboard Fragment ---

func TestUIServer_DashboardFragment_NoLayout(t *testing.T) {
	srv := newTestUIServer(t)
	rec := authedRequest(t, srv, http.MethodGet, "/fragment/dashboard")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /fragment/dashboard: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if strings.Contains(body, "sidebar") {
		t.Error("GET /fragment/dashboard: should NOT include layout/sidebar")
	}
	if !strings.Contains(body, "cluster-status") {
		t.Error("GET /fragment/dashboard: should contain cluster-status")
	}
}

// --- Domains Page ---

func TestUIServer_DomainsPage_RendersDomainList(t *testing.T) {
	srv := newTestUIServer(t)
	rec := authedRequest(t, srv, http.MethodGet, "/domains")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /domains: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{
		"sidebar",
		"Proxy Domains",
		"domain-rows",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /domains: body missing %q", want)
		}
	}
}

// --- Domain Rows Fragment ---

func TestUIServer_DomainRowsFragment_ListsDomains(t *testing.T) {
	srv := newTestUIServer(t)
	rec := authedRequest(t, srv, http.MethodGet, "/fragment/domains/rows")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /fragment/domains/rows: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "example.com") {
		t.Error("GET /fragment/domains/rows: missing example.com")
	}
	if !strings.Contains(body, "test.org") {
		t.Error("GET /fragment/domains/rows: missing test.org")
	}
}

func TestUIServer_DomainRowsFragment_OperatorSeesOnlyAllowed(t *testing.T) {
	srv := newTestUIServer(t)
	cookie := loginCookie(t, srv, "operator", "operator-pass-12")

	req := httptest.NewRequest(http.MethodGet, "/fragment/domains/rows", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "example.com") {
		t.Error("operator should see example.com")
	}
	if strings.Contains(body, "test.org") {
		t.Error("operator should NOT see test.org")
	}
}

// --- SSE Cluster Endpoint ---

func TestUIServer_SSECluster_StreamsEvents(t *testing.T) {
	srv := newTestUIServer(t)
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	cookie := loginCookie(t, srv, "admin", "admin-password-12")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/sse/cluster", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookie)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("SSE Content-Type = %q, want text/event-stream", ct)
	}

	wantEvents := map[string]bool{
		"cluster-status":  false,
		"cluster-metrics": false,
		"cluster-nodes":   false,
		"raft-detail":     false,
	}

	scanner := bufio.NewScanner(resp.Body)
	seen := 0
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") {
			name := strings.TrimPrefix(line, "event: ")
			if _, ok := wantEvents[name]; ok {
				wantEvents[name] = true
				seen++
			}
		}
		if seen >= 4 {
			break
		}
	}

	for name, found := range wantEvents {
		if !found {
			t.Errorf("SSE: never received event %q", name)
		}
	}
}

func TestUIServer_SSECluster_RequiresAuth(t *testing.T) {
	srv := newTestUIServer(t)

	req := httptest.NewRequest(http.MethodGet, "/sse/cluster", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET /sse/cluster (no auth): status %d, want 303", rec.Code)
	}
}

// --- Static Assets ---

func TestUIServer_StaticCSS_Served(t *testing.T) {
	srv := newTestUIServer(t)

	req := httptest.NewRequest(http.MethodGet, "/static/style.css", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /static/style.css: status %d, want 200", rec.Code)
	}

	ct := rec.Header().Get("Content-Type")
	if !strings.Contains(ct, "css") {
		t.Errorf("GET /static/style.css: Content-Type = %q, want text/css", ct)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "--color-") {
		t.Error("GET /static/style.css: body does not look like the design token CSS")
	}
}

func TestUIServer_Static404_ForMissing(t *testing.T) {
	srv := newTestUIServer(t)

	req := httptest.NewRequest(http.MethodGet, "/static/nonexistent.js", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /static/nonexistent.js: status %d, want 404", rec.Code)
	}
}

// --- Security Headers ---

func TestUIServer_Pages_HaveSecurityHeaders(t *testing.T) {
	srv := newTestUIServer(t)
	rec := authedRequest(t, srv, http.MethodGet, "/dashboard")

	tests := []struct {
		header string
		want   string
	}{
		{"Cache-Control", "no-store"},
		{"X-Frame-Options", "DENY"},
		{"X-Content-Type-Options", "nosniff"},
		{"Referrer-Policy", "strict-origin-when-cross-origin"},
	}

	for _, tc := range tests {
		t.Run(tc.header, func(t *testing.T) {
			got := rec.Header().Get(tc.header)
			if got != tc.want {
				t.Errorf("%s = %q, want %q", tc.header, got, tc.want)
			}
		})
	}

	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Error("Content-Security-Policy header missing")
	}
}
