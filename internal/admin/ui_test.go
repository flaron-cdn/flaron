package admin_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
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
		PublicIp:  "198.51.100.1",
		Continent: "OC",
		Country:   "AU",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id:        "yyz",
		Location:  "Toronto",
		PublicIp:  "198.51.100.2",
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
		localID:    "syd",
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
	form := url.Values{
		"username": {username},
		"password": {password},
	}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.SessionCookieName {
			return c
		}
	}
	t.Fatalf("login failed for %s: status %d, body: %s", username, rec.Code, rec.Body.String())
	return nil
}

func TestUI_SPAServesIndexHTMLAndStrictCSP(t *testing.T) {
	srv := newTestUIServer(t)
	routes := srv.Routes()

	for _, route := range []string{"/", "/login", "/domains", "/nodes", "/dns/example.com"} {
		req := httptest.NewRequest(http.MethodGet, route, nil)
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: status = %d, want 200", route, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Errorf("GET %s: Content-Type = %q, want text/html", route, ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("GET %s: Cache-Control = %q, want no-store", route, cc)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "'unsafe-eval'") {
			t.Errorf("GET %s: unexpected CSP = %q", route, csp)
		}
		if !strings.Contains(strings.ToLower(rec.Body.String()), "<!doctype html>") {
			t.Errorf("GET %s: body does not look like HTML", route)
		}
	}
}

func TestUI_CSPMatchesEmbeddedBootstrapScriptSHA256(t *testing.T) {
	srv := newTestUIServer(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: status = %d, want 200", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	scriptRe := regexp.MustCompile(`(?is)<script(?:\s+[^>]*)?>([\s\S]*?)</script>`)
	matches := scriptRe.FindAllStringSubmatch(rec.Body.String(), -1)
	if len(matches) == 0 {
		t.Fatal("expected at least one inline bootstrap <script> in embedded dist/index.html")
	}
	for _, m := range matches {
		body := strings.ReplaceAll(m[1], "\r\n", "\n")
		sum := sha256.Sum256([]byte(body))
		wantToken := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !strings.Contains(csp, wantToken) {
			t.Errorf("CSP missing SHA-256 hash %s for embedded inline script; got CSP: %s", wantToken, csp)
		}
	}
	if !strings.Contains(csp, "frame-src 'self'") {
		t.Errorf("CSP missing frame-src 'self' for sandboxed preview iframe; got: %s", csp)
	}
	if strings.Contains(csp, "'unsafe-eval'") {
		t.Errorf("CSP must not allow 'unsafe-eval'; got: %s", csp)
	}
}

func TestUI_ImmutableAssetsAndMissingAsset404(t *testing.T) {
	srv := newTestUIServer(t)
	routes := srv.Routes()

	// Discover an immutable asset directly from the embedded index.html so the
	// test stays consistent even if dist/ is rebuilt concurrently on disk.
	reqIdx := httptest.NewRequest(http.MethodGet, "/", nil)
	recIdx := httptest.NewRecorder()
	routes.ServeHTTP(recIdx, reqIdx)
	immutableRe := regexp.MustCompile(`/_app/immutable/[^"'<>\s]+`)
	if immutablePath := immutableRe.FindString(recIdx.Body.String()); immutablePath != "" {
		req := httptest.NewRequest(http.MethodGet, immutablePath, nil)
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", immutablePath, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
			t.Errorf("GET %s: Cache-Control = %q, want immutable", immutablePath, cc)
		}
	}

	// Embedded root static file (logo.svg)
	reqLogo := httptest.NewRequest(http.MethodGet, "/logo.svg", nil)
	recLogo := httptest.NewRecorder()
	routes.ServeHTTP(recLogo, reqLogo)
	if recLogo.Code != http.StatusOK {
		t.Errorf("GET /logo.svg: status = %d, want 200", recLogo.Code)
	}

	// Missing asset under /_app/ or /static/ must return 404 (not index.html)
	for _, missing := range []string{"/_app/immutable/nonexistent.js", "/static/nonexistent.css"} {
		req := httptest.NewRequest(http.MethodGet, missing, nil)
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404", missing, rec.Code)
		}
	}
}

func TestUI_LoginAndLogout_JSONAndForm(t *testing.T) {
	srv := newTestUIServer(t)
	routes := srv.Routes()

	// JSON login success
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"username":"admin","password":"admin-password-12"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("JSON login: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var me admin.MeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatalf("unmarshal login response: %v", err)
	}
	if me.Username != "admin" || !me.IsAdmin {
		t.Errorf("unexpected login payload: %+v", me)
	}
	var hasSession bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.SessionCookieName && c.Value != "" && c.HttpOnly {
			hasSession = true
		}
	}
	if !hasSession {
		t.Error("expected HttpOnly session cookie on JSON login")
	}

	// JSON login wrong password
	reqBad := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
	reqBad.Header.Set("Content-Type", "application/json")
	recBad := httptest.NewRecorder()
	routes.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Errorf("bad JSON login: status = %d, want 401", recBad.Code)
	}

	// Form login redirects to /
	form := url.Values{"username": {"admin"}, "password": {"admin-password-12"}}
	reqForm := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	reqForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recForm := httptest.NewRecorder()
	routes.ServeHTTP(recForm, reqForm)
	if recForm.Code != http.StatusSeeOther || recForm.Header().Get("Location") != "/" {
		t.Errorf("form login: status=%d location=%q, want 303 /", recForm.Code, recForm.Header().Get("Location"))
	}

	// Logout without CSRF header rejected with 403 (LOW-02)
	reqOutNoCSRF := httptest.NewRequest(http.MethodPost, "/logout", nil)
	reqOutNoCSRF.Header.Set("Accept", "application/json")
	recOutNoCSRF := httptest.NewRecorder()
	routes.ServeHTTP(recOutNoCSRF, reqOutNoCSRF)
	if recOutNoCSRF.Code != http.StatusForbidden {
		t.Errorf("logout without CSRF header: status = %d, want 403", recOutNoCSRF.Code)
	}

	// JSON logout with X-Flaron-Admin: 1 clears cookie and returns 200
	reqOut := httptest.NewRequest(http.MethodPost, "/logout", nil)
	reqOut.Header.Set("Accept", "application/json")
	reqOut.Header.Set("X-Flaron-Admin", "1")
	recOut := httptest.NewRecorder()
	routes.ServeHTTP(recOut, reqOut)
	if recOut.Code != http.StatusOK {
		t.Errorf("JSON logout: status = %d, want 200", recOut.Code)
	}
	cleared := false
	for _, c := range recOut.Result().Cookies() {
		if c.Name == admin.SessionCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("expected session cookie to be cleared on logout")
	}
}

func TestUI_SSECluster_RequiresAuthAndStreamsJSON(t *testing.T) {
	srv := newTestUIServer(t)
	routes := srv.Routes()

	// Unauthenticated -> 401
	reqUnauth := httptest.NewRequest(http.MethodGet, "/sse/cluster", nil)
	recUnauth := httptest.NewRecorder()
	routes.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthed /sse/cluster: status = %d, want 401", recUnauth.Code)
	}

	// Authenticated -> streams event: cluster with valid JSON
	cookie := loginCookie(t, srv, "admin", "admin-password-12")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	req := httptest.NewRequest(http.MethodGet, "/sse/cluster", nil).WithContext(ctx)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("authed /sse/cluster: status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}

	var eventName, dataLine string
	scanner := bufio.NewScanner(strings.NewReader(rec.Body.String()))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") && eventName == "" {
			eventName = strings.TrimPrefix(line, "event: ")
		}
		if strings.HasPrefix(line, "data: ") && dataLine == "" {
			dataLine = strings.TrimPrefix(line, "data: ")
		}
	}
	if eventName != "cluster" {
		t.Errorf("SSE event = %q, want cluster", eventName)
	}
	if dataLine == "" {
		t.Fatalf("SSE data line missing; body:\n%s", rec.Body.String())
	}

	var payload struct {
		HealthStatus string `json:"health_status"`
		RaftState    string `json:"raft_state"`
		LeaderID     string `json:"leader_id"`
		RaftIndex    uint64 `json:"raft_index"`
		VoterCount   int    `json:"voter_count"`
		DomainCount  int    `json:"domain_count"`
		ZoneCount    int    `json:"zone_count"`
		Nodes        []struct {
			ID      string `json:"id"`
			Healthy bool   `json:"healthy"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(dataLine), &payload); err != nil {
		t.Fatalf("unmarshal SSE payload: %v (raw=%s)", err, dataLine)
	}
	if payload.HealthStatus != "healthy" || payload.RaftState != "Leader" || payload.LeaderID != "syd" || payload.RaftIndex != 42 {
		t.Errorf("unexpected cluster telemetry: %+v", payload)
	}
	if payload.DomainCount != 2 || payload.ZoneCount != 2 || len(payload.Nodes) != 2 || !payload.Nodes[0].Healthy {
		t.Errorf("unexpected counts: %+v", payload)
	}
}
