package admin_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func newExtendedTestStore() *config.Store {
	store := newTestStore()

	store.SetCertMeta(&pb.CertMetadata{
		Domain:   "example.com",
		Issuer:   "Let's Encrypt",
		NotAfter: timestamppb.New(time.Now().Add(60 * 24 * time.Hour)),
	})
	store.SetCertMeta(&pb.CertMetadata{
		Domain:   "expiring.com",
		Issuer:   "Let's Encrypt",
		NotAfter: timestamppb.New(time.Now().Add(10 * 24 * time.Hour)),
	})
	store.SetCertMeta(&pb.CertMetadata{
		Domain:   "warning.com",
		Issuer:   "ZeroSSL",
		NotAfter: timestamppb.New(time.Now().Add(20 * 24 * time.Hour)),
	})

	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "www",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "1.2.3.4"},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "mail",
		Type:  pb.DNSRecordType_MX,
		Ttl:   3600,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 10, Exchange: "mail.example.com"}},
	})

	store.SetGlobalSettings(&pb.GlobalSettings{
		AdminEmail:          "admin@example.com",
		DefaultTtl:          300,
		ProxyTimeoutSeconds: 30,
		SessionTtlHours:     4,
		AdminRateLimit:      100,
		AcmeStaging:         true,
	})

	store.SetUser(&pb.User{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	})
	store.SetUser(&pb.User{
		Username:       "operator",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com"},
	})

	return store
}

func newExtendedUIServer(t *testing.T) *admin.UIServer {
	t.Helper()

	store := newExtendedTestStore()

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

	engine := analytics.New(analytics.Config{})
	for i := 0; i < 100; i++ {
		engine.Record(analytics.RequestEvent{
			Domain:      "example.com",
			StatusCode:  200,
			BytesIn:     1024,
			BytesOut:    4096,
			CacheStatus: analytics.CacheHit,
			Country:     "AU",
		})
	}
	engine.Flush()

	auditLog := admin.NewAuditLog(100)
	auditLog.Record(admin.AuditEntry{
		User:     "admin",
		Action:   "login",
		Result:   "success",
		SourceIP: "10.0.0.1",
	})
	auditLog.Record(admin.AuditEntry{
		User:     "admin",
		Action:   "domain.create",
		Result:   "success",
		SourceIP: "10.0.0.1",
	})

	srv, err := admin.NewUIServer(admin.UIServerConfig{
		Store:     store,
		Auth:      authSvc,
		Session:   session,
		Raft:      raft,
		Analytics: engine,
		AuditLog:  auditLog,
		StartTime: time.Now().Add(-2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("NewUIServer: %v", err)
	}
	return srv
}

func extAuthedRequest(t *testing.T, srv *admin.UIServer, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	cookie := loginCookie(t, srv, "admin", "admin-password-12")
	req := httptest.NewRequest(method, path, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	return rec
}

func operatorRequest(t *testing.T, srv *admin.UIServer, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	cookie := loginCookie(t, srv, "operator", "operator-pass-12")
	req := httptest.NewRequest(method, path, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	return rec
}

// --- DNS Zones Page ---

func TestUIServer_DNSZones_RendersZoneList(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/dns")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /dns: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{"sidebar", "DNS Zones", "example.com", "test.org"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /dns: body missing %q", want)
		}
	}
}

func TestUIServer_DNSZones_RequiresAuth(t *testing.T) {
	srv := newExtendedUIServer(t)
	req := httptest.NewRequest(http.MethodGet, "/dns", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET /dns (no auth): status %d, want 303", rec.Code)
	}
}

func TestUIServer_DNSZonesFragment_NoLayout(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/fragment/dns")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /fragment/dns: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if strings.Contains(body, "sidebar") {
		t.Error("fragment should NOT include layout")
	}
	if !strings.Contains(body, "example.com") {
		t.Error("fragment should contain zone data")
	}
}

// --- DNS Records Page ---

func TestUIServer_DNSRecords_RendersRecordList(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/dns/example.com")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /dns/example.com: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{"example.com", "www", "1.2.3.4"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /dns/example.com: body missing %q", want)
		}
	}
}

func TestUIServer_DNSRecords_DeniesUnauthorizedZone(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/dns/test.org")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /dns/test.org (operator): status %d, want 404", rec.Code)
	}
}

func TestUIServer_DNSRecordsFragment_DeniesUnauthorizedZone(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/fragment/dns/test.org/records")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /fragment/dns/test.org/records (operator): status %d, want 404", rec.Code)
	}
}

// --- Certificates Page ---

func TestUIServer_Certs_RendersCertList(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/certs")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /certs: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{"Certificates", "example.com", "expiring.com", "warning.com"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /certs: body missing %q", want)
		}
	}
}

func TestUIServer_Certs_NilNotAfterSkipped(t *testing.T) {
	store := newExtendedTestStore()
	store.SetCertMeta(&pb.CertMetadata{
		Domain: "broken.com",
		Issuer: "BadCA",
		// NotAfter is nil — must not panic
	})

	users := &mockUserReader{users: map[string]*pb.User{
		"admin": {
			Username:       "admin",
			PasswordHash:   hashPassword(&testing.T{}, "admin-password-12"),
			Role:           pb.UserRole_ADMIN,
			AllowedDomains: []string{"*"},
		},
	}}
	keys := &mockAPIKeyReader{keys: map[string]*pb.APIKey{}}
	authSvc := admin.NewService(users, keys, admin.ServiceConfig{
		LockoutThreshold: 10,
		LockoutDuration:  15 * time.Minute,
	})
	session := admin.NewSessionManager(testSigningKey(), 4*time.Hour)
	raft := &mockRaftReader{state: "Leader", isLeader: true, leaderID: "syd", term: 5, voterCount: 3}

	srv, err := admin.NewUIServer(admin.UIServerConfig{
		Store:     store,
		Auth:      authSvc,
		Session:   session,
		Raft:      raft,
		StartTime: time.Now(),
	})
	if err != nil {
		t.Fatalf("NewUIServer: %v", err)
	}

	cookie := loginCookie(t, srv, "admin", "admin-password-12")
	req := httptest.NewRequest(http.MethodGet, "/certs", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /certs with nil NotAfter cert: status %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "broken.com") {
		t.Error("cert with nil NotAfter should be skipped, not rendered")
	}
}

func TestUIServer_Certs_ExpiryColorCoding(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/certs")

	body := rec.Body.String()
	if !strings.Contains(body, "badge--success") {
		t.Error("should have green badge for cert > 30d")
	}
	if !strings.Contains(body, "badge--danger") {
		t.Error("should have red badge for cert < 14d")
	}
	if !strings.Contains(body, "badge--warning") {
		t.Error("should have yellow badge for cert 14-30d")
	}
}

func TestUIServer_CertsFragment_NoLayout(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/fragment/certs")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /fragment/certs: status %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "sidebar") {
		t.Error("fragment should NOT include layout")
	}
}

// --- Analytics Page ---

func TestUIServer_Analytics_RendersChartData(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/analytics")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /analytics: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{"Analytics", "Total Requests", "100", "Cache Hit Rate"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /analytics: body missing %q", want)
		}
	}
}

func TestUIServer_Analytics_RangeParam(t *testing.T) {
	srv := newExtendedUIServer(t)

	for _, r := range []string{"1h", "6h", "24h", "7d", "30d"} {
		t.Run(r, func(t *testing.T) {
			rec := extAuthedRequest(t, srv, http.MethodGet, "/analytics?range="+r)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d, want 200", rec.Code)
			}
			if !strings.Contains(rec.Body.String(), "btn--primary") {
				t.Error("should have active range button")
			}
		})
	}
}

func TestUIServer_AnalyticsFragment_ReturnsCharts(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/fragment/analytics?range=1h")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /fragment/analytics: status %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "sidebar") {
		t.Error("fragment should NOT include layout")
	}
	if !strings.Contains(body, "Total Requests") {
		t.Error("fragment should contain analytics summary")
	}
}

// --- Edge Nodes Page ---

func TestUIServer_Nodes_RendersNodeCards(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/nodes")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /nodes: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{"Edge Network", "Sydney", "Toronto"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /nodes: body missing %q", want)
		}
	}
}

func TestUIServer_NodesFragment_NoLayout(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/fragment/nodes")

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "sidebar") {
		t.Error("fragment should NOT include layout")
	}
}

// --- Settings Page ---

func TestUIServer_Settings_RendersForAdmin(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/settings")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /settings: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{"Settings", "settingsEditor()", "userManager()", "Users"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /settings: body missing %q", want)
		}
	}
}

func TestUIServer_Settings_DeniedForOperator(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/settings")

	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /settings (operator): status %d, want 403", rec.Code)
	}
}

func TestUIServer_SettingsFragment_AdminOnly(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/fragment/settings")

	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /fragment/settings (operator): status %d, want 403", rec.Code)
	}
}

// --- Audit Log Page ---

func TestUIServer_Audit_RendersEntries(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/audit")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /audit: status %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	for _, want := range []string{"Audit Log", "login", "domain.create", "success"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /audit: body missing %q", want)
		}
	}
}

func TestUIServer_Audit_DeniedForOperator(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/audit")

	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /audit (operator): status %d, want 403", rec.Code)
	}
}

func TestUIServer_AuditFragment_AdminOnly(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/fragment/audit")

	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /fragment/audit (operator): status %d, want 403", rec.Code)
	}
}

// --- Operator domain scoping ---

func TestUIServer_DNSZones_OperatorSeesOnlyAllowed(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/dns")

	body := rec.Body.String()
	if !strings.Contains(body, "example.com") {
		t.Error("operator should see example.com")
	}
	if strings.Contains(body, "test.org") {
		t.Error("operator should NOT see test.org")
	}
}

func TestUIServer_Certs_OperatorSeesOnlyAllowed(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/certs")

	body := rec.Body.String()
	if !strings.Contains(body, "example.com") {
		t.Error("operator should see example.com cert")
	}
	if strings.Contains(body, "expiring.com") {
		t.Error("operator should NOT see expiring.com cert")
	}
}

func TestUIServer_Analytics_DeniedForOperator(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/analytics")

	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /analytics (operator): status %d, want 403", rec.Code)
	}
}

func TestUIServer_AnalyticsFragment_AdminOnly(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := operatorRequest(t, srv, http.MethodGet, "/fragment/analytics")

	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /fragment/analytics (operator): status %d, want 403", rec.Code)
	}
}

// --- Format helpers ---

func TestFormatBytes(t *testing.T) {
	srv := newExtendedUIServer(t)
	rec := extAuthedRequest(t, srv, http.MethodGet, "/analytics")

	body := rec.Body.String()
	if !strings.Contains(body, "KB") && !strings.Contains(body, "MB") && !strings.Contains(body, "B") {
		t.Error("analytics should show formatted byte values")
	}
}

// --- All new routes require auth ---

func TestUIServer_NewRoutes_RequireAuth(t *testing.T) {
	srv := newExtendedUIServer(t)

	paths := []string{"/dns", "/certs", "/analytics", "/nodes", "/settings", "/audit"}
	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			srv.Routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusSeeOther {
				t.Errorf("GET %s (no auth): status %d, want 303", p, rec.Code)
			}
		})
	}
}

func TestUIServer_FragmentHandlers_SetNavTrigger(t *testing.T) {
	srv := newExtendedUIServer(t)

	tests := []struct {
		path      string
		wantNav   string
		wantTitle string
	}{
		{"/fragment/dashboard", "dashboard", "Dashboard"},
		{"/fragment/domains", "domains", "Proxy Domains"},
		{"/fragment/dns", "dns", "DNS Zones"},
		{"/fragment/certs", "certs", "Certificates"},
		{"/fragment/analytics?range=24h", "analytics", "Analytics"},
		{"/fragment/nodes", "nodes", "Edge Network"},
		{"/fragment/settings", "settings", "Settings"},
		{"/fragment/audit", "audit", "Audit Log"},
		{"/fragment/nameservers", "nameservers", "Nameservers"},
		{"/fragment/origins", "origins", "Origins"},
		{"/fragment/auroras", "auroras", "Aurora Rules"},
		{"/fragment/flares", "flares", "Edge Functions"},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			rec := extAuthedRequest(t, srv, http.MethodGet, tc.path)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d, want 200", rec.Code)
			}

			trigger := rec.Header().Get("HX-Trigger")
			if trigger == "" {
				t.Fatal("missing HX-Trigger header")
			}

			var triggerData map[string]map[string]string
			if err := json.Unmarshal([]byte(trigger), &triggerData); err != nil {
				t.Fatalf("invalid HX-Trigger JSON %q: %v", trigger, err)
			}

			navUpdate, ok := triggerData["navUpdate"]
			if !ok {
				t.Fatal("HX-Trigger missing navUpdate key")
			}
			if navUpdate["nav"] != tc.wantNav {
				t.Errorf("nav = %q, want %q", navUpdate["nav"], tc.wantNav)
			}
			if navUpdate["title"] != tc.wantTitle {
				t.Errorf("title = %q, want %q", navUpdate["title"], tc.wantTitle)
			}
		})
	}
}

func TestUIServer_FragmentDetailHandlers_SetNavTrigger(t *testing.T) {
	srv := newExtendedUIServer(t)

	tests := []struct {
		path      string
		wantNav   string
		wantTitle string
	}{
		{"/fragment/domains/example.com", "domains", "Site Detail"},
		{"/fragment/dns/example.com/records", "dns", "DNS Records"},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			rec := extAuthedRequest(t, srv, http.MethodGet, tc.path)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d, want 200", rec.Code)
			}

			trigger := rec.Header().Get("HX-Trigger")
			if trigger == "" {
				t.Fatal("missing HX-Trigger header")
			}

			var triggerData map[string]map[string]string
			if err := json.Unmarshal([]byte(trigger), &triggerData); err != nil {
				t.Fatalf("invalid HX-Trigger JSON %q: %v", trigger, err)
			}

			navUpdate, ok := triggerData["navUpdate"]
			if !ok {
				t.Fatal("HX-Trigger missing navUpdate key")
			}
			if navUpdate["nav"] != tc.wantNav {
				t.Errorf("nav = %q, want %q", navUpdate["nav"], tc.wantNav)
			}
			if navUpdate["title"] != tc.wantTitle {
				t.Errorf("title = %q, want %q", navUpdate["title"], tc.wantTitle)
			}
		})
	}
}

func TestUIServer_NewFragments_RequireAuth(t *testing.T) {
	srv := newExtendedUIServer(t)

	paths := []string{
		"/fragment/dns", "/fragment/certs", "/fragment/analytics",
		"/fragment/nodes", "/fragment/settings", "/fragment/audit",
	}
	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			srv.Routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusSeeOther {
				t.Errorf("GET %s (no auth): status %d, want 303", p, rec.Code)
			}
		})
	}
}
