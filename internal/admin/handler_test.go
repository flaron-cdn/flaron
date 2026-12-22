package admin_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

type mockRaftProposer struct {
	mu         sync.Mutex
	entries    []*pb.RaftLogEntry
	isLeader   bool
	leaderAddr string
	applyErr   error
}

func (m *mockRaftProposer) Apply(entry *pb.RaftLogEntry, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applyErr != nil {
		return m.applyErr
	}
	m.entries = append(m.entries, entry)
	return nil
}

func (m *mockRaftProposer) IsLeader() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isLeader
}

func (m *mockRaftProposer) LeaderAddress() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.leaderAddr
}

func (m *mockRaftProposer) appliedEntries() []*pb.RaftLogEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]*pb.RaftLogEntry, len(m.entries))
	copy(cp, m.entries)
	return cp
}

func newTestAPIHandler(isLeader bool) (*admin.Handler, *config.Store, *mockRaftProposer) {
	store := config.NewStore()
	proposer := &mockRaftProposer{
		isLeader:   isLeader,
		leaderAddr: "10.0.0.1:4647",
	}
	h := admin.NewHandler(store, proposer)
	return h, store, proposer
}

func doRequest(t *testing.T, handler http.Handler, method, path, body string, auth *admin.AuthInfo) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if auth != nil {
		r = r.WithContext(admin.SetAuthInfo(r.Context(), *auth))
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func adminAuth() *admin.AuthInfo {
	return &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}
}

func operatorAuth(domains ...string) *admin.AuthInfo {
	return &admin.AuthInfo{
		Username:       "operator",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: domains,
	}
}

// --- DNS Zone Tests ---

func TestListZones_Admin_ReturnsAll(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com"})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "other.net", PrimaryNs: "ns1.other.net"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/dns/zones", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var zones []admin.ZoneResponse
	if err := json.Unmarshal(w.Body.Bytes(), &zones); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(zones) != 2 {
		t.Fatalf("expected 2 zones, got %d", len(zones))
	}
}

func TestListZones_Operator_FilteredByAllowedDomains(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "allowed.com"})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "forbidden.com"})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "also-allowed.org"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/dns/zones", "", operatorAuth("allowed.com", "also-allowed.org"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var zones []admin.ZoneResponse
	if err := json.Unmarshal(w.Body.Bytes(), &zones); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(zones) != 2 {
		t.Fatalf("expected 2 zones, got %d", len(zones))
	}
	for _, z := range zones {
		if z.Zone == "forbidden.com" {
			t.Fatal("operator should not see forbidden.com")
		}
	}
}

func TestListZones_NoAuth_Returns401(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/dns/zones", "", nil)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestCreateZone_ProposesToRaft(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"zone":"new.com","primary_ns":"ns1.new.com","admin_email":"admin@new.com"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/dns/zones", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_DNS_ZONE_CHANGE {
		t.Fatalf("expected DNS_ZONE_CHANGE entry type, got %v", entries[0].Type)
	}
}

func TestCreateZone_NonLeader_Returns307(t *testing.T) {
	h, _, _ := newTestAPIHandler(false)

	body := `{"zone":"new.com","primary_ns":"ns1.new.com"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/dns/zones", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d: %s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if loc == "" {
		t.Fatal("expected Location header for redirect")
	}
}

func TestNonLeader_RedirectUsesAdminPort(t *testing.T) {
	h, _, _ := newTestAPIHandler(false)

	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", `{"domain":"x.com","origin":"1.2.3.4"}`, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, ":4648") {
		t.Fatalf("redirect should use admin port 4648, got Location: %s", loc)
	}
	if strings.Contains(loc, ":4647") {
		t.Fatalf("redirect must NOT use raft port 4647, got Location: %s", loc)
	}
}

// --- DNS Record Tests ---

func TestListRecords_ForZone(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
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
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 10, Exchange: "mx.example.com"}},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/dns/zones/example.com/records", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var records []admin.RecordResponse
	if err := json.Unmarshal(w.Body.Bytes(), &records); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}
}

func TestListRecords_UnauthorizedZone_Returns403(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "forbidden.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "forbidden.com",
		Name:  "@",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "1.2.3.4"},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/dns/zones/forbidden.com/records", "", operatorAuth("other.com"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateRecord_ProposesToRaft(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})

	body := `{"name":"www","type":"A","ttl":300,"value":"1.2.3.4"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/dns/zones/example.com/records", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_DNS_RECORD_CHANGE {
		t.Fatalf("expected DNS_RECORD_CHANGE, got %v", entries[0].Type)
	}
}

func TestCreateRecord_NonLeader_Returns307(t *testing.T) {
	h, store, _ := newTestAPIHandler(false)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})

	body := `{"name":"www","type":"A","ttl":300,"value":"1.2.3.4"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/dns/zones/example.com/records", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestDeleteRecord_ProposesToRaft(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "www",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "1.2.3.4"},
	})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/dns/zones/example.com/records/www/A", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_DNS_RECORD_CHANGE {
		t.Fatalf("expected DNS_RECORD_CHANGE, got %v", entries[0].Type)
	}
}

func TestDeleteRecord_OperatorUnauthorized_Returns403(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "forbidden.com"})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/dns/zones/forbidden.com/records/www/A", "", operatorAuth("other.com"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestCreateRecord_DYNA_Rejected(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})

	body := `{"name":"@","type":"DYNA","ttl":300,"value":"1.2.3.4"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/dns/zones/example.com/records", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DYNA creation, got %d: %s", w.Code, w.Body.String())
	}
}

func TestListRecords_DYNARecords_Excluded(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "www",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "1.2.3.4"},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com",
		Name: "@",
		Type: pb.DNSRecordType_DYNA,
		Ttl:  300,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{{Datacenter: "syd", Ips: []string{"1.2.3.4"}}},
		}},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/dns/zones/example.com/records", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var records []admin.RecordResponse
	if err := json.Unmarshal(w.Body.Bytes(), &records); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 records (A + DYNA) by default, got %d", len(records))
	}

	// ?exclude_dyna=true filters out DYNA records
	wFiltered := doRequest(t, h.Routes(), "GET", "/api/v1/dns/zones/example.com/records?exclude_dyna=true", "", adminAuth())
	if wFiltered.Code != http.StatusOK {
		t.Fatalf("expected 200 for exclude_dyna, got %d: %s", wFiltered.Code, wFiltered.Body.String())
	}
	var filtered []admin.RecordResponse
	if err := json.Unmarshal(wFiltered.Body.Bytes(), &filtered); err != nil {
		t.Fatalf("unmarshal filtered: %v", err)
	}
	for _, r := range filtered {
		if r.Type == "DYNA" {
			t.Error("DYNA records should be excluded when exclude_dyna=true")
		}
	}
	if len(filtered) != 1 {
		t.Fatalf("expected 1 record (A only) when exclude_dyna=true, got %d", len(filtered))
	}
}

// --- Domain Tests ---

func TestListDomains_Admin_ReturnsAll(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})
	store.SetDomain(&pb.DomainConfig{Domain: "other.net", Origin: "10.0.0.2"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var domains []admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &domains); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(domains) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(domains))
	}
}

func TestListDomains_Operator_FilteredByAllowedDomains(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "allowed.com", Origin: "10.0.0.1"})
	store.SetDomain(&pb.DomainConfig{Domain: "forbidden.com", Origin: "10.0.0.2"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains", "", operatorAuth("allowed.com"))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var domains []admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &domains); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(domains) != 1 {
		t.Fatalf("expected 1 domain, got %d", len(domains))
	}
	if domains[0].Domain != "allowed.com" {
		t.Fatalf("expected allowed.com, got %s", domains[0].Domain)
	}
}

func TestCreateDomain_ProposesToRaft(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"domain":"new.com","origin":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_CONFIG_UPDATE {
		t.Fatalf("expected CONFIG_UPDATE, got %v", entries[0].Type)
	}
}

func TestCreateDomain_NonLeader_Returns307(t *testing.T) {
	h, _, _ := newTestAPIHandler(false)

	body := `{"domain":"new.com","origin":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestDeleteDomain_ProposesToRaft(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "doomed.com", Origin: "10.0.0.1"})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/domains/doomed.com", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_DOMAIN_DELETE {
		t.Fatalf("expected DOMAIN_DELETE, got %v", entries[0].Type)
	}
}

func TestDeleteDomain_OperatorUnauthorized_Returns403(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "forbidden.com", Origin: "10.0.0.1"})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/domains/forbidden.com", "", operatorAuth("other.com"))

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestCreateDomain_OperatorCanCreateAllowed(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web", Address: "10.0.0.1", Port: 443, Tls: true})

	body := `{"domain":"allowed.com","origin":"web"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, operatorAuth("allowed.com"))

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
	if len(proposer.appliedEntries()) != 1 {
		t.Fatal("expected 1 raft entry")
	}
}

func TestCreateZone_OversizedBody_Returns413(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	bigBody := strings.Repeat("x", admin.MaxAPIBodySize+1)
	w := doRequest(t, h.Routes(), "POST", "/api/v1/dns/zones", bigBody, adminAuth())

	if w.Code != http.StatusRequestEntityTooLarge && w.Code != http.StatusBadRequest {
		t.Fatalf("expected 413 or 400 for oversized body, got %d", w.Code)
	}
}

func TestCreateDomain_OversizedBody_Returns413(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	bigBody := strings.Repeat("x", admin.MaxAPIBodySize+1)
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", bigBody, adminAuth())

	if w.Code != http.StatusRequestEntityTooLarge && w.Code != http.StatusBadRequest {
		t.Fatalf("expected 413 or 400 for oversized body, got %d", w.Code)
	}
}

func TestCreateRecord_OversizedBody_Returns413(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})

	bigBody := strings.Repeat("x", admin.MaxAPIBodySize+1)
	w := doRequest(t, h.Routes(), "POST", "/api/v1/dns/zones/example.com/records", bigBody, adminAuth())

	if w.Code != http.StatusRequestEntityTooLarge && w.Code != http.StatusBadRequest {
		t.Fatalf("expected 413 or 400 for oversized body, got %d", w.Code)
	}
}

func TestCreateDomain_OperatorCannotCreateForbidden(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"domain":"forbidden.com","origin":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, operatorAuth("allowed.com"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Zone Auto-Population Tests ---

func TestCreateZone_AutoPopulates_SOA_NS(t *testing.T) {
	store := config.NewStore()
	store.SetGlobalSettings(&pb.GlobalSettings{AdminEmail: "admin@example.com"})
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer, admin.WithDefaultNSDomain("example.com"))

	body := `{"zone":"test.com"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/dns/zones", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	// Should have: 1 zone + at least 1 record entry (NS records are part of zone config)
	if len(entries) < 1 {
		t.Fatalf("expected at least 1 raft entry, got %d", len(entries))
	}

	// First entry should be the zone with auto-populated SOA fields.
	var zone pb.ZoneConfig
	if err := proto.Unmarshal(entries[0].Payload, &zone); err != nil {
		t.Fatalf("unmarshal zone: %v", err)
	}
	if zone.PrimaryNs == "" {
		t.Error("expected auto-populated PrimaryNs")
	}
	if zone.AdminEmail == "" {
		t.Error("expected auto-populated AdminEmail")
	}
	if len(zone.Nameservers) != 4 {
		t.Errorf("expected 4 nameservers, got %d", len(zone.Nameservers))
	}
	if zone.Refresh == 0 {
		t.Error("expected non-zero Refresh")
	}
}

func TestCreateZone_ExplicitSOA_NotOverwritten(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer, admin.WithDefaultNSDomain("example.com"))

	body := `{"zone":"custom.com","primary_ns":"ns1.custom.com","admin_email":"ops@custom.com","nameservers":["ns1.custom.com","ns2.custom.com"]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/dns/zones", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var zone pb.ZoneConfig
	entries := proposer.appliedEntries()
	if err := proto.Unmarshal(entries[0].Payload, &zone); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if zone.PrimaryNs != "ns1.custom.com" {
		t.Errorf("PrimaryNs should not be overwritten, got %q", zone.PrimaryNs)
	}
	if zone.AdminEmail != "ops@custom.com" {
		t.Errorf("AdminEmail should not be overwritten, got %q", zone.AdminEmail)
	}
}

func TestCreateDomain_AutoCreatesDYNA(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "test.com"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-1", PublicIp: "1.2.3.4", PublicIpv6: "2001:db8::1"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-2", PublicIp: "5.6.7.8"})

	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)

	body := `{"domain":"app.test.com","origin":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	// Should have: 1 CONFIG_UPDATE (domain) + 1 DNS_RECORD_CHANGE (DYNA)
	if len(entries) < 2 {
		t.Fatalf("expected at least 2 raft entries (domain + DYNA), got %d", len(entries))
	}

	foundDYNA := false
	for _, e := range entries {
		if e.Type == pb.EntryType_DNS_RECORD_CHANGE {
			var rec pb.DNSRecord
			if err := proto.Unmarshal(e.Payload, &rec); err != nil {
				t.Fatalf("unmarshal record: %v", err)
			}
			if rec.Zone == "test.com" && rec.Name == "app" && rec.Type == pb.DNSRecordType_DYNA {
				foundDYNA = true
				dyna := rec.GetDyna()
				if dyna == nil || len(dyna.Targets) == 0 {
					t.Fatal("DYNA record has no targets")
				}
			}
		}
	}
	if !foundDYNA {
		t.Fatal("expected auto-created DYNA record for app.test.com")
	}
}

func TestCreateDomain_NoDYNA_WhenNoMatchingZone(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)

	body := `{"domain":"app.unmanaged.com","origin":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected only 1 raft entry (domain), got %d", len(entries))
	}
}

func TestCreateDomain_AutoCreatesDYNA_FromExistingDYNARecords(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "test.example.com"})

	// No edge nodes registered — but existing DYNA records in another zone
	// (this is the configimport path: edge_ips become GeoTargets on DYNA records).
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_DYNA, Ttl: 300,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "syd", Ips: []string{"198.51.100.10", "2001:db8:1::1"}},
				{Datacenter: "hel", Ips: []string{"203.0.113.10"}},
			},
		}},
	})

	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)

	body := `{"domain":"httpbin.test.example.com","origin":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) < 2 {
		t.Fatalf("expected at least 2 raft entries (domain + DYNA), got %d", len(entries))
	}

	foundDYNA := false
	for _, e := range entries {
		if e.Type == pb.EntryType_DNS_RECORD_CHANGE {
			var rec pb.DNSRecord
			if err := proto.Unmarshal(e.Payload, &rec); err != nil {
				t.Fatalf("unmarshal record: %v", err)
			}
			if rec.Zone == "test.example.com" && rec.Name == "httpbin" && rec.Type == pb.DNSRecordType_DYNA {
				foundDYNA = true
				dyna := rec.GetDyna()
				if dyna == nil || len(dyna.Targets) == 0 {
					t.Fatal("DYNA record has no targets")
				}
				totalIPs := 0
				for _, tgt := range dyna.Targets {
					totalIPs += len(tgt.Ips)
				}
				if totalIPs < 2 {
					t.Fatalf("expected at least 2 IPs in DYNA targets, got %d", totalIPs)
				}
			}
		}
	}
	if !foundDYNA {
		t.Fatal("expected auto-created DYNA record for httpbin.test.example.com from existing DYNA records")
	}
}

func TestCreateDomain_TriggersCertCheck(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}

	triggered := false
	h := admin.NewHandler(store, proposer, admin.WithCertCheckTrigger(func() {
		triggered = true
	}))

	body := `{"domain":"new.com","origin":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
	if !triggered {
		t.Fatal("expected cert check trigger to be called")
	}
}

func TestCreateDomain_AllowedEdges_StoredInRaft(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"domain":"media.example.com","origin":"203.0.113.10","allowed_edges":["edge-sy2","edge-sgp"]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) == 0 {
		t.Fatal("expected at least 1 raft entry")
	}

	var dc pb.DomainConfig
	if err := proto.Unmarshal(entries[0].Payload, &dc); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if len(dc.AllowedEdges) != 2 {
		t.Fatalf("expected 2 allowed_edges in raft entry, got %d", len(dc.AllowedEdges))
	}
	if dc.AllowedEdges[0] != "edge-sy2" || dc.AllowedEdges[1] != "edge-sgp" {
		t.Errorf("unexpected allowed_edges: %v", dc.AllowedEdges)
	}

	var resp admin.DomainResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.AllowedEdges) != 2 {
		t.Fatalf("expected 2 allowed_edges in response, got %d", len(resp.AllowedEdges))
	}
}

func TestListDomains_IncludesAllowedEdges(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain:       "media.example.com",
		Origin:       "203.0.113.10",
		AllowedEdges: []string{"edge-sy2", "edge-sgp", "edge-ams"},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var domains []admin.DomainResponse
	if err := json.NewDecoder(w.Body).Decode(&domains); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(domains) != 1 {
		t.Fatalf("expected 1 domain, got %d", len(domains))
	}
	if len(domains[0].AllowedEdges) != 3 {
		t.Fatalf("expected 3 allowed_edges, got %d", len(domains[0].AllowedEdges))
	}
}

// --- Cluster Management Tests ---

type mockClusterManager struct {
	transferErr error
	targetID    string
	removeErr   error
	removedID   string
}

func (m *mockClusterManager) LeadershipTransfer(targetID string) error {
	m.targetID = targetID
	return m.transferErr
}

func (m *mockClusterManager) RemoveServer(id string) error {
	m.removedID = id
	return m.removeErr
}

func TestTransferLeadership_Success(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	cm := &mockClusterManager{}
	h := admin.NewHandler(store, proposer, admin.WithClusterManager(cm))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/cluster/transfer-leadership", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if cm.targetID != "" {
		t.Fatalf("expected empty targetID, got %q", cm.targetID)
	}
}

func TestTransferLeadership_TargetID(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	cm := &mockClusterManager{}
	h := admin.NewHandler(store, proposer, admin.WithClusterManager(cm))

	// JSON body
	w := doRequest(t, h.Routes(), "POST", "/api/v1/cluster/transfer-leadership", `{"target_id":"node-3"}`, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if cm.targetID != "node-3" {
		t.Fatalf("expected targetID node-3, got %q", cm.targetID)
	}

	// Query param
	cm.targetID = ""
	w = doRequest(t, h.Routes(), "POST", "/api/v1/cluster/transfer-leadership?target_id=node-4", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if cm.targetID != "node-4" {
		t.Fatalf("expected targetID node-4, got %q", cm.targetID)
	}

	// Unknown voter
	cm.transferErr = admin.ErrVoterNotFound
	w = doRequest(t, h.Routes(), "POST", "/api/v1/cluster/transfer-leadership", `{"target_id":"missing"}`, adminAuth())
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown voter, got %d: %s", w.Code, w.Body.String())
	}

	// Invalid JSON body
	cm.transferErr = nil
	w = doRequest(t, h.Routes(), "POST", "/api/v1/cluster/transfer-leadership", `{bad`, adminAuth())
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d: %s", w.Code, w.Body.String())
	}
}

func TestTransferLeadership_RequiresAdmin(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	cm := &mockClusterManager{}
	h := admin.NewHandler(store, proposer, admin.WithClusterManager(cm))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/cluster/transfer-leadership", "", operatorAuth("*"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator, got %d: %s", w.Code, w.Body.String())
	}
}

func TestTransferLeadership_NoClusterManager(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)

	w := doRequest(t, h.Routes(), "POST", "/api/v1/cluster/transfer-leadership", "", adminAuth())
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRemoveVoter_Success(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	cm := &mockClusterManager{}
	h := admin.NewHandler(store, proposer, admin.WithClusterManager(cm))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/cluster/remove-voter?id=node-2", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if cm.removedID != "node-2" {
		t.Fatalf("expected removed ID 'node-2', got %q", cm.removedID)
	}
}

func TestRemoveVoter_MissingID(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	cm := &mockClusterManager{}
	h := admin.NewHandler(store, proposer, admin.WithClusterManager(cm))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/cluster/remove-voter", "", adminAuth())
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRemoveVoter_RequiresAdmin(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	cm := &mockClusterManager{}
	h := admin.NewHandler(store, proposer, admin.WithClusterManager(cm))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/cluster/remove-voter?id=node-2", "", operatorAuth("*"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Delete Zone Tests ---

func TestDeleteZone_ProposesToRaft(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "doomed.com", PrimaryNs: "ns1.doomed.com", Serial: 1})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/dns/zones/doomed.com", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_DNS_ZONE_CHANGE {
		t.Fatalf("expected DNS_ZONE_CHANGE, got %v", entries[0].Type)
	}

	var zone pb.ZoneConfig
	if err := proto.Unmarshal(entries[0].Payload, &zone); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if zone.Zone != "doomed.com" {
		t.Errorf("expected zone doomed.com, got %q", zone.Zone)
	}
	if zone.Serial != 0 || zone.PrimaryNs != "" {
		t.Error("deletion sentinel should have zero Serial and empty PrimaryNs")
	}
}

func TestDeleteZone_RequiresAdmin(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "forbidden.com", Serial: 1})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/dns/zones/forbidden.com", "", operatorAuth("forbidden.com"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteZone_NoAuth_Returns401(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/dns/zones/any.com", "", nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestDeleteZone_NonLeader_Returns307(t *testing.T) {
	h, store, _ := newTestAPIHandler(false)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", Serial: 1})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/dns/zones/example.com", "", adminAuth())
	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestDeleteZone_NotFound_Returns404(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/dns/zones/nonexistent.com", "", adminAuth())
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Settings Tests ---

func TestUpdateSettings_ProposesToRaft(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"admin_email":"ops@example.com","default_ttl":600,"proxy_timeout_seconds":30,"session_ttl_hours":24,"admin_rate_limit":100}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/settings", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_GLOBAL_SETTINGS_UPDATE {
		t.Fatalf("expected GLOBAL_SETTINGS_UPDATE, got %v", entries[0].Type)
	}

	var settings pb.GlobalSettings
	if err := proto.Unmarshal(entries[0].Payload, &settings); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if settings.AdminEmail != "ops@example.com" {
		t.Errorf("expected admin email ops@example.com, got %q", settings.AdminEmail)
	}
	if settings.DefaultTtl != 600 {
		t.Errorf("expected default TTL 600, got %d", settings.DefaultTtl)
	}
	if settings.ProxyTimeoutSeconds != 30 {
		t.Errorf("expected proxy timeout 30, got %d", settings.ProxyTimeoutSeconds)
	}
}

func TestUpdateSettings_RequiresAdmin(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"admin_email":"ops@example.com"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/settings", body, operatorAuth("*"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestUpdateSettings_NoAuth_Returns401(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "PUT", "/api/v1/settings", `{"admin_email":"x@x.com"}`, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestUpdateSettings_NonLeader_Returns307(t *testing.T) {
	h, _, _ := newTestAPIHandler(false)

	body := `{"admin_email":"ops@example.com"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/settings", body, adminAuth())
	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestUpdateSettings_InvalidJSON_Returns400(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "PUT", "/api/v1/settings", "{bad json", adminAuth())
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestUpdateSettings_PreservesSigningKey(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetGlobalSettings(&pb.GlobalSettings{
		AdminEmail:        "old@example.com",
		SessionSigningKey: []byte("secret-key-bytes"),
	})

	body := `{"admin_email":"new@example.com","default_ttl":300}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/settings", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	var settings pb.GlobalSettings
	if err := proto.Unmarshal(entries[0].Payload, &settings); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if string(settings.SessionSigningKey) != "secret-key-bytes" {
		t.Error("signing key should be preserved from existing settings")
	}
	if settings.AdminEmail != "new@example.com" {
		t.Errorf("expected new admin email, got %q", settings.AdminEmail)
	}
}

func TestGetSettings_ReturnsCurrentSettings(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetGlobalSettings(&pb.GlobalSettings{
		AdminEmail:          "admin@test.com",
		DefaultTtl:          600,
		ProxyTimeoutSeconds: 30,
		SessionTtlHours:     48,
		AdminRateLimit:      200,
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/settings", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.SettingsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.AdminEmail != "admin@test.com" {
		t.Errorf("expected admin@test.com, got %q", resp.AdminEmail)
	}
	if resp.DefaultTTL != 600 {
		t.Errorf("expected TTL 600, got %d", resp.DefaultTTL)
	}
}

func TestGetSettings_RequiresAdmin(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/settings", "", operatorAuth("*"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestGetSettings_NilSettings_ReturnsDefaults(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/settings", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.SettingsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.AdminEmail != "" {
		t.Errorf("expected empty admin email for nil settings, got %q", resp.AdminEmail)
	}
}
