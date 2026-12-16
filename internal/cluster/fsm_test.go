package cluster_test

import (
	"bytes"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func newTestFSM(t *testing.T) *cluster.FSM {
	t.Helper()
	store := config.NewStore()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return cluster.NewFSM(store, logger)
}

func applyEntry(t *testing.T, fsm *cluster.FSM, entryType pb.EntryType, msg proto.Message, index uint64) {
	t.Helper()
	payload, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	logEntry := &pb.RaftLogEntry{Type: entryType, Payload: payload}
	data, err := proto.Marshal(logEntry)
	if err != nil {
		t.Fatalf("marshal log entry: %v", err)
	}
	result := fsm.Apply(&raft.Log{Index: index, Data: data})
	if err, ok := result.(error); ok {
		t.Fatalf("apply returned error: %v", err)
	}
}

func TestFSM_Apply_ConfigUpdate(t *testing.T) {
	fsm := newTestFSM(t)

	domain := &pb.DomainConfig{
		Domain:     "example.com",
		Origin:     "203.0.113.20",
		Websocket:  true,
		WafEnabled: true,
	}
	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, domain, 1)

	got, ok := fsm.Store().GetDomain("example.com")
	if !ok {
		t.Fatal("expected domain after apply")
	}
	if got.Origin != "203.0.113.20" {
		t.Fatalf("expected origin 203.0.113.20, got %s", got.Origin)
	}
	if !got.WafEnabled {
		t.Fatal("expected WAF enabled")
	}

	if idx := fsm.Store().RaftIndex(); idx != 1 {
		t.Fatalf("expected raft index 1, got %d", idx)
	}
}

func TestFSM_Apply_ConfigUpdate_Overwrite(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "test.com", Origin: "1.1.1.1",
	}, 1)
	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "test.com", Origin: "2.2.2.2",
	}, 2)

	got, _ := fsm.Store().GetDomain("test.com")
	if got.Origin != "2.2.2.2" {
		t.Fatalf("expected overwritten origin 2.2.2.2, got %s", got.Origin)
	}
}

func TestFSM_Apply_CertMetadata(t *testing.T) {
	fsm := newTestFSM(t)

	cert := &pb.CertMetadata{
		Domain:            "example.com",
		Sans:              []string{"example.com", "*.example.com"},
		Sha256Fingerprint: []byte{0xab, 0xcd, 0xef},
		Issuer:            "Let's Encrypt",
		NotAfter:          timestamppb.Now(),
	}
	applyEntry(t, fsm, pb.EntryType_CERT_METADATA, cert, 1)

	got, ok := fsm.Store().GetCertMeta("example.com")
	if !ok {
		t.Fatal("expected cert meta after apply")
	}
	if got.Issuer != "Let's Encrypt" {
		t.Fatalf("expected Let's Encrypt issuer, got %s", got.Issuer)
	}
	if len(got.Sans) != 2 {
		t.Fatalf("expected 2 SANs, got %d", len(got.Sans))
	}
}

func TestFSM_Apply_CertMetadata_DeletesOnEmptyFingerprint(t *testing.T) {
	fsm := newTestFSM(t)

	cert := &pb.CertMetadata{
		Domain:            "orphan.com",
		Sans:              []string{"orphan.com"},
		Sha256Fingerprint: []byte{0xab, 0xcd},
		Issuer:            "Let's Encrypt",
		NotAfter:          timestamppb.Now(),
	}
	applyEntry(t, fsm, pb.EntryType_CERT_METADATA, cert, 1)

	if _, ok := fsm.Store().GetCertMeta("orphan.com"); !ok {
		t.Fatal("expected cert meta to exist after set")
	}

	deleteMeta := &pb.CertMetadata{Domain: "orphan.com"}
	applyEntry(t, fsm, pb.EntryType_CERT_METADATA, deleteMeta, 2)

	if _, ok := fsm.Store().GetCertMeta("orphan.com"); ok {
		t.Fatal("expected cert meta to be deleted after empty fingerprint apply")
	}
}

func TestFSM_Apply_CertRenewalLockAndRelease(t *testing.T) {
	fsm := newTestFSM(t)

	lock := &pb.CertRenewalLock{
		Domain:       "example.com",
		LockedByNode: "edge-syd",
		LockedAt:     timestamppb.Now(),
		ExpiresAt:    timestamppb.New(time.Now().Add(10 * time.Minute)),
	}
	applyEntry(t, fsm, pb.EntryType_CERT_RENEWAL_LOCK, lock, 1)

	got, ok := fsm.Store().GetRenewalLock("example.com")
	if !ok {
		t.Fatal("expected lock to be stored")
	}
	if got.LockedByNode != "edge-syd" {
		t.Fatalf("expected locked_by edge-syd, got %s", got.LockedByNode)
	}
	if got.ExpiresAt == nil {
		t.Fatal("expected ExpiresAt to be set")
	}

	applyEntry(t, fsm, pb.EntryType_CERT_RENEWAL_RELEASE, lock, 2)
	_, ok = fsm.Store().GetRenewalLock("example.com")
	if ok {
		t.Fatal("expected lock to be released")
	}
}

func TestFSM_Apply_DNSRecordChange(t *testing.T) {
	fsm := newTestFSM(t)

	record := &pb.DNSRecord{
		Zone:  "example.com",
		Name:  "app",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.1"},
	}
	applyEntry(t, fsm, pb.EntryType_DNS_RECORD_CHANGE, record, 1)

	records := fsm.Store().GetDNSRecords("example.com", "app", pb.DNSRecordType_A)
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if v := records[0].GetValue(); v != "198.51.100.1" {
		t.Fatalf("expected 198.51.100.1, got %s", v)
	}
}

func TestFSM_Apply_NodeJoinAndLeave(t *testing.T) {
	fsm := newTestFSM(t)

	node := &pb.EdgeNode{
		Id:          "edge-syd",
		Location:    "Sydney, AU",
		PublicIp:    "198.51.100.1",
		RaftAddress: "198.51.100.1:4647",
	}
	applyEntry(t, fsm, pb.EntryType_NODE_JOIN, node, 1)

	got, ok := fsm.Store().GetEdgeNode("edge-syd")
	if !ok {
		t.Fatal("expected node after join")
	}
	if got.Location != "Sydney, AU" {
		t.Fatalf("expected Sydney, got %s", got.Location)
	}

	applyEntry(t, fsm, pb.EntryType_NODE_LEAVE, node, 2)
	_, ok = fsm.Store().GetEdgeNode("edge-syd")
	if ok {
		t.Fatal("expected node to be gone after leave")
	}
}

func TestFSM_Apply_WAFRuleUpdate(t *testing.T) {
	fsm := newTestFSM(t)

	waf := &pb.WAFConfig{
		GlobalEnabled:        true,
		DefaultParanoiaLevel: 2,
		Exclusions: []*pb.WAFExclusion{
			{Domain: "api.example.com", RuleIds: []int32{942100}, Reason: "JSON API"},
		},
	}
	applyEntry(t, fsm, pb.EntryType_WAF_RULE_UPDATE, waf, 1)

	got := fsm.Store().GetWAFConfig()
	if got == nil {
		t.Fatal("expected WAF config after apply")
	}
	if !got.GlobalEnabled {
		t.Fatal("expected global WAF enabled")
	}
	if got.DefaultParanoiaLevel != 2 {
		t.Fatalf("expected PL2, got %d", got.DefaultParanoiaLevel)
	}
	if len(got.Exclusions) != 1 {
		t.Fatalf("expected 1 exclusion, got %d", len(got.Exclusions))
	}
}

func TestFSM_Apply_UserCreateUpdateDelete(t *testing.T) {
	fsm := newTestFSM(t)

	user := &pb.User{
		Username:       "alice",
		PasswordHash:   []byte("$2b$12$hash"),
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}
	applyEntry(t, fsm, pb.EntryType_USER_CREATE, user, 1)

	got, ok := fsm.Store().GetUser("alice")
	if !ok {
		t.Fatal("expected user after create")
	}
	if got.Role != pb.UserRole_ADMIN {
		t.Fatalf("expected admin, got %v", got.Role)
	}

	user.Role = pb.UserRole_OPERATOR
	applyEntry(t, fsm, pb.EntryType_USER_UPDATE, user, 2)
	got, _ = fsm.Store().GetUser("alice")
	if got.Role != pb.UserRole_OPERATOR {
		t.Fatalf("expected operator after update, got %v", got.Role)
	}

	applyEntry(t, fsm, pb.EntryType_USER_DELETE, &pb.User{Username: "alice"}, 3)
	_, ok = fsm.Store().GetUser("alice")
	if ok {
		t.Fatal("expected user to be deleted")
	}
}

func TestFSM_Apply_UserDelete_RevokesKeys(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_USER_CREATE, &pb.User{Username: "alice"}, 1)
	applyEntry(t, fsm, pb.EntryType_API_KEY_CHANGE, &pb.APIKey{KeyId: "k1", Owner: "alice"}, 2)
	applyEntry(t, fsm, pb.EntryType_API_KEY_CHANGE, &pb.APIKey{KeyId: "k2", Owner: "other"}, 3)
	applyEntry(t, fsm, pb.EntryType_USER_DELETE, &pb.User{Username: "alice"}, 4)

	if _, ok := fsm.Store().GetAPIKey("k1"); ok {
		t.Fatal("expected alice's key to be revoked")
	}
	if _, ok := fsm.Store().GetAPIKey("k2"); !ok {
		t.Fatal("expected other's key to survive")
	}
}

func TestFSM_Apply_APIKeyChange(t *testing.T) {
	fsm := newTestFSM(t)

	key := &pb.APIKey{
		KeyId:       "key-monitor-1",
		Owner:       "alice",
		Scopes:      []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ},
		Description: "monitoring",
	}
	applyEntry(t, fsm, pb.EntryType_API_KEY_CHANGE, key, 1)

	got, ok := fsm.Store().GetAPIKey("key-monitor-1")
	if !ok {
		t.Fatal("expected API key after apply")
	}
	if got.Owner != "alice" {
		t.Fatalf("expected owner alice, got %s", got.Owner)
	}
	if got.Description != "monitoring" {
		t.Fatalf("expected description monitoring, got %s", got.Description)
	}
}

func TestFSM_Apply_GlobalSettingsUpdate(t *testing.T) {
	fsm := newTestFSM(t)

	settings := &pb.GlobalSettings{
		AdminEmail:          "admin@example.com",
		DefaultTtl:          300,
		ProxyTimeoutSeconds: 30,
		SessionTtlHours:     4,
		AdminRateLimit:      20,
	}
	applyEntry(t, fsm, pb.EntryType_GLOBAL_SETTINGS_UPDATE, settings, 1)

	got := fsm.Store().GetGlobalSettings()
	if got == nil {
		t.Fatal("expected global settings after apply")
	}
	if got.AdminEmail != "admin@example.com" {
		t.Fatalf("expected admin@example.com, got %s", got.AdminEmail)
	}
	if got.AdminRateLimit != 20 {
		t.Fatalf("expected rate limit 20, got %d", got.AdminRateLimit)
	}
}

func TestFSM_Apply_InvalidPayload(t *testing.T) {
	fsm := newTestFSM(t)

	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_CONFIG_UPDATE,
		Payload: []byte("not-valid-protobuf"),
	}
	data, _ := proto.Marshal(entry)
	result := fsm.Apply(&raft.Log{Index: 1, Data: data})

	if result == nil {
		t.Fatal("expected error for invalid payload")
	}
	if _, ok := result.(error); !ok {
		t.Fatal("expected error type")
	}
}

func TestFSM_Apply_InvalidLogEntry(t *testing.T) {
	fsm := newTestFSM(t)
	result := fsm.Apply(&raft.Log{Index: 1, Data: []byte("garbage")})

	if result == nil {
		t.Fatal("expected error for garbage data")
	}
}

func TestFSM_Apply_UnknownType(t *testing.T) {
	fsm := newTestFSM(t)

	entry := &pb.RaftLogEntry{
		Type:    99,
		Payload: []byte{},
	}
	data, _ := proto.Marshal(entry)
	result := fsm.Apply(&raft.Log{Index: 42, Data: data})

	if err, ok := result.(error); ok && err != nil {
		t.Fatalf("unknown entry type should be skipped, got error: %v", err)
	}
	if idx := fsm.Store().RaftIndex(); idx != 42 {
		t.Fatalf("expected raft index to advance to 42 on skip, got %d", idx)
	}
}

func TestFSM_Apply_RaftIndexIncreases(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{Domain: "a.com"}, 5)
	if idx := fsm.Store().RaftIndex(); idx != 5 {
		t.Fatalf("expected index 5, got %d", idx)
	}

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{Domain: "b.com"}, 10)
	if idx := fsm.Store().RaftIndex(); idx != 10 {
		t.Fatalf("expected index 10, got %d", idx)
	}
}

func TestFSM_SnapshotAndRestore(t *testing.T) {
	fsm1 := newTestFSM(t)

	applyEntry(t, fsm1, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "example.com", Origin: "203.0.113.20", WafEnabled: true,
	}, 1)
	applyEntry(t, fsm1, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "app.example.com", Origin: "203.0.113.20",
	}, 2)
	applyEntry(t, fsm1, pb.EntryType_NODE_JOIN, &pb.EdgeNode{
		Id: "edge-syd", Location: "Sydney, AU",
	}, 3)
	applyEntry(t, fsm1, pb.EntryType_USER_CREATE, &pb.User{
		Username: "admin", Role: pb.UserRole_ADMIN,
	}, 4)
	applyEntry(t, fsm1, pb.EntryType_GLOBAL_SETTINGS_UPDATE, &pb.GlobalSettings{
		AdminEmail: "admin@example.com", DefaultTtl: 300,
	}, 5)

	snap, err := fsm1.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	var buf bytes.Buffer
	sink := &mockSnapshotSink{buf: &buf}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("persist: %v", err)
	}

	fsm2 := newTestFSM(t)
	if err := fsm2.Restore(io.NopCloser(&buf)); err != nil {
		t.Fatalf("restore: %v", err)
	}

	if d, ok := fsm2.Store().GetDomain("example.com"); !ok {
		t.Fatal("expected domain after restore")
	} else if d.Origin != "203.0.113.20" {
		t.Fatalf("wrong origin: %s", d.Origin)
	}

	if domains := fsm2.Store().ListDomains(); len(domains) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(domains))
	}

	if _, ok := fsm2.Store().GetEdgeNode("edge-syd"); !ok {
		t.Fatal("expected edge node after restore")
	}

	if _, ok := fsm2.Store().GetUser("admin"); !ok {
		t.Fatal("expected user after restore")
	}

	if g := fsm2.Store().GetGlobalSettings(); g == nil || g.AdminEmail != "admin@example.com" {
		t.Fatal("expected global settings after restore")
	}

	if idx := fsm2.Store().RaftIndex(); idx != 5 {
		t.Fatalf("expected raft index 5, got %d", idx)
	}
}

func TestFSM_MultipleApplyThenSnapshot(t *testing.T) {
	fsm := newTestFSM(t)

	for i := range 50 {
		applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
			Domain: "domain-" + string(rune('a'+i%26)) + ".com",
			Origin: "10.0.0.1",
		}, uint64(i+1))
	}

	snap, err := fsm.Snapshot()
	if err != nil {
		t.Fatalf("snapshot after 50 applies: %v", err)
	}

	var buf bytes.Buffer
	sink := &mockSnapshotSink{buf: &buf}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("persist: %v", err)
	}

	if buf.Len() == 0 {
		t.Fatal("snapshot is empty")
	}
}

func TestFSM_Apply_OriginUpdate(t *testing.T) {
	fsm := newTestFSM(t)

	origin := &pb.OriginServer{
		Name:    "web1",
		Address: "10.0.0.1",
		Port:    8080,
		Tls:     true,
	}

	applyEntry(t, fsm, pb.EntryType_ORIGIN_UPDATE, origin, 1)

	got, ok := fsm.Store().GetOrigin("web1")
	if !ok {
		t.Fatal("expected origin web1 after apply")
	}
	if got.Address != "10.0.0.1" {
		t.Fatalf("address: got %q, want %q", got.Address, "10.0.0.1")
	}
	if got.Port != 8080 {
		t.Fatalf("port: got %d, want 8080", got.Port)
	}
	if !got.Tls {
		t.Fatal("expected TLS=true")
	}
}

func TestFSM_Apply_OriginUpdate_Delete(t *testing.T) {
	fsm := newTestFSM(t)

	origin := &pb.OriginServer{
		Name:    "web1",
		Address: "10.0.0.1",
		Port:    8080,
		Tls:     true,
	}
	applyEntry(t, fsm, pb.EntryType_ORIGIN_UPDATE, origin, 1)

	if _, ok := fsm.Store().GetOrigin("web1"); !ok {
		t.Fatal("expected origin web1 after create")
	}

	applyEntry(t, fsm, pb.EntryType_ORIGIN_UPDATE, &pb.OriginServer{Name: "web1"}, 2)

	if _, ok := fsm.Store().GetOrigin("web1"); ok {
		t.Fatal("expected origin web1 to be deleted")
	}
}

func TestFSM_Store_ListOrigins(t *testing.T) {
	fsm := newTestFSM(t)

	origins := []*pb.OriginServer{
		{Name: "web1", Address: "10.0.0.1", Port: 80},
		{Name: "web2", Address: "10.0.0.2", Port: 443, Tls: true},
		{Name: "api", Address: "10.0.0.3", Port: 8080},
	}
	for i, o := range origins {
		applyEntry(t, fsm, pb.EntryType_ORIGIN_UPDATE, o, uint64(i+1))
	}

	list := fsm.Store().ListOrigins()
	if len(list) != 3 {
		t.Fatalf("expected 3 origins, got %d", len(list))
	}

	names := make(map[string]bool, len(list))
	for _, o := range list {
		names[o.Name] = true
	}
	for _, want := range []string{"web1", "web2", "api"} {
		if !names[want] {
			t.Errorf("missing origin %q in list", want)
		}
	}
}

func TestFSM_Apply_DNSZoneChange(t *testing.T) {
	fsm := newTestFSM(t)

	zone := &pb.ZoneConfig{
		Zone:       "example.com",
		PrimaryNs:  "ns1.example.com",
		AdminEmail: "admin@example.com",
		Serial:     2026040301,
		Refresh:    3600,
		Retry:      900,
		Expire:     604800,
		MinTtl:     300,
	}
	applyEntry(t, fsm, pb.EntryType_DNS_ZONE_CHANGE, zone, 1)

	zones := fsm.Store().ListDNSZones()
	if len(zones) != 1 {
		t.Fatalf("expected 1 zone, got %d", len(zones))
	}
	if zones[0].PrimaryNs != "ns1.example.com" {
		t.Fatalf("expected ns1.example.com, got %s", zones[0].PrimaryNs)
	}
}

func TestFSM_Apply_DomainDelete(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "doomed.com", Origin: "10.0.0.1",
	}, 1)

	if _, ok := fsm.Store().GetDomain("doomed.com"); !ok {
		t.Fatal("expected domain to exist before delete")
	}

	applyEntry(t, fsm, pb.EntryType_DOMAIN_DELETE, &pb.DomainConfig{
		Domain: "doomed.com",
	}, 2)

	if _, ok := fsm.Store().GetDomain("doomed.com"); ok {
		t.Fatal("expected domain to be deleted")
	}
}

func TestFSM_Apply_ConfigUpdate_HaloCallback(t *testing.T) {
	fsm := newTestFSM(t)

	var callbackDomain string
	var callbackHalo *pb.HaloConfig
	fsm.SetHaloChangeFunc(func(domain string, halo *pb.HaloConfig) {
		callbackDomain = domain
		callbackHalo = halo
	})

	domain := &pb.DomainConfig{
		Domain: "secure.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Enabled:    true,
			CookieName: "__Host-halo",
			Users: []*pb.HaloUser{
				{Username: "admin", PasswordHash: []byte("bcrypt-hash")},
			},
			SessionTtlDays:      365,
			ExcludePathPrefixes: []string{"/healthz"},
			CookieSigningKey:    []byte("32-byte-key-for-signing-cookies"),
		},
	}
	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, domain, 1)

	if callbackDomain != "secure.com" {
		t.Fatalf("expected callback domain secure.com, got %s", callbackDomain)
	}
	if callbackHalo == nil {
		t.Fatal("expected halo config in callback")
	}
	if !callbackHalo.Enabled {
		t.Fatal("expected halo enabled in callback")
	}
	if len(callbackHalo.Users) != 1 {
		t.Fatalf("expected 1 user in callback, got %d", len(callbackHalo.Users))
	}

	got, ok := fsm.Store().GetHaloConfig("secure.com")
	if !ok {
		t.Fatal("expected halo config in store")
	}
	if got.CookieName != "__Host-halo" {
		t.Fatalf("expected cookie name __Host-halo, got %s", got.CookieName)
	}
}

func TestFSM_Apply_ConfigUpdate_NoHaloCallback_WhenNilHalo(t *testing.T) {
	fsm := newTestFSM(t)

	called := false
	fsm.SetHaloChangeFunc(func(domain string, halo *pb.HaloConfig) {
		called = true
	})

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "no-halo.com",
		Origin: "10.0.0.1",
	}, 1)

	if called {
		t.Fatal("halo callback should not fire when halo is nil")
	}
}

func TestFSM_Apply_DomainDelete_HaloCallback(t *testing.T) {
	fsm := newTestFSM(t)

	var deleteDomain string
	var deleteHalo *pb.HaloConfig
	deleteCalled := false
	fsm.SetHaloChangeFunc(func(domain string, halo *pb.HaloConfig) {
		deleteDomain = domain
		deleteHalo = halo
		deleteCalled = true
	})

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "doomed.com",
		Origin: "10.0.0.1",
		Halo:   &pb.HaloConfig{Enabled: true},
	}, 1)

	deleteCalled = false
	applyEntry(t, fsm, pb.EntryType_DOMAIN_DELETE, &pb.DomainConfig{
		Domain: "doomed.com",
	}, 2)

	if !deleteCalled {
		t.Fatal("expected halo callback on domain delete")
	}
	if deleteDomain != "doomed.com" {
		t.Fatalf("expected domain doomed.com, got %s", deleteDomain)
	}
	if deleteHalo != nil {
		t.Fatal("expected nil halo in delete callback")
	}
}

func TestFSM_Restore_HaloCallback(t *testing.T) {
	fsm1 := newTestFSM(t)

	applyEntry(t, fsm1, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "restored.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Enabled:    true,
			CookieName: "__Host-halo",
		},
	}, 1)
	applyEntry(t, fsm1, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "no-halo.com",
		Origin: "10.0.0.2",
	}, 2)

	snap, err := fsm1.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	var buf bytes.Buffer
	sink := &mockSnapshotSink{buf: &buf}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("persist: %v", err)
	}

	fsm2 := newTestFSM(t)
	haloDomains := make(map[string]*pb.HaloConfig)
	fsm2.SetHaloChangeFunc(func(domain string, halo *pb.HaloConfig) {
		haloDomains[domain] = halo
	})

	if err := fsm2.Restore(io.NopCloser(&buf)); err != nil {
		t.Fatalf("restore: %v", err)
	}

	if _, ok := haloDomains["restored.com"]; !ok {
		t.Fatal("expected halo callback for restored.com during restore")
	}
	if haloDomains["restored.com"].CookieName != "__Host-halo" {
		t.Fatalf("expected cookie name __Host-halo, got %s", haloDomains["restored.com"].CookieName)
	}
	if _, ok := haloDomains["no-halo.com"]; ok {
		t.Fatal("should not fire halo callback for domain without halo")
	}
}

func TestFSM_Snapshot_PreservesNebulaFields(t *testing.T) {
	fsm1 := newTestFSM(t)

	applyEntry(t, fsm1, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "site.example.org",
		Origin: "10.0.0.1",
		Nebula: &pb.NebulaConfig{
			Enabled:         true,
			CurrentManifest: "abc123",
			OverlayMode:     true,
			ErrorPages: map[int32]string{
				404: "/errors/not-found.html",
				500: "/errors/oops.html",
			},
		},
	}, 1)

	store := fsm1.Store()
	snapIn := store.Snapshot()
	snapIn.NebulaDeployments = map[string]*pb.NebulaDeployment{
		"site.example.org": {
			ManifestHash: "abc123",
			SiteId:       "site.example.org",
			Files: []*pb.NebulaFile{
				{
					RequestPath: "/index.html",
					ContentHash: "deadbeef",
					Size:        42,
					ContentType: "text/html",
					Etag:        "W/\"deadbeef\"",
				},
			},
			TotalBytes: 42,
			FileCount:  1,
			VersionTag: "v1.0.0",
		},
	}
	snapIn.NebulaRetention = map[string]*pb.NebulaSiteRetention{
		"site.example.org": {
			SiteId: "site.example.org",
			Entries: map[string]*pb.NebulaRetentionEntry{
				"deadbeef": {
					ContentHash: "deadbeef",
					Size:        42,
					State:       pb.RetentionState_ACTIVE,
					FirstSeenAt: timestamppb.Now(),
				},
			},
			TotalActiveBytes: 42,
		},
	}

	data, err := proto.Marshal(snapIn)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}

	fsm2 := newTestFSM(t)
	if err := fsm2.Restore(io.NopCloser(bytes.NewReader(data))); err != nil {
		t.Fatalf("restore: %v", err)
	}

	got, ok := fsm2.Store().GetDomain("site.example.org")
	if !ok {
		t.Fatal("expected domain after restore")
	}
	if got.Nebula == nil || !got.Nebula.Enabled {
		t.Fatal("expected Nebula config enabled after restore")
	}
	if got.Nebula.CurrentManifest != "abc123" {
		t.Fatalf("expected manifest abc123, got %s", got.Nebula.CurrentManifest)
	}
	if got.Nebula.ErrorPages[404] != "/errors/not-found.html" {
		t.Fatalf("expected error_pages[404], got %q", got.Nebula.ErrorPages[404])
	}
}

func TestFSM_Restore_EmptyNebulaMaps(t *testing.T) {
	fsm1 := newTestFSM(t)

	applyEntry(t, fsm1, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "legacy.example",
		Origin: "10.0.0.1",
	}, 1)

	snap, err := fsm1.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	var buf bytes.Buffer
	sink := &mockSnapshotSink{buf: &buf}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("persist: %v", err)
	}

	fsm2 := newTestFSM(t)
	if err := fsm2.Restore(io.NopCloser(&buf)); err != nil {
		t.Fatalf("restore: %v", err)
	}

	got, ok := fsm2.Store().GetDomain("legacy.example")
	if !ok {
		t.Fatal("expected domain after restore")
	}
	if got.Nebula != nil {
		t.Fatalf("expected nil Nebula config on a domain with no Nebula, got %+v", got.Nebula)
	}
}

func TestFSM_Apply_NebulaDeploy_FirstDeploy(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "site.example.org",
		Origin: "10.0.0.1",
		Nebula: &pb.NebulaConfig{Enabled: true},
	}, 1)

	deployedAt := timestamppb.Now()
	deploy := &pb.NebulaDeployment{
		ManifestHash: "manifest-hash-1",
		SiteId:       "site.example.org",
		DeployedAt:   deployedAt,
		Files: []*pb.NebulaFile{
			{RequestPath: "/index.html", ContentHash: "hash-index", Size: 100, ContentType: "text/html"},
			{RequestPath: "/style.css", ContentHash: "hash-style", Size: 50, ContentType: "text/css"},
		},
		TotalBytes: 150,
		FileCount:  2,
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, deploy, 2)

	got, ok := fsm.Store().GetNebulaDeployment("site.example.org")
	if !ok {
		t.Fatal("expected nebula deployment in store")
	}
	if got.ManifestHash != "manifest-hash-1" {
		t.Errorf("manifest hash = %q, want manifest-hash-1", got.ManifestHash)
	}
	if len(got.Files) != 2 {
		t.Errorf("file count = %d, want 2", len(got.Files))
	}

	retention, ok := fsm.Store().GetNebulaSiteRetention("site.example.org")
	if !ok {
		t.Fatal("expected retention table for site")
	}
	if len(retention.Entries) != 2 {
		t.Errorf("retention entries = %d, want 2", len(retention.Entries))
	}
	if retention.TotalActiveBytes != 150 {
		t.Errorf("active bytes = %d, want 150", retention.TotalActiveBytes)
	}
	if retention.TotalDeprecatedBytes != 0 {
		t.Errorf("deprecated bytes = %d, want 0", retention.TotalDeprecatedBytes)
	}
	for _, entry := range retention.Entries {
		if entry.State != pb.RetentionState_ACTIVE {
			t.Errorf("entry %s state = %v, want ACTIVE", entry.ContentHash, entry.State)
		}
		if entry.FirstSeenAt == nil {
			t.Errorf("entry %s missing FirstSeenAt", entry.ContentHash)
		}
	}

	dom, _ := fsm.Store().GetDomain("site.example.org")
	if dom.Nebula.CurrentManifest != "manifest-hash-1" {
		t.Errorf("domain current manifest = %q, want manifest-hash-1", dom.Nebula.CurrentManifest)
	}
}

func TestFSM_Apply_NebulaDeploy_TransitionsDeprecated(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "site.example.org",
		Origin: "10.0.0.1",
		Nebula: &pb.NebulaConfig{Enabled: true},
	}, 1)

	first := &pb.NebulaDeployment{
		ManifestHash: "manifest-1",
		SiteId:       "site.example.org",
		DeployedAt:   timestamppb.New(time.Unix(1000, 0)),
		Files: []*pb.NebulaFile{
			{RequestPath: "/a", ContentHash: "hash-a", Size: 10},
			{RequestPath: "/b", ContentHash: "hash-b", Size: 20},
		},
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, first, 2)

	second := &pb.NebulaDeployment{
		ManifestHash: "manifest-2",
		SiteId:       "site.example.org",
		DeployedAt:   timestamppb.New(time.Unix(2000, 0)),
		Files: []*pb.NebulaFile{
			{RequestPath: "/a", ContentHash: "hash-a", Size: 10},
			{RequestPath: "/c", ContentHash: "hash-c", Size: 30},
		},
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, second, 3)

	retention, ok := fsm.Store().GetNebulaSiteRetention("site.example.org")
	if !ok {
		t.Fatal("expected retention table")
	}
	if len(retention.Entries) != 3 {
		t.Fatalf("retention entries = %d, want 3", len(retention.Entries))
	}

	wantStates := map[string]pb.RetentionState{
		"hash-a": pb.RetentionState_ACTIVE,
		"hash-b": pb.RetentionState_DEPRECATED,
		"hash-c": pb.RetentionState_ACTIVE,
	}
	for hash, want := range wantStates {
		entry, ok := retention.Entries[hash]
		if !ok {
			t.Errorf("missing entry for %s", hash)
			continue
		}
		if entry.State != want {
			t.Errorf("entry %s state = %v, want %v", hash, entry.State, want)
		}
	}

	deprecated := retention.Entries["hash-b"]
	if deprecated.DeprecatedAt == nil {
		t.Error("hash-b missing DeprecatedAt")
	} else if deprecated.DeprecatedAt.AsTime() != time.Unix(2000, 0).UTC() {
		t.Errorf("hash-b DeprecatedAt = %v, want second deploy timestamp", deprecated.DeprecatedAt.AsTime())
	}

	if retention.TotalActiveBytes != 40 {
		t.Errorf("active bytes = %d, want 40", retention.TotalActiveBytes)
	}
	if retention.TotalDeprecatedBytes != 20 {
		t.Errorf("deprecated bytes = %d, want 20", retention.TotalDeprecatedBytes)
	}
}

func TestFSM_Apply_NebulaDeploy_RevivesDeprecated(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "site.example.org",
		Origin: "10.0.0.1",
	}, 1)

	first := &pb.NebulaDeployment{
		ManifestHash: "m1",
		SiteId:       "site.example.org",
		DeployedAt:   timestamppb.New(time.Unix(1000, 0)),
		Files: []*pb.NebulaFile{
			{RequestPath: "/a", ContentHash: "hash-a", Size: 10},
		},
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, first, 2)

	second := &pb.NebulaDeployment{
		ManifestHash: "m2",
		SiteId:       "site.example.org",
		DeployedAt:   timestamppb.New(time.Unix(2000, 0)),
		Files:        []*pb.NebulaFile{},
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, second, 3)

	if r, _ := fsm.Store().GetNebulaSiteRetention("site.example.org"); r.Entries["hash-a"].State != pb.RetentionState_DEPRECATED {
		t.Fatalf("hash-a should be DEPRECATED after second deploy")
	}

	third := &pb.NebulaDeployment{
		ManifestHash: "m3",
		SiteId:       "site.example.org",
		DeployedAt:   timestamppb.New(time.Unix(3000, 0)),
		Files: []*pb.NebulaFile{
			{RequestPath: "/a", ContentHash: "hash-a", Size: 10},
		},
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, third, 4)

	retention, _ := fsm.Store().GetNebulaSiteRetention("site.example.org")
	revived := retention.Entries["hash-a"]
	if revived.State != pb.RetentionState_ACTIVE {
		t.Errorf("hash-a state = %v, want ACTIVE after revival", revived.State)
	}
	if revived.DeprecatedAt != nil {
		t.Errorf("hash-a DeprecatedAt = %v, want nil after revival", revived.DeprecatedAt)
	}
	if retention.TotalActiveBytes != 10 || retention.TotalDeprecatedBytes != 0 {
		t.Errorf("totals = active=%d deprecated=%d, want active=10 deprecated=0",
			retention.TotalActiveBytes, retention.TotalDeprecatedBytes)
	}
}

func TestFSM_Apply_NebulaDeploy_FiresCallback(t *testing.T) {
	fsm := newTestFSM(t)

	var gotType pb.EntryType
	var gotDeploy *pb.NebulaDeployment
	fsm.SetNebulaChangeFunc(func(entryType pb.EntryType, d *pb.NebulaDeployment) {
		gotType = entryType
		gotDeploy = d
	})

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "callback.example",
		Origin: "10.0.0.1",
	}, 1)

	deploy := &pb.NebulaDeployment{
		ManifestHash: "cb-manifest",
		SiteId:       "callback.example",
		Files: []*pb.NebulaFile{
			{RequestPath: "/x", ContentHash: "hash-x", Size: 1},
		},
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, deploy, 2)

	if gotType != pb.EntryType_NEBULA_DEPLOY {
		t.Errorf("callback type = %v, want NEBULA_DEPLOY", gotType)
	}
	if gotDeploy == nil || gotDeploy.ManifestHash != "cb-manifest" {
		t.Errorf("callback deployment = %+v", gotDeploy)
	}
}

func TestFSM_Apply_NebulaDeploy_RejectsInvalid(t *testing.T) {
	cases := []struct {
		name   string
		deploy *pb.NebulaDeployment
	}{
		{"missing site id", &pb.NebulaDeployment{ManifestHash: "x"}},
		{"missing manifest hash", &pb.NebulaDeployment{SiteId: "x"}},
		{"file missing content hash", &pb.NebulaDeployment{
			SiteId:       "x",
			ManifestHash: "y",
			Files:        []*pb.NebulaFile{{RequestPath: "/a"}},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsm := newTestFSM(t)
			payload, err := proto.Marshal(tc.deploy)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			logEntry := &pb.RaftLogEntry{Type: pb.EntryType_NEBULA_DEPLOY, Payload: payload}
			data, err := proto.Marshal(logEntry)
			if err != nil {
				t.Fatalf("marshal log: %v", err)
			}
			result := fsm.Apply(&raft.Log{Index: 1, Data: data})
			if _, ok := result.(error); !ok {
				t.Errorf("expected error result, got %v", result)
			}
		})
	}
}

func TestFSM_Apply_DomainDelete_DeprecatesNebulaBlobs(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "doomed.example",
		Origin: "10.0.0.1",
	}, 1)

	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, &pb.NebulaDeployment{
		ManifestHash: "doomed-manifest",
		SiteId:       "doomed.example",
		DeployedAt:   timestamppb.New(time.Unix(1000, 0)),
		Files: []*pb.NebulaFile{
			{RequestPath: "/a", ContentHash: "doomed-hash-a", Size: 5},
			{RequestPath: "/b", ContentHash: "doomed-hash-b", Size: 7},
		},
	}, 2)

	applyEntry(t, fsm, pb.EntryType_DOMAIN_DELETE, &pb.DomainConfig{
		Domain: "doomed.example",
	}, 3)

	if _, ok := fsm.Store().GetNebulaDeployment("doomed.example"); ok {
		t.Error("expected deployment to be removed after domain delete")
	}

	retention, ok := fsm.Store().GetNebulaSiteRetention("doomed.example")
	if !ok {
		t.Fatal("expected retention table to remain after delete")
	}
	for hash, entry := range retention.Entries {
		if entry.State != pb.RetentionState_DEPRECATED {
			t.Errorf("entry %s state = %v, want DEPRECATED", hash, entry.State)
		}
		if entry.DeprecatedAt == nil {
			t.Errorf("entry %s missing DeprecatedAt", hash)
		}
	}
	if retention.TotalActiveBytes != 0 {
		t.Errorf("active bytes = %d, want 0", retention.TotalActiveBytes)
	}
	if retention.TotalDeprecatedBytes != 12 {
		t.Errorf("deprecated bytes = %d, want 12", retention.TotalDeprecatedBytes)
	}
}

func TestFSM_Apply_NebulaRetentionGC_RemovesEntries(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "gc.example",
		Origin: "10.0.0.1",
	}, 1)

	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, &pb.NebulaDeployment{
		ManifestHash: "m1",
		SiteId:       "gc.example",
		DeployedAt:   timestamppb.New(time.Unix(1000, 0)),
		Files: []*pb.NebulaFile{
			{RequestPath: "/a", ContentHash: "hash-a", Size: 100},
			{RequestPath: "/b", ContentHash: "hash-b", Size: 200},
			{RequestPath: "/c", ContentHash: "hash-c", Size: 300},
		},
	}, 2)

	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, &pb.NebulaDeployment{
		ManifestHash: "m2",
		SiteId:       "gc.example",
		DeployedAt:   timestamppb.New(time.Unix(2000, 0)),
		Files: []*pb.NebulaFile{
			{RequestPath: "/c", ContentHash: "hash-c", Size: 300},
		},
	}, 3)

	retention, _ := fsm.Store().GetNebulaSiteRetention("gc.example")
	if retention.Entries["hash-a"].State != pb.RetentionState_DEPRECATED {
		t.Fatal("hash-a should be DEPRECATED before GC")
	}

	var callbackSite string
	var callbackHashes []string
	fsm.SetNebulaGCFunc(func(siteID string, hashes []string) {
		callbackSite = siteID
		callbackHashes = hashes
	})

	gcPayload := &pb.NebulaSiteRetention{
		SiteId: "gc.example",
		Entries: map[string]*pb.NebulaRetentionEntry{
			"hash-a": {ContentHash: "hash-a", State: pb.RetentionState_EXPIRED},
			"hash-b": {ContentHash: "hash-b", State: pb.RetentionState_EXPIRED},
		},
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_RETENTION_GC, gcPayload, 4)

	retention, ok := fsm.Store().GetNebulaSiteRetention("gc.example")
	if !ok {
		t.Fatal("expected retention table to still exist")
	}
	if len(retention.Entries) != 1 {
		t.Fatalf("entries = %d, want 1 (only hash-c)", len(retention.Entries))
	}
	if _, exists := retention.Entries["hash-c"]; !exists {
		t.Fatal("expected hash-c to survive GC")
	}
	if retention.TotalActiveBytes != 300 {
		t.Errorf("active bytes = %d, want 300", retention.TotalActiveBytes)
	}
	if retention.TotalDeprecatedBytes != 0 {
		t.Errorf("deprecated bytes = %d, want 0", retention.TotalDeprecatedBytes)
	}

	if callbackSite != "gc.example" {
		t.Errorf("callback site = %q, want gc.example", callbackSite)
	}
	if len(callbackHashes) != 2 {
		t.Errorf("callback hashes = %d, want 2", len(callbackHashes))
	}
}

func TestFSM_Apply_NebulaRetentionGC_DeletesTableWhenEmpty(t *testing.T) {
	fsm := newTestFSM(t)

	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "gc-empty.example",
		Origin: "10.0.0.1",
	}, 1)

	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, &pb.NebulaDeployment{
		ManifestHash: "m1",
		SiteId:       "gc-empty.example",
		DeployedAt:   timestamppb.New(time.Unix(1000, 0)),
		Files: []*pb.NebulaFile{
			{RequestPath: "/only", ContentHash: "hash-only", Size: 50},
		},
	}, 2)

	applyEntry(t, fsm, pb.EntryType_NEBULA_DEPLOY, &pb.NebulaDeployment{
		ManifestHash: "m2",
		SiteId:       "gc-empty.example",
		DeployedAt:   timestamppb.New(time.Unix(2000, 0)),
		Files:        []*pb.NebulaFile{},
	}, 3)

	gcPayload := &pb.NebulaSiteRetention{
		SiteId: "gc-empty.example",
		Entries: map[string]*pb.NebulaRetentionEntry{
			"hash-only": {ContentHash: "hash-only", State: pb.RetentionState_EXPIRED},
		},
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_RETENTION_GC, gcPayload, 4)

	if _, ok := fsm.Store().GetNebulaSiteRetention("gc-empty.example"); ok {
		t.Fatal("expected retention table to be deleted when all entries removed")
	}
}

func TestFSM_Apply_NebulaRetentionGC_MissingSite_NoOp(t *testing.T) {
	fsm := newTestFSM(t)

	gcPayload := &pb.NebulaSiteRetention{
		SiteId: "nonexistent.example",
		Entries: map[string]*pb.NebulaRetentionEntry{
			"ghost": {ContentHash: "ghost", State: pb.RetentionState_EXPIRED},
		},
	}
	applyEntry(t, fsm, pb.EntryType_NEBULA_RETENTION_GC, gcPayload, 1)

	if _, ok := fsm.Store().GetNebulaSiteRetention("nonexistent.example"); ok {
		t.Fatal("GC on nonexistent site should not create a retention table")
	}
}

// mockSnapshotSink implements raft.SnapshotSink for testing.
type mockSnapshotSink struct {
	buf *bytes.Buffer
}

func (s *mockSnapshotSink) Write(p []byte) (int, error) { return s.buf.Write(p) }
func (s *mockSnapshotSink) Close() error                { return nil }
func (s *mockSnapshotSink) Cancel() error               { return nil }
func (s *mockSnapshotSink) ID() string                  { return "test-snapshot" }
