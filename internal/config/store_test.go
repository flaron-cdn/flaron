package config_test

import (
	"sync"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestNewStore_Empty(t *testing.T) {
	s := config.NewStore()

	if got := s.ListDomains(); len(got) != 0 {
		t.Fatalf("expected 0 domains, got %d", len(got))
	}
	if got := s.ListDNSZones(); len(got) != 0 {
		t.Fatalf("expected 0 zones, got %d", len(got))
	}
	if got := s.ListEdgeNodes(); len(got) != 0 {
		t.Fatalf("expected 0 nodes, got %d", len(got))
	}
	if got := s.ListUsers(); len(got) != 0 {
		t.Fatalf("expected 0 users, got %d", len(got))
	}
	if got := s.RaftIndex(); got != 0 {
		t.Fatalf("expected raft index 0, got %d", got)
	}
}

func TestStore_DomainCRUD(t *testing.T) {
	s := config.NewStore()

	domain := &pb.DomainConfig{
		Domain:     "example.com",
		Origin:     "10.0.0.1",
		Websocket:  true,
		WafEnabled: true,
	}

	s.SetDomain(domain)

	got, ok := s.GetDomain("example.com")
	if !ok {
		t.Fatal("expected domain to exist")
	}
	if got.Origin != "10.0.0.1" {
		t.Fatalf("expected origin 10.0.0.1, got %s", got.Origin)
	}
	if !got.Websocket {
		t.Fatal("expected websocket true")
	}

	if domains := s.ListDomains(); len(domains) != 1 {
		t.Fatalf("expected 1 domain, got %d", len(domains))
	}

	s.DeleteDomain("example.com")
	_, ok = s.GetDomain("example.com")
	if ok {
		t.Fatal("expected domain to be deleted")
	}
}

func TestStore_DomainUpdate(t *testing.T) {
	s := config.NewStore()

	s.SetDomain(&pb.DomainConfig{Domain: "test.com", Origin: "1.1.1.1"})
	s.SetDomain(&pb.DomainConfig{Domain: "test.com", Origin: "2.2.2.2"})

	got, ok := s.GetDomain("test.com")
	if !ok {
		t.Fatal("expected domain to exist")
	}
	if got.Origin != "2.2.2.2" {
		t.Fatalf("expected updated origin 2.2.2.2, got %s", got.Origin)
	}
	if domains := s.ListDomains(); len(domains) != 1 {
		t.Fatalf("expected 1 domain after update, got %d", len(domains))
	}
}

func TestStore_DNSZoneAndRecords(t *testing.T) {
	s := config.NewStore()

	zone := &pb.ZoneConfig{
		Zone:       "example.com",
		PrimaryNs:  "ns1.example.com",
		AdminEmail: "admin@example.com",
		Serial:     2026040301,
	}
	s.SetDNSZone(zone)

	got, ok := s.GetDNSZone("example.com")
	if !ok {
		t.Fatal("expected zone to exist")
	}
	if got.Serial != 2026040301 {
		t.Fatalf("expected serial 2026040301, got %d", got.Serial)
	}

	record := &pb.DNSRecord{
		Zone: "example.com",
		Name: "app",
		Type: pb.DNSRecordType_A,
		Ttl:  300,
		Rdata: &pb.DNSRecord_Value{
			Value: "198.51.100.1",
		},
	}
	s.SetDNSRecord(record)

	records := s.GetDNSRecords("example.com", "app", pb.DNSRecordType_A)
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if v := records[0].GetValue(); v != "198.51.100.1" {
		t.Fatalf("expected value 198.51.100.1, got %s", v)
	}

	allRecords := s.GetAllDNSRecordsForZone("example.com")
	if len(allRecords) != 1 {
		t.Fatalf("expected 1 record in zone, got %d", len(allRecords))
	}

	s.DeleteDNSRecord("example.com", "app", pb.DNSRecordType_A)
	records = s.GetDNSRecords("example.com", "app", pb.DNSRecordType_A)
	if len(records) != 0 {
		t.Fatalf("expected 0 records after delete, got %d", len(records))
	}
}

func TestStore_DNSRecords_MultiValueAndDedup(t *testing.T) {
	s := config.NewStore()

	// Multiple MX records under the same (zone, name, type) must all be retained.
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 3600,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 10, Exchange: "mx1.example.com."}},
	})
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 3600,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 20, Exchange: "mx2.example.com."}},
	})
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 3600,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 50, Exchange: "mx3.example.com."}},
	})
	// Re-applying an identical MX record with a new TTL updates in place without duplicating.
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 1800,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 20, Exchange: "MX2.EXAMPLE.COM"}},
	})

	mxRecs := s.GetDNSRecords("example.com", "@", pb.DNSRecordType_MX)
	if len(mxRecs) != 3 {
		t.Fatalf("expected 3 MX records, got %d", len(mxRecs))
	}
	if mxRecs[1].Ttl != 1800 {
		t.Errorf("expected deduplicated MX TTL 1800, got %d", mxRecs[1].Ttl)
	}

	// Multiple TXT records (e.g. SPF + verification or apex+wildcard ACME challenges).
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_TXT, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "v=spf1 include:mail.example.com ~all"},
	})
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_TXT, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "verification-token-123"},
	})
	txtRecs := s.GetDNSRecords("example.com", "@", pb.DNSRecordType_TXT)
	if len(txtRecs) != 2 {
		t.Fatalf("expected 2 TXT records, got %d", len(txtRecs))
	}

	// Single-valued CNAME always replaces.
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "www", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "a.example.com."},
	})
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "www", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "b.example.com."},
	})
	cnameRecs := s.GetDNSRecords("example.com", "www", pb.DNSRecordType_CNAME)
	if len(cnameRecs) != 1 || cnameRecs[0].GetValue() != "b.example.com." {
		t.Fatalf("expected single replaced CNAME b.example.com., got %v", cnameRecs)
	}
}

func TestStore_EdgeNodes(t *testing.T) {
	s := config.NewStore()

	node := &pb.EdgeNode{
		Id:          "edge-syd",
		Location:    "Sydney, AU",
		PublicIp:    "198.51.100.1",
		RaftAddress: "198.51.100.1:4647",
		Continent:   "OC",
		Country:     "AU",
	}
	s.SetEdgeNode(node)

	got, ok := s.GetEdgeNode("edge-syd")
	if !ok {
		t.Fatal("expected edge node to exist")
	}
	if got.Location != "Sydney, AU" {
		t.Fatalf("expected Sydney, got %s", got.Location)
	}

	nodes := s.ListEdgeNodes()
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}

	s.DeleteEdgeNode("edge-syd")
	_, ok = s.GetEdgeNode("edge-syd")
	if ok {
		t.Fatal("expected node to be deleted")
	}
}

func TestStore_UserCRUD(t *testing.T) {
	s := config.NewStore()

	user := &pb.User{
		Username:       "alice",
		PasswordHash:   []byte("$2b$12$fakehash"),
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}
	s.SetUser(user)

	got, ok := s.GetUser("alice")
	if !ok {
		t.Fatal("expected user to exist")
	}
	if got.Role != pb.UserRole_ADMIN {
		t.Fatalf("expected admin role, got %v", got.Role)
	}

	s.DeleteUser("alice")
	_, ok = s.GetUser("alice")
	if ok {
		t.Fatal("expected user to be deleted")
	}
}

func TestStore_DeleteUser_RevokesAPIKeys(t *testing.T) {
	s := config.NewStore()

	s.SetUser(&pb.User{Username: "alice"})
	s.SetAPIKey(&pb.APIKey{KeyId: "key-1", Owner: "alice"})
	s.SetAPIKey(&pb.APIKey{KeyId: "key-2", Owner: "alice"})
	s.SetAPIKey(&pb.APIKey{KeyId: "key-3", Owner: "other"})

	s.DeleteUser("alice")

	if _, ok := s.GetAPIKey("key-1"); ok {
		t.Fatal("expected key-1 to be revoked with user")
	}
	if _, ok := s.GetAPIKey("key-2"); ok {
		t.Fatal("expected key-2 to be revoked with user")
	}
	if _, ok := s.GetAPIKey("key-3"); !ok {
		t.Fatal("expected key-3 to survive (different owner)")
	}
}

func TestStore_CertMetadata(t *testing.T) {
	s := config.NewStore()

	cert := &pb.CertMetadata{
		Domain:            "example.com",
		Sans:              []string{"example.com", "www.example.com"},
		Sha256Fingerprint: []byte{0xde, 0xad, 0xbe, 0xef},
	}
	s.SetCertMeta(cert)

	got, ok := s.GetCertMeta("example.com")
	if !ok {
		t.Fatal("expected cert meta to exist")
	}
	if len(got.Sans) != 2 {
		t.Fatalf("expected 2 SANs, got %d", len(got.Sans))
	}

	certs := s.ListCertMeta()
	if len(certs) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(certs))
	}
}

func TestStore_GlobalSettings(t *testing.T) {
	s := config.NewStore()

	if got := s.GetGlobalSettings(); got != nil {
		t.Fatal("expected nil global settings initially")
	}

	settings := &pb.GlobalSettings{
		AdminEmail:          "admin@example.com",
		DefaultTtl:          300,
		ProxyTimeoutSeconds: 30,
		SessionTtlHours:     4,
	}
	s.SetGlobalSettings(settings)

	got := s.GetGlobalSettings()
	if got.AdminEmail != "admin@example.com" {
		t.Fatalf("expected admin@example.com, got %s", got.AdminEmail)
	}
}

func TestStore_RaftIndex(t *testing.T) {
	s := config.NewStore()
	s.SetRaftIndex(42)
	if got := s.RaftIndex(); got != 42 {
		t.Fatalf("expected raft index 42, got %d", got)
	}
}

func TestStore_SnapshotRestore_RoundTrip(t *testing.T) {
	s := config.NewStore()

	s.SetDomain(&pb.DomainConfig{
		Domain:     "example.com",
		Origin:     "203.0.113.20",
		Websocket:  true,
		WafEnabled: true,
	})
	s.SetDomain(&pb.DomainConfig{
		Domain: "app.example.com",
		Origin: "203.0.113.20",
	})
	s.SetDNSZone(&pb.ZoneConfig{
		Zone:   "example.com",
		Serial: 2026040301,
	})
	s.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "app",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.1"},
	})
	s.SetEdgeNode(&pb.EdgeNode{
		Id:       "edge-syd",
		Location: "Sydney, AU",
	})
	s.SetUser(&pb.User{
		Username: "alice",
		Role:     pb.UserRole_ADMIN,
	})
	s.SetAPIKey(&pb.APIKey{
		KeyId: "key-1",
		Owner: "alice",
	})
	s.SetGlobalSettings(&pb.GlobalSettings{
		AdminEmail: "admin@example.com",
		DefaultTtl: 300,
	})
	s.SetCertMeta(&pb.CertMetadata{
		Domain: "example.com",
		Sans:   []string{"example.com", "*.example.com"},
	})
	s.SetRenewalLock(&pb.CertRenewalLock{
		Domain:       "example.com",
		LockedByNode: "edge-syd",
		ExpiresAt:    timestamppb.Now(),
	})
	s.SetRaftIndex(100)

	snap := s.Snapshot()

	data, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}

	var restored pb.Snapshot
	if err := proto.Unmarshal(data, &restored); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}

	s2 := config.NewStore()
	s2.Restore(&restored)

	if d, ok := s2.GetDomain("example.com"); !ok {
		t.Fatal("expected example.com domain after restore")
	} else if d.Origin != "203.0.113.20" {
		t.Fatalf("expected origin 203.0.113.20, got %s", d.Origin)
	}

	if domains := s2.ListDomains(); len(domains) != 2 {
		t.Fatalf("expected 2 domains after restore, got %d", len(domains))
	}

	if z, ok := s2.GetDNSZone("example.com"); !ok {
		t.Fatal("expected zone after restore")
	} else if z.Serial != 2026040301 {
		t.Fatalf("expected serial 2026040301, got %d", z.Serial)
	}

	records := s2.GetDNSRecords("example.com", "app", pb.DNSRecordType_A)
	if len(records) != 1 {
		t.Fatalf("expected 1 DNS record after restore, got %d", len(records))
	}

	if n, ok := s2.GetEdgeNode("edge-syd"); !ok {
		t.Fatal("expected edge node after restore")
	} else if n.Location != "Sydney, AU" {
		t.Fatalf("expected Sydney, got %s", n.Location)
	}

	if u, ok := s2.GetUser("alice"); !ok {
		t.Fatal("expected user after restore")
	} else if u.Role != pb.UserRole_ADMIN {
		t.Fatalf("expected admin, got %v", u.Role)
	}

	if _, ok := s2.GetAPIKey("key-1"); !ok {
		t.Fatal("expected API key after restore")
	}

	if g := s2.GetGlobalSettings(); g == nil || g.AdminEmail != "admin@example.com" {
		t.Fatal("expected global settings after restore")
	}

	if c, ok := s2.GetCertMeta("example.com"); !ok {
		t.Fatal("expected cert meta after restore")
	} else if len(c.Sans) != 2 {
		t.Fatalf("expected 2 SANs, got %d", len(c.Sans))
	}

	if lock, ok := s2.GetRenewalLock("example.com"); !ok {
		t.Fatal("expected renewal lock after restore")
	} else if lock.LockedByNode != "edge-syd" {
		t.Fatalf("expected locked by edge-syd, got %s", lock.LockedByNode)
	}

	if idx := s2.RaftIndex(); idx != 100 {
		t.Fatalf("expected raft index 100 after restore, got %d", idx)
	}
}

func TestStore_SnapshotRestore_EmptyStore(t *testing.T) {
	s := config.NewStore()
	snap := s.Snapshot()

	data, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal empty snapshot: %v", err)
	}

	var restored pb.Snapshot
	if err := proto.Unmarshal(data, &restored); err != nil {
		t.Fatalf("unmarshal empty snapshot: %v", err)
	}

	s2 := config.NewStore()
	s2.Restore(&restored)

	if got := s2.ListDomains(); len(got) != 0 {
		t.Fatalf("expected 0 domains, got %d", len(got))
	}
}

func TestStore_ConcurrentAccess(t *testing.T) {
	s := config.NewStore()
	var wg sync.WaitGroup

	for i := 0; i < 100; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			s.SetDomain(&pb.DomainConfig{
				Domain: "test.com",
				Origin: "1.1.1.1",
			})
		}(i)
		go func(i int) {
			defer wg.Done()
			_, _ = s.GetDomain("test.com")
		}(i)
	}

	wg.Wait()
}

func TestProtobuf_RaftLogEntry_RoundTrip(t *testing.T) {
	tests := []struct {
		name  string
		entry *pb.RaftLogEntry
	}{
		{
			name: "config update",
			entry: &pb.RaftLogEntry{
				Type: pb.EntryType_CONFIG_UPDATE,
				Payload: mustMarshal(t, &pb.DomainConfig{
					Domain:     "example.com",
					Origin:     "10.0.0.1",
					WafEnabled: true,
				}),
			},
		},
		{
			name: "cert metadata",
			entry: &pb.RaftLogEntry{
				Type: pb.EntryType_CERT_METADATA,
				Payload: mustMarshal(t, &pb.CertMetadata{
					Domain:            "example.com",
					Sans:              []string{"example.com", "*.example.com"},
					Sha256Fingerprint: []byte{0xab, 0xcd},
				}),
			},
		},
		{
			name: "cert renewal lock",
			entry: &pb.RaftLogEntry{
				Type: pb.EntryType_CERT_RENEWAL_LOCK,
				Payload: mustMarshal(t, &pb.CertRenewalLock{
					Domain:       "example.com",
					LockedByNode: "edge-syd",
					LockedAt:     timestamppb.Now(),
				}),
			},
		},
		{
			name: "dns record change",
			entry: &pb.RaftLogEntry{
				Type: pb.EntryType_DNS_RECORD_CHANGE,
				Payload: mustMarshal(t, &pb.DNSRecord{
					Zone:  "example.com",
					Name:  "_acme-challenge",
					Type:  pb.DNSRecordType_TXT,
					Ttl:   60,
					Rdata: &pb.DNSRecord_Value{Value: "challenge-token"},
				}),
			},
		},
		{
			name: "node join",
			entry: &pb.RaftLogEntry{
				Type: pb.EntryType_NODE_JOIN,
				Payload: mustMarshal(t, &pb.EdgeNode{
					Id:          "edge-gru",
					Location:    "São Paulo, BR",
					RaftAddress: "198.51.100.2:4647",
				}),
			},
		},
		{
			name: "user create",
			entry: &pb.RaftLogEntry{
				Type: pb.EntryType_USER_CREATE,
				Payload: mustMarshal(t, &pb.User{
					Username:       "admin",
					PasswordHash:   []byte("$2b$12$hash"),
					Role:           pb.UserRole_ADMIN,
					AllowedDomains: []string{"*"},
				}),
			},
		},
		{
			name: "waf rule update",
			entry: &pb.RaftLogEntry{
				Type: pb.EntryType_WAF_RULE_UPDATE,
				Payload: mustMarshal(t, &pb.WAFConfig{
					GlobalEnabled:        true,
					DefaultParanoiaLevel: 1,
				}),
			},
		},
		{
			name: "global settings update",
			entry: &pb.RaftLogEntry{
				Type: pb.EntryType_GLOBAL_SETTINGS_UPDATE,
				Payload: mustMarshal(t, &pb.GlobalSettings{
					AdminEmail:          "admin@example.com",
					DefaultTtl:          300,
					ProxyTimeoutSeconds: 30,
				}),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data, err := proto.Marshal(tc.entry)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}

			var decoded pb.RaftLogEntry
			if err := proto.Unmarshal(data, &decoded); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			if decoded.Type != tc.entry.Type {
				t.Fatalf("type mismatch: want %v, got %v", tc.entry.Type, decoded.Type)
			}
			if len(decoded.Payload) != len(tc.entry.Payload) {
				t.Fatalf("payload length mismatch: want %d, got %d", len(tc.entry.Payload), len(decoded.Payload))
			}
		})
	}
}

func TestProtobuf_Snapshot_FullRoundTrip(t *testing.T) {
	snap := &pb.Snapshot{
		Domains: map[string]*pb.DomainConfig{
			"a.com": {Domain: "a.com", Origin: "1.1.1.1", WafEnabled: true},
			"b.com": {Domain: "b.com", Origin: "2.2.2.2"},
		},
		Origins: map[string]*pb.OriginServer{
			"primary": {Name: "primary", Address: "10.0.0.1", Port: 443, Tls: true},
		},
		DnsZones: map[string]*pb.ZoneConfig{
			"a.com": {Zone: "a.com", Serial: 1},
		},
		DnsRecords: []*pb.DNSRecord{
			{Zone: "a.com", Name: "@", Type: pb.DNSRecordType_A, Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "1.1.1.1"}},
		},
		EdgeNodes: map[string]*pb.EdgeNode{
			"edge-syd": {Id: "edge-syd", Location: "Sydney"},
		},
		Users: map[string]*pb.User{
			"admin": {Username: "admin", Role: pb.UserRole_ADMIN},
		},
		ApiKeys: map[string]*pb.APIKey{
			"k1": {KeyId: "k1", Owner: "admin"},
		},
		GlobalSettings: &pb.GlobalSettings{AdminEmail: "test@test.com"},
		RaftIndex:      999,
		SchemaVersion:  1,
	}

	data, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded pb.Snapshot
	if err := proto.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if len(decoded.Domains) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(decoded.Domains))
	}
	if decoded.RaftIndex != 999 {
		t.Fatalf("expected raft index 999, got %d", decoded.RaftIndex)
	}
	if decoded.GlobalSettings.AdminEmail != "test@test.com" {
		t.Fatalf("expected admin email test@test.com, got %s", decoded.GlobalSettings.AdminEmail)
	}
}

func TestStore_GetHaloConfig(t *testing.T) {
	s := config.NewStore()

	if _, ok := s.GetHaloConfig("example.com"); ok {
		t.Fatal("expected no halo config for missing domain")
	}

	s.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})
	if _, ok := s.GetHaloConfig("example.com"); ok {
		t.Fatal("expected no halo config when halo is nil")
	}

	s.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Enabled:    true,
			CookieName: "__Host-halo",
			Users: []*pb.HaloUser{
				{Username: "admin", PasswordHash: []byte("$2b$12$hash")},
			},
		},
	})

	halo, ok := s.GetHaloConfig("example.com")
	if !ok {
		t.Fatal("expected halo config")
	}
	if !halo.Enabled {
		t.Fatal("expected halo enabled")
	}
	if len(halo.Users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(halo.Users))
	}
	if halo.CookieName != "__Host-halo" {
		t.Fatalf("expected cookie name __Host-halo, got %s", halo.CookieName)
	}
}

func TestStore_IsHaloEnabled(t *testing.T) {
	s := config.NewStore()

	if s.IsHaloEnabled("missing.com") {
		t.Fatal("expected false for missing domain")
	}

	s.SetDomain(&pb.DomainConfig{Domain: "no-halo.com", Origin: "10.0.0.1"})
	if s.IsHaloEnabled("no-halo.com") {
		t.Fatal("expected false when halo is nil")
	}

	s.SetDomain(&pb.DomainConfig{
		Domain: "no-halo.com",
		Origin: "10.0.0.1",
		Halo:   &pb.HaloConfig{Enabled: false},
	})
	if s.IsHaloEnabled("no-halo.com") {
		t.Fatal("expected false when halo.enabled is false")
	}

	s.SetDomain(&pb.DomainConfig{
		Domain: "yes-halo.com",
		Origin: "10.0.0.1",
		Halo:   &pb.HaloConfig{Enabled: true},
	})
	if !s.IsHaloEnabled("yes-halo.com") {
		t.Fatal("expected true when halo.enabled is true")
	}
}

func TestStore_GetHaloUser(t *testing.T) {
	s := config.NewStore()

	if _, ok := s.GetHaloUser("missing.com", "admin"); ok {
		t.Fatal("expected no user for missing domain")
	}

	s.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Enabled: true,
			Users: []*pb.HaloUser{
				{Username: "alice", PasswordHash: []byte("hash-alice")},
				{Username: "bob", PasswordHash: []byte("hash-bob")},
			},
		},
	})

	u, ok := s.GetHaloUser("example.com", "alice")
	if !ok {
		t.Fatal("expected alice")
	}
	if string(u.PasswordHash) != "hash-alice" {
		t.Fatalf("wrong hash for alice: %s", u.PasswordHash)
	}

	if _, ok := s.GetHaloUser("example.com", "nobody"); ok {
		t.Fatal("expected no user for unknown username")
	}
}

func TestStore_HaloConfig_SnapshotRestore(t *testing.T) {
	s := config.NewStore()
	s.SetDomain(&pb.DomainConfig{
		Domain: "halo-test.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Enabled:             true,
			CookieName:          "__Host-halo",
			SessionTtlDays:      365,
			CookieSigningKey:    []byte("signing-key-32-bytes-long-xxxxx"),
			ExcludePathPrefixes: []string{"/healthz", "/api/public"},
			Users: []*pb.HaloUser{
				{Username: "admin", PasswordHash: []byte("bcrypt-hash")},
			},
		},
	})

	snap := s.Snapshot()
	data, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}

	var restored pb.Snapshot
	if err := proto.Unmarshal(data, &restored); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}

	s2 := config.NewStore()
	s2.Restore(&restored)

	halo, ok := s2.GetHaloConfig("halo-test.com")
	if !ok {
		t.Fatal("expected halo config after restore")
	}
	if !halo.Enabled {
		t.Fatal("expected enabled after restore")
	}
	if halo.CookieName != "__Host-halo" {
		t.Fatalf("expected cookie name __Host-halo, got %s", halo.CookieName)
	}
	if halo.SessionTtlDays != 365 {
		t.Fatalf("expected session ttl 365, got %d", halo.SessionTtlDays)
	}
	if len(halo.ExcludePathPrefixes) != 2 {
		t.Fatalf("expected 2 exclude prefixes, got %d", len(halo.ExcludePathPrefixes))
	}
	if len(halo.Users) != 1 {
		t.Fatalf("expected 1 user after restore, got %d", len(halo.Users))
	}
	if halo.Users[0].Username != "admin" {
		t.Fatalf("expected admin user, got %s", halo.Users[0].Username)
	}
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	data, err := proto.Marshal(m)
	if err != nil {
		t.Fatalf("mustMarshal: %v", err)
	}
	return data
}
