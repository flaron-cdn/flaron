package config

import (
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestDNSRecordExactUpdateAndDeletePreservesSiblings(t *testing.T) {
	s := NewStore()

	mx1 := &pb.DNSRecord{
		Zone:  "example.com",
		Name:  "@",
		Type:  pb.DNSRecordType_MX,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 10, Exchange: "mail1.example.com."}},
	}
	mx2 := &pb.DNSRecord{
		Zone:  "example.com",
		Name:  "@",
		Type:  pb.DNSRecordType_MX,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 20, Exchange: "mail2.example.com."}},
	}
	s.SetDNSRecord(mx1)
	s.SetDNSRecord(mx2)

	// Update mx1 priority/exchange — mx2 MUST survive untouched.
	mx1Updated := &pb.DNSRecord{
		Zone:  "example.com",
		Name:  "@",
		Type:  pb.DNSRecordType_MX,
		Ttl:   600,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 5, Exchange: "mx-primary.example.com."}},
	}
	if !s.UpdateDNSRecordExact(mx1, mx1Updated) {
		t.Fatal("expected UpdateDNSRecordExact to report found=true")
	}

	recs := s.GetDNSRecords("example.com", "@", pb.DNSRecordType_MX)
	if len(recs) != 2 {
		t.Fatalf("expected 2 MX records after exact update, got %d", len(recs))
	}
	seenPrimary, seenSecond := false, false
	for _, r := range recs {
		if r.GetMx().GetExchange() == "mx-primary.example.com." && r.GetMx().GetPriority() == 5 && r.Ttl == 600 {
			seenPrimary = true
		}
		if r.GetMx().GetExchange() == "mail2.example.com." && r.GetMx().GetPriority() == 20 {
			seenSecond = true
		}
	}
	if !seenPrimary || !seenSecond {
		t.Fatalf("unexpected MX records after exact update: %+v", recs)
	}

	// Delete mx2 only — mx1Updated MUST survive.
	if !s.DeleteDNSRecordExact(mx2) {
		t.Fatal("expected DeleteDNSRecordExact to return true")
	}
	recs = s.GetDNSRecords("example.com", "@", pb.DNSRecordType_MX)
	if len(recs) != 1 || recs[0].GetMx().GetExchange() != "mx-primary.example.com." {
		t.Fatalf("expected only mx-primary to survive exact delete, got %+v", recs)
	}
}

func TestDNSRecordDYNACRUD(t *testing.T) {
	s := NewStore()
	dyna := &pb.DNSRecord{
		Zone: "example.com",
		Name: "app",
		Type: pb.DNSRecordType_DYNA,
		Ttl:  60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "edge-1", Ips: []string{"203.0.113.10"}, Continents: []string{"NA"}},
			},
			FallbackIps: []string{"203.0.113.10"},
		}},
	}
	s.SetDNSRecord(dyna)
	if DNSRecordRdataKey(dyna) != "dyna" {
		t.Fatalf("unexpected DYNA rdata key: %q", DNSRecordRdataKey(dyna))
	}
	got := s.GetDNSRecords("example.com", "app", pb.DNSRecordType_DYNA)
	if len(got) != 1 || len(got[0].GetDyna().GetTargets()) != 1 {
		t.Fatalf("unexpected DYNA record: %+v", got)
	}
	if !s.DeleteDNSRecordExact(dyna) {
		t.Fatal("expected exact delete of DYNA record to succeed")
	}
	if len(s.GetDNSRecords("example.com", "app", pb.DNSRecordType_DYNA)) != 0 {
		t.Fatal("expected DYNA record deleted")
	}
}

func TestAuroraMapStoreCRUDAndSnapshot(t *testing.T) {
	s := NewStore()
	s.SetAuroraMap(&pb.AuroraMapEntry{
		Id:      "map-1",
		Domain:  "example.com",
		Name:    "blocked_ips",
		Entries: map[string]string{"203.0.113.5": "bot"},
	})
	s.SetAuroraMap(&pb.AuroraMapEntry{
		Id:      "map-2",
		Domain:  "example.com",
		Name:    "allowlist",
		Entries: map[string]string{"198.51.100.1": "ok"},
	})
	s.SetAuroraMap(&pb.AuroraMapEntry{
		Id:      "map-3",
		Domain:  "other.example",
		Name:    "routes",
		Entries: map[string]string{"/v1": "origin-a"},
	})

	m, ok := s.GetAuroraMap("example.com", "blocked_ips")
	if !ok || m.Entries["203.0.113.5"] != "bot" {
		t.Fatalf("unexpected GetAuroraMap result: %+v %v", m, ok)
	}
	domMaps := s.ListAuroraMapsForDomain("example.com")
	if len(domMaps) != 2 || domMaps[0].Name != "allowlist" || domMaps[1].Name != "blocked_ips" {
		t.Fatalf("unexpected sorted domain maps: %+v", domMaps)
	}

	snap := s.Snapshot()
	s2 := NewStore()
	s2.Restore(snap)
	if len(s2.ListAuroraMaps()) != 3 {
		t.Fatalf("expected 3 maps after snapshot restore, got %d", len(s2.ListAuroraMaps()))
	}

	s2.DeleteAuroraMap("example.com", "blocked_ips")
	if _, ok := s2.GetAuroraMap("example.com", "blocked_ips"); ok {
		t.Fatal("expected blocked_ips deleted")
	}
}
