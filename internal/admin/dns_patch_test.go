package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// --- Zone PATCH Tests ---

func TestPatchZone_UpdatePrimaryNS(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.com",
		PrimaryNs: "ns1.old.com.",
		Serial:    5,
		Refresh:   3600,
	})

	body := `{"primary_ns":"ns1.new.com."}`
	w := doRequest(t, h.Routes(), "PATCH", "/api/v1/dns/zones/example.com", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.ZoneResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.PrimaryNs != "ns1.new.com." {
		t.Errorf("primary_ns = %q, want %q", resp.PrimaryNs, "ns1.new.com.")
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}

	var zone pb.ZoneConfig
	if err := proto.Unmarshal(entries[0].Payload, &zone); err != nil {
		t.Fatalf("unmarshal zone: %v", err)
	}
	if zone.Serial != 6 {
		t.Errorf("serial = %d, want 6 (bumped from 5)", zone.Serial)
	}
	if zone.Refresh != 3600 {
		t.Errorf("refresh should be preserved, got %d", zone.Refresh)
	}
}

func TestPatchZone_UpdateAdminEmail(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:       "example.com",
		PrimaryNs:  "ns1.example.com.",
		AdminEmail: "old.admin.example.com.",
		Serial:     1,
	})

	body := `{"admin_email":"new.admin.example.com."}`
	w := doRequest(t, h.Routes(), "PATCH", "/api/v1/dns/zones/example.com", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.ZoneResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.AdminEmail != "new.admin.example.com." {
		t.Errorf("admin_email = %q, want %q", resp.AdminEmail, "new.admin.example.com.")
	}
	if resp.PrimaryNs != "ns1.example.com." {
		t.Errorf("primary_ns should be preserved, got %q", resp.PrimaryNs)
	}
}

func TestPatchZone_AssignNameserverGroup(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:        "example.com",
		PrimaryNs:   "ns1.example.com.",
		Serial:      1,
		Nameservers: []string{"ns1.example.com.", "ns2.example.com."},
	})
	store.SetNameserverGroup(&pb.NameserverGroup{
		Name:        "primary",
		Nameservers: []string{"ns1.example.net.", "ns2.example.net.", "ns3.example.net."},
	})

	body := `{"nameserver_group":"primary"}`
	w := doRequest(t, h.Routes(), "PATCH", "/api/v1/dns/zones/example.com", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.ZoneResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Nameservers) != 3 {
		t.Errorf("nameservers = %v, want 3 from primary group", resp.Nameservers)
	}

	entries := proposer.appliedEntries()
	var zone pb.ZoneConfig
	if err := proto.Unmarshal(entries[0].Payload, &zone); err != nil {
		t.Fatalf("unmarshal zone: %v", err)
	}
	if zone.NameserverGroup != "primary" {
		t.Errorf("nameserver_group = %q, want %q", zone.NameserverGroup, "primary")
	}
}

func TestPatchZone_InvalidNameserverGroup(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com.", Serial: 1})

	body := `{"nameserver_group":"nonexistent"}`
	w := doRequest(t, h.Routes(), "PATCH", "/api/v1/dns/zones/example.com", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPatchZone_NotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"primary_ns":"ns1.new.com."}`
	w := doRequest(t, h.Routes(), "PATCH", "/api/v1/dns/zones/ghost.com", body, adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPatchZone_OperatorUnauthorized(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "forbidden.com", PrimaryNs: "ns1.forbidden.com.", Serial: 1})

	body := `{"primary_ns":"ns1.evil.com."}`
	w := doRequest(t, h.Routes(), "PATCH", "/api/v1/dns/zones/forbidden.com", body, operatorAuth("other.com"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestPatchZone_NonLeader_Returns307(t *testing.T) {
	h, store, _ := newTestAPIHandler(false)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com.", Serial: 1})

	body := `{"primary_ns":"ns1.new.com."}`
	w := doRequest(t, h.Routes(), "PATCH", "/api/v1/dns/zones/example.com", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Record PUT Tests ---

func TestUpdateRecord_Success(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "www",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "1.2.3.4"},
	})

	body := `{"ttl":600,"value":"5.6.7.8"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/dns/zones/example.com/records/www/A", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.RecordResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.TTL != 600 {
		t.Errorf("ttl = %d, want 600", resp.TTL)
	}
	if resp.Value != "5.6.7.8" {
		t.Errorf("value = %q, want %q", resp.Value, "5.6.7.8")
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_DNS_RECORD_UPDATE_EXACT {
		t.Fatalf("expected DNS_RECORD_UPDATE_EXACT, got %v", entries[0].Type)
	}
}

func TestUpdateRecord_MX(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com",
		Name: "mail",
		Type: pb.DNSRecordType_MX,
		Ttl:  3600,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{
			Priority: 10,
			Exchange: "mx1.example.com.",
		}},
	})

	body := `{"ttl":1800,"priority":20,"exchange":"mx2.example.com."}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/dns/zones/example.com/records/mail/MX", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.RecordResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Priority != 20 {
		t.Errorf("priority = %d, want 20", resp.Priority)
	}
	if resp.Exchange != "mx2.example.com." {
		t.Errorf("exchange = %q, want %q", resp.Exchange, "mx2.example.com.")
	}
}

func TestUpdateRecord_NotFound(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})

	body := `{"ttl":600,"value":"5.6.7.8"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/dns/zones/example.com/records/ghost/A", body, adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateRecord_MissingValue(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "www",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "1.2.3.4"},
	})

	body := `{"ttl":600}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/dns/zones/example.com/records/www/A", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty value on A record, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateRecord_UnknownType(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})

	body := `{"ttl":600,"value":"test"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/dns/zones/example.com/records/www/FAKE", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateRecord_OperatorUnauthorized(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "forbidden.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "forbidden.com",
		Name:  "www",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "1.2.3.4"},
	})

	body := `{"ttl":600,"value":"5.6.7.8"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/dns/zones/forbidden.com/records/www/A", body, operatorAuth("other.com"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateRecord_NonLeader_Returns307(t *testing.T) {
	h, store, _ := newTestAPIHandler(false)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "www",
		Type:  pb.DNSRecordType_A,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Value{Value: "1.2.3.4"},
	})

	body := `{"ttl":600,"value":"5.6.7.8"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/dns/zones/example.com/records/www/A", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateRecord_SRV(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com",
		Name: "_sip._tcp",
		Type: pb.DNSRecordType_SRV,
		Ttl:  3600,
		Rdata: &pb.DNSRecord_Srv{Srv: &pb.SRVRecord{
			Priority: 10,
			Weight:   5,
			Port:     5060,
			Target:   "sip1.example.com.",
		}},
	})

	body := `{"ttl":1800,"priority":20,"weight":10,"port":5061,"target":"sip2.example.com."}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/dns/zones/example.com/records/_sip._tcp/SRV", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.RecordResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Priority != 20 {
		t.Errorf("priority = %d, want 20", resp.Priority)
	}
	if resp.Weight != 10 {
		t.Errorf("weight = %d, want 10", resp.Weight)
	}
	if resp.Port != 5061 {
		t.Errorf("port = %d, want 5061", resp.Port)
	}
	if resp.Target != "sip2.example.com." {
		t.Errorf("target = %q, want %q", resp.Target, "sip2.example.com.")
	}
}

func TestPatchZone_ClearGroupWithExplicitNameservers(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetNameserverGroup(&pb.NameserverGroup{
		Name:        "primary",
		Nameservers: []string{"ns1.example.net.", "ns2.example.net."},
	})
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:            "example.com",
		PrimaryNs:       "ns1.example.net.",
		Serial:          5,
		NameserverGroup: "primary",
		Nameservers:     []string{"ns1.example.net.", "ns2.example.net."},
	})

	body := `{"nameserver_group":"","nameservers":["ns1.custom.com.","ns2.custom.com."]}`
	w := doRequest(t, h.Routes(), "PATCH", "/api/v1/dns/zones/example.com", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.ZoneResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Nameservers) != 2 || resp.Nameservers[0] != "ns1.custom.com." {
		t.Errorf("nameservers = %v, want [ns1.custom.com. ns2.custom.com.]", resp.Nameservers)
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	var zone pb.ZoneConfig
	if err := proto.Unmarshal(entries[0].Payload, &zone); err != nil {
		t.Fatalf("unmarshal zone: %v", err)
	}
	if zone.NameserverGroup != "" {
		t.Errorf("nameserver_group = %q, want empty (cleared)", zone.NameserverGroup)
	}
	if len(zone.Nameservers) != 2 || zone.Nameservers[0] != "ns1.custom.com." {
		t.Errorf("nameservers = %v, want custom NS list", zone.Nameservers)
	}
}

func TestUpdateRecord_RejectsDYNA(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "proxy",
		Type:  pb.DNSRecordType_DYNA,
		Ttl:   60,
		Rdata: &pb.DNSRecord_Value{Value: "geo:example.com"},
	})

	body := `{"ttl":300,"value":"override"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/dns/zones/example.com/records/proxy/DYNA", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DYNA update, got %d: %s", w.Code, w.Body.String())
	}
}
