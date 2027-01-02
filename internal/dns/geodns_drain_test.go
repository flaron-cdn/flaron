package dns

import (
	"log/slog"
	"net"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
)

type mapEdgeHealth map[string]bool

func (m mapEdgeHealth) IsEdgeHealthy(ip string) bool {
	if m == nil {
		return true
	}
	v, ok := m[ip]
	if !ok {
		return true
	}
	return v
}

type staticGeoProvider struct {
	byIP map[string]*GeoResult
}

func (s staticGeoProvider) Lookup(ip net.IP) *GeoResult {
	if ip == nil {
		return nil
	}
	return s.byIP[ip.String()]
}

func TestGeoDNS_DrainingExclusionAndFailOpen(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-syd", PublicIp: "198.51.100.1", Country: "AU", Continent: "OC", Draining: false})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-sy2", PublicIp: "198.51.100.2", Country: "AU", Continent: "OC", Draining: true})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-sgp", PublicIp: "198.51.100.3", Country: "SG", Continent: "AS", Draining: false})

	h := NewHandler(store, nil, slog.Default())
	targets := h.edgeNodeTargets()
	if len(targets) != 2 {
		t.Fatalf("expected 2 non-draining targets, got %d: %+v", len(targets), targets)
	}
	for _, gt := range targets {
		if gt.Datacenter == "edge-sy2" {
			t.Fatalf("draining node edge-sy2 should have been excluded: %+v", targets)
		}
	}

	// Mark ALL nodes draining: must fail-open to all registered nodes so DNS never goes empty.
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-syd", PublicIp: "198.51.100.1", Country: "AU", Continent: "OC", Draining: true})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-sgp", PublicIp: "198.51.100.3", Country: "SG", Continent: "AS", Draining: true})

	failOpen := h.edgeNodeTargets()
	if len(failOpen) != 3 {
		t.Fatalf("expected fail-open to all 3 draining nodes, got %d: %+v", len(failOpen), failOpen)
	}
}

func TestGeoDNS_MetroFailoverSinglePopAndTTL(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:        "example.com",
		PrimaryNs:   "ns1.example.com.",
		AdminEmail:  "hostmaster.example.com.",
		Serial:      1,
		Nameservers: []string{"ns1.example.com."},
		DefaultTtl:  300,
	})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-syd", PublicIp: "198.51.100.1", Country: "AU", Continent: "OC"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-sy2", PublicIp: "198.51.100.2", Country: "AU", Continent: "OC"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-sgp", PublicIp: "198.51.100.3", Country: "SG", Continent: "AS"})
	store.SetGeoRouting(&pb.GeoRoutingConfig{
		Rules: []*pb.GeoRoutingRule{
			{Country: "AU", Datacenter: "edge-syd", Priority: 1},
			{Country: "SG", Datacenter: "edge-sgp", Priority: 1},
		},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.com",
		Name:  "@",
		Type:  pb.DNSRecordType_DYNA,
		Ttl:   300,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{}},
	})

	geo := staticGeoProvider{byIP: map[string]*GeoResult{
		"203.0.113.10": {CountryCode: "AU", Continent: "OC"},
		"203.0.113.20": {CountryCode: "SG", Continent: "AS"},
	}}
	health := mapEdgeHealth{
		"198.51.100.1": true,
		"198.51.100.2": true,
		"198.51.100.3": true,
	}

	h := NewHandler(store, geo, slog.Default(), WithEdgeHealth(health))

	// AU visitor gets dual metro PoPs (edge-syd + edge-sy2) and default 60s DYNA TTL cap.
	auMsg := &dns.Msg{}
	auRec := store.GetDNSRecords("example.com", "@", pb.DNSRecordType_DYNA)[0]
	auECS := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("203.0.113.10").To4()}
	h.handleDYNA(auMsg, "example.com", auRec, "example.com.", dns.TypeA, nil, auECS)
	if len(auMsg.Answer) != 2 {
		t.Fatalf("expected 2 AU metro failover IPs, got %d: %v", len(auMsg.Answer), auMsg.Answer)
	}
	gotAU := []string{auMsg.Answer[0].(*dns.A).A.String(), auMsg.Answer[1].(*dns.A).A.String()}
	if gotAU[0] != "198.51.100.1" || gotAU[1] != "198.51.100.2" {
		t.Fatalf("unexpected AU IPs: %v", gotAU)
	}
	if auMsg.Answer[0].Header().Ttl != 60 {
		t.Fatalf("expected default 60s DYNA TTL cap on 300s record, got %d", auMsg.Answer[0].Header().Ttl)
	}

	// Single-PoP country (SG) returns ONLY 1 IP (edge-sgp).
	sgMsg := &dns.Msg{}
	sgECS := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("203.0.113.20").To4()}
	h.handleDYNA(sgMsg, "example.com", auRec, "example.com.", dns.TypeA, nil, sgECS)
	if len(sgMsg.Answer) != 1 || sgMsg.Answer[0].(*dns.A).A.String() != "198.51.100.3" {
		t.Fatalf("expected single SG IP 198.51.100.3, got %v", sgMsg.Answer)
	}

	// Custom GlobalSettings: max_ips=1 and dyna_ttl=30.
	store.SetGlobalSettings(&pb.GlobalSettings{
		GeodnsMaxIpsPerFamily: 1,
		GeodnsDynaTtl:         30,
	})
	auMsg2 := &dns.Msg{}
	h.handleDYNA(auMsg2, "example.com", auRec, "example.com.", dns.TypeA, nil, auECS)
	if len(auMsg2.Answer) != 1 || auMsg2.Answer[0].(*dns.A).A.String() != "198.51.100.1" {
		t.Fatalf("expected 1 AU IP when GeodnsMaxIpsPerFamily=1, got %v", auMsg2.Answer)
	}
	if auMsg2.Answer[0].Header().Ttl != 30 {
		t.Fatalf("expected 30s DYNA TTL cap, got %d", auMsg2.Answer[0].Header().Ttl)
	}

	// Plasma/health mark edge-syd unhealthy -> AU automatically fails over to edge-sy2.
	health["198.51.100.1"] = false
	auMsg3 := &dns.Msg{}
	h.handleDYNA(auMsg3, "example.com", auRec, "example.com.", dns.TypeA, nil, auECS)
	if len(auMsg3.Answer) != 1 || auMsg3.Answer[0].(*dns.A).A.String() != "198.51.100.2" {
		t.Fatalf("expected AU failover to edge-sy2 198.51.100.2, got %v", auMsg3.Answer)
	}
}
