package dns_test

import (
	"net"
	"sync"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	mydns "github.com/flaron-cdn/flaron/internal/dns"
	"github.com/miekg/dns"
)

type staticGeoLookup struct {
	mu   sync.RWMutex
	byIP map[string]*mydns.GeoResult
}

func (g *staticGeoLookup) Lookup(ip net.IP) *mydns.GeoResult {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.byIP[ip.String()]
}

func (g *staticGeoLookup) Set(ip string, res *mydns.GeoResult) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.byIP[ip] = res
}

func TestHandler_GeoRoutingConfigAndDefaultDatacenter(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:        "example.org",
		PrimaryNs:   "ns1.example.org.",
		AdminEmail:  "hostmaster.example.org.",
		Serial:      1,
		Nameservers: []string{"ns1.example.org."},
	})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us", PublicIp: "203.0.113.1", Continent: "NA", Country: "US"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", PublicIp: "203.0.113.2", Continent: "EU", Country: "DE"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-ap", PublicIp: "203.0.113.3", Continent: "OC", Country: "AU"})

	// Auto-driven DYNA record (empty Targets -> uses EdgeNodes + GeoRoutingConfig policy).
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.org",
		Name:  "app",
		Type:  pb.DNSRecordType_DYNA,
		Ttl:   0, // should inherit GlobalSettings.DefaultTtl
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{}},
	})
	store.SetGlobalSettings(&pb.GlobalSettings{DefaultTtl: 120})

	// Cluster-wide GeoRouting policy: route AU -> edge-eu (override), default -> edge-us.
	store.SetGeoRouting(&pb.GeoRoutingConfig{
		DefaultDatacenter: "edge-us",
		Rules: []*pb.GeoRoutingRule{
			{Continent: "OC", Datacenter: "edge-ap", Priority: 20},
			{Country: "AU", Datacenter: "edge-eu", Priority: 10},
		},
	})

	geo := &staticGeoLookup{byIP: map[string]*mydns.GeoResult{
		"127.0.0.1": {Continent: "OC", CountryCode: "AU"},
	}}
	addr, cleanup := startTestServer(t, store, geo)
	defer cleanup()

	r := query(t, addr, "app.example.org", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
		t.Fatalf("expected A answers, got rcode=%s len=%d", dns.RcodeToString[r.Rcode], len(r.Answer))
	}
	firstA, ok := r.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("expected *dns.A, got %T", r.Answer[0])
	}
	if firstA.A.String() != "203.0.113.2" {
		t.Fatalf("expected GeoRoutingConfig country rule AU -> edge-eu (203.0.113.2) first, got %s", firstA.A.String())
	}
	if firstA.Hdr.Ttl != 120 {
		t.Fatalf("expected GlobalSettings.DefaultTtl=120, got %d", firstA.Hdr.Ttl)
	}

	// Now test DefaultDatacenter when client geo has no matching rule.
	geo.Set("127.0.0.1", &mydns.GeoResult{Continent: "AF", CountryCode: "ZA"})
	r2 := query(t, addr, "app.example.org", dns.TypeA)
	if len(r2.Answer) == 0 || r2.Answer[0].(*dns.A).A.String() != "203.0.113.1" {
		t.Fatalf("expected default_datacenter edge-us (203.0.113.1) first, got %+v", r2.Answer)
	}
}

func TestHandler_SubzoneNSDelegation(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:        "example.org",
		PrimaryNs:   "ns1.example.org.",
		AdminEmail:  "hostmaster.example.org.",
		Serial:      1,
		Nameservers: []string{"ns1.example.org."},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.org",
		Name:  "sub",
		Type:  pb.DNSRecordType_NS,
		Ttl:   3600,
		Rdata: &pb.DNSRecord_Value{Value: "ns1.sub.example.org."},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "example.org",
		Name:  "ns1.sub",
		Type:  pb.DNSRecordType_A,
		Ttl:   3600,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.53"},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "www.sub.example.org", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR delegation referral, got %s", dns.RcodeToString[r.Rcode])
	}
	if r.Authoritative {
		t.Fatal("expected Authoritative=false on delegation referral")
	}
	if len(r.Ns) != 1 || r.Ns[0].(*dns.NS).Ns != "ns1.sub.example.org." {
		t.Fatalf("expected delegated NS ns1.sub.example.org., got %+v", r.Ns)
	}
	if len(r.Extra) != 1 || r.Extra[0].(*dns.A).A.String() != "198.51.100.53" {
		t.Fatalf("expected glue A 198.51.100.53 in Extra, got %+v", r.Extra)
	}
}
