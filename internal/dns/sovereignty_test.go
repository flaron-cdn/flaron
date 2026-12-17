package dns

import (
	"log/slog"
	"net"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
)

func TestSovereignty_GeoDNS_DenyCountryInheritanceAndFallbackSanitization(t *testing.T) {
	store := config.NewStore()
	// Register 3 PoPs: US (NA), CA (NA), DE (EU).
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us", PublicIp: "198.51.100.1", Country: "US", Continent: "NA"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-ca", PublicIp: "198.51.100.2", Country: "CA", Continent: "NA"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-de", PublicIp: "198.51.100.3", Country: "DE", Continent: "EU"})

	// Zone-level sovereignty policy: DENY US across the entire zone (inherited by subdomains).
	// DefaultDatacenter is intentionally set to excluded edge-us to verify sanitization!
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:              "sovereign.example.com",
		PrimaryNs:         "ns1.sovereign.example.com",
		MinTtl:            60,
		DefaultDatacenter: "edge-us",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:                 pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:            []string{"US"},
			StrictCertResidency:  true,
			FailClosedUnknownGeo: true,
		},
	})
	// Auto-edge DYNA record with excluded edge-us IP in FallbackIps.
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "sovereign.example.com", Name: "app", Type: pb.DNSRecordType_DYNA, Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			FallbackIps: []string{"198.51.100.1", "198.51.100.3"},
		}},
	})
	// Explicit per-domain UNRESTRICTED opt-out on open.sovereign.example.com.
	store.SetDomain(&pb.DomainConfig{
		Domain: "open.sovereign.example.com",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode: pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED,
		},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "sovereign.example.com", Name: "open", Type: pb.DNSRecordType_DYNA, Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{}},
	})
	// Zero-compliant domain (ALLOW country JP when no JP node exists) -> must fail closed!
	store.SetDomain(&pb.DomainConfig{
		Domain: "empty.sovereign.example.com",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Countries: []string{"JP"},
		},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "sovereign.example.com", Name: "empty", Type: pb.DNSRecordType_DYNA, Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			FallbackIps: []string{"198.51.100.1"},
		}},
	})

	geo := NewStaticGeo(map[string]*GeoResult{
		"203.0.113.10": {CountryCode: "US", Continent: "NA"},
	})
	h := NewHandler(store, geo, slog.Default())

	ask := func(qname string) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion(qname, dns.TypeA)
		w := &captureResponseWriter{
			local:  &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53},
			remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 53000},
		}
		h.ServeDNS(w, req)
		return w.msgs[0]
	}

	// 1. US visitor querying app.sovereign.example.com (inherits Zone DENY US):
	//    must steer to nearest compliant NA PoP (edge-ca = 198.51.100.2), NEVER edge-us!
	rApp := ask("app.sovereign.example.com.")
	if len(rApp.Answer) != 1 || rApp.Answer[0].(*dns.A).A.String() != "198.51.100.2" {
		t.Fatalf("expected US visitor steered to compliant NA PoP 198.51.100.2, got %v", rApp.Answer)
	}

	// 2. Same US visitor querying open.sovereign.example.com (UNRESTRICTED opt-out):
	//    allowed to hit US PoP 198.51.100.1.
	rOpen := ask("open.sovereign.example.com.")
	if len(rOpen.Answer) != 1 || rOpen.Answer[0].(*dns.A).A.String() != "198.51.100.1" {
		t.Fatalf("expected UNRESTRICTED domain to serve US PoP 198.51.100.1, got %v", rOpen.Answer)
	}

	// 3. Zero-compliant domain fails closed (0 answers, never leaks fallback US IP).
	rEmpty := ask("empty.sovereign.example.com.")
	if len(rEmpty.Answer) != 0 {
		t.Fatalf("expected zero-compliant domain to fail closed with 0 answers, got %v", rEmpty.Answer)
	}
}
