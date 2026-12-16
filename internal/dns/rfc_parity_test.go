package dns_test

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	mydns "github.com/flaron-cdn/flaron/internal/dns"
	"github.com/miekg/dns"
)

func startTestServerWithOpts(t *testing.T, store *config.Store, geo mydns.GeoLookup, opts ...mydns.HandlerOption) (string, func()) {
	t.Helper()
	handler := mydns.NewHandler(store, geo, testLogger, opts...)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()

	srv := &dns.Server{
		PacketConn: pc,
		Net:        "udp",
		Handler:    handler,
	}
	go func() { _ = srv.ActivateAndServe() }()
	time.Sleep(50 * time.Millisecond)

	return addr, func() { _ = srv.Shutdown() }
}

func queryWithECS(t *testing.T, addr, name string, qtype uint16, ip string, mask uint8) *dns.Msg {
	t.Helper()
	c := new(dns.Client)
	c.Timeout = 2 * time.Second
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	parsed := net.ParseIP(ip)
	family := uint16(1)
	if parsed.To4() == nil {
		family = 2
	} else {
		parsed = parsed.To4()
	}
	m.SetEdns0(1232, false)
	opt := m.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        family,
		SourceNetmask: mask,
		SourceScope:   0,
		Address:       parsed,
	})
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("queryWithECS %s %s: %v", name, dns.TypeToString[qtype], err)
	}
	return r
}

func TestHandler_TXT_Over255Bytes_Chunked(t *testing.T) {
	store := setupTestStore()
	dkim420 := "v=DKIM1; k=rsa; p=" + strings.Repeat("MIIBIjANBg", 40) + "AB"
	if len(dkim420) != 420 {
		t.Fatalf("expected 420-byte test DKIM value, got %d", len(dkim420))
	}
	exact255 := strings.Repeat("a", 255)
	long511 := strings.Repeat("b", 511)

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "dkim._domainkey", Type: pb.DNSRecordType_TXT, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: dkim420},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "exact255", Type: pb.DNSRecordType_TXT, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: exact255},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "long511", Type: pb.DNSRecordType_TXT, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: long511},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "dkim._domainkey.example.org", dns.TypeTXT)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("expected 1 TXT answer for 420-byte DKIM, got rcode=%s len=%d", dns.RcodeToString[r.Rcode], len(r.Answer))
	}
	txt := r.Answer[0].(*dns.TXT)
	if len(txt.Txt) != 2 || len(txt.Txt[0]) != 255 || len(txt.Txt[1]) != 165 {
		t.Fatalf("expected 2 chunks (255+165), got %d chunks: lens=%d,%d", len(txt.Txt), len(txt.Txt[0]), len(txt.Txt[1]))
	}
	if strings.Join(txt.Txt, "") != dkim420 {
		t.Fatal("reconstructed TXT value does not match original 420-byte DKIM key")
	}

	r255 := query(t, addr, "exact255.example.org", dns.TypeTXT)
	if txt255 := r255.Answer[0].(*dns.TXT); len(txt255.Txt) != 1 || txt255.Txt[0] != exact255 {
		t.Fatalf("expected 1 chunk of 255 bytes, got %d chunks", len(txt255.Txt))
	}

	// Without EDNS0 over UDP, a 511-byte TXT exceeds 512-byte classic UDP and must cleanly set TC=1.
	r511UDP := query(t, addr, "long511.example.org", dns.TypeTXT)
	if !r511UDP.Truncated {
		t.Fatalf("expected Truncated=true (TC=1) for >512B classic UDP reply, got truncated=%v ans=%d", r511UDP.Truncated, len(r511UDP.Answer))
	}

	// With EDNS0 (1232B UDP buffer), all 3 chunks (255+255+1 = 511 bytes) fit without truncation.
	c := new(dns.Client)
	c.Timeout = 2 * time.Second
	m511 := new(dns.Msg)
	m511.SetQuestion(dns.Fqdn("long511.example.org"), dns.TypeTXT)
	m511.SetEdns0(1232, false)
	r511, _, err := c.Exchange(m511, addr)
	if err != nil {
		t.Fatalf("EDNS0 query long511: %v", err)
	}
	if r511.Truncated || len(r511.Answer) != 1 {
		t.Fatalf("expected non-truncated 1 TXT answer over EDNS0, got truncated=%v ans=%d", r511.Truncated, len(r511.Answer))
	}
	if txt511 := r511.Answer[0].(*dns.TXT); len(txt511.Txt) != 3 || strings.Join(txt511.Txt, "") != long511 {
		t.Fatalf("expected 3 chunks totaling 511 bytes, got %d chunks", len(txt511.Txt))
	}
}

func TestHandler_CNAME_AnyQtypeAndInZoneChasing(t *testing.T) {
	store := setupTestStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone: "example.net", PrimaryNs: "ns1.example.net", AdminEmail: "hostmaster@example.net",
		Serial: 1, MinTtl: 300, Nameservers: []string{"ns1.example.net"},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.net", Name: "dest", Type: pb.DNSRecordType_A, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.77"},
	})
	// External CNAME (e.g., DKIM selector pointing outside our zones)
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "s1._domainkey", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "s1.dkim.external.invalid."},
	})
	// Multi-hop in-zone CNAME: alias1 -> alias2 -> app (has A 198.51.100.1)
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "alias1", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "alias2.example.org."},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "alias2", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "app.example.org."},
	})
	// Cross-zone in-authority CNAME: cross -> dest.example.net
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "cross", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "dest.example.net."},
	})
	// CNAME loop: loop1 <-> loop2
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "loop1", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "loop2.example.org."},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "loop2", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "loop1.example.org."},
	})
	// Dangling in-zone CNAME
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "dangling", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "missing.example.org."},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	// 1. External CNAME queried for TXT must return CNAME + NOERROR (no SOA)
	rExt := query(t, addr, "s1._domainkey.example.org", dns.TypeTXT)
	if rExt.Rcode != dns.RcodeSuccess || len(rExt.Answer) != 1 || len(rExt.Ns) != 0 {
		t.Fatalf("external CNAME TXT: rcode=%s ans=%d ns=%d", dns.RcodeToString[rExt.Rcode], len(rExt.Answer), len(rExt.Ns))
	}
	if cn, ok := rExt.Answer[0].(*dns.CNAME); !ok || cn.Target != "s1.dkim.external.invalid." {
		t.Fatalf("unexpected external CNAME answer: %+v", rExt.Answer[0])
	}

	// 2. Explicit QTYPE=CNAME does NOT chase even for in-zone target
	rCNAMEOnly := query(t, addr, "alias1.example.org", dns.TypeCNAME)
	if rCNAMEOnly.Rcode != dns.RcodeSuccess || len(rCNAMEOnly.Answer) != 1 {
		t.Fatalf("explicit CNAME query should not chase: rcode=%s ans=%d", dns.RcodeToString[rCNAMEOnly.Rcode], len(rCNAMEOnly.Answer))
	}

	// 3. Multi-hop in-zone CNAME chases to A record
	rChain := query(t, addr, "alias1.example.org", dns.TypeA)
	if rChain.Rcode != dns.RcodeSuccess || len(rChain.Answer) != 3 {
		t.Fatalf("expected 3 RRs (CNAME->CNAME->A), got rcode=%s ans=%+v", dns.RcodeToString[rChain.Rcode], rChain.Answer)
	}
	if a, ok := rChain.Answer[2].(*dns.A); !ok || a.A.String() != "198.51.100.1" {
		t.Fatalf("expected final chased A 198.51.100.1, got %+v", rChain.Answer[2])
	}

	// 4. Cross-zone in-authority CNAME chases to target zone A record
	rCross := query(t, addr, "cross.example.org", dns.TypeA)
	if rCross.Rcode != dns.RcodeSuccess || len(rCross.Answer) != 2 {
		t.Fatalf("expected 2 RRs for cross-zone CNAME, got rcode=%s ans=%+v", dns.RcodeToString[rCross.Rcode], rCross.Answer)
	}
	if a := rCross.Answer[1].(*dns.A); a.A.String() != "198.51.100.77" {
		t.Fatalf("expected cross-zone A 198.51.100.77, got %s", a.A.String())
	}

	// 5. In-zone CNAME to existing owner lacking TXT -> CNAME in Answer + SOA in Ns (NOERROR)
	rNoData := query(t, addr, "alias2.example.org", dns.TypeTXT)
	if rNoData.Rcode != dns.RcodeSuccess || len(rNoData.Answer) != 1 || len(rNoData.Ns) != 1 {
		t.Fatalf("expected NOERROR + 1 CNAME + 1 SOA on target NODATA, got rcode=%s ans=%d ns=%d", dns.RcodeToString[rNoData.Rcode], len(rNoData.Answer), len(rNoData.Ns))
	}

	// 6. CNAME loop terminates safely
	rLoop := query(t, addr, "loop1.example.org", dns.TypeA)
	if rLoop.Rcode != dns.RcodeSuccess || len(rLoop.Answer) != 2 {
		t.Fatalf("expected loop to stop cleanly after 2 CNAMEs, got rcode=%s ans=%d", dns.RcodeToString[rLoop.Rcode], len(rLoop.Answer))
	}

	// 7. Dangling in-zone CNAME returns NXDOMAIN + CNAME + SOA
	rDang := query(t, addr, "dangling.example.org", dns.TypeA)
	if rDang.Rcode != dns.RcodeNameError || len(rDang.Answer) != 1 || len(rDang.Ns) != 1 {
		t.Fatalf("expected NXDOMAIN + 1 CNAME + 1 SOA for dangling in-zone CNAME, got rcode=%s ans=%d ns=%d", dns.RcodeToString[rDang.Rcode], len(rDang.Answer), len(rDang.Ns))
	}
}

func TestHandler_Wildcards_ENT_DelegationPrecedence_And_0x20(t *testing.T) {
	store := setupTestStore()
	// Apex wildcard
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "*", Type: pb.DNSRecordType_A, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.99"},
	})
	// Subdomain wildcard
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "*.k8s", Type: pb.DNSRecordType_A, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.88"},
	})
	// Wildcard CNAME
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "*._domainkey", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "dkim.provider.invalid."},
	})
	// Exact owner with TXT only (blocks wildcard A)
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "txt-only", Type: pb.DNSRecordType_TXT, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "hello"},
	})
	// Deep record creating ENT "branch" (must block wildcard * for both "branch" and "other.branch")
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "leaf.branch", Type: pb.DNSRecordType_A, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.55"},
	})
	// Delegated subzone (must beat apex wildcard *)
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "del", Type: pb.DNSRecordType_NS, Ttl: 3600,
		Rdata: &pb.DNSRecord_Value{Value: "ns1.del.example.org."},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "ns1.del", Type: pb.DNSRecordType_A, Ttl: 3600,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.53"},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	// 1. Apex wildcard matches single and multi-label names with 0x20 casing preserved
	rWC := query(t, addr, "FoO.BaR.ExAmPlE.OrG", dns.TypeA)
	if rWC.Rcode != dns.RcodeSuccess || len(rWC.Answer) != 1 {
		t.Fatalf("wildcard match failed: rcode=%s ans=%d", dns.RcodeToString[rWC.Rcode], len(rWC.Answer))
	}
	aWC := rWC.Answer[0].(*dns.A)
	if aWC.A.String() != "198.51.100.99" || aWC.Hdr.Name != "FoO.BaR.ExAmPlE.OrG." {
		t.Fatalf("unexpected wildcard answer: name=%q ip=%s", aWC.Hdr.Name, aWC.A.String())
	}

	// 2. Subdomain wildcard *.k8s matches both 1-label and multi-label descendants
	rK8s := query(t, addr, "pod.svc.K8S.example.org", dns.TypeA)
	if rK8s.Rcode != dns.RcodeSuccess || len(rK8s.Answer) != 1 || rK8s.Answer[0].(*dns.A).A.String() != "198.51.100.88" {
		t.Fatalf("*.k8s wildcard failed: rcode=%s ans=%+v", dns.RcodeToString[rK8s.Rcode], rK8s.Answer)
	}

	// 3. Wildcard CNAME responds to TXT queries
	rDKIM := query(t, addr, "sel1._domainkey.example.org", dns.TypeTXT)
	if rDKIM.Rcode != dns.RcodeSuccess || len(rDKIM.Answer) != 1 {
		t.Fatalf("wildcard CNAME failed: rcode=%s ans=%d", dns.RcodeToString[rDKIM.Rcode], len(rDKIM.Answer))
	}
	if cn := rDKIM.Answer[0].(*dns.CNAME); cn.Hdr.Name != "sel1._domainkey.example.org." || cn.Target != "dkim.provider.invalid." {
		t.Fatalf("unexpected wildcard CNAME: %+v", cn)
	}

	// 4. Exact owner with TXT only -> A query returns NODATA + SOA (NOT wildcard A!)
	rExactNoData := query(t, addr, "txt-only.example.org", dns.TypeA)
	if rExactNoData.Rcode != dns.RcodeSuccess || len(rExactNoData.Answer) != 0 || len(rExactNoData.Ns) != 1 {
		t.Fatalf("exact owner NODATA failed: rcode=%s ans=%d ns=%d", dns.RcodeToString[rExactNoData.Rcode], len(rExactNoData.Answer), len(rExactNoData.Ns))
	}

	// 5. ENT "branch" -> NODATA + SOA (NOT wildcard A!)
	rENT := query(t, addr, "branch.example.org", dns.TypeA)
	if rENT.Rcode != dns.RcodeSuccess || len(rENT.Answer) != 0 || len(rENT.Ns) != 1 {
		t.Fatalf("ENT NODATA failed: rcode=%s ans=%d ns=%d", dns.RcodeToString[rENT.Rcode], len(rENT.Answer), len(rENT.Ns))
	}

	// 6. Sibling under ENT "other.branch" -> closest encloser is "branch" (no *.branch) -> NXDOMAIN + SOA (RFC 4592 §2.2.1!)
	rUnderENT := query(t, addr, "other.branch.example.org", dns.TypeA)
	if rUnderENT.Rcode != dns.RcodeNameError || len(rUnderENT.Answer) != 0 || len(rUnderENT.Ns) != 1 {
		t.Fatalf("sibling under ENT must be NXDOMAIN (not apex wildcard): rcode=%s ans=%+v ns=%d", dns.RcodeToString[rUnderENT.Rcode], rUnderENT.Answer, len(rUnderENT.Ns))
	}

	// 7. ENT "k8s" (parent of *.k8s) -> NODATA + SOA (NOT *.k8s or *)
	rK8sENT := query(t, addr, "k8s.example.org", dns.TypeA)
	if rK8sENT.Rcode != dns.RcodeSuccess || len(rK8sENT.Answer) != 0 || len(rK8sENT.Ns) != 1 {
		t.Fatalf("k8s ENT must be NODATA: rcode=%s ans=%+v ns=%d", dns.RcodeToString[rK8sENT.Rcode], rK8sENT.Answer, len(rK8sENT.Ns))
	}

	// 8. Subzone NS delegation beats apex wildcard *
	rDel := query(t, addr, "www.del.example.org", dns.TypeA)
	if rDel.Rcode != dns.RcodeSuccess || rDel.Authoritative || len(rDel.Answer) != 0 || len(rDel.Ns) != 1 || len(rDel.Extra) != 1 {
		t.Fatalf("delegation must beat wildcard: rcode=%s aa=%v ans=%d ns=%d extra=%d",
			dns.RcodeToString[rDel.Rcode], rDel.Authoritative, len(rDel.Answer), len(rDel.Ns), len(rDel.Extra))
	}
}

func TestHandler_ApexNS_AnswerAndGlue_And_NonApexSOA_NODATA(t *testing.T) {
	store := setupTestStore()
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "ns1", Type: pb.DNSRecordType_A, Ttl: 3600,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.11"},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "ns1", Type: pb.DNSRecordType_AAAA, Ttl: 3600,
		Rdata: &pb.DNSRecord_Value{Value: "2001:db8::11"},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "ns2", Type: pb.DNSRecordType_A, Ttl: 3600,
		Rdata: &pb.DNSRecord_Value{Value: "198.51.100.12"},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	rNS := query(t, addr, "example.org", dns.TypeNS)
	if rNS.Rcode != dns.RcodeSuccess || !rNS.Authoritative {
		t.Fatalf("expected authoritative NOERROR, got rcode=%s aa=%v", dns.RcodeToString[rNS.Rcode], rNS.Authoritative)
	}
	if len(rNS.Answer) != 2 || len(rNS.Ns) != 0 {
		t.Fatalf("expected 2 NS in Answer and 0 in Authority, got ans=%d ns=%d", len(rNS.Answer), len(rNS.Ns))
	}
	if len(rNS.Extra) != 3 {
		t.Fatalf("expected 3 in-bailiwick glue RRs (ns1 A/AAAA + ns2 A), got %d: %+v", len(rNS.Extra), rNS.Extra)
	}

	// Non-apex SOA query on existing owner -> NODATA + SOA in Authority
	rSOA := query(t, addr, "app.example.org", dns.TypeSOA)
	if rSOA.Rcode != dns.RcodeSuccess || len(rSOA.Answer) != 0 || len(rSOA.Ns) != 1 {
		t.Fatalf("expected non-apex SOA to be NODATA + Authority SOA, got rcode=%s ans=%d ns=%d", dns.RcodeToString[rSOA.Rcode], len(rSOA.Answer), len(rSOA.Ns))
	}
}

type syncEdgeHealth struct {
	mu      sync.RWMutex
	healthy map[string]bool
}

func (s *syncEdgeHealth) IsEdgeHealthy(ip string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.healthy[ip]
	if !ok {
		return true
	}
	return h
}

func (s *syncEdgeHealth) Set(ip string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.healthy[ip] = ok
}

func TestHandler_DYNA_SingleClosestHealthyDC_Failover_And_ECS(t *testing.T) {
	store := setupTestStore()
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "cdn", Type: pb.DNSRecordType_DYNA, Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "syd", Ips: []string{"198.51.100.1"}, Continents: []string{"OC"}, Countries: []string{"AU"}}, // IPv4 only
				{Datacenter: "fra", Ips: []string{"198.51.100.2", "2001:db8:2::2"}, Continents: []string{"EU"}, Countries: []string{"DE"}},
				{Datacenter: "ams", Ips: []string{"198.51.100.3", "2001:db8:3::3"}, Continents: []string{"EU"}, Countries: []string{"NL"}},
				{Datacenter: "yyz", Ips: []string{"198.51.100.4", "2001:db8:4::4"}, Continents: []string{"NA"}, Countries: []string{"CA"}},
			},
		}},
	})
	store.SetGeoRouting(&pb.GeoRoutingConfig{
		DefaultDatacenter: "yyz",
		Rules: []*pb.GeoRoutingRule{
			{Continent: "EU", Datacenter: "fra", Priority: 10},
			{Continent: "EU", Datacenter: "ams", Priority: 20},
		},
	})

	geo := mydns.NewStaticGeo(map[string]*mydns.GeoResult{
		"127.0.0.1":   {CountryCode: "AU", Continent: "OC"},
		"203.0.113.0": {CountryCode: "DE", Continent: "EU"},
	})
	health := &syncEdgeHealth{
		healthy: map[string]bool{
			"198.51.100.1": true,
			"198.51.100.2": true,
			"198.51.100.3": true,
			"198.51.100.4": true,
		},
	}

	addr, cleanup := startTestServerWithOpts(t, store, geo, mydns.WithEdgeHealth(health))
	defer cleanup()

	// 1. AU client gets ONLY syd's single IP (NOT all 4 worldwide DCs!)
	rAU := query(t, addr, "cdn.example.org", dns.TypeA)
	if rAU.Rcode != dns.RcodeSuccess || len(rAU.Answer) != 1 {
		t.Fatalf("expected exactly 1 A answer for closest DC syd, got rcode=%s ans=%+v", dns.RcodeToString[rAU.Rcode], rAU.Answer)
	}
	if rAU.Answer[0].(*dns.A).A.String() != "198.51.100.1" {
		t.Fatalf("expected syd 198.51.100.1, got %s", rAU.Answer[0].(*dns.A).A.String())
	}

	// 2. AU client queries AAAA; syd is IPv4-only -> falls over to default DC yyz's IPv6 ONLY
	rAUv6 := query(t, addr, "cdn.example.org", dns.TypeAAAA)
	if rAUv6.Rcode != dns.RcodeSuccess || len(rAUv6.Answer) != 1 {
		t.Fatalf("expected 1 failover AAAA answer, got rcode=%s ans=%+v", dns.RcodeToString[rAUv6.Rcode], rAUv6.Answer)
	}
	if rAUv6.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8:4::4" {
		t.Fatalf("expected yyz failover AAAA 2001:db8:4::4, got %s", rAUv6.Answer[0].(*dns.AAAA).AAAA.String())
	}

	// 3. ECS from DE (203.0.113.0/24) overrides 127.0.0.1 (AU) -> returns ONLY fra + echoes ECS scope 24
	rECS := queryWithECS(t, addr, "cdn.example.org", dns.TypeA, "203.0.113.0", 24)
	if len(rECS.Answer) != 1 || rECS.Answer[0].(*dns.A).A.String() != "198.51.100.2" {
		t.Fatalf("expected ECS DE -> fra (198.51.100.2) only, got %+v", rECS.Answer)
	}
	opt := rECS.IsEdns0()
	if opt == nil {
		t.Fatal("expected OPT RR with echoed ECS in reply")
	}
	var gotECS *dns.EDNS0_SUBNET
	for _, o := range opt.Option {
		if sub, ok := o.(*dns.EDNS0_SUBNET); ok {
			gotECS = sub
		}
	}
	if gotECS == nil || gotECS.SourceScope != 24 || gotECS.SourceNetmask != 24 {
		t.Fatalf("expected echoed ECS scope=24 mask=24, got %+v", gotECS)
	}

	// 4. Primary EU DC (fra) goes unhealthy -> ECS DE fails over cleanly to 2nd EU DC (ams) ONLY
	health.Set("198.51.100.2", false)
	rFailover := queryWithECS(t, addr, "cdn.example.org", dns.TypeA, "203.0.113.0", 24)
	if len(rFailover.Answer) != 1 || rFailover.Answer[0].(*dns.A).A.String() != "198.51.100.3" {
		t.Fatalf("expected unhealthy fra failover to ams (198.51.100.3) only, got %+v", rFailover.Answer)
	}

	// 5. ECS /0 disables geo-targeting -> routes to DefaultDatacenter (yyz) with scope=0
	rECS0 := queryWithECS(t, addr, "cdn.example.org", dns.TypeA, "0.0.0.0", 0)
	if len(rECS0.Answer) != 1 || rECS0.Answer[0].(*dns.A).A.String() != "198.51.100.4" {
		t.Fatalf("expected ECS /0 -> default DC yyz (198.51.100.4), got %+v", rECS0.Answer)
	}
	var gotECS0 *dns.EDNS0_SUBNET
	if opt0 := rECS0.IsEdns0(); opt0 != nil {
		for _, o := range opt0.Option {
			if sub, ok := o.(*dns.EDNS0_SUBNET); ok {
				gotECS0 = sub
			}
		}
	}
	if gotECS0 == nil || gotECS0.SourceScope != 0 {
		t.Fatalf("expected ECS /0 reply with scope=0, got %+v", gotECS0)
	}
}
