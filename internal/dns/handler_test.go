package dns_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	mydns "github.com/flaron-cdn/flaron/internal/dns"
	"github.com/miekg/dns"
)

var testLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

func setupTestStore() *config.Store {
	s := config.NewStore()

	s.SetDNSZone(&pb.ZoneConfig{
		Zone:       "example.org",
		PrimaryNs:  "ns1.example.org",
		AdminEmail: "admin@example.org",
		Serial:     2026040301,
		Refresh:    3600,
		Retry:      600,
		Expire:     604800,
		MinTtl:     300,
		Nameservers: []string{
			"ns1.example.org",
			"ns2.example.org",
		},
	})

	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "app", Type: pb.DNSRecordType_A,
		Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "198.51.100.1"},
	})
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "app", Type: pb.DNSRecordType_AAAA,
		Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "2001:db8:1::1"},
	})
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_MX,
		Ttl: 3600, Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 10, Exchange: "mail.example.org"}},
	})
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "www", Type: pb.DNSRecordType_CNAME,
		Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "example.org"},
	})
	s.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_TXT,
		Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "v=spf1 include:_spf.google.com ~all"},
	})

	return s
}

// --- Handler Unit Tests (using dns.Client against an in-process server) ---

func startTestServer(t *testing.T, store *config.Store, geo mydns.GeoLookup) (string, func()) {
	t.Helper()
	handler := mydns.NewHandler(store, geo, testLogger)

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

	// Wait for server to be ready
	time.Sleep(50 * time.Millisecond)

	return addr, func() { _ = srv.Shutdown() }
}

func query(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	c := new(dns.Client)
	c.Timeout = 2 * time.Second
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("query %s %s: %v", name, dns.TypeToString[qtype], err)
	}
	return r
}

func TestHandler_A_Record(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "app.example.org", dns.TypeA)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if !r.Authoritative {
		t.Fatal("expected authoritative response")
	}
	if len(r.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(r.Answer))
	}
	a, ok := r.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("expected A record, got %T", r.Answer[0])
	}
	if a.A.String() != "198.51.100.1" {
		t.Fatalf("expected 198.51.100.1, got %s", a.A.String())
	}
}

func TestHandler_AAAA_Record(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "app.example.org", dns.TypeAAAA)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(r.Answer))
	}
	aaaa, ok := r.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("expected AAAA record, got %T", r.Answer[0])
	}
	if aaaa.AAAA.String() != "2001:db8:1::1" {
		t.Fatalf("expected 2001:db8:1::1, got %s", aaaa.AAAA.String())
	}
}

func TestHandler_CNAME_Record(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "www.example.org", dns.TypeCNAME)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(r.Answer))
	}
	cname, ok := r.Answer[0].(*dns.CNAME)
	if !ok {
		t.Fatalf("expected CNAME record, got %T", r.Answer[0])
	}
	if cname.Target != "example.org." {
		t.Fatalf("expected example.org., got %s", cname.Target)
	}
}

func TestHandler_MX_Record(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "example.org", dns.TypeMX)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(r.Answer))
	}
	mx, ok := r.Answer[0].(*dns.MX)
	if !ok {
		t.Fatalf("expected MX record, got %T", r.Answer[0])
	}
	if mx.Preference != 10 {
		t.Fatalf("expected priority 10, got %d", mx.Preference)
	}
	if mx.Mx != "mail.example.org." {
		t.Fatalf("expected mail.example.org., got %s", mx.Mx)
	}
}

func TestHandler_TXT_Record(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "example.org", dns.TypeTXT)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(r.Answer))
	}
	txt, ok := r.Answer[0].(*dns.TXT)
	if !ok {
		t.Fatalf("expected TXT record, got %T", r.Answer[0])
	}
	if len(txt.Txt) != 1 || txt.Txt[0] != "v=spf1 include:_spf.google.com ~all" {
		t.Fatalf("unexpected TXT: %v", txt.Txt)
	}
}

func TestHandler_SOA_Record(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "example.org", dns.TypeSOA)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(r.Answer))
	}
	soa, ok := r.Answer[0].(*dns.SOA)
	if !ok {
		t.Fatalf("expected SOA record, got %T", r.Answer[0])
	}
	if soa.Serial != 2026040301 {
		t.Fatalf("expected serial 2026040301, got %d", soa.Serial)
	}
	if soa.Ns != "ns1.example.org." {
		t.Fatalf("expected ns1.example.org., got %s", soa.Ns)
	}
}

func TestHandler_NS_Record(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "example.org", dns.TypeNS)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if !r.Authoritative {
		t.Fatal("expected Authoritative=true for apex NS query")
	}
	if len(r.Answer) != 2 {
		t.Fatalf("expected 2 NS records in answer, got %d", len(r.Answer))
	}
}

func TestHandler_Unconfigured_Zone_Returns_REFUSED(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "example.com", dns.TypeA)

	if r.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED, got %s", dns.RcodeToString[r.Rcode])
	}
}

func TestHandler_Nonexistent_Record_Returns_NXDOMAIN_WithSOA(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "nonexistent.example.org", dns.TypeA)

	if r.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) != 0 {
		t.Fatalf("expected 0 answers for nonexistent name, got %d", len(r.Answer))
	}
	if len(r.Ns) != 1 {
		t.Fatalf("expected 1 SOA in authority for NXDOMAIN, got %d", len(r.Ns))
	}
	if _, ok := r.Ns[0].(*dns.SOA); !ok {
		t.Fatalf("expected *dns.SOA in authority, got %T", r.Ns[0])
	}
}

func TestHandler_ACME_Challenge_TXT(t *testing.T) {
	store := setupTestStore()

	// Simulate ACME challenge TXT record added via Raft
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org",
		Name: "_acme-challenge",
		Type: pb.DNSRecordType_TXT,
		Ttl:  60,
		Rdata: &pb.DNSRecord_Value{
			Value: "dGVzdC1jaGFsbGVuZ2UtdG9rZW4",
		},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "_acme-challenge.example.org", dns.TypeTXT)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(r.Answer))
	}
	txt, ok := r.Answer[0].(*dns.TXT)
	if !ok {
		t.Fatalf("expected TXT record, got %T", r.Answer[0])
	}
	if txt.Txt[0] != "dGVzdC1jaGFsbGVuZ2UtdG9rZW4" {
		t.Fatalf("expected challenge token, got %s", txt.Txt[0])
	}
}

func TestHandler_ACME_Challenge_Not_Present(t *testing.T) {
	store := setupTestStore()
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	// No ACME challenge set — should return NXDOMAIN with SOA in authority
	r := query(t, addr, "_acme-challenge.example.org", dns.TypeTXT)

	if r.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) != 0 {
		t.Fatalf("expected 0 answers (no challenge set), got %d", len(r.Answer))
	}
	if len(r.Ns) != 1 {
		t.Fatalf("expected 1 SOA in authority, got %d", len(r.Ns))
	}
}

func TestHandler_GeoDNS_AustralianIP_Gets_SydneyFirst(t *testing.T) {
	store := setupTestStore()

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_DYNA,
		Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "syd", Ips: []string{"198.51.100.1"}, Continents: []string{"OC"}, Countries: []string{"AU", "NZ"}},
				{Datacenter: "ams", Ips: []string{"198.51.100.4"}, Continents: []string{"EU"}},
				{Datacenter: "yyz", Ips: []string{"198.51.100.5"}, Continents: []string{"NA"}},
			},
			FallbackIps: []string{"198.51.100.1", "198.51.100.4", "198.51.100.5"},
		}},
	})

	geo := mydns.NewStaticGeo(map[string]*mydns.GeoResult{
		"203.0.113.1": {CountryCode: "AU", Continent: "OC", CityName: "Sydney"},
	})

	handler := mydns.NewHandler(store, geo, testLogger)

	// Create a UDP server and send query from "Australian" IP
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srvAddr := pc.LocalAddr().String()
	srv := &dns.Server{PacketConn: pc, Net: "udp", Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	time.Sleep(50 * time.Millisecond)

	// The DNS client sends from 127.0.0.1 — we need the geo mock to handle that.
	// Override geo to map 127.0.0.1 as Australian for this test.
	geo2 := mydns.NewStaticGeo(map[string]*mydns.GeoResult{
		"127.0.0.1": {CountryCode: "AU", Continent: "OC", CityName: "Sydney"},
	})
	handler2 := mydns.NewHandler(store, geo2, testLogger)
	_ = srv.Shutdown()

	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srvAddr = pc2.LocalAddr().String()
	srv2 := &dns.Server{PacketConn: pc2, Net: "udp", Handler: handler2}
	go func() { _ = srv2.ActivateAndServe() }()
	defer func() { _ = srv2.Shutdown() }()
	time.Sleep(50 * time.Millisecond)

	r := query(t, srvAddr, "example.org", dns.TypeA)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) == 0 {
		t.Fatal("expected at least 1 A record")
	}
	// First answer should be Sydney's IP
	a, ok := r.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("expected A record, got %T", r.Answer[0])
	}
	if a.A.String() != "198.51.100.1" {
		t.Fatalf("expected Sydney IP 198.51.100.1 first, got %s", a.A.String())
	}
}

func TestHandler_GeoDNS_EuropeanIP_Gets_AmsFirst(t *testing.T) {
	store := setupTestStore()

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_DYNA,
		Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "syd", Ips: []string{"198.51.100.1"}, Continents: []string{"OC"}},
				{Datacenter: "ams", Ips: []string{"198.51.100.4"}, Continents: []string{"EU"}},
				{Datacenter: "yyz", Ips: []string{"198.51.100.5"}, Continents: []string{"NA"}},
			},
			FallbackIps: []string{"198.51.100.1", "198.51.100.4", "198.51.100.5"},
		}},
	})

	geo := mydns.NewStaticGeo(map[string]*mydns.GeoResult{
		"127.0.0.1": {CountryCode: "NL", Continent: "EU", CityName: "Amsterdam"},
	})

	handler := mydns.NewHandler(store, geo, testLogger)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srvAddr := pc.LocalAddr().String()
	srv := &dns.Server{PacketConn: pc, Net: "udp", Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	time.Sleep(50 * time.Millisecond)

	r := query(t, srvAddr, "example.org", dns.TypeA)

	if len(r.Answer) == 0 {
		t.Fatal("expected at least 1 A record")
	}
	a := r.Answer[0].(*dns.A)
	if a.A.String() != "198.51.100.4" {
		t.Fatalf("expected Amsterdam IP 198.51.100.4 first, got %s", a.A.String())
	}
}

func TestHandler_GeoDNS_NoGeoIP_Returns_Fallback(t *testing.T) {
	store := setupTestStore()

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_DYNA,
		Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "syd", Ips: []string{"198.51.100.1"}, Continents: []string{"OC"}},
			},
			FallbackIps: []string{"1.2.3.4", "5.6.7.8"},
		}},
	})

	// No geo lookup — should return fallback IPs
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "example.org", dns.TypeA)

	if len(r.Answer) != 2 {
		t.Fatalf("expected 2 fallback A records, got %d", len(r.Answer))
	}
	a1 := r.Answer[0].(*dns.A)
	if a1.A.String() != "1.2.3.4" {
		t.Fatalf("expected fallback 1.2.3.4, got %s", a1.A.String())
	}
}

func TestHandler_SubdomainInZone(t *testing.T) {
	store := setupTestStore()

	// Add a deep subdomain
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "api.internal", Type: pb.DNSRecordType_A,
		Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "10.0.0.1"},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "api.internal.example.org", dns.TypeA)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(r.Answer))
	}
	a := r.Answer[0].(*dns.A)
	if a.A.String() != "10.0.0.1" {
		t.Fatalf("expected 10.0.0.1, got %s", a.A.String())
	}
}

// --- Integration: DNS Server with real UDP queries ---

func TestServer_StartAndQuery(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	store := setupTestStore()
	handler := mydns.NewHandler(store, nil, testLogger)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srvAddr := pc.LocalAddr().String()

	srv := &dns.Server{PacketConn: pc, Net: "udp", Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	time.Sleep(50 * time.Millisecond)

	// Multiple queries in sequence
	tests := []struct {
		name  string
		qname string
		qtype uint16
		rcode int
		count int
	}{
		{"A record", "app.example.org", dns.TypeA, dns.RcodeSuccess, 1},
		{"AAAA record", "app.example.org", dns.TypeAAAA, dns.RcodeSuccess, 1},
		{"MX record", "example.org", dns.TypeMX, dns.RcodeSuccess, 1},
		{"CNAME record", "www.example.org", dns.TypeCNAME, dns.RcodeSuccess, 1},
		{"TXT record", "example.org", dns.TypeTXT, dns.RcodeSuccess, 1},
		{"SOA record", "example.org", dns.TypeSOA, dns.RcodeSuccess, 1},
		{"unconfigured zone", "example.com", dns.TypeA, dns.RcodeRefused, 0},
		{"nonexistent name", "nope.example.org", dns.TypeA, dns.RcodeNameError, 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := query(t, srvAddr, tc.qname, tc.qtype)
			if r.Rcode != tc.rcode {
				t.Fatalf("expected rcode %s, got %s", dns.RcodeToString[tc.rcode], dns.RcodeToString[r.Rcode])
			}
			if len(r.Answer) != tc.count && tc.rcode == dns.RcodeSuccess {
				t.Fatalf("expected %d answers, got %d", tc.count, len(r.Answer))
			}
		})
	}
}

func TestServer_GracefulShutdown(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	store := setupTestStore()
	handler := mydns.NewHandler(store, nil, testLogger)
	server := mydns.NewServer("127.0.0.1:0", handler, testLogger)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Start(ctx)
	}()

	// Give it time to start
	time.Sleep(200 * time.Millisecond)

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown timed out")
	}
}

type staticEdgeHealth struct {
	healthy map[string]bool
}

func (s *staticEdgeHealth) IsEdgeHealthy(ip string) bool {
	h, ok := s.healthy[ip]
	if !ok {
		return true
	}
	return h
}

func TestHandler_DYNA_FiltersUnhealthyEdges(t *testing.T) {
	store := setupTestStore()

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_DYNA,
		Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "syd", Ips: []string{"198.51.100.1"}, Continents: []string{"OC"}, Countries: []string{"AU"}},
				{Datacenter: "ams", Ips: []string{"198.51.100.4"}, Continents: []string{"EU"}},
				{Datacenter: "yyz", Ips: []string{"198.51.100.5"}, Continents: []string{"NA"}},
			},
			FallbackIps: []string{"198.51.100.1", "198.51.100.4", "198.51.100.5"},
		}},
	})

	health := &staticEdgeHealth{
		healthy: map[string]bool{
			"198.51.100.4": false,
		},
	}

	handler := mydns.NewHandler(store, nil, testLogger, mydns.WithEdgeHealth(health))
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srvAddr := pc.LocalAddr().String()
	srv := &dns.Server{PacketConn: pc, Net: "udp", Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	time.Sleep(50 * time.Millisecond)

	r := query(t, srvAddr, "example.org", dns.TypeA)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}

	// Should have 2 A records (ams filtered out as unhealthy)
	for _, rr := range r.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		if a.A.String() == "198.51.100.4" {
			t.Fatal("unhealthy edge IP 198.51.100.4 should be filtered from DNS response")
		}
	}

	aCount := 0
	for _, rr := range r.Answer {
		if _, ok := rr.(*dns.A); ok {
			aCount++
		}
	}
	if aCount != 2 {
		t.Errorf("expected 2 A records (1 filtered), got %d", aCount)
	}
}

func TestHandler_DYNA_AllUnhealthy_ReturnsFallback(t *testing.T) {
	store := setupTestStore()

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_DYNA,
		Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "syd", Ips: []string{"198.51.100.1"}, Continents: []string{"OC"}},
				{Datacenter: "ams", Ips: []string{"198.51.100.4"}, Continents: []string{"EU"}},
			},
			FallbackIps: []string{"198.51.100.1", "198.51.100.4"},
		}},
	})

	// All edges unhealthy — must still return all IPs rather than empty
	health := &staticEdgeHealth{
		healthy: map[string]bool{
			"198.51.100.1": false,
			"198.51.100.4": false,
		},
	}

	handler := mydns.NewHandler(store, nil, testLogger, mydns.WithEdgeHealth(health))
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srvAddr := pc.LocalAddr().String()
	srv := &dns.Server{PacketConn: pc, Net: "udp", Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	time.Sleep(50 * time.Millisecond)

	r := query(t, srvAddr, "example.org", dns.TypeA)

	// All unhealthy = return all (better than empty)
	aCount := 0
	for _, rr := range r.Answer {
		if _, ok := rr.(*dns.A); ok {
			aCount++
		}
	}
	if aCount != 2 {
		t.Errorf("when all edges unhealthy, should still return all IPs, got %d", aCount)
	}
}

// TestHandler_DYNA_DatacenterOnly_ReturnsEdgeIPs tests that DYNA records
// created by configimport (Datacenter+Ips only, no Countries/Continents/FallbackIps)
// still return A/AAAA answers. This is the exact shape produced by
// configimport.dynaRecord() for proxied zones.
func TestHandler_DYNA_DatacenterOnly_ReturnsEdgeIPs(t *testing.T) {
	store := setupTestStore()

	// This is exactly what configimport.dynaRecord() produces:
	// GeoTargets with only Datacenter and Ips, no Countries/Continents.
	// DYNARecord with no FallbackIps.
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "app", Type: pb.DNSRecordType_DYNA,
		Ttl: 300,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "sydney", Ips: []string{"198.51.100.1", "2001:db8:10::1"}},
				{Datacenter: "toronto", Ips: []string{"198.51.100.2", "2001:db8:10::2"}},
				{Datacenter: "amsterdam", Ips: []string{"198.51.100.3", "2001:db8:10::3"}},
			},
		}},
	})

	// No GeoIP database — should still return IPs
	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	t.Run("A_query_returns_edge_IPs", func(t *testing.T) {
		r := query(t, addr, "app.example.org", dns.TypeA)

		if r.Rcode != dns.RcodeSuccess {
			t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
		}
		if len(r.Answer) == 0 {
			t.Fatal("expected at least 1 A record, got 0")
		}

		// Should have 3 A records (one per datacenter's v4)
		aCount := 0
		for _, rr := range r.Answer {
			if _, ok := rr.(*dns.A); ok {
				aCount++
			}
		}
		if aCount != 3 {
			t.Errorf("expected 3 A records, got %d", aCount)
		}
	})

	t.Run("AAAA_query_returns_edge_IPs", func(t *testing.T) {
		r := query(t, addr, "app.example.org", dns.TypeAAAA)

		if r.Rcode != dns.RcodeSuccess {
			t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
		}
		if len(r.Answer) == 0 {
			t.Fatal("expected at least 1 AAAA record, got 0")
		}

		aaaaCount := 0
		for _, rr := range r.Answer {
			if _, ok := rr.(*dns.AAAA); ok {
				aaaaCount++
			}
		}
		if aaaaCount != 3 {
			t.Errorf("expected 3 AAAA records, got %d", aaaaCount)
		}
	})
}

func TestHandler_DYNA_DatacenterOnly_WithGeo_StillReturnsIPs(t *testing.T) {
	store := setupTestStore()

	// Same shape as configimport produces — no Countries/Continents
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_DYNA,
		Ttl: 300,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "sydney", Ips: []string{"198.51.100.1", "2001:db8:10::1"}},
				{Datacenter: "toronto", Ips: []string{"198.51.100.2", "2001:db8:10::2"}},
				{Datacenter: "amsterdam", Ips: []string{"198.51.100.3", "2001:db8:10::3"}},
			},
		}},
	})

	// GeoIP is available but targets have no Countries/Continents to match.
	// Should still return all target IPs as fallback.
	geo := mydns.NewStaticGeo(map[string]*mydns.GeoResult{
		"127.0.0.1": {CountryCode: "AU", Continent: "OC", CityName: "Brisbane"},
	})

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	handler := mydns.NewHandler(store, geo, testLogger)
	srvAddr := pc.LocalAddr().String()
	srv := &dns.Server{PacketConn: pc, Net: "udp", Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	time.Sleep(50 * time.Millisecond)

	r := query(t, srvAddr, "example.org", dns.TypeA)

	if len(r.Answer) == 0 {
		t.Fatal("expected at least 1 A record, got 0")
	}

	aCount := 0
	for _, rr := range r.Answer {
		if _, ok := rr.(*dns.A); ok {
			aCount++
		}
	}
	if aCount != 3 {
		t.Errorf("expected 3 A records (all edge IPs), got %d", aCount)
	}
}

func TestHandler_DYNA_AllowedEdges_FiltersTargets(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.org",
		PrimaryNs: "ns1.example.org",
		MinTtl:    300,
	})

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "pix", Type: pb.DNSRecordType_DYNA,
		Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "edge-sy2", Ips: []string{"198.51.100.10"}},
				{Datacenter: "edge-sgp", Ips: []string{"198.51.100.11"}},
				{Datacenter: "edge-ams", Ips: []string{"198.51.100.4"}},
				{Datacenter: "edge-nyc", Ips: []string{"198.51.100.5"}},
				{Datacenter: "edge-sfo", Ips: []string{"198.51.100.12"}},
			},
		}},
	})

	store.SetDomain(&pb.DomainConfig{
		Domain:       "pix.example.org",
		AllowedEdges: []string{"edge-sy2", "edge-sgp"},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "pix.example.org", dns.TypeA)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}

	aCount := 0
	var ips []string
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			aCount++
			ips = append(ips, a.A.String())
		}
	}
	if aCount != 2 {
		t.Fatalf("expected 2 A records (only allowed edges), got %d: %v", aCount, ips)
	}

	allowed := map[string]bool{"198.51.100.10": true, "198.51.100.11": true}
	for _, ip := range ips {
		if !allowed[ip] {
			t.Errorf("unexpected IP %s in response — should only contain allowed edge IPs", ip)
		}
	}
}

func TestHandler_DYNA_EmptyAllowedEdges_ReturnsAll(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.org",
		PrimaryNs: "ns1.example.org",
		MinTtl:    300,
	})

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "pix", Type: pb.DNSRecordType_DYNA,
		Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "edge-sy2", Ips: []string{"198.51.100.10"}},
				{Datacenter: "edge-sgp", Ips: []string{"198.51.100.11"}},
				{Datacenter: "edge-ams", Ips: []string{"198.51.100.4"}},
			},
		}},
	})

	store.SetDomain(&pb.DomainConfig{
		Domain: "pix.example.org",
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "pix.example.org", dns.TypeA)

	aCount := 0
	for _, rr := range r.Answer {
		if _, ok := rr.(*dns.A); ok {
			aCount++
		}
	}
	if aCount != 3 {
		t.Fatalf("expected 3 A records (all edges, no filter), got %d", aCount)
	}
}

func TestHandler_DYNA_UsesEdgeNodesWhenAvailable(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.org",
		PrimaryNs: "ns1.example.org",
		MinTtl:    300,
	})

	// DYNA record exists but with no static targets
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_DYNA,
		Ttl:   60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{}},
	})

	// EdgeNodes registered in the store
	store.SetEdgeNode(&pb.EdgeNode{
		Id: "edge-sy2", Location: "sydney",
		PublicIp: "198.51.100.10", PublicIpv6: "2001:db8:10::10",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id: "edge-sgp", Location: "singapore",
		PublicIp: "198.51.100.11",
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "example.org", dns.TypeA)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[r.Rcode])
	}

	aCount := 0
	var ips []string
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			aCount++
			ips = append(ips, a.A.String())
		}
	}
	if aCount != 2 {
		t.Fatalf("expected 2 A records from EdgeNodes, got %d: %v", aCount, ips)
	}
}

func TestHandler_DYNA_EdgeNodes_WithAllowedEdges(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.org",
		PrimaryNs: "ns1.example.org",
		MinTtl:    300,
	})

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "pix", Type: pb.DNSRecordType_DYNA,
		Ttl:   60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{}},
	})

	store.SetEdgeNode(&pb.EdgeNode{
		Id: "edge-sy2", PublicIp: "198.51.100.10",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id: "edge-sgp", PublicIp: "198.51.100.11",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id: "edge-nyc", PublicIp: "198.51.100.5",
	})

	store.SetDomain(&pb.DomainConfig{
		Domain:       "pix.example.org",
		AllowedEdges: []string{"edge-sy2", "edge-sgp"},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "pix.example.org", dns.TypeA)

	aCount := 0
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			aCount++
			if a.A.String() == "198.51.100.5" {
				t.Error("edge-nyc should be filtered by allowed_edges")
			}
		}
	}
	if aCount != 2 {
		t.Fatalf("expected 2 A records (allowed edges only), got %d", aCount)
	}
}

func TestHandler_DYNA_AllowedEdges_FailClosedWhenNoneMatch(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.org",
		PrimaryNs: "ns1.example.org",
		MinTtl:    300,
	})

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "pix", Type: pb.DNSRecordType_DYNA,
		Ttl: 60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: []*pb.GeoTarget{
				{Datacenter: "edge-sy2", Ips: []string{"198.51.100.10"}},
				{Datacenter: "edge-sgp", Ips: []string{"198.51.100.11"}},
			},
		}},
	})

	// allowed_edges references edges that don't exist in targets — must fail closed (MED-10).
	store.SetDomain(&pb.DomainConfig{
		Domain:       "pix.example.org",
		AllowedEdges: []string{"edge-nonexistent"},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "pix.example.org", dns.TypeA)

	aCount := 0
	for _, rr := range r.Answer {
		if _, ok := rr.(*dns.A); ok {
			aCount++
		}
	}
	if aCount != 0 {
		t.Fatalf("expected 0 A records (fail-closed when allowed_edges matches no targets), got %d", aCount)
	}
}

func TestHandler_DYNA_EdgeNodeRemoval_StopsRouting(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.org",
		PrimaryNs: "ns1.example.org",
		MinTtl:    300,
	})

	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_DYNA,
		Ttl:   60,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{}},
	})

	store.SetEdgeNode(&pb.EdgeNode{
		Id: "edge-sy2", PublicIp: "198.51.100.10",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id: "edge-sgp", PublicIp: "198.51.100.11",
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	r := query(t, addr, "example.org", dns.TypeA)
	aCount := 0
	for _, rr := range r.Answer {
		if _, ok := rr.(*dns.A); ok {
			aCount++
		}
	}
	if aCount != 2 {
		t.Fatalf("before removal: expected 2 A records, got %d", aCount)
	}

	// Simulate node departure — remove edge node from store
	store.DeleteEdgeNode("edge-sgp")

	r = query(t, addr, "example.org", dns.TypeA)
	aCount = 0
	var ips []string
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			aCount++
			ips = append(ips, a.A.String())
		}
	}
	if aCount != 1 {
		t.Fatalf("after removal: expected 1 A record, got %d: %v", aCount, ips)
	}
	if ips[0] != "198.51.100.10" {
		t.Errorf("expected edge-sy2 IP, got %s", ips[0])
	}
}

func TestHandler_MultipleMXAndTXTRecords(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.org",
		PrimaryNs: "ns1.example.org",
		MinTtl:    300,
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 3600,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 10, Exchange: "mx1.example.org."}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 3600,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 20, Exchange: "mx2.example.org."}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 3600,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 50, Exchange: "mx3.example.org."}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_TXT, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "v=spf1 include:mail.example.org ~all"},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.org", Name: "@", Type: pb.DNSRecordType_TXT, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "site-verify=abc123"},
	})

	addr, cleanup := startTestServer(t, store, nil)
	defer cleanup()

	rMX := query(t, addr, "example.org", dns.TypeMX)
	if rMX.Rcode != dns.RcodeSuccess {
		t.Fatalf("MX rcode = %s, want NOERROR", dns.RcodeToString[rMX.Rcode])
	}
	if len(rMX.Answer) != 3 {
		t.Fatalf("expected 3 MX records, got %d: %v", len(rMX.Answer), rMX.Answer)
	}
	seenMX := map[string]uint16{}
	for _, rr := range rMX.Answer {
		mx, ok := rr.(*dns.MX)
		if !ok {
			t.Fatalf("expected *dns.MX, got %T", rr)
		}
		seenMX[mx.Mx] = mx.Preference
	}
	for host, pref := range map[string]uint16{"mx1.example.org.": 10, "mx2.example.org.": 20, "mx3.example.org.": 50} {
		if seenMX[host] != pref {
			t.Errorf("MX %s priority = %d, want %d", host, seenMX[host], pref)
		}
	}

	rTXT := query(t, addr, "example.org", dns.TypeTXT)
	if rTXT.Rcode != dns.RcodeSuccess {
		t.Fatalf("TXT rcode = %s, want NOERROR", dns.RcodeToString[rTXT.Rcode])
	}
	if len(rTXT.Answer) != 2 {
		t.Fatalf("expected 2 TXT records, got %d: %v", len(rTXT.Answer), rTXT.Answer)
	}
}
