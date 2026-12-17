package dns

import (
	"log/slog"
	"net"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	mdns "github.com/miekg/dns"
)

type stubGeoLookup struct {
	res *GeoResult
}

func (s *stubGeoLookup) Lookup(net.IP) *GeoResult {
	return s.res
}

type granCaptureRW struct {
	msg        *mdns.Msg
	remoteAddr net.Addr
}

func (w *granCaptureRW) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53}
}
func (w *granCaptureRW) RemoteAddr() net.Addr        { return w.remoteAddr }
func (w *granCaptureRW) WriteMsg(m *mdns.Msg) error  { w.msg = m.Copy(); return nil }
func (w *granCaptureRW) Write(b []byte) (int, error) { return len(b), nil }
func (w *granCaptureRW) Close() error                { return nil }
func (w *granCaptureRW) TsigStatus() error           { return nil }
func (w *granCaptureRW) TsigTimersOnly(bool)         {}
func (w *granCaptureRW) Hijack()                     {}

func TestDNS_ZoneDefaultTTLAndGeoRoutingOverride(t *testing.T) {
	store := config.NewStore()
	store.SetGlobalSettings(&pb.GlobalSettings{
		DefaultTtl: 600,
	})
	store.SetGeoRouting(&pb.GeoRoutingConfig{
		DefaultDatacenter: "edge-us",
		Rules: []*pb.GeoRoutingRule{
			{Continent: "EU", Datacenter: "edge-eu", Priority: 10},
		},
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id:        "edge-us",
		Location:  "us-east",
		Continent: "NA",
		Country:   "US",
		PublicIp:  "198.51.100.10",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id:        "edge-eu",
		Location:  "eu-west",
		Continent: "EU",
		Country:   "DE",
		PublicIp:  "198.51.100.20",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id:        "edge-ap",
		Location:  "ap-south",
		Continent: "AS",
		Country:   "SG",
		PublicIp:  "198.51.100.30",
	})

	// Zone 1 overrides DefaultTtl, DefaultDatacenter, and GeoRoutingOverride (sending EU clients to edge-ap).
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:              "override.example.com",
		DefaultTtl:        120,
		DefaultDatacenter: "edge-ap",
		GeoRoutingOverride: &pb.GeoRoutingConfig{
			DefaultDatacenter: "edge-ap",
			Rules: []*pb.GeoRoutingRule{
				{Continent: "EU", Datacenter: "edge-ap", Priority: 10},
			},
		},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "override.example.com",
		Name:  "app",
		Type:  pb.DNSRecordType_DYNA,
		Ttl:   0, // inherits ZoneConfig.DefaultTtl = 120
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "override.example.com",
		Name:  "explicit",
		Type:  pb.DNSRecordType_A,
		Ttl:   45, // explicit record TTL overrides zone default
		Rdata: &pb.DNSRecord_Value{Value: "203.0.113.5"},
	})

	// Zone 2 has no overrides — inherits GlobalSettings and cluster GeoRouting.
	store.SetDNSZone(&pb.ZoneConfig{
		Zone: "inherit.example.com",
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone:  "inherit.example.com",
		Name:  "app",
		Type:  pb.DNSRecordType_DYNA,
		Ttl:   0, // inherits GlobalSettings.DefaultTtl = 600
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{}},
	})

	geo := &stubGeoLookup{res: &GeoResult{CountryCode: "DE", Continent: "EU"}}
	h := NewHandler(store, geo, slog.Default())

	query := func(qname string, qtype uint16) *mdns.Msg {
		req := new(mdns.Msg)
		req.SetQuestion(qname, qtype)
		rw := &granCaptureRW{remoteAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.99"), Port: 54321}}
		h.ServeDNS(rw, req)
		if rw.msg == nil {
			t.Fatalf("no DNS response for %s", qname)
		}
		return rw.msg
	}

	// override.example.com DYNA routes EU client to edge-ap (198.51.100.30) with zone TTL 120.
	resp1 := query("app.override.example.com.", mdns.TypeA)
	if len(resp1.Answer) != 1 {
		t.Fatalf("expected 1 answer for app.override.example.com, got %d", len(resp1.Answer))
	}
	a1 := resp1.Answer[0].(*mdns.A)
	if a1.A.String() != "198.51.100.30" {
		t.Errorf("override zone IP = %s, want 198.51.100.30 (edge-ap)", a1.A.String())
	}
	if a1.Hdr.Ttl != 120 {
		t.Errorf("override zone TTL = %d, want 120", a1.Hdr.Ttl)
	}

	// explicit.override.example.com retains record-level TTL 45.
	respExp := query("explicit.override.example.com.", mdns.TypeA)
	if len(respExp.Answer) != 1 || respExp.Answer[0].Header().Ttl != 45 {
		t.Fatalf("expected explicit record TTL=45, got %+v", respExp.Answer)
	}

	// inherit.example.com DYNA routes EU client via cluster GeoRouting to edge-eu (198.51.100.20) with global TTL 600.
	resp2 := query("app.inherit.example.com.", mdns.TypeA)
	if len(resp2.Answer) != 1 {
		t.Fatalf("expected 1 answer for app.inherit.example.com, got %d", len(resp2.Answer))
	}
	a2 := resp2.Answer[0].(*mdns.A)
	if a2.A.String() != "198.51.100.20" {
		t.Errorf("inherit zone IP = %s, want 198.51.100.20 (edge-eu)", a2.A.String())
	}
	if a2.Hdr.Ttl != 600 {
		t.Errorf("inherit zone TTL = %d, want 600", a2.Hdr.Ttl)
	}
}
