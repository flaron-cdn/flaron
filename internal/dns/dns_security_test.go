package dns

import (
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
)

type captureResponseWriter struct {
	local  net.Addr
	remote net.Addr
	msgs   []*dns.Msg
}

func (w *captureResponseWriter) LocalAddr() net.Addr  { return w.local }
func (w *captureResponseWriter) RemoteAddr() net.Addr { return w.remote }
func (w *captureResponseWriter) WriteMsg(m *dns.Msg) error {
	w.msgs = append(w.msgs, m.Copy())
	return nil
}
func (w *captureResponseWriter) Write(b []byte) (int, error) {
	return len(b), nil
}
func (w *captureResponseWriter) Close() error        { return nil }
func (w *captureResponseWriter) TsigStatus() error   { return nil }
func (w *captureResponseWriter) TsigTimersOnly(bool) {}
func (w *captureResponseWriter) Hijack()             {}

func TestSecurity_DNSProtocolValidationAndHardening(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.com",
		PrimaryNs: "ns1.example.com",
		MinTtl:    300,
	})
	// Include both a valid MX and an out-of-range MX priority (>65535) to verify no uint16 truncation.
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 300,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 10, Exchange: "mail.example.com"}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 300,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 70000, Exchange: "bad.example.com"}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "_sip._tcp", Type: pb.DNSRecordType_SRV, Ttl: 300,
		Rdata: &pb.DNSRecord_Srv{Srv: &pb.SRVRecord{Priority: 1, Weight: 1, Port: 70000, Target: "bad.example.com"}},
	})

	h := NewHandler(store, nil, slog.Default())
	send := func(req *dns.Msg) *dns.Msg {
		w := &captureResponseWriter{
			local:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53},
			remote: &net.UDPAddr{IP: net.ParseIP("198.51.100.5"), Port: 53000},
		}
		h.ServeDNS(w, req)
		if len(w.msgs) != 1 {
			t.Fatalf("expected 1 DNS response, got %d", len(w.msgs))
		}
		return w.msgs[0]
	}

	// 1. Out-of-zone REFUSED must have AA=false and omit OPT record.
	refReq := new(dns.Msg)
	refReq.SetQuestion("unknown.invalid.", dns.TypeA)
	refReq.SetEdns0(1232, false)
	refResp := send(refReq)
	if refResp.Rcode != dns.RcodeRefused || refResp.Authoritative || refResp.IsEdns0() != nil {
		t.Fatalf("REFUSED hardening failed: rcode=%d aa=%v opt=%v", refResp.Rcode, refResp.Authoritative, refResp.IsEdns0())
	}

	// 2. Non-QUERY opcode -> NOTIMP, AA=false.
	opReq := new(dns.Msg)
	opReq.SetQuestion("example.com.", dns.TypeA)
	opReq.Opcode = dns.OpcodeUpdate
	opResp := send(opReq)
	if opResp.Rcode != dns.RcodeNotImplemented || opResp.Authoritative {
		t.Fatalf("expected NOTIMP AA=false, got rcode=%d aa=%v", opResp.Rcode, opResp.Authoritative)
	}

	// 3. Non-IN Qclass -> REFUSED, AA=false.
	clsReq := new(dns.Msg)
	clsReq.Question = []dns.Question{{Name: "example.com.", Qtype: dns.TypeTXT, Qclass: dns.ClassCHAOS}}
	clsResp := send(clsReq)
	if clsResp.Rcode != dns.RcodeRefused || clsResp.Authoritative {
		t.Fatalf("expected REFUSED AA=false for CHAOS class, got rcode=%d aa=%v", clsResp.Rcode, clsResp.Authoritative)
	}

	// 4. EDNS version > 0 -> BADVERS.
	ednsReq := new(dns.Msg)
	ednsReq.SetQuestion("example.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232}}
	opt.SetVersion(1)
	ednsReq.Extra = append(ednsReq.Extra, opt)
	ednsResp := send(ednsReq)
	if ednsResp.Rcode != dns.RcodeBadVers {
		t.Fatalf("expected BADVERS for EDNS v1, got rcode=%d", ednsResp.Rcode)
	}

	// 5. Invalid ECS prefix (>32 for IPv4) -> FORMERR.
	ecsReq := new(dns.Msg)
	ecsReq.SetQuestion("example.com.", dns.TypeA)
	ecsReq.SetEdns0(1232, false)
	ecsReq.IsEdns0().Option = append(ecsReq.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 40,
		Address:       net.ParseIP("198.51.100.1"),
	})
	ecsResp := send(ecsReq)
	if ecsResp.Rcode != dns.RcodeFormatError {
		t.Fatalf("expected FORMERR for malformed ECS, got rcode=%d", ecsResp.Rcode)
	}

	// 6. Deep QNAME (>64 labels) -> FORMERR.
	deepReq := new(dns.Msg)
	deepReq.SetQuestion(strings.Repeat("a.", 70)+"example.com.", dns.TypeA)
	deepResp := send(deepReq)
	if deepResp.Rcode != dns.RcodeFormatError {
		t.Fatalf("expected FORMERR for deep QNAME, got rcode=%d", deepResp.Rcode)
	}

	// 7. MX/SRV out-of-range uint32 values are skipped (no silent uint16 truncation).
	mxReq := new(dns.Msg)
	mxReq.SetQuestion("example.com.", dns.TypeMX)
	mxResp := send(mxReq)
	if len(mxResp.Answer) != 1 {
		t.Fatalf("expected 1 valid MX record (overflow skipped), got %d", len(mxResp.Answer))
	}
	srvReq := new(dns.Msg)
	srvReq.SetQuestion("_sip._tcp.example.com.", dns.TypeSRV)
	srvResp := send(srvReq)
	if len(srvResp.Answer) != 0 {
		t.Fatalf("expected 0 SRV records when port > 65535, got %d", len(srvResp.Answer))
	}
}

func TestSecurity_DNSUDPRateLimiting(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com", MinTtl: 300})
	h := NewHandler(store, nil, slog.Default(), WithUDPResponseRateLimit(2))

	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeSOA)
	w := &captureResponseWriter{
		local:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53},
		remote: &net.UDPAddr{IP: net.ParseIP("198.51.100.9"), Port: 55555},
	}

	for i := 0; i < 4; i++ {
		h.ServeDNS(w, req)
	}
	// First 2 allowed, 3rd slips with TC=1, 4th dropped -> 3 messages total, 3rd has Truncated=true.
	if len(w.msgs) != 3 {
		t.Fatalf("expected 3 UDP replies (2 allowed + 1 TC slip + 1 drop), got %d", len(w.msgs))
	}
	if !w.msgs[2].Truncated {
		t.Fatalf("expected 3rd throttled UDP reply to set TC=1 slip bit")
	}
}
