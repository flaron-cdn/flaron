package dns

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
)

func startTestUDPServer(t *testing.T, handler dns.Handler) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
}

func startTestTCPServer(t *testing.T, handler *Handler) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	srv := &dns.Server{
		Listener:      ln,
		Handler:       handler,
		TsigProvider:  handler.TSIGProvider(),
		MsgAcceptFunc: serverMsgAcceptFunc,
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	return ln.Addr().String(), func() { _ = srv.Shutdown() }
}

func queryHandler(h *Handler, qname string, qtype uint16, doBit bool) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(qname), qtype)
	if doBit {
		req.SetEdns0(1232, true)
	}
	w := &captureResponseWriter{
		local:  &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53},
		remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 53000},
	}
	h.ServeDNS(w, req)
	if len(w.msgs) == 0 {
		return nil
	}
	return w.msgs[0]
}

func TestAdvancedDNS_ModernRecordTypes(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com", MinTtl: 300})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_CAA, Ttl: 300,
		Rdata: &pb.DNSRecord_Caa{Caa: &pb.CAARecord{Flags: 0, Tag: "issue", Value: "letsencrypt.org"}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "@", Type: pb.DNSRecordType_HTTPS, Ttl: 300,
		Rdata: &pb.DNSRecord_Svcb{Svcb: &pb.SVCBRecord{
			Priority: 1, Target: ".", Params: map[string]string{"alpn": "h3,h2", "ipv4hint": "192.0.2.1"},
		}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "_svc", Type: pb.DNSRecordType_SVCB, Ttl: 300,
		Rdata: &pb.DNSRecord_Svcb{Svcb: &pb.SVCBRecord{
			Priority: 1, Target: "svc.example.com", Params: map[string]string{"port": "8443"},
		}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "1", Type: pb.DNSRecordType_PTR, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "host1.example.com"},
	})
	certHex := strings.Repeat("ab", 32)
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "_443._tcp", Type: pb.DNSRecordType_TLSA, Ttl: 300,
		Rdata: &pb.DNSRecord_Tlsa{Tlsa: &pb.TLSARecord{Usage: 3, Selector: 1, MatchingType: 1, Certificate: certHex}},
	})
	fpHex := strings.Repeat("cd", 32)
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "ssh", Type: pb.DNSRecordType_SSHFP, Ttl: 300,
		Rdata: &pb.DNSRecord_Sshfp{Sshfp: &pb.SSHFPRecord{Algorithm: 4, FpType: 2, Fingerprint: fpHex}},
	})

	h := NewHandler(store, nil, slog.Default())

	// CAA
	resp := queryHandler(h, "example.com.", dns.TypeCAA, false)
	if len(resp.Answer) != 1 {
		t.Fatalf("CAA answer count = %d, want 1", len(resp.Answer))
	}
	if caa, ok := resp.Answer[0].(*dns.CAA); !ok || caa.Tag != "issue" || caa.Value != "letsencrypt.org" {
		t.Fatalf("unexpected CAA: %v", resp.Answer[0])
	}

	// HTTPS
	resp = queryHandler(h, "example.com.", dns.TypeHTTPS, false)
	if len(resp.Answer) != 1 {
		t.Fatalf("HTTPS answer count = %d, want 1", len(resp.Answer))
	}
	if httpsRR, ok := resp.Answer[0].(*dns.HTTPS); !ok || httpsRR.Priority != 1 || httpsRR.Target != "." || len(httpsRR.Value) < 2 {
		t.Fatalf("unexpected HTTPS: %v", resp.Answer[0])
	}

	// SVCB
	resp = queryHandler(h, "_svc.example.com.", dns.TypeSVCB, false)
	if len(resp.Answer) != 1 {
		t.Fatalf("SVCB answer count = %d, want 1", len(resp.Answer))
	}
	if svcbRR, ok := resp.Answer[0].(*dns.SVCB); !ok || svcbRR.Target != "svc.example.com." {
		t.Fatalf("unexpected SVCB: %v", resp.Answer[0])
	}

	// PTR
	resp = queryHandler(h, "1.example.com.", dns.TypePTR, false)
	if len(resp.Answer) != 1 {
		t.Fatalf("PTR answer count = %d, want 1", len(resp.Answer))
	}
	if ptrRR, ok := resp.Answer[0].(*dns.PTR); !ok || ptrRR.Ptr != "host1.example.com." {
		t.Fatalf("unexpected PTR: %v", resp.Answer[0])
	}

	// TLSA
	resp = queryHandler(h, "_443._tcp.example.com.", dns.TypeTLSA, false)
	if len(resp.Answer) != 1 {
		t.Fatalf("TLSA answer count = %d, want 1", len(resp.Answer))
	}
	if tlsaRR, ok := resp.Answer[0].(*dns.TLSA); !ok || tlsaRR.Usage != 3 || tlsaRR.Certificate != certHex {
		t.Fatalf("unexpected TLSA: %v", resp.Answer[0])
	}

	// SSHFP
	resp = queryHandler(h, "ssh.example.com.", dns.TypeSSHFP, false)
	if len(resp.Answer) != 1 {
		t.Fatalf("SSHFP answer count = %d, want 1", len(resp.Answer))
	}
	if sshfpRR, ok := resp.Answer[0].(*dns.SSHFP); !ok || sshfpRR.Algorithm != 4 || sshfpRR.FingerPrint != fpHex {
		t.Fatalf("unexpected SSHFP: %v", resp.Answer[0])
	}
}

func TestAdvancedDNS_AliasAndApexCNAMEFlattening(t *testing.T) {
	var extQueries atomic.Int32
	extAddr, stopExt := startTestUDPServer(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		extQueries.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) == 1 && strings.EqualFold(r.Question[0].Name, "edge.external.test.") {
			switch r.Question[0].Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP("198.51.100.77").To4(),
				})
			case dns.TypeAAAA:
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 120},
					AAAA: net.ParseIP("2001:db8::77"),
				})
			}
		}
		_ = w.WriteMsg(m)
	}))
	defer stopExt()

	store := config.NewStore()
	// Zone 1: ALIAS at apex (external) + in-authority ALIAS + apex MX/TXT.
	store.SetDNSZone(&pb.ZoneConfig{Zone: "alias.example.com", PrimaryNs: "ns1.alias.example.com", MinTtl: 300})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "alias.example.com", Name: "@", Type: pb.DNSRecordType_ALIAS, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "edge.external.test"},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "alias.example.com", Name: "@", Type: pb.DNSRecordType_MX, Ttl: 300,
		Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: 10, Exchange: "mail.alias.example.com"}},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "alias.example.com", Name: "localtarget", Type: pb.DNSRecordType_A, Ttl: 60,
		Rdata: &pb.DNSRecord_Value{Value: "192.0.2.42"},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "alias.example.com", Name: "fast", Type: pb.DNSRecordType_ALIAS, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "localtarget.alias.example.com"},
	})

	// Zone 2: Apex CNAME with cname_flattening=true + apex TXT/MX preserved.
	store.SetDNSZone(&pb.ZoneConfig{Zone: "flat.example.com", PrimaryNs: "ns1.flat.example.com", MinTtl: 300, CnameFlattening: true})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "flat.example.com", Name: "@", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "edge.external.test"},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "flat.example.com", Name: "@", Type: pb.DNSRecordType_TXT, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "v=spf1 -all"},
	})

	h := NewHandler(store, nil, slog.Default(), WithAliasResolvers([]string{extAddr}))

	// 1. External ALIAS flattens to A (TTL bounded to min(300, 120)=120), 2nd query served from cache.
	r1 := queryHandler(h, "alias.example.com.", dns.TypeA, false)
	if len(r1.Answer) != 1 {
		t.Fatalf("external ALIAS A count = %d, want 1", len(r1.Answer))
	}
	if a, ok := r1.Answer[0].(*dns.A); !ok || a.A.String() != "198.51.100.77" || a.Hdr.Ttl > 120 {
		t.Fatalf("unexpected ALIAS A: %v", r1.Answer[0])
	}
	_ = queryHandler(h, "alias.example.com.", dns.TypeA, false)
	if extQueries.Load() != 1 {
		t.Fatalf("expected alias cache to absorb 2nd query, upstream calls = %d", extQueries.Load())
	}

	// 2. Apex MX coexists cleanly with apex ALIAS.
	rMX := queryHandler(h, "alias.example.com.", dns.TypeMX, false)
	if len(rMX.Answer) != 1 {
		t.Fatalf("apex MX alongside ALIAS failed: %v", rMX.Answer)
	}

	// 3. In-authority ALIAS fast-path resolves without hitting external resolver.
	before := extQueries.Load()
	rFast := queryHandler(h, "fast.alias.example.com.", dns.TypeA, false)
	if len(rFast.Answer) != 1 || rFast.Answer[0].(*dns.A).A.String() != "192.0.2.42" {
		t.Fatalf("in-authority ALIAS failed: %v", rFast.Answer)
	}
	if extQueries.Load() != before {
		t.Fatalf("in-authority ALIAS should not call external resolver")
	}

	// 4. Apex CNAME flattening returns live AAAA (no raw CNAME) while preserving apex TXT!
	rFlatAAAA := queryHandler(h, "flat.example.com.", dns.TypeAAAA, false)
	if len(rFlatAAAA.Answer) != 1 {
		t.Fatalf("flattened apex CNAME AAAA count = %d, want 1", len(rFlatAAAA.Answer))
	}
	if aaaa, ok := rFlatAAAA.Answer[0].(*dns.AAAA); !ok || aaaa.AAAA.String() != "2001:db8::77" {
		t.Fatalf("unexpected flattened apex AAAA: %v", rFlatAAAA.Answer[0])
	}
	rFlatTXT := queryHandler(h, "flat.example.com.", dns.TypeTXT, false)
	if len(rFlatTXT.Answer) != 1 {
		t.Fatalf("apex TXT alongside flattened CNAME failed: %v", rFlatTXT.Answer)
	}
}

func TestAdvancedDNS_SubzoneForwarding(t *testing.T) {
	var upstreamHits atomic.Int32
	var sawECS atomic.Bool
	var sawDO atomic.Bool

	upAddr, stopUp := startTestUDPServer(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		upstreamHits.Add(1)
		if opt := r.IsEdns0(); opt != nil {
			if opt.Do() {
				sawDO.Store(true)
			}
			for _, o := range opt.Option {
				if _, ok := o.(*dns.EDNS0_SUBNET); ok {
					sawECS.Store(true)
				}
			}
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600},
			A:   net.ParseIP("203.0.113.55").To4(),
		})
		_ = w.WriteMsg(m)
	}))
	defer stopUp()

	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "example.com",
		PrimaryNs: "ns1.example.com",
		MinTtl:    300,
		ForwardRules: []*pb.DNSForwardRule{{
			Subzone:            "corp",
			UpstreamServers:    []string{upAddr},
			MaxCacheTtlSeconds: 60,
			ForwardEdnsEcs:     true,
			PassDnssec:         true,
			Enabled:            true,
		}},
	})

	h := NewHandler(store, nil, slog.Default())

	req := new(dns.Msg)
	req.SetQuestion("app.corp.example.com.", dns.TypeA)
	req.SetEdns0(1232, true)
	req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("198.51.100.0"),
	})

	send := func() *dns.Msg {
		w := &captureResponseWriter{
			local:  &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53},
			remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.5"), Port: 53000},
		}
		h.ServeDNS(w, req)
		return w.msgs[0]
	}

	r1 := send()
	if len(r1.Answer) != 1 || r1.Answer[0].(*dns.A).A.String() != "203.0.113.55" {
		t.Fatalf("forwarded query failed: %v", r1.Answer)
	}
	if !sawECS.Load() || !sawDO.Load() {
		t.Fatalf("expected ECS (%v) and DO (%v) to be forwarded", sawECS.Load(), sawDO.Load())
	}

	// Second identical query is served from forwarder TTL cache.
	r2 := send()
	if len(r2.Answer) != 1 || upstreamHits.Load() != 1 {
		t.Fatalf("expected forwarder cache hit: answer=%d upstreamHits=%d", len(r2.Answer), upstreamHits.Load())
	}
}

func TestAdvancedDNS_TransferSecondaryAndNotify(t *testing.T) {
	tsigSecret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	// Primary store & TCP DNS server with outbound AXFR protected by CIDR + TSIG.
	primaryStore := config.NewStore()
	primaryStore.SetDNSZone(&pb.ZoneConfig{
		Zone:        "xfer.example.com",
		PrimaryNs:   "ns1.xfer.example.com",
		AdminEmail:  "hostmaster.xfer.example.com",
		Serial:      2026121701,
		Refresh:     3600,
		Retry:       600,
		Expire:      86400,
		MinTtl:      300,
		Nameservers: []string{"ns1.xfer.example.com"},
		Transfer: &pb.ZoneTransferConfig{
			Enabled:       true,
			AllowedCidrs:  []string{"127.0.0.1/32"},
			TsigName:      "axfr-key.xfer.example.com.",
			TsigAlgorithm: "hmac-sha256",
			TsigSecret:    tsigSecret,
		},
	})
	primaryStore.SetDNSRecord(&pb.DNSRecord{
		Zone: "xfer.example.com", Name: "www", Type: pb.DNSRecordType_A, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "192.0.2.88"},
	})
	primaryStore.SetDNSRecord(&pb.DNSRecord{
		Zone: "xfer.example.com", Name: "@", Type: pb.DNSRecordType_CAA, Ttl: 300,
		Rdata: &pb.DNSRecord_Caa{Caa: &pb.CAARecord{Flags: 0, Tag: "issue", Value: "letsencrypt.org"}},
	})

	primaryHandler := NewHandler(primaryStore, nil, slog.Default())
	primaryAddr, stopPrimary := startTestTCPServer(t, primaryHandler)
	defer stopPrimary()

	// 1. Unsigned AXFR must be rejected (NOTAUTH / error).
	badMsg := new(dns.Msg)
	badMsg.SetAxfr("xfer.example.com.")
	chBad, err := (&dns.Transfer{}).In(badMsg, primaryAddr)
	if err == nil {
		gotRecords := 0
		for env := range chBad {
			if env.Error == nil {
				gotRecords += len(env.RR)
			}
		}
		if gotRecords > 0 {
			t.Fatalf("unsigned AXFR must not return zone records, got %d", gotRecords)
		}
	}

	// 2. Secondary syncer pulls signed AXFR over TCP and populates secondaryStore.
	secStore := config.NewStore()
	secStore.SetDNSZone(&pb.ZoneConfig{
		Zone:      "xfer.example.com",
		PrimaryNs: "ns1.xfer.example.com",
		MinTtl:    300,
		Secondary: &pb.ZoneSecondaryConfig{
			Enabled:                true,
			PrimaryServers:         []string{primaryAddr},
			TsigName:               "axfr-key.xfer.example.com.",
			TsigAlgorithm:          "hmac-sha256",
			TsigSecret:             tsigSecret,
			RefreshIntervalSeconds: 300,
		},
	})
	syncer := NewSecondarySyncer(secStore, nil, slog.Default())
	serial, count, err := syncer.SyncZone(context.Background(), "xfer.example.com")
	if err != nil {
		t.Fatalf("SyncZone failed: %v", err)
	}
	if serial != 2026121701 || count < 2 {
		t.Fatalf("unexpected sync result: serial=%d count=%d", serial, count)
	}
	if recs := secStore.GetDNSRecords("xfer.example.com", "www", pb.DNSRecordType_A); len(recs) != 1 || recs[0].GetValue() != "192.0.2.88" {
		t.Fatalf("secondary missing synced A record: %v", recs)
	}

	// 3. NOTIFY from primary triggers async sync and responds NOERROR AA=true.
	primaryStore.SetDNSRecord(&pb.DNSRecord{
		Zone: "xfer.example.com", Name: "api", Type: pb.DNSRecordType_A, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "192.0.2.99"},
	})
	secHandler := NewHandler(secStore, nil, slog.Default(), WithSecondarySyncer(syncer))
	secAddr, stopSec := startTestTCPServer(t, secHandler)
	defer stopSec()

	notifyMsg := new(dns.Msg)
	notifyMsg.SetNotify("xfer.example.com.")
	notifyMsg.SetTsig("axfr-key.xfer.example.com.", dns.HmacSHA256, 300, time.Now().Unix())
	notifyClient := &dns.Client{
		Net:        "tcp",
		TsigSecret: map[string]string{"axfr-key.xfer.example.com.": tsigSecret},
	}
	notifyResp, _, err := notifyClient.Exchange(notifyMsg, secAddr)
	if err != nil || notifyResp.Rcode != dns.RcodeSuccess || !notifyResp.Authoritative {
		t.Fatalf("NOTIFY failed: err=%v resp=%v", err, notifyResp)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if recs := secStore.GetDNSRecords("xfer.example.com", "api", pb.DNSRecordType_A); len(recs) == 1 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("NOTIFY-triggered secondary sync did not pull new api record in time")
}

func TestAdvancedDNS_OnlineDNSSEC(t *testing.T) {
	for _, algo := range []string{DNSSECAlgoECDSAP256, DNSSECAlgoED25519} {
		t.Run(algo, func(t *testing.T) {
			dnssecCfg, err := GenerateDNSSECKeys("signed.example.com", algo, true)
			if err != nil {
				t.Fatalf("GenerateDNSSECKeys(%s): %v", algo, err)
			}
			dsRecs, err := ComputeDSRecords("signed.example.com", dnssecCfg)
			if err != nil || len(dsRecs) != 2 {
				t.Fatalf("ComputeDSRecords: err=%v len=%d", err, len(dsRecs))
			}

			store := config.NewStore()
			store.SetDNSZone(&pb.ZoneConfig{
				Zone:      "signed.example.com",
				PrimaryNs: "ns1.signed.example.com",
				MinTtl:    300,
				Dnssec:    dnssecCfg,
			})
			store.SetDNSRecord(&pb.DNSRecord{
				Zone: "signed.example.com", Name: "www", Type: pb.DNSRecordType_A, Ttl: 300,
				Rdata: &pb.DNSRecord_Value{Value: "192.0.2.10"},
			})
			store.SetDNSPool(&pb.DNSPool{
				Name:     "signed-pool",
				Strategy: pb.DNSPoolStrategy_DNS_POOL_FAILOVER,
				Endpoints: []*pb.DNSPoolEndpoint{
					{Id: "ep1", Address: "192.0.2.20", Priority: 1, Enabled: true},
				},
			})
			store.SetDNSRecord(&pb.DNSRecord{
				Zone: "signed.example.com", Name: "dyn", Type: pb.DNSRecordType_POOL, Ttl: 60,
				Rdata: &pb.DNSRecord_Value{Value: "signed-pool"},
			})

			h := NewHandler(store, nil, slog.Default())

			// 1. DNSKEY query signed by KSK -> cryptographically verify RRSIG(DNSKEY).
			dkResp := queryHandler(h, "signed.example.com.", dns.TypeDNSKEY, true)
			var (
				dnskeys   []dns.RR
				ksk       *dns.DNSKEY
				zsk       *dns.DNSKEY
				dnskeySig *dns.RRSIG
			)
			for _, rr := range dkResp.Answer {
				switch v := rr.(type) {
				case *dns.DNSKEY:
					dnskeys = append(dnskeys, v)
					if v.Flags == 257 {
						ksk = v
					} else if v.Flags == 256 {
						zsk = v
					}
				case *dns.RRSIG:
					dnskeySig = v
				}
			}
			if ksk == nil || zsk == nil || dnskeySig == nil {
				t.Fatalf("DNSKEY response incomplete: ksk=%v zsk=%v sig=%v", ksk != nil, zsk != nil, dnskeySig != nil)
			}
			if err := dnskeySig.Verify(ksk, dnskeys); err != nil {
				t.Fatalf("RRSIG(DNSKEY) failed cryptographic verification: %v", err)
			}

			// 2. Dynamic POOL answer signed on the fly by ZSK -> cryptographically verify RRSIG(A).
			poolResp := queryHandler(h, "dyn.signed.example.com.", dns.TypeA, true)
			var aSet []dns.RR
			var aSig *dns.RRSIG
			for _, rr := range poolResp.Answer {
				switch v := rr.(type) {
				case *dns.A:
					aSet = append(aSet, v)
				case *dns.RRSIG:
					aSig = v
				}
			}
			if len(aSet) != 1 || aSig == nil {
				t.Fatalf("expected signed POOL A answer, got %v", poolResp.Answer)
			}
			if err := aSig.Verify(zsk, aSet); err != nil {
				t.Fatalf("RRSIG(POOL A) failed cryptographic verification: %v", err)
			}

			// 3. NXDOMAIN with DO=1 produces NSEC3 white-lie + valid RRSIG(NSEC3).
			nxResp := queryHandler(h, "doesnotexist.signed.example.com.", dns.TypeA, true)
			if nxResp.Rcode != dns.RcodeNameError {
				t.Fatalf("want NXDOMAIN, got rcode %d", nxResp.Rcode)
			}
			var nsec3Set []dns.RR
			var nsec3Sig *dns.RRSIG
			for _, rr := range nxResp.Ns {
				switch v := rr.(type) {
				case *dns.NSEC3:
					nsec3Set = append(nsec3Set, v)
				case *dns.RRSIG:
					if v.TypeCovered == dns.TypeNSEC3 {
						nsec3Sig = v
					}
				}
			}
			if len(nsec3Set) != 1 || nsec3Sig == nil {
				t.Fatalf("expected NSEC3 white-lie + RRSIG on NXDOMAIN, got Ns=%v", nxResp.Ns)
			}
			if err := nsec3Sig.Verify(zsk, nsec3Set); err != nil {
				t.Fatalf("RRSIG(NSEC3) failed cryptographic verification: %v", err)
			}

			// 4. Key rollover: ZSK roll preserves KSK; KSK roll updates KSK.
			rolledZSK, err := RolloverDNSSECKeys("signed.example.com", dnssecCfg, "zsk", "")
			if err != nil {
				t.Fatalf("RolloverDNSSECKeys(zsk): %v", err)
			}
			if rolledZSK.KskDnskey != dnssecCfg.KskDnskey || rolledZSK.ZskDnskey == dnssecCfg.ZskDnskey {
				t.Fatalf("ZSK rollover should change ZSK and preserve KSK")
			}
			rolledKSK, err := RolloverDNSSECKeys("signed.example.com", rolledZSK, "ksk", "")
			if err != nil {
				t.Fatalf("RolloverDNSSECKeys(ksk): %v", err)
			}
			if rolledKSK.KskDnskey == rolledZSK.KskDnskey {
				t.Fatalf("KSK rollover should change KSK")
			}
		})
	}
}

func TestAdvancedDNS_PoolsAndHealthProber(t *testing.T) {
	var ep1Status atomic.Int32
	ep1Status.Store(http.StatusOK)
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(ep1Status.Load()))
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()

	_, port1Str, _ := net.SplitHostPort(srv1.Listener.Addr().String())
	port1, _ := strconv.Atoi(port1Str)
	_, port2Str, _ := net.SplitHostPort(srv2.Listener.Addr().String())
	port2, _ := strconv.Atoi(port2Str)

	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "pool.example.com", PrimaryNs: "ns1.pool.example.com", MinTtl: 30})

	// Failover pool using localhost health check on srv1 (port1) -> fail srv1 -> fails over!
	// Use two distinct loopback IPs (127.0.0.1 and 127.0.0.2 on Linux, or test both via distinct ports).
	// Because endpoints share a single HealthCheck.Port, test failover with a healthy port1 server vs closed port or toggle ep1Status.
	_ = port2
	failoverPool := &pb.DNSPool{
		Name:     "web-failover",
		Strategy: pb.DNSPoolStrategy_DNS_POOL_FAILOVER,
		Endpoints: []*pb.DNSPoolEndpoint{
			{Id: "primary", Address: "127.0.0.1", Priority: 1, Enabled: true},
		},
		HealthCheck: &pb.DNSPoolHealthCheck{
			Protocol:         "http",
			Path:             "/health",
			Port:             uint32(port1),
			ExpectedStatus:   200,
			IntervalSeconds:  10,
			TimeoutSeconds:   2,
			FailureThreshold: 2,
		},
		FallbackAddresses: []string{"198.51.100.200"},
	}
	store.SetDNSPool(failoverPool)
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "pool.example.com", Name: "fo", Type: pb.DNSRecordType_POOL, Ttl: 30,
		Rdata: &pb.DNSRecord_Value{Value: "web-failover"},
	})

	// Weighted pool (3:1).
	store.SetDNSPool(&pb.DNSPool{
		Name:     "web-weighted",
		Strategy: pb.DNSPoolStrategy_DNS_POOL_WEIGHTED,
		Endpoints: []*pb.DNSPoolEndpoint{
			{Id: "w1", Address: "192.0.2.1", Weight: 3, Enabled: true},
			{Id: "w2", Address: "192.0.2.2", Weight: 1, Enabled: true},
		},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "pool.example.com", Name: "wt", Type: pb.DNSRecordType_POOL, Ttl: 30,
		Rdata: &pb.DNSRecord_Value{Value: "web-weighted"},
	})

	// Geo proximity pool (Sydney vs Frankfurt).
	store.SetDNSPool(&pb.DNSPool{
		Name:     "web-geo",
		Strategy: pb.DNSPoolStrategy_DNS_POOL_GEO_PROXIMITY,
		Endpoints: []*pb.DNSPoolEndpoint{
			{Id: "syd", Address: "192.0.2.10", Lat: -33.8688, Lon: 151.2093, Enabled: true},
			{Id: "fra", Address: "192.0.2.20", Lat: 50.1109, Lon: 8.6821, Enabled: true},
		},
	})
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "pool.example.com", Name: "geo", Type: pb.DNSRecordType_POOL, Ttl: 30,
		Rdata: &pb.DNSRecord_Value{Value: "web-geo"},
	})

	mon := NewPoolHealthMonitor(store, nil, slog.Default())
	geoLookup := NewStaticGeo(map[string]*GeoResult{
		"198.51.100.10": {CountryCode: "AU", Continent: "OC", Latitude: -33.8, Longitude: 151.2},
	})
	h := NewHandler(store, geoLookup, slog.Default(), WithPoolHealthMonitor(mon))

	// 1. Healthy probe -> returns primary 127.0.0.1.
	mon.ProbePool(context.Background(), failoverPool)
	rHealthy := queryHandler(h, "fo.pool.example.com.", dns.TypeA, false)
	if len(rHealthy.Answer) != 1 || rHealthy.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
		t.Fatalf("healthy failover pool failed: %v", rHealthy.Answer)
	}
	if sum := mon.GetPoolHealth("web-failover"); sum == nil || sum.HealthyCount != 1 {
		t.Fatalf("expected 1 healthy endpoint, got %+v", sum)
	}

	// 2. Fail endpoint past threshold (2 probes) -> fails over to fallback_addresses 198.51.100.200.
	ep1Status.Store(http.StatusInternalServerError)
	mon.ProbePool(context.Background(), failoverPool)
	mon.ProbePool(context.Background(), failoverPool)
	rFail := queryHandler(h, "fo.pool.example.com.", dns.TypeA, false)
	if len(rFail.Answer) != 1 || rFail.Answer[0].(*dns.A).A.String() != "198.51.100.200" {
		t.Fatalf("unhealthy failover pool did not switch to fallback: %v", rFail.Answer)
	}
	if sum := mon.GetPoolHealth("web-failover"); sum == nil || sum.HealthyCount != 0 || sum.Endpoints[0].LastError == "" {
		t.Fatalf("expected 0 healthy + error message, got %+v", sum)
	}

	// 3. Weighted pool distributes 3:1 cleanly.
	counts := map[string]int{}
	for i := 0; i < 40; i++ {
		r := queryHandler(h, "wt.pool.example.com.", dns.TypeA, false)
		counts[r.Answer[0].(*dns.A).A.String()]++
	}
	if counts["192.0.2.1"] != 30 || counts["192.0.2.2"] != 10 {
		t.Fatalf("weighted distribution mismatch: got %v, want 30:10", counts)
	}

	// 4. Geo proximity picks closest endpoint (Sydney for AU client).
	rGeo := queryHandler(h, "geo.pool.example.com.", dns.TypeA, false)
	if len(rGeo.Answer) != 1 || rGeo.Answer[0].(*dns.A).A.String() != "192.0.2.10" {
		t.Fatalf("geo proximity failed: %v", rGeo.Answer)
	}
}

func TestAdvancedDNS_ConfigurableRRL(t *testing.T) {
	store := config.NewStore()
	store.SetGlobalSettings(&pb.GlobalSettings{
		DnsRrl: &pb.DNSRRLConfig{
			Enabled:            pb.TriState_TRI_STATE_ENABLED,
			ResponsesPerSecond: 2,
			ErrorsPerSecond:    1,
			WindowSeconds:      1,
			SlipRatio:          2,
			Ipv4PrefixLen:      24,
			ExemptCidrs:        []string{"198.51.100.99/32"},
		},
	})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "rrl.example.com", PrimaryNs: "ns1.rrl.example.com", MinTtl: 300})
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:      "norrl.example.com",
		PrimaryNs: "ns1.norrl.example.com",
		MinTtl:    300,
		RrlOverride: &pb.DNSRRLConfig{
			Enabled: pb.TriState_TRI_STATE_DISABLED,
		},
	})

	h := NewHandler(store, nil, slog.Default())
	sendUDP := func(zone, remoteIP string) []*dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion(zone, dns.TypeSOA)
		w := &captureResponseWriter{
			local:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53},
			remote: &net.UDPAddr{IP: net.ParseIP(remoteIP), Port: 53000},
		}
		for i := 0; i < 4; i++ {
			h.ServeDNS(w, req)
		}
		return w.msgs
	}

	// 1. Non-exempt IP: 2 allowed, 3rd slips TC=1, 4th dropped -> 3 msgs.
	msgs := sendUDP("rrl.example.com.", "198.51.100.5")
	if len(msgs) != 3 || !msgs[2].Truncated {
		t.Fatalf("expected 3 UDP replies (2 allowed + 1 slip + 1 drop), got %d", len(msgs))
	}

	// 2. Exempt CIDR IP: all 4 allowed, none truncated.
	exMsgs := sendUDP("rrl.example.com.", "198.51.100.99")
	if len(exMsgs) != 4 || exMsgs[3].Truncated {
		t.Fatalf("exempt IP should never be throttled, got %d replies", len(exMsgs))
	}

	// 3. Per-zone RRL override (DISABLED): all 4 allowed for non-exempt IP.
	ovMsgs := sendUDP("norrl.example.com.", "203.0.113.5")
	if len(ovMsgs) != 4 || ovMsgs[3].Truncated {
		t.Fatalf("per-zone disabled RRL should allow all 4, got %d", len(ovMsgs))
	}

	stats := h.RRLStats()
	if !stats.Enabled || stats.Slipped != 1 || stats.Dropped != 1 || stats.Allowed < 10 {
		t.Fatalf("unexpected RRLStats: %+v", stats)
	}
}

type testRecordMutator struct {
	store     *config.Store
	mu        sync.Mutex
	lastToken string
	lastIP    string
}

func (m *testRecordMutator) ApplyRecordUpsert(_ context.Context, rec *pb.DNSRecord) error {
	m.store.SetDNSRecord(rec)
	return nil
}

func (m *testRecordMutator) ApplyRecordDelete(_ context.Context, rec *pb.DNSRecord) error {
	m.store.DeleteDNSRecordExact(rec)
	return nil
}

func (m *testRecordMutator) RecordTokenUsage(_ context.Context, tokenID, clientIP string) {
	m.mu.Lock()
	m.lastToken = tokenID
	m.lastIP = clientIP
	m.mu.Unlock()
}

func TestAdvancedDNS_RFC2136Update(t *testing.T) {
	tsigSecret := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "dyn.example.com", PrimaryNs: "ns1.dyn.example.com", MinTtl: 60})
	store.SetDNSToken(&pb.DNSToken{
		Id:            "tok-1",
		Name:          "home-ddns",
		Zone:          "dyn.example.com",
		AllowedNames:  []string{"home", "_acme-challenge"},
		AllowedTypes:  []string{"A", "TXT"},
		TsigKeyName:   "home-ddns.dyn.example.com",
		TsigAlgorithm: "hmac-sha256",
		TsigSecret:    tsigSecret,
		Enabled:       true,
	})

	mutator := &testRecordMutator{store: store}
	h := NewHandler(store, nil, slog.Default(), WithRecordMutator(mutator))
	addr, stop := startTestTCPServer(t, h)
	defer stop()

	client := &dns.Client{
		Net:        "tcp",
		TsigSecret: map[string]string{"home-ddns.dyn.example.com.": tsigSecret},
	}

	// 1. Valid scoped TSIG UPDATE inserts A record.
	u1 := new(dns.Msg)
	u1.SetUpdate("dyn.example.com.")
	u1.Insert([]dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: "home.dyn.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("192.0.2.55").To4(),
	}})
	u1.SetTsig("home-ddns.dyn.example.com.", dns.HmacSHA256, 300, time.Now().Unix())
	resp1, _, err := client.Exchange(u1, addr)
	if err != nil || resp1.Rcode != dns.RcodeSuccess {
		t.Fatalf("valid RFC 2136 UPDATE failed: err=%v resp=%v", err, resp1)
	}
	if recs := store.GetDNSRecords("dyn.example.com", "home", pb.DNSRecordType_A); len(recs) != 1 || recs[0].GetValue() != "192.0.2.55" {
		t.Fatalf("expected updated A record 192.0.2.55, got %v", recs)
	}
	mutator.mu.Lock()
	usedTok := mutator.lastToken
	mutator.mu.Unlock()
	if usedTok != "tok-1" {
		t.Fatalf("expected token usage recorded for tok-1, got %q", usedTok)
	}

	// 2. Out-of-scope owner (admin.dyn.example.com) must be REFUSED.
	u2 := new(dns.Msg)
	u2.SetUpdate("dyn.example.com.")
	u2.Insert([]dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: "admin.dyn.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("192.0.2.66").To4(),
	}})
	u2.SetTsig("home-ddns.dyn.example.com.", dns.HmacSHA256, 300, time.Now().Unix())
	resp2, _, err := client.Exchange(u2, addr)
	if err != nil || resp2.Rcode != dns.RcodeRefused {
		t.Fatalf("out-of-scope UPDATE should be REFUSED: err=%v resp=%v", err, resp2)
	}

	// 3. Unsigned UPDATE must be NOTAUTH.
	u3 := new(dns.Msg)
	u3.SetUpdate("dyn.example.com.")
	u3.Insert([]dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: "home.dyn.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("192.0.2.77").To4(),
	}})
	resp3, _, err := (&dns.Client{Net: "tcp"}).Exchange(u3, addr)
	if err != nil || resp3.Rcode != dns.RcodeNotAuth {
		t.Fatalf("unsigned UPDATE should be NOTAUTH: err=%v resp=%v", err, resp3)
	}

	// 4. Delete RRset via RemoveRRset (ClassANY).
	u4 := new(dns.Msg)
	u4.SetUpdate("dyn.example.com.")
	u4.RemoveRRset([]dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: "home.dyn.example.com.", Rrtype: dns.TypeA, Class: dns.ClassANY},
	}})
	u4.SetTsig("home-ddns.dyn.example.com.", dns.HmacSHA256, 300, time.Now().Unix())
	resp4, _, err := client.Exchange(u4, addr)
	if err != nil || resp4.Rcode != dns.RcodeSuccess {
		t.Fatalf("RFC 2136 delete RRset failed: err=%v resp=%v", err, resp4)
	}
	if recs := store.GetDNSRecords("dyn.example.com", "home", pb.DNSRecordType_A); len(recs) != 0 {
		t.Fatalf("expected home A record deleted, got %v", recs)
	}
}
