package dns

import (
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
)

func (h *Handler) handleCAA(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_CAA)
	for _, r := range records {
		if rr := buildCAARR(rrName, h.effectiveTTLForZone(zoneClean, r.Ttl), r); rr != nil {
			m.Answer = append(m.Answer, rr)
		}
	}
}

func buildCAARR(rrName string, ttl uint32, r *pb.DNSRecord) *dns.CAA {
	caa := r.GetCaa()
	if caa == nil || caa.Flags > math.MaxUint8 || strings.TrimSpace(caa.Tag) == "" {
		return nil
	}
	return &dns.CAA{
		Hdr:   dns.RR_Header{Name: rrName, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: ttl},
		Flag:  uint8(caa.Flags),
		Tag:   strings.TrimSpace(caa.Tag),
		Value: caa.Value,
	}
}

func (h *Handler) handleHTTPS(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_HTTPS)
	for _, r := range records {
		if rr := buildSVCBOrHTTPSRR(rrName, h.effectiveTTLForZone(zoneClean, r.Ttl), dns.TypeHTTPS, r); rr != nil {
			m.Answer = append(m.Answer, rr)
		}
	}
}

func (h *Handler) handleSVCB(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_SVCB)
	for _, r := range records {
		if rr := buildSVCBOrHTTPSRR(rrName, h.effectiveTTLForZone(zoneClean, r.Ttl), dns.TypeSVCB, r); rr != nil {
			m.Answer = append(m.Answer, rr)
		}
	}
}

func buildSVCBOrHTTPSRR(rrName string, ttl uint32, rrtype uint16, r *pb.DNSRecord) dns.RR {
	svcb := r.GetSvcb()
	if svcb == nil || svcb.Priority > math.MaxUint16 {
		return nil
	}
	target := strings.TrimSpace(svcb.Target)
	if target == "" {
		target = "."
	} else if target != "." {
		target = dns.Fqdn(target)
	}
	if target != "." {
		if _, ok := dns.IsDomainName(target); !ok {
			return nil
		}
	}

	// Build canonical presentation format and parse via miekg/dns so every
	// RFC 9460 SvcParamKey (alpn, port, ipv4hint, ipv6hint, ech, mandatory,
	// no-default-alpn, dohpath, keyNNNNN) encodes with exact wire semantics.
	typeName := "SVCB"
	if rrtype == dns.TypeHTTPS {
		typeName = "HTTPS"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %d IN %s %d %s", dns.Fqdn(rrName), ttl, typeName, svcb.Priority, target)
	if len(svcb.Params) > 0 {
		keys := make([]string, 0, len(svcb.Params))
		for k := range svcb.Params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			kTrim := strings.TrimSpace(k)
			if kTrim == "" {
				continue
			}
			vTrim := strings.TrimSpace(svcb.Params[k])
			if vTrim == "" {
				fmt.Fprintf(&b, " %s", kTrim)
			} else if strings.ContainsAny(vTrim, " \t\"") && (!strings.HasPrefix(vTrim, `"`) || !strings.HasSuffix(vTrim, `"`)) {
				fmt.Fprintf(&b, " %s=%q", kTrim, vTrim)
			} else {
				fmt.Fprintf(&b, " %s=%s", kTrim, vTrim)
			}
		}
	}
	rr, err := dns.NewRR(b.String())
	if err != nil {
		return nil
	}
	rr.Header().Name = rrName
	rr.Header().Ttl = ttl
	return rr
}

func (h *Handler) handlePTR(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_PTR)
	for _, r := range records {
		if rr := buildPTRRR(rrName, h.effectiveTTLForZone(zoneClean, r.Ttl), r); rr != nil {
			m.Answer = append(m.Answer, rr)
		}
	}
}

func buildPTRRR(rrName string, ttl uint32, r *pb.DNSRecord) *dns.PTR {
	val := strings.TrimSpace(r.GetValue())
	if val == "" {
		return nil
	}
	if _, ok := dns.IsDomainName(val); !ok {
		return nil
	}
	return &dns.PTR{
		Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl},
		Ptr: dns.Fqdn(val),
	}
}

func (h *Handler) handleTLSA(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_TLSA)
	for _, r := range records {
		if rr := buildTLSARR(rrName, h.effectiveTTLForZone(zoneClean, r.Ttl), r); rr != nil {
			m.Answer = append(m.Answer, rr)
		}
	}
}

func buildTLSARR(rrName string, ttl uint32, r *pb.DNSRecord) *dns.TLSA {
	tlsa := r.GetTlsa()
	if tlsa == nil || tlsa.Usage > math.MaxUint8 || tlsa.Selector > math.MaxUint8 || tlsa.MatchingType > math.MaxUint8 {
		return nil
	}
	certHex := strings.ToLower(strings.TrimSpace(tlsa.Certificate))
	if certHex == "" {
		return nil
	}
	if _, err := hex.DecodeString(certHex); err != nil {
		return nil
	}
	return &dns.TLSA{
		Hdr:          dns.RR_Header{Name: rrName, Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: ttl},
		Usage:        uint8(tlsa.Usage),
		Selector:     uint8(tlsa.Selector),
		MatchingType: uint8(tlsa.MatchingType),
		Certificate:  certHex,
	}
}

func (h *Handler) handleSSHFP(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_SSHFP)
	for _, r := range records {
		if rr := buildSSHFPRR(rrName, h.effectiveTTLForZone(zoneClean, r.Ttl), r); rr != nil {
			m.Answer = append(m.Answer, rr)
		}
	}
}

func buildSSHFPRR(rrName string, ttl uint32, r *pb.DNSRecord) *dns.SSHFP {
	sshfp := r.GetSshfp()
	if sshfp == nil || sshfp.Algorithm > math.MaxUint8 || sshfp.FpType > math.MaxUint8 {
		return nil
	}
	fpHex := strings.ToLower(strings.TrimSpace(sshfp.Fingerprint))
	if fpHex == "" {
		return nil
	}
	if _, err := hex.DecodeString(fpHex); err != nil {
		return nil
	}
	return &dns.SSHFP{
		Hdr:         dns.RR_Header{Name: rrName, Rrtype: dns.TypeSSHFP, Class: dns.ClassINET, Ttl: ttl},
		Algorithm:   uint8(sshfp.Algorithm),
		Type:        uint8(sshfp.FpType),
		FingerPrint: fpHex,
	}
}

// pbRecordToRR converts a stored static DNSRecord into a wire dns.RR.
// Dynamic virtual types (DYNA, ALIAS, POOL) return nil because they synthesize
// A/AAAA dynamically per query.
func (h *Handler) pbRecordToRR(zoneClean string, r *pb.DNSRecord) dns.RR {
	if r == nil {
		return nil
	}
	rrName := ownerToFQDN(zoneClean, r.Name)
	ttl := h.effectiveTTLForZone(zoneClean, r.Ttl)
	switch r.Type {
	case pb.DNSRecordType_A:
		ip := net.ParseIP(r.GetValue())
		if ip == nil || ip.To4() == nil {
			return nil
		}
		return &dns.A{
			Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   ip.To4(),
		}
	case pb.DNSRecordType_AAAA:
		ip := net.ParseIP(r.GetValue())
		if ip == nil || ip.To4() != nil {
			return nil
		}
		return &dns.AAAA{
			Hdr:  dns.RR_Header{Name: rrName, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
			AAAA: ip,
		}
	case pb.DNSRecordType_CNAME:
		val := strings.TrimSpace(r.GetValue())
		if val == "" {
			return nil
		}
		return &dns.CNAME{
			Hdr:    dns.RR_Header{Name: rrName, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
			Target: dns.Fqdn(val),
		}
	case pb.DNSRecordType_MX:
		mx := r.GetMx()
		if mx == nil || mx.Priority > math.MaxUint16 {
			return nil
		}
		if _, ok := dns.IsDomainName(mx.Exchange); !ok {
			return nil
		}
		return &dns.MX{
			Hdr:        dns.RR_Header{Name: rrName, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: ttl},
			Preference: uint16(mx.Priority),
			Mx:         dns.Fqdn(mx.Exchange),
		}
	case pb.DNSRecordType_TXT:
		return &dns.TXT{
			Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
			Txt: splitTXTChunks(r.GetValue()),
		}
	case pb.DNSRecordType_SRV:
		srv := r.GetSrv()
		if srv == nil || srv.Priority > math.MaxUint16 || srv.Weight > math.MaxUint16 || srv.Port > math.MaxUint16 {
			return nil
		}
		if _, ok := dns.IsDomainName(srv.Target); !ok {
			return nil
		}
		return &dns.SRV{
			Hdr:      dns.RR_Header{Name: rrName, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: ttl},
			Priority: uint16(srv.Priority),
			Weight:   uint16(srv.Weight),
			Port:     uint16(srv.Port),
			Target:   dns.Fqdn(srv.Target),
		}
	case pb.DNSRecordType_NS:
		val := strings.TrimSpace(r.GetValue())
		if val == "" {
			return nil
		}
		return &dns.NS{
			Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttl},
			Ns:  dns.Fqdn(val),
		}
	case pb.DNSRecordType_CAA:
		return buildCAARR(rrName, ttl, r)
	case pb.DNSRecordType_HTTPS:
		return buildSVCBOrHTTPSRR(rrName, ttl, dns.TypeHTTPS, r)
	case pb.DNSRecordType_SVCB:
		return buildSVCBOrHTTPSRR(rrName, ttl, dns.TypeSVCB, r)
	case pb.DNSRecordType_PTR:
		return buildPTRRR(rrName, ttl, r)
	case pb.DNSRecordType_TLSA:
		return buildTLSARR(rrName, ttl, r)
	case pb.DNSRecordType_SSHFP:
		return buildSSHFPRR(rrName, ttl, r)
	default:
		return nil
	}
}

// rrToPBRecord converts a wire dns.RR (from inbound AXFR/IXFR or RFC 2136 UPDATE)
// into a stored pb.DNSRecord. Returns nil for SOA or unsupported RR types.
func rrToPBRecord(zoneClean string, rr dns.RR) *pb.DNSRecord {
	if rr == nil {
		return nil
	}
	hdr := rr.Header()
	if hdr == nil || hdr.Rrtype == dns.TypeSOA {
		return nil
	}
	zoneFQDN := strings.ToLower(dns.Fqdn(zoneClean))
	ownerFQDN := strings.ToLower(dns.Fqdn(hdr.Name))
	if ownerFQDN != zoneFQDN && !strings.HasSuffix(ownerFQDN, "."+zoneFQDN) {
		return nil
	}
	relName := extractName(ownerFQDN, zoneFQDN)
	ttl := hdr.Ttl

	switch v := rr.(type) {
	case *dns.A:
		if v.A == nil || v.A.To4() == nil {
			return nil
		}
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_A, Ttl: ttl, Rdata: &pb.DNSRecord_Value{Value: v.A.To4().String()}}
	case *dns.AAAA:
		if v.AAAA == nil || v.AAAA.To4() != nil {
			return nil
		}
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_AAAA, Ttl: ttl, Rdata: &pb.DNSRecord_Value{Value: v.AAAA.String()}}
	case *dns.CNAME:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_CNAME, Ttl: ttl, Rdata: &pb.DNSRecord_Value{Value: trimDot(v.Target)}}
	case *dns.MX:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_MX, Ttl: ttl, Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{Priority: uint32(v.Preference), Exchange: trimDot(v.Mx)}}}
	case *dns.TXT:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_TXT, Ttl: ttl, Rdata: &pb.DNSRecord_Value{Value: strings.Join(v.Txt, "")}}
	case *dns.SRV:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_SRV, Ttl: ttl, Rdata: &pb.DNSRecord_Srv{Srv: &pb.SRVRecord{Priority: uint32(v.Priority), Weight: uint32(v.Weight), Port: uint32(v.Port), Target: trimDot(v.Target)}}}
	case *dns.NS:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_NS, Ttl: ttl, Rdata: &pb.DNSRecord_Value{Value: trimDot(v.Ns)}}
	case *dns.CAA:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_CAA, Ttl: ttl, Rdata: &pb.DNSRecord_Caa{Caa: &pb.CAARecord{Flags: uint32(v.Flag), Tag: v.Tag, Value: v.Value}}}
	case *dns.HTTPS:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_HTTPS, Ttl: ttl, Rdata: &pb.DNSRecord_Svcb{Svcb: svcbFromWire(v.Priority, v.Target, v.Value)}}
	case *dns.SVCB:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_SVCB, Ttl: ttl, Rdata: &pb.DNSRecord_Svcb{Svcb: svcbFromWire(v.Priority, v.Target, v.Value)}}
	case *dns.PTR:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_PTR, Ttl: ttl, Rdata: &pb.DNSRecord_Value{Value: trimDot(v.Ptr)}}
	case *dns.TLSA:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_TLSA, Ttl: ttl, Rdata: &pb.DNSRecord_Tlsa{Tlsa: &pb.TLSARecord{Usage: uint32(v.Usage), Selector: uint32(v.Selector), MatchingType: uint32(v.MatchingType), Certificate: strings.ToLower(v.Certificate)}}}
	case *dns.SSHFP:
		return &pb.DNSRecord{Zone: zoneClean, Name: relName, Type: pb.DNSRecordType_SSHFP, Ttl: ttl, Rdata: &pb.DNSRecord_Sshfp{Sshfp: &pb.SSHFPRecord{Algorithm: uint32(v.Algorithm), FpType: uint32(v.Type), Fingerprint: strings.ToLower(v.FingerPrint)}}}
	default:
		return nil
	}
}

func svcbFromWire(priority uint16, target string, kv []dns.SVCBKeyValue) *pb.SVCBRecord {
	params := make(map[string]string, len(kv))
	for _, p := range kv {
		params[p.Key().String()] = p.String()
	}
	if target == "" {
		target = "."
	} else if target != "." {
		target = trimDot(target)
	}
	return &pb.SVCBRecord{
		Priority: uint32(priority),
		Target:   target,
		Params:   params,
	}
}

func ownerToFQDN(zoneClean, relName string) string {
	relName = strings.TrimSpace(relName)
	if relName == "" || relName == "@" {
		return dns.Fqdn(zoneClean)
	}
	return dns.Fqdn(relName + "." + zoneClean)
}
