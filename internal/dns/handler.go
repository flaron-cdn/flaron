package dns

import (
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
)

const (
	maxCNAMEDepth       = 8
	maxTXTChunk         = 255
	maxQNAMELabels      = 64
	maxQNAMEWireLength  = 255
	defaultUDPRRLPerSec = 200
	maxUDPRRLBuckets    = 16384
)

// EdgeHealthProvider reports whether an edge IP is healthy.
type EdgeHealthProvider interface {
	IsEdgeHealthy(ip string) bool
}

// HandlerOption configures optional Handler behavior.
type HandlerOption func(*Handler)

// WithEdgeHealth adds health-checked routing to DNS responses.
func WithEdgeHealth(h EdgeHealthProvider) HandlerOption {
	return func(handler *Handler) {
		handler.health = h
	}
}

// WithUDPResponseRateLimit overrides the per-prefix UDP response rate limit
// (responses per second) and enables RRL on loopback addresses as well.
func WithUDPResponseRateLimit(perSec int) HandlerOption {
	return func(handler *Handler) {
		handler.rrl = newUDPRRL(perSec, true)
	}
}

// WithPoolHealthMonitor wires a live DNSPool health monitor into POOL resolution.
func WithPoolHealthMonitor(mon *PoolHealthMonitor) HandlerOption {
	return func(handler *Handler) {
		handler.poolHealth = mon
	}
}

// WithSecondarySyncer wires a SecondarySyncer so NOTIFY messages trigger syncs.
func WithSecondarySyncer(syncer *SecondarySyncer) HandlerOption {
	return func(handler *Handler) {
		handler.syncer = syncer
	}
}

// WithRecordMutator enables RFC 2136 TSIG-authenticated UPDATE requests on :53.
func WithRecordMutator(mutator RecordMutator) HandlerOption {
	return func(handler *Handler) {
		handler.mutator = mutator
	}
}

// WithAliasResolvers configures the recursive upstream resolvers used when
// flattening external ALIAS or apex CNAME targets.
func WithAliasResolvers(upstreams []string) HandlerOption {
	return func(handler *Handler) {
		if handler.alias == nil {
			handler.alias = newAliasResolver(upstreams)
		} else {
			handler.alias.setUpstreams(upstreams)
		}
	}
}

// Handler serves authoritative DNS responses from the in-memory config store.
type Handler struct {
	store      *config.Store
	geo        GeoLookup
	health     EdgeHealthProvider
	poolHealth *PoolHealthMonitor
	syncer     *SecondarySyncer
	mutator    RecordMutator
	alias      *aliasResolver
	forwarder  *dnsForwarder
	dnssec     *dnssecSignerCache
	logger     *slog.Logger
	rrl        *udpRRL
	poolSeq    atomic.Uint64
}

func NewHandler(store *config.Store, geo GeoLookup, logger *slog.Logger, opts ...HandlerOption) *Handler {
	h := &Handler{
		store:     store,
		geo:       geo,
		logger:    logger,
		rrl:       newUDPRRL(defaultUDPRRLPerSec, false),
		alias:     newAliasResolver(nil),
		forwarder: newDNSForwarder(),
		dnssec:    newDNSSECSignerCache(),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

type ownerStatus uint8

const (
	ownerNXDOMAIN ownerStatus = iota
	ownerExact
	ownerENT
	ownerWildcard
)

func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	// Dispatch RFC 1996 NOTIFY and RFC 2136 UPDATE before QUERY handling.
	switch r.Opcode {
	case dns.OpcodeNotify:
		h.handleNotify(w, r)
		return
	case dns.OpcodeUpdate:
		h.handleUpdate(w, r)
		return
	case dns.OpcodeQuery:
		// continue below
	default:
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = false
		m.Rcode = dns.RcodeNotImplemented
		h.writeReplyForZone(w, r, m, "", nil)
		return
	}

	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.Compress = true

	// RFC 1035: exactly one question required (MED-10).
	if len(r.Question) != 1 {
		m.Authoritative = false
		m.Rcode = dns.RcodeFormatError
		h.writeReplyForZone(w, r, m, "", nil)
		return
	}

	// RFC 6891 §6.1.3: reject unsupported EDNS versions with BADVERS (MED-10).
	if reqOpt := r.IsEdns0(); reqOpt != nil && reqOpt.Version() > 0 {
		m.Authoritative = false
		m.Rcode = dns.RcodeBadVers
		m.SetEdns0(1232, false)
		h.writeReplyForZone(w, r, m, "", nil)
		return
	}

	q := r.Question[0]
	// Reject non-IN query classes (MED-10).
	if q.Qclass != dns.ClassINET {
		m.Authoritative = false
		m.Rcode = dns.RcodeRefused
		h.writeReplyForZone(w, r, m, "", nil)
		return
	}

	// Cap QNAME length and label count to prevent deep-QNAME store.mu contention (HIGH-25).
	origQname := q.Name
	if len(origQname) > maxQNAMEWireLength || dns.CountLabel(origQname) > maxQNAMELabels {
		m.Authoritative = false
		m.Rcode = dns.RcodeFormatError
		h.writeReplyForZone(w, r, m, "", nil)
		return
	}

	// Validate EDNS0 Client Subnet (RFC 7871) before processing (MED-10).
	ecs, ecsValid := extractAndValidateECS(r)
	if !ecsValid {
		m.Authoritative = false
		m.Rcode = dns.RcodeFormatError
		h.writeReplyForZone(w, r, m, "", nil)
		return
	}

	qnameLower := strings.ToLower(origQname)
	zone := h.findZone(qnameLower)

	if zone == "" {
		m.Authoritative = false
		m.Rcode = dns.RcodeRefused
		h.writeReplyForZone(w, r, m, "", nil)
		return
	}

	zoneClean := trimDot(zone)
	zoneCfg, _ := h.store.GetDNSZone(zoneClean)

	// Outbound AXFR / IXFR zone transfers (TCP-only, CIDR + optional TSIG).
	if q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR {
		h.handleAXFR(w, r, zoneClean)
		return
	}

	// Extract the record name relative to the zone.
	// e.g., "app.example.com." in zone "example.com." → name "app"
	name := extractName(qnameLower, zone)

	// 0. Passthrough Authoritative NS / Subzone Forwarding (DNSForwardRule).
	if fwdRule := matchForwardRule(zoneCfg, name); fwdRule != nil {
		h.handleForward(r, m, zoneClean, fwdRule, origQname, q.Qtype, ecs)
		h.writeReplyForZone(w, r, m, zoneClean, zoneCfg)
		return
	}

	// 1. Subzone NS delegation cut precedence (RFC 1034 §4.3.2):
	// If an ancestor subzone or the queried non-apex name has NS records,
	// return a non-authoritative delegation referral (+ in-bailiwick glue).
	if name != "@" {
		if h.tryDelegation(m, zoneClean, name) {
			h.writeReplyForZone(w, r, m, zoneClean, zoneCfg)
			return
		}
	}

	// 2. Resolve owner via exact match, RFC 4592 Empty Non-Terminal (ENT),
	// or RFC 4592 closest-encloser wildcard synthesis.
	resolvedOwner, status := h.resolveOwner(zoneClean, name)
	switch status {
	case ownerNXDOMAIN:
		m.Rcode = dns.RcodeNameError
		h.appendAuthoritySOA(m, zoneClean)
		h.signResponse(r, m, zoneClean, origQname, q.Qtype, true, false)
		h.writeReplyForZone(w, r, m, zoneClean, zoneCfg)
		return
	case ownerENT:
		// Empty non-terminal exists (RFC 4592 §2.2.2): NOERROR + SOA (NODATA).
		h.appendAuthoritySOA(m, zoneClean)
		h.signResponse(r, m, zoneClean, origQname, q.Qtype, false, true)
		h.writeReplyForZone(w, r, m, zoneClean, zoneCfg)
		return
	}

	// 3. Explicit QTYPE=CNAME returns the CNAME RR without chasing.
	if q.Qtype == dns.TypeCNAME {
		h.handleCNAME(m, zoneClean, resolvedOwner, origQname)
		nodata := len(m.Answer) == 0
		if nodata {
			h.appendAuthoritySOA(m, zoneClean)
		}
		h.signResponse(r, m, zoneClean, origQname, q.Qtype, false, nodata)
		h.writeReplyForZone(w, r, m, zoneClean, zoneCfg)
		return
	}

	// 4. Apex CNAME Flattening (when enabled on zone) & RFC 1034 §3.6.2 CNAME handling.
	if cnameRecs := h.store.GetDNSRecords(zoneClean, resolvedOwner, pb.DNSRecordType_CNAME); len(cnameRecs) > 0 {
		if resolvedOwner == "@" && zoneCfg != nil && zoneCfg.CnameFlattening {
			// Flatten apex CNAME into live A/AAAA while preserving MX/TXT/NS/SOA/CAA/HTTPS/DNSKEY.
			if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
				h.resolveFlattenedTarget(m, zoneClean, origQname, cnameRecs[0].GetValue(), cnameRecs[0].Ttl, q.Qtype, w, ecs)
				nodata := len(m.Answer) == 0
				if nodata {
					h.appendAuthoritySOA(m, zoneClean)
				}
				h.signResponse(r, m, zoneClean, origQname, q.Qtype, false, nodata)
				h.writeReplyForZone(w, r, m, zoneClean, zoneCfg)
				return
			}
			// Non-A/AAAA apex queries fall through to step 5 so apex MX/TXT/NS/SOA/CAA/HTTPS work normally.
		} else if resolvedOwner != "@" || (q.Qtype != dns.TypeNS && q.Qtype != dns.TypeSOA && q.Qtype != dns.TypeDNSKEY) {
			h.resolveCNAMEChain(m, origQname, cnameRecs[0], q.Qtype, w, ecs)
			isNX := m.Rcode == dns.RcodeNameError
			isND := !isNX && len(m.Answer) == 0
			h.signResponse(r, m, zoneClean, origQname, q.Qtype, isNX, isND)
			h.writeReplyForZone(w, r, m, zoneClean, zoneCfg)
			return
		}
	}

	// 5. Direct authoritative answer generation for resolvedOwner.
	h.appendTypeAnswers(m, zoneClean, resolvedOwner, origQname, q.Qtype, w, ecs)
	nodata := len(m.Answer) == 0
	if nodata {
		// Owner exists (exact or wildcard) but has no records for Qtype: NODATA + SOA (RFC 2308).
		h.appendAuthoritySOA(m, zoneClean)
	}
	h.signResponse(r, m, zoneClean, origQname, q.Qtype, false, nodata)
	h.writeReplyForZone(w, r, m, zoneClean, zoneCfg)
}

func (h *Handler) writeReplyForZone(w dns.ResponseWriter, r, m *dns.Msg, zoneClean string, zoneCfg *pb.ZoneConfig) {
	// Per-prefix UDP Response Rate Limiting (GlobalSettings + optional per-zone override).
	if w != nil && w.LocalAddr() != nil && strings.HasPrefix(w.LocalAddr().Network(), "udp") {
		if udpAddr, ok := w.RemoteAddr().(*net.UDPAddr); ok && udpAddr != nil {
			var globalRRL, zoneRRL *pb.DNSRRLConfig
			if h.store != nil {
				if g := h.store.GetGlobalSettings(); g != nil {
					globalRRL = g.DnsRrl
				}
			}
			if zoneCfg != nil {
				zoneRRL = zoneCfg.RrlOverride
			}
			isError := m.Rcode != dns.RcodeSuccess
			switch h.rrl.check(udpAddr.IP, zoneClean, isError, globalRRL, zoneRRL) {
			case rrlDrop:
				return
			case rrlSlipTC:
				slip := new(dns.Msg)
				slip.SetReply(r)
				slip.Authoritative = false
				slip.Truncated = true
				_ = w.WriteMsg(slip)
				return
			}
		}
	}
	h.writeReply(w, r, m)
}

// writeReply enforces RFC 6891 EDNS0 OPT echoing and RFC 1035 UDP truncation
// (setting the TC bit cleanly when a UDP reply exceeds the client's buffer).
// Refused/error responses omit OPT (except BADVERS) to minimize UDP amplification.
func (h *Handler) writeReply(w dns.ResponseWriter, r, m *dns.Msg) {
	maxSize := 512
	suppressOPT := m.Rcode == dns.RcodeRefused ||
		m.Rcode == dns.RcodeServerFailure ||
		m.Rcode == dns.RcodeFormatError ||
		m.Rcode == dns.RcodeNotImplemented
	if !suppressOPT {
		if reqOpt := r.IsEdns0(); reqOpt != nil {
			if m.IsEdns0() == nil {
				m.SetEdns0(1232, false)
			}
			if sz := int(reqOpt.UDPSize()); sz > maxSize {
				maxSize = sz
			}
			if maxSize > 1232 {
				maxSize = 1232
			}
		}
	}
	if w.LocalAddr() != nil && strings.HasPrefix(w.LocalAddr().Network(), "udp") {
		m.Truncate(maxSize)
	}
	if err := w.WriteMsg(m); err != nil {
		if h.logger != nil {
			h.logger.Warn("dns write reply failed", "rcode", m.Rcode, "error", err)
		}
		if m.Rcode != dns.RcodeServerFailure {
			sf := new(dns.Msg)
			sf.SetRcode(r, dns.RcodeServerFailure)
			sf.Authoritative = false
			_ = w.WriteMsg(sf)
		}
	}
}

// resolveOwner implements RFC 4592 §2.2.1 closest-encloser wildcard matching
// while preserving Empty Non-Terminal (ENT) precedence.
func (h *Handler) resolveOwner(zoneClean, name string) (string, ownerStatus) {
	exact, ent := h.store.HasDNSOwner(zoneClean, name)
	if exact {
		return name, ownerExact
	}
	if ent {
		return "", ownerENT
	}

	// Walk proper parent suffixes of name to locate the closest encloser.
	// Per RFC 4592, only the wildcard directly below the closest encloser may
	// match; we must never walk past an existing exact/ENT ancestor.
	cur := name
	for {
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		anc := cur[idx+1:]
		if anc == "" {
			break
		}
		ancExact, ancENT := h.store.HasDNSOwner(zoneClean, anc)
		if ancExact || ancENT {
			wc := "*." + anc
			if wcExact, _ := h.store.HasDNSOwner(zoneClean, wc); wcExact {
				return wc, ownerWildcard
			}
			return "", ownerNXDOMAIN
		}
		cur = anc
	}

	// Closest encloser is the zone apex ("@").
	if wcExact, _ := h.store.HasDNSOwner(zoneClean, "*"); wcExact {
		return "*", ownerWildcard
	}
	return "", ownerNXDOMAIN
}

// resolveCNAMEChain emits the initial CNAME and chases in-zone CNAME targets
// up to maxCNAMEDepth hops (with cycle detection) per RFC 1034 §3.6.2.
func (h *Handler) resolveCNAMEChain(
	m *dns.Msg,
	origQname string,
	firstCNAME *pb.DNSRecord,
	qtype uint16,
	w dns.ResponseWriter,
	ecs *dns.EDNS0_SUBNET,
) {
	visited := map[string]struct{}{
		strings.ToLower(dns.Fqdn(origQname)): {},
	}

	curOwnerFQDN := origQname
	curCNAME := firstCNAME

	for depth := 0; depth < maxCNAMEDepth; depth++ {
		targetFQDN := dns.Fqdn(curCNAME.GetValue())
		if targetFQDN == "." {
			return
		}
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: curOwnerFQDN, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: h.effectiveTTL(curCNAME.Ttl)},
			Target: targetFQDN,
		})

		targetLower := strings.ToLower(targetFQDN)
		if _, seen := visited[targetLower]; seen {
			// Cycle detected — stop chasing cleanly.
			return
		}
		visited[targetLower] = struct{}{}

		targetZone := h.findZone(targetLower)
		if targetZone == "" {
			// External CNAME target: return CNAME only with NOERROR.
			return
		}
		targetZoneClean := trimDot(targetZone)
		targetName := extractName(targetLower, targetZone)

		// Stop chasing if target crosses a delegated subzone cut.
		if targetName != "@" && h.hasDelegationCut(targetZoneClean, targetName) {
			return
		}

		tOwner, tStatus := h.resolveOwner(targetZoneClean, targetName)
		switch tStatus {
		case ownerNXDOMAIN:
			m.Rcode = dns.RcodeNameError
			h.appendAuthoritySOA(m, targetZoneClean)
			return
		case ownerENT:
			h.appendAuthoritySOA(m, targetZoneClean)
			return
		}

		// If target is itself a CNAME, continue chasing.
		if tOwner != "@" || (qtype != dns.TypeNS && qtype != dns.TypeSOA) {
			if nextCNAMEs := h.store.GetDNSRecords(targetZoneClean, tOwner, pb.DNSRecordType_CNAME); len(nextCNAMEs) > 0 {
				curOwnerFQDN = targetFQDN
				curCNAME = nextCNAMEs[0]
				continue
			}
		}

		before := len(m.Answer)
		h.appendTypeAnswers(m, targetZoneClean, tOwner, targetFQDN, qtype, w, ecs)
		if len(m.Answer) == before {
			// Target exists but has no RRs for qtype: NODATA + target zone SOA.
			h.appendAuthoritySOA(m, targetZoneClean)
		}
		return
	}
}

func (h *Handler) appendTypeAnswers(
	m *dns.Msg,
	zoneClean, owner, rrName string,
	qtype uint16,
	w dns.ResponseWriter,
	ecs *dns.EDNS0_SUBNET,
) {
	switch qtype {
	case dns.TypeA:
		h.handleA(m, zoneClean, owner, rrName, w, ecs)
	case dns.TypeAAAA:
		h.handleAAAA(m, zoneClean, owner, rrName, w, ecs)
	case dns.TypeCNAME:
		h.handleCNAME(m, zoneClean, owner, rrName)
	case dns.TypeMX:
		h.handleMX(m, zoneClean, owner, rrName)
	case dns.TypeTXT:
		h.handleTXT(m, zoneClean, owner, rrName)
	case dns.TypeNS:
		if owner == "@" {
			h.handleApexNS(m, zoneClean, rrName)
		}
	case dns.TypeSRV:
		h.handleSRV(m, zoneClean, owner, rrName)
	case dns.TypeSOA:
		if owner == "@" {
			h.handleSOA(m, zoneClean, rrName)
		}
	case dns.TypeCAA:
		h.handleCAA(m, zoneClean, owner, rrName)
	case dns.TypeHTTPS:
		h.handleHTTPS(m, zoneClean, owner, rrName)
	case dns.TypeSVCB:
		h.handleSVCB(m, zoneClean, owner, rrName)
	case dns.TypePTR:
		h.handlePTR(m, zoneClean, owner, rrName)
	case dns.TypeTLSA:
		h.handleTLSA(m, zoneClean, owner, rrName)
	case dns.TypeSSHFP:
		h.handleSSHFP(m, zoneClean, owner, rrName)
	case dns.TypeDNSKEY:
		if owner == "@" {
			h.handleDNSKEY(m, zoneClean, rrName)
		}
	default:
		// Unsupported RR type on an existing owner → NODATA (handled by caller).
	}
}

func (h *Handler) effectiveTTLForZone(zoneClean string, ttl uint32) uint32 {
	if ttl > 0 {
		return ttl
	}
	if zoneClean != "" {
		if z, ok := h.store.GetDNSZone(zoneClean); ok && z != nil && z.DefaultTtl > 0 {
			return z.DefaultTtl
		}
	}
	if g := h.store.GetGlobalSettings(); g != nil && g.DefaultTtl > 0 {
		return g.DefaultTtl
	}
	return 300
}

func (h *Handler) effectiveTTL(ttl uint32) uint32 {
	return h.effectiveTTLForZone("", ttl)
}

// hasDelegationCut reports whether name or any proper ancestor of name inside
// zoneClean has subzone NS delegation records.
func (h *Handler) hasDelegationCut(zoneClean, name string) bool {
	labels := strings.Split(name, ".")
	for i := len(labels) - 1; i >= 0; i-- {
		candidate := strings.Join(labels[i:], ".")
		if len(h.store.GetDNSRecords(zoneClean, candidate, pb.DNSRecordType_NS)) > 0 {
			return true
		}
	}
	return false
}

// tryDelegation walks labels of name (from shallowest subzone down to name)
// looking for DNSRecordType_NS records. If found, populates a non-authoritative
// delegation referral in m.Ns (plus any in-zone A/AAAA glue in m.Extra).
func (h *Handler) tryDelegation(m *dns.Msg, zoneClean, name string) bool {
	labels := strings.Split(name, ".")
	for i := len(labels) - 1; i >= 0; i-- {
		candidate := strings.Join(labels[i:], ".")
		nsRecs := h.store.GetDNSRecords(zoneClean, candidate, pb.DNSRecordType_NS)
		if len(nsRecs) == 0 {
			continue
		}
		m.Authoritative = false
		ownerFQDN := dns.Fqdn(candidate + "." + zoneClean)
		seenGlue := make(map[string]struct{})
		for _, r := range nsRecs {
			nsHost := dns.Fqdn(r.GetValue())
			if nsHost == "." {
				continue
			}
			ttl := h.effectiveTTLForZone(zoneClean, r.Ttl)
			m.Ns = append(m.Ns, &dns.NS{
				Hdr: dns.RR_Header{Name: ownerFQDN, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttl},
				Ns:  nsHost,
			})
			h.appendInZoneGlue(m, zoneClean, nsHost, seenGlue)
		}
		return len(m.Ns) > 0
	}
	return false
}

func (h *Handler) appendInZoneGlue(m *dns.Msg, zoneClean, nsHost string, seen map[string]struct{}) {
	lowerHost := strings.ToLower(nsHost)
	lowerZoneFQDN := strings.ToLower(dns.Fqdn(zoneClean))
	if !strings.HasSuffix(lowerHost, "."+lowerZoneFQDN) && lowerHost != lowerZoneFQDN {
		return
	}
	if _, dup := seen[lowerHost]; dup {
		return
	}
	seen[lowerHost] = struct{}{}

	glueRel := extractName(lowerHost, lowerZoneFQDN)
	for _, ga := range h.store.GetDNSRecords(zoneClean, glueRel, pb.DNSRecordType_A) {
		if ip := net.ParseIP(ga.GetValue()); ip != nil && ip.To4() != nil {
			m.Extra = append(m.Extra, &dns.A{
				Hdr: dns.RR_Header{Name: nsHost, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: h.effectiveTTLForZone(zoneClean, ga.Ttl)},
				A:   ip.To4(),
			})
		}
	}
	for _, gaaaa := range h.store.GetDNSRecords(zoneClean, glueRel, pb.DNSRecordType_AAAA) {
		if ip := net.ParseIP(gaaaa.GetValue()); ip != nil && ip.To4() == nil {
			m.Extra = append(m.Extra, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: nsHost, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: h.effectiveTTLForZone(zoneClean, gaaaa.Ttl)},
				AAAA: ip,
			})
		}
	}
}

func (h *Handler) handleA(m *dns.Msg, zoneClean, owner, rrName string, w dns.ResponseWriter, ecs *dns.EDNS0_SUBNET) {
	h.appendAddressAnswers(m, zoneClean, owner, rrName, dns.TypeA, w, ecs, true)
}

func (h *Handler) handleAAAA(m *dns.Msg, zoneClean, owner, rrName string, w dns.ResponseWriter, ecs *dns.EDNS0_SUBNET) {
	h.appendAddressAnswers(m, zoneClean, owner, rrName, dns.TypeAAAA, w, ecs, true)
}

func (h *Handler) appendAddressAnswers(
	m *dns.Msg,
	zoneClean, owner, rrName string,
	qtype uint16,
	w dns.ResponseWriter,
	ecs *dns.EDNS0_SUBNET,
	allowAlias bool,
) {
	// 1. DYNA (GeoDNS) records take precedence.
	if dynaRecords := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_DYNA); len(dynaRecords) > 0 {
		h.handleDYNA(m, zoneClean, dynaRecords[0], rrName, qtype, w, ecs)
		return
	}

	// 2. Health-checked POOL records (WEIGHTED / FAILOVER / GEO_PROXIMITY).
	if poolRecords := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_POOL); len(poolRecords) > 0 {
		h.handlePOOL(m, zoneClean, poolRecords[0], rrName, qtype, w, ecs)
		return
	}

	// 3. ALIAS flattened target records.
	if allowAlias {
		if aliasRecords := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_ALIAS); len(aliasRecords) > 0 {
			h.resolveFlattenedTarget(m, zoneClean, rrName, aliasRecords[0].GetValue(), aliasRecords[0].Ttl, qtype, w, ecs)
			return
		}
	}

	// 4. Static A / AAAA records.
	if qtype == dns.TypeA {
		records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_A)
		for _, r := range records {
			ip := net.ParseIP(r.GetValue())
			if ip == nil || ip.To4() == nil {
				continue
			}
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: h.effectiveTTLForZone(zoneClean, r.Ttl)},
				A:   ip.To4(),
			})
		}
		return
	}
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_AAAA)
	for _, r := range records {
		ip := net.ParseIP(r.GetValue())
		if ip == nil || ip.To4() != nil {
			continue
		}
		m.Answer = append(m.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: rrName, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: h.effectiveTTLForZone(zoneClean, r.Ttl)},
			AAAA: ip,
		})
	}
}

func (h *Handler) handleDYNA(m *dns.Msg, zoneClean string, record *pb.DNSRecord, rrName string, qtype uint16, w dns.ResponseWriter, ecs *dns.EDNS0_SUBNET) {
	dyna := record.GetDyna()
	if dyna == nil {
		return
	}

	targets := dyna.Targets
	autoEdgeTargets := len(targets) == 0
	if autoEdgeTargets {
		targets = h.edgeNodeTargets()
	}
	targets, fallbackIPs, restricted := h.filterSovereignTargets(targets, dyna.FallbackIps, trimDot(strings.ToLower(rrName)))
	if restricted && len(targets) == 0 {
		fallbackIPs = nil
	}
	filtered := &pb.DYNARecord{Targets: targets, FallbackIps: fallbackIPs}

	var clientIP net.IP
	skipGeo := false
	ecsUsed := false
	if ecs != nil {
		if ecs.SourceNetmask == 0 {
			// RFC 7871 §7.1.2: /0 requests non-geo-targeted answer with scope 0.
			skipGeo = true
		} else if ecs.Address != nil {
			clientIP = ecs.Address
			ecsUsed = true
		}
	}
	if !skipGeo && clientIP == nil && w != nil && w.RemoteAddr() != nil {
		if addr, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			clientIP = addr.IP
		} else if addr, ok := w.RemoteAddr().(*net.TCPAddr); ok {
			clientIP = addr.IP
		}
	}

	var geo *GeoResult
	if !skipGeo && h.geo != nil && clientIP != nil {
		geo = h.geo.Lookup(clientIP)
	}

	selected, usedGeo := h.selectDYNAIPs(zoneClean, filtered, geo, autoEdgeTargets, qtype)

	ttl := h.effectiveTTLForZone(zoneClean, record.Ttl)
	if gs := h.store.GetGlobalSettings(); gs != nil && gs.GeodnsDynaTtl > 0 {
		if maxTTL := uint32(gs.GeodnsDynaTtl); ttl > maxTTL {
			ttl = maxTTL
		}
	} else if record.Ttl > 0 && ttl > 60 {
		ttl = 60
	}
	for _, ip := range selected {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		if qtype == dns.TypeA && parsed.To4() != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   parsed.To4(),
			})
		} else if qtype == dns.TypeAAAA && parsed.To4() == nil {
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: rrName, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: parsed,
			})
		}
	}

	if ecs != nil {
		var scope uint8
		if ecsUsed && geo != nil && usedGeo {
			scope = ecs.SourceNetmask
			if ecs.Family == 1 && scope > 24 {
				scope = 24
			} else if ecs.Family == 2 && scope > 56 {
				scope = 56
			}
		}
		appendECSReply(m, ecs, scope)
	}
}

func (h *Handler) dynaMaxIPsPerFamily() int {
	maxIPs := 2
	if gs := h.store.GetGlobalSettings(); gs != nil && gs.GeodnsMaxIpsPerFamily > 0 {
		maxIPs = int(gs.GeodnsMaxIpsPerFamily)
	}
	if maxIPs < 1 {
		return 1
	}
	if maxIPs > 4 {
		return 4
	}
	return maxIPs
}

func (h *Handler) targetCountries(t *pb.GeoTarget, edgeCountry map[string]string) map[string]struct{} {
	if t == nil {
		return nil
	}
	out := make(map[string]struct{}, len(t.Countries)+1)
	for _, c := range t.Countries {
		if cc := strings.ToUpper(strings.TrimSpace(c)); cc != "" {
			out[cc] = struct{}{}
		}
	}
	if t.Datacenter != "" {
		if cc := edgeCountry[strings.ToLower(strings.TrimSpace(t.Datacenter))]; cc != "" {
			out[cc] = struct{}{}
		}
	}
	return out
}

func sharesCountry(a, b map[string]struct{}) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for cc := range a {
		if _, ok := b[cc]; ok {
			return true
		}
	}
	return false
}

// selectDYNAIPs chooses the IPs for the requested family (A or AAAA).
// When GeoIP or DefaultDatacenter identifies a ranked datacenter order, it
// picks the highest-priority healthy datacenter and optionally fills up to
// GeodnsMaxIpsPerFamily (default 2, clamped 1..4) with healthy co-located
// datacenters sharing the primary datacenter's country (metro failover).
// Single-PoP countries return only that PoP's IPs.
func (h *Handler) selectDYNAIPs(zoneClean string, dyna *pb.DYNARecord, geo *GeoResult, autoEdgeTargets bool, qtype uint16) ([]string, bool) {
	ranked, matchedGeo := h.rankGeoTargets(zoneClean, dyna.Targets, geo, autoEdgeTargets)
	if matchedGeo {
		maxIPs := h.dynaMaxIPsPerFamily()
		edgeCountry := make(map[string]string)
		for _, n := range h.store.ListEdgeNodes() {
			if n != nil && n.Id != "" && n.Country != "" {
				edgeCountry[strings.ToLower(strings.TrimSpace(n.Id))] = strings.ToUpper(strings.TrimSpace(n.Country))
			}
		}

		// 1. Pick the first healthy DC with IPs of qtype, then append healthy
		// co-located DCs sharing its country up to maxIPs.
		for i, t := range ranked {
			primaryIPs := h.healthyFamilyIPs(t.Ips, qtype)
			if len(primaryIPs) == 0 {
				continue
			}
			seen := make(map[string]struct{}, maxIPs)
			selected := make([]string, 0, maxIPs)
			addIP := func(ip string) {
				if len(selected) >= maxIPs {
					return
				}
				if _, dup := seen[ip]; dup {
					return
				}
				seen[ip] = struct{}{}
				selected = append(selected, ip)
			}
			for _, ip := range primaryIPs {
				addIP(ip)
			}
			primaryCountries := h.targetCountries(t, edgeCountry)
			if len(selected) < maxIPs && len(primaryCountries) > 0 {
				for j := i + 1; j < len(ranked) && len(selected) < maxIPs; j++ {
					cand := ranked[j]
					if !sharesCountry(primaryCountries, h.targetCountries(cand, edgeCountry)) {
						continue
					}
					for _, ip := range h.healthyFamilyIPs(cand.Ips, qtype) {
						addIP(ip)
					}
				}
			}
			return selected, geo != nil
		}
		// 2. Fallback to healthy FallbackIps if no target DC had healthy IPs for qtype.
		if ips := h.healthyFamilyIPs(dyna.FallbackIps, qtype); len(ips) > 0 {
			return ips, geo != nil
		}
		// 3. All DCs unhealthy: return the primary ranked DC's IPs for qtype (better than empty).
		for _, t := range ranked {
			if ips := familyIPs(t.Ips, qtype); len(ips) > 0 {
				return ips, geo != nil
			}
		}
		return familyIPs(dyna.FallbackIps, qtype), geo != nil
	}

	fallback := dyna.FallbackIps
	if len(fallback) == 0 {
		fallback = allTargetIPs(dyna.Targets)
	}
	if ips := h.healthyFamilyIPs(fallback, qtype); len(ips) > 0 {
		return ips, false
	}
	return familyIPs(fallback, qtype), false
}

// rankGeoTargets orders candidate GeoTargets by proximity/priority for geo
// (consulting explicit target tags, cluster GeoRoutingConfig, EdgeNode geo
// metadata, and DefaultDatacenter). Returns matchedGeo=true if at least one
// geo/default-DC rule selected a primary datacenter.
func (h *Handler) rankGeoTargets(zoneClean string, targets []*pb.GeoTarget, geo *GeoResult, autoEdgeTargets bool) ([]*pb.GeoTarget, bool) {
	if len(targets) == 0 {
		return nil, false
	}

	ranked := make([]*pb.GeoTarget, 0, len(targets))
	seen := make(map[*pb.GeoTarget]struct{}, len(targets))
	add := func(t *pb.GeoTarget) {
		if t == nil {
			return
		}
		if _, ok := seen[t]; ok {
			return
		}
		seen[t] = struct{}{}
		ranked = append(ranked, t)
	}

	matched := false
	if geo != nil {
		// 1. Explicit custom DYNA target country tags.
		if !autoEdgeTargets {
			for _, t := range targets {
				if hasStringFold(t.Countries, geo.CountryCode) {
					add(t)
					matched = true
				}
			}
		}

		// 2. Per-zone GeoRoutingOverride or Cluster-wide GeoRoutingConfig rules (country first, then continent, ascending priority).
		for _, t := range h.matchGeoRoutingTargets(zoneClean, targets, geo) {
			add(t)
			matched = true
		}

		// 3. Explicit custom DYNA target continent tags.
		if !autoEdgeTargets {
			for _, t := range targets {
				if hasStringFold(t.Continents, geo.Continent) {
					add(t)
					matched = true
				}
			}
		}

		// 4. EdgeNode country metadata (for auto-edge targets or targets referencing registered EdgeNodes).
		for _, t := range targets {
			countries, _ := h.targetEdgeGeo(t)
			if hasStringFold(countries, geo.CountryCode) {
				add(t)
				matched = true
			}
		}

		// 5. EdgeNode continent metadata.
		for _, t := range targets {
			_, continents := h.targetEdgeGeo(t)
			if hasStringFold(continents, geo.Continent) {
				add(t)
				matched = true
			}
		}
	}

	// 6. DefaultDatacenter fallback: Zone.DefaultDatacenter -> Zone.GeoRoutingOverride.DefaultDatacenter -> Cluster DefaultDatacenter.
	if defaultDC := h.effectiveDefaultDatacenter(zoneClean); defaultDC != "" {
		if t := findTargetByDatacenter(targets, defaultDC); t != nil {
			add(t)
			matched = true
		}
	}

	if !matched {
		return nil, false
	}

	// Append remaining targets strictly as failover candidates if higher-priority DCs are unhealthy.
	for _, t := range targets {
		add(t)
	}
	return ranked, true
}

func (h *Handler) targetEdgeGeo(t *pb.GeoTarget) (countries, continents []string) {
	if len(t.Countries) > 0 || len(t.Continents) > 0 {
		return t.Countries, t.Continents
	}
	if n, ok := h.store.GetEdgeNode(t.Datacenter); ok && n != nil {
		if n.Country != "" {
			countries = []string{n.Country}
		}
		if n.Continent != "" {
			continents = []string{n.Continent}
		}
		return countries, continents
	}
	if len(t.Ips) > 0 {
		ipToNode := h.edgeNodeByIP()
		for _, rawIP := range t.Ips {
			addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
			if err != nil {
				continue
			}
			if n, ok := ipToNode[addr.Unmap()]; ok && n != nil {
				if n.Country != "" {
					countries = append(countries, n.Country)
				}
				if n.Continent != "" {
					continents = append(continents, n.Continent)
				}
				if len(countries) > 0 || len(continents) > 0 {
					return countries, continents
				}
			}
		}
	}
	return countries, continents
}

func (h *Handler) edgeNodeByIP() map[netip.Addr]*pb.EdgeNode {
	nodes := h.store.ListEdgeNodes()
	m := make(map[netip.Addr]*pb.EdgeNode, len(nodes)*2)
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(n.PublicIp)); err == nil {
			m[addr.Unmap()] = n
		}
		if addr6, err := netip.ParseAddr(strings.TrimSpace(n.PublicIpv6)); err == nil {
			m[addr6.Unmap()] = n
		}
	}
	return m
}

func hasStringFold(list []string, target string) bool {
	if target == "" {
		return false
	}
	for _, v := range list {
		if strings.EqualFold(v, target) {
			return true
		}
	}
	return false
}

func (h *Handler) effectiveGeoRouting(zoneClean string) *pb.GeoRoutingConfig {
	if zoneClean != "" {
		if z, ok := h.store.GetDNSZone(zoneClean); ok && z != nil && z.GeoRoutingOverride != nil && len(z.GeoRoutingOverride.Rules) > 0 {
			return z.GeoRoutingOverride
		}
	}
	return h.store.GetGeoRouting()
}

func (h *Handler) effectiveDefaultDatacenter(zoneClean string) string {
	if zoneClean != "" {
		if z, ok := h.store.GetDNSZone(zoneClean); ok && z != nil {
			if dc := strings.TrimSpace(z.DefaultDatacenter); dc != "" {
				return dc
			}
			if z.GeoRoutingOverride != nil {
				if dc := strings.TrimSpace(z.GeoRoutingOverride.DefaultDatacenter); dc != "" {
					return dc
				}
			}
		}
	}
	if geoCfg := h.store.GetGeoRouting(); geoCfg != nil {
		return strings.TrimSpace(geoCfg.DefaultDatacenter)
	}
	return ""
}

func (h *Handler) matchGeoRoutingTargets(zoneClean string, targets []*pb.GeoTarget, geo *GeoResult) []*pb.GeoTarget {
	geoCfg := h.effectiveGeoRouting(zoneClean)
	if geoCfg == nil || len(geoCfg.Rules) == 0 {
		return nil
	}
	rules := make([]*pb.GeoRoutingRule, len(geoCfg.Rules))
	copy(rules, geoCfg.Rules)
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].Priority < rules[j].Priority
	})

	var countryMatches []*pb.GeoTarget
	var continentMatches []*pb.GeoTarget
	for _, rule := range rules {
		if rule.Datacenter == "" {
			continue
		}
		target := findTargetByDatacenter(targets, rule.Datacenter)
		if target == nil {
			continue
		}
		hasCountry := rule.Country != ""
		hasContinent := rule.Continent != ""
		if hasCountry {
			if !strings.EqualFold(rule.Country, geo.CountryCode) {
				continue
			}
			if hasContinent && !strings.EqualFold(rule.Continent, geo.Continent) {
				continue
			}
			countryMatches = append(countryMatches, target)
			continue
		}
		if hasContinent && strings.EqualFold(rule.Continent, geo.Continent) {
			continentMatches = append(continentMatches, target)
		}
	}
	return append(countryMatches, continentMatches...)
}

func familyIPs(ips []string, qtype uint16) []string {
	out := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		if qtype == dns.TypeA && parsed.To4() == nil {
			continue
		}
		if qtype == dns.TypeAAAA && parsed.To4() != nil {
			continue
		}
		canon := parsed.String()
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func (h *Handler) healthyFamilyIPs(ips []string, qtype uint16) []string {
	fam := familyIPs(ips, qtype)
	if h.health == nil || len(fam) == 0 {
		return fam
	}
	out := make([]string, 0, len(fam))
	for _, ip := range fam {
		if h.health.IsEdgeHealthy(ip) {
			out = append(out, ip)
		}
	}
	return out
}

func extractAndValidateECS(r *dns.Msg) (*dns.EDNS0_SUBNET, bool) {
	if r == nil {
		return nil, true
	}
	opt := r.IsEdns0()
	if opt == nil {
		return nil, true
	}
	for _, o := range opt.Option {
		if ecs, ok := o.(*dns.EDNS0_SUBNET); ok {
			// RFC 7871 §6: client requests must have SourceScope == 0, valid
			// address family (1=IPv4, 2=IPv6), valid netmask bounds, and matching IP.
			if ecs.SourceScope != 0 {
				return nil, false
			}
			switch ecs.Family {
			case 1: // IPv4
				if ecs.SourceNetmask > 32 {
					return nil, false
				}
				if ecs.SourceNetmask > 0 && (ecs.Address == nil || ecs.Address.To4() == nil) {
					return nil, false
				}
			case 2: // IPv6
				if ecs.SourceNetmask > 128 {
					return nil, false
				}
				if ecs.SourceNetmask > 0 && ecs.Address == nil {
					return nil, false
				}
			default:
				return nil, false
			}
			return ecs, true
		}
	}
	return nil, true
}

func appendECSReply(m *dns.Msg, reqECS *dns.EDNS0_SUBNET, scope uint8) {
	replyECS := &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        reqECS.Family,
		SourceNetmask: reqECS.SourceNetmask,
		SourceScope:   scope,
		Address:       reqECS.Address,
	}
	if opt := m.IsEdns0(); opt != nil {
		opt.Option = append(opt.Option, replyECS)
		return
	}
	opt := &dns.OPT{
		Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232},
		Option: []dns.EDNS0{
			replyECS,
		},
	}
	m.Extra = append(m.Extra, opt)
}

// filterSovereignTargets filters candidate GeoTargets and FallbackIps against
// the effective Edge Sovereignty policy for domain (covering DomainConfig,
// SovereigntyPolicyGroup, legacy allowed_edges, ZoneConfig inheritance, and
// GlobalSettings default). Returns restricted=true when an ALLOW or DENY policy
// was applied; callers fail closed when restricted && len(targets) == 0.
func (h *Handler) filterSovereignTargets(targets []*pb.GeoTarget, fallbackIPs []string, domain string) ([]*pb.GeoTarget, []string, bool) {
	eff := h.store.ResolveEffectiveSovereignty(domain)
	if !eff.IsRestricted() {
		return targets, fallbackIPs, false
	}
	policy := eff.Policy
	ipToNode := h.edgeNodeByIP()

	filtered := make([]*pb.GeoTarget, 0, len(targets))
	for _, t := range targets {
		if t == nil {
			continue
		}
		if kept := h.filterGeoTargetBySovereignty(policy, t, ipToNode); kept != nil {
			filtered = append(filtered, kept)
		}
	}

	if len(fallbackIPs) == 0 || len(filtered) == 0 {
		return filtered, nil, true
	}

	safeFallback := make([]string, 0, len(fallbackIPs))
	for _, raw := range fallbackIPs {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		norm := addr.Unmap()
		if n, found := ipToNode[norm]; found {
			if config.AllowsNode(policy, n) {
				safeFallback = append(safeFallback, raw)
			}
			continue
		}
		if h.geo != nil {
			if g := h.geo.Lookup(net.IP(norm.AsSlice())); g != nil && (g.CountryCode != "" || g.Continent != "") {
				if config.AllowsNode(policy, &pb.EdgeNode{Country: g.CountryCode, Continent: g.Continent}) {
					safeFallback = append(safeFallback, raw)
				}
				continue
			}
		}
		if config.AllowsNode(policy, nil) {
			safeFallback = append(safeFallback, raw)
		}
	}
	return filtered, safeFallback, true
}

// filterGeoTargetBySovereignty evaluates a single GeoTarget against policy.
//  1. Exact EdgeNode.Id match via GetEdgeNode(t.Datacenter).
//  2. For legacy/static DC labels (e.g. "toronto"/"sydney") that do not match an
//     EdgeNode.Id directly, resolves each IP in t.Ips against registered EdgeNode
//     public IPv4/IPv6 addresses (falling back to GeoIP lookup or target tags),
//     returning a shallow copy containing only compliant IPs (or nil if none).
func (h *Handler) filterGeoTargetBySovereignty(policy *pb.EdgeSovereigntyPolicy, t *pb.GeoTarget, ipToNode map[netip.Addr]*pb.EdgeNode) *pb.GeoTarget {
	if node, ok := h.store.GetEdgeNode(t.Datacenter); ok && node != nil {
		if config.AllowsNode(policy, node) {
			return t
		}
		return nil
	}

	if len(t.Ips) == 0 {
		if h.geoTargetTagsAllowedBySovereignty(policy, t) {
			return t
		}
		return nil
	}

	keptIPs := make([]string, 0, len(t.Ips))
	for _, rawIP := range t.Ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			continue
		}
		norm := addr.Unmap()
		if n, found := ipToNode[norm]; found {
			if config.AllowsNode(policy, n) {
				keptIPs = append(keptIPs, rawIP)
			}
			continue
		}
		if h.geo != nil {
			if g := h.geo.Lookup(net.IP(norm.AsSlice())); g != nil && (g.CountryCode != "" || g.Continent != "") {
				if config.AllowsNode(policy, &pb.EdgeNode{Id: t.Datacenter, Country: g.CountryCode, Continent: g.Continent}) {
					keptIPs = append(keptIPs, rawIP)
				}
				continue
			}
		}
		if h.geoTargetTagsAllowedBySovereignty(policy, t) {
			keptIPs = append(keptIPs, rawIP)
		}
	}
	if len(keptIPs) == 0 {
		return nil
	}
	if len(keptIPs) == len(t.Ips) {
		return t
	}
	return &pb.GeoTarget{
		Datacenter: t.Datacenter,
		Ips:        keptIPs,
		Continents: t.Continents,
		Countries:  t.Countries,
	}
}

func (h *Handler) geoTargetTagsAllowedBySovereignty(policy *pb.EdgeSovereigntyPolicy, t *pb.GeoTarget) bool {
	synth := &pb.EdgeNode{Id: t.Datacenter}
	if len(t.Countries) == 0 && len(t.Continents) == 0 {
		return config.AllowsNode(policy, synth)
	}
	if policy.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW {
		if config.AllowsNode(policy, synth) {
			return true
		}
		for _, c := range t.Countries {
			if config.AllowsNode(policy, &pb.EdgeNode{Id: t.Datacenter, Country: c}) {
				return true
			}
		}
		for _, cont := range t.Continents {
			if config.AllowsNode(policy, &pb.EdgeNode{Id: t.Datacenter, Continent: cont}) {
				return true
			}
		}
		return false
	}
	// DENY mode: reject if ID or any country/continent tag is denied.
	if !config.AllowsNode(policy, &pb.EdgeNode{Id: t.Datacenter, Country: "ZZ", Continent: "ZZ"}) {
		return false
	}
	for _, c := range t.Countries {
		if !config.AllowsNode(policy, &pb.EdgeNode{Id: t.Datacenter, Country: c}) {
			return false
		}
	}
	for _, cont := range t.Continents {
		if !config.AllowsNode(policy, &pb.EdgeNode{Id: t.Datacenter, Continent: cont}) {
			return false
		}
	}
	return true
}

// edgeNodeTargets builds GeoTargets from live EdgeNode entries in the store.
// Used when a DYNA record has no static targets — DNS is driven by the cluster's
// registered edge nodes instead.
func (h *Handler) edgeNodeTargets() []*pb.GeoTarget {
	nodes := h.store.ListEdgeNodes()
	nonDraining := make([]*pb.EdgeNode, 0, len(nodes))
	for _, n := range nodes {
		if n.PublicIp == "" {
			continue
		}
		if !n.Draining {
			nonDraining = append(nonDraining, n)
		}
	}
	// Fail-open to all registered nodes only if every node is marked draining,
	// so DNS responses never go empty during an unexpected fleet-wide drain.
	source := nonDraining
	if len(source) == 0 {
		source = nodes
	}
	targets := make([]*pb.GeoTarget, 0, len(source))
	for _, n := range source {
		if n.PublicIp == "" {
			continue
		}
		gt := &pb.GeoTarget{
			Datacenter: n.Id,
			Ips:        make([]string, 0, 2),
			Continents: make([]string, 0, 1),
			Countries:  make([]string, 0, 1),
		}
		gt.Ips = append(gt.Ips, n.PublicIp)
		if n.PublicIpv6 != "" {
			gt.Ips = append(gt.Ips, n.PublicIpv6)
		}
		if n.Continent != "" {
			gt.Continents = append(gt.Continents, n.Continent)
		}
		if n.Country != "" {
			gt.Countries = append(gt.Countries, n.Country)
		}
		targets = append(targets, gt)
	}
	sort.Slice(targets, func(i, j int) bool {
		return targets[i].Datacenter < targets[j].Datacenter
	})
	return targets
}

func findTargetByDatacenter(targets []*pb.GeoTarget, dc string) *pb.GeoTarget {
	for _, t := range targets {
		if strings.EqualFold(t.Datacenter, dc) {
			return t
		}
	}
	return nil
}

// allTargetIPs collects all IPs from all GeoTargets. Used as a synthesized
// fallback when DYNARecord.FallbackIps is empty (e.g., records created by
// configimport which sets only Datacenter and Ips on each target).
func allTargetIPs(targets []*pb.GeoTarget) []string {
	n := 0
	for _, t := range targets {
		n += len(t.Ips)
	}
	ips := make([]string, 0, n)
	for _, t := range targets {
		ips = append(ips, t.Ips...)
	}
	return ips
}

func (h *Handler) handleCNAME(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_CNAME)
	for _, r := range records {
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: rrName, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: h.effectiveTTLForZone(zoneClean, r.Ttl)},
			Target: dns.Fqdn(r.GetValue()),
		})
	}
}

func (h *Handler) handleMX(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_MX)
	for _, r := range records {
		mx := r.GetMx()
		if mx == nil || mx.Priority > math.MaxUint16 {
			continue
		}
		if _, ok := dns.IsDomainName(mx.Exchange); !ok {
			continue
		}
		m.Answer = append(m.Answer, &dns.MX{
			Hdr:        dns.RR_Header{Name: rrName, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: h.effectiveTTLForZone(zoneClean, r.Ttl)},
			Preference: uint16(mx.Priority),
			Mx:         dns.Fqdn(mx.Exchange),
		})
	}
}

func (h *Handler) handleTXT(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_TXT)
	for _, r := range records {
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: h.effectiveTTLForZone(zoneClean, r.Ttl)},
			Txt: splitTXTChunks(r.GetValue()),
		})
	}
}

// splitTXTChunks splits a TXT string into RFC 1035 <=255-byte character-strings
// so long records (e.g., 2048-bit DKIM keys) pack cleanly on the wire.
func splitTXTChunks(s string) []string {
	if len(s) <= maxTXTChunk {
		return []string{s}
	}
	chunks := make([]string, 0, (len(s)+maxTXTChunk-1)/maxTXTChunk)
	for len(s) > maxTXTChunk {
		chunks = append(chunks, s[:maxTXTChunk])
		s = s[maxTXTChunk:]
	}
	if len(s) > 0 {
		chunks = append(chunks, s)
	}
	return chunks
}

func (h *Handler) handleSRV(m *dns.Msg, zoneClean, owner, rrName string) {
	records := h.store.GetDNSRecords(zoneClean, owner, pb.DNSRecordType_SRV)
	for _, r := range records {
		srv := r.GetSrv()
		if srv == nil || srv.Priority > math.MaxUint16 || srv.Weight > math.MaxUint16 || srv.Port > math.MaxUint16 {
			continue
		}
		if _, ok := dns.IsDomainName(srv.Target); !ok {
			continue
		}
		m.Answer = append(m.Answer, &dns.SRV{
			Hdr:      dns.RR_Header{Name: rrName, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: h.effectiveTTLForZone(zoneClean, r.Ttl)},
			Priority: uint16(srv.Priority),
			Weight:   uint16(srv.Weight),
			Port:     uint16(srv.Port),
			Target:   dns.Fqdn(srv.Target),
		})
	}
}

// handleApexNS answers authoritative apex QTYPE=NS queries in m.Answer
// (RFC 1034) and attaches in-bailiwick glue A/AAAA records in m.Extra.
func (h *Handler) handleApexNS(m *dns.Msg, zoneClean, rrName string) {
	zoneConfig, ok := h.store.GetDNSZone(zoneClean)
	if !ok {
		return
	}

	seen := make(map[string]struct{})
	seenGlue := make(map[string]struct{})
	for _, ns := range zoneConfig.Nameservers {
		fqdn := dns.Fqdn(ns)
		if fqdn == "." {
			continue
		}
		key := strings.ToLower(fqdn)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		m.Answer = append(m.Answer, &dns.NS{
			Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 86400},
			Ns:  fqdn,
		})
		h.appendInZoneGlue(m, zoneClean, fqdn, seenGlue)
	}
	for _, r := range h.store.GetDNSRecords(zoneClean, "@", pb.DNSRecordType_NS) {
		fqdn := dns.Fqdn(r.GetValue())
		if fqdn == "." {
			continue
		}
		key := strings.ToLower(fqdn)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		m.Answer = append(m.Answer, &dns.NS{
			Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: h.effectiveTTLForZone(zoneClean, r.Ttl)},
			Ns:  fqdn,
		})
		h.appendInZoneGlue(m, zoneClean, fqdn, seenGlue)
	}
}

func (h *Handler) buildSOA(zoneClean, rrName string) *dns.SOA {
	zoneConfig, ok := h.store.GetDNSZone(zoneClean)
	if !ok {
		return nil
	}
	ttl := zoneConfig.MinTtl
	if ttl == 0 {
		ttl = h.effectiveTTLForZone(zoneClean, 0)
	}
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: rrName, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:      dns.Fqdn(zoneConfig.PrimaryNs),
		Mbox:    dns.Fqdn(strings.ReplaceAll(zoneConfig.AdminEmail, "@", ".")),
		Serial:  zoneConfig.Serial,
		Refresh: zoneConfig.Refresh,
		Retry:   zoneConfig.Retry,
		Expire:  zoneConfig.Expire,
		Minttl:  ttl,
	}
}

func (h *Handler) handleSOA(m *dns.Msg, zoneClean, rrName string) {
	if soa := h.buildSOA(zoneClean, rrName); soa != nil {
		m.Answer = append(m.Answer, soa)
	}
}

func (h *Handler) appendAuthoritySOA(m *dns.Msg, zoneClean string) {
	if soa := h.buildSOA(zoneClean, dns.Fqdn(zoneClean)); soa != nil {
		m.Ns = append(m.Ns, soa)
	}
}

// findZone finds the longest matching zone for a lowercased query name.
func (h *Handler) findZone(qname string) string {
	name := qname
	for {
		if _, ok := h.store.GetDNSZone(trimDot(name)); ok {
			return name
		}
		idx := strings.IndexByte(name, '.')
		if idx < 0 {
			break
		}
		name = name[idx+1:]
		if name == "" || name == "." {
			break
		}
	}
	return ""
}

// extractName returns the name relative to the zone.
// e.g., "app.example.com." relative to "example.com." → "app"
// "example.com." relative to "example.com." → "@"
func extractName(qname, zone string) string {
	if qname == zone {
		return "@"
	}
	rel := strings.TrimSuffix(qname, "."+zone)
	if rel == qname {
		return "@"
	}
	return rel
}

func trimDot(s string) string {
	return strings.TrimSuffix(s, ".")
}
