package dns

import (
	"log/slog"
	"net"
	"sort"
	"strings"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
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

// Handler serves authoritative DNS responses from the in-memory config store.
type Handler struct {
	store  *config.Store
	geo    GeoLookup
	health EdgeHealthProvider
	logger *slog.Logger
}

func NewHandler(store *config.Store, geo GeoLookup, logger *slog.Logger, opts ...HandlerOption) *Handler {
	h := &Handler{
		store:  store,
		geo:    geo,
		logger: logger,
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.Compress = true

	if len(r.Question) == 0 {
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
		return
	}

	q := r.Question[0]
	qname := strings.ToLower(q.Name)
	zone := h.findZone(qname)

	if zone == "" {
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
		return
	}

	// Extract the record name relative to the zone.
	// e.g., "app.example.com." in zone "example.com." → name "app"
	name := extractName(qname, zone)

	// Check for subzone NS delegation cuts (RFC 1034): if an ancestor subzone
	// or the queried non-apex name has NS records, return a delegation referral.
	if name != "@" {
		if h.tryDelegation(m, zone, name) {
			_ = w.WriteMsg(m)
			return
		}
	}

	switch q.Qtype {
	case dns.TypeA:
		h.handleA(m, zone, name, qname, w)
	case dns.TypeAAAA:
		h.handleAAAA(m, zone, name, qname, w)
	case dns.TypeCNAME:
		h.handleCNAME(m, zone, name, qname)
	case dns.TypeMX:
		h.handleMX(m, zone, name, qname)
	case dns.TypeTXT:
		h.handleTXT(m, zone, name, qname)
	case dns.TypeNS:
		h.handleNS(m, zone, name, qname)
	case dns.TypeSRV:
		h.handleSRV(m, zone, name, qname)
	case dns.TypeSOA:
		h.handleSOA(m, zone, qname)
	default:
		// Return empty answer (NOERROR with no records) for unsupported types
	}

	_ = w.WriteMsg(m)
}

func (h *Handler) effectiveTTL(ttl uint32) uint32 {
	if ttl > 0 {
		return ttl
	}
	if g := h.store.GetGlobalSettings(); g != nil && g.DefaultTtl > 0 {
		return g.DefaultTtl
	}
	return 300
}

// tryDelegation walks labels of name (from shallowest subzone down to name)
// looking for DNSRecordType_NS records. If found, populates a non-authoritative
// delegation referral in m.Ns (plus any in-zone A/AAAA glue in m.Extra).
func (h *Handler) tryDelegation(m *dns.Msg, zone, name string) bool {
	zoneClean := trimDot(zone)
	labels := strings.Split(name, ".")
	for i := len(labels) - 1; i >= 0; i-- {
		candidate := strings.Join(labels[i:], ".")
		nsRecs := h.store.GetDNSRecords(zoneClean, candidate, pb.DNSRecordType_NS)
		if len(nsRecs) == 0 {
			continue
		}
		m.Authoritative = false
		ownerFQDN := dns.Fqdn(candidate + "." + zoneClean)
		for _, r := range nsRecs {
			nsHost := dns.Fqdn(r.GetValue())
			if nsHost == "." {
				continue
			}
			ttl := h.effectiveTTL(r.Ttl)
			m.Ns = append(m.Ns, &dns.NS{
				Hdr: dns.RR_Header{Name: ownerFQDN, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttl},
				Ns:  nsHost,
			})
			// Attach in-zone glue A/AAAA records if present.
			if strings.HasSuffix(strings.ToLower(nsHost), "."+strings.ToLower(dns.Fqdn(zoneClean))) {
				glueRel := extractName(strings.ToLower(nsHost), strings.ToLower(dns.Fqdn(zoneClean)))
				for _, ga := range h.store.GetDNSRecords(zoneClean, glueRel, pb.DNSRecordType_A) {
					if ip := net.ParseIP(ga.GetValue()); ip != nil && ip.To4() != nil {
						m.Extra = append(m.Extra, &dns.A{
							Hdr: dns.RR_Header{Name: nsHost, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: h.effectiveTTL(ga.Ttl)},
							A:   ip.To4(),
						})
					}
				}
				for _, gaaaa := range h.store.GetDNSRecords(zoneClean, glueRel, pb.DNSRecordType_AAAA) {
					if ip := net.ParseIP(gaaaa.GetValue()); ip != nil && ip.To4() == nil {
						m.Extra = append(m.Extra, &dns.AAAA{
							Hdr:  dns.RR_Header{Name: nsHost, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: h.effectiveTTL(gaaaa.Ttl)},
							AAAA: ip,
						})
					}
				}
			}
		}
		return len(m.Ns) > 0
	}
	return false
}

func (h *Handler) handleA(m *dns.Msg, zone, name, qname string, w dns.ResponseWriter) {
	// Check for DYNA (GeoDNS) records first
	dynaRecords := h.store.GetDNSRecords(trimDot(zone), name, pb.DNSRecordType_DYNA)
	if len(dynaRecords) > 0 {
		h.handleDYNA(m, dynaRecords[0], qname, dns.TypeA, w)
		return
	}

	records := h.store.GetDNSRecords(trimDot(zone), name, pb.DNSRecordType_A)
	for _, r := range records {
		ip := net.ParseIP(r.GetValue())
		if ip == nil {
			continue
		}
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: h.effectiveTTL(r.Ttl)},
			A:   ip,
		})
	}
}

func (h *Handler) handleAAAA(m *dns.Msg, zone, name, qname string, w dns.ResponseWriter) {
	dynaRecords := h.store.GetDNSRecords(trimDot(zone), name, pb.DNSRecordType_DYNA)
	if len(dynaRecords) > 0 {
		h.handleDYNA(m, dynaRecords[0], qname, dns.TypeAAAA, w)
		return
	}

	records := h.store.GetDNSRecords(trimDot(zone), name, pb.DNSRecordType_AAAA)
	for _, r := range records {
		ip := net.ParseIP(r.GetValue())
		if ip == nil {
			continue
		}
		m.Answer = append(m.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: qname, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: h.effectiveTTL(r.Ttl)},
			AAAA: ip,
		})
	}
}

func (h *Handler) handleDYNA(m *dns.Msg, record *pb.DNSRecord, qname string, qtype uint16, w dns.ResponseWriter) {
	dyna := record.GetDyna()
	if dyna == nil {
		return
	}

	targets := dyna.Targets
	autoEdgeTargets := len(targets) == 0
	if autoEdgeTargets {
		targets = h.edgeNodeTargets()
	}
	targets = h.filterAllowedEdges(targets, trimDot(qname))
	filtered := &pb.DYNARecord{Targets: targets, FallbackIps: dyna.FallbackIps}

	var clientIP net.IP
	if addr, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		clientIP = addr.IP
	} else if addr, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		clientIP = addr.IP
	}

	ordered := h.orderByGeo(filtered, clientIP, autoEdgeTargets)
	ordered = h.filterHealthy(ordered)

	ttl := h.effectiveTTL(record.Ttl)
	for _, ip := range ordered {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		if qtype == dns.TypeA && parsed.To4() != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   parsed.To4(),
			})
		} else if qtype == dns.TypeAAAA && parsed.To4() == nil {
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: qname, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: parsed,
			})
		}
	}
}

// filterAllowedEdges returns only the GeoTargets whose datacenter ID is in the
// domain's allowed_edges list. If allowed_edges is empty (default), all targets
// pass through. If filtering removes all targets, the original list is returned
// to avoid empty DNS responses.
func (h *Handler) filterAllowedEdges(targets []*pb.GeoTarget, domain string) []*pb.GeoTarget {
	dc, ok := h.store.GetDomain(domain)
	if !ok || len(dc.AllowedEdges) == 0 {
		return targets
	}

	allowed := make(map[string]struct{}, len(dc.AllowedEdges))
	for _, e := range dc.AllowedEdges {
		allowed[e] = struct{}{}
	}

	filtered := make([]*pb.GeoTarget, 0, len(targets))
	for _, t := range targets {
		if _, ok := allowed[t.Datacenter]; ok {
			filtered = append(filtered, t)
		}
	}

	if len(filtered) == 0 {
		return targets
	}
	return filtered
}

// filterHealthy removes unhealthy edge IPs from the list.
// If all IPs are unhealthy, returns the original list to avoid empty responses.
func (h *Handler) filterHealthy(ips []string) []string {
	if h.health == nil {
		return ips
	}

	healthy := make([]string, 0, len(ips))
	for _, ip := range ips {
		if h.health.IsEdgeHealthy(ip) {
			healthy = append(healthy, ip)
		}
	}

	if len(healthy) == 0 {
		return ips
	}
	return healthy
}

// edgeNodeTargets builds GeoTargets from live EdgeNode entries in the store.
// Used when a DYNA record has no static targets — DNS is driven by the cluster's
// registered edge nodes instead.
func (h *Handler) edgeNodeTargets() []*pb.GeoTarget {
	nodes := h.store.ListEdgeNodes()
	targets := make([]*pb.GeoTarget, 0, len(nodes))
	for _, n := range nodes {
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
	return targets
}

// orderByGeo returns IPs ordered by proximity to the client.
// When explicit DYNA targets specify country/continent tags (autoEdgeTargets == false),
// those override cluster-wide GeoRoutingConfig; otherwise cluster-wide GeoRoutingConfig
// rules (by ascending priority) and default_datacenter are consulted as the default policy.
func (h *Handler) orderByGeo(dyna *pb.DYNARecord, clientIP net.IP, autoEdgeTargets bool) []string {
	fallback := dyna.FallbackIps
	if len(fallback) == 0 {
		fallback = allTargetIPs(dyna.Targets)
	}

	var geo *GeoResult
	if h.geo != nil && clientIP != nil {
		geo = h.geo.Lookup(clientIP)
	}

	var bestTarget *pb.GeoTarget

	// 1. If DYNA has explicit custom targets, match their explicit country/continent tags first.
	if !autoEdgeTargets && geo != nil {
		bestTarget = matchTargetGeo(dyna.Targets, geo)
	}

	// 2. Consult cluster-wide GeoRoutingConfig rules (default GeoDNS policy).
	if bestTarget == nil && geo != nil {
		bestTarget = h.matchGeoRoutingRules(dyna.Targets, geo)
	}

	// 3. For auto-generated edgeNodeTargets, fall back to edge node country/continent tags.
	if bestTarget == nil && autoEdgeTargets && geo != nil {
		bestTarget = matchTargetGeo(dyna.Targets, geo)
	}

	// 4. Fall back to GeoRoutingConfig.DefaultDatacenter if configured.
	if bestTarget == nil {
		if geoCfg := h.store.GetGeoRouting(); geoCfg != nil && geoCfg.DefaultDatacenter != "" {
			bestTarget = findTargetByDatacenter(dyna.Targets, geoCfg.DefaultDatacenter)
		}
	}

	if bestTarget == nil {
		return fallback
	}

	// Return best target's IPs first, then remaining IPs (excluding duplicates)
	result := make([]string, 0, len(bestTarget.Ips)+len(fallback))
	result = append(result, bestTarget.Ips...)
	seen := make(map[string]struct{}, len(bestTarget.Ips))
	for _, ip := range bestTarget.Ips {
		seen[ip] = struct{}{}
	}
	for _, ip := range fallback {
		if _, ok := seen[ip]; !ok {
			result = append(result, ip)
		}
	}
	return result
}

func matchTargetGeo(targets []*pb.GeoTarget, geo *GeoResult) *pb.GeoTarget {
	var continentTarget *pb.GeoTarget
	for _, target := range targets {
		for _, country := range target.Countries {
			if strings.EqualFold(country, geo.CountryCode) {
				return target
			}
		}
		for _, continent := range target.Continents {
			if strings.EqualFold(continent, geo.Continent) && continentTarget == nil {
				continentTarget = target
			}
		}
	}
	return continentTarget
}

func (h *Handler) matchGeoRoutingRules(targets []*pb.GeoTarget, geo *GeoResult) *pb.GeoTarget {
	geoCfg := h.store.GetGeoRouting()
	if geoCfg == nil || len(geoCfg.Rules) == 0 {
		return nil
	}
	rules := make([]*pb.GeoRoutingRule, len(geoCfg.Rules))
	copy(rules, geoCfg.Rules)
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].Priority < rules[j].Priority
	})

	// Country-specific rules take precedence over continent-only rules,
	// each evaluated in ascending priority order.
	var continentMatch *pb.GeoTarget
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
			return target
		}
		if hasContinent && strings.EqualFold(rule.Continent, geo.Continent) && continentMatch == nil {
			continentMatch = target
		}
	}
	return continentMatch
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

func (h *Handler) handleCNAME(m *dns.Msg, zone, name, qname string) {
	records := h.store.GetDNSRecords(trimDot(zone), name, pb.DNSRecordType_CNAME)
	for _, r := range records {
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: qname, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: h.effectiveTTL(r.Ttl)},
			Target: dns.Fqdn(r.GetValue()),
		})
	}
}

func (h *Handler) handleMX(m *dns.Msg, zone, name, qname string) {
	records := h.store.GetDNSRecords(trimDot(zone), name, pb.DNSRecordType_MX)
	for _, r := range records {
		mx := r.GetMx()
		if mx == nil {
			continue
		}
		m.Answer = append(m.Answer, &dns.MX{
			Hdr:        dns.RR_Header{Name: qname, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: h.effectiveTTL(r.Ttl)},
			Preference: uint16(mx.Priority),
			Mx:         dns.Fqdn(mx.Exchange),
		})
	}
}

func (h *Handler) handleTXT(m *dns.Msg, zone, name, qname string) {
	records := h.store.GetDNSRecords(trimDot(zone), name, pb.DNSRecordType_TXT)
	for _, r := range records {
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: h.effectiveTTL(r.Ttl)},
			Txt: []string{r.GetValue()},
		})
	}
}

func (h *Handler) handleSRV(m *dns.Msg, zone, name, qname string) {
	records := h.store.GetDNSRecords(trimDot(zone), name, pb.DNSRecordType_SRV)
	for _, r := range records {
		srv := r.GetSrv()
		if srv == nil {
			continue
		}
		m.Answer = append(m.Answer, &dns.SRV{
			Hdr:      dns.RR_Header{Name: qname, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: h.effectiveTTL(r.Ttl)},
			Priority: uint16(srv.Priority),
			Weight:   uint16(srv.Weight),
			Port:     uint16(srv.Port),
			Target:   dns.Fqdn(srv.Target),
		})
	}
}

func (h *Handler) handleNS(m *dns.Msg, zone, name, qname string) {
	zoneClean := trimDot(zone)
	zoneConfig, ok := h.store.GetDNSZone(zoneClean)
	if !ok {
		return
	}

	seen := make(map[string]struct{})
	for _, ns := range zoneConfig.Nameservers {
		fqdn := dns.Fqdn(ns)
		key := strings.ToLower(fqdn)
		seen[key] = struct{}{}
		m.Ns = append(m.Ns, &dns.NS{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 86400},
			Ns:  fqdn,
		})
	}
	for _, r := range h.store.GetDNSRecords(zoneClean, name, pb.DNSRecordType_NS) {
		fqdn := dns.Fqdn(r.GetValue())
		if fqdn == "." {
			continue
		}
		key := strings.ToLower(fqdn)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		m.Ns = append(m.Ns, &dns.NS{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: h.effectiveTTL(r.Ttl)},
			Ns:  fqdn,
		})
	}
}

func (h *Handler) handleSOA(m *dns.Msg, zone, qname string) {
	zoneConfig, ok := h.store.GetDNSZone(trimDot(zone))
	if !ok {
		return
	}
	m.Answer = append(m.Answer, &dns.SOA{
		Hdr:     dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: zoneConfig.MinTtl},
		Ns:      dns.Fqdn(zoneConfig.PrimaryNs),
		Mbox:    dns.Fqdn(strings.ReplaceAll(zoneConfig.AdminEmail, "@", ".")),
		Serial:  zoneConfig.Serial,
		Refresh: zoneConfig.Refresh,
		Retry:   zoneConfig.Retry,
		Expire:  zoneConfig.Expire,
		Minttl:  zoneConfig.MinTtl,
	})
}

// findZone finds the longest matching zone for a query name.
func (h *Handler) findZone(qname string) string {
	// Walk up the domain labels looking for a configured zone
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
	// qname is "app.example.com.", zone is "example.com."
	rel := strings.TrimSuffix(qname, "."+zone)
	if rel == qname {
		return "@"
	}
	return rel
}

func trimDot(s string) string {
	return strings.TrimSuffix(s, ".")
}
