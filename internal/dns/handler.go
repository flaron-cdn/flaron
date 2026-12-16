package dns

import (
	"log/slog"
	"net"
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
		h.handleNS(m, zone, qname)
	case dns.TypeSRV:
		h.handleSRV(m, zone, name, qname)
	case dns.TypeSOA:
		h.handleSOA(m, zone, qname)
	default:
		// Return empty answer (NOERROR with no records) for unsupported types
	}

	_ = w.WriteMsg(m)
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
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: r.Ttl},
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
			Hdr:  dns.RR_Header{Name: qname, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: r.Ttl},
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
	if len(targets) == 0 {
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

	ordered := h.orderByGeo(filtered, clientIP)
	ordered = h.filterHealthy(ordered)

	for _, ip := range ordered {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		if qtype == dns.TypeA && parsed.To4() != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: record.Ttl},
				A:   parsed.To4(),
			})
		} else if qtype == dns.TypeAAAA && parsed.To4() == nil {
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: qname, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: record.Ttl},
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
// The nearest datacenter's IPs come first, followed by others as fallback.
func (h *Handler) orderByGeo(dyna *pb.DYNARecord, clientIP net.IP) []string {
	fallback := dyna.FallbackIps
	if len(fallback) == 0 {
		fallback = allTargetIPs(dyna.Targets)
	}

	if h.geo == nil || clientIP == nil {
		return fallback
	}

	geo := h.geo.Lookup(clientIP)
	if geo == nil {
		return fallback
	}

	// Find the best matching target based on country, then continent
	var bestTarget *pb.GeoTarget
	var continentTarget *pb.GeoTarget

	for _, target := range dyna.Targets {
		for _, country := range target.Countries {
			if strings.EqualFold(country, geo.CountryCode) {
				bestTarget = target
				break
			}
		}
		if bestTarget != nil {
			break
		}
		for _, continent := range target.Continents {
			if strings.EqualFold(continent, geo.Continent) && continentTarget == nil {
				continentTarget = target
			}
		}
	}

	if bestTarget == nil {
		bestTarget = continentTarget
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
			Hdr:    dns.RR_Header{Name: qname, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: r.Ttl},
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
			Hdr:        dns.RR_Header{Name: qname, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: r.Ttl},
			Preference: uint16(mx.Priority),
			Mx:         dns.Fqdn(mx.Exchange),
		})
	}
}

func (h *Handler) handleTXT(m *dns.Msg, zone, name, qname string) {
	records := h.store.GetDNSRecords(trimDot(zone), name, pb.DNSRecordType_TXT)
	for _, r := range records {
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: r.Ttl},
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
			Hdr:      dns.RR_Header{Name: qname, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: r.Ttl},
			Priority: uint16(srv.Priority),
			Weight:   uint16(srv.Weight),
			Port:     uint16(srv.Port),
			Target:   dns.Fqdn(srv.Target),
		})
	}
}

func (h *Handler) handleNS(m *dns.Msg, zone, qname string) {
	zoneConfig, ok := h.store.GetDNSZone(trimDot(zone))
	if !ok {
		return
	}
	for _, ns := range zoneConfig.Nameservers {
		m.Ns = append(m.Ns, &dns.NS{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 86400},
			Ns:  dns.Fqdn(ns),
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
