package dns

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

const (
	maxAliasCacheEntries  = 4096
	defaultAliasTimeout   = 3 * time.Second
	minAliasCacheTTL      = 5 * time.Second
	maxAliasCacheTTL      = 10 * time.Minute
	defaultAliasFallback1 = "1.1.1.1:53"
	defaultAliasFallback2 = "8.8.8.8:53"
)

type aliasCacheKey struct {
	target string
	qtype  uint16
}

type aliasCacheEntry struct {
	ips       []net.IP
	ttl       uint32
	expiresAt time.Time
}

type aliasResolver struct {
	mu        sync.RWMutex
	upstreams []string
	cache     map[aliasCacheKey]aliasCacheEntry
	sf        singleflight.Group
	timeout   time.Duration
}

func newAliasResolver(upstreams []string) *aliasResolver {
	return &aliasResolver{
		upstreams: normalizeDNSUpstreams(upstreams),
		cache:     make(map[aliasCacheKey]aliasCacheEntry),
		timeout:   defaultAliasTimeout,
	}
}

func (a *aliasResolver) setUpstreams(upstreams []string) {
	a.mu.Lock()
	a.upstreams = normalizeDNSUpstreams(upstreams)
	a.cache = make(map[aliasCacheKey]aliasCacheEntry)
	a.mu.Unlock()
}

func (a *aliasResolver) getUpstreams() []string {
	a.mu.RLock()
	list := a.upstreams
	a.mu.RUnlock()
	if len(list) > 0 {
		return list
	}
	if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cfg.Servers) > 0 {
		out := make([]string, 0, len(cfg.Servers))
		port := cfg.Port
		if port == "" {
			port = "53"
		}
		for _, srv := range cfg.Servers {
			out = append(out, net.JoinHostPort(srv, port))
		}
		return out
	}
	return []string{defaultAliasFallback1, defaultAliasFallback2}
}

func (a *aliasResolver) resolveExternal(ctx context.Context, targetFQDN string, qtype uint16) ([]net.IP, uint32) {
	if qtype != dns.TypeA && qtype != dns.TypeAAAA {
		return nil, 0
	}
	targetLower := strings.ToLower(dns.Fqdn(targetFQDN))
	key := aliasCacheKey{target: targetLower, qtype: qtype}
	now := time.Now()

	a.mu.RLock()
	ent, ok := a.cache[key]
	a.mu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		rem := uint32(ent.expiresAt.Sub(now) / time.Second)
		if rem < 1 {
			rem = 1
		}
		return ent.ips, rem
	}

	sfKey := targetLower + "|" + dns.TypeToString[qtype]
	val, _, _ := a.sf.Do(sfKey, func() (any, error) {
		// Re-check cache inside singleflight.
		nowInner := time.Now()
		a.mu.RLock()
		if cached, hit := a.cache[key]; hit && nowInner.Before(cached.expiresAt) {
			a.mu.RUnlock()
			return cached, nil
		}
		a.mu.RUnlock()

		ips, minTTL := a.queryUpstreams(ctx, targetLower, qtype)
		ttlDur := time.Duration(minTTL) * time.Second
		if ttlDur < minAliasCacheTTL {
			ttlDur = minAliasCacheTTL
		}
		if ttlDur > maxAliasCacheTTL {
			ttlDur = maxAliasCacheTTL
		}
		entry := aliasCacheEntry{
			ips:       ips,
			ttl:       uint32(ttlDur / time.Second),
			expiresAt: time.Now().Add(ttlDur),
		}
		a.mu.Lock()
		if len(a.cache) >= maxAliasCacheEntries {
			for k, v := range a.cache {
				if time.Now().After(v.expiresAt) {
					delete(a.cache, k)
				}
			}
			if len(a.cache) >= maxAliasCacheEntries {
				for k := range a.cache {
					delete(a.cache, k)
					break
				}
			}
		}
		a.cache[key] = entry
		a.mu.Unlock()
		return entry, nil
	})

	if res, ok := val.(aliasCacheEntry); ok {
		return res.ips, res.ttl
	}
	return nil, 0
}

func (a *aliasResolver) queryUpstreams(ctx context.Context, targetFQDN string, qtype uint16) ([]net.IP, uint32) {
	req := new(dns.Msg)
	req.SetQuestion(targetFQDN, qtype)
	req.RecursionDesired = true
	req.SetEdns0(1232, false)

	timeout := a.timeout
	if timeout <= 0 {
		timeout = defaultAliasTimeout
	}

	for _, srv := range a.getUpstreams() {
		qctx, cancel := context.WithTimeout(ctx, timeout)
		resp, err := exchangeUDPWithTCPFallback(qctx, req, srv, timeout)
		cancel()
		if err != nil || resp == nil {
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
			continue
		}
		var (
			ips    []net.IP
			minTTL uint32
		)
		for _, rr := range resp.Answer {
			switch v := rr.(type) {
			case *dns.A:
				if qtype == dns.TypeA && v.A != nil && v.A.To4() != nil {
					ips = append(ips, v.A.To4())
					minTTL = updateMinTTL(minTTL, v.Hdr.Ttl)
				}
			case *dns.AAAA:
				if qtype == dns.TypeAAAA && v.AAAA != nil && v.AAAA.To4() == nil {
					ips = append(ips, v.AAAA)
					minTTL = updateMinTTL(minTTL, v.Hdr.Ttl)
				}
			}
		}
		if minTTL == 0 {
			minTTL = 30
		}
		return ips, minTTL
	}
	return nil, 30
}

// resolveFlattenedTarget resolves targetFQDN into A or AAAA records owned by
// rrName using an in-authority fast-path first (supporting A/AAAA/DYNA/POOL/
// CNAME/ALIAS chains with cycle detection), then falling back to the TTL-aware
// singleflight external resolver.
func (h *Handler) resolveFlattenedTarget(
	m *dns.Msg,
	zoneClean, rrName, targetFQDN string,
	recordTTL uint32,
	qtype uint16,
	w dns.ResponseWriter,
	ecs *dns.EDNS0_SUBNET,
) {
	if qtype != dns.TypeA && qtype != dns.TypeAAAA {
		return
	}
	targetFQDN = dns.Fqdn(strings.TrimSpace(targetFQDN))
	if targetFQDN == "." {
		return
	}

	visited := map[string]struct{}{
		strings.ToLower(dns.Fqdn(rrName)): {},
	}
	effRecordTTL := h.effectiveTTLForZone(zoneClean, recordTTL)

	curTarget := targetFQDN
	for depth := 0; depth < maxCNAMEDepth; depth++ {
		curLower := strings.ToLower(curTarget)
		if _, seen := visited[curLower]; seen {
			return
		}
		visited[curLower] = struct{}{}

		tZone := h.findZone(curLower)
		if tZone == "" {
			// External target: resolve via TTL-aware singleflight resolver.
			if h.alias == nil {
				return
			}
			ips, extTTL := h.alias.resolveExternal(context.Background(), curLower, qtype)
			ttl := effRecordTTL
			if extTTL > 0 && extTTL < ttl {
				ttl = extTTL
			}
			appendFlattenedIPs(m, rrName, qtype, ttl, ips)
			return
		}

		tZoneClean := trimDot(tZone)
		tName := extractName(curLower, tZone)
		if tName != "@" && h.hasDelegationCut(tZoneClean, tName) {
			// Delegated out to child NS — resolve externally.
			if h.alias == nil {
				return
			}
			ips, extTTL := h.alias.resolveExternal(context.Background(), curLower, qtype)
			ttl := effRecordTTL
			if extTTL > 0 && extTTL < ttl {
				ttl = extTTL
			}
			appendFlattenedIPs(m, rrName, qtype, ttl, ips)
			return
		}

		tOwner, tStatus := h.resolveOwner(tZoneClean, tName)
		if tStatus == ownerNXDOMAIN || tStatus == ownerENT {
			return
		}

		// Follow nested CNAME or ALIAS inside local authority.
		if cnames := h.store.GetDNSRecords(tZoneClean, tOwner, pb.DNSRecordType_CNAME); len(cnames) > 0 {
			nextTarget := dns.Fqdn(strings.TrimSpace(cnames[0].GetValue()))
			if nextTarget != "." {
				curTarget = nextTarget
				continue
			}
		}
		if aliases := h.store.GetDNSRecords(tZoneClean, tOwner, pb.DNSRecordType_ALIAS); len(aliases) > 0 {
			nextTarget := dns.Fqdn(strings.TrimSpace(aliases[0].GetValue()))
			if nextTarget != "." {
				curTarget = nextTarget
				continue
			}
		}

		// Resolve directly from local A/AAAA/DYNA/POOL into a temporary message
		// and rewrite owner name to rrName with bounded TTL.
		tmp := new(dns.Msg)
		h.appendAddressAnswers(tmp, tZoneClean, tOwner, rrName, qtype, w, ecs, false)
		for _, rr := range tmp.Answer {
			hdr := rr.Header()
			if hdr == nil || (hdr.Rrtype != dns.TypeA && hdr.Rrtype != dns.TypeAAAA) {
				continue
			}
			hdr.Name = rrName
			if effRecordTTL > 0 && (hdr.Ttl == 0 || effRecordTTL < hdr.Ttl) {
				hdr.Ttl = effRecordTTL
			}
			m.Answer = append(m.Answer, rr)
		}
		return
	}
}

func appendFlattenedIPs(m *dns.Msg, rrName string, qtype uint16, ttl uint32, ips []net.IP) {
	for _, ip := range ips {
		if qtype == dns.TypeA && ip.To4() != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: rrName, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   ip.To4(),
			})
		} else if qtype == dns.TypeAAAA && ip.To4() == nil {
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: rrName, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: ip,
			})
		}
	}
}

func normalizeDNSUpstreams(list []string) []string {
	out := make([]string, 0, len(list))
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(raw); err != nil {
			raw = net.JoinHostPort(strings.Trim(raw, "[]"), "53")
		}
		out = append(out, raw)
	}
	return out
}

func exchangeUDPWithTCPFallback(ctx context.Context, req *dns.Msg, server string, timeout time.Duration) (*dns.Msg, error) {
	c := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := c.ExchangeContext(ctx, req.Copy(), server)
	if err == nil && resp != nil && !resp.Truncated {
		return resp, nil
	}
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	// Retry over TCP on truncation or UDP error.
	tc := &dns.Client{Net: "tcp", Timeout: timeout}
	respTCP, _, tcpErr := tc.ExchangeContext(ctx, req.Copy(), server)
	if tcpErr != nil {
		if err != nil {
			return nil, err
		}
		return nil, tcpErr
	}
	return respTCP, nil
}

func updateMinTTL(cur, candidate uint32) uint32 {
	if candidate == 0 {
		return cur
	}
	if cur == 0 || candidate < cur {
		return candidate
	}
	return cur
}
