package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

const (
	maxForwardCacheEntries = 8192
	defaultForwardTimeout  = 3 * time.Second
	defaultForwardMaxTTL   = 60
)

type forwardCacheKey struct {
	zone    string
	subzone string
	qname   string
	qtype   uint16
	doBit   bool
	ecsKey  string
}

type forwardCacheEntry struct {
	resp      *dns.Msg
	storedAt  time.Time
	expiresAt time.Time
}

type dnsForwarder struct {
	mu      sync.RWMutex
	cache   map[forwardCacheKey]forwardCacheEntry
	sf      singleflight.Group
	timeout time.Duration
}

func newDNSForwarder() *dnsForwarder {
	return &dnsForwarder{
		cache:   make(map[forwardCacheKey]forwardCacheEntry),
		timeout: defaultForwardTimeout,
	}
}

// matchForwardRule returns the longest-matching enabled DNSForwardRule for
// relative owner name inside zoneClean.
func matchForwardRule(zoneCfg *pb.ZoneConfig, relName string) *pb.DNSForwardRule {
	if zoneCfg == nil || len(zoneCfg.ForwardRules) == 0 {
		return nil
	}
	relLower := strings.ToLower(strings.TrimSpace(relName))
	var (
		best    *pb.DNSForwardRule
		bestLen = -1
	)
	for _, rule := range zoneCfg.ForwardRules {
		if rule == nil || !rule.Enabled || len(rule.UpstreamServers) == 0 {
			continue
		}
		sub := strings.ToLower(strings.Trim(strings.TrimSpace(rule.Subzone), "."))
		if sub == "" || sub == "@" {
			if 0 > bestLen {
				best = rule
				bestLen = 0
			}
			continue
		}
		if relLower == sub || strings.HasSuffix(relLower, "."+sub) {
			if len(sub) > bestLen {
				best = rule
				bestLen = len(sub)
			}
		}
	}
	return best
}

// handleForward executes a passthrough authoritative query against rule.UpstreamServers
// with TTL-bounded caching, optional EDNS0 Client Subnet forwarding, and DNSSEC DO passthrough.
func (h *Handler) handleForward(
	r, m *dns.Msg,
	zoneClean string,
	rule *pb.DNSForwardRule,
	origQname string,
	qtype uint16,
	ecs *dns.EDNS0_SUBNET,
) {
	if h.forwarder == nil || rule == nil {
		m.Rcode = dns.RcodeServerFailure
		m.Authoritative = false
		return
	}

	reqOpt := r.IsEdns0()
	clientDO := reqOpt != nil && reqOpt.Do()
	sendDO := rule.PassDnssec && clientDO

	var ecsKey string
	if rule.ForwardEdnsEcs && ecs != nil && ecs.Address != nil {
		ecsKey = fmt.Sprintf("%d/%s/%d", ecs.Family, ecs.Address.String(), ecs.SourceNetmask)
	}

	cacheKey := forwardCacheKey{
		zone:    zoneClean,
		subzone: strings.ToLower(strings.TrimSpace(rule.Subzone)),
		qname:   strings.ToLower(dns.Fqdn(origQname)),
		qtype:   qtype,
		doBit:   sendDO,
		ecsKey:  ecsKey,
	}

	resp := h.forwarder.lookupOrFetch(cacheKey, rule, origQname, qtype, sendDO, ecs)
	if resp == nil {
		m.Authoritative = false
		m.Rcode = dns.RcodeServerFailure
		return
	}

	m.Rcode = resp.Rcode
	m.Authoritative = resp.Authoritative
	m.RecursionAvailable = false
	m.Truncated = resp.Truncated
	m.Answer = copyRRs(resp.Answer)
	m.Ns = copyRRs(resp.Ns)
	for _, rr := range resp.Extra {
		if rr != nil && rr.Header().Rrtype != dns.TypeOPT {
			m.Extra = append(m.Extra, dns.Copy(rr))
		}
	}
	if sendDO {
		if opt := m.IsEdns0(); opt != nil {
			opt.SetDo(true)
		} else {
			m.SetEdns0(1232, true)
		}
	}
}

func (f *dnsForwarder) lookupOrFetch(
	key forwardCacheKey,
	rule *pb.DNSForwardRule,
	origQname string,
	qtype uint16,
	sendDO bool,
	ecs *dns.EDNS0_SUBNET,
) *dns.Msg {
	now := time.Now()
	f.mu.RLock()
	ent, ok := f.cache[key]
	f.mu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		elapsed := uint32(now.Sub(ent.storedAt) / time.Second)
		return cloneWithAdjustedTTL(ent.resp, elapsed)
	}

	sfKey := fmt.Sprintf("%s|%s|%s|%d|%v|%s", key.zone, key.subzone, key.qname, key.qtype, key.doBit, key.ecsKey)
	val, _, _ := f.sf.Do(sfKey, func() (any, error) {
		nowInner := time.Now()
		f.mu.RLock()
		if cached, hit := f.cache[key]; hit && nowInner.Before(cached.expiresAt) {
			f.mu.RUnlock()
			elapsed := uint32(nowInner.Sub(cached.storedAt) / time.Second)
			return cloneWithAdjustedTTL(cached.resp, elapsed), nil
		}
		f.mu.RUnlock()

		resp := f.queryRule(rule, origQname, qtype, sendDO, ecs)
		if resp == nil {
			return nil, nil
		}

		maxTTL := rule.MaxCacheTtlSeconds
		if maxTTL == 0 {
			maxTTL = defaultForwardMaxTTL
		}
		cacheTTL := computeMsgMinTTL(resp, maxTTL)
		if cacheTTL > 0 && resp.Rcode != dns.RcodeServerFailure {
			f.mu.Lock()
			if len(f.cache) >= maxForwardCacheEntries {
				for k, v := range f.cache {
					if time.Now().After(v.expiresAt) {
						delete(f.cache, k)
					}
				}
				if len(f.cache) >= maxForwardCacheEntries {
					for k := range f.cache {
						delete(f.cache, k)
						break
					}
				}
			}
			f.cache[key] = forwardCacheEntry{
				resp:      resp.Copy(),
				storedAt:  time.Now(),
				expiresAt: time.Now().Add(time.Duration(cacheTTL) * time.Second),
			}
			f.mu.Unlock()
		}
		return resp, nil
	})

	if msg, ok := val.(*dns.Msg); ok {
		return msg
	}
	return nil
}

func (f *dnsForwarder) queryRule(
	rule *pb.DNSForwardRule,
	origQname string,
	qtype uint16,
	sendDO bool,
	ecs *dns.EDNS0_SUBNET,
) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(origQname), qtype)
	req.RecursionDesired = true
	req.SetEdns0(1232, sendDO)
	if rule.ForwardEdnsEcs && ecs != nil {
		if opt := req.IsEdns0(); opt != nil {
			opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
				Code:          dns.EDNS0SUBNET,
				Family:        ecs.Family,
				SourceNetmask: ecs.SourceNetmask,
				SourceScope:   0,
				Address:       ecs.Address,
			})
		}
	}

	timeout := f.timeout
	if timeout <= 0 {
		timeout = defaultForwardTimeout
	}

	var lastResp *dns.Msg
	for _, srv := range normalizeDNSUpstreams(rule.UpstreamServers) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		resp, err := exchangeUDPWithTCPFallback(ctx, req, srv, timeout)
		cancel()
		if err != nil || resp == nil {
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
			lastResp = resp
			continue
		}
		return resp
	}
	return lastResp
}

func computeMsgMinTTL(m *dns.Msg, capSec uint32) uint32 {
	var minTTL uint32
	for _, rr := range m.Answer {
		if rr != nil && rr.Header().Rrtype != dns.TypeOPT {
			minTTL = updateMinTTL(minTTL, rr.Header().Ttl)
		}
	}
	if minTTL == 0 {
		for _, rr := range m.Ns {
			if rr != nil && rr.Header().Rrtype != dns.TypeOPT {
				minTTL = updateMinTTL(minTTL, rr.Header().Ttl)
			}
		}
	}
	if minTTL == 0 {
		minTTL = 15
	}
	if capSec > 0 && minTTL > capSec {
		return capSec
	}
	return minTTL
}

func cloneWithAdjustedTTL(src *dns.Msg, elapsed uint32) *dns.Msg {
	out := src.Copy()
	adjust := func(rrs []dns.RR) {
		for _, rr := range rrs {
			if rr == nil || rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			if rr.Header().Ttl > elapsed {
				rr.Header().Ttl -= elapsed
			} else {
				rr.Header().Ttl = 1
			}
		}
	}
	adjust(out.Answer)
	adjust(out.Ns)
	adjust(out.Extra)
	return out
}

func copyRRs(rrs []dns.RR) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		if rr != nil {
			out = append(out, dns.Copy(rr))
		}
	}
	return out
}

// extractClientIP returns the client IP from ECS (when valid and non-/0) or
// the transport RemoteAddr.
func extractClientIP(w dns.ResponseWriter, ecs *dns.EDNS0_SUBNET) (net.IP, bool) {
	if ecs != nil {
		if ecs.SourceNetmask == 0 {
			return nil, true
		}
		if ecs.Address != nil {
			return ecs.Address, false
		}
	}
	if w != nil && w.RemoteAddr() != nil {
		if addr, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			return addr.IP, false
		}
		if addr, ok := w.RemoteAddr().(*net.TCPAddr); ok {
			return addr.IP, false
		}
	}
	return nil, false
}
