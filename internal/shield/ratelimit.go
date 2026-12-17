package shield

import (
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultMaxIPBuckets = 50_000
	defaultMaxRLDomains = 2048
	ipBucketIdleTTL     = 5 * time.Minute
	defaultStrictFactor = 0.25
)

type ipBucketEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type ipBucketMap struct {
	mu         sync.Mutex
	rps        rate.Limit
	burst      int
	maxEntries int
	entries    map[string]*ipBucketEntry
	lastSweep  time.Time
}

func newIPBucketMap(rps float64, burst int, now time.Time) *ipBucketMap {
	if rps <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = 1
	}
	return &ipBucketMap{
		rps:        rate.Limit(rps),
		burst:      burst,
		maxEntries: defaultMaxIPBuckets,
		entries:    make(map[string]*ipBucketEntry),
		lastSweep:  now,
	}
}

func (m *ipBucketMap) allow(key string, now time.Time) bool {
	return m.allowCost(key, 1, now)
}

func (m *ipBucketMap) allowCost(key string, cost int, now time.Time) bool {
	if m == nil || key == "" {
		return true
	}
	if cost <= 0 {
		cost = 1
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if now.Sub(m.lastSweep) > ipBucketIdleTTL || len(m.entries) >= m.maxEntries {
		for k, e := range m.entries {
			if now.Sub(e.lastSeen) > ipBucketIdleTTL {
				delete(m.entries, k)
			}
		}
		if len(m.entries) >= m.maxEntries {
			// Evict oldest 10% instead of wiping the entire table so an attacker
			// cannot reset active rate limits for other clients.
			evictOldestIPBuckets(m.entries, m.maxEntries/10+1)
		}
		m.lastSweep = now
	}

	e, ok := m.entries[key]
	if !ok {
		e = &ipBucketEntry{
			limiter:  rate.NewLimiter(m.rps, m.burst),
			lastSeen: now,
		}
		m.entries[key] = e
	}
	e.lastSeen = now
	if cost > m.burst {
		cost = m.burst
	}
	return e.limiter.AllowN(now, cost)
}

type compiledTier struct {
	name        string
	pathRegex   *regexp.Regexp
	queryRegex  *regexp.Regexp
	global      *rate.Limiter
	perKey      *ipBucketMap
	globalRPS   float64
	globalBurst int
	perKeyRPS   float64
	perKeyBurst int
	scope       string
	keyBy       string
}

func evictOldestIPBuckets(entries map[string]*ipBucketEntry, count int) {
	if count <= 0 || len(entries) == 0 {
		return
	}
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(entries))
	for k, e := range entries {
		all = append(all, kv{k: k, t: e.lastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	if count > len(all) {
		count = len(all)
	}
	for i := 0; i < count; i++ {
		delete(entries, all[i].k)
	}
}

func (t *compiledTier) matches(reqPath, rawQuery string) bool {
	if t.pathRegex == nil && t.queryRegex == nil {
		return false
	}
	if t.pathRegex != nil && !t.pathRegex.MatchString(reqPath) {
		return false
	}
	if t.queryRegex != nil {
		if !t.queryRegex.MatchString(rawQuery) {
			decoded, err := url.QueryUnescape(rawQuery)
			if err != nil || decoded == rawQuery || !t.queryRegex.MatchString(decoded) {
				return false
			}
		}
	}
	return true
}

type domainLimiter struct {
	global       *rate.Limiter
	perKey       *ipBucketMap
	globalRPS    float64
	globalBurst  int
	perKeyRPS    float64
	perKeyBurst  int
	scope        string
	keyBy        string
	strictFactor float64
	tiers        []*compiledTier
	retryAfter   int
}

// RateLimitRequest carries all request dimensions needed for node or
// cluster-coordinated rate limiting keyed by ip/subnet/asn/ja4/global.
type RateLimitRequest struct {
	Domain            string
	ClientIP          string
	Subnet            string
	ASN               string
	JA4               string
	Path              string
	RawQuery          string
	Strict            bool
	UnderAttack       bool
	UnderAttackFactor float64
}

// RateLimiter enforces per-domain global, tiered path/query, and secondary
// per-key token bucket (node scope) or sliding-window (cluster scope) limits
// on unauthenticated traffic.
type RateLimiter struct {
	mu          sync.RWMutex
	domains     map[string]*domainLimiter
	now         func() time.Time
	coordinator *ClusterRateCoordinator
}

// NewRateLimiter creates a new RateLimiter.
func NewRateLimiter(nowFn func() time.Time) *RateLimiter {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &RateLimiter{
		domains: make(map[string]*domainLimiter),
		now:     nowFn,
	}
}

// SetClusterCoordinator attaches a ClusterRateCoordinator for scope="cluster" rules.
func (rl *RateLimiter) SetClusterCoordinator(coord *ClusterRateCoordinator) {
	rl.mu.Lock()
	rl.coordinator = coord
	rl.mu.Unlock()
}

// ClusterCoordinator returns the attached ClusterRateCoordinator, or nil.
func (rl *RateLimiter) ClusterCoordinator() *ClusterRateCoordinator {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	return rl.coordinator
}

// SyncDomain rebuilds or removes the compiled rate limiters for a domain.
// Safe to wire directly into Store.OnChange.
func (rl *RateLimiter) SyncDomain(domain string, cfg *DomainShieldConfig) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if cfg == nil || !cfg.Enabled || !cfg.RateLimit.Enabled {
		delete(rl.domains, domain)
		return
	}
	rl.domains[domain] = rl.buildDomainLimiter(&cfg.RateLimit)
}

func normalizeScope(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), RateLimitScopeCluster) {
		return RateLimitScopeCluster
	}
	return RateLimitScopeNode
}

func normalizeKeyBy(k string) string {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case RateLimitKeySubnet:
		return RateLimitKeySubnet
	case RateLimitKeyASN:
		return RateLimitKeyASN
	case RateLimitKeyJA4:
		return RateLimitKeyJA4
	case RateLimitKeyGlobal:
		return RateLimitKeyGlobal
	default:
		return RateLimitKeyIP
	}
}

func (rl *RateLimiter) buildDomainLimiter(cfg *RateLimitConfig) *domainLimiter {
	now := rl.now()
	dl := &domainLimiter{
		retryAfter:   int(cfg.RetryAfter.Seconds()),
		globalRPS:    cfg.GlobalRPS,
		globalBurst:  cfg.GlobalBurst,
		perKeyRPS:    cfg.PerIPRPS,
		perKeyBurst:  cfg.PerIPBurst,
		scope:        normalizeScope(cfg.Scope),
		keyBy:        normalizeKeyBy(cfg.KeyBy),
		strictFactor: cfg.StrictFactor,
	}
	if dl.retryAfter <= 0 {
		dl.retryAfter = int(defaultRetryAfter.Seconds())
	}
	if dl.strictFactor <= 0 || dl.strictFactor >= 1 {
		dl.strictFactor = defaultStrictFactor
	}
	if cfg.GlobalRPS > 0 {
		burst := cfg.GlobalBurst
		if burst <= 0 {
			burst = 1
		}
		dl.globalBurst = burst
		dl.global = rate.NewLimiter(rate.Limit(cfg.GlobalRPS), burst)
	}
	if cfg.PerIPRPS > 0 && cfg.PerIPBurst <= 0 {
		dl.perKeyBurst = 1
	}
	dl.perKey = newIPBucketMap(cfg.PerIPRPS, dl.perKeyBurst, now)

	for _, t := range cfg.Tiers {
		var pr, qr *regexp.Regexp
		if t.PathRegex != "" {
			re, err := regexp.Compile(t.PathRegex)
			if err != nil {
				continue
			}
			pr = re
		}
		if t.QueryRegex != "" {
			re, err := regexp.Compile(t.QueryRegex)
			if err != nil {
				continue
			}
			qr = re
		}
		if pr == nil && qr == nil {
			continue
		}
		tierScope := dl.scope
		if strings.TrimSpace(t.Scope) != "" {
			tierScope = normalizeScope(t.Scope)
		}
		tierKeyBy := dl.keyBy
		if strings.TrimSpace(t.KeyBy) != "" {
			tierKeyBy = normalizeKeyBy(t.KeyBy)
		}
		perKeyBurst := t.PerIPBurst
		if t.PerIPRPS > 0 && perKeyBurst <= 0 {
			perKeyBurst = 1
		}
		ct := &compiledTier{
			name:        t.Name,
			pathRegex:   pr,
			queryRegex:  qr,
			perKey:      newIPBucketMap(t.PerIPRPS, perKeyBurst, now),
			globalRPS:   t.GlobalRPS,
			globalBurst: t.GlobalBurst,
			perKeyRPS:   t.PerIPRPS,
			perKeyBurst: perKeyBurst,
			scope:       tierScope,
			keyBy:       tierKeyBy,
		}
		if t.GlobalRPS > 0 {
			burst := t.GlobalBurst
			if burst <= 0 {
				burst = 1
			}
			ct.globalBurst = burst
			ct.global = rate.NewLimiter(rate.Limit(t.GlobalRPS), burst)
		}
		dl.tiers = append(dl.tiers, ct)
	}
	return dl
}

// Allow checks whether an unauthenticated request to domain is allowed using
// the legacy signature (IP key, node or configured cluster scope).
func (rl *RateLimiter) Allow(domain, clientIP, reqPath, rawQuery string, cfg *RateLimitConfig) (allowed bool, reason string, retryAfter int) {
	return rl.AllowWithContext(RateLimitRequest{
		Domain:   domain,
		ClientIP: clientIP,
		Subnet:   IPPrefix(clientIP),
		Path:     reqPath,
		RawQuery: rawQuery,
	}, cfg)
}

// AllowWithContext evaluates rate limits with full support for cluster/node
// scopes, key_by (ip|subnet|asn|ja4|global), strict headless throttling, and
// under-attack tightening.
func (rl *RateLimiter) AllowWithContext(req RateLimitRequest, cfg *RateLimitConfig) (allowed bool, reason string, retryAfter int) {
	if cfg == nil || !cfg.Enabled {
		return true, "", 0
	}

	rl.mu.RLock()
	dl := rl.domains[req.Domain]
	coord := rl.coordinator
	rl.mu.RUnlock()

	if dl == nil {
		rl.mu.Lock()
		dl = rl.domains[req.Domain]
		if dl == nil {
			if len(rl.domains) >= defaultMaxRLDomains {
				evict := len(rl.domains)/10 + 1
				for k := range rl.domains {
					delete(rl.domains, k)
					evict--
					if evict <= 0 {
						break
					}
				}
			}
			dl = rl.buildDomainLimiter(cfg)
			rl.domains[req.Domain] = dl
		}
		coord = rl.coordinator
		rl.mu.Unlock()
	}

	now := rl.now()

	factor := 1.0
	if req.UnderAttack {
		uaFactor := req.UnderAttackFactor
		if uaFactor <= 0 || uaFactor >= 1 {
			uaFactor = defaultStrictFactor
		}
		factor *= uaFactor
	}
	if req.Strict {
		factor *= dl.strictFactor
	}
	tokenCost := 1
	if factor < 1.0 && factor > 0 {
		tokenCost = int(math.Ceil(1.0 / factor))
		if tokenCost < 2 {
			tokenCost = 2
		}
	}

	// 1. Check tighter path/query tiers first (first match wins).
	for _, tier := range dl.tiers {
		if !tier.matches(req.Path, req.RawQuery) {
			continue
		}
		entityKey := selectRateKey(tier.keyBy, req)
		if tier.keyBy != RateLimitKeyGlobal && tier.perKeyRPS > 0 {
			if tier.scope == RateLimitScopeCluster && coord != nil {
				k := req.Domain + "|tier:" + tier.name + "|" + tier.keyBy + ":" + entityKey
				if !coord.Allow(k, tier.perKeyRPS*factor, scaleBurst(tier.perKeyBurst, factor), false, now) {
					return false, "tier_" + tier.keyBy + ":" + tier.name, dl.retryAfter
				}
			} else if !tier.perKey.allowCost(entityKey, tokenCost, now) {
				return false, "tier_" + tier.keyBy + ":" + tier.name, dl.retryAfter
			}
		}
		if tier.globalRPS > 0 {
			if tier.scope == RateLimitScopeCluster && coord != nil {
				k := req.Domain + "|tier:" + tier.name + "|global"
				if !coord.Allow(k, tier.globalRPS*factor, scaleBurst(tier.globalBurst, factor), true, now) {
					return false, "tier_global:" + tier.name, dl.retryAfter
				}
			} else if tier.global != nil && !tier.global.AllowN(now, min(tokenCost, tier.globalBurst)) {
				return false, "tier_global:" + tier.name, dl.retryAfter
			}
		}
		break
	}

	// 2. Secondary per-entity cap (checked before global so a single abusive entity
	// does not drain the global pool).
	entityKey := selectRateKey(dl.keyBy, req)
	if dl.keyBy != RateLimitKeyGlobal && dl.perKeyRPS > 0 {
		if dl.scope == RateLimitScopeCluster && coord != nil {
			k := req.Domain + "|" + dl.keyBy + ":" + entityKey
			if !coord.Allow(k, dl.perKeyRPS*factor, scaleBurst(dl.perKeyBurst, factor), false, now) {
				return false, "per_" + dl.keyBy, dl.retryAfter
			}
		} else if !dl.perKey.allowCost(entityKey, tokenCost, now) {
			return false, "per_" + dl.keyBy, dl.retryAfter
		}
	}

	// 3. Site-wide global cap across all unauthenticated traffic combined.
	if dl.globalRPS > 0 {
		if dl.scope == RateLimitScopeCluster && coord != nil {
			k := req.Domain + "|global"
			if !coord.Allow(k, dl.globalRPS*factor, scaleBurst(dl.globalBurst, factor), true, now) {
				return false, "global", dl.retryAfter
			}
		} else if dl.global != nil && !dl.global.AllowN(now, min(tokenCost, dl.globalBurst)) {
			return false, "global", dl.retryAfter
		}
	}

	return true, "", 0
}

func selectRateKey(keyBy string, req RateLimitRequest) string {
	switch keyBy {
	case RateLimitKeySubnet:
		if req.Subnet != "" {
			return req.Subnet
		}
		return IPPrefix(req.ClientIP)
	case RateLimitKeyASN:
		if req.ASN != "" {
			return strings.ToUpper(req.ASN)
		}
		return "AS0"
	case RateLimitKeyJA4:
		if req.JA4 != "" {
			return req.JA4
		}
		return req.ClientIP
	case RateLimitKeyGlobal:
		return "global"
	default:
		return req.ClientIP
	}
}

func scaleBurst(burst int, factor float64) int {
	if factor >= 1.0 {
		return burst
	}
	v := int(math.Ceil(float64(burst) * factor))
	if v < 1 {
		return 1
	}
	return v
}
