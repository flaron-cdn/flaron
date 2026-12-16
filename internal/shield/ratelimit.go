package shield

import (
	"regexp"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultMaxIPBuckets = 50_000
	ipBucketIdleTTL     = 5 * time.Minute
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

func (m *ipBucketMap) allow(ip string, now time.Time) bool {
	if m == nil || ip == "" {
		return true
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
			m.entries = make(map[string]*ipBucketEntry)
		}
		m.lastSweep = now
	}

	e, ok := m.entries[ip]
	if !ok {
		e = &ipBucketEntry{
			limiter:  rate.NewLimiter(m.rps, m.burst),
			lastSeen: now,
		}
		m.entries[ip] = e
	}
	e.lastSeen = now
	return e.limiter.AllowN(now, 1)
}

type compiledTier struct {
	name       string
	pathRegex  *regexp.Regexp
	queryRegex *regexp.Regexp
	global     *rate.Limiter
	perIP      *ipBucketMap
}

func (t *compiledTier) matches(reqPath, rawQuery string) bool {
	if t.pathRegex == nil && t.queryRegex == nil {
		return false
	}
	if t.pathRegex != nil && !t.pathRegex.MatchString(reqPath) {
		return false
	}
	if t.queryRegex != nil && !t.queryRegex.MatchString(rawQuery) {
		return false
	}
	return true
}

type domainLimiter struct {
	global     *rate.Limiter
	perIP      *ipBucketMap
	tiers      []*compiledTier
	retryAfter int
}

// RateLimiter enforces per-domain global, tiered path/query, and secondary per-IP
// token bucket limits on unauthenticated traffic.
type RateLimiter struct {
	mu      sync.RWMutex
	domains map[string]*domainLimiter
	now     func() time.Time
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

func (rl *RateLimiter) buildDomainLimiter(cfg *RateLimitConfig) *domainLimiter {
	now := rl.now()
	dl := &domainLimiter{
		retryAfter: int(cfg.RetryAfter.Seconds()),
	}
	if dl.retryAfter <= 0 {
		dl.retryAfter = int(defaultRetryAfter.Seconds())
	}
	if cfg.GlobalRPS > 0 {
		burst := cfg.GlobalBurst
		if burst <= 0 {
			burst = 1
		}
		dl.global = rate.NewLimiter(rate.Limit(cfg.GlobalRPS), burst)
	}
	dl.perIP = newIPBucketMap(cfg.PerIPRPS, cfg.PerIPBurst, now)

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
		ct := &compiledTier{
			name:       t.Name,
			pathRegex:  pr,
			queryRegex: qr,
			perIP:      newIPBucketMap(t.PerIPRPS, t.PerIPBurst, now),
		}
		if t.GlobalRPS > 0 {
			burst := t.GlobalBurst
			if burst <= 0 {
				burst = 1
			}
			ct.global = rate.NewLimiter(rate.Limit(t.GlobalRPS), burst)
		}
		dl.tiers = append(dl.tiers, ct)
	}
	return dl
}

// Allow checks whether an unauthenticated request to domain is allowed.
// Evaluation order:
//  1. First matching Tier (tier per-IP, then tier global)
//  2. Site-wide secondary per-IP bucket (prevents one IP from starving the global pool)
//  3. Site-wide global bucket (caps total unauthenticated RPS across all rotating IPs)
func (rl *RateLimiter) Allow(domain, clientIP, reqPath, rawQuery string, cfg *RateLimitConfig) (allowed bool, reason string, retryAfter int) {
	if cfg == nil || !cfg.Enabled {
		return true, "", 0
	}

	rl.mu.RLock()
	dl := rl.domains[domain]
	rl.mu.RUnlock()

	if dl == nil {
		// Lazy initialize in case SyncDomain wasn't wired in tests.
		rl.mu.Lock()
		dl = rl.domains[domain]
		if dl == nil {
			dl = rl.buildDomainLimiter(cfg)
			rl.domains[domain] = dl
		}
		rl.mu.Unlock()
	}

	now := rl.now()

	// 1. Check tighter path/query tiers first (first match wins).
	for _, tier := range dl.tiers {
		if !tier.matches(reqPath, rawQuery) {
			continue
		}
		if !tier.perIP.allow(clientIP, now) {
			return false, "tier_ip:" + tier.name, dl.retryAfter
		}
		if tier.global != nil && !tier.global.AllowN(now, 1) {
			return false, "tier_global:" + tier.name, dl.retryAfter
		}
		break
	}

	// 2. Secondary per-IP cap (checked before global so a single abusive IP does not drain the global pool).
	if !dl.perIP.allow(clientIP, now) {
		return false, "per_ip", dl.retryAfter
	}

	// 3. Site-wide global cap across all unauthenticated IPs combined.
	if dl.global != nil && !dl.global.AllowN(now, 1) {
		return false, "global", dl.retryAfter
	}

	return true, "", 0
}
