package analytics

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

type Tier int

const (
	Tier1Min  Tier = iota // 1-minute granularity, 24h retention
	Tier2Five             // 5-minute granularity, 7-day retention
	Tier3Hour             // 1-hour granularity, 90-day retention
	Tier4Day              // 1-day granularity, 1-year retention
)

const (
	tier1Buckets = 1440
	tier2Buckets = 2016
	tier3Buckets = 2160
	tier4Buckets = 365
)

var tierMaxBuckets = [4]int{tier1Buckets, tier2Buckets, tier3Buckets, tier4Buckets}

var tierDuration = [4]time.Duration{
	time.Minute,
	5 * time.Minute,
	time.Hour,
	24 * time.Hour,
}

type StatusGroup int

const (
	Status2xx StatusGroup = iota
	Status3xx
	Status4xx
	Status5xx
)

func StatusGroupFromCode(code int) StatusGroup {
	switch {
	case code >= 200 && code < 300:
		return Status2xx
	case code >= 300 && code < 400:
		return Status3xx
	case code >= 400 && code < 500:
		return Status4xx
	default:
		return Status5xx
	}
}

type RequestEvent struct {
	Timestamp       time.Time
	Domain          string
	StatusCode      int
	BytesIn         int64
	BytesOut        int64
	CacheStatus     CacheStatus
	Country         string
	WAFBlocked      bool
	WAFRuleID       string
	ClientIP        string
	Subnet          string
	ASN             string
	ASNOrg          string
	Method          string
	Path            string
	Protocol        string
	JA4             string
	UserAgent       string
	UAClass         string
	SpoofMismatch   bool
	MismatchFlags   []string
	ShieldAction    string
	ShieldReason    string
	ShieldRuleID    string
	HeadlessScore   int
	HeadlessSignals []string
	PoWSolveMs      int64
}

type CacheStatus int

const (
	CacheMiss CacheStatus = iota
	CacheHit
	CacheBypass
)

type Bucket struct {
	Timestamp          time.Time                  `json:"timestamp"`
	Requests           [4]int64                   `json:"requests"`
	BytesIn            int64                      `json:"bytes_in"`
	BytesOut           int64                      `json:"bytes_out"`
	CacheHits          int64                      `json:"cache_hits"`
	CacheMisses        int64                      `json:"cache_misses"`
	CacheBypasses      int64                      `json:"cache_bypasses"`
	WAFBlocks          int64                      `json:"waf_blocks"`
	ShieldDrops        int64                      `json:"shield_drops,omitempty"`
	ShieldRateLimits   int64                      `json:"shield_ratelimits,omitempty"`
	ShieldChallenges   int64                      `json:"shield_challenges,omitempty"`
	ShieldPoWPassed    int64                      `json:"shield_pow_passed,omitempty"`
	ShieldPoWFailed    int64                      `json:"shield_pow_failed,omitempty"`
	ShieldAuthBypasses int64                      `json:"shield_auth_bypasses,omitempty"`
	Domains            map[string]int64           `json:"domains,omitempty"`
	Countries          map[string]int64           `json:"countries,omitempty"`
	Protocols          map[string]int64           `json:"protocols,omitempty"`
	UAClasses          map[string]int64           `json:"ua_classes,omitempty"`
	HeadlessSignals    map[string]int64           `json:"headless_signals,omitempty"`
	StatusCodes        map[string]int64           `json:"status_codes,omitempty"`
	DomainErrors       map[string]DomainErrorStat `json:"domain_errors,omitempty"`
	ErrorSources       []ErrorSourceStat          `json:"error_sources,omitempty"`
	PoWSolveMsP50      int64                      `json:"pow_solve_ms_p50,omitempty"`
	PoWSolveMsP95      int64                      `json:"pow_solve_ms_p95,omitempty"`
	ASNs               []ASNStat                  `json:"asns,omitempty"`
	JA4s               []JA4Stat                  `json:"ja4s,omitempty"`
	Subnets            []SubnetStat               `json:"subnets,omitempty"`
	Paths              []PathStat                 `json:"paths,omitempty"`
}

func newBucket(ts time.Time) Bucket {
	return Bucket{
		Timestamp: ts,
		Domains:   make(map[string]int64),
		Countries: make(map[string]int64),
	}
}

func cloneBucket(src Bucket) Bucket {
	cp := src
	cp.Domains = copyMap(src.Domains)
	cp.Countries = copyMap(src.Countries)
	cp.Protocols = copyMap(src.Protocols)
	cp.UAClasses = copyMap(src.UAClasses)
	cp.HeadlessSignals = copyMap(src.HeadlessSignals)
	cp.StatusCodes = copyMap(src.StatusCodes)
	cp.DomainErrors = cloneDomainErrors(src.DomainErrors)
	cp.ErrorSources = cloneErrorSources(src.ErrorSources)
	if len(src.ASNs) > 0 {
		cp.ASNs = append([]ASNStat(nil), src.ASNs...)
	}
	if len(src.JA4s) > 0 {
		cp.JA4s = append([]JA4Stat(nil), src.JA4s...)
	}
	if len(src.Subnets) > 0 {
		cp.Subnets = append([]SubnetStat(nil), src.Subnets...)
	}
	if len(src.Paths) > 0 {
		cp.Paths = append([]PathStat(nil), src.Paths...)
	}
	return cp
}

type ringBuffer struct {
	buckets []Bucket
	maxSize int
	head    int
	count   int
}

func newRingBuffer(maxSize int) *ringBuffer {
	return &ringBuffer{
		buckets: make([]Bucket, maxSize),
		maxSize: maxSize,
	}
}

func (rb *ringBuffer) Put(b Bucket) {
	rb.buckets[rb.head] = b
	rb.head = (rb.head + 1) % rb.maxSize
	if rb.count < rb.maxSize {
		rb.count++
	}
}

func (rb *ringBuffer) findByTimestamp(ts time.Time) *Bucket {
	start := rb.head - rb.count
	if start < 0 {
		start += rb.maxSize
	}
	for i := 0; i < rb.count; i++ {
		idx := (start + i) % rb.maxSize
		if rb.buckets[idx].Timestamp.Equal(ts) {
			return &rb.buckets[idx]
		}
	}
	return nil
}

func (rb *ringBuffer) All() []Bucket {
	if rb.count == 0 {
		return nil
	}
	result := make([]Bucket, 0, rb.count)
	start := rb.head - rb.count
	if start < 0 {
		start += rb.maxSize
	}
	for i := 0; i < rb.count; i++ {
		idx := (start + i) % rb.maxSize
		result = append(result, cloneBucket(rb.buckets[idx]))
	}
	return result
}

func (rb *ringBuffer) Query(from, to time.Time) []Bucket {
	all := rb.All()
	result := make([]Bucket, 0, len(all))
	for _, b := range all {
		if !b.Timestamp.Before(from) && b.Timestamp.Before(to) {
			result = append(result, b)
		}
	}
	return result
}

type Engine struct {
	mu         sync.Mutex
	tiers      [4]*ringBuffer
	accum      Bucket
	accumExt   *accumState
	secEvents  *securityEventRing
	nodeID     string
	nowFn      func() time.Time
	logger     interface{ Info(string, ...any) }
	intervalCh chan time.Duration
}

type Config struct {
	Logger            interface{ Info(string, ...any) }
	NodeID            string
	MaxSecurityEvents int
}

type noopLogger struct{}

func (noopLogger) Info(string, ...any) {}

func New(cfg Config) *Engine {
	maxSec := cfg.MaxSecurityEvents
	if maxSec <= 0 {
		maxSec = DefaultMaxSecurityEvents
	}
	e := &Engine{
		tiers: [4]*ringBuffer{
			newRingBuffer(tier1Buckets),
			newRingBuffer(tier2Buckets),
			newRingBuffer(tier3Buckets),
			newRingBuffer(tier4Buckets),
		},
		accum:      newBucket(time.Time{}),
		accumExt:   newAccumState(),
		secEvents:  newSecurityEventRing(maxSec),
		nodeID:     cfg.NodeID,
		nowFn:      time.Now,
		logger:     cfg.Logger,
		intervalCh: make(chan time.Duration, 1),
	}
	if e.logger == nil {
		e.logger = noopLogger{}
	}
	return e
}

func (e *Engine) SetNow(t time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.nowFn = func() time.Time { return t }
}

func (e *Engine) Record(ev RequestEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()

	sg := StatusGroupFromCode(ev.StatusCode)
	e.accum.Requests[sg]++
	if codeStr := formatStatusCode(ev.StatusCode); codeStr != "" {
		if e.accum.StatusCodes == nil {
			e.accum.StatusCodes = make(map[string]int64)
		}
		if _, ok := e.accum.StatusCodes[codeStr]; ok || len(e.accum.StatusCodes) < maxAccumEntities {
			e.accum.StatusCodes[codeStr]++
		}
	}
	if ev.BytesIn > 0 {
		e.accum.BytesIn += ev.BytesIn
	}
	if ev.BytesOut > 0 {
		e.accum.BytesOut += ev.BytesOut
	}

	switch ev.CacheStatus {
	case CacheHit:
		e.accum.CacheHits++
	case CacheMiss:
		e.accum.CacheMisses++
	case CacheBypass:
		e.accum.CacheBypasses++
	}

	if ev.WAFBlocked {
		e.accum.WAFBlocks++
	}

	switch ev.ShieldAction {
	case "drop":
		e.accum.ShieldDrops++
	case "ratelimit", "rate_limit":
		e.accum.ShieldRateLimits++
	case "challenge", "pow_challenge":
		e.accum.ShieldChallenges++
	case "pow_passed", "pow_pass":
		e.accum.ShieldPoWPassed++
	case "pow_failed", "pow_reject":
		e.accum.ShieldPoWFailed++
	case "auth_bypass":
		e.accum.ShieldAuthBypasses++
	}

	if ev.Domain != "" {
		domKey := ev.Domain
		if ev.StatusCode == 421 {
			domKey = "_unknown"
		}
		if e.accum.Domains == nil {
			e.accum.Domains = make(map[string]int64)
		}
		if _, ok := e.accum.Domains[domKey]; ok || len(e.accum.Domains) < maxAccumEntities {
			e.accum.Domains[domKey]++
		}
	}

	if ev.Country != "" {
		if e.accum.Countries == nil {
			e.accum.Countries = make(map[string]int64)
		}
		if _, ok := e.accum.Countries[ev.Country]; ok || len(e.accum.Countries) < maxAccumEntities {
			e.accum.Countries[ev.Country]++
		}
	}

	if ev.Protocol != "" {
		if e.accum.Protocols == nil {
			e.accum.Protocols = make(map[string]int64)
		}
		e.accum.Protocols[ev.Protocol]++
	}

	if ev.UAClass != "" {
		if e.accum.UAClasses == nil {
			e.accum.UAClasses = make(map[string]int64)
		}
		e.accum.UAClasses[ev.UAClass]++
	}

	if len(ev.HeadlessSignals) > 0 {
		if e.accum.HeadlessSignals == nil {
			e.accum.HeadlessSignals = make(map[string]int64)
		}
		for _, sig := range ev.HeadlessSignals {
			if sig == "" {
				continue
			}
			if _, ok := e.accum.HeadlessSignals[sig]; ok || len(e.accum.HeadlessSignals) < maxAccumEntities {
				e.accum.HeadlessSignals[sig]++
			}
		}
	}

	e.accumExt.record(ev, e.nodeID)

	if shouldRecordSecurityEvent(ev) {
		ts := ev.Timestamp
		if ts.IsZero() {
			ts = e.nowFn()
		}
		action := canonicalSecurityAction(ev)
		ruleID := ev.ShieldRuleID
		if ruleID == "" {
			ruleID = ev.WAFRuleID
		}
		e.secEvents.Add(SecurityEvent{
			Timestamp:       ts.UTC(),
			NodeID:          e.nodeID,
			Domain:          truncateString(ev.Domain, 128),
			ClientIP:        truncateString(ev.ClientIP, 64),
			Subnet:          truncateString(ev.Subnet, 64),
			ASN:             truncateString(ev.ASN, 32),
			ASNOrg:          truncateString(ev.ASNOrg, 128),
			Country:         truncateString(ev.Country, 16),
			Method:          truncateString(ev.Method, 16),
			Path:            truncateString(ev.Path, 200),
			Protocol:        truncateString(ev.Protocol, 16),
			StatusCode:      ev.StatusCode,
			Action:          action,
			Reason:          truncateString(ev.ShieldReason, 128),
			RuleID:          truncateString(ruleID, 64),
			JA4:             truncateString(ev.JA4, 64),
			UserAgent:       truncateString(ev.UserAgent, 240),
			UAClass:         ev.UAClass,
			SpoofMismatch:   ev.SpoofMismatch,
			MismatchFlags:   append([]string(nil), ev.MismatchFlags...),
			HeadlessScore:   ev.HeadlessScore,
			HeadlessSignals: append([]string(nil), ev.HeadlessSignals...),
			PoWSolveMs:      clampPoWSolveMs(ev.PoWSolveMs),
		})
	}
}

func shouldRecordSecurityEvent(ev RequestEvent) bool {
	if ev.WAFBlocked {
		return true
	}
	if ev.ShieldAction != "" && ev.ShieldAction != "pass" {
		return true
	}
	if ev.HeadlessScore > 0 || len(ev.HeadlessSignals) > 0 || ev.SpoofMismatch {
		return true
	}
	return false
}

func canonicalSecurityAction(ev RequestEvent) string {
	if ev.WAFBlocked {
		return "waf_block"
	}
	switch ev.ShieldAction {
	case "rate_limit":
		return "ratelimit"
	case "pow_challenge":
		return "challenge"
	case "pow_pass":
		return "pow_passed"
	case "pow_reject":
		return "pow_failed"
	case "", "pass":
		if ev.HeadlessScore > 0 {
			return "headless"
		}
		if ev.SpoofMismatch {
			return "spoof_detected"
		}
		return "pass"
	default:
		return ev.ShieldAction
	}
}

// RecordSecurityEvent directly appends a SecurityEvent to the bounded ring buffer.
func (e *Engine) RecordSecurityEvent(ev SecurityEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = e.nowFn().UTC()
	}
	if ev.NodeID == "" {
		ev.NodeID = e.nodeID
	}
	e.secEvents.Add(ev)
}

// QuerySecurityEvents returns matching recent SecurityEvents sorted newest-first.
func (e *Engine) QuerySecurityEvents(filter SecurityEventFilter) []SecurityEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.secEvents.Query(filter)
}

func truncateToTier(t time.Time, tier Tier) time.Time {
	t = t.UTC()
	switch tier {
	case Tier1Min:
		return t.Truncate(time.Minute)
	case Tier2Five:
		return t.Truncate(5 * time.Minute)
	case Tier3Hour:
		return t.Truncate(time.Hour)
	case Tier4Day:
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	default:
		return t
	}
}

func (e *Engine) Flush() {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	ts := truncateToTier(now, Tier1Min)

	b := e.accum
	b.Timestamp = ts
	e.accumExt.finalizeInto(&b)

	e.tiers[Tier1Min].Put(b)

	for tier := Tier2Five; tier <= Tier4Day; tier++ {
		coarseTS := truncateToTier(now, tier)
		existing := e.tiers[tier].findByTimestamp(coarseTS)
		if existing != nil {
			mergeBucketInto(existing, &b)
		} else {
			cp := cloneBucket(b)
			cp.Timestamp = coarseTS
			e.tiers[tier].Put(cp)
		}
	}

	e.accum = newBucket(time.Time{})
	e.accumExt = newAccumState()
}

func (e *Engine) accumHasData() bool {
	for _, c := range e.accum.Requests {
		if c > 0 {
			return true
		}
	}
	return e.accum.BytesIn > 0 || e.accum.BytesOut > 0 ||
		e.accum.CacheHits > 0 || e.accum.CacheMisses > 0 ||
		e.accum.WAFBlocks > 0 || e.accum.ShieldDrops > 0 ||
		e.accum.ShieldRateLimits > 0 || e.accum.ShieldChallenges > 0 ||
		e.accum.ShieldPoWPassed > 0 || e.accum.ShieldPoWFailed > 0 ||
		e.accum.ShieldAuthBypasses > 0 || len(e.accum.Domains) > 0 ||
		len(e.accum.StatusCodes) > 0
}

func (e *Engine) Query(from, to time.Time, tier Tier) []Bucket {
	e.mu.Lock()
	defer e.mu.Unlock()

	if tier < Tier1Min || tier > Tier4Day {
		return nil
	}
	res := e.tiers[tier].Query(from, to)
	if !e.accumHasData() {
		return res
	}

	liveTS := truncateToTier(e.nowFn(), tier)
	if liveTS.Before(from) || !liveTS.Before(to) {
		return res
	}

	live := cloneBucket(e.accum)
	live.Timestamp = liveTS
	e.accumExt.finalizeInto(&live)

	for i := range res {
		if res[i].Timestamp.Equal(liveTS) {
			mergeBucketInto(&res[i], &live)
			return res
		}
	}
	res = append(res, live)
	return res
}

// QueryFiltered queries buckets in [from, to) for tier, optionally restricting
// results to buckets containing traffic for domain. When domain is specified,
// DomainErrors, ErrorSources, and StatusCodes are scoped strictly to that domain.
func (e *Engine) QueryFiltered(from, to time.Time, tier Tier, domain string) []Bucket {
	buckets := e.Query(from, to, tier)
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || len(buckets) == 0 {
		return buckets
	}
	out := make([]Bucket, 0, len(buckets))
	for _, b := range buckets {
		cnt, ok := b.Domains[domain]
		if !ok || cnt <= 0 {
			continue
		}
		multiDomain := len(b.Domains) > 1
		b.Domains = map[string]int64{domain: cnt}

		var domErr DomainErrorStat
		hasDomErr := false
		if b.DomainErrors != nil {
			if de, exists := b.DomainErrors[domain]; exists {
				domErr = DomainErrorStat{
					Requests:    de.Requests,
					Err4xx:      de.Err4xx,
					Err5xx:      de.Err5xx,
					StatusCodes: copyMap(de.StatusCodes),
				}
				hasDomErr = true
				b.DomainErrors = map[string]DomainErrorStat{domain: domErr}
			} else {
				b.DomainErrors = nil
			}
		}

		if len(b.ErrorSources) > 0 {
			filtered := make([]ErrorSourceStat, 0)
			for _, es := range b.ErrorSources {
				if strings.EqualFold(es.Domain, domain) {
					filtered = append(filtered, es)
				}
			}
			if len(filtered) > 0 {
				b.ErrorSources = filtered
			} else {
				b.ErrorSources = nil
			}
		}

		// When the bucket mixed multiple domains, scope StatusCodes to this
		// domain's recorded error codes rather than leaking unrelated domains' errors.
		if multiDomain {
			if hasDomErr && len(domErr.StatusCodes) > 0 {
				b.StatusCodes = copyMap(domErr.StatusCodes)
			} else {
				b.StatusCodes = nil
			}
		}

		out = append(out, b)
	}
	return out
}

// SecuritySummary returns an aggregated SecuritySummary over [from, to).
func (e *Engine) SecuritySummary(from, to time.Time, tier Tier, domain string) SecuritySummary {
	buckets := e.QueryFiltered(from, to, tier, domain)
	return SummarizeBuckets(buckets, from, to, e.nodeID, domain)
}

func MergeBuckets(a, b []Bucket) []Bucket {
	index := make(map[time.Time]*Bucket, len(a))
	for i := range a {
		cp := cloneBucket(a[i])
		index[cp.Timestamp] = &cp
	}
	for i := range b {
		if existing, ok := index[b[i].Timestamp]; ok {
			mergeBucketInto(existing, &b[i])
		} else {
			cp := cloneBucket(b[i])
			index[cp.Timestamp] = &cp
		}
	}
	result := make([]Bucket, 0, len(index))
	for _, v := range index {
		result = append(result, *v)
	}
	return result
}

func mergeBucketInto(dst, src *Bucket) {
	for i := range dst.Requests {
		dst.Requests[i] += src.Requests[i]
	}
	dst.BytesIn += src.BytesIn
	dst.BytesOut += src.BytesOut
	dst.CacheHits += src.CacheHits
	dst.CacheMisses += src.CacheMisses
	dst.CacheBypasses += src.CacheBypasses
	dst.WAFBlocks += src.WAFBlocks
	dst.ShieldDrops += src.ShieldDrops
	dst.ShieldRateLimits += src.ShieldRateLimits
	dst.ShieldChallenges += src.ShieldChallenges
	dst.ShieldPoWPassed += src.ShieldPoWPassed
	dst.ShieldPoWFailed += src.ShieldPoWFailed
	dst.ShieldAuthBypasses += src.ShieldAuthBypasses

	dst.Domains = mergeCountMaps(dst.Domains, src.Domains, MaxTopK)
	dst.Countries = mergeCountMaps(dst.Countries, src.Countries, MaxTopK)
	dst.Protocols = mergeCountMaps(dst.Protocols, src.Protocols, MaxTopK)
	dst.UAClasses = mergeCountMaps(dst.UAClasses, src.UAClasses, MaxTopK)
	dst.HeadlessSignals = mergeCountMaps(dst.HeadlessSignals, src.HeadlessSignals, MaxTopK)
	dst.StatusCodes = mergeCountMaps(dst.StatusCodes, src.StatusCodes, MaxTopK)
	dst.DomainErrors = mergeDomainErrors(dst.DomainErrors, src.DomainErrors, dst.Domains, MaxTopErrorDomains)
	dst.ErrorSources = mergeErrorSources(dst.ErrorSources, src.ErrorSources, MaxTopErrorSources)

	dst.ASNs = mergeASNs(dst.ASNs, src.ASNs, MaxTopK)
	dst.JA4s = mergeJA4s(dst.JA4s, src.JA4s, MaxTopK)
	dst.Subnets = mergeSubnets(dst.Subnets, src.Subnets, MaxTopK)
	dst.Paths = mergePaths(dst.Paths, src.Paths, MaxTopPaths)

	if src.PoWSolveMsP50 > 0 {
		if dst.PoWSolveMsP50 == 0 {
			dst.PoWSolveMsP50 = src.PoWSolveMsP50
		} else {
			dst.PoWSolveMsP50 = (dst.PoWSolveMsP50 + src.PoWSolveMsP50) / 2
		}
	}
	if src.PoWSolveMsP95 > dst.PoWSolveMsP95 {
		dst.PoWSolveMsP95 = src.PoWSolveMsP95
	}
}

func mergeCountMaps(dst, src map[string]int64, limit int) map[string]int64 {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]int64, len(src))
	}
	for k, v := range src {
		dst[k] += v
	}
	if len(dst) > limit {
		return pruneTopMap(dst, limit)
	}
	return dst
}

func copyMap(m map[string]int64) map[string]int64 {
	if m == nil {
		return nil
	}
	cp := make(map[string]int64, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

var boltBucketName = []byte("analytics")

func (e *Engine) FlushToDB(db *bolt.DB) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	return db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(boltBucketName)
		if err != nil {
			return fmt.Errorf("create analytics bucket: %w", err)
		}
		for tier := Tier1Min; tier <= Tier4Day; tier++ {
			tierKey := []byte(fmt.Sprintf("tier_%d", tier))
			data, err := json.Marshal(e.tiers[tier].All())
			if err != nil {
				return fmt.Errorf("marshal tier %d: %w", tier, err)
			}
			if err := b.Put(tierKey, data); err != nil {
				return fmt.Errorf("put tier %d: %w", tier, err)
			}
		}
		return nil
	})
}

func (e *Engine) LoadFromDB(db *bolt.DB) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	return db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(boltBucketName)
		if b == nil {
			return nil
		}
		for tier := Tier1Min; tier <= Tier4Day; tier++ {
			tierKey := []byte(fmt.Sprintf("tier_%d", tier))
			data := b.Get(tierKey)
			if data == nil {
				continue
			}
			var buckets []Bucket
			if err := json.Unmarshal(data, &buckets); err != nil {
				return fmt.Errorf("unmarshal tier %d: %w", tier, err)
			}
			for i := range buckets {
				e.tiers[tier].Put(buckets[i])
			}
		}
		return nil
	})
}

// SetRollupInterval updates the analytics flush/rollup interval live.
func (e *Engine) SetRollupInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case e.intervalCh <- d:
	default:
		select {
		case <-e.intervalCh:
		default:
		}
		select {
		case e.intervalCh <- d:
		default:
		}
	}
}

func (e *Engine) Start(ctx context.Context, flushInterval time.Duration) error {
	if flushInterval <= 0 {
		flushInterval = time.Minute
	}
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.Flush()
			return nil
		case newIv := <-e.intervalCh:
			if newIv > 0 {
				ticker.Reset(newIv)
			}
		case <-ticker.C:
			e.Flush()
		}
	}
}

type QueryHandler struct {
	engine *Engine
}

func NewQueryHandler(engine *Engine) *QueryHandler {
	return &QueryHandler{engine: engine}
}
