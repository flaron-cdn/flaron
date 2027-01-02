package analytics

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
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
	CometStatus     CometStatus
	DurationMs      float64
	TLSVersion      string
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
	TorSource       string // "exit" | "onion" | ""
}

type CacheStatus int

const (
	CacheMiss CacheStatus = iota
	CacheHit
	CacheBypass
)

type Bucket struct {
	Timestamp          time.Time                   `json:"timestamp"`
	Requests           [4]int64                    `json:"requests"`
	BytesIn            int64                       `json:"bytes_in"`
	BytesOut           int64                       `json:"bytes_out"`
	BytesSaved         int64                       `json:"bytes_saved,omitempty"`
	BytesSavedRAM      int64                       `json:"bytes_saved_ram,omitempty"`
	BytesSavedComet    int64                       `json:"bytes_saved_comet,omitempty"`
	CacheHits          int64                       `json:"cache_hits"`
	CacheMisses        int64                       `json:"cache_misses"`
	CacheBypasses      int64                       `json:"cache_bypasses"`
	CometHits          int64                       `json:"comet_hits,omitempty"`
	CometPeerHits      int64                       `json:"comet_peer_hits,omitempty"`
	CometMisses        int64                       `json:"comet_misses,omitempty"`
	UniqueVisitors     int64                       `json:"unique_visitors,omitempty"`
	UniqueHLL          string                      `json:"unique_hll,omitempty"`
	LatencyP50Ms       int64                       `json:"latency_p50_ms,omitempty"`
	LatencyP95Ms       int64                       `json:"latency_p95_ms,omitempty"`
	LatencyP99Ms       int64                       `json:"latency_p99_ms,omitempty"`
	LatencyHist        LatencyHistogram            `json:"latency_hist,omitzero"`
	WAFBlocks          int64                       `json:"waf_blocks"`
	ShieldDrops        int64                       `json:"shield_drops,omitempty"`
	ShieldRateLimits   int64                       `json:"shield_ratelimits,omitempty"`
	ShieldChallenges   int64                       `json:"shield_challenges,omitempty"`
	ShieldPoWPassed    int64                       `json:"shield_pow_passed,omitempty"`
	ShieldPoWFailed    int64                       `json:"shield_pow_failed,omitempty"`
	ShieldAuthBypasses int64                       `json:"shield_auth_bypasses,omitempty"`
	TorExitRequests    int64                       `json:"tor_exit_requests,omitempty"`
	TorOnionRequests   int64                       `json:"tor_onion_requests,omitempty"`
	Domains            map[string]int64            `json:"domains,omitempty"`
	DomainStats        map[string]DomainStat       `json:"domain_stats,omitempty"`
	Countries          map[string]int64            `json:"countries,omitempty"`
	CountryLatency     map[string]LatencyHistogram `json:"country_latency,omitempty"`
	CountryHitLatency  map[string]LatencyHistogram `json:"country_hit_latency,omitempty"`
	CountryMissLatency map[string]LatencyHistogram `json:"country_miss_latency,omitempty"`
	CountryRUM         map[string]RUMStat          `json:"country_rum,omitempty"`
	Protocols          map[string]int64            `json:"protocols,omitempty"`
	TLSVersions        map[string]int64            `json:"tls_versions,omitempty"`
	UAClasses          map[string]int64            `json:"ua_classes,omitempty"`
	HeadlessSignals    map[string]int64            `json:"headless_signals,omitempty"`
	StatusCodes        map[string]int64            `json:"status_codes,omitempty"`
	DomainErrors       map[string]DomainErrorStat  `json:"domain_errors,omitempty"`
	ErrorSources       []ErrorSourceStat           `json:"error_sources,omitempty"`
	PoWSolveMsP50      int64                       `json:"pow_solve_ms_p50,omitempty"`
	PoWSolveMsP95      int64                       `json:"pow_solve_ms_p95,omitempty"`
	ASNs               []ASNStat                   `json:"asns,omitempty"`
	JA4s               []JA4Stat                   `json:"ja4s,omitempty"`
	Subnets            []SubnetStat                `json:"subnets,omitempty"`
	Paths              []PathStat                  `json:"paths,omitempty"`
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
	cp.DomainStats = cloneDomainStats(src.DomainStats)
	cp.Countries = copyMap(src.Countries)
	cp.CountryLatency = cloneCountryLatency(src.CountryLatency)
	cp.CountryHitLatency = cloneCountryLatency(src.CountryHitLatency)
	cp.CountryMissLatency = cloneCountryLatency(src.CountryMissLatency)
	cp.CountryRUM = cloneCountryRUM(src.CountryRUM)
	cp.Protocols = copyMap(src.Protocols)
	cp.TLSVersions = copyMap(src.TLSVersions)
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
	mu          sync.Mutex
	tiers       [4]*ringBuffer
	accum       Bucket
	accumExt    *accumState
	accumHLL    *HLL
	accumDomHLL map[string]*HLL
	hasher      *VisitorHasher
	secEvents   *securityEventRing
	nodeID      string
	nowFn       func() time.Time
	logger      interface{ Info(string, ...any) }
	intervalCh  chan time.Duration
	loadPending atomic.Bool
	loadWG      sync.WaitGroup
}

type Config struct {
	Logger            interface{ Info(string, ...any) }
	NodeID            string
	MaxSecurityEvents int
	HLLSecret         []byte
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
		accum:       newBucket(time.Time{}),
		accumExt:    newAccumState(),
		accumHLL:    NewHLL(HLLPrecisionBucket),
		accumDomHLL: make(map[string]*HLL),
		hasher:      NewVisitorHasher(cfg.HLLSecret),
		secEvents:   newSecurityEventRing(maxSec),
		nodeID:      cfg.NodeID,
		nowFn:       time.Now,
		logger:      cfg.Logger,
		intervalCh:  make(chan time.Duration, 1),
	}
	if e.logger == nil {
		e.logger = noopLogger{}
	}
	return e
}

// SetHLLSecret updates the cluster secret used to derive ephemeral daily HLL salts.
func (e *Engine) SetHLLSecret(secret []byte) {
	if e == nil || e.hasher == nil {
		return
	}
	e.hasher.SetSecret(secret)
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

	var savedRAM, savedComet int64
	isCacheHit := ev.CacheStatus == CacheHit || ev.CometStatus == CometHit || ev.CometStatus == CometPeerHit
	switch ev.CometStatus {
	case CometHit:
		e.accum.CometHits++
		if ev.BytesOut > 0 {
			savedComet = ev.BytesOut
			e.accum.BytesSavedComet += savedComet
		}
	case CometPeerHit:
		e.accum.CometPeerHits++
		if ev.BytesOut > 0 {
			savedComet = ev.BytesOut
			e.accum.BytesSavedComet += savedComet
		}
	case CometNegHit:
		e.accum.CometHits++
	case CometMiss:
		e.accum.CometMisses++
	default:
		switch ev.CacheStatus {
		case CacheHit:
			e.accum.CacheHits++
			if ev.BytesOut > 0 {
				savedRAM = ev.BytesOut
				e.accum.BytesSavedRAM += savedRAM
			}
		case CacheMiss:
			e.accum.CacheMisses++
		case CacheBypass:
			e.accum.CacheBypasses++
		}
	}
	if savedRAM > 0 || savedComet > 0 {
		e.accum.BytesSaved += savedRAM + savedComet
	}
	switch strings.ToLower(strings.TrimSpace(ev.TorSource)) {
	case "exit":
		e.accum.TorExitRequests++
	case "onion":
		e.accum.TorOnionRequests++
	}

	if ev.DurationMs > 0 {
		e.accum.LatencyHist.ObserveMs(ev.DurationMs)
	}

	if ev.TLSVersion != "" {
		if e.accum.TLSVersions == nil {
			e.accum.TLSVersions = make(map[string]int64)
		}
		e.accum.TLSVersions[ev.TLSVersion]++
	}

	evTS := ev.Timestamp
	if evTS.IsZero() {
		evTS = e.nowFn()
	}
	var visitorHash uint64
	var hasVisitorHash bool
	if ev.ClientIP != "" && e.hasher != nil {
		if h, ok := e.hasher.HashVisitor(evTS, ev.ClientIP); ok {
			visitorHash = h
			hasVisitorHash = true
			if e.accumHLL == nil {
				e.accumHLL = NewHLL(HLLPrecisionBucket)
			}
			e.accumHLL.AddHash(h)
		}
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
		domKey := strings.ToLower(ev.Domain)
		if ev.StatusCode == 421 {
			domKey = "_unknown"
		}
		if e.accum.Domains == nil {
			e.accum.Domains = make(map[string]int64)
		}
		if _, ok := e.accum.Domains[domKey]; ok || len(e.accum.Domains) < maxAccumEntities {
			e.accum.Domains[domKey]++
		}
		if e.accum.DomainStats == nil {
			e.accum.DomainStats = make(map[string]DomainStat)
		}
		if ds, ok := e.accum.DomainStats[domKey]; ok || len(e.accum.DomainStats) < maxAccumEntities {
			ds.Requests++
			if ev.BytesIn > 0 {
				ds.BytesIn += ev.BytesIn
			}
			if ev.BytesOut > 0 {
				ds.BytesOut += ev.BytesOut
			}
			if savedRAM > 0 {
				ds.BytesSavedRAM += savedRAM
				ds.BytesSaved += savedRAM
			}
			if savedComet > 0 {
				ds.BytesSavedComet += savedComet
				ds.BytesSaved += savedComet
			}
			switch ev.CometStatus {
			case CometHit, CometNegHit:
				ds.CometHits++
			case CometPeerHit:
				ds.CometPeerHits++
			case CometMiss:
				ds.CometMisses++
			default:
				switch ev.CacheStatus {
				case CacheHit:
					ds.CacheHits++
				case CacheMiss:
					ds.CacheMisses++
				}
			}
			switch sg {
			case Status4xx:
				ds.Err4xx++
				if ev.StatusCode != 418 {
					ds.Err4xxNon418++
				}
			case Status5xx:
				ds.Err5xx++
			}
			switch strings.ToLower(strings.TrimSpace(ev.TorSource)) {
			case "exit":
				ds.TorExitRequests++
			case "onion":
				ds.TorOnionRequests++
			}
			if ev.DurationMs > 0 {
				ds.LatencyHist.ObserveMs(ev.DurationMs)
				if cc := normalizeCountryKey(ev.Country); cc != "" {
					if ds.CountryLatency == nil {
						ds.CountryLatency = make(map[string]LatencyHistogram)
					}
					if _, exists := ds.CountryLatency[cc]; exists || len(ds.CountryLatency) < MaxCountriesPerDomain {
						h := ds.CountryLatency[cc]
						h.ObserveMs(ev.DurationMs)
						ds.CountryLatency[cc] = h
					}
					if isCacheHit {
						if ds.CountryHitLatency == nil {
							ds.CountryHitLatency = make(map[string]LatencyHistogram)
						}
						if _, exists := ds.CountryHitLatency[cc]; exists || len(ds.CountryHitLatency) < MaxCountriesPerDomain {
							h := ds.CountryHitLatency[cc]
							h.ObserveMs(ev.DurationMs)
							ds.CountryHitLatency[cc] = h
						}
					} else {
						if ds.CountryMissLatency == nil {
							ds.CountryMissLatency = make(map[string]LatencyHistogram)
						}
						if _, exists := ds.CountryMissLatency[cc]; exists || len(ds.CountryMissLatency) < MaxCountriesPerDomain {
							h := ds.CountryMissLatency[cc]
							h.ObserveMs(ev.DurationMs)
							ds.CountryMissLatency[cc] = h
						}
					}
				}
			}
			e.accum.DomainStats[domKey] = ds

			if hasVisitorHash {
				if e.accumDomHLL == nil {
					e.accumDomHLL = make(map[string]*HLL)
				}
				dh, exists := e.accumDomHLL[domKey]
				if !exists && len(e.accumDomHLL) < maxAccumEntities {
					dh = NewHLL(HLLPrecisionDomain)
					e.accumDomHLL[domKey] = dh
				}
				if dh != nil {
					dh.AddHash(visitorHash)
				}
			}
		}
	}

	if ev.Country != "" {
		if e.accum.Countries == nil {
			e.accum.Countries = make(map[string]int64)
		}
		if _, ok := e.accum.Countries[ev.Country]; ok || len(e.accum.Countries) < maxAccumEntities {
			e.accum.Countries[ev.Country]++
		}
		if ev.DurationMs > 0 {
			if cc := normalizeCountryKey(ev.Country); cc != "" {
				if e.accum.CountryLatency == nil {
					e.accum.CountryLatency = make(map[string]LatencyHistogram)
				}
				if _, ok := e.accum.CountryLatency[cc]; ok || len(e.accum.CountryLatency) < MaxCountriesPerBucket {
					h := e.accum.CountryLatency[cc]
					h.ObserveMs(ev.DurationMs)
					e.accum.CountryLatency[cc] = h
				}
				if isCacheHit {
					if e.accum.CountryHitLatency == nil {
						e.accum.CountryHitLatency = make(map[string]LatencyHistogram)
					}
					if _, ok := e.accum.CountryHitLatency[cc]; ok || len(e.accum.CountryHitLatency) < MaxCountriesPerBucket {
						h := e.accum.CountryHitLatency[cc]
						h.ObserveMs(ev.DurationMs)
						e.accum.CountryHitLatency[cc] = h
					}
				} else {
					if e.accum.CountryMissLatency == nil {
						e.accum.CountryMissLatency = make(map[string]LatencyHistogram)
					}
					if _, ok := e.accum.CountryMissLatency[cc]; ok || len(e.accum.CountryMissLatency) < MaxCountriesPerBucket {
						h := e.accum.CountryMissLatency[cc]
						h.ObserveMs(ev.DurationMs)
						e.accum.CountryMissLatency[cc] = h
					}
				}
			}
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

func (e *Engine) finalizeAccumSketchesInto(b *Bucket, domainLimit int) {
	if e.accumHLL != nil && !e.accumHLL.IsEmpty() {
		b.UniqueHLL = e.accumHLL.EncodeBase64()
		b.UniqueVisitors = e.accumHLL.Estimate()
	}
	if !b.LatencyHist.IsEmpty() {
		p := b.LatencyHist.Percentiles()
		b.LatencyP50Ms = p.P50Ms
		b.LatencyP95Ms = p.P95Ms
		b.LatencyP99Ms = p.P99Ms
	}
	if len(b.DomainStats) > 0 {
		if domainLimit > 0 && len(b.DomainStats) > domainLimit {
			b.DomainStats = pruneTopDomainStats(b.DomainStats, domainLimit)
		}
		for dom, ds := range b.DomainStats {
			if dh, ok := e.accumDomHLL[dom]; ok && dh != nil && !dh.IsEmpty() {
				ds.UniqueHLL = dh.EncodeBase64()
				b.DomainStats[dom] = ds
			}
		}
	}
}

func (e *Engine) Flush() {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	ts := truncateToTier(now, Tier1Min)

	bFull := e.accum
	bFull.Timestamp = ts
	e.accumExt.finalizeInto(&bFull)
	e.finalizeAccumSketchesInto(&bFull, MaxTopDomains)

	// Tier 1 (1-min buckets) caps DomainStats at MaxTier1Domains (30) to stay lean on 1 GiB PoPs.
	bTier1 := cloneBucket(bFull)
	if len(bTier1.DomainStats) > MaxTier1Domains {
		bTier1.DomainStats = pruneTopDomainStats(bTier1.DomainStats, MaxTier1Domains)
	}
	e.tiers[Tier1Min].Put(bTier1)

	for tier := Tier2Five; tier <= Tier4Day; tier++ {
		coarseTS := truncateToTier(now, tier)
		existing := e.tiers[tier].findByTimestamp(coarseTS)
		if existing != nil {
			mergeBucketInto(existing, &bFull)
		} else {
			cp := cloneBucket(bFull)
			cp.Timestamp = coarseTS
			e.tiers[tier].Put(cp)
		}
	}

	e.accum = newBucket(time.Time{})
	e.accumExt = newAccumState()
	e.accumHLL = NewHLL(HLLPrecisionBucket)
	e.accumDomHLL = make(map[string]*HLL)
}

// RecordRUM records a same-origin visitor RUM timing report into the current
// bucket accumulator (and per-domain telemetry when ev.Domain is set).
func (e *Engine) RecordRUM(ev RUMEvent) {
	if !isPositiveFinite(ev.RTTMs) && !isPositiveFinite(ev.TTFBMs) && !isPositiveFinite(ev.PageLoadMs) && !isPositiveFinite(ev.DOMLoadMs) {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	cc := normalizeCountryKey(ev.Country)
	if cc == "" {
		cc = "XX"
	}
	if e.accum.CountryRUM == nil {
		e.accum.CountryRUM = make(map[string]RUMStat)
	}
	if _, ok := e.accum.CountryRUM[cc]; ok || len(e.accum.CountryRUM) < MaxCountriesPerBucket {
		rs := e.accum.CountryRUM[cc]
		rs.Observe(ev.RTTMs, ev.TTFBMs, ev.PageLoadMs)
		e.accum.CountryRUM[cc] = rs
	}

	if ev.Domain != "" {
		domKey := strings.ToLower(strings.TrimSpace(ev.Domain))
		if domKey != "" {
			if e.accum.DomainStats == nil {
				e.accum.DomainStats = make(map[string]DomainStat)
			}
			if ds, ok := e.accum.DomainStats[domKey]; ok || len(e.accum.DomainStats) < maxAccumEntities {
				if ds.CountryRUM == nil {
					ds.CountryRUM = make(map[string]RUMStat)
				}
				if _, exists := ds.CountryRUM[cc]; exists || len(ds.CountryRUM) < MaxCountriesPerDomain {
					rs := ds.CountryRUM[cc]
					rs.Observe(ev.RTTMs, ev.TTFBMs, ev.PageLoadMs)
					ds.CountryRUM[cc] = rs
				}
				e.accum.DomainStats[domKey] = ds
			}
		}
	}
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
		len(e.accum.StatusCodes) > 0 || len(e.accum.CountryRUM) > 0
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
	domLimit := MaxTopDomains
	if tier == Tier1Min {
		domLimit = MaxTier1Domains
	}
	e.finalizeAccumSketchesInto(&live, domLimit)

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
		hasRUM := false
		if b.DomainStats != nil {
			if ds, hasDS := b.DomainStats[domain]; hasDS && len(ds.CountryRUM) > 0 {
				hasRUM = true
			}
		}
		if (!ok || cnt <= 0) && !hasRUM {
			continue
		}
		multiDomain := len(b.Domains) > 1 || (len(b.DomainStats) > 1)
		if ok && cnt > 0 {
			b.Domains = map[string]int64{domain: cnt}
		} else {
			b.Domains = nil
		}

		if b.DomainStats != nil {
			if ds, hasDS := b.DomainStats[domain]; hasDS {
				b.DomainStats = map[string]DomainStat{domain: ds}
				b.CountryLatency = cloneCountryLatency(ds.CountryLatency)
				b.CountryHitLatency = cloneCountryLatency(ds.CountryHitLatency)
				b.CountryMissLatency = cloneCountryLatency(ds.CountryMissLatency)
				b.CountryRUM = cloneCountryRUM(ds.CountryRUM)
				if multiDomain {
					if len(ds.CountryLatency) > 0 {
						scopedCountries := make(map[string]int64, len(ds.CountryLatency))
						for cc, lh := range ds.CountryLatency {
							if n := lh.Total(); n > 0 {
								scopedCountries[cc] = n
							}
						}
						b.Countries = scopedCountries
					} else {
						b.Countries = nil
					}
					// Scope per-bucket traffic, cache, latency, and HLL accurately to this domain.
					b.BytesIn = ds.BytesIn
					b.BytesOut = ds.BytesOut
					b.BytesSaved = ds.BytesSaved
					b.BytesSavedRAM = ds.BytesSavedRAM
					b.BytesSavedComet = ds.BytesSavedComet
					b.CacheHits = ds.CacheHits
					b.CacheMisses = ds.CacheMisses
					b.CometHits = ds.CometHits
					b.CometPeerHits = ds.CometPeerHits
					b.CometMisses = ds.CometMisses
					b.TorExitRequests = ds.TorExitRequests
					b.TorOnionRequests = ds.TorOnionRequests
					b.LatencyHist = ds.LatencyHist
					if !ds.LatencyHist.IsEmpty() {
						p := ds.LatencyHist.Percentiles()
						b.LatencyP50Ms = p.P50Ms
						b.LatencyP95Ms = p.P95Ms
						b.LatencyP99Ms = p.P99Ms
					} else {
						b.LatencyP50Ms, b.LatencyP95Ms, b.LatencyP99Ms = 0, 0, 0
					}
					b.UniqueHLL = ds.UniqueHLL
					b.UniqueVisitors = EstimateHLLBase64(ds.UniqueHLL)
					nonErr := ds.Requests - ds.Err4xx - ds.Err5xx
					if nonErr < 0 {
						nonErr = 0
					}
					b.Requests = [4]int64{nonErr, 0, ds.Err4xx, ds.Err5xx}
				}
			} else {
				b.DomainStats = nil
				if multiDomain {
					b.CountryLatency = nil
					b.CountryHitLatency = nil
					b.CountryMissLatency = nil
					b.CountryRUM = nil
					b.Countries = nil
				}
			}
		} else if multiDomain {
			b.CountryLatency = nil
			b.CountryHitLatency = nil
			b.CountryMissLatency = nil
			b.CountryRUM = nil
			b.Countries = nil
		}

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
	dst.BytesSaved += src.BytesSaved
	dst.BytesSavedRAM += src.BytesSavedRAM
	dst.BytesSavedComet += src.BytesSavedComet
	dst.CacheHits += src.CacheHits
	dst.CacheMisses += src.CacheMisses
	dst.CacheBypasses += src.CacheBypasses
	dst.CometHits += src.CometHits
	dst.CometPeerHits += src.CometPeerHits
	dst.CometMisses += src.CometMisses
	dst.WAFBlocks += src.WAFBlocks
	dst.ShieldDrops += src.ShieldDrops
	dst.ShieldRateLimits += src.ShieldRateLimits
	dst.ShieldChallenges += src.ShieldChallenges
	dst.ShieldPoWPassed += src.ShieldPoWPassed
	dst.ShieldPoWFailed += src.ShieldPoWFailed
	dst.ShieldAuthBypasses += src.ShieldAuthBypasses
	dst.TorExitRequests += src.TorExitRequests
	dst.TorOnionRequests += src.TorOnionRequests

	dst.LatencyHist.Merge(src.LatencyHist)
	if !dst.LatencyHist.IsEmpty() {
		p := dst.LatencyHist.Percentiles()
		dst.LatencyP50Ms = p.P50Ms
		dst.LatencyP95Ms = p.P95Ms
		dst.LatencyP99Ms = p.P99Ms
	}
	if src.UniqueHLL != "" || dst.UniqueHLL != "" {
		dst.UniqueHLL = MergeHLLBase64(dst.UniqueHLL, src.UniqueHLL)
		dst.UniqueVisitors = EstimateHLLBase64(dst.UniqueHLL)
	}

	dst.Domains = mergeCountMaps(dst.Domains, src.Domains, MaxTopK)
	dst.DomainStats = mergeDomainStats(dst.DomainStats, src.DomainStats, MaxTopDomains)
	dst.Countries = mergeCountMaps(dst.Countries, src.Countries, MaxTopK)
	dst.CountryLatency = mergeCountryLatency(dst.CountryLatency, src.CountryLatency, MaxCountriesPerBucket)
	dst.CountryHitLatency = mergeCountryLatency(dst.CountryHitLatency, src.CountryHitLatency, MaxCountriesPerBucket)
	dst.CountryMissLatency = mergeCountryLatency(dst.CountryMissLatency, src.CountryMissLatency, MaxCountriesPerBucket)
	dst.CountryRUM = mergeCountryRUM(dst.CountryRUM, src.CountryRUM, MaxCountriesPerBucket)
	dst.Protocols = mergeCountMaps(dst.Protocols, src.Protocols, MaxTopK)
	dst.TLSVersions = mergeCountMaps(dst.TLSVersions, src.TLSVersions, MaxTopK)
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
	if e.loadPending.Load() {
		// Never overwrite unloaded historical analytics with empty buckets.
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	return db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(boltBucketName)
		if err != nil {
			return fmt.Errorf("create analytics bucket: %w", err)
		}
		for tier := Tier1Min; tier <= Tier4Day; tier++ {
			tierKey := []byte(fmt.Sprintf("tier_%d", tier))
			raw, err := json.Marshal(e.tiers[tier].All())
			if err != nil {
				return fmt.Errorf("marshal tier %d: %w", tier, err)
			}
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			if _, err := gz.Write(raw); err != nil {
				_ = gz.Close()
				return fmt.Errorf("gzip tier %d: %w", tier, err)
			}
			if err := gz.Close(); err != nil {
				return fmt.Errorf("close gzip tier %d: %w", tier, err)
			}
			if err := b.Put(tierKey, buf.Bytes()); err != nil {
				return fmt.Errorf("put tier %d: %w", tier, err)
			}
		}
		return nil
	})
}

// StartLoadFromDB loads persisted analytics asynchronously without blocking
// process startup or holding e.mu during BoltDB reads, gunzip, or JSON decode.
// FlushToDB skips writes until loading finishes, and callers must invoke
// WaitLoad before closing db.
func (e *Engine) StartLoadFromDB(db *bolt.DB, onErr func(error)) {
	if db == nil {
		return
	}
	e.loadPending.Store(true)
	e.loadWG.Add(1)
	go func() {
		defer e.loadWG.Done()
		defer e.loadPending.Store(false)
		if err := e.LoadFromDB(db); err != nil && onErr != nil {
			onErr(err)
		}
	}()
}

// WaitLoad blocks until any in-flight StartLoadFromDB call has exited.
func (e *Engine) WaitLoad() {
	if e == nil {
		return
	}
	e.loadWG.Wait()
}

func (e *Engine) LoadFromDB(db *bolt.DB) error {
	var loaded [4][]Bucket

	err := db.View(func(tx *bolt.Tx) error {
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
			// Backward-compatible gzip detection: transparently streams both
			// gzip-compressed blobs (magic 0x1f 0x8b) and legacy plain JSON blobs.
			if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
				gr, err := gzip.NewReader(bytes.NewReader(data))
				if err != nil {
					return fmt.Errorf("gunzip tier %d: %w", tier, err)
				}
				decErr := json.NewDecoder(gr).Decode(&buckets)
				_ = gr.Close()
				if decErr != nil {
					return fmt.Errorf("unmarshal tier %d: %w", tier, decErr)
				}
			} else if err := json.Unmarshal(data, &buckets); err != nil {
				return fmt.Errorf("unmarshal tier %d: %w", tier, err)
			}
			loaded[tier] = buckets
		}
		return nil
	})
	if err != nil {
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	for tier := Tier1Min; tier <= Tier4Day; tier++ {
		hist := loaded[tier]
		if len(hist) == 0 {
			continue
		}
		live := e.tiers[tier].All()
		if len(live) == 0 {
			for i := range hist {
				e.tiers[tier].Put(hist[i])
			}
			continue
		}
		liveIdx := make(map[int64]Bucket, len(live))
		for i := range live {
			liveIdx[live[i].Timestamp.UnixNano()] = live[i]
		}
		merged := newRingBuffer(e.tiers[tier].maxSize)
		for i := range hist {
			b := hist[i]
			key := b.Timestamp.UnixNano()
			if lb, ok := liveIdx[key]; ok {
				mergeBucketInto(&b, &lb)
				delete(liveIdx, key)
			}
			merged.Put(b)
		}
		for i := range live {
			if _, stillLive := liveIdx[live[i].Timestamp.UnixNano()]; stillLive {
				merged.Put(live[i])
			}
		}
		e.tiers[tier] = merged
	}
	return nil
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
