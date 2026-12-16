package analytics

import (
	"hash/fnv"
	"sort"
	"strings"
	"time"
)

const (
	// MaxTopK caps per-bucket top-K lists (ASNs, JA4s, Subnets, Domains, Countries)
	// to keep edge RAM overhead strictly under budget on 1 GiB nodes.
	MaxTopK = 100
	// MaxTopPaths caps per-bucket top path counts.
	MaxTopPaths = 50
	// DefaultMaxSecurityEvents is the bounded ring buffer capacity for recent security events.
	DefaultMaxSecurityEvents = 2000

	maxAccumEntities  = 2000
	maxUniqueIPSample = 512
	maxPoWSamples     = 512
)

// ASNStat summarizes traffic and mitigations for a single Autonomous System.
type ASNStat struct {
	ASN        string `json:"asn"`
	Org        string `json:"org,omitempty"`
	Requests   int64  `json:"requests"`
	Blocked    int64  `json:"blocked,omitempty"`
	Challenged int64  `json:"challenged,omitempty"`
	UniqueIPs  int64  `json:"unique_ips,omitempty"`
}

// JA4Stat summarizes traffic and spoof/mitigation signals for a TLS JA4 fingerprint.
type JA4Stat struct {
	Fingerprint   string `json:"fingerprint"`
	Requests      int64  `json:"requests"`
	Blocked       int64  `json:"blocked,omitempty"`
	Challenged    int64  `json:"challenged,omitempty"`
	SampleUA      string `json:"sample_ua,omitempty"`
	SpoofMismatch bool   `json:"spoof_mismatch,omitempty"`
	UniqueIPs     int64  `json:"unique_ips,omitempty"`
}

// SubnetStat summarizes traffic and mitigations for a /24 (IPv4) or /48 (IPv6) prefix.
type SubnetStat struct {
	Subnet     string `json:"subnet"`
	ASN        string `json:"asn,omitempty"`
	Country    string `json:"country,omitempty"`
	Requests   int64  `json:"requests"`
	Blocked    int64  `json:"blocked,omitempty"`
	Challenged int64  `json:"challenged,omitempty"`
}

// PathStat summarizes traffic and mitigations for a normalized request path.
type PathStat struct {
	Path       string `json:"path"`
	Requests   int64  `json:"requests"`
	Blocked    int64  `json:"blocked,omitempty"`
	Challenged int64  `json:"challenged,omitempty"`
}

// SecurityEvent captures a single security-relevant request (WAF block, Shield
// drop/ratelimit/challenge/PoW/auth_bypass, spoofed UA, or headless detection)
// stored in the bounded recent-events ring buffer.
type SecurityEvent struct {
	Timestamp       time.Time `json:"timestamp"`
	NodeID          string    `json:"node_id,omitempty"`
	Domain          string    `json:"domain"`
	ClientIP        string    `json:"client_ip,omitempty"`
	Subnet          string    `json:"subnet,omitempty"`
	ASN             string    `json:"asn,omitempty"`
	ASNOrg          string    `json:"asn_org,omitempty"`
	Country         string    `json:"country,omitempty"`
	Method          string    `json:"method,omitempty"`
	Path            string    `json:"path,omitempty"`
	Protocol        string    `json:"protocol,omitempty"`
	StatusCode      int       `json:"status_code"`
	Action          string    `json:"action"`
	Reason          string    `json:"reason,omitempty"`
	RuleID          string    `json:"rule_id,omitempty"`
	JA4             string    `json:"ja4,omitempty"`
	UserAgent       string    `json:"user_agent,omitempty"`
	UAClass         string    `json:"ua_class,omitempty"`
	SpoofMismatch   bool      `json:"spoof_mismatch,omitempty"`
	MismatchFlags   []string  `json:"mismatch_flags,omitempty"`
	HeadlessScore   int       `json:"headless_score,omitempty"`
	HeadlessSignals []string  `json:"headless_signals,omitempty"`
	PoWSolveMs      int64     `json:"pow_solve_ms,omitempty"`
}

// SecurityEventFilter filters queries against the recent SecurityEvent ring.
type SecurityEventFilter struct {
	NodeID           string
	Domain           string
	Action           string
	ASN              string
	Country          string
	JA4              string
	UAClass          string
	MinHeadlessScore int
	Search           string
	From             time.Time
	To               time.Time
	Limit            int
}

// SecuritySummary aggregates security telemetry across a queried time range
// (single node or merged fleet-wide).
type SecuritySummary struct {
	From               time.Time        `json:"from"`
	To                 time.Time        `json:"to"`
	Node               string           `json:"node,omitempty"`
	Domain             string           `json:"domain,omitempty"`
	TotalRequests      int64            `json:"total_requests"`
	WAFBlocks          int64            `json:"waf_blocks"`
	ShieldDrops        int64            `json:"shield_drops"`
	ShieldRateLimits   int64            `json:"shield_ratelimits"`
	ShieldChallenges   int64            `json:"shield_challenges"`
	ShieldPoWPassed    int64            `json:"shield_pow_passed"`
	ShieldPoWFailed    int64            `json:"shield_pow_failed"`
	ShieldAuthBypasses int64            `json:"shield_auth_bypasses"`
	PoWSolveMsP50      int64            `json:"pow_solve_ms_p50,omitempty"`
	PoWSolveMsP95      int64            `json:"pow_solve_ms_p95,omitempty"`
	Protocols          map[string]int64 `json:"protocols,omitempty"`
	UAClasses          map[string]int64 `json:"ua_classes,omitempty"`
	HeadlessSignals    map[string]int64 `json:"headless_signals,omitempty"`
	TopASNs            []ASNStat        `json:"top_asns,omitempty"`
	TopJA4s            []JA4Stat        `json:"top_ja4s,omitempty"`
	TopSubnets         []SubnetStat     `json:"top_subnets,omitempty"`
	TopPaths           []PathStat       `json:"top_paths,omitempty"`
	TopCountries       map[string]int64 `json:"top_countries,omitempty"`
	TopDomains         map[string]int64 `json:"top_domains,omitempty"`
}

// securityEventRing is a fixed-capacity circular buffer of SecurityEvents.
type securityEventRing struct {
	events  []SecurityEvent
	maxSize int
	head    int
	count   int
}

func newSecurityEventRing(maxSize int) *securityEventRing {
	if maxSize <= 0 {
		maxSize = DefaultMaxSecurityEvents
	}
	return &securityEventRing{
		events:  make([]SecurityEvent, maxSize),
		maxSize: maxSize,
	}
}

func (r *securityEventRing) Add(ev SecurityEvent) {
	r.events[r.head] = ev
	r.head = (r.head + 1) % r.maxSize
	if r.count < r.maxSize {
		r.count++
	}
}

func (r *securityEventRing) Query(f SecurityEventFilter) []SecurityEvent {
	if r.count == 0 {
		return []SecurityEvent{}
	}
	limit := f.Limit
	if limit <= 0 || limit > r.maxSize {
		limit = 200
	}

	searchLower := strings.ToLower(strings.TrimSpace(f.Search))
	domainFilter := strings.ToLower(strings.TrimSpace(f.Domain))
	actionFilter := strings.ToLower(strings.TrimSpace(f.Action))
	asnFilter := strings.ToUpper(strings.TrimSpace(f.ASN))
	countryFilter := strings.ToUpper(strings.TrimSpace(f.Country))
	ja4Filter := strings.TrimSpace(f.JA4)
	uaClassFilter := strings.ToLower(strings.TrimSpace(f.UAClass))
	nodeFilter := strings.TrimSpace(f.NodeID)

	out := make([]SecurityEvent, 0, min(limit, r.count))
	// Iterate newest-first.
	for i := 0; i < r.count && len(out) < limit; i++ {
		idx := r.head - 1 - i
		if idx < 0 {
			idx += r.maxSize
		}
		ev := r.events[idx]
		if !matchesSecurityEvent(ev, nodeFilter, domainFilter, actionFilter, asnFilter, countryFilter, ja4Filter, uaClassFilter, f.MinHeadlessScore, searchLower, f.From, f.To) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

func matchesSecurityEvent(
	ev SecurityEvent,
	nodeFilter, domainFilter, actionFilter, asnFilter, countryFilter, ja4Filter, uaClassFilter string,
	minHeadless int,
	searchLower string,
	from, to time.Time,
) bool {
	if nodeFilter != "" && nodeFilter != "all" && ev.NodeID != nodeFilter {
		return false
	}
	if domainFilter != "" && strings.ToLower(ev.Domain) != domainFilter {
		return false
	}
	if actionFilter != "" && strings.ToLower(ev.Action) != actionFilter {
		return false
	}
	if asnFilter != "" && strings.ToUpper(ev.ASN) != asnFilter {
		return false
	}
	if countryFilter != "" && strings.ToUpper(ev.Country) != countryFilter {
		return false
	}
	if ja4Filter != "" && ev.JA4 != ja4Filter {
		return false
	}
	if uaClassFilter != "" && strings.ToLower(ev.UAClass) != uaClassFilter {
		return false
	}
	if minHeadless > 0 && ev.HeadlessScore < minHeadless {
		return false
	}
	if !from.IsZero() && ev.Timestamp.Before(from) {
		return false
	}
	if !to.IsZero() && !ev.Timestamp.Before(to) {
		return false
	}
	if searchLower != "" {
		if !strings.Contains(strings.ToLower(ev.Domain), searchLower) &&
			!strings.Contains(strings.ToLower(ev.Path), searchLower) &&
			!strings.Contains(strings.ToLower(ev.ClientIP), searchLower) &&
			!strings.Contains(strings.ToLower(ev.Subnet), searchLower) &&
			!strings.Contains(strings.ToLower(ev.ASN), searchLower) &&
			!strings.Contains(strings.ToLower(ev.ASNOrg), searchLower) &&
			!strings.Contains(strings.ToLower(ev.JA4), searchLower) &&
			!strings.Contains(strings.ToLower(ev.UserAgent), searchLower) &&
			!strings.Contains(strings.ToLower(ev.Reason), searchLower) &&
			!strings.Contains(strings.ToLower(ev.RuleID), searchLower) {
			return false
		}
	}
	return true
}

// accumState holds bounded live aggregation maps for the in-progress 1-minute
// accumulator bucket. Freed on every Flush() so completed buckets carry only
// pruned top-K slices and scalar percentiles.
type accumState struct {
	asns       map[string]*asnAccum
	ja4s       map[string]*ja4Accum
	subnets    map[string]*SubnetStat
	paths      map[string]*PathStat
	powSamples []int64
}

type asnAccum struct {
	stat ASNStat
	ips  map[uint64]struct{}
}

type ja4Accum struct {
	stat JA4Stat
	ips  map[uint64]struct{}
}

func newAccumState() *accumState {
	return &accumState{}
}

func hashIP64(ip string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(ip))
	return h.Sum64()
}

func (a *accumState) record(ev RequestEvent) {
	isBlocked := ev.WAFBlocked || ev.ShieldAction == "drop" || ev.ShieldAction == "ratelimit"
	isChallenged := ev.ShieldAction == "challenge" || ev.ShieldAction == "pow_failed"

	var ipHash uint64
	if ev.ClientIP != "" {
		ipHash = hashIP64(ev.ClientIP)
	}

	if ev.ASN != "" {
		if a.asns == nil {
			a.asns = make(map[string]*asnAccum)
		}
		cur, ok := a.asns[ev.ASN]
		if !ok && len(a.asns) < maxAccumEntities {
			cur = &asnAccum{
				stat: ASNStat{ASN: ev.ASN, Org: ev.ASNOrg},
			}
			a.asns[ev.ASN] = cur
			ok = true
		}
		if ok {
			cur.stat.Requests++
			if cur.stat.Org == "" && ev.ASNOrg != "" {
				cur.stat.Org = ev.ASNOrg
			}
			if isBlocked {
				cur.stat.Blocked++
			}
			if isChallenged {
				cur.stat.Challenged++
			}
			if ipHash != 0 {
				if cur.ips == nil {
					cur.ips = make(map[uint64]struct{})
				}
				if len(cur.ips) < maxUniqueIPSample {
					cur.ips[ipHash] = struct{}{}
				}
			}
		}
	}

	if ev.JA4 != "" {
		if a.ja4s == nil {
			a.ja4s = make(map[string]*ja4Accum)
		}
		cur, ok := a.ja4s[ev.JA4]
		if !ok && len(a.ja4s) < maxAccumEntities {
			cur = &ja4Accum{
				stat: JA4Stat{
					Fingerprint: ev.JA4,
					SampleUA:    truncateString(ev.UserAgent, 160),
				},
			}
			a.ja4s[ev.JA4] = cur
			ok = true
		}
		if ok {
			cur.stat.Requests++
			if isBlocked {
				cur.stat.Blocked++
			}
			if isChallenged {
				cur.stat.Challenged++
			}
			if ev.SpoofMismatch {
				cur.stat.SpoofMismatch = true
			}
			if cur.stat.SampleUA == "" && ev.UserAgent != "" {
				cur.stat.SampleUA = truncateString(ev.UserAgent, 160)
			}
			if ipHash != 0 {
				if cur.ips == nil {
					cur.ips = make(map[uint64]struct{})
				}
				if len(cur.ips) < maxUniqueIPSample {
					cur.ips[ipHash] = struct{}{}
				}
			}
		}
	}

	if ev.Subnet != "" {
		if a.subnets == nil {
			a.subnets = make(map[string]*SubnetStat)
		}
		cur, ok := a.subnets[ev.Subnet]
		if !ok && len(a.subnets) < maxAccumEntities {
			cur = &SubnetStat{
				Subnet:  ev.Subnet,
				ASN:     ev.ASN,
				Country: ev.Country,
			}
			a.subnets[ev.Subnet] = cur
			ok = true
		}
		if ok {
			cur.Requests++
			if cur.ASN == "" && ev.ASN != "" {
				cur.ASN = ev.ASN
			}
			if cur.Country == "" && ev.Country != "" {
				cur.Country = ev.Country
			}
			if isBlocked {
				cur.Blocked++
			}
			if isChallenged {
				cur.Challenged++
			}
		}
	}

	if ev.Path != "" {
		normPath := truncateString(ev.Path, 160)
		if a.paths == nil {
			a.paths = make(map[string]*PathStat)
		}
		cur, ok := a.paths[normPath]
		if !ok && len(a.paths) < maxAccumEntities {
			cur = &PathStat{Path: normPath}
			a.paths[normPath] = cur
			ok = true
		}
		if ok {
			cur.Requests++
			if isBlocked {
				cur.Blocked++
			}
			if isChallenged {
				cur.Challenged++
			}
		}
	}

	if ev.PoWSolveMs > 0 && len(a.powSamples) < maxPoWSamples {
		a.powSamples = append(a.powSamples, ev.PoWSolveMs)
	}
}

func (a *accumState) finalizeInto(b *Bucket) {
	if a == nil {
		return
	}
	if len(a.asns) > 0 {
		list := make([]ASNStat, 0, len(a.asns))
		for _, v := range a.asns {
			st := v.stat
			st.UniqueIPs = int64(len(v.ips))
			list = append(list, st)
		}
		b.ASNs = pruneTopASNs(list, MaxTopK)
	}
	if len(a.ja4s) > 0 {
		list := make([]JA4Stat, 0, len(a.ja4s))
		for _, v := range a.ja4s {
			st := v.stat
			st.UniqueIPs = int64(len(v.ips))
			list = append(list, st)
		}
		b.JA4s = pruneTopJA4s(list, MaxTopK)
	}
	if len(a.subnets) > 0 {
		list := make([]SubnetStat, 0, len(a.subnets))
		for _, v := range a.subnets {
			list = append(list, *v)
		}
		b.Subnets = pruneTopSubnets(list, MaxTopK)
	}
	if len(a.paths) > 0 {
		list := make([]PathStat, 0, len(a.paths))
		for _, v := range a.paths {
			list = append(list, *v)
		}
		b.Paths = pruneTopPaths(list, MaxTopPaths)
	}
	if len(a.powSamples) > 0 {
		sort.Slice(a.powSamples, func(i, j int) bool { return a.powSamples[i] < a.powSamples[j] })
		b.PoWSolveMsP50 = percentileSorted(a.powSamples, 50)
		b.PoWSolveMsP95 = percentileSorted(a.powSamples, 95)
	}
	// Prune maps on bucket too to keep bounded top-100.
	b.Domains = pruneTopMap(b.Domains, MaxTopK)
	b.Countries = pruneTopMap(b.Countries, MaxTopK)
	b.HeadlessSignals = pruneTopMap(b.HeadlessSignals, MaxTopK)
}

func percentileSorted(samples []int64, pct int) int64 {
	if len(samples) == 0 {
		return 0
	}
	idx := (len(samples)*pct + 99) / 100
	if idx > 0 {
		idx--
	}
	if idx >= len(samples) {
		idx = len(samples) - 1
	}
	return samples[idx]
}

func pruneTopMap(m map[string]int64, limit int) map[string]int64 {
	if len(m) <= limit {
		return m
	}
	type kv struct {
		k string
		v int64
	}
	items := make([]kv, 0, len(m))
	for k, v := range m {
		items = append(items, kv{k: k, v: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].v != items[j].v {
			return items[i].v > items[j].v
		}
		return items[i].k < items[j].k
	})
	out := make(map[string]int64, limit)
	for _, it := range items[:limit] {
		out[it.k] = it.v
	}
	return out
}

func pruneTopASNs(list []ASNStat, limit int) []ASNStat {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Requests != list[j].Requests {
			return list[i].Requests > list[j].Requests
		}
		return list[i].ASN < list[j].ASN
	})
	if len(list) > limit {
		return list[:limit]
	}
	return list
}

func pruneTopJA4s(list []JA4Stat, limit int) []JA4Stat {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Requests != list[j].Requests {
			return list[i].Requests > list[j].Requests
		}
		return list[i].Fingerprint < list[j].Fingerprint
	})
	if len(list) > limit {
		return list[:limit]
	}
	return list
}

func pruneTopSubnets(list []SubnetStat, limit int) []SubnetStat {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Requests != list[j].Requests {
			return list[i].Requests > list[j].Requests
		}
		return list[i].Subnet < list[j].Subnet
	})
	if len(list) > limit {
		return list[:limit]
	}
	return list
}

func pruneTopPaths(list []PathStat, limit int) []PathStat {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Requests != list[j].Requests {
			return list[i].Requests > list[j].Requests
		}
		return list[i].Path < list[j].Path
	})
	if len(list) > limit {
		return list[:limit]
	}
	return list
}

func mergeASNs(a, b []ASNStat, limit int) []ASNStat {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	m := make(map[string]*ASNStat, len(a)+len(b))
	add := func(list []ASNStat) {
		for _, s := range list {
			cur, ok := m[s.ASN]
			if !ok {
				cp := s
				m[s.ASN] = &cp
				continue
			}
			cur.Requests += s.Requests
			cur.Blocked += s.Blocked
			cur.Challenged += s.Challenged
			cur.UniqueIPs += s.UniqueIPs
			if cur.Org == "" && s.Org != "" {
				cur.Org = s.Org
			}
		}
	}
	add(a)
	add(b)
	out := make([]ASNStat, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	return pruneTopASNs(out, limit)
}

func mergeJA4s(a, b []JA4Stat, limit int) []JA4Stat {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	m := make(map[string]*JA4Stat, len(a)+len(b))
	add := func(list []JA4Stat) {
		for _, s := range list {
			cur, ok := m[s.Fingerprint]
			if !ok {
				cp := s
				m[s.Fingerprint] = &cp
				continue
			}
			cur.Requests += s.Requests
			cur.Blocked += s.Blocked
			cur.Challenged += s.Challenged
			cur.UniqueIPs += s.UniqueIPs
			cur.SpoofMismatch = cur.SpoofMismatch || s.SpoofMismatch
			if cur.SampleUA == "" && s.SampleUA != "" {
				cur.SampleUA = s.SampleUA
			}
		}
	}
	add(a)
	add(b)
	out := make([]JA4Stat, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	return pruneTopJA4s(out, limit)
}

func mergeSubnets(a, b []SubnetStat, limit int) []SubnetStat {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	m := make(map[string]*SubnetStat, len(a)+len(b))
	add := func(list []SubnetStat) {
		for _, s := range list {
			cur, ok := m[s.Subnet]
			if !ok {
				cp := s
				m[s.Subnet] = &cp
				continue
			}
			cur.Requests += s.Requests
			cur.Blocked += s.Blocked
			cur.Challenged += s.Challenged
			if cur.ASN == "" && s.ASN != "" {
				cur.ASN = s.ASN
			}
			if cur.Country == "" && s.Country != "" {
				cur.Country = s.Country
			}
		}
	}
	add(a)
	add(b)
	out := make([]SubnetStat, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	return pruneTopSubnets(out, limit)
}

func mergePaths(a, b []PathStat, limit int) []PathStat {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	m := make(map[string]*PathStat, len(a)+len(b))
	add := func(list []PathStat) {
		for _, s := range list {
			cur, ok := m[s.Path]
			if !ok {
				cp := s
				m[s.Path] = &cp
				continue
			}
			cur.Requests += s.Requests
			cur.Blocked += s.Blocked
			cur.Challenged += s.Challenged
		}
	}
	add(a)
	add(b)
	out := make([]PathStat, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	return pruneTopPaths(out, limit)
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// SummarizeBuckets builds a SecuritySummary from a slice of buckets.
func SummarizeBuckets(buckets []Bucket, from, to time.Time, node, domain string) SecuritySummary {
	sum := SecuritySummary{
		From:   from,
		To:     to,
		Node:   node,
		Domain: domain,
	}
	if len(buckets) == 0 {
		return sum
	}

	var merged Bucket
	var p50s, p95s []int64
	for i := range buckets {
		b := &buckets[i]
		mergeBucketInto(&merged, b)
		if b.PoWSolveMsP50 > 0 {
			p50s = append(p50s, b.PoWSolveMsP50)
		}
		if b.PoWSolveMsP95 > 0 {
			p95s = append(p95s, b.PoWSolveMsP95)
		}
	}
	for _, c := range merged.Requests {
		sum.TotalRequests += c
	}
	sum.WAFBlocks = merged.WAFBlocks
	sum.ShieldDrops = merged.ShieldDrops
	sum.ShieldRateLimits = merged.ShieldRateLimits
	sum.ShieldChallenges = merged.ShieldChallenges
	sum.ShieldPoWPassed = merged.ShieldPoWPassed
	sum.ShieldPoWFailed = merged.ShieldPoWFailed
	sum.ShieldAuthBypasses = merged.ShieldAuthBypasses
	sum.Protocols = merged.Protocols
	sum.UAClasses = merged.UAClasses
	sum.HeadlessSignals = merged.HeadlessSignals
	sum.TopASNs = merged.ASNs
	sum.TopJA4s = merged.JA4s
	sum.TopSubnets = merged.Subnets
	sum.TopPaths = merged.Paths
	sum.TopCountries = merged.Countries
	sum.TopDomains = merged.Domains

	if len(p50s) > 0 {
		sort.Slice(p50s, func(i, j int) bool { return p50s[i] < p50s[j] })
		sum.PoWSolveMsP50 = percentileSorted(p50s, 50)
	}
	if len(p95s) > 0 {
		sort.Slice(p95s, func(i, j int) bool { return p95s[i] < p95s[j] })
		sum.PoWSolveMsP95 = percentileSorted(p95s, 95)
	}
	return sum
}
