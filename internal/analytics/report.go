package analytics

import (
	"math"
	"sort"
	"strings"
	"time"
)

const (
	// MaxTopDomains caps per-bucket DomainStats on Tier 2-4.
	MaxTopDomains = 50
	// MaxTier1Domains caps per-bucket DomainStats on Tier 1 (1-min buckets) to bound 1 GiB PoP RAM.
	MaxTier1Domains = 30
)

// CometStatus captures the X-Comet-Status outcome for a request.
type CometStatus int

const (
	CometNone CometStatus = iota
	CometHit
	CometPeerHit
	CometNegHit
	CometMiss
)

// DomainStat tracks bounded per-domain traffic, cache, error, latency, and HLL
// telemetry inside a Bucket (internal storage & :4648 fan-out).
type DomainStat struct {
	Requests           int64                       `json:"requests"`
	BytesIn            int64                       `json:"bytes_in,omitempty"`
	BytesOut           int64                       `json:"bytes_out,omitempty"`
	BytesSaved         int64                       `json:"bytes_saved,omitempty"`
	BytesSavedRAM      int64                       `json:"bytes_saved_ram,omitempty"`
	BytesSavedComet    int64                       `json:"bytes_saved_comet,omitempty"`
	CacheHits          int64                       `json:"cache_hits,omitempty"`
	CacheMisses        int64                       `json:"cache_misses,omitempty"`
	CometHits          int64                       `json:"comet_hits,omitempty"`
	CometPeerHits      int64                       `json:"comet_peer_hits,omitempty"`
	CometMisses        int64                       `json:"comet_misses,omitempty"`
	Err4xx             int64                       `json:"err_4xx,omitempty"`
	Err4xxNon418       int64                       `json:"err_4xx_non_418,omitempty"`
	Err5xx             int64                       `json:"err_5xx,omitempty"`
	TorExitRequests    int64                       `json:"tor_exit_requests,omitempty"`
	TorOnionRequests   int64                       `json:"tor_onion_requests,omitempty"`
	LatencyHist        LatencyHistogram            `json:"latency_hist,omitzero"`
	UniqueHLL          string                      `json:"unique_hll,omitempty"`
	CountryLatency     map[string]LatencyHistogram `json:"country_latency,omitempty"`
	CountryHitLatency  map[string]LatencyHistogram `json:"country_hit_latency,omitempty"`
	CountryMissLatency map[string]LatencyHistogram `json:"country_miss_latency,omitempty"`
	CountryRUM         map[string]RUMStat          `json:"country_rum,omitempty"`
}

// NodeMeta carries optional geographic/location metadata for an EdgeNode.
type NodeMeta struct {
	Location  string
	Country   string
	Continent string
}

// ReportSummary captures high-level KPI totals for an AnalyticsReport.
type ReportSummary struct {
	TotalRequests          int64    `json:"total_requests"`
	RequestsByClass        [4]int64 `json:"requests_by_class"`
	UniqueVisitors         int64    `json:"unique_visitors"`
	UniqueVisitorsMultiDay bool     `json:"unique_visitors_multi_day"`
	BytesIn                int64    `json:"bytes_in"`
	BytesOut               int64    `json:"bytes_out"`
	BytesSaved             int64    `json:"bytes_saved"`
	BytesSavedRAM          int64    `json:"bytes_saved_ram"`
	BytesSavedComet        int64    `json:"bytes_saved_comet"`
	BandwidthSavedPct      float64  `json:"bandwidth_saved_pct"`
	CacheHits              int64    `json:"cache_hits"`
	CacheMisses            int64    `json:"cache_misses"`
	CacheBypasses          int64    `json:"cache_bypasses"`
	CometHits              int64    `json:"comet_hits"`
	CometPeerHits          int64    `json:"comet_peer_hits"`
	CometMisses            int64    `json:"comet_misses"`
	CacheHitPct            float64  `json:"cache_hit_pct"`
	RAMHitPct              float64  `json:"ram_hit_pct"`
	CometHitPct            float64  `json:"comet_hit_pct"`
	WAFBlocks              int64    `json:"waf_blocks"`
	ShieldDrops            int64    `json:"shield_drops"`
	ShieldRateLimits       int64    `json:"shield_ratelimits"`
	ShieldChallenges       int64    `json:"shield_challenges"`
	Err4xx                 int64    `json:"err_4xx"`
	Err4xxNon418           int64    `json:"err_4xx_non_418"`
	Err5xx                 int64    `json:"err_5xx"`
	ErrorRatePct           float64  `json:"error_rate_pct"`
	LatencyP50Ms           int64    `json:"latency_p50_ms"`
	LatencyP95Ms           int64    `json:"latency_p95_ms"`
	LatencyP99Ms           int64    `json:"latency_p99_ms"`
	RUMSamples             int64    `json:"rum_samples,omitempty"`
	RUMRTTP50Ms            int64    `json:"rum_rtt_p50_ms,omitempty"`
	RUMRTTP95Ms            int64    `json:"rum_rtt_p95_ms,omitempty"`
	RUMTTFBP50Ms           int64    `json:"rum_ttfb_p50_ms,omitempty"`
	RUMTTFBP95Ms           int64    `json:"rum_ttfb_p95_ms,omitempty"`
	RUMLoadP50Ms           int64    `json:"rum_load_p50_ms,omitempty"`
	RUMLoadP95Ms           int64    `json:"rum_load_p95_ms,omitempty"`
	ActiveNodes            int      `json:"active_nodes"`
	TotalNodes             int      `json:"total_nodes"`
	TorExitRequests        int64    `json:"tor_exit_requests"`
	TorOnionRequests       int64    `json:"tor_onion_requests"`
}

// NodeSummary summarizes a single edge PoP's utilisation during the queried window.
type NodeSummary struct {
	NodeID         string  `json:"node_id"`
	Location       string  `json:"location,omitempty"`
	Country        string  `json:"country,omitempty"`
	Continent      string  `json:"continent,omitempty"`
	Requests       int64   `json:"requests"`
	UniqueVisitors int64   `json:"unique_visitors"`
	BytesIn        int64   `json:"bytes_in"`
	BytesOut       int64   `json:"bytes_out"`
	BytesSaved     int64   `json:"bytes_saved"`
	CacheHits      int64   `json:"cache_hits"`
	CacheMisses    int64   `json:"cache_misses"`
	CometHits      int64   `json:"comet_hits"`
	CometPeerHits  int64   `json:"comet_peer_hits"`
	CometMisses    int64   `json:"comet_misses"`
	CacheHitPct    float64 `json:"cache_hit_pct"`
	Err4xx         int64   `json:"err_4xx"`
	Err5xx         int64   `json:"err_5xx"`
	LatencyP50Ms   int64   `json:"latency_p50_ms"`
	LatencyP95Ms   int64   `json:"latency_p95_ms"`
	LatencyP99Ms   int64   `json:"latency_p99_ms"`
	RUMSamples     int64   `json:"rum_samples,omitempty"`
	RTTP50Ms       int64   `json:"rtt_p50_ms,omitempty"`
	RTTP95Ms       int64   `json:"rtt_p95_ms,omitempty"`
	LoadP50Ms      int64   `json:"load_p50_ms,omitempty"`
	LoadP95Ms      int64   `json:"load_p95_ms,omitempty"`
	SharePct       float64 `json:"share_pct"`
}

// DomainReportStat summarizes aggregated metrics for a single site/domain.
type DomainReportStat struct {
	Domain         string  `json:"domain"`
	Requests       int64   `json:"requests"`
	UniqueVisitors int64   `json:"unique_visitors"`
	BytesIn        int64   `json:"bytes_in"`
	BytesOut       int64   `json:"bytes_out"`
	BytesSaved     int64   `json:"bytes_saved"`
	CacheHits      int64   `json:"cache_hits"`
	CacheMisses    int64   `json:"cache_misses"`
	CometHits      int64   `json:"comet_hits"`
	CometPeerHits  int64   `json:"comet_peer_hits"`
	CometMisses    int64   `json:"comet_misses"`
	CacheHitPct    float64 `json:"cache_hit_pct"`
	Err4xx         int64   `json:"err_4xx"`
	Err5xx         int64   `json:"err_5xx"`
	ErrorRatePct   float64 `json:"error_rate_pct"`
	LatencyP50Ms   int64   `json:"latency_p50_ms"`
	LatencyP95Ms   int64   `json:"latency_p95_ms"`
	SharePct       float64 `json:"share_pct"`
}

// CountryNodeShare captures how much of a country's traffic was served by a given PoP.
type CountryNodeShare struct {
	NodeID   string  `json:"node_id"`
	Requests int64   `json:"requests"`
	SharePct float64 `json:"share_pct"`
}

// CountrySummary aggregates requests, edge latency (overall, hit, miss), serving
// PoPs, and visitor RUM metrics for a single ISO-2 country with its continent.
type CountrySummary struct {
	Country          string             `json:"country"`
	Continent        string             `json:"continent"`
	Requests         int64              `json:"requests"`
	SharePct         float64            `json:"share_pct"`
	LatencyP50Ms     int64              `json:"latency_p50_ms,omitempty"`
	LatencyP95Ms     int64              `json:"latency_p95_ms,omitempty"`
	HitLatencyP50Ms  int64              `json:"hit_latency_p50_ms,omitempty"`
	HitLatencyP95Ms  int64              `json:"hit_latency_p95_ms,omitempty"`
	MissLatencyP50Ms int64              `json:"miss_latency_p50_ms,omitempty"`
	MissLatencyP95Ms int64              `json:"miss_latency_p95_ms,omitempty"`
	RUMSamples       int64              `json:"rum_samples,omitempty"`
	RTTP50Ms         int64              `json:"rtt_p50_ms,omitempty"`
	RTTP95Ms         int64              `json:"rtt_p95_ms,omitempty"`
	TTFBP50Ms        int64              `json:"ttfb_p50_ms,omitempty"`
	TTFBP95Ms        int64              `json:"ttfb_p95_ms,omitempty"`
	LoadP50Ms        int64              `json:"load_p50_ms,omitempty"`
	LoadP95Ms        int64              `json:"load_p95_ms,omitempty"`
	ServingNodes     []CountryNodeShare `json:"serving_nodes,omitempty"`
}

// ContinentSummary aggregates requests for a two-letter continent code.
type ContinentSummary struct {
	Continent string  `json:"continent"`
	Requests  int64   `json:"requests"`
	SharePct  float64 `json:"share_pct"`
}

// Report is the structured response envelope for GET /api/v1/analytics/report.
type Report struct {
	From             time.Time                  `json:"from"`
	To               time.Time                  `json:"to"`
	Tier             Tier                       `json:"tier"`
	Node             string                     `json:"node"`
	Domain           string                     `json:"domain"`
	Summary          ReportSummary              `json:"summary"`
	Buckets          []Bucket                   `json:"buckets"`
	Nodes            []NodeSummary              `json:"nodes"`
	Domains          []DomainReportStat         `json:"domains"`
	Countries        []CountrySummary           `json:"countries"`
	Continents       []ContinentSummary         `json:"continents"`
	ASNs             []ASNStat                  `json:"asns"`
	Paths            []PathStat                 `json:"paths"`
	StatusCodes      map[string]int64           `json:"status_codes"`
	DomainErrors     map[string]DomainErrorStat `json:"domain_errors"`
	ErrorSources     []ErrorSourceStat          `json:"error_sources"`
	Protocols        map[string]int64           `json:"protocols"`
	TLSVersions      map[string]int64           `json:"tls_versions"`
	LatencyHistogram []LatencyBin               `json:"latency_histogram"`
	PeerErrors       []PeerError                `json:"peer_errors,omitempty"`
}

func roundPct(num, den int64) float64 {
	if den <= 0 || num <= 0 {
		return 0
	}
	return math.Round((float64(num)/float64(den))*1000.0) / 10.0
}

func combinedCacheHitPct(cacheHits, cacheMisses, cometHits, cometPeerHits, cometMisses int64) float64 {
	hits := cacheHits + cometHits + cometPeerHits
	den := hits + cacheMisses + cometMisses
	return roundPct(hits, den)
}

func cloneDomainStats(src map[string]DomainStat) map[string]DomainStat {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]DomainStat, len(src))
	for k, v := range src {
		v.CountryLatency = cloneCountryLatency(v.CountryLatency)
		v.CountryHitLatency = cloneCountryLatency(v.CountryHitLatency)
		v.CountryMissLatency = cloneCountryLatency(v.CountryMissLatency)
		v.CountryRUM = cloneCountryRUM(v.CountryRUM)
		out[k] = v
	}
	return out
}

func mergeDomainStats(dst, src map[string]DomainStat, limit int) map[string]DomainStat {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]DomainStat, len(src))
	}
	for dom, sv := range src {
		dv, ok := dst[dom]
		if !ok {
			sv.CountryLatency = cloneCountryLatency(sv.CountryLatency)
			sv.CountryHitLatency = cloneCountryLatency(sv.CountryHitLatency)
			sv.CountryMissLatency = cloneCountryLatency(sv.CountryMissLatency)
			sv.CountryRUM = cloneCountryRUM(sv.CountryRUM)
			dst[dom] = sv
			continue
		}
		dv.Requests += sv.Requests
		dv.BytesIn += sv.BytesIn
		dv.BytesOut += sv.BytesOut
		dv.BytesSaved += sv.BytesSaved
		dv.BytesSavedRAM += sv.BytesSavedRAM
		dv.BytesSavedComet += sv.BytesSavedComet
		dv.CacheHits += sv.CacheHits
		dv.CacheMisses += sv.CacheMisses
		dv.CometHits += sv.CometHits
		dv.CometPeerHits += sv.CometPeerHits
		dv.CometMisses += sv.CometMisses
		dv.Err4xx += sv.Err4xx
		dv.Err4xxNon418 += sv.Err4xxNon418
		dv.Err5xx += sv.Err5xx
		dv.TorExitRequests += sv.TorExitRequests
		dv.TorOnionRequests += sv.TorOnionRequests
		dv.LatencyHist.Merge(sv.LatencyHist)
		dv.UniqueHLL = MergeHLLBase64(dv.UniqueHLL, sv.UniqueHLL)
		dv.CountryLatency = mergeCountryLatency(dv.CountryLatency, sv.CountryLatency, MaxCountriesPerDomain)
		dv.CountryHitLatency = mergeCountryLatency(dv.CountryHitLatency, sv.CountryHitLatency, MaxCountriesPerDomain)
		dv.CountryMissLatency = mergeCountryLatency(dv.CountryMissLatency, sv.CountryMissLatency, MaxCountriesPerDomain)
		dv.CountryRUM = mergeCountryRUM(dv.CountryRUM, sv.CountryRUM, MaxCountriesPerDomain)
		dst[dom] = dv
	}
	if limit > 0 && len(dst) > limit {
		return pruneTopDomainStats(dst, limit)
	}
	return dst
}

func pruneTopDomainStats(m map[string]DomainStat, limit int) map[string]DomainStat {
	if len(m) <= limit {
		return m
	}
	type kv struct {
		k string
		v DomainStat
	}
	items := make([]kv, 0, len(m))
	for k, v := range m {
		items = append(items, kv{k: k, v: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].v.Requests != items[j].v.Requests {
			return items[i].v.Requests > items[j].v.Requests
		}
		return items[i].k < items[j].k
	})
	out := make(map[string]DomainStat, limit)
	for i := 0; i < limit && i < len(items); i++ {
		out[items[i].k] = items[i].v
	}
	return out
}

// estimateDailyUniqueVisitors groups bucket HLL sketches by UTC day (matching daily
// salt rotation), deduplicates within each UTC day via register-wise max(), and sums
// across days. Returns (totalEstimate, multiDay).
func estimateDailyUniqueVisitors(buckets []Bucket, domain string) (int64, bool) {
	if len(buckets) == 0 {
		return 0, false
	}
	dayHLLs := make(map[string]*HLL)
	domain = strings.ToLower(strings.TrimSpace(domain))
	for i := range buckets {
		b := &buckets[i]
		dayKey := b.Timestamp.UTC().Format("2006-01-02")
		var b64 string
		if domain != "" && b.DomainStats != nil {
			if ds, ok := b.DomainStats[domain]; ok {
				b64 = ds.UniqueHLL
			}
		}
		if b64 == "" {
			b64 = b.UniqueHLL
		}
		if b64 == "" {
			continue
		}
		h, err := DecodeHLLBase64(b64)
		if err != nil || h == nil || h.IsEmpty() {
			continue
		}
		if existing, ok := dayHLLs[dayKey]; ok {
			existing.Merge(h)
		} else {
			dayHLLs[dayKey] = h
		}
	}
	var total int64
	for _, h := range dayHLLs {
		total += h.Estimate()
	}
	return total, len(dayHLLs) > 1
}

// StripInternalSketches populates lightweight scalar unique_visitors and latency
// percentiles on each bucket copy and clears raw internal HLL / histogram / DomainStats
// payloads so external Admin API responses stay compact and never expose HLL bytes.
func StripInternalSketches(buckets []Bucket) []Bucket {
	if buckets == nil {
		return []Bucket{}
	}
	out := make([]Bucket, len(buckets))
	for i := range buckets {
		cp := cloneBucket(buckets[i])
		if cp.UniqueHLL != "" {
			cp.UniqueVisitors = EstimateHLLBase64(cp.UniqueHLL)
		}
		if !cp.LatencyHist.IsEmpty() {
			p := cp.LatencyHist.Percentiles()
			cp.LatencyP50Ms = p.P50Ms
			cp.LatencyP95Ms = p.P95Ms
			cp.LatencyP99Ms = p.P99Ms
		}
		cp.UniqueHLL = ""
		cp.LatencyHist = LatencyHistogram{}
		cp.DomainStats = nil
		cp.CountryLatency = nil
		cp.CountryHitLatency = nil
		cp.CountryMissLatency = nil
		cp.CountryRUM = nil
		out[i] = cp
	}
	return out
}

// BuildNodeSummary aggregates a single edge node's buckets into a NodeSummary.
func BuildNodeSummary(nodeID string, meta NodeMeta, buckets []Bucket, domain string) NodeSummary {
	ns := NodeSummary{
		NodeID:    nodeID,
		Location:  meta.Location,
		Country:   meta.Country,
		Continent: meta.Continent,
	}
	var (
		hist    LatencyHistogram
		nodeRUM RUMStat
	)
	for i := range buckets {
		b := &buckets[i]
		ns.Requests += b.Requests[0] + b.Requests[1] + b.Requests[2] + b.Requests[3]
		ns.BytesIn += b.BytesIn
		ns.BytesOut += b.BytesOut
		ns.BytesSaved += b.BytesSaved
		ns.CacheHits += b.CacheHits
		ns.CacheMisses += b.CacheMisses
		ns.CometHits += b.CometHits
		ns.CometPeerHits += b.CometPeerHits
		ns.CometMisses += b.CometMisses
		ns.Err4xx += b.Requests[Status4xx]
		ns.Err5xx += b.Requests[Status5xx]
		hist.Merge(b.LatencyHist)
		for _, rs := range b.CountryRUM {
			nodeRUM.Merge(rs)
		}
	}
	ns.UniqueVisitors, _ = estimateDailyUniqueVisitors(buckets, domain)
	ns.CacheHitPct = combinedCacheHitPct(ns.CacheHits, ns.CacheMisses, ns.CometHits, ns.CometPeerHits, ns.CometMisses)
	p := hist.Percentiles()
	ns.LatencyP50Ms = p.P50Ms
	ns.LatencyP95Ms = p.P95Ms
	ns.LatencyP99Ms = p.P99Ms
	if nodeRUM.Samples > 0 {
		ns.RUMSamples = nodeRUM.Samples
		if !nodeRUM.RTTHist.IsEmpty() {
			ns.RTTP50Ms = nodeRUM.RTTHist.Percentile(0.50)
			ns.RTTP95Ms = nodeRUM.RTTHist.Percentile(0.95)
		}
		if !nodeRUM.LoadHist.IsEmpty() {
			ns.LoadP50Ms = nodeRUM.LoadHist.Percentile(0.50)
			ns.LoadP95Ms = nodeRUM.LoadHist.Percentile(0.95)
		}
	}
	return ns
}

// BuildReport constructs a complete AnalyticsReport from merged cluster (or single-node)
// buckets and per-node summaries. External buckets have internal HLL/histogram blobs stripped.
func BuildReport(
	buckets []Bucket,
	nodes []NodeSummary,
	from, to time.Time,
	tier Tier,
	node, domain string,
	totalNodes int,
	peerErrs []PeerError,
) Report {
	return BuildReportWithNodes(buckets, nodes, nil, from, to, tier, node, domain, totalNodes, peerErrs)
}

// BuildReportWithNodes constructs a complete AnalyticsReport including per-country
// serving PoP share attribution from countryNodeReqs (country -> nodeID -> requests).
func BuildReportWithNodes(
	buckets []Bucket,
	nodes []NodeSummary,
	countryNodeReqs map[string]map[string]int64,
	from, to time.Time,
	tier Tier,
	node, domain string,
	totalNodes int,
	peerErrs []PeerError,
) Report {
	if node == "" {
		node = "all"
	}
	sortBucketsByTime(buckets)

	var (
		sum               ReportSummary
		fleetHist         LatencyHistogram
		fleetRUM          RUMStat
		domAgg            = make(map[string]*DomainStat)
		domDayHLL         = make(map[string]map[string]*HLL) // domain -> utcDay -> HLL
		legacyDoms        = make(map[string]int64)
		countriesMap      = make(map[string]int64)
		countryLatMap     = make(map[string]LatencyHistogram)
		countryHitLatMap  = make(map[string]LatencyHistogram)
		countryMissLatMap = make(map[string]LatencyHistogram)
		countryRUMMap     = make(map[string]RUMStat)
		protocolsMap      = make(map[string]int64)
		tlsMap            = make(map[string]int64)
		statusMap         = make(map[string]int64)
		domErrMap         map[string]DomainErrorStat
		errSources        []ErrorSourceStat
		asns              []ASNStat
		paths             []PathStat
	)

	for i := range buckets {
		b := &buckets[i]
		dayKey := b.Timestamp.UTC().Format("2006-01-02")

		for c := 0; c < 4; c++ {
			sum.RequestsByClass[c] += b.Requests[c]
			sum.TotalRequests += b.Requests[c]
		}
		sum.BytesIn += b.BytesIn
		sum.BytesOut += b.BytesOut
		sum.BytesSaved += b.BytesSaved
		sum.BytesSavedRAM += b.BytesSavedRAM
		sum.BytesSavedComet += b.BytesSavedComet
		sum.CacheHits += b.CacheHits
		sum.CacheMisses += b.CacheMisses
		sum.CacheBypasses += b.CacheBypasses
		sum.CometHits += b.CometHits
		sum.CometPeerHits += b.CometPeerHits
		sum.CometMisses += b.CometMisses
		sum.WAFBlocks += b.WAFBlocks
		sum.ShieldDrops += b.ShieldDrops
		sum.ShieldRateLimits += b.ShieldRateLimits
		sum.ShieldChallenges += b.ShieldChallenges
		sum.TorExitRequests += b.TorExitRequests
		sum.TorOnionRequests += b.TorOnionRequests
		fleetHist.Merge(b.LatencyHist)

		for d, cnt := range b.Domains {
			legacyDoms[d] += cnt
		}
		for d, ds := range b.DomainStats {
			cur, ok := domAgg[d]
			if !ok {
				cp := ds
				cp.UniqueHLL = ""
				domAgg[d] = &cp
			} else {
				cur.Requests += ds.Requests
				cur.BytesIn += ds.BytesIn
				cur.BytesOut += ds.BytesOut
				cur.BytesSaved += ds.BytesSaved
				cur.BytesSavedRAM += ds.BytesSavedRAM
				cur.BytesSavedComet += ds.BytesSavedComet
				cur.CacheHits += ds.CacheHits
				cur.CacheMisses += ds.CacheMisses
				cur.CometHits += ds.CometHits
				cur.CometPeerHits += ds.CometPeerHits
				cur.CometMisses += ds.CometMisses
				cur.Err4xx += ds.Err4xx
				cur.Err4xxNon418 += ds.Err4xxNon418
				cur.Err5xx += ds.Err5xx
				cur.TorExitRequests += ds.TorExitRequests
				cur.TorOnionRequests += ds.TorOnionRequests
				cur.LatencyHist.Merge(ds.LatencyHist)
			}
			if ds.UniqueHLL != "" {
				if h, err := DecodeHLLBase64(ds.UniqueHLL); err == nil && h != nil && !h.IsEmpty() {
					byDay := domDayHLL[d]
					if byDay == nil {
						byDay = make(map[string]*HLL)
						domDayHLL[d] = byDay
					}
					if existing, ok := byDay[dayKey]; ok {
						existing.Merge(h)
					} else {
						byDay[dayKey] = h
					}
				}
			}
		}

		for c, cnt := range b.Countries {
			countriesMap[c] += cnt
		}
		countryLatMap = mergeCountryLatency(countryLatMap, b.CountryLatency, 0)
		countryHitLatMap = mergeCountryLatency(countryHitLatMap, b.CountryHitLatency, 0)
		countryMissLatMap = mergeCountryLatency(countryMissLatMap, b.CountryMissLatency, 0)
		countryRUMMap = mergeCountryRUM(countryRUMMap, b.CountryRUM, 0)
		for _, rs := range b.CountryRUM {
			fleetRUM.Merge(rs)
		}
		for p, cnt := range b.Protocols {
			protocolsMap[p] += cnt
		}
		for tv, cnt := range b.TLSVersions {
			tlsMap[tv] += cnt
		}
		for code, cnt := range b.StatusCodes {
			statusMap[code] += cnt
		}
		domErrMap = mergeDomainErrors(domErrMap, b.DomainErrors, legacyDoms, MaxTopErrorDomains)
		errSources = mergeErrorSources(errSources, b.ErrorSources, MaxTopErrorSources)
		asns = mergeASNs(asns, b.ASNs, MaxTopK)
		paths = mergePaths(paths, b.Paths, MaxTopPaths)
	}

	// Summary derived ratios & percentiles.
	sum.UniqueVisitors, sum.UniqueVisitorsMultiDay = estimateDailyUniqueVisitors(buckets, domain)
	if !sum.UniqueVisitorsMultiDay && to.Sub(from) > 24*time.Hour {
		sum.UniqueVisitorsMultiDay = true
	}
	if sum.BytesSaved == 0 && (sum.BytesSavedRAM > 0 || sum.BytesSavedComet > 0) {
		sum.BytesSaved = sum.BytesSavedRAM + sum.BytesSavedComet
	}
	sum.BandwidthSavedPct = roundPct(sum.BytesSaved, sum.BytesOut)
	sum.CacheHitPct = combinedCacheHitPct(sum.CacheHits, sum.CacheMisses, sum.CometHits, sum.CometPeerHits, sum.CometMisses)
	sum.RAMHitPct = roundPct(sum.CacheHits, sum.CacheHits+sum.CacheMisses)
	sum.CometHitPct = roundPct(sum.CometHits+sum.CometPeerHits, sum.CometHits+sum.CometPeerHits+sum.CometMisses)
	sum.Err4xx = sum.RequestsByClass[Status4xx]
	sum.Err5xx = sum.RequestsByClass[Status5xx]
	count418 := statusMap["418"]
	if sum.Err4xx >= count418 {
		sum.Err4xxNon418 = sum.Err4xx - count418
	}
	sum.ErrorRatePct = roundPct(sum.Err5xx+sum.Err4xxNon418, sum.TotalRequests)
	fleetP := fleetHist.Percentiles()
	sum.LatencyP50Ms = fleetP.P50Ms
	sum.LatencyP95Ms = fleetP.P95Ms
	sum.LatencyP99Ms = fleetP.P99Ms
	if fleetRUM.Samples > 0 {
		sum.RUMSamples = fleetRUM.Samples
		if !fleetRUM.RTTHist.IsEmpty() {
			sum.RUMRTTP50Ms = fleetRUM.RTTHist.Percentile(0.50)
			sum.RUMRTTP95Ms = fleetRUM.RTTHist.Percentile(0.95)
		}
		if !fleetRUM.TTFBHist.IsEmpty() {
			sum.RUMTTFBP50Ms = fleetRUM.TTFBHist.Percentile(0.50)
			sum.RUMTTFBP95Ms = fleetRUM.TTFBHist.Percentile(0.95)
		}
		if !fleetRUM.LoadHist.IsEmpty() {
			sum.RUMLoadP50Ms = fleetRUM.LoadHist.Percentile(0.50)
			sum.RUMLoadP95Ms = fleetRUM.LoadHist.Percentile(0.95)
		}
	}

	// Node summaries: fill share_pct and sort by requests desc.
	nodeOut := make([]NodeSummary, len(nodes))
	copy(nodeOut, nodes)
	activeNodes := 0
	for i := range nodeOut {
		nodeOut[i].SharePct = roundPct(nodeOut[i].Requests, sum.TotalRequests)
		if nodeOut[i].Requests > 0 {
			activeNodes++
		}
	}
	sort.Slice(nodeOut, func(i, j int) bool {
		if nodeOut[i].Requests != nodeOut[j].Requests {
			return nodeOut[i].Requests > nodeOut[j].Requests
		}
		return nodeOut[i].NodeID < nodeOut[j].NodeID
	})
	if totalNodes < len(nodeOut) {
		totalNodes = len(nodeOut)
	}
	if activeNodes == 0 && len(nodeOut) > 0 && sum.TotalRequests == 0 {
		activeNodes = len(nodeOut)
	} else if len(nodeOut) > 0 {
		// Active nodes = nodes that responded cleanly (even if 0 requests in a short window).
		activeNodes = len(nodeOut)
	}
	sum.ActiveNodes = activeNodes
	sum.TotalNodes = totalNodes

	// Top Domains list (prefer rich DomainStats; include any legacy-only domains).
	for d, cnt := range legacyDoms {
		if _, ok := domAgg[d]; !ok {
			domAgg[d] = &DomainStat{Requests: cnt}
		}
	}
	domainsOut := make([]DomainReportStat, 0, len(domAgg))
	for d, ds := range domAgg {
		var domUniques int64
		for _, h := range domDayHLL[d] {
			domUniques += h.Estimate()
		}
		p := ds.LatencyHist.Percentiles()
		errNon418 := ds.Err4xxNon418
		if errNon418 == 0 && ds.Err4xx > 0 {
			// Fallback for buckets before Err4xxNon418 was populated.
			errNon418 = ds.Err4xx
		}
		domainsOut = append(domainsOut, DomainReportStat{
			Domain:         d,
			Requests:       ds.Requests,
			UniqueVisitors: domUniques,
			BytesIn:        ds.BytesIn,
			BytesOut:       ds.BytesOut,
			BytesSaved:     ds.BytesSaved,
			CacheHits:      ds.CacheHits,
			CacheMisses:    ds.CacheMisses,
			CometHits:      ds.CometHits,
			CometPeerHits:  ds.CometPeerHits,
			CometMisses:    ds.CometMisses,
			CacheHitPct:    combinedCacheHitPct(ds.CacheHits, ds.CacheMisses, ds.CometHits, ds.CometPeerHits, ds.CometMisses),
			Err4xx:         ds.Err4xx,
			Err5xx:         ds.Err5xx,
			ErrorRatePct:   roundPct(ds.Err5xx+errNon418, ds.Requests),
			LatencyP50Ms:   p.P50Ms,
			LatencyP95Ms:   p.P95Ms,
			SharePct:       roundPct(ds.Requests, sum.TotalRequests),
		})
	}
	sort.Slice(domainsOut, func(i, j int) bool {
		if domainsOut[i].Requests != domainsOut[j].Requests {
			return domainsOut[i].Requests > domainsOut[j].Requests
		}
		return domainsOut[i].Domain < domainsOut[j].Domain
	})
	if len(domainsOut) > MaxTopDomains {
		domainsOut = domainsOut[:MaxTopDomains]
	}

	// Countries & derived Continents (include countries with traffic, edge latency, or RUM).
	contMap := make(map[string]int64)
	allCountries := make(map[string]int64, len(countriesMap)+len(countryRUMMap))
	var countryTotal int64
	for cc, cnt := range countriesMap {
		norm := normalizeCountryKey(cc)
		if norm == "" {
			continue
		}
		allCountries[norm] += cnt
		countryTotal += cnt
	}
	for cc := range countryLatMap {
		if _, ok := allCountries[cc]; !ok {
			allCountries[cc] = 0
		}
	}
	for cc := range countryHitLatMap {
		if _, ok := allCountries[cc]; !ok {
			allCountries[cc] = 0
		}
	}
	for cc := range countryMissLatMap {
		if _, ok := allCountries[cc]; !ok {
			allCountries[cc] = 0
		}
	}
	for cc := range countryRUMMap {
		if _, ok := allCountries[cc]; !ok {
			allCountries[cc] = 0
		}
	}
	countriesOut := make([]CountrySummary, 0, len(allCountries))
	shareDen := sum.TotalRequests
	if shareDen == 0 {
		shareDen = countryTotal
	}
	for cc, cnt := range allCountries {
		cont := ContinentCodeForCountry(cc)
		contMap[cont] += cnt
		cs := CountrySummary{
			Country:   cc,
			Continent: cont,
			Requests:  cnt,
			SharePct:  roundPct(cnt, shareDen),
		}
		if lh, ok := countryLatMap[cc]; ok && !lh.IsEmpty() {
			cs.LatencyP50Ms = lh.Percentile(0.50)
			cs.LatencyP95Ms = lh.Percentile(0.95)
		}
		if lh, ok := countryHitLatMap[cc]; ok && !lh.IsEmpty() {
			cs.HitLatencyP50Ms = lh.Percentile(0.50)
			cs.HitLatencyP95Ms = lh.Percentile(0.95)
		}
		if lh, ok := countryMissLatMap[cc]; ok && !lh.IsEmpty() {
			cs.MissLatencyP50Ms = lh.Percentile(0.50)
			cs.MissLatencyP95Ms = lh.Percentile(0.95)
		}
		if rs, ok := countryRUMMap[cc]; ok && rs.Samples > 0 {
			cs.RUMSamples = rs.Samples
			if !rs.RTTHist.IsEmpty() {
				cs.RTTP50Ms = rs.RTTHist.Percentile(0.50)
				cs.RTTP95Ms = rs.RTTHist.Percentile(0.95)
			}
			if !rs.TTFBHist.IsEmpty() {
				cs.TTFBP50Ms = rs.TTFBHist.Percentile(0.50)
				cs.TTFBP95Ms = rs.TTFBHist.Percentile(0.95)
			}
			if !rs.LoadHist.IsEmpty() {
				cs.LoadP50Ms = rs.LoadHist.Percentile(0.50)
				cs.LoadP95Ms = rs.LoadHist.Percentile(0.95)
			}
		}
		if byNode := countryNodeReqs[cc]; len(byNode) > 0 {
			var totalNodeReqs int64
			shares := make([]CountryNodeShare, 0, len(byNode))
			for nid, nreqs := range byNode {
				if nreqs <= 0 {
					continue
				}
				totalNodeReqs += nreqs
				shares = append(shares, CountryNodeShare{NodeID: nid, Requests: nreqs})
			}
			sort.Slice(shares, func(i, j int) bool {
				if shares[i].Requests != shares[j].Requests {
					return shares[i].Requests > shares[j].Requests
				}
				return shares[i].NodeID < shares[j].NodeID
			})
			if len(shares) > 4 {
				shares = shares[:4]
			}
			for i := range shares {
				shares[i].SharePct = roundPct(shares[i].Requests, totalNodeReqs)
			}
			if len(shares) > 0 {
				cs.ServingNodes = shares
			}
		}
		countriesOut = append(countriesOut, cs)
	}
	sort.Slice(countriesOut, func(i, j int) bool {
		if countriesOut[i].Requests != countriesOut[j].Requests {
			return countriesOut[i].Requests > countriesOut[j].Requests
		}
		if countriesOut[i].RUMSamples != countriesOut[j].RUMSamples {
			return countriesOut[i].RUMSamples > countriesOut[j].RUMSamples
		}
		return countriesOut[i].Country < countriesOut[j].Country
	})

	continentsOut := make([]ContinentSummary, 0, len(contMap))
	for cont, cnt := range contMap {
		continentsOut = append(continentsOut, ContinentSummary{
			Continent: cont,
			Requests:  cnt,
			SharePct:  roundPct(cnt, shareDen),
		})
	}
	sort.Slice(continentsOut, func(i, j int) bool {
		if continentsOut[i].Requests != continentsOut[j].Requests {
			return continentsOut[i].Requests > continentsOut[j].Requests
		}
		return continentsOut[i].Continent < continentsOut[j].Continent
	})

	if domErrMap == nil {
		domErrMap = map[string]DomainErrorStat{}
	}
	if errSources == nil {
		errSources = []ErrorSourceStat{}
	}
	if asns == nil {
		asns = []ASNStat{}
	}
	if paths == nil {
		paths = []PathStat{}
	} else {
		for i := range paths {
			paths[i].CacheHitPct = roundPct(paths[i].CacheHits, paths[i].Requests)
		}
	}

	return Report{
		From:             from.UTC(),
		To:               to.UTC(),
		Tier:             tier,
		Node:             node,
		Domain:           domain,
		Summary:          sum,
		Buckets:          StripInternalSketches(buckets),
		Nodes:            nodeOut,
		Domains:          domainsOut,
		Countries:        countriesOut,
		Continents:       continentsOut,
		ASNs:             asns,
		Paths:            paths,
		StatusCodes:      statusMap,
		DomainErrors:     domErrMap,
		ErrorSources:     errSources,
		Protocols:        protocolsMap,
		TLSVersions:      tlsMap,
		LatencyHistogram: fleetHist.Distribution(),
		PeerErrors:       peerErrs,
	}
}
