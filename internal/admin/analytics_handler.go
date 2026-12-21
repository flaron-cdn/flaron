package admin

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
)

// AnalyticsQuerier reads time-series traffic buckets from the analytics engine.
type AnalyticsQuerier interface {
	Query(from, to time.Time, tier analytics.Tier) []analytics.Bucket
}

// AnalyticsFanout queries traffic buckets, recent security events, and
// aggregated security summaries across all cluster nodes (or a single node).
// *analytics.ClusterAnalyticsFanout implements this interface natively.
type AnalyticsFanout interface {
	QueryAnalytics(ctx context.Context, node, domain string, from, to time.Time, tier analytics.Tier) ([]analytics.Bucket, []analytics.PeerError)
	QuerySecurityEvents(ctx context.Context, node string, filter analytics.SecurityEventFilter) ([]analytics.SecurityEvent, []analytics.PeerError)
	QuerySecuritySummary(ctx context.Context, node, domain string, from, to time.Time, tier analytics.Tier) (analytics.SecuritySummary, []analytics.PeerError)
}

// AnalyticsReportFanout is an optional extension satisfied by *analytics.ClusterAnalyticsFanout
// that returns a full pre-aggregated AnalyticsReport (including per-node NodeSummary and
// register-merged HLL unique visitors) in a single fan-out pass.
type AnalyticsReportFanout interface {
	QueryReport(ctx context.Context, node, domain string, from, to time.Time, tier analytics.Tier) (analytics.Report, []analytics.PeerError)
}

// localSecurityQuerier is satisfied by *analytics.Engine when no ClusterAnalyticsFanout
// is wired (e.g., single-node deployments or unit tests).
type localSecurityQuerier interface {
	QueryFiltered(from, to time.Time, tier analytics.Tier, domain string) []analytics.Bucket
	QuerySecurityEvents(f analytics.SecurityEventFilter) []analytics.SecurityEvent
	SecuritySummary(from, to time.Time, tier analytics.Tier, domain string) analytics.SecuritySummary
}

// SecuritySummaryResponse wraps analytics.SecuritySummary with optional peer_errors.
type SecuritySummaryResponse struct {
	analytics.SecuritySummary
	PeerErrors []analytics.PeerError `json:"peer_errors,omitempty"`
}

// SecurityEventsResponse wraps recent SecurityEvents with optional peer_errors.
type SecurityEventsResponse struct {
	Events     []analytics.SecurityEvent `json:"events"`
	PeerErrors []analytics.PeerError     `json:"peer_errors,omitempty"`
}

// parseFlexibleTime accepts RFC3339 / RFC3339Nano timestamps, YYYY-MM-DD dates,
// integer Unix epoch seconds (or milliseconds if >= 1e12), "now", or relative
// lookback shorthands like "1h", "24h", "7d", "30d", "1y".
func parseFlexibleTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	if low == "now" {
		return time.Now().UTC(), nil
	}
	if len(low) >= 2 {
		trimmed := strings.TrimPrefix(low, "-")
		if d, ok := parseRelativeLookback(trimmed); ok {
			return time.Now().UTC().Add(-d), nil
		}
	}
	if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
		if sec >= 1_000_000_000_000 || sec <= -1_000_000_000_000 {
			return time.UnixMilli(sec).UTC(), nil
		}
		return time.Unix(sec, 0).UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.UTC(), nil
	}
	return time.Parse(time.RFC3339, s)
}

func parseRelativeLookback(s string) (time.Duration, bool) {
	if len(s) < 2 {
		return 0, false
	}
	unit := s[len(s)-1]
	numStr := s[:len(s)-1]
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	switch unit {
	case 'm':
		return time.Duration(n) * time.Minute, true
	case 'h':
		return time.Duration(n) * time.Hour, true
	case 'd':
		return time.Duration(n) * 24 * time.Hour, true
	case 'w':
		return time.Duration(n) * 7 * 24 * time.Hour, true
	case 'y':
		return time.Duration(n) * 365 * 24 * time.Hour, true
	default:
		return 0, false
	}
}

func parseTimeRangeAndTier(r *http.Request, requireRange bool) (time.Time, time.Time, analytics.Tier, string) {
	q := r.URL.Query()
	fromStr := strings.TrimSpace(q.Get("from"))
	toStr := strings.TrimSpace(q.Get("to"))

	var from, to time.Time
	var err error

	if fromStr == "" && toStr == "" {
		if requireRange {
			return from, to, 0, "from and to are required"
		}
		to = time.Now().UTC()
		from = to.Add(-24 * time.Hour)
	} else {
		if fromStr == "" || toStr == "" {
			return from, to, 0, "from and to are required"
		}
		from, err = parseFlexibleTime(fromStr)
		if err != nil {
			return from, to, 0, "invalid from: " + err.Error()
		}
		to, err = parseFlexibleTime(toStr)
		if err != nil {
			return from, to, 0, "invalid to: " + err.Error()
		}
	}

	tier := autoSelectTier(to.Sub(from))
	if tierStr := strings.TrimSpace(q.Get("tier")); tierStr != "" {
		v, err := strconv.Atoi(tierStr)
		if err != nil || v < 0 || analytics.Tier(v) > analytics.Tier4Day {
			return from, to, 0, "invalid tier (0-3)"
		}
		tier = analytics.Tier(v)
	}

	return from, to, tier, ""
}

func autoSelectTier(d time.Duration) analytics.Tier {
	switch {
	case d <= 6*time.Hour:
		return analytics.Tier1Min
	case d <= 48*time.Hour:
		return analytics.Tier2Five
	case d <= 30*24*time.Hour:
		return analytics.Tier3Hour
	default:
		return analytics.Tier4Day
	}
}

func setPeerErrorsHeader(w http.ResponseWriter, errs []analytics.PeerError) {
	if len(errs) == 0 {
		return
	}
	ids := make([]string, 0, len(errs))
	for _, pe := range errs {
		ids = append(ids, pe.NodeID)
	}
	w.Header().Set("X-Flaron-Peer-Errors", strings.Join(ids, ","))
}

func (h *Handler) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	if h.analyticsFanout == nil && h.analytics == nil {
		writeError(w, http.StatusNotImplemented, "analytics not configured")
		return
	}

	from, to, tier, errMsg := parseTimeRangeAndTier(r, true)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, errMsg)
		return
	}

	node := strings.TrimSpace(r.URL.Query().Get("node"))
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))

	info, _ := GetAuthInfoFromRequest(r)
	if domain != "" && !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var (
		buckets  []analytics.Bucket
		peerErrs []analytics.PeerError
	)

	switch {
	case h.analyticsFanout != nil:
		buckets, peerErrs = h.analyticsFanout.QueryAnalytics(r.Context(), node, domain, from, to, tier)
	case h.analytics != nil:
		if lq, ok := h.analytics.(localSecurityQuerier); ok && domain != "" {
			buckets = lq.QueryFiltered(from, to, tier, domain)
		} else {
			buckets = h.analytics.Query(from, to, tier)
			if domain != "" {
				buckets = filterBucketsByDomains(buckets, []string{domain})
			}
		}
	}

	if !info.CanManage() && domain == "" {
		buckets = filterBucketsByDomains(buckets, info.AllowedDomains)
	}

	buckets = analytics.StripInternalSketches(buckets)
	setPeerErrorsHeader(w, peerErrs)
	writeJSON(w, http.StatusOK, buckets)
}

func (h *Handler) queryAnalyticsReport(r *http.Request) (analytics.Report, []analytics.PeerError, int, string) {
	if h.analyticsFanout == nil && h.analytics == nil {
		return analytics.Report{}, nil, http.StatusNotImplemented, "analytics not configured"
	}

	from, to, tier, errMsg := parseTimeRangeAndTier(r, false)
	if errMsg != "" {
		return analytics.Report{}, nil, http.StatusBadRequest, errMsg
	}

	node := strings.TrimSpace(r.URL.Query().Get("node"))
	if node == "" {
		node = "all"
	}
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))

	info, _ := GetAuthInfoFromRequest(r)
	if domain != "" && !info.CanAccessDomain(domain) {
		return analytics.Report{}, nil, http.StatusNotFound, "domain not found"
	}

	// Non-admin operators querying without an explicit domain only receive metrics
	// scoped to their AllowedDomains (never fleet-wide totals or other tenants' data).
	if !info.CanManage() && domain == "" {
		var (
			buckets  []analytics.Bucket
			peerErrs []analytics.PeerError
		)
		switch {
		case h.analyticsFanout != nil:
			buckets, peerErrs = h.analyticsFanout.QueryAnalytics(r.Context(), node, "", from, to, tier)
		case h.analytics != nil:
			buckets = h.analytics.Query(from, to, tier)
		}
		filtered := filterBucketsByDomains(buckets, info.AllowedDomains)
		report := analytics.BuildReport(filtered, nil, from, to, tier, node, "", 0, peerErrs)
		return report, peerErrs, http.StatusOK, ""
	}

	if h.analyticsFanout != nil {
		if rf, ok := h.analyticsFanout.(AnalyticsReportFanout); ok {
			report, peerErrs := rf.QueryReport(r.Context(), node, domain, from, to, tier)
			return report, peerErrs, http.StatusOK, ""
		}
		buckets, peerErrs := h.analyticsFanout.QueryAnalytics(r.Context(), node, domain, from, to, tier)
		totalNodes := 0
		if h.store != nil {
			totalNodes = len(h.store.ListEdgeNodes())
		}
		report := analytics.BuildReport(buckets, nil, from, to, tier, node, domain, totalNodes, peerErrs)
		return report, peerErrs, http.StatusOK, ""
	}

	var buckets []analytics.Bucket
	if lq, ok := h.analytics.(localSecurityQuerier); ok && domain != "" {
		buckets = lq.QueryFiltered(from, to, tier, domain)
	} else {
		buckets = h.analytics.Query(from, to, tier)
		if domain != "" {
			buckets = filterBucketsByDomains(buckets, []string{domain})
		}
	}

	localID := h.nodeID
	if localID == "" {
		localID = "local"
	}
	var meta analytics.NodeMeta
	if h.store != nil {
		if en, ok := h.store.GetEdgeNode(localID); ok {
			meta = analytics.NodeMeta{
				Location:  en.Location,
				Country:   en.Country,
				Continent: en.Continent,
			}
		}
	}
	localNodes := []analytics.NodeSummary{
		analytics.BuildNodeSummary(localID, meta, buckets, domain),
	}
	report := analytics.BuildReport(buckets, localNodes, from, to, tier, node, domain, 1, nil)
	return report, nil, http.StatusOK, ""
}

func (h *Handler) handleAnalyticsReport(w http.ResponseWriter, r *http.Request) {
	report, peerErrs, status, errMsg := h.queryAnalyticsReport(r)
	if errMsg != "" {
		writeError(w, status, errMsg)
		return
	}
	setPeerErrorsHeader(w, peerErrs)
	writeJSON(w, http.StatusOK, report)
}

func csvSafeCell(s string) string {
	if s == "" {
		return ""
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func (h *Handler) handleAnalyticsExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		writeError(w, http.StatusBadRequest, "format must be 'csv' or 'json'")
		return
	}

	section := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("section")))
	if section == "" {
		section = "summary"
	}
	switch section {
	case "summary", "domains", "nodes", "countries", "asns", "paths", "errors":
	default:
		writeError(w, http.StatusBadRequest, "section must be summary, domains, nodes, countries, asns, paths, or errors")
		return
	}

	report, peerErrs, status, errMsg := h.queryAnalyticsReport(r)
	if errMsg != "" {
		writeError(w, status, errMsg)
		return
	}
	setPeerErrorsHeader(w, peerErrs)

	filename := fmt.Sprintf("flaron-analytics-%s-%s.%s", section, time.Now().UTC().Format("20060102"), format)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")

	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return
	}

	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	switch section {
	case "summary":
		_ = cw.Write([]string{
			"timestamp", "requests_2xx", "requests_3xx", "requests_4xx", "requests_5xx",
			"unique_visitors", "bytes_in", "bytes_out", "bytes_saved",
			"cache_hits", "cache_misses", "comet_hits", "comet_peer_hits", "comet_misses",
			"latency_p50_ms", "latency_p95_ms", "latency_p99_ms",
			"waf_blocks", "shield_drops", "shield_challenges",
		})
		for _, b := range report.Buckets {
			_ = cw.Write([]string{
				b.Timestamp.UTC().Format(time.RFC3339),
				strconv.FormatInt(b.Requests[0], 10),
				strconv.FormatInt(b.Requests[1], 10),
				strconv.FormatInt(b.Requests[2], 10),
				strconv.FormatInt(b.Requests[3], 10),
				strconv.FormatInt(b.UniqueVisitors, 10),
				strconv.FormatInt(b.BytesIn, 10),
				strconv.FormatInt(b.BytesOut, 10),
				strconv.FormatInt(b.BytesSaved, 10),
				strconv.FormatInt(b.CacheHits, 10),
				strconv.FormatInt(b.CacheMisses, 10),
				strconv.FormatInt(b.CometHits, 10),
				strconv.FormatInt(b.CometPeerHits, 10),
				strconv.FormatInt(b.CometMisses, 10),
				strconv.FormatInt(b.LatencyP50Ms, 10),
				strconv.FormatInt(b.LatencyP95Ms, 10),
				strconv.FormatInt(b.LatencyP99Ms, 10),
				strconv.FormatInt(b.WAFBlocks, 10),
				strconv.FormatInt(b.ShieldDrops, 10),
				strconv.FormatInt(b.ShieldChallenges, 10),
			})
		}
	case "domains":
		_ = cw.Write([]string{
			"domain", "requests", "unique_visitors", "bytes_in", "bytes_out", "bytes_saved",
			"cache_hits", "cache_misses", "comet_hits", "comet_peer_hits", "comet_misses",
			"cache_hit_pct", "err_4xx", "err_5xx", "error_rate_pct",
			"latency_p50_ms", "latency_p95_ms", "share_pct",
		})
		for _, d := range report.Domains {
			_ = cw.Write([]string{
				csvSafeCell(d.Domain),
				strconv.FormatInt(d.Requests, 10),
				strconv.FormatInt(d.UniqueVisitors, 10),
				strconv.FormatInt(d.BytesIn, 10),
				strconv.FormatInt(d.BytesOut, 10),
				strconv.FormatInt(d.BytesSaved, 10),
				strconv.FormatInt(d.CacheHits, 10),
				strconv.FormatInt(d.CacheMisses, 10),
				strconv.FormatInt(d.CometHits, 10),
				strconv.FormatInt(d.CometPeerHits, 10),
				strconv.FormatInt(d.CometMisses, 10),
				strconv.FormatFloat(d.CacheHitPct, 'f', 1, 64),
				strconv.FormatInt(d.Err4xx, 10),
				strconv.FormatInt(d.Err5xx, 10),
				strconv.FormatFloat(d.ErrorRatePct, 'f', 1, 64),
				strconv.FormatInt(d.LatencyP50Ms, 10),
				strconv.FormatInt(d.LatencyP95Ms, 10),
				strconv.FormatFloat(d.SharePct, 'f', 1, 64),
			})
		}
	case "nodes":
		_ = cw.Write([]string{
			"node_id", "location", "country", "continent", "requests", "unique_visitors",
			"bytes_in", "bytes_out", "bytes_saved", "cache_hits", "cache_misses",
			"comet_hits", "comet_peer_hits", "comet_misses", "cache_hit_pct",
			"err_4xx", "err_5xx", "latency_p50_ms", "latency_p95_ms", "latency_p99_ms", "share_pct",
		})
		for _, n := range report.Nodes {
			_ = cw.Write([]string{
				csvSafeCell(n.NodeID),
				csvSafeCell(n.Location),
				csvSafeCell(n.Country),
				csvSafeCell(n.Continent),
				strconv.FormatInt(n.Requests, 10),
				strconv.FormatInt(n.UniqueVisitors, 10),
				strconv.FormatInt(n.BytesIn, 10),
				strconv.FormatInt(n.BytesOut, 10),
				strconv.FormatInt(n.BytesSaved, 10),
				strconv.FormatInt(n.CacheHits, 10),
				strconv.FormatInt(n.CacheMisses, 10),
				strconv.FormatInt(n.CometHits, 10),
				strconv.FormatInt(n.CometPeerHits, 10),
				strconv.FormatInt(n.CometMisses, 10),
				strconv.FormatFloat(n.CacheHitPct, 'f', 1, 64),
				strconv.FormatInt(n.Err4xx, 10),
				strconv.FormatInt(n.Err5xx, 10),
				strconv.FormatInt(n.LatencyP50Ms, 10),
				strconv.FormatInt(n.LatencyP95Ms, 10),
				strconv.FormatInt(n.LatencyP99Ms, 10),
				strconv.FormatFloat(n.SharePct, 'f', 1, 64),
			})
		}
	case "countries":
		_ = cw.Write([]string{"country", "continent", "requests", "share_pct"})
		for _, c := range report.Countries {
			_ = cw.Write([]string{
				csvSafeCell(c.Country),
				csvSafeCell(c.Continent),
				strconv.FormatInt(c.Requests, 10),
				strconv.FormatFloat(c.SharePct, 'f', 1, 64),
			})
		}
	case "asns":
		_ = cw.Write([]string{"asn", "org", "requests", "blocked", "challenged", "unique_ips"})
		for _, a := range report.ASNs {
			_ = cw.Write([]string{
				csvSafeCell(a.ASN),
				csvSafeCell(a.Org),
				strconv.FormatInt(a.Requests, 10),
				strconv.FormatInt(a.Blocked, 10),
				strconv.FormatInt(a.Challenged, 10),
				strconv.FormatInt(a.UniqueIPs, 10),
			})
		}
	case "paths":
		_ = cw.Write([]string{"path", "requests", "cache_hits", "cache_hit_pct", "blocked", "challenged"})
		for _, p := range report.Paths {
			hitPct := 0.0
			if p.Requests > 0 && p.CacheHits > 0 {
				hitPct = float64(p.CacheHits) * 100.0 / float64(p.Requests)
			}
			_ = cw.Write([]string{
				csvSafeCell(p.Path),
				strconv.FormatInt(p.Requests, 10),
				strconv.FormatInt(p.CacheHits, 10),
				strconv.FormatFloat(hitPct, 'f', 1, 64),
				strconv.FormatInt(p.Blocked, 10),
				strconv.FormatInt(p.Challenged, 10),
			})
		}
	case "errors":
		_ = cw.Write([]string{"domain", "path", "status_code", "count", "nodes"})
		for _, es := range report.ErrorSources {
			_ = cw.Write([]string{
				csvSafeCell(es.Domain),
				csvSafeCell(es.Path),
				strconv.Itoa(es.StatusCode),
				strconv.FormatInt(es.Count, 10),
				csvSafeCell(strings.Join(es.Nodes, ";")),
			})
		}
	}
	cw.Flush()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) handleSecuritySummary(w http.ResponseWriter, r *http.Request) {
	if h.analyticsFanout == nil && h.analytics == nil {
		writeError(w, http.StatusNotImplemented, "analytics not configured")
		return
	}

	from, to, tier, errMsg := parseTimeRangeAndTier(r, false)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, errMsg)
		return
	}

	node := strings.TrimSpace(r.URL.Query().Get("node"))
	if node == "" {
		node = "all"
	}
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))

	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanManage() {
		if domain == "" {
			writeError(w, http.StatusForbidden, "admin role or explicit permitted domain required")
			return
		}
		if !info.CanAccessDomain(domain) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
	}

	var (
		summary  analytics.SecuritySummary
		peerErrs []analytics.PeerError
	)

	switch {
	case h.analyticsFanout != nil:
		summary, peerErrs = h.analyticsFanout.QuerySecuritySummary(r.Context(), node, domain, from, to, tier)
	case h.analytics != nil:
		if lq, ok := h.analytics.(localSecurityQuerier); ok {
			summary = lq.SecuritySummary(from, to, tier, domain)
			summary.Node = node
		} else {
			buckets := h.analytics.Query(from, to, tier)
			if domain != "" {
				buckets = filterBucketsByDomains(buckets, []string{domain})
			}
			summary = analytics.SummarizeBuckets(buckets, from, to, node, domain)
		}
	}

	setPeerErrorsHeader(w, peerErrs)
	writeJSON(w, http.StatusOK, SecuritySummaryResponse{
		SecuritySummary: summary,
		PeerErrors:      peerErrs,
	})
}

func (h *Handler) handleSecurityEvents(w http.ResponseWriter, r *http.Request) {
	if h.analyticsFanout == nil && h.analytics == nil {
		writeError(w, http.StatusNotImplemented, "analytics not configured")
		return
	}

	q := r.URL.Query()
	node := strings.TrimSpace(q.Get("node"))
	if node == "" {
		node = "all"
	}
	domain := strings.TrimSpace(q.Get("domain"))

	info, _ := GetAuthInfoFromRequest(r)
	if domain != "" && !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	filter := analytics.SecurityEventFilter{
		Domain:  domain,
		Action:  strings.TrimSpace(q.Get("action")),
		ASN:     strings.TrimSpace(q.Get("asn")),
		Country: strings.TrimSpace(q.Get("country")),
		JA4:     strings.TrimSpace(q.Get("ja4")),
		UAClass: strings.TrimSpace(q.Get("ua_class")),
		Search:  strings.TrimSpace(q.Get("q")),
		Limit:   100,
	}

	if mh := strings.TrimSpace(q.Get("min_headless")); mh != "" {
		v, err := strconv.Atoi(mh)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "invalid min_headless")
			return
		}
		filter.MinHeadlessScore = v
	}
	if lim := strings.TrimSpace(q.Get("limit")); lim != "" {
		v, err := strconv.Atoi(lim)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		if v > analytics.DefaultMaxSecurityEvents {
			v = analytics.DefaultMaxSecurityEvents
		}
		filter.Limit = v
	}
	if fromStr := strings.TrimSpace(q.Get("from")); fromStr != "" {
		t, err := parseFlexibleTime(fromStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid from: "+err.Error())
			return
		}
		filter.From = t
	}
	if toStr := strings.TrimSpace(q.Get("to")); toStr != "" {
		t, err := parseFlexibleTime(toStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid to: "+err.Error())
			return
		}
		filter.To = t
	}

	var (
		events   []analytics.SecurityEvent
		peerErrs []analytics.PeerError
	)

	switch {
	case h.analyticsFanout != nil:
		events, peerErrs = h.analyticsFanout.QuerySecurityEvents(r.Context(), node, filter)
	case h.analytics != nil:
		if lq, ok := h.analytics.(localSecurityQuerier); ok {
			events = lq.QuerySecurityEvents(filter)
		}
	}

	if !info.CanManage() && domain == "" {
		filtered := make([]analytics.SecurityEvent, 0, len(events))
		for _, ev := range events {
			if info.CanAccessDomain(ev.Domain) {
				filtered = append(filtered, ev)
			}
		}
		events = filtered
	}

	if events == nil {
		events = make([]analytics.SecurityEvent, 0)
	}
	setPeerErrorsHeader(w, peerErrs)
	writeJSON(w, http.StatusOK, SecurityEventsResponse{
		Events:     events,
		PeerErrors: peerErrs,
	})
}

func filterBucketsByDomains(buckets []analytics.Bucket, allowed []string) []analytics.Bucket {
	allowSet := make(map[string]struct{}, len(allowed))
	for _, d := range allowed {
		allowSet[d] = struct{}{}
	}

	result := make([]analytics.Bucket, 0, len(buckets))
	for _, b := range buckets {
		filtered := analytics.Bucket{
			Timestamp:   b.Timestamp,
			Domains:     make(map[string]int64),
			DomainStats: make(map[string]analytics.DomainStat),
		}
		for domain, count := range b.Domains {
			if _, ok := allowSet[domain]; ok {
				filtered.Domains[domain] = count
			}
		}
		for domain, ds := range b.DomainStats {
			if _, ok := allowSet[domain]; ok {
				filtered.DomainStats[domain] = ds
			}
		}
		if len(filtered.DomainStats) == 0 {
			filtered.DomainStats = nil
		}
		if len(filtered.Domains) > 0 || len(filtered.DomainStats) > 0 {
			result = append(result, filtered)
		}
	}
	return result
}
