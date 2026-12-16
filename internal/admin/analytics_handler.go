package admin

import (
	"context"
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
// or integer Unix epoch seconds (and milliseconds if >= 1e12).
func parseFlexibleTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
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
	} else if requireRange {
		tier = analytics.Tier1Min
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

	if !info.IsAdmin() && domain == "" {
		buckets = filterBucketsByDomains(buckets, info.AllowedDomains)
	}

	if buckets == nil {
		buckets = make([]analytics.Bucket, 0)
	}
	setPeerErrorsHeader(w, peerErrs)
	writeJSON(w, http.StatusOK, buckets)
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
	if !info.IsAdmin() {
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

	if !info.IsAdmin() && domain == "" {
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
			Timestamp: b.Timestamp,
			Domains:   make(map[string]int64),
		}
		for domain, count := range b.Domains {
			if _, ok := allowSet[domain]; ok {
				filtered.Domains[domain] = count
			}
		}
		if len(filtered.Domains) > 0 {
			result = append(result, filtered)
		}
	}
	return result
}
