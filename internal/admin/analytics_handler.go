package admin

import (
	"net/http"
	"strconv"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
)

func (h *Handler) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	if h.analytics == nil {
		writeError(w, http.StatusNotImplemented, "analytics not configured")
		return
	}

	fromStr := r.URL.Query().Get("from")
	toStr := r.URL.Query().Get("to")
	if fromStr == "" || toStr == "" {
		writeError(w, http.StatusBadRequest, "from and to are required")
		return
	}

	from, err := time.Parse(time.RFC3339, fromStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid from: "+err.Error())
		return
	}
	to, err := time.Parse(time.RFC3339, toStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid to: "+err.Error())
		return
	}

	tier := analytics.Tier1Min
	if tierStr := r.URL.Query().Get("tier"); tierStr != "" {
		v, err := strconv.Atoi(tierStr)
		if err != nil || v < 0 || analytics.Tier(v) > analytics.Tier4Day {
			writeError(w, http.StatusBadRequest, "invalid tier (0-3)")
			return
		}
		tier = analytics.Tier(v)
	}

	buckets := h.analytics.Query(from, to, tier)

	info, _ := GetAuthInfoFromRequest(r)
	if !info.IsAdmin() {
		buckets = filterBucketsByDomains(buckets, info.AllowedDomains)
	}

	if buckets == nil {
		buckets = make([]analytics.Bucket, 0)
	}
	writeJSON(w, http.StatusOK, buckets)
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
