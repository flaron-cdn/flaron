package analytics

import (
	"encoding/json"
	"net/http"
)

func (h *QueryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	from, to, tier, domain, err := parseAnalyticsQueryParams(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	buckets := h.engine.QueryFiltered(from, to, tier, domain)
	if buckets == nil {
		buckets = make([]Bucket, 0)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(buckets); err != nil {
		http.Error(w, "encode: "+err.Error(), http.StatusInternalServerError)
	}
}
