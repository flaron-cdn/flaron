package analytics

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

func (h *QueryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fromStr := r.URL.Query().Get("from")
	toStr := r.URL.Query().Get("to")
	tierStr := r.URL.Query().Get("tier")

	if fromStr == "" || toStr == "" {
		http.Error(w, "from and to are required", http.StatusBadRequest)
		return
	}

	from, err := time.Parse(time.RFC3339, fromStr)
	if err != nil {
		http.Error(w, "invalid from: "+err.Error(), http.StatusBadRequest)
		return
	}
	to, err := time.Parse(time.RFC3339, toStr)
	if err != nil {
		http.Error(w, "invalid to: "+err.Error(), http.StatusBadRequest)
		return
	}

	tier := Tier1Min
	if tierStr != "" {
		v, err := strconv.Atoi(tierStr)
		if err != nil || v < 0 || Tier(v) > Tier4Day {
			http.Error(w, "invalid tier (0-3)", http.StatusBadRequest)
			return
		}
		tier = Tier(v)
	}

	buckets := h.engine.Query(from, to, tier)
	if buckets == nil {
		buckets = make([]Bucket, 0)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(buckets); err != nil {
		http.Error(w, "encode: "+err.Error(), http.StatusInternalServerError)
	}
}
