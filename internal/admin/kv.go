package admin

import (
	"net/http"
	"regexp"
	"strings"
)

// kvKeyRe and reservedKVPrefixes mirror the corona.validKVKey rules so the
// admin API rejects malformed keys before hitting the underlying stores.
var kvKeyRe = regexp.MustCompile(`^[a-zA-Z0-9:._\-]{1,256}$`)

func validKVKey(key string) bool {
	if !kvKeyRe.MatchString(key) {
		return false
	}
	if strings.HasPrefix(key, "__flaron:") || strings.HasPrefix(key, "__sys:") {
		return false
	}
	return true
}

type SparkKeyListItem struct {
	Key          string  `json:"key"`
	ValueSize    int     `json:"value_size"`
	TTLRemaining float64 `json:"ttl_remaining"`
}

type SparkKeyDetail struct {
	Key          string  `json:"key"`
	Value        string  `json:"value"`
	ValueSize    int     `json:"value_size"`
	TTLRemaining float64 `json:"ttl_remaining"`
}

// PlasmaKeyListItem — the list endpoint returns key names only. Value
// previews are a disclosure risk and live on the detail endpoint instead.
type PlasmaKeyListItem struct {
	Key string `json:"key"`
}

type PlasmaKeyDetail struct {
	Key          string           `json:"key"`
	Type         string           `json:"type"`
	Value        string           `json:"value,omitempty"`
	CounterValue *int64           `json:"counter_value,omitempty"`
	BaseNode     string           `json:"base_node,omitempty"`
	UpdatedAt    int64            `json:"updated_at"`
	PCounters    map[string]int64 `json:"p_counters,omitempty"`
	NCounters    map[string]int64 `json:"n_counters,omitempty"`
}

func (h *Handler) handleListSparkKeys(w http.ResponseWriter, r *http.Request) {
	if h.sparkStore == nil {
		writeError(w, http.StatusServiceUnavailable, "spark not configured")
		return
	}
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	keys := h.sparkStore.ListKeysWithMeta(domain)
	result := make([]SparkKeyListItem, 0, len(keys))
	for _, ki := range keys {
		result = append(result, SparkKeyListItem{
			Key:          ki.Key,
			ValueSize:    ki.ValueSize,
			TTLRemaining: ki.TTLRemaining.Seconds(),
		})
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetSparkKey(w http.ResponseWriter, r *http.Request) {
	if h.sparkStore == nil {
		writeError(w, http.StatusServiceUnavailable, "spark not configured")
		return
	}
	domain := r.PathValue("domain")
	key := r.PathValue("key")
	if domain == "" || key == "" {
		writeError(w, http.StatusBadRequest, "domain and key required")
		return
	}
	if !validKVKey(key) {
		writeError(w, http.StatusBadRequest, "invalid key format")
		return
	}

	value, ok := h.sparkStore.Get(domain, key)
	if !ok {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}

	meta, _ := h.sparkStore.GetMeta(domain, key)

	writeJSON(w, http.StatusOK, SparkKeyDetail{
		Key:          key,
		Value:        string(value),
		ValueSize:    len(value),
		TTLRemaining: meta.TTLRemaining.Seconds(),
	})
}

func (h *Handler) handleDeleteSparkKey(w http.ResponseWriter, r *http.Request) {
	if h.sparkStore == nil {
		writeError(w, http.StatusServiceUnavailable, "spark not configured")
		return
	}
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	key := r.PathValue("key")
	if domain == "" || key == "" {
		writeError(w, http.StatusBadRequest, "domain and key required")
		return
	}
	if !validKVKey(key) {
		writeError(w, http.StatusBadRequest, "invalid key format")
		return
	}

	h.sparkStore.Delete(domain, key)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handleListPlasmaKeys(w http.ResponseWriter, r *http.Request) {
	if h.plasmaStore == nil {
		writeError(w, http.StatusServiceUnavailable, "plasma not configured")
		return
	}
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	keys := h.plasmaStore.ListKeys(domain)
	result := make([]PlasmaKeyListItem, 0, len(keys))
	for _, k := range keys {
		result = append(result, PlasmaKeyListItem{Key: k})
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetPlasmaKey(w http.ResponseWriter, r *http.Request) {
	if h.plasmaStore == nil {
		writeError(w, http.StatusServiceUnavailable, "plasma not configured")
		return
	}
	domain := r.PathValue("domain")
	key := r.PathValue("key")
	if domain == "" || key == "" {
		writeError(w, http.StatusBadRequest, "domain and key required")
		return
	}
	if !validKVKey(key) {
		writeError(w, http.StatusBadRequest, "invalid key format")
		return
	}

	v, ok := h.plasmaStore.GetValue(domain, key)
	if !ok {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}

	detail := PlasmaKeyDetail{
		Key:       key,
		Type:      plasmaValueType(v.PCounters, v.NCounters),
		BaseNode:  v.BaseNode,
		UpdatedAt: v.UpdatedAt,
	}

	if detail.Type == "counter" {
		cv, _ := v.EffectiveCounter()
		detail.CounterValue = &cv
		detail.PCounters = v.PCounters
		detail.NCounters = v.NCounters
	} else {
		detail.Value = string(v.Base)
	}

	writeJSON(w, http.StatusOK, detail)
}

func (h *Handler) handleDeletePlasmaKey(w http.ResponseWriter, r *http.Request) {
	if h.plasmaStore == nil {
		writeError(w, http.StatusServiceUnavailable, "plasma not configured")
		return
	}
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	key := r.PathValue("key")
	if domain == "" || key == "" {
		writeError(w, http.StatusBadRequest, "domain and key required")
		return
	}
	if !validKVKey(key) {
		writeError(w, http.StatusBadRequest, "invalid key format")
		return
	}

	if err := h.plasmaStore.Delete(domain, key); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func plasmaValueType(pCounters, nCounters map[string]int64) string {
	if len(pCounters) > 0 || len(nCounters) > 0 {
		return "counter"
	}
	return "lww"
}
