package spark

import (
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxMigrateKeys    = 100
	maxMigrateBodyB   = 32 * 1024
	migrateRateWindow = time.Minute
	migrateRateLimit  = 60
)

type MigrateRequest struct {
	SiteID string   `json:"site_id"`
	Keys   []string `json:"keys"`
}

type MigrateEntryResponse struct {
	Value            string `json:"value"`
	ExpiresAt        int64  `json:"expires_at"`
	TTLRemainingSecs int64  `json:"ttl_remaining_secs"`
}

type MigrateResponse struct {
	Entries    map[string]MigrateEntryResponse `json:"entries"`
	SourceNode string                          `json:"source_node"`
}

// NodeValidator checks whether a peer node ID is known to the cluster.
type NodeValidator interface {
	IsNodeKnown(nodeID string) bool
}

// MigrateHandler serves POST /internal/spark/migrate.
// Returns key data from the local Spark store for cross-node migration.
type MigrateHandler struct {
	store    *Store
	nodeID   string
	validate NodeValidator
	logger   *slog.Logger

	mu      sync.Mutex
	callers map[string]*rateBucket
}

type rateBucket struct {
	count   int
	resetAt time.Time
}

func NewMigrateHandler(store *Store, nodeID string, validate NodeValidator) *MigrateHandler {
	return &MigrateHandler{
		store:    store,
		nodeID:   nodeID,
		validate: validate,
		logger:   slog.Default(),
		callers:  make(map[string]*rateBucket),
	}
}

func (h *MigrateHandler) WithLogger(l *slog.Logger) *MigrateHandler {
	if l == nil {
		l = slog.Default()
	}
	return &MigrateHandler{
		store:    h.store,
		nodeID:   h.nodeID,
		validate: h.validate,
		logger:   l,
		callers:  h.callers,
	}
}

func (h *MigrateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMigrateError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	peerCN := extractPeerCN(r)
	if peerCN == "" {
		writeMigrateError(w, http.StatusForbidden, "client certificate required")
		return
	}

	if h.validate != nil && !h.validate.IsNodeKnown(peerCN) {
		writeMigrateError(w, http.StatusForbidden, "unknown node")
		return
	}

	if !h.checkRate(peerCN) {
		writeMigrateError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	var req MigrateRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxMigrateBodyB)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeMigrateError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if req.SiteID == "" {
		writeMigrateError(w, http.StatusBadRequest, "site_id required")
		return
	}
	if len(req.Keys) == 0 {
		writeMigrateError(w, http.StatusBadRequest, "keys required")
		return
	}
	if len(req.Keys) > maxMigrateKeys {
		writeMigrateError(w, http.StatusBadRequest, "too many keys (max 100)")
		return
	}

	entries := make(map[string]MigrateEntryResponse, len(req.Keys))
	for _, key := range req.Keys {
		val, ttlSecs, ok := h.store.GetWithTTL(req.SiteID, key)
		if !ok {
			continue
		}
		entries[key] = MigrateEntryResponse{
			Value:            base64.StdEncoding.EncodeToString(val),
			ExpiresAt:        time.Now().Unix() + ttlSecs,
			TTLRemainingSecs: ttlSecs,
		}
	}

	resp := MigrateResponse{
		Entries:    entries,
		SourceNode: h.nodeID,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *MigrateHandler) checkRate(callerID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	now := time.Now()

	// Opportunistically sweep expired buckets so the callers map doesn't
	// grow unbounded as new peers come and go.
	for id, bucket := range h.callers {
		if now.After(bucket.resetAt) {
			delete(h.callers, id)
		}
	}

	b, ok := h.callers[callerID]
	if !ok {
		h.callers[callerID] = &rateBucket{count: 1, resetAt: now.Add(migrateRateWindow)}
		return true
	}
	b.count++
	return b.count <= migrateRateLimit
}

func extractPeerCN(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	cn := r.TLS.PeerCertificates[0].Subject.CommonName
	const suffix = ".flaron.internal"
	if strings.HasSuffix(cn, suffix) && len(cn) > len(suffix) {
		return strings.TrimSuffix(cn, suffix)
	}
	return cn
}

func writeMigrateError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
