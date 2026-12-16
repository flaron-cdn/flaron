package admin

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AuditLog is an append-only, bounded in-memory log of security-relevant events
// implementing AuditStore.
type AuditLog struct {
	mu      sync.Mutex
	entries []AuditEntry
	maxSize int
	seq     atomic.Uint64
}

func NewAuditLog(maxSize int) *AuditLog {
	if maxSize <= 0 {
		maxSize = 1000
	}
	return &AuditLog{
		entries: make([]AuditEntry, 0, min(maxSize, 1024)),
		maxSize: maxSize,
	}
}

// Record appends an audit entry. Timestamp and ID are populated automatically if empty.
func (a *AuditLog) Record(entry AuditEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	if entry.ID == "" {
		entry.ID = fmt.Sprintf("%d-%d", entry.Timestamp.UnixNano(), a.seq.Add(1))
	}

	if len(a.entries) >= a.maxSize {
		copy(a.entries, a.entries[1:])
		a.entries[len(a.entries)-1] = entry
		return
	}

	a.entries = append(a.entries, entry)
}

// Entries returns a copy of all audit entries in chronological order.
func (a *AuditLog) Entries() []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()

	result := make([]AuditEntry, len(a.entries))
	copy(result, a.entries)
	return result
}

// Query filters and paginates audit entries in reverse chronological order (newest first).
func (a *AuditLog) Query(f AuditFilter) AuditQueryResult {
	a.mu.Lock()
	snapshot := make([]AuditEntry, len(a.entries))
	copy(snapshot, a.entries)
	a.mu.Unlock()

	actorQ := strings.ToLower(strings.TrimSpace(f.Actor))
	actionQ := strings.ToLower(strings.TrimSpace(f.Action))
	resourceQ := strings.ToLower(strings.TrimSpace(f.Resource))
	resultQ := strings.ToLower(strings.TrimSpace(f.Result))

	matched := make([]AuditEntry, 0, len(snapshot))
	for i := len(snapshot) - 1; i >= 0; i-- {
		e := snapshot[i]
		if actorQ != "" && !strings.Contains(strings.ToLower(e.User), actorQ) && !strings.Contains(strings.ToLower(e.KeyID), actorQ) {
			continue
		}
		if actionQ != "" && !strings.Contains(strings.ToLower(e.Action), actionQ) {
			continue
		}
		if resourceQ != "" && !strings.Contains(strings.ToLower(e.Resource), resourceQ) {
			continue
		}
		if resultQ != "" && strings.ToLower(e.Result) != resultQ {
			continue
		}
		if !f.From.IsZero() && e.Timestamp.Before(f.From) {
			continue
		}
		if !f.To.IsZero() && e.Timestamp.After(f.To) {
			continue
		}
		matched = append(matched, e)
	}

	total := len(matched)
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return AuditQueryResult{
			Entries: []AuditEntry{},
			Total:   total,
			Limit:   limit,
			Offset:  offset,
		}
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return AuditQueryResult{
		Entries: matched[offset:end],
		Total:   total,
		Limit:   limit,
		Offset:  offset,
	}
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// auditMutationMiddleware records every admin CRUD mutation (POST/PUT/PATCH/DELETE)
// to h.auditStore if configured.
func (h *Handler) auditMutationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			next.ServeHTTP(w, r)
			return
		}

		if h.auditStore == nil {
			next.ServeHTTP(w, r)
			return
		}

		sw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)

		info, _ := GetAuthInfoFromRequest(r)
		result := "success"
		if sw.status >= 400 {
			result = "failed"
		}
		sourceIP := r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			sourceIP = host
		}

		h.auditStore.Record(AuditEntry{
			Timestamp: time.Now().UTC(),
			User:      info.Username,
			KeyID:     info.KeyID,
			Action:    r.Method + " " + r.URL.Path,
			Resource:  r.URL.Path,
			SourceIP:  sourceIP,
			Result:    result,
			Detail:    fmt.Sprintf("HTTP %d", sw.status),
		})
	})
}

func (h *Handler) handleListAudit(w http.ResponseWriter, r *http.Request) {
	if h.auditStore == nil {
		writeJSON(w, http.StatusOK, AuditQueryResult{
			Entries: []AuditEntry{},
			Total:   0,
			Limit:   50,
			Offset:  0,
		})
		return
	}

	q := r.URL.Query()
	filter := AuditFilter{
		Actor:    q.Get("actor"),
		Action:   q.Get("action"),
		Resource: q.Get("resource"),
		Result:   q.Get("result"),
	}
	if v := q.Get("from"); v != "" {
		t, err := parseFlexibleTime(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid from timestamp")
			return
		}
		filter.From = t
	}
	if v := q.Get("to"); v != "" {
		t, err := parseFlexibleTime(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid to timestamp")
			return
		}
		filter.To = t
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		filter.Limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid offset")
			return
		}
		filter.Offset = n
	}

	res := h.auditStore.Query(filter)
	if res.Entries == nil {
		res.Entries = []AuditEntry{}
	}
	writeJSON(w, http.StatusOK, res)
}
