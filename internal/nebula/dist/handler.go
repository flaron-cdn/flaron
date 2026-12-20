// Package dist implements Nebula's asset distribution plane: peer-to-peer
// blob serving over the existing internal mTLS listener and a worker pool
// that pulls missing blobs in response to Raft FSM callbacks, gossip hints,
// and on-demand cold-cache misses.
//
// See working/architecture/nebula-service-boundaries.md sections 4.2 and 6.4
// for the protocol this package speaks.
package dist

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/flaron-cdn/flaron/internal/nebula/store"
)

// blobPathPrefix is the URL prefix all blob endpoints share. Handlers expect
// the http.ServeMux pattern "{hash}" segment to populate r.PathValue.
const blobPathPrefix = "/internal/nebula/blob/"

// Handler serves blob bytes to peer edges over the internal mTLS listener.
// It is a pure read path against the local store: no manifest knowledge,
// no upload, no rewrite. The serving edge does not need to know which site
// owns the bytes because identity is the content hash.
//
// Register with http.ServeMux using the Go 1.22 method-and-path patterns so
// the {hash} placeholder lands in r.PathValue:
//
//	mux.Handle("GET "+blobPathPrefix+"{hash}", h)
//	mux.Handle("HEAD "+blobPathPrefix+"{hash}", h)
//
// The package exposes Register for callers that prefer a one-liner.
type Handler struct {
	store  *store.Store
	logger *slog.Logger
}

// NewHandler returns a Handler reading from s. logger may be nil for tests.
func NewHandler(s *store.Store, logger *slog.Logger) *Handler {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Handler{store: s, logger: logger}
}

// Register installs GET and HEAD handlers for the blob endpoint on mux.
// Callers wrap h with auth middleware (typically RequireClusterPeerCN) before
// passing it to Register.
func Register(mux *http.ServeMux, h http.Handler) {
	mux.Handle("GET "+blobPathPrefix+"{hash}", h)
	mux.Handle("HEAD "+blobPathPrefix+"{hash}", h)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("hash")
	if hash == "" {
		http.Error(w, "missing hash", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodHead:
		h.serveHead(w, r, hash)
	case http.MethodGet:
		h.serveGet(w, r, hash)
	default:
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) serveHead(w http.ResponseWriter, r *http.Request, hash string) {
	size, err := h.store.Stat(hash)
	if errors.Is(err, store.ErrInvalidHash) {
		http.Error(w, "invalid hash", http.StatusBadRequest)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.logger.Warn("nebula dist: stat error", "hash", hash, "err", err)
		http.Error(w, "stat failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("ETag", `"`+hash+`"`)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) serveGet(w http.ResponseWriter, r *http.Request, hash string) {
	rc, size, err := h.store.Open(hash)
	if errors.Is(err, store.ErrInvalidHash) {
		http.Error(w, "invalid hash", http.StatusBadRequest)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.logger.Warn("nebula dist: open error", "hash", hash, "err", err)
		http.Error(w, "open failed", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rc.Close() }()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+hash+`"`)

	if rs, ok := rc.(io.ReadSeeker); ok {
		http.ServeContent(w, r, hash, time.Time{}, rs)
		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if _, err := io.Copy(w, rc); err != nil {
		h.logger.Warn("nebula dist: copy error", "hash", hash, "err", err)
	}
}
