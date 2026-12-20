// Package repl manages async blob replication between Quasar cluster nodes.
// After a local write the coordinator notifies peers via HTTP /ready posts;
// each peer enqueues a pull task processed by a bounded worker pool.
package repl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/quasar/store"
)

const (
	blobPullTimeout = 30 * time.Second
	hintTimeout     = 10 * time.Second
	defaultWorkers  = 4
	hintQueueSize   = 256
)

// PeerLister returns the current set of peer internal HTTP addresses (host:port).
type PeerLister interface {
	PeerAddresses() []string
}

// BlobMeta is the JSON wire type for ready notifications and replica fetch requests.
type BlobMeta struct {
	BucketID    string    `json:"bucket_id"`
	Key         string    `json:"key"`
	ContentHash string    `json:"content_hash"`
	ContentType string    `json:"content_type"`
	Size        int64     `json:"size"`
	SourceAddr  string    `json:"source_addr"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type pullTask struct {
	meta BlobMeta
}

// Options configures the Coordinator.
type Options struct {
	Workers   int    // concurrent pull workers; 0 uses defaultWorkers
	LocalAddr string // this node's internal HTTP address (host:port)
	Logger    *slog.Logger
}

// Coordinator manages async blob replication between cluster nodes.
type Coordinator struct {
	store     *store.LocalStore
	peers     PeerLister
	client    *http.Client
	localAddr string
	workers   int
	hints     chan pullTask
	logger    *slog.Logger
}

// New returns a Coordinator ready to Start.
func New(s *store.LocalStore, peers PeerLister, client *http.Client, opts Options) *Coordinator {
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Coordinator{
		store:     s,
		peers:     peers,
		client:    client,
		localAddr: opts.LocalAddr,
		workers:   workers,
		hints:     make(chan pullTask, hintQueueSize),
		logger:    logger,
	}
}

// Start runs worker goroutines that drain the hint queue until ctx is cancelled.
func (c *Coordinator) Start(ctx context.Context) {
	for i := 0; i < c.workers; i++ {
		go c.runWorker(ctx)
	}
	<-ctx.Done()
}

func (c *Coordinator) runWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case task := <-c.hints:
			tCtx, cancel := context.WithTimeout(ctx, blobPullTimeout)
			if err := c.executePull(tCtx, task); err != nil && !errors.Is(err, context.Canceled) {
				c.logger.Warn("quasar repl: pull failed",
					slog.String("hash", task.meta.ContentHash),
					slog.String("source", task.meta.SourceAddr),
					slog.Any("err", err))
			}
			cancel()
		}
	}
}

// Hint enqueues an async pull if the blob is not already local.
// Non-blocking: silently drops if the queue is full.
func (c *Coordinator) Hint(meta BlobMeta) {
	if c.store.HasBlob(meta.ContentHash) {
		return
	}
	select {
	case c.hints <- pullTask{meta: meta}:
	default:
		c.logger.Warn("quasar repl: hint queue full, dropping",
			slog.String("hash", meta.ContentHash))
	}
}

// PullFrom fetches a specific blob from addr and stores it locally.
// Returns nil immediately if the blob is already present.
func (c *Coordinator) PullFrom(ctx context.Context, addr string, meta BlobMeta) error {
	if c.store.HasBlob(meta.ContentHash) {
		return nil
	}
	return c.fetchAndStore(ctx, addr, meta)
}

// NotifyPeers posts a /ready notification to all peers after a local write.
// Runs each POST in its own goroutine; errors are logged and not returned.
func (c *Coordinator) NotifyPeers(ctx context.Context, meta BlobMeta) {
	meta.SourceAddr = c.localAddr
	body, err := json.Marshal(meta)
	if err != nil {
		c.logger.Error("quasar repl: marshal ready notification", slog.Any("err", err))
		return
	}
	for _, addr := range c.peers.PeerAddresses() {
		go func(peerAddr string) {
			hCtx, cancel := context.WithTimeout(ctx, hintTimeout)
			defer cancel()
			url := "http://" + peerAddr + "/internal/quasar/blobs/" + meta.ContentHash + "/ready"
			req, err := http.NewRequestWithContext(hCtx, http.MethodPost, url, bytes.NewReader(body))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := c.client.Do(req)
			if err != nil {
				c.logger.Debug("quasar repl: notify peer failed",
					slog.String("peer", peerAddr), slog.Any("err", err))
				return
			}
			_ = resp.Body.Close()
		}(addr)
	}
}

func isValidBlobHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (c *Coordinator) executePull(ctx context.Context, task pullTask) error {
	if !isValidBlobHash(task.meta.ContentHash) {
		return fmt.Errorf("quasar repl: invalid content hash %q", task.meta.ContentHash)
	}
	if c.store.HasBlob(task.meta.ContentHash) {
		return nil
	}
	knownPeers := c.peers.PeerAddresses()
	if task.meta.SourceAddr != "" && task.meta.SourceAddr != c.localAddr {
		for _, peer := range knownPeers {
			if peer == task.meta.SourceAddr {
				if err := c.fetchAndStore(ctx, task.meta.SourceAddr, task.meta); err == nil {
					return nil
				}
				break
			}
		}
	}
	for _, addr := range knownPeers {
		if addr == c.localAddr || addr == task.meta.SourceAddr {
			continue
		}
		if err := c.fetchAndStore(ctx, addr, task.meta); err == nil {
			return nil
		}
	}
	return fmt.Errorf("quasar repl: blob %s not found on any peer", task.meta.ContentHash)
}

func (c *Coordinator) fetchAndStore(ctx context.Context, addr string, meta BlobMeta) error {
	url := "http://" + addr + "/internal/quasar/blobs/" + meta.ContentHash
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch blob from %s: %w", addr, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("blob not found on %s", addr)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d from %s", resp.StatusCode, addr)
	}
	return c.store.PutReplicated(ctx, blobMetaToProto(meta), resp.Body)
}

func blobMetaToProto(m BlobMeta) *pb.ObjectMetadata {
	ometa := &pb.ObjectMetadata{
		Key:         m.Key,
		BucketId:    m.BucketID,
		Size:        m.Size,
		ContentType: m.ContentType,
		ContentHash: m.ContentHash,
		Etag:        `"` + m.ContentHash + `"`,
	}
	if !m.CreatedAt.IsZero() {
		ometa.CreatedAt = timestamppb.New(m.CreatedAt)
	}
	if !m.UpdatedAt.IsZero() {
		ometa.UpdatedAt = timestamppb.New(m.UpdatedAt)
	}
	return ometa
}

// HandleGetBlob serves GET /internal/quasar/blobs/{sha256}.
func (c *Coordinator) HandleGetBlob(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("sha256")
	if !isValidHash(hash) {
		http.Error(w, "invalid hash", http.StatusBadRequest)
		return
	}
	rc, err := c.store.OpenBlob(hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "blob not found", http.StatusNotFound)
			return
		}
		c.logger.Error("quasar repl: open blob", slog.String("hash", hash), slog.Any("err", err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rc.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.Copy(w, rc)
}

// HandleHeadBlob serves HEAD /internal/quasar/blobs/{sha256}.
func (c *Coordinator) HandleHeadBlob(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("sha256")
	if !isValidHash(hash) {
		http.Error(w, "invalid hash", http.StatusBadRequest)
		return
	}
	if !c.store.HasBlob(hash) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// HandleBlobReady handles POST /internal/quasar/blobs/{sha256}/ready.
// The sender signals that it has a new blob available for pulling.
func (c *Coordinator) HandleBlobReady(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("sha256")
	if !isValidHash(hash) {
		http.Error(w, "invalid hash", http.StatusBadRequest)
		return
	}
	var meta BlobMeta
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&meta); err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	if meta.ContentHash != hash {
		http.Error(w, "hash mismatch", http.StatusBadRequest)
		return
	}
	c.Hint(meta)
	w.WriteHeader(http.StatusAccepted)
}

// Register mounts the blob replication endpoints on mux.
func Register(mux *http.ServeMux, c *Coordinator) {
	mux.HandleFunc("GET /internal/quasar/blobs/{sha256}", c.HandleGetBlob)
	mux.HandleFunc("HEAD /internal/quasar/blobs/{sha256}", c.HandleHeadBlob)
	mux.HandleFunc("POST /internal/quasar/blobs/{sha256}/ready", c.HandleBlobReady)
}

// isValidHash checks that s is a 64-character lowercase hex string.
func isValidHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
