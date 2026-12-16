// Package repair runs a periodic repair daemon that heals missing blobs on
// this node. The daemon is leader-only: on each 15-minute tick it enumerates
// all internal buckets, checks each object's blob presence, and pulls any
// missing blobs from a peer that has them.
package repair

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/quasar/repl"
	"github.com/flaron-cdn/flaron/internal/quasar/store"
)

const (
	repairInterval = 15 * time.Minute
	defaultWorkers = 4
	listPageSize   = 500
	headTimeout    = 10 * time.Second
)

// Node provides cluster state queries needed by the repair daemon.
type Node interface {
	IsLeader() bool
	PeerAddresses() []string
}

// Options configures the Daemon.
type Options struct {
	Workers   int
	LocalAddr string // this node's internal HTTP address (host:port)
	Logger    *slog.Logger
}

// Daemon runs periodic repair cycles to heal missing blobs on this node.
type Daemon struct {
	store       *store.LocalStore
	configStore *config.Store
	coord       *repl.Coordinator
	node        Node
	client      *http.Client
	localAddr   string
	sem         *semaphore.Weighted
	logger      *slog.Logger
}

// New returns a Daemon.
func New(s *store.LocalStore, cfgStore *config.Store, coord *repl.Coordinator, node Node, client *http.Client, opts Options) *Daemon {
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Daemon{
		store:       s,
		configStore: cfgStore,
		coord:       coord,
		node:        node,
		client:      client,
		localAddr:   opts.LocalAddr,
		sem:         semaphore.NewWeighted(int64(workers)),
		logger:      logger,
	}
}

// Start runs the repair loop until ctx is cancelled.
func (d *Daemon) Start(ctx context.Context) {
	ticker := time.NewTicker(repairInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !d.node.IsLeader() {
				continue
			}
			d.repairCycle(ctx)
		}
	}
}

func (d *Daemon) repairCycle(ctx context.Context) {
	for _, bc := range d.configStore.ListBuckets() {
		if ctx.Err() != nil {
			return
		}
		if _, ok := bc.Backend.(*pb.BucketConfig_QuasarInternal); !ok {
			continue
		}
		d.repairBucket(ctx, bc.Id)
	}
}

func (d *Daemon) repairBucket(ctx context.Context, bucketID string) {
	cursor := ""
	for {
		if ctx.Err() != nil {
			return
		}
		metas, next, err := d.store.List(ctx, bucketID, "", cursor, listPageSize)
		if err != nil {
			d.logger.Error("quasar repair: list bucket",
				slog.String("bucket", bucketID), slog.Any("err", err))
			return
		}
		for _, meta := range metas {
			if ctx.Err() != nil {
				return
			}
			if err := d.sem.Acquire(ctx, 1); err != nil {
				return
			}
			m := meta
			go func() {
				defer d.sem.Release(1)
				d.repairObject(ctx, m)
			}()
		}
		if next == "" {
			break
		}
		cursor = next
	}
}

func (d *Daemon) repairObject(ctx context.Context, meta *pb.ObjectMetadata) {
	if d.store.HasBlob(meta.ContentHash) {
		return
	}
	bm := repl.BlobMeta{
		BucketID:    meta.BucketId,
		Key:         meta.Key,
		ContentHash: meta.ContentHash,
		ContentType: meta.ContentType,
		Size:        meta.Size,
	}
	if meta.CreatedAt != nil {
		bm.CreatedAt = meta.CreatedAt.AsTime()
	}
	if meta.UpdatedAt != nil {
		bm.UpdatedAt = meta.UpdatedAt.AsTime()
	}
	for _, addr := range d.node.PeerAddresses() {
		if addr == d.localAddr {
			continue
		}
		if !d.headBlobOnPeer(ctx, addr, meta.ContentHash) {
			continue
		}
		if err := d.coord.PullFrom(ctx, addr, bm); err != nil {
			d.logger.Warn("quasar repair: pull failed",
				slog.String("bucket", meta.BucketId),
				slog.String("key", meta.Key),
				slog.String("peer", addr),
				slog.Any("err", err))
			continue
		}
		return
	}
	d.logger.Warn("quasar repair: blob unavailable on all peers",
		slog.String("bucket", meta.BucketId),
		slog.String("key", meta.Key),
		slog.String("hash", meta.ContentHash))
}

func (d *Daemon) headBlobOnPeer(ctx context.Context, addr, contentHash string) bool {
	hCtx, cancel := context.WithTimeout(ctx, headTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(hCtx, http.MethodHead,
		"http://"+addr+"/internal/quasar/blobs/"+contentHash, nil)
	if err != nil {
		return false
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
