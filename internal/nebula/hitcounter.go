package nebula

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// PlasmaIncrementer increments a PN-Counter key in Plasma.
// Implemented by *plasma.Store.
type PlasmaIncrementer interface {
	Increment(siteID, key string, delta int64) (int64, error)
}

// hitKey is the composite key for per-path counters.
type hitKey struct {
	siteID string
	path   string
}

// rollupInterval is the period between Plasma flushes.
const (
	rollupInterval       = 10 * time.Second
	maxHitCounterEntries = 10_000
)

// HitCounter records per-path request counts and periodically rolls
// them up to Plasma. Bounded in cardinality and prunes zeroed entries on rollup.
type HitCounter struct {
	counts     sync.Map // hitKey -> *atomic.Int64
	entryCount atomic.Int64
	maxEntries int64
	plasma     PlasmaIncrementer
	logger     *slog.Logger
}

// NewHitCounter creates a counter that flushes to plasma.
func NewHitCounter(plasma PlasmaIncrementer, logger *slog.Logger) *HitCounter {
	if logger == nil {
		logger = slog.Default()
	}
	return &HitCounter{
		maxEntries: maxHitCounterEntries,
		plasma:     plasma,
		logger:     logger,
	}
}

// Record increments the counter for siteID/path. Bounded in cardinality.
func (h *HitCounter) Record(siteID, path string) {
	key := hitKey{siteID: siteID, path: path}
	if v, ok := h.counts.Load(key); ok {
		v.(*atomic.Int64).Add(1)
		return
	}
	limit := h.maxEntries
	if limit <= 0 {
		limit = maxHitCounterEntries
	}
	if h.entryCount.Load() >= limit {
		return
	}
	counter := new(atomic.Int64)
	actual, loaded := h.counts.LoadOrStore(key, counter)
	if loaded {
		actual.(*atomic.Int64).Add(1)
	} else {
		h.entryCount.Add(1)
		counter.Add(1)
	}
}

// Start runs the rollup ticker until ctx is cancelled. Blocks.
// Performs a final rollup on shutdown.
func (h *HitCounter) Start(ctx context.Context) {
	ticker := time.NewTicker(rollupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			h.rollup()
			return
		case <-ticker.C:
			h.rollup()
		}
	}
}

// rollup drains accumulated counts into Plasma. Each counter is
// atomically swapped to zero; on Plasma error the count is re-added
// so it is retried on the next tick.
func (h *HitCounter) rollup() {
	h.counts.Range(func(k, v any) bool {
		key := k.(hitKey)
		counter := v.(*atomic.Int64)
		count := counter.Swap(0)
		if count <= 0 {
			// Prune idle zero-count entries so map size stays bounded.
			if h.counts.CompareAndDelete(key, counter) {
				h.entryCount.Add(-1)
			}
			return true
		}

		namespace := "nebula:" + key.siteID
		plasmaKey := "hits:" + EncodePlasmaPath(key.path)

		if _, err := h.plasma.Increment(namespace, plasmaKey, count); err != nil {
			h.logger.Warn("nebula: hit rollup failed, re-queuing",
				"site", key.siteID, "path", key.path,
				"count", count, "error", err)
			counter.Add(count)
		}
		return true
	})
}
