package comet

import (
	"math"
	"sort"
	"time"
)

const minWeightedHours = 0.01

// evictOnce runs a single eviction pass:
//  1. Removes all entries whose ExpiresAt has passed.
//  2. If cached bytes or file counts still exceed the node's configured limits,
//     evicts entries with the highest weighted score:
//     score = size * age_hours * idle_hours
//     until usage is back within limits.
//
// Also prunes expired negative-cache entries. Never holds a global reader lock.
func (m *Manager) evictOnce() int64 {
	m.evictMu.Lock()
	defer m.evictMu.Unlock()

	now := m.now()
	m.pruneNegCache(now)

	// Wait for the background startup inventory scan to finish before evicting.
	if !m.store.indexReady.Load() {
		return 0
	}

	entries, err := m.store.ListEntries()
	if err != nil {
		m.logger.Warn("comet evictor: list entries failed", "err", err)
		return 0
	}

	var evicted int64
	remaining := make([]*CacheEntry, 0, len(entries))

	// Pass 1: evict expired entries.
	for _, e := range entries {
		if !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
			if _, removed, delErr := m.store.Delete(e.Key); delErr == nil && removed {
				evicted++
			}
			continue
		}
		remaining = append(remaining, e)
	}

	maxBytes := m.maxBytes.Load()
	maxFiles := m.maxFiles.Load()
	curFiles, curBytes := m.store.Stats()

	overBytes := curBytes > maxBytes
	overFiles := maxFiles > 0 && curFiles > maxFiles
	if !overBytes && !overFiles {
		if evicted > 0 {
			m.evictions.Add(evicted)
		}
		return evicted
	}

	// Pass 2: weighted eviction by size * age_hours * idle_hours (descending).
	type scored struct {
		entry *CacheEntry
		score float64
	}
	candidates := make([]scored, len(remaining))
	for i, e := range remaining {
		ageHours := math.Max(now.Sub(e.CreatedAt).Hours(), minWeightedHours)
		lastAccess := e.LastAccessAt
		if lastAccess.IsZero() {
			lastAccess = e.CreatedAt
		}
		idleHours := math.Max(now.Sub(lastAccess).Hours(), minWeightedHours)
		size := float64(e.Size)
		if size < 1 {
			size = 1
		}
		candidates[i] = scored{
			entry: e,
			score: size * ageHours * idleHours,
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		if !candidates[i].entry.LastAccessAt.Equal(candidates[j].entry.LastAccessAt) {
			return candidates[i].entry.LastAccessAt.Before(candidates[j].entry.LastAccessAt)
		}
		if candidates[i].entry.Size != candidates[j].entry.Size {
			return candidates[i].entry.Size > candidates[j].entry.Size
		}
		return candidates[i].entry.Key < candidates[j].entry.Key
	})

	for _, cand := range candidates {
		curFiles, curBytes = m.store.Stats()
		if curBytes <= maxBytes && (maxFiles <= 0 || curFiles <= maxFiles) {
			break
		}
		if _, removed, delErr := m.store.Delete(cand.entry.Key); delErr == nil && removed {
			evicted++
		}
	}

	if evicted > 0 {
		m.evictions.Add(evicted)
	}
	return evicted
}

// TriggerEvict requests an asynchronous eviction pass without blocking callers.
func (m *Manager) TriggerEvict() {
	select {
	case m.evictTrigger <- struct{}{}:
	default:
	}
}

func (m *Manager) evictLoop(interval time.Duration) {
	defer m.bgWG.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			m.evictOnce()
		case <-m.evictTrigger:
			m.evictOnce()
		case <-m.bgCtx.Done():
			return
		}
	}
}
