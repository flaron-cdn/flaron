package shield

import (
	"math"
	"sort"
	"sync"
	"time"
)

// Rate-limit coordination scopes and key extractors.
const (
	RateLimitScopeNode    = "node"
	RateLimitScopeCluster = "cluster"

	RateLimitKeyIP     = "ip"
	RateLimitKeySubnet = "subnet"
	RateLimitKeyASN    = "asn"
	RateLimitKeyJA4    = "ja4"
	RateLimitKeyGlobal = "global"

	defaultClusterWindowSeconds = 10
	defaultHeavyHitterThreshold = 5
	defaultMaxExportDeltaKeys   = 2000
	defaultMaxClusterLocalKeys  = 50_000
	defaultMaxClusterPeers      = 64
	defaultClusterPeerTTL       = 30 * time.Second
)

// RateDeltaBatch is a compact gossip/fan-out snapshot of one node's current
// rate-limit window counters (domain/tier global counters + heavy hitters).
type RateDeltaBatch struct {
	NodeID        string           `json:"node_id"`
	WindowID      int64            `json:"window_id"`
	WindowSeconds int              `json:"window_seconds"`
	Counters      map[string]int64 `json:"counters"`
	SentAt        time.Time        `json:"sent_at"`
}

// ClusterRLConfig configures a ClusterRateCoordinator.
type ClusterRLConfig struct {
	NodeID               string
	WindowSeconds        int           // default 10s
	HeavyHitterThreshold int64         // default 5 req/window for non-global keys
	MaxExportKeys        int           // default 2000
	MaxLocalKeys         int           // default 50,000
	PeerTTL              time.Duration // default 30s
	NowFunc              func() time.Time
}

type peerWindowState struct {
	curWindowID int64
	cur         map[string]int64
	prev        map[string]int64
	lastUpdated time.Time
}

// ClusterRateCoordinator implements zero-RTT fleet-wide coordinated rate
// limiting using sliding/fixed window local counters merged with asynchronous
// peer delta snapshots (compatible with Plasma gossip :4649 or mTLS :4648).
//
// Hot path performs zero network calls:
//
//	effectiveCount = localSlidingCount + sum_peers(peerSlidingCount)
type ClusterRateCoordinator struct {
	mu            sync.RWMutex
	nodeID        string
	windowSeconds int
	heavyThresh   int64
	maxExport     int
	maxLocal      int
	peerTTL       time.Duration
	nowFn         func() time.Time

	curWindowID int64
	localCur    map[string]int64
	localPrev   map[string]int64
	globalKeys  map[string]struct{} // keys always exported regardless of heavy-hitter threshold

	peers map[string]*peerWindowState
}

// NewClusterRateCoordinator constructs a ClusterRateCoordinator.
func NewClusterRateCoordinator(cfg ClusterRLConfig) *ClusterRateCoordinator {
	winSec := cfg.WindowSeconds
	if winSec <= 0 {
		winSec = defaultClusterWindowSeconds
	}
	heavy := cfg.HeavyHitterThreshold
	if heavy <= 0 {
		heavy = defaultHeavyHitterThreshold
	}
	maxExp := cfg.MaxExportKeys
	if maxExp <= 0 {
		maxExp = defaultMaxExportDeltaKeys
	}
	maxLoc := cfg.MaxLocalKeys
	if maxLoc <= 0 {
		maxLoc = defaultMaxClusterLocalKeys
	}
	peerTTL := cfg.PeerTTL
	if peerTTL <= 0 {
		peerTTL = defaultClusterPeerTTL
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	return &ClusterRateCoordinator{
		nodeID:        cfg.NodeID,
		windowSeconds: winSec,
		heavyThresh:   heavy,
		maxExport:     maxExp,
		maxLocal:      maxLoc,
		peerTTL:       peerTTL,
		nowFn:         nowFn,
		curWindowID:   now.Unix() / int64(winSec),
		localCur:      make(map[string]int64),
		localPrev:     make(map[string]int64),
		globalKeys:    make(map[string]struct{}),
		peers:         make(map[string]*peerWindowState),
	}
}

func (c *ClusterRateCoordinator) rotateLocked(now time.Time) (winID int64, prevWeight float64) {
	ws := int64(c.windowSeconds)
	unix := now.Unix()
	winID = unix / ws
	elapsed := float64(unix%ws) + float64(now.Nanosecond())/1e9
	prevWeight = 1.0 - (elapsed / float64(ws))
	if prevWeight < 0 {
		prevWeight = 0
	}
	if prevWeight > 1 {
		prevWeight = 1
	}

	if winID > c.curWindowID {
		if winID == c.curWindowID+1 {
			c.localPrev = c.localCur
		} else {
			c.localPrev = make(map[string]int64)
		}
		c.localCur = make(map[string]int64)
		c.globalKeys = make(map[string]struct{})
		c.curWindowID = winID
	}
	return winID, prevWeight
}

// Allow checks whether 1 request for key is within the fleet-wide limit
// (rps, burst) over the sliding window, incrementing the local counter when
// allowed. Zero network calls on the hot path.
func (c *ClusterRateCoordinator) Allow(key string, rps float64, burst int, isGlobal bool, now time.Time) bool {
	if c == nil || key == "" || rps <= 0 {
		return true
	}
	limit := math.Ceil(rps * float64(c.windowSeconds))
	if float64(burst) > limit {
		limit = float64(burst)
	}
	if limit < 1 {
		limit = 1
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	winID, prevWeight := c.rotateLocked(now)

	effective := float64(c.localCur[key]) + prevWeight*float64(c.localPrev[key])
	for peerID, ps := range c.peers {
		if now.Sub(ps.lastUpdated) > c.peerTTL {
			delete(c.peers, peerID)
			continue
		}
		switch ps.curWindowID {
		case winID:
			effective += float64(ps.cur[key]) + prevWeight*float64(ps.prev[key])
		case winID - 1:
			effective += prevWeight * float64(ps.cur[key])
		}
	}

	if effective+1 > limit {
		return false
	}

	if _, exists := c.localCur[key]; !exists && len(c.localCur) >= c.maxLocal {
		// Evict low-count keys if local map hits hard cap under massive IP spray.
		c.evictLowLocalLocked()
	}
	c.localCur[key]++
	if isGlobal {
		c.globalKeys[key] = struct{}{}
	}
	return true
}

func (c *ClusterRateCoordinator) evictLowLocalLocked() {
	for k, v := range c.localCur {
		if _, isGlob := c.globalKeys[k]; isGlob {
			continue
		}
		if v < c.heavyThresh {
			delete(c.localCur, k)
		}
	}
	if len(c.localCur) >= c.maxLocal {
		next := make(map[string]int64, len(c.globalKeys)+64)
		for k := range c.globalKeys {
			if v, ok := c.localCur[k]; ok {
				next[k] = v
			}
		}
		c.localCur = next
	}
}

// ExportDeltas returns a compact RateDeltaBatch containing all global/tier
// counters plus heavy-hitter keys (>= HeavyHitterThreshold, capped at MaxExportKeys).
func (c *ClusterRateCoordinator) ExportDeltas() RateDeltaBatch {
	now := c.nowFn()
	c.mu.Lock()
	defer c.mu.Unlock()

	winID, _ := c.rotateLocked(now)

	type kv struct {
		k string
		v int64
	}
	out := make(map[string]int64, min(len(c.localCur), c.maxExport))
	var heavies []kv

	for k, v := range c.localCur {
		if v <= 0 {
			continue
		}
		if _, isGlob := c.globalKeys[k]; isGlob {
			out[k] = v
			continue
		}
		if v >= c.heavyThresh {
			heavies = append(heavies, kv{k: k, v: v})
		}
	}

	if len(out)+len(heavies) > c.maxExport {
		sort.Slice(heavies, func(i, j int) bool {
			if heavies[i].v != heavies[j].v {
				return heavies[i].v > heavies[j].v
			}
			return heavies[i].k < heavies[j].k
		})
		rem := c.maxExport - len(out)
		if rem < 0 {
			rem = 0
		}
		if len(heavies) > rem {
			heavies = heavies[:rem]
		}
	}
	for _, h := range heavies {
		out[h.k] = h.v
	}

	return RateDeltaBatch{
		NodeID:        c.nodeID,
		WindowID:      winID,
		WindowSeconds: c.windowSeconds,
		Counters:      out,
		SentAt:        now.UTC(),
	}
}

// MergePeerDeltas merges a peer node's RateDeltaBatch into the local fleet view.
// Stale windows (>1 window behind current) and self-deltas are ignored.
func (c *ClusterRateCoordinator) MergePeerDeltas(nodeID string, batch RateDeltaBatch) {
	if c == nil || nodeID == "" || nodeID == c.nodeID {
		return
	}
	if batch.WindowSeconds > 0 && batch.WindowSeconds != c.windowSeconds {
		return
	}
	now := c.nowFn()
	c.mu.Lock()
	defer c.mu.Unlock()

	winID, _ := c.rotateLocked(now)
	if batch.WindowID < winID-1 || batch.WindowID > winID+1 {
		return
	}

	ps, ok := c.peers[nodeID]
	if !ok {
		if len(c.peers) >= defaultMaxClusterPeers {
			c.pruneLocked(now)
			if len(c.peers) >= defaultMaxClusterPeers {
				return
			}
		}
		ps = &peerWindowState{
			curWindowID: batch.WindowID,
			cur:         make(map[string]int64, len(batch.Counters)),
			prev:        make(map[string]int64),
		}
		c.peers[nodeID] = ps
	}

	if batch.WindowID > ps.curWindowID {
		if batch.WindowID == ps.curWindowID+1 {
			ps.prev = ps.cur
		} else {
			ps.prev = make(map[string]int64)
		}
		ps.cur = make(map[string]int64, len(batch.Counters))
		ps.curWindowID = batch.WindowID
	}

	if batch.WindowID == ps.curWindowID {
		// Replace current window map with peer's authoritative snapshot for that window.
		next := make(map[string]int64, len(batch.Counters))
		for k, v := range batch.Counters {
			if v > 0 {
				next[k] = v
			}
		}
		ps.cur = next
	} else if batch.WindowID == ps.curWindowID-1 {
		for k, v := range batch.Counters {
			if v > ps.prev[k] {
				ps.prev[k] = v
			}
		}
	}
	ps.lastUpdated = now
}

// Prune removes expired peer snapshots and rotates stale local windows.
func (c *ClusterRateCoordinator) Prune(now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rotateLocked(now)
	c.pruneLocked(now)
}

func (c *ClusterRateCoordinator) pruneLocked(now time.Time) {
	for id, ps := range c.peers {
		if now.Sub(ps.lastUpdated) > c.peerTTL {
			delete(c.peers, id)
		}
	}
}
