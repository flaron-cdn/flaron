package nebula

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// DefaultGCInterval is the default tick period for the retention reaper.
const DefaultGCInterval = 1 * time.Hour

// DefaultRetentionTTL is how long a DEPRECATED blob lives before the
// reaper marks it EXPIRED and proposes deletion.
const DefaultRetentionTTL = 7 * 24 * time.Hour

// RaftProposer proposes log entries to the Raft cluster. Implemented by
// *cluster.Node. Extracted as an interface so the GC is unit-testable
// without a live Raft cluster.
type RaftProposer interface {
	Apply(entry *pb.RaftLogEntry, timeout time.Duration) error
	IsLeader() bool
}

// GCConfig holds the reaper's tunable knobs.
type GCConfig struct {
	Interval     time.Duration
	RetentionTTL time.Duration
	ApplyTimeout time.Duration
	Logger       *slog.Logger
}

func (c GCConfig) withDefaults() GCConfig {
	if c.Interval <= 0 {
		c.Interval = DefaultGCInterval
	}
	if c.RetentionTTL <= 0 {
		c.RetentionTTL = DefaultRetentionTTL
	}
	if c.ApplyTimeout <= 0 {
		c.ApplyTimeout = 5 * time.Second
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

// GC is the Nebula blob retention garbage collector. It runs as a
// leader-only background goroutine, scanning DEPRECATED retention entries
// and proposing NEBULA_RETENTION_GC Raft entries for those past the TTL.
//
// Cross-site safety: a content-addressed blob shared by multiple sites is
// not proposed for deletion as long as any site references it as ACTIVE.
// Active manifest protection: hashes present in any current deployment are
// never proposed for GC regardless of retention state.
type GC struct {
	cfgStore *config.Store
	proposer RaftProposer
	cfg      GCConfig

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewGC constructs a retention reaper. Call Start to launch the ticker.
func NewGC(cfgStore *config.Store, proposer RaftProposer, cfg GCConfig) *GC {
	return &GC{
		cfgStore: cfgStore,
		proposer: proposer,
		cfg:      cfg.withDefaults(),
		stopCh:   make(chan struct{}),
	}
}

// Start launches the background ticker. The reaper only proposes entries
// when this node is the Raft leader; follower ticks are no-ops.
func (g *GC) Start(ctx context.Context) {
	g.wg.Add(1)
	go g.loop(ctx)
}

// Shutdown stops the ticker and waits for the current sweep to finish.
// Idempotent.
func (g *GC) Shutdown() {
	g.stopOnce.Do(func() { close(g.stopCh) })
	g.wg.Wait()
}

func (g *GC) loop(ctx context.Context) {
	defer g.wg.Done()
	ticker := time.NewTicker(g.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-g.stopCh:
			return
		case <-ticker.C:
			g.tick(ctx)
		}
	}
}

// GCResult summarizes the hashes proposed for NEBULA_RETENTION_GC on a site.
type GCResult struct {
	SiteID         string   `json:"site_id"`
	ExpiredHashes  []string `json:"expired_hashes"`
	ReclaimedBytes int64    `json:"reclaimed_bytes"`
}

// RunOnce runs a single leader-only retention GC sweep across all sites.
func (g *GC) RunOnce(ctx context.Context) ([]GCResult, error) {
	if !g.proposer.IsLeader() {
		return nil, nil
	}

	activeHashes := g.cfgStore.HashesInUse()
	manifestHashes := g.manifestHashes()
	now := time.Now()

	var results []GCResult
	var firstErr error
	retentions := g.cfgStore.ListNebulaSiteRetentions()
	for _, sr := range retentions {
		expired := g.findExpired(sr, activeHashes, manifestHashes, now, false)
		if len(expired) == 0 {
			continue
		}
		if err := g.propose(ctx, sr.SiteId, expired); err != nil {
			g.cfg.Logger.Warn("nebula gc: failed to propose retention gc",
				"site", sr.SiteId, "count", len(expired), "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		res := buildGCResult(sr.SiteId, expired)
		results = append(results, res)
	}
	return results, firstErr
}

// RunSiteGC executes a manual retention GC sweep for a single site. When
// forceIgnoreTTL is true, all DEPRECATED entries for siteID are immediately
// eligible regardless of RetentionTTL — while STILL strictly protecting any
// hash that is ACTIVE on another site or referenced by any live manifest.
func (g *GC) RunSiteGC(ctx context.Context, siteID string, forceIgnoreTTL bool) (*GCResult, error) {
	if !g.proposer.IsLeader() {
		return nil, fmt.Errorf("nebula gc: not cluster leader")
	}
	sr, ok := g.cfgStore.GetNebulaSiteRetention(siteID)
	if !ok || sr == nil {
		return &GCResult{SiteID: siteID, ExpiredHashes: []string{}}, nil
	}

	activeHashes := g.cfgStore.HashesInUse()
	manifestHashes := g.manifestHashes()
	expired := g.findExpired(sr, activeHashes, manifestHashes, time.Now(), forceIgnoreTTL)
	if len(expired) == 0 {
		return &GCResult{SiteID: siteID, ExpiredHashes: []string{}}, nil
	}
	if err := g.propose(ctx, siteID, expired); err != nil {
		return nil, err
	}
	res := buildGCResult(siteID, expired)
	return &res, nil
}

// ProposeSiteGC is a convenience helper for admin/CLI callers to run manual
// NEBULA_RETENTION_GC on a single site without holding a background *GC instance.
func ProposeSiteGC(
	ctx context.Context,
	cfgStore *config.Store,
	proposer RaftProposer,
	siteID string,
	retentionTTL time.Duration,
	forceIgnoreTTL bool,
) (*GCResult, error) {
	g := NewGC(cfgStore, proposer, GCConfig{RetentionTTL: retentionTTL})
	return g.RunSiteGC(ctx, siteID, forceIgnoreTTL)
}

func buildGCResult(siteID string, expired []*pb.NebulaRetentionEntry) GCResult {
	hashes := make([]string, 0, len(expired))
	var reclaimed int64
	for _, e := range expired {
		hashes = append(hashes, e.ContentHash)
		reclaimed += e.Size
	}
	return GCResult{
		SiteID:         siteID,
		ExpiredHashes:  hashes,
		ReclaimedBytes: reclaimed,
	}
}

func (g *GC) tick(ctx context.Context) {
	_, _ = g.RunOnce(ctx)
}

// findExpired returns the subset of a site's retention entries that are
// DEPRECATED, past TTL (unless forceIgnoreTTL is true), and safe to delete
// (not ACTIVE elsewhere, not in any current manifest).
func (g *GC) findExpired(
	sr *pb.NebulaSiteRetention,
	activeHashes map[string]struct{},
	manifestHashes map[string]struct{},
	now time.Time,
	forceIgnoreTTL bool,
) []*pb.NebulaRetentionEntry {
	var out []*pb.NebulaRetentionEntry
	for _, entry := range sr.Entries {
		if entry.State != pb.RetentionState_DEPRECATED {
			continue
		}
		if !forceIgnoreTTL {
			if entry.DeprecatedAt == nil {
				continue
			}
			if now.Before(entry.DeprecatedAt.AsTime().Add(g.cfg.RetentionTTL)) {
				continue
			}
		}
		if _, active := activeHashes[entry.ContentHash]; active {
			continue
		}
		if _, inManifest := manifestHashes[entry.ContentHash]; inManifest {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// manifestHashes returns the set of all content hashes referenced by
// every active deployment. This is the belt to HashesInUse's suspenders:
// even if the retention table is stale, a hash in any live manifest is
// sacred.
func (g *GC) manifestHashes() map[string]struct{} {
	out := make(map[string]struct{})
	for _, d := range g.cfgStore.ListNebulaDeployments() {
		for _, f := range d.Files {
			out[f.ContentHash] = struct{}{}
		}
	}
	return out
}

// propose builds and submits a NEBULA_RETENTION_GC Raft entry for one
// site. The payload is a NebulaSiteRetention carrying only the entries
// to expire.
func (g *GC) propose(ctx context.Context, siteID string, entries []*pb.NebulaRetentionEntry) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	expiredEntries := make(map[string]*pb.NebulaRetentionEntry, len(entries))
	for _, e := range entries {
		expiredEntries[e.ContentHash] = &pb.NebulaRetentionEntry{
			ContentHash: e.ContentHash,
			Size:        e.Size,
			State:       pb.RetentionState_EXPIRED,
		}
	}

	payload, err := proto.Marshal(&pb.NebulaSiteRetention{
		SiteId:  siteID,
		Entries: expiredEntries,
	})
	if err != nil {
		return fmt.Errorf("marshal gc payload: %w", err)
	}

	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_NEBULA_RETENTION_GC,
		Payload: payload,
	}

	if err := g.proposer.Apply(entry, g.cfg.ApplyTimeout); err != nil {
		return fmt.Errorf("propose gc entry for site %s: %w", siteID, err)
	}

	g.cfg.Logger.Info("nebula gc: proposed retention gc",
		"site", siteID, "hashes", len(entries))
	return nil
}
