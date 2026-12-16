package nebula

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// fakeProposer records proposed Raft entries and simulates leader state.
type fakeProposer struct {
	mu       sync.Mutex
	entries  []*pb.RaftLogEntry
	leader   bool
	applyErr error
}

func (f *fakeProposer) Apply(entry *pb.RaftLogEntry, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.applyErr != nil {
		return f.applyErr
	}
	f.entries = append(f.entries, entry)
	return nil
}

func (f *fakeProposer) IsLeader() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.leader
}

func (f *fakeProposer) proposed() []*pb.RaftLogEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*pb.RaftLogEntry, len(f.entries))
	copy(out, f.entries)
	return out
}

func daysAgo(d int) *timestamppb.Timestamp {
	return timestamppb.New(time.Now().Add(-time.Duration(d) * 24 * time.Hour))
}

func newTestStore(t *testing.T) *config.Store {
	t.Helper()
	return config.NewStore()
}

func seedRetention(t *testing.T, s *config.Store, siteID string, entries map[string]*pb.NebulaRetentionEntry) {
	t.Helper()
	var totalActive, totalDeprecated int64
	for _, e := range entries {
		switch e.State {
		case pb.RetentionState_ACTIVE:
			totalActive += e.Size
		case pb.RetentionState_DEPRECATED:
			totalDeprecated += e.Size
		}
	}
	s.SetNebulaSiteRetention(&pb.NebulaSiteRetention{
		SiteId:               siteID,
		Entries:              entries,
		TotalActiveBytes:     totalActive,
		TotalDeprecatedBytes: totalDeprecated,
	})
}

func seedDeployment(t *testing.T, s *config.Store, siteID string, hashes ...string) {
	t.Helper()
	files := make([]*pb.NebulaFile, 0, len(hashes))
	for _, h := range hashes {
		files = append(files, &pb.NebulaFile{
			ContentHash: h,
			RequestPath: "/" + h[:8],
			Size:        100,
		})
	}
	s.SetNebulaDeployment(&pb.NebulaDeployment{
		SiteId:       siteID,
		ManifestHash: "manifest-" + siteID,
		Files:        files,
	})
}

func decodeProposedHashes(t *testing.T, entries []*pb.RaftLogEntry) map[string]map[string]struct{} {
	t.Helper()
	result := make(map[string]map[string]struct{})
	for _, e := range entries {
		if e.Type != pb.EntryType_NEBULA_RETENTION_GC {
			t.Fatalf("unexpected entry type: %v", e.Type)
		}
		var payload pb.NebulaSiteRetention
		if err := proto.Unmarshal(e.Payload, &payload); err != nil {
			t.Fatalf("unmarshal gc payload: %v", err)
		}
		hashes, ok := result[payload.SiteId]
		if !ok {
			hashes = make(map[string]struct{})
			result[payload.SiteId] = hashes
		}
		for h := range payload.Entries {
			hashes[h] = struct{}{}
		}
	}
	return result
}

func TestGC_DeprecatedPastTTL_ProposeDeletion(t *testing.T) {
	s := newTestStore(t)
	proposer := &fakeProposer{leader: true}

	hash8d := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	seedRetention(t, s, "site-a", map[string]*pb.NebulaRetentionEntry{
		hash8d: {
			ContentHash:  hash8d,
			Size:         1024,
			State:        pb.RetentionState_DEPRECATED,
			FirstSeenAt:  daysAgo(30),
			DeprecatedAt: daysAgo(8),
		},
	})

	gc := NewGC(s, proposer, GCConfig{
		Interval:     time.Millisecond,
		RetentionTTL: DefaultRetentionTTL,
		Logger:       slog.Default(),
	})

	gc.tick(context.Background())

	proposed := proposer.proposed()
	if len(proposed) != 1 {
		t.Fatalf("expected 1 proposal, got %d", len(proposed))
	}
	hashes := decodeProposedHashes(t, proposed)
	if _, ok := hashes["site-a"][hash8d]; !ok {
		t.Fatalf("expected hash %s in proposal for site-a", hash8d)
	}
}

func TestGC_DeprecatedWithinTTL_Skipped(t *testing.T) {
	s := newTestStore(t)
	proposer := &fakeProposer{leader: true}

	hash6d := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	seedRetention(t, s, "site-b", map[string]*pb.NebulaRetentionEntry{
		hash6d: {
			ContentHash:  hash6d,
			Size:         2048,
			State:        pb.RetentionState_DEPRECATED,
			FirstSeenAt:  daysAgo(20),
			DeprecatedAt: daysAgo(6),
		},
	})

	gc := NewGC(s, proposer, GCConfig{
		Interval:     time.Millisecond,
		RetentionTTL: DefaultRetentionTTL,
		Logger:       slog.Default(),
	})

	gc.tick(context.Background())

	proposed := proposer.proposed()
	if len(proposed) != 0 {
		t.Fatalf("expected 0 proposals for 6-day-old entry, got %d", len(proposed))
	}
}

func TestGC_ActiveOnAnotherSite_Skipped(t *testing.T) {
	s := newTestStore(t)
	proposer := &fakeProposer{leader: true}

	sharedHash := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

	// site-a has the hash DEPRECATED 8 days ago
	seedRetention(t, s, "site-a", map[string]*pb.NebulaRetentionEntry{
		sharedHash: {
			ContentHash:  sharedHash,
			Size:         4096,
			State:        pb.RetentionState_DEPRECATED,
			FirstSeenAt:  daysAgo(30),
			DeprecatedAt: daysAgo(8),
		},
	})

	// site-b still has it ACTIVE
	seedRetention(t, s, "site-b", map[string]*pb.NebulaRetentionEntry{
		sharedHash: {
			ContentHash: sharedHash,
			Size:        4096,
			State:       pb.RetentionState_ACTIVE,
			FirstSeenAt: daysAgo(30),
		},
	})

	gc := NewGC(s, proposer, GCConfig{
		Interval:     time.Millisecond,
		RetentionTTL: DefaultRetentionTTL,
		Logger:       slog.Default(),
	})

	gc.tick(context.Background())

	proposed := proposer.proposed()
	if len(proposed) != 0 {
		t.Fatalf("expected 0 proposals for hash active on site-b, got %d", len(proposed))
	}
}

func TestGC_ActiveManifestBlob_NeverGCd(t *testing.T) {
	s := newTestStore(t)
	proposer := &fakeProposer{leader: true}

	manifestHash := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

	// Retention table says DEPRECATED 8 days ago
	seedRetention(t, s, "site-a", map[string]*pb.NebulaRetentionEntry{
		manifestHash: {
			ContentHash:  manifestHash,
			Size:         512,
			State:        pb.RetentionState_DEPRECATED,
			FirstSeenAt:  daysAgo(30),
			DeprecatedAt: daysAgo(8),
		},
	})

	// But it's still in the active deployment manifest
	seedDeployment(t, s, "site-a", manifestHash)

	gc := NewGC(s, proposer, GCConfig{
		Interval:     time.Millisecond,
		RetentionTTL: DefaultRetentionTTL,
		Logger:       slog.Default(),
	})

	gc.tick(context.Background())

	proposed := proposer.proposed()
	if len(proposed) != 0 {
		t.Fatalf("expected 0 proposals for manifest blob, got %d", len(proposed))
	}
}

func TestGC_ShutdownOnContextCancel(t *testing.T) {
	s := newTestStore(t)
	proposer := &fakeProposer{leader: true}

	gc := NewGC(s, proposer, GCConfig{
		Interval: 10 * time.Millisecond,
		Logger:   slog.Default(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	gc.Start(ctx)

	// Let a few ticks run (no entries to GC, so these are no-ops).
	time.Sleep(50 * time.Millisecond)

	cancel()

	done := make(chan struct{})
	go func() {
		gc.Shutdown()
		close(done)
	}()

	select {
	case <-done:
		// Clean shutdown.
	case <-time.After(2 * time.Second):
		t.Fatal("GC did not shut down within 2s after context cancel")
	}
}

func TestGC_ConcurrentDeployAndGC_NoRace(t *testing.T) {
	s := newTestStore(t)
	proposer := &fakeProposer{leader: true}

	hashOld := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	hashNew := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

	seedRetention(t, s, "site-race", map[string]*pb.NebulaRetentionEntry{
		hashOld: {
			ContentHash:  hashOld,
			Size:         1024,
			State:        pb.RetentionState_DEPRECATED,
			FirstSeenAt:  daysAgo(30),
			DeprecatedAt: daysAgo(10),
		},
	})

	gc := NewGC(s, proposer, GCConfig{
		Interval:     5 * time.Millisecond,
		RetentionTTL: DefaultRetentionTTL,
		Logger:       slog.Default(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gc.Start(ctx)

	// Simulate concurrent deploys while GC ticks.
	var deployCount atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				h := fmt.Sprintf("%064x", n*100+j)
				seedRetention(t, s, "site-race", map[string]*pb.NebulaRetentionEntry{
					hashOld: {
						ContentHash:  hashOld,
						Size:         1024,
						State:        pb.RetentionState_DEPRECATED,
						FirstSeenAt:  daysAgo(30),
						DeprecatedAt: daysAgo(10),
					},
					h: {
						ContentHash: h,
						Size:        256,
						State:       pb.RetentionState_ACTIVE,
						FirstSeenAt: timestamppb.Now(),
					},
					hashNew: {
						ContentHash: hashNew,
						Size:        512,
						State:       pb.RetentionState_ACTIVE,
						FirstSeenAt: timestamppb.Now(),
					},
				})
				deployCount.Add(1)
				time.Sleep(time.Millisecond)
			}
		}(i)
	}

	wg.Wait()
	cancel()
	gc.Shutdown()

	if deployCount.Load() != 50 {
		t.Fatalf("expected 50 deploys, got %d", deployCount.Load())
	}
	// The race detector is the real assertion here. If we get this far
	// without a -race failure, the concurrent access is safe.
}
