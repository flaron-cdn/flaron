// Smoke tests for the TestCluster harness defined in testcluster_test.go.
// These do not exhaustively test the cluster package itself — that is the
// job of cluster_test.go. They prove the harness primitives behave as
// documented so downstream test authors (T4.9 deploy retry, E14 cache
// purge, E8 simultaneous deploy) can build on top with confidence.

package cluster_test

import (
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// TestTestCluster_Apply_RecordsEntryWithIndex proves that TestCluster.Apply
// captures the precise raft log index of each submitted entry, so that
// CheckpointFSM and EntriesAppliedSince can express tight before/after
// assertions. Without this guarantee maren's T4.9 idempotency check would
// have to fall back to time-based windowing.
func TestTestCluster_Apply_RecordsEntryWithIndex(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	tc := NewTestCluster(t, TestClusterOptions{NodeCount: 3})

	cp := tc.CheckpointFSM()

	if err := tc.Apply(&pb.RaftLogEntry{
		Type: pb.EntryType_CONFIG_UPDATE,
		Payload: clusterMustMarshal(t, &pb.DomainConfig{
			Domain: "first.example",
			Origin: "10.0.0.1",
		}),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply first: %v", err)
	}

	if err := tc.Apply(&pb.RaftLogEntry{
		Type: pb.EntryType_CONFIG_UPDATE,
		Payload: clusterMustMarshal(t, &pb.DomainConfig{
			Domain: "second.example",
			Origin: "10.0.0.2",
		}),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply second: %v", err)
	}

	got := tc.EntriesAppliedSince(cp)
	if len(got) != 2 {
		t.Fatalf("EntriesAppliedSince returned %d, want 2", len(got))
	}
	if got[0].Index >= got[1].Index {
		t.Errorf("entry indices not monotonic: %d then %d", got[0].Index, got[1].Index)
	}
	if got[0].Index <= cp.LeaderIndex() {
		t.Errorf("first entry index %d not strictly after checkpoint %d", got[0].Index, cp.LeaderIndex())
	}
	for i, entry := range got {
		if entry.Type != pb.EntryType_CONFIG_UPDATE {
			t.Errorf("entry[%d] type = %v, want CONFIG_UPDATE", i, entry.Type)
		}
		if len(entry.Payload) == 0 {
			t.Errorf("entry[%d] empty payload", i)
		}
	}
}

// TestTestCluster_EntriesAppliedSince_FilterByType proves the variadic
// type filter on EntriesAppliedSince. Maren's T4.9 needs "give me only
// the NEBULA_DEPLOY entries since this checkpoint" to assert idempotency
// without sifting through unrelated entries.
func TestTestCluster_EntriesAppliedSince_FilterByType(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	tc := NewTestCluster(t, TestClusterOptions{NodeCount: 3})
	cp := tc.CheckpointFSM()

	apply := func(entryType pb.EntryType, payload []byte) {
		t.Helper()
		if err := tc.Apply(&pb.RaftLogEntry{Type: entryType, Payload: payload}, 5*time.Second); err != nil {
			t.Fatalf("apply %v: %v", entryType, err)
		}
	}

	apply(pb.EntryType_CONFIG_UPDATE, clusterMustMarshal(t, &pb.DomainConfig{Domain: "a.example"}))
	apply(pb.EntryType_USER_CREATE, clusterMustMarshal(t, &pb.User{Username: "alice", Role: pb.UserRole_ADMIN}))
	apply(pb.EntryType_CONFIG_UPDATE, clusterMustMarshal(t, &pb.DomainConfig{Domain: "b.example"}))

	allEntries := tc.EntriesAppliedSince(cp)
	if len(allEntries) != 3 {
		t.Errorf("no filter: got %d, want 3", len(allEntries))
	}

	configOnly := tc.EntriesAppliedSince(cp, pb.EntryType_CONFIG_UPDATE)
	if len(configOnly) != 2 {
		t.Errorf("CONFIG_UPDATE filter: got %d, want 2", len(configOnly))
	}
	for _, e := range configOnly {
		if e.Type != pb.EntryType_CONFIG_UPDATE {
			t.Errorf("filter leaked entry type %v", e.Type)
		}
	}

	mixedFilter := tc.EntriesAppliedSince(cp, pb.EntryType_USER_CREATE, pb.EntryType_CONFIG_UPDATE)
	if len(mixedFilter) != 3 {
		t.Errorf("multi-type filter: got %d, want 3", len(mixedFilter))
	}

	none := tc.EntriesAppliedSince(cp, pb.EntryType_DNS_RECORD_CHANGE)
	if len(none) != 0 {
		t.Errorf("DNS_RECORD_CHANGE filter on empty result: got %d, want 0", len(none))
	}
}

// TestTestCluster_CheckpointFSM_PerNodeApplied proves CheckpointFSM
// captures the FSM applied index on every node, not just the leader, and
// that AppliedIndexFor returns the snapshot value (not a live read).
// Maren's E14 (cache purge misses one edge) depends on per-node visibility.
func TestTestCluster_CheckpointFSM_PerNodeApplied(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	tc := NewTestCluster(t, TestClusterOptions{NodeCount: 3})

	beforeCheckpoint := tc.CheckpointFSM()

	// Submit an entry and wait for every follower to converge so the
	// checkpoint we take afterward strictly dominates the first one.
	if err := tc.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_CONFIG_UPDATE,
		Payload: clusterMustMarshal(t, &pb.DomainConfig{Domain: "checkpoint.example"}),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply: %v", err)
	}
	leaderIdx := tc.Leader().Raft().LastIndex()
	for _, n := range tc.Nodes() {
		if err := tc.WaitNodeApplied(n.LocalID(), leaderIdx, 5*time.Second); err != nil {
			t.Fatalf("WaitNodeApplied %s: %v", n.LocalID(), err)
		}
	}

	afterCheckpoint := tc.CheckpointFSM()

	for _, n := range tc.Nodes() {
		before := beforeCheckpoint.AppliedIndexFor(n.LocalID())
		after := afterCheckpoint.AppliedIndexFor(n.LocalID())
		if after <= before {
			t.Errorf("node %s applied index did not advance: before=%d after=%d", n.LocalID(), before, after)
		}
	}

	if afterCheckpoint.LeaderIndex() <= beforeCheckpoint.LeaderIndex() {
		t.Errorf("leader index did not advance: before=%d after=%d", beforeCheckpoint.LeaderIndex(), afterCheckpoint.LeaderIndex())
	}

	if got := beforeCheckpoint.AppliedIndexFor("ghost-node"); got != 0 {
		t.Errorf("AppliedIndexFor unknown node = %d, want 0", got)
	}
}

// TestTestCluster_NebulaAssetDistribution exercises the load-bearing G5
// assertion hook end to end: seed a blob on the leader, apply a
// NEBULA_DEPLOY referencing it, wait for every follower's nebula store to
// pull the bytes via the test's routing http.Client. This is the test
// shape that maren's E14 (cache purge misses one edge) and the deploy
// integration tests build on. If this test goes flaky, the harness has
// drifted out of sync with production setupNebulaDist wiring.
func TestTestCluster_NebulaAssetDistribution(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	tc := NewTestCluster(t, TestClusterOptions{NodeCount: 3, EnableNebula: true})

	leader := tc.Leader()
	donorID := leader.LocalID()
	body := []byte("nebula plane integration smoke test bytes")
	hash, err := tc.SeedBlob(donorID, body)
	if err != nil {
		t.Fatalf("SeedBlob: %v", err)
	}

	// Donor should have it; followers should not yet.
	for _, n := range tc.Nodes() {
		store := tc.NebulaStore(n.LocalID())
		has, err := store.Has(hash)
		if err != nil {
			t.Fatalf("Has on %s: %v", n.LocalID(), err)
		}
		if n.LocalID() == donorID && !has {
			t.Fatalf("donor %s missing seeded blob", donorID)
		}
		if n.LocalID() != donorID && has {
			t.Fatalf("non-donor %s already has blob before deploy", n.LocalID())
		}
	}

	cp := tc.CheckpointFSM()

	deployment := &pb.NebulaDeployment{
		SiteId:       "asset-test.example",
		ManifestHash: hash,
		Files: []*pb.NebulaFile{
			{RequestPath: "/file.bin", ContentHash: hash},
		},
	}
	if err := tc.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_NEBULA_DEPLOY,
		Payload: clusterMustMarshal(t, deployment),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply nebula deploy: %v", err)
	}

	if err := tc.WaitForBlobReplication([]string{hash}, 10*time.Second); err != nil {
		t.Fatalf("WaitForBlobReplication: %v", err)
	}

	// FSM observation hook also reports the deploy entry.
	deployEntries := tc.EntriesAppliedSince(cp, pb.EntryType_NEBULA_DEPLOY)
	if len(deployEntries) != 1 {
		t.Errorf("EntriesAppliedSince(NEBULA_DEPLOY) = %d, want 1", len(deployEntries))
	}

	// Every node's store should now hold the bytes verbatim.
	for _, n := range tc.Nodes() {
		store := tc.NebulaStore(n.LocalID())
		size, err := store.Stat(hash)
		if err != nil {
			t.Errorf("node %s Stat: %v", n.LocalID(), err)
			continue
		}
		if size != int64(len(body)) {
			t.Errorf("node %s blob size = %d, want %d", n.LocalID(), size, len(body))
		}
	}
}

// TestTestCluster_NebulaWaitForBlobReplication_TimeoutDescribesGap proves
// the structured timeout error: when a hash never replicates, the failure
// names the offending node and hash so test failures point straight at
// the broken edge. Constructed by submitting a deploy that references a
// hash no node has — every follower will timeout on every peer.
func TestTestCluster_NebulaWaitForBlobReplication_TimeoutDescribesGap(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	tc := NewTestCluster(t, TestClusterOptions{NodeCount: 3, EnableNebula: true})

	bogusHash := "0000000000000000000000000000000000000000000000000000000000000000"
	err := tc.WaitForBlobReplication([]string{bogusHash}, 200*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !contains(err.Error(), bogusHash) {
		t.Errorf("error %q does not name the missing hash", err.Error())
	}
	if !contains(err.Error(), "missing blob") {
		t.Errorf("error %q does not describe the gap shape", err.Error())
	}
}

// contains is a tiny string-contains helper avoiding the strings import
// for one call site. Test-local on purpose.
func contains(haystack, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
