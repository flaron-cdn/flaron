// TestCluster is the multi-node integration test harness for the cluster
// package and its downstream consumers (Nebula asset distribution, deploy
// retry idempotency, simultaneous deploy storms, cache purge cross-edge
// replication). Existing tests that just need a 3-node cluster keep using
// startTestCluster directly. Tests that need to ASSERT against cluster
// state — "did this entry actually replicate?", "did the asset reach every
// edge?", "what entries fired since I started watching?" — should use
// NewTestCluster instead, which adds:
//
//   - FSM checkpointing: snapshot the applied-log index on every node so
//     follow-up assertions can express "this entry committed on every node
//     after my checkpoint"
//   - Applied-entry recording: every entry submitted via TestCluster.Apply
//     is captured with its raft log index so tests can replay or filter
//     by entry type without re-reading the bolt log store
//   - Optional Nebula data plane: when EnableNebula is set the harness
//     wires each node with a temp-dir nebula store, an httptest.Server
//     hosting the dist handler, and a puller wired to the FSM so that
//     applying a NEBULA_DEPLOY entry triggers real peer-to-peer pulls
//     between test nodes — exactly the production code path
//   - Asset-distribution assertions: WaitForBlobReplication blocks until
//     every node's nebula store contains a given content hash, returning
//     a precise "node X is missing blob Y" error on timeout
//
// Maren's addendum (working/qa/v1-strategy.md, G5 section): the
// CheckpointFSM/EntriesAppliedSince pair unblocks T4.9 (deploy retry
// idempotency: "I should see exactly one NEBULA_DEPLOY entry even if the
// HTTP retry fired three times"), E14 (cache purge misses one edge: "every
// node should apply the purge entry within 2s"), and E8 (simultaneous
// deploys: "two deploys against the same site should both apply, in some
// order, with the second winning"). Designing these hooks into the harness
// from the start is cheaper than retrofitting after every test goes back
// and asks for them.
//
// File layout: this file holds the harness types and their methods. The
// smoke tests that prove the harness itself works live in
// testcluster_smoke_test.go.

package cluster_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/flaron-cdn/flaron/internal/cluster"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	nebuladist "github.com/flaron-cdn/flaron/internal/nebula/dist"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
)

// TestClusterOptions configures NewTestCluster. Zero values default to a
// 3-node cluster with no Nebula plane.
type TestClusterOptions struct {
	// NodeCount is the number of Raft voters to start. Defaults to 3.
	NodeCount int
	// EnableNebula wires every node with a temp nebula store, dist handler,
	// httptest server, and puller. The puller is registered with the FSM via
	// SetNebulaChangeFunc so applying a NEBULA_DEPLOY entry triggers real
	// peer-to-peer pulls. Defaults to false to keep cluster-only tests light.
	EnableNebula bool
}

// TestCluster is a multi-node Raft cluster wrapped with observation hooks.
// Construct with NewTestCluster. The zero value is not usable.
type TestCluster struct {
	t     *testing.T
	nodes []*cluster.Node

	// nebula holds per-node nebula plumbing when EnableNebula is true.
	// Keyed by node LocalID(). nil when nebula is disabled.
	nebula map[string]*testNodeNebula

	// routingClient is shared by every per-node puller. Its transport maps
	// production internal HTTP host:port (derived from each node's raft
	// transport address) to that node's httptest.Server URL.
	routingClient *http.Client

	mu      sync.Mutex
	entries []recordedEntry
}

// testNodeNebula bundles the per-node Nebula plane. All fields are
// non-nil when set; the test t.Cleanup hooks tear them down in reverse
// order (puller stop, server close, store dir auto-removed by t.TempDir).
type testNodeNebula struct {
	store  *nebulastore.Store
	server *httptest.Server
	puller *nebuladist.Puller
}

// recordedEntry captures one TestCluster.Apply call. Index is the raft
// log index returned by the leader's ApplyFuture, so it is precise even
// under concurrent applies (which TestCluster also serializes via mu).
type recordedEntry struct {
	index uint64
	entry *pb.RaftLogEntry
}

// RaftEntry is a deserialized snapshot of one applied raft log entry,
// returned by EntriesAppliedSince. Tests typically unmarshal Payload with
// proto.Unmarshal into the appropriate config message to assert deeper.
type RaftEntry struct {
	Index   uint64
	Type    pb.EntryType
	Payload []byte
}

// FSMCheckpoint is an immutable snapshot of FSM apply progress at a
// moment in time. Returned by CheckpointFSM, consumed by
// EntriesAppliedSince and AppliedIndexFor.
type FSMCheckpoint struct {
	// leaderIndex is the leader's last log index at checkpoint time. Used
	// by EntriesAppliedSince to filter recorded entries to "strictly after
	// this checkpoint".
	leaderIndex uint64
	// perNodeApplied maps each node's LocalID() to its FSM applied index
	// at checkpoint time. Used by AppliedIndexFor and WaitNodeApplied.
	perNodeApplied map[string]uint64
}

// LeaderIndex returns the leader's last log index captured at checkpoint
// creation. Useful when tests want to assert "no further entries should
// have committed since this point".
func (cp FSMCheckpoint) LeaderIndex() uint64 { return cp.leaderIndex }

// AppliedIndexFor returns the FSM applied index for nodeID at checkpoint
// creation. Returns 0 if the node was not part of the cluster at that time.
func (cp FSMCheckpoint) AppliedIndexFor(nodeID string) uint64 {
	return cp.perNodeApplied[nodeID]
}

// NewTestCluster spins up a multi-node cluster with the given options and
// registers t.Cleanup hooks for every resource it creates. The cluster is
// guaranteed to have a leader before NewTestCluster returns.
func NewTestCluster(t *testing.T, opts TestClusterOptions) *TestCluster {
	t.Helper()
	if opts.NodeCount <= 0 {
		opts.NodeCount = 3
	}
	tc := &TestCluster{
		t:     t,
		nodes: startTestCluster(t, opts.NodeCount),
	}
	if opts.EnableNebula {
		tc.setupNebula()
	}
	return tc
}

// Nodes returns every node in the cluster. The slice is owned by
// TestCluster; callers must not modify it.
func (tc *TestCluster) Nodes() []*cluster.Node { return tc.nodes }

// Leader returns the current Raft leader. Fails the test if there is no
// leader, which should never happen because NewTestCluster waits for one.
func (tc *TestCluster) Leader() *cluster.Node {
	tc.t.Helper()
	return findLeader(tc.t, tc.nodes)
}

// NebulaStore returns the per-node nebula blob store for nodeID. Fails
// the test if EnableNebula was false or nodeID is unknown.
func (tc *TestCluster) NebulaStore(nodeID string) *nebulastore.Store {
	tc.t.Helper()
	if tc.nebula == nil {
		tc.t.Fatal("test cluster: NebulaStore requires EnableNebula=true")
	}
	nb, ok := tc.nebula[nodeID]
	if !ok {
		tc.t.Fatalf("test cluster: no nebula state for node %q", nodeID)
	}
	return nb.store
}

// Apply submits a raft log entry on the leader and records it for later
// observation. Serialized via the harness mutex so the recorded index is
// always the entry's actual raft log index, never a racing peer's.
func (tc *TestCluster) Apply(entry *pb.RaftLogEntry, timeout time.Duration) error {
	data, err := proto.Marshal(entry)
	if err != nil {
		return fmt.Errorf("test cluster: marshal entry: %w", err)
	}

	tc.mu.Lock()
	defer tc.mu.Unlock()

	leader := findLeader(tc.t, tc.nodes)
	future := leader.Raft().Apply(data, timeout)
	if err := future.Error(); err != nil {
		return fmt.Errorf("test cluster: raft apply: %w", err)
	}
	if resp := future.Response(); resp != nil {
		if applyErr, ok := resp.(error); ok && applyErr != nil {
			return fmt.Errorf("test cluster: fsm apply: %w", applyErr)
		}
	}

	tc.entries = append(tc.entries, recordedEntry{
		index: future.Index(),
		entry: entry,
	})
	return nil
}

// CheckpointFSM snapshots the FSM apply progress on every node. The
// returned checkpoint is immutable; subsequent applies do not mutate it.
func (tc *TestCluster) CheckpointFSM() FSMCheckpoint {
	tc.t.Helper()
	cp := FSMCheckpoint{
		perNodeApplied: make(map[string]uint64, len(tc.nodes)),
	}
	leader := findLeader(tc.t, tc.nodes)
	cp.leaderIndex = leader.Raft().LastIndex()
	for _, n := range tc.nodes {
		cp.perNodeApplied[n.LocalID()] = n.Raft().AppliedIndex()
	}
	return cp
}

// EntriesAppliedSince returns recorded entries whose raft index is
// strictly greater than cp.LeaderIndex, optionally filtered by entry type.
// An empty types slice means "any type". Returned entries are in the
// order they were submitted.
func (tc *TestCluster) EntriesAppliedSince(cp FSMCheckpoint, types ...pb.EntryType) []RaftEntry {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	out := make([]RaftEntry, 0, len(tc.entries))
	for _, rec := range tc.entries {
		if rec.index <= cp.leaderIndex {
			continue
		}
		if len(types) > 0 && !containsEntryType(types, rec.entry.Type) {
			continue
		}
		payload := make([]byte, len(rec.entry.Payload))
		copy(payload, rec.entry.Payload)
		out = append(out, RaftEntry{
			Index:   rec.index,
			Type:    rec.entry.Type,
			Payload: payload,
		})
	}
	return out
}

// containsEntryType reports whether t appears anywhere in types.
func containsEntryType(types []pb.EntryType, t pb.EntryType) bool {
	for _, want := range types {
		if want == t {
			return true
		}
	}
	return false
}

// WaitNodeApplied blocks until nodeID's FSM has applied at least target,
// or timeout fires. Used after Apply to assert "this entry has reached the
// follower" before checking follower-side state.
func (tc *TestCluster) WaitNodeApplied(nodeID string, target uint64, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, n := range tc.nodes {
			if n.LocalID() != nodeID {
				continue
			}
			if n.Raft().AppliedIndex() >= target {
				return nil
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("test cluster: node %q did not reach applied index %d within %s", nodeID, target, timeout)
}

// SeedBlob writes raw bytes into the donor node's nebula store, returning
// the lowercase hex SHA-256 the store keyed it under. Tests use this to
// stage bytes on one node before applying a NEBULA_DEPLOY pointing at the
// hash; the puller on every other node then pulls from the donor.
func (tc *TestCluster) SeedBlob(donorID string, body []byte) (string, error) {
	if tc.nebula == nil {
		return "", errors.New("test cluster: SeedBlob requires EnableNebula=true")
	}
	nb, ok := tc.nebula[donorID]
	if !ok {
		return "", fmt.Errorf("test cluster: no nebula state for node %q", donorID)
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	if err := nb.store.PutBytes(hash, body); err != nil {
		return "", fmt.Errorf("test cluster: seed blob on %q: %w", donorID, err)
	}
	return hash, nil
}

// WaitForBlobReplication blocks until every node's nebula store reports
// Has(hash) == true for every hash, or timeout fires. Returns a structured
// "node X missing blob Y" error on timeout so test failures point straight
// at which edge fell behind.
func (tc *TestCluster) WaitForBlobReplication(hashes []string, timeout time.Duration) error {
	if tc.nebula == nil {
		return errors.New("test cluster: WaitForBlobReplication requires EnableNebula=true")
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if tc.allHaveAll(hashes) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return tc.firstMissingDescriptor(hashes)
}

// allHaveAll reports whether every node holds every hash. Read-only;
// callers may invoke from any goroutine because the underlying store is
// already concurrency-safe.
func (tc *TestCluster) allHaveAll(hashes []string) bool {
	for _, nb := range tc.nebula {
		for _, h := range hashes {
			has, err := nb.store.Has(h)
			if err != nil || !has {
				return false
			}
		}
	}
	return true
}

// firstMissingDescriptor returns the first (nodeID, hash) pair that is
// not yet present. Used as the structured timeout error.
func (tc *TestCluster) firstMissingDescriptor(hashes []string) error {
	for nodeID, nb := range tc.nebula {
		for _, h := range hashes {
			has, _ := nb.store.Has(h)
			if !has {
				return fmt.Errorf("test cluster: node %q missing blob %s after timeout", nodeID, h)
			}
		}
	}
	return nil
}

// setupNebula wires each node with a fresh nebula store, an httptest
// server hosting the dist handler, and a puller registered with the FSM.
// All three resources are torn down via t.Cleanup. Called once from
// NewTestCluster when EnableNebula is true.
func (tc *TestCluster) setupNebula() {
	tc.t.Helper()
	tc.nebula = make(map[string]*testNodeNebula, len(tc.nodes))

	// Pass 1: per-node store + httptest server hosting the dist handler.
	// We need every server URL before we can build the routing transport
	// because the transport routes by host:port across the whole fleet.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, node := range tc.nodes {
		store, err := nebulastore.New(tc.t.TempDir())
		if err != nil {
			tc.t.Fatalf("test cluster: nebulastore.New for %q: %v", node.LocalID(), err)
		}
		mux := http.NewServeMux()
		nebuladist.Register(mux, nebuladist.NewHandler(store, logger))
		srv := httptest.NewServer(mux)
		tc.t.Cleanup(srv.Close)
		tc.nebula[node.LocalID()] = &testNodeNebula{store: store, server: srv}
	}

	// Pass 2: build the routing transport. The puller hard-codes the
	// production "https://<peer>/internal/nebula/blob/<hash>" URL where
	// <peer> is InternalAddrFromRaft of the peer's Raft transport address.
	// Tests substitute httptest plaintext URLs by host:port match.
	routes := make(map[string]string, len(tc.nodes))
	for _, node := range tc.nodes {
		raftAddr := string(node.LocalAddr())
		internalAddr := cluster.InternalAddrFromRaft(raftAddr)
		routes[internalAddr] = tc.nebula[node.LocalID()].server.URL
	}
	tc.routingClient = &http.Client{
		Transport: &nebulaRoutingTransport{routes: routes, inner: http.DefaultTransport},
		Timeout:   10 * time.Second,
	}

	// Pass 3: per-node puller, peer lister filtered to other nodes, FSM
	// callback wired so applying a NEBULA_DEPLOY triggers real pulls.
	for _, node := range tc.nodes {
		nodeID := node.LocalID()
		nb := tc.nebula[nodeID]
		peerLister := nebuladist.PeerListerFunc(func() []string {
			addrs := make([]string, 0, len(tc.nodes)-1)
			for _, peer := range tc.nodes {
				if peer.LocalID() == nodeID {
					continue
				}
				addrs = append(addrs, cluster.InternalAddrFromRaft(string(peer.LocalAddr())))
			}
			return addrs
		})
		puller := nebuladist.New(nb.store, tc.routingClient, peerLister, nebuladist.Options{
			Workers:     2,
			Backoff:     []time.Duration{0, 50 * time.Millisecond},
			PullTimeout: 5 * time.Second,
			Logger:      logger,
		})
		nb.puller = puller

		ctx, cancel := context.WithCancel(context.Background())
		tc.t.Cleanup(cancel)
		puller.Start(ctx)
		tc.t.Cleanup(puller.Shutdown)

		node.FSM().SetNebulaChangeFunc(puller.OnDeploy)
	}
}

// nebulaRoutingTransport rewrites every outgoing request to the matching
// httptest server URL. Built once per TestCluster setupNebula call and
// shared across every node's puller (HTTP clients are concurrency-safe).
type nebulaRoutingTransport struct {
	routes map[string]string
	inner  http.RoundTripper
}

func (n *nebulaRoutingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base, ok := n.routes[req.URL.Host]
	if !ok {
		return nil, fmt.Errorf("test cluster routing: no route for host %q", req.URL.Host)
	}
	target, err := url.Parse(base + req.URL.Path)
	if err != nil {
		return nil, fmt.Errorf("test cluster routing: parse %q: %w", base+req.URL.Path, err)
	}
	clone := req.Clone(req.Context())
	clone.URL = target
	clone.Host = target.Host
	clone.RequestURI = ""
	return n.inner.RoundTrip(clone)
}
