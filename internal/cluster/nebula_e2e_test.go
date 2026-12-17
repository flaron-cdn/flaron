// N7: End-to-end multi-node cluster test exercising the full Nebula lifecycle.
// Deploy, distribute, serve, supersede, retention, error pages, hit counter,
// idempotency. Uses the TestCluster harness from G5. This is the final Nebula
// engineering task.

package cluster_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/cluster"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/nebula"
	nebuladist "github.com/flaron-cdn/flaron/internal/nebula/dist"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/flaron-cdn/flaron/internal/routectx"
	"google.golang.org/protobuf/proto"
)

const testDomain = "nebula-e2e.test"

type e2eHitRecorder struct {
	hits []e2eHit
}

type e2eHit struct {
	siteID string
	path   string
}

func (r *e2eHitRecorder) Record(siteID, path string) {
	r.hits = append(r.hits, e2eHit{siteID: siteID, path: path})
}

func e2eBlobHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func TestNebulaE2E_FullLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	tc := NewTestCluster(t, TestClusterOptions{NodeCount: 3, EnableNebula: true})
	leader := tc.Leader()

	// Pick a follower to serve requests from.
	var follower *testFollowerNode
	for _, n := range tc.Nodes() {
		if n.LocalID() != leader.LocalID() {
			follower = &testFollowerNode{
				id:    n.LocalID(),
				node:  n,
				store: tc.NebulaStore(n.LocalID()),
			}
			break
		}
	}
	if follower == nil {
		t.Fatal("no follower found")
	}

	// ---------------------------------------------------------------
	// Phase 1: Seed domain config via Raft with Nebula enabled.
	// ---------------------------------------------------------------
	errorPageBody := []byte("<html>custom 404</html>")
	errorPageHash := e2eBlobHash(errorPageBody)

	// Seed error page blob on leader (so it replicates as part of v2) and follower.
	if _, err := tc.SeedBlob(leader.LocalID(), errorPageBody); err != nil {
		t.Fatalf("seed error page blob on leader: %v", err)
	}
	if err := follower.store.PutBytes(errorPageHash, errorPageBody); err != nil {
		t.Fatalf("seed error page blob: %v", err)
	}

	domainCfg := &pb.DomainConfig{
		Domain: testDomain,
		Nebula: &pb.NebulaConfig{
			Enabled: true,
			ErrorPages: map[int32]string{
				404: errorPageHash,
			},
		},
	}
	if err := tc.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_CONFIG_UPDATE,
		Payload: clusterMustMarshal(t, domainCfg),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply domain config: %v", err)
	}

	// ---------------------------------------------------------------
	// Phase 2: Seed v1 blobs on leader, deploy via Raft.
	// ---------------------------------------------------------------
	v1Index := []byte("<html>v1 index</html>")
	v1Style := []byte("body { color: red; }")

	v1IndexHash, err := tc.SeedBlob(leader.LocalID(), v1Index)
	if err != nil {
		t.Fatalf("seed v1 index: %v", err)
	}
	v1StyleHash, err := tc.SeedBlob(leader.LocalID(), v1Style)
	if err != nil {
		t.Fatalf("seed v1 style: %v", err)
	}

	v1Manifest := e2eBlobHash([]byte("v1-manifest"))
	v1Deployment := &pb.NebulaDeployment{
		SiteId:       testDomain,
		ManifestHash: v1Manifest,
		Files: []*pb.NebulaFile{
			{RequestPath: "/index.html", ContentHash: v1IndexHash, ContentType: "text/html", Size: int64(len(v1Index))},
			{RequestPath: "/style.css", ContentHash: v1StyleHash, ContentType: "text/css", Size: int64(len(v1Style))},
		},
	}

	cpBeforeDeploys := tc.CheckpointFSM()

	if err := tc.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_NEBULA_DEPLOY,
		Payload: clusterMustMarshal(t, v1Deployment),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply v1 deploy: %v", err)
	}

	if err := tc.WaitForBlobReplication([]string{v1IndexHash, v1StyleHash}, 10*time.Second); err != nil {
		t.Fatalf("v1 replication: %v", err)
	}

	// Wait for follower to apply the entry so its config.Store is up to date.
	leaderIdx := leader.Raft().LastIndex()
	if err := tc.WaitNodeApplied(follower.id, leaderIdx, 5*time.Second); err != nil {
		t.Fatalf("follower apply v1: %v", err)
	}

	// ---------------------------------------------------------------
	// Phase 3: Serve v1 request from follower, verify content + hits.
	// ---------------------------------------------------------------
	hits := &e2eHitRecorder{}
	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: follower.node.Store(),
		Blobs:  follower.store,
		Puller: follower.nodePuller(tc),
		Hits:   hits,
	})

	rec := e2eServeNebula(t, mw, testDomain, "/index.html")
	if rec.Code != http.StatusOK {
		t.Fatalf("v1 index: expected 200, got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), v1Index) {
		t.Fatalf("v1 index body mismatch: got %q", rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "text/html" {
		t.Fatalf("v1 content-type: got %q", rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("v1 cache-control: got %q", rec.Header().Get("Cache-Control"))
	}

	if len(hits.hits) != 1 {
		t.Fatalf("expected 1 hit after v1 serve, got %d", len(hits.hits))
	}
	if hits.hits[0].siteID != testDomain || hits.hits[0].path != "/index.html" {
		t.Fatalf("unexpected hit record: %+v", hits.hits[0])
	}

	// Serve CSS too.
	rec = e2eServeNebula(t, mw, testDomain, "/style.css")
	if rec.Code != http.StatusOK {
		t.Fatalf("v1 style: expected 200, got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), v1Style) {
		t.Fatalf("v1 style body mismatch: got %q", rec.Body.String())
	}

	// ---------------------------------------------------------------
	// Phase 4: Deploy v2 that supersedes v1. index.html changes,
	// style.css removed, app.js added.
	// ---------------------------------------------------------------
	cpBeforeV2 := tc.CheckpointFSM()

	v2Index := []byte("<html>v2 index</html>")
	v2App := []byte("console.log('v2')")

	v2IndexHash, err := tc.SeedBlob(leader.LocalID(), v2Index)
	if err != nil {
		t.Fatalf("seed v2 index: %v", err)
	}
	v2AppHash, err := tc.SeedBlob(leader.LocalID(), v2App)
	if err != nil {
		t.Fatalf("seed v2 app: %v", err)
	}

	v2Manifest := e2eBlobHash([]byte("v2-manifest"))
	v2Deployment := &pb.NebulaDeployment{
		SiteId:       testDomain,
		ManifestHash: v2Manifest,
		Files: []*pb.NebulaFile{
			{RequestPath: "/index.html", ContentHash: v2IndexHash, ContentType: "text/html", Size: int64(len(v2Index))},
			{RequestPath: "/app.js", ContentHash: v2AppHash, ContentType: "application/javascript", Size: int64(len(v2App))},
			{RequestPath: "/404.html", ContentHash: errorPageHash, ContentType: "text/html", Size: int64(len(errorPageBody))},
		},
	}

	if err := tc.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_NEBULA_DEPLOY,
		Payload: clusterMustMarshal(t, v2Deployment),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply v2 deploy: %v", err)
	}

	if err := tc.WaitForBlobReplication([]string{v2IndexHash, v2AppHash}, 10*time.Second); err != nil {
		t.Fatalf("v2 replication: %v", err)
	}

	leaderIdx = leader.Raft().LastIndex()
	if err := tc.WaitNodeApplied(follower.id, leaderIdx, 5*time.Second); err != nil {
		t.Fatalf("follower apply v2: %v", err)
	}

	// ---------------------------------------------------------------
	// Phase 5: Verify v2 is live on all edges, old v1 blobs retained.
	// ---------------------------------------------------------------
	rec = e2eServeNebula(t, mw, testDomain, "/index.html")
	if rec.Code != http.StatusOK {
		t.Fatalf("v2 index: expected 200, got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), v2Index) {
		t.Fatalf("v2 index body: expected %q, got %q", v2Index, rec.Body.String())
	}

	rec = e2eServeNebula(t, mw, testDomain, "/app.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("v2 app.js: expected 200, got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), v2App) {
		t.Fatalf("v2 app.js body mismatch")
	}

	// style.css was removed in v2, should 404 now.
	rec = e2eServeNebula(t, mw, testDomain, "/style.css")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("v2 removed style.css: expected 404, got %d", rec.Code)
	}

	// Old v1 blobs must still be present in the store (7-day retention).
	for _, n := range tc.Nodes() {
		store := tc.NebulaStore(n.LocalID())
		for _, hash := range []string{v1IndexHash, v1StyleHash} {
			has, err := store.Has(hash)
			if err != nil {
				t.Fatalf("node %s Has(%s): %v", n.LocalID(), hash[:8], err)
			}
			if !has {
				t.Fatalf("node %s missing retained v1 blob %s", n.LocalID(), hash[:8])
			}
		}
	}

	// Check retention state: v1 style.css should be DEPRECATED (removed
	// in v2), v1 index hash should also be DEPRECATED if its hash differs
	// from v2.
	retention, ok := follower.node.Store().GetNebulaSiteRetention(testDomain)
	if !ok {
		t.Fatal("no retention record for site")
	}
	if entry, exists := retention.Entries[v1StyleHash]; !exists {
		t.Fatal("v1 style hash missing from retention entries")
	} else if entry.State != pb.RetentionState_DEPRECATED {
		t.Fatalf("v1 style retention state: got %v, want DEPRECATED", entry.State)
	}

	// ---------------------------------------------------------------
	// Phase 6: Raft entry counting with CheckpointFSM.
	// ---------------------------------------------------------------

	// Since cpBeforeDeploys: exactly 2 NEBULA_DEPLOY entries (v1 + v2).
	allDeploys := tc.EntriesAppliedSince(cpBeforeDeploys, pb.EntryType_NEBULA_DEPLOY)
	if len(allDeploys) != 2 {
		t.Fatalf("expected 2 NEBULA_DEPLOY entries total, got %d", len(allDeploys))
	}
	if allDeploys[0].Index >= allDeploys[1].Index {
		t.Error("deploy entry indices not monotonic")
	}

	// Since cpBeforeV2: exactly 1 NEBULA_DEPLOY entry (v2 only).
	v2Deploys := tc.EntriesAppliedSince(cpBeforeV2, pb.EntryType_NEBULA_DEPLOY)
	if len(v2Deploys) != 1 {
		t.Fatalf("expected 1 NEBULA_DEPLOY since v2 checkpoint, got %d", len(v2Deploys))
	}

	// Verify the v2 entry payload.
	var deployedV2 pb.NebulaDeployment
	if err := proto.Unmarshal(v2Deploys[0].Payload, &deployedV2); err != nil {
		t.Fatalf("unmarshal v2 deploy payload: %v", err)
	}
	if deployedV2.ManifestHash != v2Manifest {
		t.Fatalf("v2 manifest hash: got %s, want %s", deployedV2.ManifestHash, v2Manifest)
	}

	// ---------------------------------------------------------------
	// Phase 7: Error page substitution.
	// ---------------------------------------------------------------
	rec = e2eServeWithErrorPage(t, mw, testDomain)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("error page: expected 404, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "custom 404") {
		t.Fatalf("error page body: expected custom 404, got %q", rec.Body.String())
	}

	// ---------------------------------------------------------------
	// Phase 8: Idempotent rerun -- applying the same v2 deploy again
	// should not create a third distinct NEBULA_DEPLOY in the log.
	// It WILL create a third Raft entry (Raft doesn't deduplicate), but
	// the FSM should produce the same end state.
	// ---------------------------------------------------------------
	cpBeforeIdempotent := tc.CheckpointFSM()

	if err := tc.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_NEBULA_DEPLOY,
		Payload: clusterMustMarshal(t, v2Deployment),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply idempotent v2 deploy: %v", err)
	}

	leaderIdx = leader.Raft().LastIndex()
	if err := tc.WaitNodeApplied(follower.id, leaderIdx, 5*time.Second); err != nil {
		t.Fatalf("follower apply idempotent: %v", err)
	}

	// A Raft entry was created (idempotent at application level, not log level).
	idempotentEntries := tc.EntriesAppliedSince(cpBeforeIdempotent, pb.EntryType_NEBULA_DEPLOY)
	if len(idempotentEntries) != 1 {
		t.Fatalf("expected 1 idempotent deploy entry, got %d", len(idempotentEntries))
	}

	// End state must be identical: same deployment, same files.
	dep, ok := follower.node.Store().GetNebulaDeployment(testDomain)
	if !ok {
		t.Fatal("deployment missing after idempotent rerun")
	}
	if dep.ManifestHash != v2Manifest {
		t.Fatalf("idempotent rerun changed manifest: got %s, want %s", dep.ManifestHash, v2Manifest)
	}
	if len(dep.Files) != len(v2Deployment.Files) {
		t.Fatalf("idempotent rerun changed file count: got %d, want %d", len(dep.Files), len(v2Deployment.Files))
	}

	// Serving should still work.
	rec = e2eServeNebula(t, mw, testDomain, "/index.html")
	if rec.Code != http.StatusOK {
		t.Fatalf("post-idempotent serve: expected 200, got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), v2Index) {
		t.Fatalf("post-idempotent body mismatch")
	}

	// v1 blobs still retained.
	has, err := follower.store.Has(v1StyleHash)
	if err != nil {
		t.Fatalf("Has v1 style after idempotent: %v", err)
	}
	if !has {
		t.Fatal("v1 style blob lost after idempotent rerun")
	}
}

// testFollowerNode bundles the follower state the test needs.
type testFollowerNode struct {
	id    string
	node  *cluster.Node
	store *nebulastore.Store
}

// nodePuller returns the nebula puller wired to this follower in the TestCluster.
func (f *testFollowerNode) nodePuller(tc *TestCluster) *nebuladist.Puller {
	return tc.nebula[f.id].puller
}

// e2eServeNebula sends a GET through the Nebula middleware for the given
// domain and nebulaPath, returning the recorded response. Sets up the
// pipeline wrapper and route directive.
func e2eServeNebula(t *testing.T, mw *nebula.Middleware, domain, nebulaPath string) *httptest.ResponseRecorder {
	t.Helper()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "should not reach origin", http.StatusBadGateway)
	})

	inner := mw.Wrap(next)
	p := pipeline.New(nil)
	handler := p.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := routectx.WithDirective(r.Context(), &routectx.Directive{
			NebulaPath: nebulaPath,
		})
		inner.ServeHTTP(w, r.WithContext(ctx))
	}))

	req := httptest.NewRequest("GET", "http://"+domain+nebulaPath, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// e2eServeWithErrorPage sends a request that falls through to a 404 next
// handler, exercising the error page hook.
func e2eServeWithErrorPage(t *testing.T, mw *nebula.Middleware, domain string) *httptest.ResponseRecorder {
	t.Helper()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("default not found"))
	})

	p := pipeline.New(nil)
	handler := p.Handler(mw.Wrap(next))

	req := httptest.NewRequest("GET", "http://"+domain+"/nonexistent", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}
