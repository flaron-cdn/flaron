package cluster_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/cluster"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/nebula"
)

// deployActionResult captures the subprocess outcome.
type deployActionResult struct {
	exitCode int
	stdout   string
	stderr   string
}

// deployBearerShim intercepts Authorization: Bearer tokens, validates
// against validToken, and injects admin.AuthInfo into the request context.
// Invalid tokens get a 401. Requests without a Bearer header pass through
// unchanged (the admin handler's own requireAuth will reject them).
func deployBearerShim(validToken string, info admin.AuthInfo, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			next.ServeHTTP(w, r)
			return
		}
		if !strings.HasPrefix(auth, "Bearer ") {
			next.ServeHTTP(w, r)
			return
		}
		token := strings.TrimPrefix(auth, "Bearer ")
		if token != validToken {
			http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		ctx := admin.SetAuthInfo(r.Context(), info)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// runDeployAction executes the TypeScript deploy action as a node subprocess
// and returns the result. The caller provides all env var values.
func runDeployAction(t *testing.T, entryPoint, endpoint, token, site, buildDir, versionTag string) deployActionResult {
	t.Helper()

	ghOutput := filepath.Join(t.TempDir(), "github_output")
	ghSummary := filepath.Join(t.TempDir(), "github_summary")
	if err := os.WriteFile(ghOutput, nil, 0o644); err != nil {
		t.Fatalf("create GITHUB_OUTPUT: %v", err)
	}
	if err := os.WriteFile(ghSummary, nil, 0o644); err != nil {
		t.Fatalf("create GITHUB_STEP_SUMMARY: %v", err)
	}

	cmd := exec.Command("node", entryPoint)
	cmd.Env = append(os.Environ(),
		"INPUT_FLARON-ENDPOINT="+endpoint,
		"INPUT_API-TOKEN="+token,
		"INPUT_SITE="+site,
		"INPUT_BUILD-DIR="+buildDir,
		"INPUT_VERSION-TAG="+versionTag,
		"GITHUB_OUTPUT="+ghOutput,
		"GITHUB_STEP_SUMMARY="+ghSummary,
		"GITHUB_WORKSPACE="+buildDir,
		"NODE_TLS_REJECT_UNAUTHORIZED=0",
	)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("run deploy action: %v", err)
		}
	}

	return deployActionResult{
		exitCode: exitCode,
		stdout:   stdout.String(),
		stderr:   stderr.String(),
	}
}

// deployActionEntryPoint walks up from CWD to find nebula-deploy-action/dist/index.js.
func deployActionEntryPoint(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		candidate := filepath.Join(dir, "nebula-deploy-action", "dist", "index.js")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Skip("skipping: nebula-deploy-action/dist/index.js not found in sibling directory")
		}
		dir = parent
	}
}

// deployFixtureDir walks up from CWD to find the tiny fixture site.
func deployFixtureDir(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		candidate := filepath.Join(dir, "nebula-deploy-action", "__tests__", "fixtures", "sites", "tiny")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Skip("skipping: nebula-deploy-action/__tests__/fixtures/sites/tiny not found in sibling directory")
		}
		dir = parent
	}
}

// seedDomainViaRaft seeds a minimal DomainConfig for siteID through the Raft
// cluster so all nodes have it in their config store.
func seedDomainViaRaft(t *testing.T, tc *TestCluster, siteID string) {
	t.Helper()
	domCfg := &pb.DomainConfig{
		Domain: siteID,
	}
	if err := tc.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_CONFIG_UPDATE,
		Payload: clusterMustMarshal(t, domCfg),
	}, 5*time.Second); err != nil {
		t.Fatalf("seed domain %q via raft: %v", siteID, err)
	}
}

// blobHashes extracts all unique content hashes from a deployment.
func blobHashes(dep *pb.NebulaDeployment) []string {
	seen := make(map[string]struct{}, len(dep.Files))
	var hashes []string
	for _, f := range dep.Files {
		if _, ok := seen[f.ContentHash]; !ok {
			seen[f.ContentHash] = struct{}{}
			hashes = append(hashes, f.ContentHash)
		}
	}
	return hashes
}

// setupDeployServer creates a TLS httptest server wrapping the admin handler
// with the bearer auth shim. Returns the server, the leader node, and the
// valid API token string.
func setupDeployServer(t *testing.T, tc *TestCluster) (*httptest.Server, string) {
	t.Helper()

	leader := tc.Leader()
	store := leader.Store()

	apiToken := "test-deploy-token-e2e"
	keyID := "e2e-deploy-key"

	store.SetAPIKey(&pb.APIKey{
		KeyId:  keyID,
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	authInfo := admin.AuthInfo{
		Username:       "e2e-deployer",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"*"},
		KeyID:          keyID,
	}

	nebulaStore := tc.NebulaStore(leader.LocalID())

	h := admin.NewHandler(store, leader,
		admin.WithNebulaStore(nebulaStore),
		admin.WithNodeID(leader.LocalID()),
		admin.WithLogger(nil),
	)

	shim := deployBearerShim(apiToken, authInfo, h.Routes())

	srv := httptest.NewTLSServer(shim)
	t.Cleanup(srv.Close)

	return srv, apiToken
}

func TestDeployAction_E2E(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping deploy action e2e in short mode")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("skipping: node binary not found on PATH")
	}

	entryPoint := deployActionEntryPoint(t)
	fixtureDir := deployFixtureDir(t)

	tc := NewTestCluster(t, TestClusterOptions{
		NodeCount:    3,
		EnableNebula: true,
	})

	const testSite = "e2e-deploy.example.com"
	seedDomainViaRaft(t, tc, testSite)

	srv, apiToken := setupDeployServer(t, tc)

	t.Run("happy_path", func(t *testing.T) {
		result := runDeployAction(t, entryPoint, srv.URL, apiToken, testSite, fixtureDir, "")
		if result.exitCode != 0 {
			t.Fatalf("expected exit 0, got %d\nstdout: %s\nstderr: %s",
				result.exitCode, result.stdout, result.stderr)
		}

		leader := tc.Leader()
		dep, ok := leader.Store().GetNebulaDeployment(testSite)
		if !ok {
			t.Fatal("deployment not found in leader store after deploy")
		}
		if dep.ManifestHash == "" {
			t.Fatal("deployment manifest hash is empty")
		}
		if int(dep.FileCount) != 10 {
			t.Fatalf("expected 10 files in deployment, got %d", dep.FileCount)
		}
		if dep.DeployedBy != "e2e-deployer" {
			t.Errorf("deployed_by = %q, want %q", dep.DeployedBy, "e2e-deployer")
		}

		hashes := blobHashes(dep)
		if err := tc.WaitForBlobReplication(hashes, 30*time.Second); err != nil {
			t.Fatalf("blob replication: %v", err)
		}

		// Pick a follower and verify content serving.
		var follower *testFollowerNode
		for _, n := range tc.Nodes() {
			if !n.IsLeader() {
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

		leaderIdx := leader.Raft().LastIndex()
		if err := tc.WaitNodeApplied(follower.id, leaderIdx, 10*time.Second); err != nil {
			t.Fatalf("follower apply: %v", err)
		}

		mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
			Config: follower.node.Store(),
			Blobs:  follower.store,
			Puller: follower.nodePuller(tc),
		})

		rec := e2eServeNebula(t, mw, testSite, "/index.html")
		if rec.Code != http.StatusOK {
			t.Fatalf("serve /index.html from follower: expected 200, got %d: %s",
				rec.Code, rec.Body.String())
		}
		if !bytes.Contains(rec.Body.Bytes(), []byte("html")) {
			t.Fatalf("unexpected body from /index.html: %q", rec.Body.String())
		}
	})

	t.Run("idempotent_rerun", func(t *testing.T) {
		leader := tc.Leader()
		depBefore, ok := leader.Store().GetNebulaDeployment(testSite)
		if !ok {
			t.Fatal("no deployment exists before idempotent test -- happy_path must run first")
		}
		hashBefore := depBefore.ManifestHash

		result := runDeployAction(t, entryPoint, srv.URL, apiToken, testSite, fixtureDir, "")

		// Action throws UploadError (exit 30) when promoted=false.
		if result.exitCode != 30 {
			t.Fatalf("expected exit 30 (idempotent, promoted=false), got %d\nstdout: %s\nstderr: %s",
				result.exitCode, result.stdout, result.stderr)
		}

		depAfter, ok := leader.Store().GetNebulaDeployment(testSite)
		if !ok {
			t.Fatal("deployment disappeared after idempotent rerun")
		}
		if depAfter.ManifestHash != hashBefore {
			t.Errorf("manifest hash changed: %q -> %q", hashBefore, depAfter.ManifestHash)
		}
	})

	t.Run("auth_failure", func(t *testing.T) {
		result := runDeployAction(t, entryPoint, srv.URL, "wrong-token", testSite, fixtureDir, "")

		if result.exitCode != 40 {
			t.Fatalf("expected exit 40 (ServerError/auth failure), got %d\nstdout: %s\nstderr: %s",
				result.exitCode, result.stdout, result.stderr)
		}
	})

	t.Run("version_tag", func(t *testing.T) {
		// Deploy to a different site so we get a fresh promoted=true.
		const tagSite = "e2e-vtag.example.com"
		seedDomainViaRaft(t, tc, tagSite)

		result := runDeployAction(t, entryPoint, srv.URL, apiToken, tagSite, fixtureDir, "test-v1")
		if result.exitCode != 0 {
			t.Fatalf("expected exit 0, got %d\nstdout: %s\nstderr: %s",
				result.exitCode, result.stdout, result.stderr)
		}

		leader := tc.Leader()
		dep, ok := leader.Store().GetNebulaDeployment(tagSite)
		if !ok {
			t.Fatal("deployment not found for version tag site")
		}
		if dep.VersionTag != "test-v1" {
			t.Errorf("version_tag = %q, want %q", dep.VersionTag, "test-v1")
		}
	})
}

// Compile-time check: cluster.Node satisfies admin.RaftProposer.
var _ admin.RaftProposer = (*cluster.Node)(nil)
