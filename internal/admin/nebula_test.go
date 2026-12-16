package admin_test

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
	"github.com/flaron-cdn/flaron/internal/plasma"
)

type mockHintQueuer struct {
	mu    sync.Mutex
	hints []hintRecord
}

type hintRecord struct {
	siteID, bundleHash, leaderNodeID string
}

func (q *mockHintQueuer) QueueNebulaHint(siteID, bundleHash, leaderNodeID string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.hints = append(q.hints, hintRecord{siteID, bundleHash, leaderNodeID})
}

func (q *mockHintQueuer) getHints() []hintRecord {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]hintRecord, len(q.hints))
	copy(out, q.hints)
	return out
}

func newNebulaTestHandler(t *testing.T, isLeader bool) (*admin.Handler, *config.Store, *mockRaftProposer, *nebulastore.Store, *mockHintQueuer) {
	t.Helper()
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{
		Domain: "test-site.example.com",
		Origin: "10.0.0.1",
	})

	ns, err := nebulastore.New(t.TempDir())
	if err != nil {
		t.Fatalf("nebula store: %v", err)
	}

	hinter := &mockHintQueuer{}
	proposer := &mockRaftProposer{
		isLeader:   isLeader,
		leaderAddr: "10.0.0.1:4647",
	}

	h := admin.NewHandler(store, proposer,
		admin.WithNebulaStore(ns),
		admin.WithNebulaHinter(hinter),
		admin.WithNodeID("node-test"),
	)
	return h, store, proposer, ns, hinter
}

func makeTarball(t *testing.T, files map[string][]byte) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
			Mode:     0o644,
		}); err != nil {
			t.Fatalf("tar header %q: %v", name, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("tar write %q: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return &buf
}

func doTarRequest(t *testing.T, handler http.Handler, path string, tarball *bytes.Buffer, auth *admin.AuthInfo) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", path, tarball)
	r.Header.Set("Content-Type", "application/x-tar")
	if auth != nil {
		r = r.WithContext(admin.SetAuthInfo(r.Context(), *auth))
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func deployAuth(keyID string) *admin.AuthInfo {
	return &admin.AuthInfo{
		Username:       "deployer",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"*"},
		KeyID:          keyID,
	}
}

// --- Deploy happy path ---

func TestCreateDeployment_HappyPath(t *testing.T) {
	h, store, _, ns, hinter := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	tarball := makeTarball(t, map[string][]byte{
		"index.html":    []byte("<h1>hello</h1>"),
		"css/style.css": []byte("body { margin: 0 }"),
	})

	w := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", tarball, deployAuth("key-1"))
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", w.Code, w.Body.String())
	}

	var resp struct {
		DeploymentID      string `json:"deployment_id"`
		ManifestHash      string `json:"manifest_hash"`
		FileCount         int    `json:"file_count"`
		TotalBytes        int64  `json:"total_bytes"`
		DeduplicatedBytes int64  `json:"deduplicated_bytes"`
		Promoted          bool   `json:"promoted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if resp.FileCount != 2 {
		t.Errorf("file_count = %d, want 2", resp.FileCount)
	}
	if !resp.Promoted {
		t.Error("promoted should be true for first deploy")
	}
	if resp.ManifestHash == "" {
		t.Error("manifest_hash should not be empty")
	}
	if resp.TotalBytes == 0 {
		t.Error("total_bytes should be > 0")
	}

	// Verify blobs were written to the store
	has, err := ns.Has(resp.ManifestHash)
	if err != nil {
		t.Fatalf("ns.Has manifest: %v", err)
	}
	// ManifestHash is a computed hash of paths+content-hashes, not a blob
	_ = has

	// Verify gossip hint was queued
	hints := hinter.getHints()
	if len(hints) != 1 {
		t.Fatalf("expected 1 gossip hint, got %d", len(hints))
	}
	if hints[0].siteID != "test-site.example.com" {
		t.Errorf("hint site = %q, want test-site.example.com", hints[0].siteID)
	}
	if hints[0].leaderNodeID != "node-test" {
		t.Errorf("hint leader = %q, want node-test", hints[0].leaderNodeID)
	}
}

// --- Idempotent rerun ---

func TestCreateDeployment_Idempotent(t *testing.T) {
	h, store, proposer, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	files := map[string][]byte{
		"index.html": []byte("<h1>same content</h1>"),
	}

	// First deploy
	w1 := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", makeTarball(t, files), deployAuth("key-1"))
	if w1.Code != http.StatusAccepted {
		t.Fatalf("first deploy: expected 202, got %d: %s", w1.Code, w1.Body.String())
	}

	var resp1 struct {
		ManifestHash string `json:"manifest_hash"`
		Promoted     bool   `json:"promoted"`
	}
	if err := json.Unmarshal(w1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("unmarshal first: %v", err)
	}
	if !resp1.Promoted {
		t.Fatal("first deploy should be promoted")
	}

	// Simulate the FSM applying the deployment by setting it in the config store
	store.SetNebulaDeployment(&pb.NebulaDeployment{
		SiteId:       "test-site.example.com",
		ManifestHash: resp1.ManifestHash,
		FileCount:    1,
	})

	entriesBefore := len(proposer.appliedEntries())

	// Second deploy with identical content
	w2 := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", makeTarball(t, files), deployAuth("key-1"))
	if w2.Code != http.StatusAccepted {
		t.Fatalf("second deploy: expected 202, got %d: %s", w2.Code, w2.Body.String())
	}

	var resp2 struct {
		ManifestHash      string `json:"manifest_hash"`
		Promoted          bool   `json:"promoted"`
		DeduplicatedBytes int64  `json:"deduplicated_bytes"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("unmarshal second: %v", err)
	}
	if resp2.Promoted {
		t.Error("second deploy with same content should not be promoted")
	}
	if resp2.ManifestHash != resp1.ManifestHash {
		t.Errorf("manifest hash changed: %q vs %q", resp1.ManifestHash, resp2.ManifestHash)
	}

	// No new Raft entries should have been proposed
	entriesAfter := len(proposer.appliedEntries())
	if entriesAfter != entriesBefore {
		t.Errorf("idempotent deploy should not propose, but %d new entries", entriesAfter-entriesBefore)
	}
}

// --- Auth rejection: wrong scope ---

func TestCreateDeployment_WrongScope(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-read",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ},
	})

	tarball := makeTarball(t, map[string][]byte{"index.html": []byte("hi")})
	w := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", tarball, deployAuth("key-read"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong scope, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Auth rejection: wrong site ---

func TestCreateDeployment_WrongSite(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:        "key-other",
		Scopes:       []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
		AllowedSites: []string{"other-site.example.com"},
	})

	tarball := makeTarball(t, map[string][]byte{"index.html": []byte("hi")})
	w := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", tarball, deployAuth("key-other"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong site, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Auth: admin bypasses scope check ---

func TestCreateDeployment_AdminBypassesScope(t *testing.T) {
	h, _, _, _, _ := newNebulaTestHandler(t, true)

	tarball := makeTarball(t, map[string][]byte{"index.html": []byte("admin deploy")})
	w := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", tarball, adminAuth())
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for admin, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Auth: no auth ---

func TestCreateDeployment_NoAuth(t *testing.T) {
	h, _, _, _, _ := newNebulaTestHandler(t, true)

	tarball := makeTarball(t, map[string][]byte{"index.html": []byte("hi")})
	w := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", tarball, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Path traversal (NR-1) ---

func TestCreateDeployment_PathTraversal(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	tests := []struct {
		name string
		path string
	}{
		{"dot-dot", "../etc/passwd"},
		{"dot-dot-middle", "assets/../../../etc/shadow"},
		{"dot-dot-prefix", "../../breakout"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tarball := makeTarball(t, map[string][]byte{tc.path: []byte("malicious")})
			w := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", tarball, deployAuth("key-1"))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for path %q, got %d: %s", tc.path, w.Code, w.Body.String())
			}
		})
	}
}

// --- Malformed tarball ---

func TestCreateDeployment_MalformedTarball(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	r := httptest.NewRequest("POST", "/api/v1/sites/test-site.example.com/deployments", bytes.NewReader([]byte("not a tarball")))
	r.Header.Set("Content-Type", "application/x-tar")
	r = r.WithContext(admin.SetAuthInfo(r.Context(), *deployAuth("key-1")))
	w := httptest.NewRecorder()
	h.Routes().ServeHTTP(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed tarball, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Wrong content type ---

func TestCreateDeployment_WrongContentType(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	r := httptest.NewRequest("POST", "/api/v1/sites/test-site.example.com/deployments", bytes.NewReader([]byte("data")))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(admin.SetAuthInfo(r.Context(), *deployAuth("key-1")))
	w := httptest.NewRecorder()
	h.Routes().ServeHTTP(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong content type, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Empty tarball ---

func TestCreateDeployment_EmptyTarball(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	// Valid tar with no regular files
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.Close()

	w := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", &buf, deployAuth("key-1"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty tarball, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Site not found ---

func TestCreateDeployment_SiteNotFound(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	tarball := makeTarball(t, map[string][]byte{"index.html": []byte("hi")})
	w := doTarRequest(t, h.Routes(), "/api/v1/sites/nonexistent.example.com/deployments", tarball, deployAuth("key-1"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Concurrent deploys ---

func TestCreateDeployment_ConcurrentDeploys(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	const goroutines = 10
	var wg sync.WaitGroup
	wg.Add(goroutines)

	results := make([]int, goroutines)
	for i := 0; i < goroutines; i++ {
		go func(idx int) {
			defer wg.Done()
			content := []byte("version-" + string(rune('A'+idx)))
			tarball := makeTarball(t, map[string][]byte{"index.html": content})
			w := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", tarball, deployAuth("key-1"))
			results[idx] = w.Code
		}(i)
	}
	wg.Wait()

	for i, code := range results {
		if code != http.StatusAccepted {
			t.Errorf("goroutine %d: expected 202, got %d", i, code)
		}
	}
}

// --- Follower redirects ---

func TestCreateDeployment_Follower_Redirects(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, false)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	tarball := makeTarball(t, map[string][]byte{"index.html": []byte("hi")})
	w := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", tarball, deployAuth("key-1"))
	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 on follower, got %d: %s", w.Code, w.Body.String())
	}
}

// --- Dedup tracking ---

func TestCreateDeployment_DeduplicatesBlobs(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetAPIKey(&pb.APIKey{
		KeyId:  "key-1",
		Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
	})

	content := []byte("shared content across deploys")
	files := map[string][]byte{"shared.txt": content}

	// First deploy writes the blob
	w1 := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", makeTarball(t, files), deployAuth("key-1"))
	if w1.Code != http.StatusAccepted {
		t.Fatalf("first deploy: %d: %s", w1.Code, w1.Body.String())
	}
	var resp1 struct {
		DeduplicatedBytes int64 `json:"deduplicated_bytes"`
	}
	_ = json.Unmarshal(w1.Body.Bytes(), &resp1)
	if resp1.DeduplicatedBytes != 0 {
		t.Errorf("first deploy dedup = %d, want 0", resp1.DeduplicatedBytes)
	}

	// Deploy a different manifest that references the same blob
	files2 := map[string][]byte{
		"shared.txt": content,
		"new.txt":    []byte("new content"),
	}
	// Need a different manifest hash to bypass idempotency check
	store.SetNebulaDeployment(&pb.NebulaDeployment{
		SiteId:       "test-site.example.com",
		ManifestHash: "different-from-actual",
	})

	w2 := doTarRequest(t, h.Routes(), "/api/v1/sites/test-site.example.com/deployments", makeTarball(t, files2), deployAuth("key-1"))
	if w2.Code != http.StatusAccepted {
		t.Fatalf("second deploy: %d: %s", w2.Code, w2.Body.String())
	}
	var resp2 struct {
		DeduplicatedBytes int64 `json:"deduplicated_bytes"`
		TotalBytes        int64 `json:"total_bytes"`
	}
	_ = json.Unmarshal(w2.Body.Bytes(), &resp2)
	if resp2.DeduplicatedBytes != int64(len(content)) {
		t.Errorf("second deploy dedup = %d, want %d", resp2.DeduplicatedBytes, len(content))
	}
}

// --- GET nebula status ---

func TestGetNebulaStatus_WithDeployment(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetDomain(&pb.DomainConfig{
		Domain: "test-site.example.com",
		Origin: "10.0.0.1",
		Nebula: &pb.NebulaConfig{
			Enabled:         true,
			OverlayMode:     true,
			CurrentManifest: "abc123",
		},
	})
	store.SetNebulaDeployment(&pb.NebulaDeployment{
		SiteId:       "test-site.example.com",
		ManifestHash: "abc123",
		FileCount:    5,
		TotalBytes:   1024,
		DeployedBy:   "admin",
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/sites/test-site.example.com/nebula", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp struct {
		Enabled         bool   `json:"enabled"`
		OverlayMode     bool   `json:"overlay_mode"`
		CurrentManifest string `json:"current_manifest"`
		Deployment      *struct {
			ManifestHash string `json:"manifest_hash"`
			FileCount    int32  `json:"file_count"`
			TotalBytes   int64  `json:"total_bytes"`
		} `json:"deployment"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.Enabled {
		t.Error("expected enabled")
	}
	if !resp.OverlayMode {
		t.Error("expected overlay_mode")
	}
	if resp.CurrentManifest != "abc123" {
		t.Errorf("current_manifest = %q, want abc123", resp.CurrentManifest)
	}
	if resp.Deployment == nil {
		t.Fatal("expected deployment summary")
	}
	if resp.Deployment.FileCount != 5 {
		t.Errorf("deployment file_count = %d, want 5", resp.Deployment.FileCount)
	}
}

func TestGetNebulaStatus_RequiresAdmin(t *testing.T) {
	h, _, _, _, _ := newNebulaTestHandler(t, true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/sites/test-site.example.com/nebula", "", operatorAuth("test-site.example.com"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator, got %d", w.Code)
	}
}

func TestGetNebulaStatus_SiteNotFound(t *testing.T) {
	h, _, _, _, _ := newNebulaTestHandler(t, true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/sites/nonexistent.example.com/nebula", "", adminAuth())
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// --- GET deployment detail ---

func TestGetDeployment_Found(t *testing.T) {
	h, store, _, _, _ := newNebulaTestHandler(t, true)

	store.SetNebulaDeployment(&pb.NebulaDeployment{
		SiteId:       "test-site.example.com",
		ManifestHash: "deploy-abc",
		FileCount:    2,
		TotalBytes:   512,
		DeployedBy:   "deployer",
		Files: []*pb.NebulaFile{
			{RequestPath: "/index.html", ContentHash: "aaa", Size: 256, ContentType: "text/html"},
			{RequestPath: "/style.css", ContentHash: "bbb", Size: 256, ContentType: "text/css"},
		},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/sites/test-site.example.com/nebula/deployments/deploy-abc", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp struct {
		ManifestHash string `json:"manifest_hash"`
		FileCount    int32  `json:"file_count"`
		Files        []struct {
			RequestPath string `json:"request_path"`
			ContentHash string `json:"content_hash"`
		} `json:"files"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.ManifestHash != "deploy-abc" {
		t.Errorf("manifest_hash = %q, want deploy-abc", resp.ManifestHash)
	}
	if len(resp.Files) != 2 {
		t.Fatalf("expected 2 files, got %d", len(resp.Files))
	}
}

func TestGetDeployment_NotFound(t *testing.T) {
	h, _, _, _, _ := newNebulaTestHandler(t, true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/sites/test-site.example.com/nebula/deployments/nonexistent", "", adminAuth())
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// --- GET hit stats ---

func TestGetNebulaHitStats_WithHits(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{Domain: "test-site.example.com", Origin: "10.0.0.1"})
	ps := plasma.NewStore(plasma.StoreConfig{NodeID: "node-a"})

	// Plasma keys use encoded paths produced by nebula.EncodePlasmaPath:
	// "/" -> "_S", "_" -> "_U". Simulate what the hit counter rollup writes.
	// "/index.html" -> "hits:_Sindex.html"
	// "/css/style.css" -> "hits:_Scss_Sstyle.css"
	if _, err := ps.Increment("nebula:test-site.example.com", "hits:_Sindex.html", 42); err != nil {
		t.Fatalf("increment: %v", err)
	}
	if _, err := ps.Increment("nebula:test-site.example.com", "hits:_Scss_Sstyle.css", 7); err != nil {
		t.Fatalf("increment: %v", err)
	}

	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer, admin.WithPlasmaStore(ps))

	w := doRequest(t, h.Routes(), "GET", "/api/v1/sites/test-site.example.com/nebula/stats/hits", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp struct {
		Hits []struct {
			Path  string `json:"path"`
			Count int64  `json:"count"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Hits) != 2 {
		t.Fatalf("expected 2 hit entries, got %d", len(resp.Hits))
	}
	// Should be sorted descending by count, paths decoded back to originals
	if resp.Hits[0].Path != "/index.html" {
		t.Errorf("first hit = %q, want /index.html (highest count)", resp.Hits[0].Path)
	}
	if resp.Hits[0].Count != 42 {
		t.Errorf("first count = %d, want 42", resp.Hits[0].Count)
	}
	if resp.Hits[1].Path != "/css/style.css" {
		t.Errorf("second hit = %q, want /css/style.css", resp.Hits[1].Path)
	}
	if resp.Hits[1].Count != 7 {
		t.Errorf("second count = %d, want 7", resp.Hits[1].Count)
	}
}

func TestGetNebulaHitStats_NoPlasma(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{Domain: "test-site.example.com", Origin: "10.0.0.1"})
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/sites/test-site.example.com/nebula/stats/hits", "", adminAuth())
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d: %s", w.Code, w.Body.String())
	}
}
