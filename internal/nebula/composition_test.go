// Parent-level integration smoke test for the nebula plane. The child
// packages each have their own deep test suites; this file exists to catch
// breakage at the seam between them — the exact composition cmd/flaron/main.go
// performs in setupNebulaDist. If the constructor signatures, types, or
// runtime contracts of internal/nebula/store and internal/nebula/dist drift
// out of agreement, the build or this test fails before main.go does.
//
// Black-box: package nebula_test imports both children and exercises only
// their exported API. No private knowledge of either subpackage leaks here.
package nebula_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/nebula/dist"
	"github.com/flaron-cdn/flaron/internal/nebula/store"
)

// hashOf returns the lowercase hex SHA-256 of body — the canonical content
// hash format the store insists on.
func hashOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// newStore builds a fresh store rooted under t.TempDir. The directory and
// every blob written into it are cleaned up by the test runner.
func newStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	return s
}

// rewriteTransport swaps the puller's hard-coded https://host/internal/...
// URLs for the plaintext httptest.Server URL. Production peers run mTLS so
// the puller assumes https; tests use this shim instead of standing up TLS.
type rewriteTransport struct {
	base  string
	inner http.RoundTripper
}

func (r rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	target, err := url.Parse(r.base + req.URL.Path)
	if err != nil {
		return nil, err
	}
	clone := req.Clone(req.Context())
	clone.URL = target
	clone.Host = target.Host
	clone.RequestURI = ""
	return r.inner.RoundTrip(clone)
}

// TestComposition_StoreServeHandlerToPullerRoundTrip wires the two packages
// together exactly the way cmd/flaron/main.go's setupNebulaDist does and
// verifies a blob can hop from a donor edge's store, through dist's HTTP
// handler, into a recipient edge's store via dist's puller. This is the
// load-bearing path of the entire Nebula plane in 50 lines.
//
// What this guards against:
//   - dist.NewHandler signature drifting away from store.Store
//   - dist.New signature drifting away from store.Store
//   - dist.Register pattern changing such that the puller URL no longer
//     reaches the handler
//   - store.PutBytes / store.Has becoming incompatible with the puller's
//     write-through expectations
//
// What this does NOT cover (already covered by child suites):
//   - error paths (dist_test.go covers 404, bad hash, all-peers-failed)
//   - singleflight, async queue, deploy callback (dist_test.go)
//   - on-disk layout, hash validation, atomic rename (store_test.go)
func TestComposition_StoreServeHandlerToPullerRoundTrip(t *testing.T) {
	t.Parallel()

	donor := newStore(t)
	body := []byte("nebula plane composition smoke test")
	hash := hashOf(body)
	if err := donor.PutBytes(hash, body); err != nil {
		t.Fatalf("donor PutBytes: %v", err)
	}

	mux := http.NewServeMux()
	dist.Register(mux, dist.NewHandler(donor, nil))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	peerHost, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}

	httpClient := &http.Client{
		Transport: rewriteTransport{base: srv.URL, inner: http.DefaultTransport},
		Timeout:   5 * time.Second,
	}

	recipient := newStore(t)
	puller := dist.New(
		recipient,
		httpClient,
		dist.PeerListerFunc(func() []string { return []string{peerHost.Host} }),
		dist.Options{Backoff: []time.Duration{0}},
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := puller.PullSync(ctx, hash); err != nil {
		t.Fatalf("PullSync: %v", err)
	}

	has, err := recipient.Has(hash)
	if err != nil {
		t.Fatalf("recipient.Has: %v", err)
	}
	if !has {
		t.Fatal("blob not present in recipient store after pull")
	}

	rc, size, err := recipient.Open(hash)
	if err != nil {
		t.Fatalf("recipient.Open: %v", err)
	}
	defer func() { _ = rc.Close() }()
	if size != int64(len(body)) {
		t.Errorf("recipient size = %d, want %d", size, len(body))
	}
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read recipient blob: %v", err)
	}
	if string(got) != string(body) {
		t.Errorf("recipient body = %q, want %q", got, body)
	}
}

// TestComposition_HandlerHeadHit asserts dist.Register installs both GET and
// HEAD handlers and that a HEAD against a stored blob returns the size the
// store reported. Production load balancers and the puller's optimistic
// existence check both depend on this.
func TestComposition_HandlerHeadHit(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	body := []byte("HEAD me")
	hash := hashOf(body)
	if err := s.PutBytes(hash, body); err != nil {
		t.Fatalf("PutBytes: %v", err)
	}

	mux := http.NewServeMux()
	dist.Register(mux, dist.NewHandler(s, nil))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	req, err := http.NewRequest(http.MethodHead, srv.URL+"/internal/nebula/blob/"+hash, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HEAD: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if got, want := resp.ContentLength, int64(len(body)); got != want {
		t.Errorf("Content-Length = %d, want %d", got, want)
	}
}
