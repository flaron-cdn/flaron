package dist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/nebula/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	return s
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func putBlob(t *testing.T, s *store.Store, data []byte) string {
	t.Helper()
	h := hashOf(data)
	if err := s.PutBytes(h, data); err != nil {
		t.Fatalf("PutBytes: %v", err)
	}
	return h
}

func newTestServer(t *testing.T, s *store.Store) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	Register(mux, NewHandler(s, nil))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func hostPort(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	return u.Host
}

// httpClientForServer returns an http.Client whose transport rewrites the
// "https://host/internal/nebula/blob/<hash>" URL the puller emits into the
// httptest.Server's plaintext URL. The puller hard-codes https because real
// peers are mTLS; tests stub it out instead of standing up TLS for every test.
func httpClientForServer(srv *httptest.Server) *http.Client {
	base := srv.URL
	return &http.Client{
		Transport: rewriteTransport{base: base, inner: http.DefaultTransport},
		Timeout:   5 * time.Second,
	}
}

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

func TestHandler_GET_RoundTrip(t *testing.T) {
	s := newTestStore(t)
	data := []byte("hello peers")
	hash := putBlob(t, s, data)

	srv := newTestServer(t, s)
	resp, err := http.Get(srv.URL + blobPathPrefix + hash)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("ETag"); got != `"`+hash+`"` {
		t.Errorf("ETag = %q, want %q", got, `"`+hash+`"`)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != string(data) {
		t.Errorf("body = %q, want %q", body, data)
	}
}

func TestHandler_HEAD_Hit(t *testing.T) {
	s := newTestStore(t)
	data := []byte("metadata only please")
	hash := putBlob(t, s, data)

	srv := newTestServer(t, s)
	req, _ := http.NewRequest(http.MethodHead, srv.URL+blobPathPrefix+hash, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HEAD: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got, _ := strconv.Atoi(resp.Header.Get("Content-Length")); got != len(data) {
		t.Errorf("Content-Length = %d, want %d", got, len(data))
	}
}

func TestHandler_GET_NotFound(t *testing.T) {
	s := newTestStore(t)
	srv := newTestServer(t, s)
	missing := hashOf([]byte("not on this peer"))
	resp, err := http.Get(srv.URL + blobPathPrefix + missing)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestHandler_GET_BadHash(t *testing.T) {
	s := newTestStore(t)
	srv := newTestServer(t, s)
	resp, err := http.Get(srv.URL + blobPathPrefix + "not-a-hash")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestHandler_MethodNotAllowed(t *testing.T) {
	s := newTestStore(t)
	hash := putBlob(t, s, []byte("read only please"))

	srv := newTestServer(t, s)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+blobPathPrefix+hash, strings.NewReader(""))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", resp.StatusCode)
	}
}

func TestPuller_PullSync_FromPeer(t *testing.T) {
	donor := newTestStore(t)
	data := []byte("the blob crosses the wire")
	hash := putBlob(t, donor, data)
	srv := newTestServer(t, donor)

	local := newTestStore(t)
	puller := New(local, httpClientForServer(srv), PeerListerFunc(func() []string {
		return []string{hostPort(t, srv)}
	}), Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := puller.PullSync(ctx, hash); err != nil {
		t.Fatalf("PullSync: %v", err)
	}

	if has, _ := local.Has(hash); !has {
		t.Fatal("blob not stored locally after pull")
	}
}

func TestPuller_PullSync_AlreadyLocal(t *testing.T) {
	local := newTestStore(t)
	data := []byte("already on disk")
	hash := putBlob(t, local, data)

	called := atomic.Bool{}
	peerLister := PeerListerFunc(func() []string {
		called.Store(true)
		return []string{"127.0.0.1:1"}
	})
	puller := New(local, &http.Client{}, peerLister, Options{})

	if err := puller.PullSync(context.Background(), hash); err != nil {
		t.Fatalf("PullSync: %v", err)
	}
	if called.Load() {
		t.Error("PeerAddresses should not be consulted when blob is local")
	}
}

func TestPuller_PullSync_NoPeers(t *testing.T) {
	local := newTestStore(t)
	puller := New(local, &http.Client{}, PeerListerFunc(func() []string { return nil }), Options{})

	hash := hashOf([]byte("nowhere"))
	err := puller.PullSync(context.Background(), hash)
	if !errors.Is(err, ErrNoPeers) {
		t.Errorf("err = %v, want ErrNoPeers", err)
	}
}

func TestPuller_PullSync_FailoverBetweenPeers(t *testing.T) {
	donor := newTestStore(t)
	data := []byte("only the second peer has me")
	hash := putBlob(t, donor, data)
	livingPeer := newTestServer(t, donor)

	emptyDonor := newTestStore(t)
	missingPeer := newTestServer(t, emptyDonor)

	local := newTestStore(t)

	// Build a transport that routes by Host: missingPeer host -> 404 server,
	// livingPeer host -> the donor server. Both URLs are https in the puller's
	// view, so the transport rewrites the scheme to plaintext.
	rt := hostRoutingTransport{
		routes: map[string]string{
			hostPort(t, missingPeer): missingPeer.URL,
			hostPort(t, livingPeer):  livingPeer.URL,
		},
		inner: http.DefaultTransport,
	}
	client := &http.Client{Transport: rt, Timeout: 5 * time.Second}

	puller := New(local, client, PeerListerFunc(func() []string {
		return []string{hostPort(t, missingPeer), hostPort(t, livingPeer)}
	}), Options{Backoff: []time.Duration{0}})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := puller.PullSync(ctx, hash); err != nil {
		t.Fatalf("PullSync: %v", err)
	}
	if has, _ := local.Has(hash); !has {
		t.Fatal("blob not stored after failover")
	}
}

type hostRoutingTransport struct {
	routes map[string]string
	inner  http.RoundTripper
}

func (h hostRoutingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base, ok := h.routes[req.URL.Host]
	if !ok {
		return nil, errors.New("unknown peer host: " + req.URL.Host)
	}
	target, err := url.Parse(base + req.URL.Path)
	if err != nil {
		return nil, err
	}
	clone := req.Clone(req.Context())
	clone.URL = target
	clone.Host = target.Host
	clone.RequestURI = ""
	return h.inner.RoundTrip(clone)
}

func TestPuller_PullSync_AllPeersFail(t *testing.T) {
	failingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(failingSrv.Close)

	local := newTestStore(t)
	puller := New(local, httpClientForServer(failingSrv), PeerListerFunc(func() []string {
		return []string{hostPort(t, failingSrv)}
	}), Options{Backoff: []time.Duration{0}})

	hash := hashOf([]byte("nope"))
	err := puller.PullSync(context.Background(), hash)
	if !errors.Is(err, ErrAllPeersFailed) {
		t.Errorf("err = %v, want ErrAllPeersFailed", err)
	}
}

func TestPuller_PullSync_SingleflightCollapses(t *testing.T) {
	donor := newTestStore(t)
	data := []byte("hot blob racing through pull")
	hash := putBlob(t, donor, data)

	var fetchCount atomic.Int32
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		<-gate
		mux := http.NewServeMux()
		Register(mux, NewHandler(donor, nil))
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	local := newTestStore(t)
	puller := New(local, httpClientForServer(srv), PeerListerFunc(func() []string {
		return []string{hostPort(t, srv)}
	}), Options{Backoff: []time.Duration{0}})

	const callers = 16
	var wg sync.WaitGroup
	wg.Add(callers)
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			errs <- puller.PullSync(ctx, hash)
		}()
	}

	// Give callers a moment to enter the singleflight.
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Errorf("PullSync: %v", err)
		}
	}
	if got := fetchCount.Load(); got != 1 {
		t.Errorf("fetch count = %d, want 1 (singleflight should collapse)", got)
	}
}

func TestPuller_Enqueue_DrivesAsyncPull(t *testing.T) {
	donor := newTestStore(t)
	data := []byte("async path bytes")
	hash := putBlob(t, donor, data)
	srv := newTestServer(t, donor)

	local := newTestStore(t)
	puller := New(local, httpClientForServer(srv), PeerListerFunc(func() []string {
		return []string{hostPort(t, srv)}
	}), Options{Workers: 2, Backoff: []time.Duration{0}})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	puller.Start(ctx)
	t.Cleanup(puller.Shutdown)

	puller.Enqueue(hash)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if has, _ := local.Has(hash); has {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("blob never appeared locally after enqueue")
}

func TestPuller_OnDeploy_EnqueuesEveryFile(t *testing.T) {
	donor := newTestStore(t)
	hashA := putBlob(t, donor, []byte("a"))
	hashB := putBlob(t, donor, []byte("b"))
	hashC := putBlob(t, donor, []byte("c"))
	srv := newTestServer(t, donor)

	local := newTestStore(t)
	puller := New(local, httpClientForServer(srv), PeerListerFunc(func() []string {
		return []string{hostPort(t, srv)}
	}), Options{Workers: 4, Backoff: []time.Duration{0}})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	puller.Start(ctx)
	t.Cleanup(puller.Shutdown)

	puller.OnDeploy(pb.EntryType_NEBULA_DEPLOY, &pb.NebulaDeployment{
		SiteId:       "x.example",
		ManifestHash: "irrelevant",
		Files: []*pb.NebulaFile{
			{RequestPath: "/a", ContentHash: hashA},
			{RequestPath: "/b", ContentHash: hashB},
			{RequestPath: "/c", ContentHash: hashC},
		},
	})

	deadline := time.Now().Add(2 * time.Second)
	for _, h := range []string{hashA, hashB, hashC} {
		for time.Now().Before(deadline) {
			if has, _ := local.Has(h); has {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if has, _ := local.Has(h); !has {
			t.Errorf("hash %s never pulled", h)
		}
	}
}

func TestPuller_Enqueue_DedupBeforeDispatch(t *testing.T) {
	local := newTestStore(t)
	puller := New(local, &http.Client{}, PeerListerFunc(func() []string { return nil }), Options{
		Workers:   0,
		QueueSize: 8,
	})
	hash := hashOf([]byte("dedup me"))
	for i := 0; i < 10; i++ {
		puller.Enqueue(hash)
	}
	// QueueSize is 8 and Workers is 0 so nothing drains. The first Enqueue
	// claims the hash; subsequent ones must short-circuit before touching the
	// channel. Therefore the channel holds at most one entry.
	if got := len(puller.queue); got != 1 {
		t.Errorf("queue depth = %d, want 1 (dedup expected)", got)
	}
}

func TestPuller_PullSync_RespectsContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	t.Cleanup(srv.Close)

	local := newTestStore(t)
	puller := New(local, httpClientForServer(srv), PeerListerFunc(func() []string {
		return []string{hostPort(t, srv)}
	}), Options{Backoff: []time.Duration{0}})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	hash := hashOf([]byte("never arrives"))
	err := puller.PullSync(ctx, hash)
	if err == nil {
		t.Fatal("expected context error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want DeadlineExceeded", err)
	}
}

func TestPuller_Shutdown_Idempotent(t *testing.T) {
	local := newTestStore(t)
	puller := New(local, &http.Client{}, PeerListerFunc(func() []string { return nil }), Options{Workers: 2})
	puller.Start(context.Background())
	puller.Shutdown()
	puller.Shutdown()
}
