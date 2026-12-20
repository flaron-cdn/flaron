package dist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/nebula/store"
)

// PeerLister returns the internal HTTP addresses (host:port) of every peer
// edge that may hold blobs. Implemented by *cluster.Node via PeerAddresses.
// Wrapped here as an interface so the puller is unit-testable without a
// real Raft cluster.
type PeerLister interface {
	PeerAddresses() []string
}

// PeerListerFunc adapts a plain function to PeerLister.
type PeerListerFunc func() []string

// PeerAddresses implements PeerLister.
func (f PeerListerFunc) PeerAddresses() []string { return f() }

// Errors returned by the puller. Callers may use errors.Is to discriminate.
var (
	// ErrNoPeers is returned when PeerLister has nothing for the puller to try.
	// Most often the local node is the only edge in the cluster.
	ErrNoPeers = errors.New("nebula dist: no peers available")
	// ErrAllPeersFailed is returned when every peer was tried and none of them
	// produced the blob. The wrapped errors live in the per-peer log lines.
	ErrAllPeersFailed = errors.New("nebula dist: all peers failed")
	// ErrPullerStopped is returned when the puller has been shut down.
	ErrPullerStopped = errors.New("nebula dist: puller stopped")
)

// errPeerNotFound is the internal sentinel for a 404 from a single peer.
// It causes the puller to advance to the next peer without burning retries
// against this one. Not exported because callers do not need to discriminate
// "no peer had it" from "all peers errored": both surface as ErrAllPeersFailed.
var errPeerNotFound = errors.New("peer 404")

// Options configures a Puller. Zero values are replaced with documented
// defaults. Callers usually pass an empty struct.
type Options struct {
	// Workers caps the number of in-flight pulls driven by Enqueue. Default 4.
	Workers int
	// QueueSize bounds the async pull queue. Enqueue drops with a log line
	// when full so the cold-miss path stays the safety net. Default 1024.
	QueueSize int
	// PullTimeout is the per-blob deadline for the entire fetch including all
	// peer retries. Default 30s.
	PullTimeout time.Duration
	// Backoff is the per-peer retry schedule. The first attempt fires
	// immediately, subsequent attempts wait the previous backoff value.
	// Default {0, 100ms, 400ms} (three attempts per peer).
	Backoff []time.Duration
	// AllowDeploy optionally filters which deployments this node is permitted
	// to pull blobs for (used to enforce strict cache residency on excluded PoPs).
	AllowDeploy func(d *pb.NebulaDeployment) bool
	// Logger is used for warn/info messages. nil discards.
	Logger *slog.Logger
}

func (o Options) withDefaults() Options {
	if o.Workers <= 0 {
		o.Workers = 4
	}
	if o.QueueSize <= 0 {
		o.QueueSize = 1024
	}
	if o.PullTimeout <= 0 {
		o.PullTimeout = 30 * time.Second
	}
	if len(o.Backoff) == 0 {
		o.Backoff = []time.Duration{0, 100 * time.Millisecond, 400 * time.Millisecond}
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return o
}

// Puller fetches blobs from peer edges into the local content-addressed
// store. It serves three trigger paths from the design (section 4.2):
//
//  1. Raft FSM callback. SetNebulaChangeFunc on the FSM is wired to OnDeploy,
//     which queues every blob hash referenced by the new deployment.
//  2. Gossip "bundle ready" hint. Same Enqueue path. The gossip integration
//     is owned by internal/cluster's memberlist demultiplexer; this puller
//     just exposes the entry point.
//  3. Synchronous cold-cache miss. PullSync collapses concurrent callers via
//     singleflight so a popular missing asset stays one network round trip.
//
// Async and sync paths share the same singleflight group, so a worker that
// is already pulling hash X causes a sync caller for X to wait on the worker
// instead of issuing a duplicate fetch.
type Puller struct {
	store  *store.Store
	client *http.Client
	peers  PeerLister
	opts   Options

	queue chan string
	sf    singleflight.Group

	mu       sync.Mutex
	queued   map[string]struct{}
	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// New constructs a Puller. The HTTP client must already be configured for
// mutual TLS against peer edges; production callers use an http.Client whose
// Transport.TLSClientConfig is the same *tls.Config used by the internal
// listener (cluster.LoadTLSConfig).
func New(s *store.Store, c *http.Client, peers PeerLister, opts Options) *Puller {
	if s == nil {
		panic("nebula dist: store is nil")
	}
	if c == nil {
		panic("nebula dist: http client is nil")
	}
	if peers == nil {
		panic("nebula dist: peer lister is nil")
	}
	o := opts.withDefaults()
	return &Puller{
		store:  s,
		client: c,
		peers:  peers,
		opts:   o,
		queue:  make(chan string, o.QueueSize),
		queued: make(map[string]struct{}),
		stopCh: make(chan struct{}),
	}
}

// Start launches the worker pool. Workers run until ctx is canceled or
// Shutdown is called. Safe to call once; calling twice is a programming
// error and panics.
func (p *Puller) Start(ctx context.Context) {
	for i := 0; i < p.opts.Workers; i++ {
		p.wg.Add(1)
		go p.worker(ctx)
	}
}

// Shutdown stops the worker pool and waits for in-flight pulls to drain.
// Idempotent.
func (p *Puller) Shutdown() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
	p.wg.Wait()
}

// Enqueue schedules an asynchronous pull for the given content hash.
// Duplicates are collapsed: a hash already in the queue or being pulled
// in the background is not enqueued twice. If the queue is full the call
// returns without blocking and the cold-miss path picks up the slack.
//
// Hashes that are already on local disk short-circuit cheaply via Has.
func (p *Puller) Enqueue(hash string) {
	if hash == "" {
		return
	}
	if has, _ := p.store.Has(hash); has {
		return
	}
	p.mu.Lock()
	if _, dup := p.queued[hash]; dup {
		p.mu.Unlock()
		return
	}
	p.queued[hash] = struct{}{}
	p.mu.Unlock()

	select {
	case p.queue <- hash:
	default:
		p.mu.Lock()
		delete(p.queued, hash)
		p.mu.Unlock()
		p.opts.Logger.Warn("nebula dist: pull queue full, dropping enqueue", "hash", hash)
	}
}

// PullSync fetches the blob synchronously. Concurrent callers for the same
// hash share a single network fetch via singleflight. The caller's context
// bounds how long this call waits for the shared result; the underlying
// fetch runs with PullTimeout regardless of caller context cancellation,
// so a brief timeout on one caller does not abort an in-flight pull other
// callers are also waiting on.
//
// Returns nil if the blob is already on disk or arrives during the call.
func (p *Puller) PullSync(ctx context.Context, hash string) error {
	if hash == "" {
		return errors.New("nebula dist: empty hash")
	}
	if has, _ := p.store.Has(hash); has {
		return nil
	}

	ch := p.sf.DoChan(hash, func() (interface{}, error) {
		fetchCtx, cancel := context.WithTimeout(context.Background(), p.opts.PullTimeout)
		defer cancel()
		return nil, p.fetchFromPeers(fetchCtx, hash)
	})

	select {
	case res := <-ch:
		return res.Err
	case <-ctx.Done():
		return ctx.Err()
	case <-p.stopCh:
		return ErrPullerStopped
	}
}

// OnDeploy is the FSM callback signature. Wire it via FSM.SetNebulaChangeFunc.
// It enqueues every content hash referenced by the deployment so that workers
// pull them in the background. Already-present blobs short-circuit inside
// Enqueue.
func (p *Puller) OnDeploy(entryType pb.EntryType, d *pb.NebulaDeployment) {
	if d == nil {
		return
	}
	if p.opts.AllowDeploy != nil && !p.opts.AllowDeploy(d) {
		return
	}
	for _, f := range d.Files {
		if f.ContentHash == "" {
			continue
		}
		p.Enqueue(f.ContentHash)
	}
}

func (p *Puller) worker(ctx context.Context) {
	defer p.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.stopCh:
			return
		case hash, ok := <-p.queue:
			if !ok {
				return
			}
			p.runQueued(ctx, hash)
		}
	}
}

func (p *Puller) runQueued(ctx context.Context, hash string) {
	defer func() {
		p.mu.Lock()
		delete(p.queued, hash)
		p.mu.Unlock()
	}()
	if err := p.PullSync(ctx, hash); err != nil && !errors.Is(err, context.Canceled) {
		p.opts.Logger.Warn("nebula dist: pull failed", "hash", hash, "err", err)
	}
}

// fetchFromPeers walks the peer set in order. Each peer gets up to len(Backoff)
// attempts before the puller advances. A peer that returns 404 is dropped
// after a single attempt because retrying a known miss helps no one.
func (p *Puller) fetchFromPeers(ctx context.Context, hash string) error {
	if has, _ := p.store.Has(hash); has {
		return nil
	}
	peers := p.peers.PeerAddresses()
	if len(peers) == 0 {
		return ErrNoPeers
	}

	var lastErr error
	for _, peer := range peers {
		peerErr := p.fetchFromPeer(ctx, hash, peer)
		if peerErr == nil {
			return nil
		}
		if errors.Is(peerErr, errPeerNotFound) {
			lastErr = peerErr
			continue
		}
		if errors.Is(peerErr, context.Canceled) || errors.Is(peerErr, context.DeadlineExceeded) {
			return peerErr
		}
		lastErr = peerErr
	}
	if lastErr != nil {
		return fmt.Errorf("%w: %v", ErrAllPeersFailed, lastErr)
	}
	return ErrAllPeersFailed
}

func (p *Puller) fetchFromPeer(ctx context.Context, hash, peer string) error {
	var lastErr error
	for attempt, delay := range p.opts.Backoff {
		if delay > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		err := p.fetchOnce(ctx, hash, peer)
		if err == nil {
			return nil
		}
		if errors.Is(err, store.ErrAlreadyExists) {
			return nil
		}
		if errors.Is(err, errPeerNotFound) {
			return err
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		lastErr = err
		p.opts.Logger.Warn("nebula dist: peer attempt failed",
			"peer", peer, "hash", hash, "attempt", attempt+1, "err", err)
	}
	return lastErr
}

func (p *Puller) fetchOnce(ctx context.Context, hash, peer string) error {
	url := "https://" + peer + blobPathPrefix + hash
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("dial %s: %w", peer, err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		// fall through
	case http.StatusNotFound:
		return errPeerNotFound
	default:
		return fmt.Errorf("peer %s: status %d", peer, resp.StatusCode)
	}

	const maxPullBlobBytes = 64 << 20 // 64 MiB hard cap per pulled blob

	var size int64
	if cl := resp.Header.Get("Content-Length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil {
			if n < 0 || n > maxPullBlobBytes {
				return fmt.Errorf("peer %s: blob size %d exceeds limit %d", peer, n, maxPullBlobBytes)
			}
			size = n
		}
	}

	if err := p.store.Put(hash, io.LimitReader(resp.Body, maxPullBlobBytes+1), size); err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			return nil
		}
		return fmt.Errorf("store put: %w", err)
	}
	return nil
}
