package cache

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// InternalCachePurgePath is the mTLS internal endpoint (:4648) for cluster-wide domain cache purge.
	InternalCachePurgePath = "/internal/cache/purge"
	// InternalNodeDrainPath is the mTLS internal endpoint (:4648) for reading/toggling per-node drain state.
	InternalNodeDrainPath = "/internal/node/drain"

	defaultFanoutTimeout     = 5 * time.Second
	defaultFanoutConcurrency = 16
	maxInternalBodyBytes     = 64 << 10
)

// ErrPeerNotFound is returned when a targeted node ID is not present in the
// cluster peer list.
var ErrPeerNotFound = errors.New("cache fanout: peer not found")

// ClusterPeer identifies an edge node reachable over the internal mTLS HTTP port (:4648).
type ClusterPeer struct {
	NodeID       string
	InternalAddr string // host:port (IPv4 or bracketed IPv6)
}

// PeerLister returns the current list of cluster peers.
type PeerLister func() []ClusterPeer

// FanoutConfig configures a ClusterFanout client.
type FanoutConfig struct {
	LocalNodeID string
	Peers       PeerLister
	HTTPClient  *http.Client
	Scheme      string        // defaults to "https"
	Timeout     time.Duration // per-peer RPC timeout, defaults to 5s
	Concurrency int           // max parallel peer RPCs, defaults to 16
	Logger      *slog.Logger
}

// PeerOpResult records the outcome of a single peer fan-out RPC.
type PeerOpResult struct {
	NodeID string `json:"node_id"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}

// PurgeFanoutResult summarizes a cluster-wide domain cache purge.
type PurgeFanoutResult struct {
	Domain  string         `json:"domain"`
	Results []PeerOpResult `json:"results"`
}

// NodeDrainStatus captures the drain state of a single cluster node.
type NodeDrainStatus struct {
	NodeID   string `json:"node_id"`
	Draining bool   `json:"draining"`
	Error    string `json:"error,omitempty"`
}

type purgeRequest struct {
	Domain string `json:"domain"`
}

type drainRequest struct {
	Draining bool `json:"draining"`
}

// ClusterFanout coordinates mTLS :4648 peer fan-out RPCs for cluster-wide
// domain cache purges and per-node drain/undrain management.
type ClusterFanout struct {
	localNodeID string
	peers       PeerLister
	client      *http.Client
	scheme      string
	timeout     time.Duration
	concurrency int
	logger      *slog.Logger
}

// NewClusterFanout constructs a ClusterFanout client.
func NewClusterFanout(cfg FanoutConfig) *ClusterFanout {
	scheme := strings.TrimSpace(cfg.Scheme)
	if scheme == "" {
		scheme = "https"
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultFanoutTimeout
	}
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = defaultFanoutConcurrency
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &ClusterFanout{
		localNodeID: cfg.LocalNodeID,
		peers:       cfg.Peers,
		client:      client,
		scheme:      scheme,
		timeout:     timeout,
		concurrency: concurrency,
		logger:      logger,
	}
}

// PurgeDomain purges domain on the local node and fans out POST /internal/cache/purge
// to every peer in parallel. Unreachable peers are recorded in Results without
// aborting the rest of the cluster.
func (f *ClusterFanout) PurgeDomain(ctx context.Context, domain string, localPurge func(string)) PurgeFanoutResult {
	domain = strings.TrimSpace(domain)
	res := PurgeFanoutResult{Domain: domain}

	var (
		mu      sync.Mutex
		results []PeerOpResult
	)

	if localPurge != nil {
		localPurge(domain)
		if f.localNodeID != "" {
			results = append(results, PeerOpResult{NodeID: f.localNodeID, OK: true})
		}
	}

	var peers []ClusterPeer
	if f.peers != nil {
		peers = f.peers()
	}

	payload, _ := json.Marshal(purgeRequest{Domain: domain})
	sem := make(chan struct{}, f.concurrency)
	var wg sync.WaitGroup

	for _, peer := range peers {
		if peer.NodeID == "" || peer.NodeID == f.localNodeID || peer.InternalAddr == "" {
			continue
		}
		p := peer
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			err := f.postPurge(ctx, p, payload)
			pr := PeerOpResult{NodeID: p.NodeID, OK: err == nil}
			if err != nil {
				pr.Error = err.Error()
				f.logger.Warn("cache fanout: peer purge failed",
					"peer", p.NodeID, "addr", p.InternalAddr, "domain", domain, "error", err)
			}
			mu.Lock()
			results = append(results, pr)
			mu.Unlock()
		}()
	}

	wg.Wait()
	sort.Slice(results, func(i, j int) bool {
		return results[i].NodeID < results[j].NodeID
	})
	res.Results = results
	return res
}

// PurgeFunc returns a simple func(domain string) callback compatible with
// single-argument purge hooks while executing a full cluster fan-out.
func (f *ClusterFanout) PurgeFunc(localPurge func(string)) func(string) {
	return func(domain string) {
		ctx, cancel := context.WithTimeout(context.Background(), f.timeout*2)
		defer cancel()
		f.PurgeDomain(ctx, domain, localPurge)
	}
}

func (f *ClusterFanout) postPurge(ctx context.Context, peer ClusterPeer, payload []byte) error {
	reqCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()

	url := fmt.Sprintf("%s://%s%s", f.scheme, peer.InternalAddr, InternalCachePurgePath)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("peer returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// SetNodeDrain sets drain state on targetNodeID (local if targetNodeID is empty
// or matches LocalNodeID, otherwise via POST /internal/node/drain over mTLS).
func (f *ClusterFanout) SetNodeDrain(
	ctx context.Context,
	targetNodeID string,
	draining bool,
	localSet func(bool),
) (NodeDrainStatus, error) {
	if targetNodeID == "" || targetNodeID == f.localNodeID {
		if localSet == nil {
			return NodeDrainStatus{}, errors.New("local drain handler not configured")
		}
		localSet(draining)
		return NodeDrainStatus{NodeID: f.localNodeID, Draining: draining}, nil
	}

	peer, ok := f.findPeer(targetNodeID)
	if !ok {
		return NodeDrainStatus{}, fmt.Errorf("%w: %s", ErrPeerNotFound, targetNodeID)
	}

	reqCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()

	payload, _ := json.Marshal(drainRequest{Draining: draining})
	url := fmt.Sprintf("%s://%s%s", f.scheme, peer.InternalAddr, InternalNodeDrainPath)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return NodeDrainStatus{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := f.client.Do(req)
	if err != nil {
		return NodeDrainStatus{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return NodeDrainStatus{}, fmt.Errorf("peer %s returned HTTP %d", peer.NodeID, resp.StatusCode)
	}

	var status NodeDrainStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxInternalBodyBytes)).Decode(&status); err != nil {
		return NodeDrainStatus{NodeID: peer.NodeID, Draining: draining}, nil
	}
	if status.NodeID == "" {
		status.NodeID = peer.NodeID
	}
	return status, nil
}

// GetNodeDrain queries drain state for targetNodeID (local or remote over mTLS).
func (f *ClusterFanout) GetNodeDrain(
	ctx context.Context,
	targetNodeID string,
	localGet func() bool,
) (NodeDrainStatus, error) {
	if targetNodeID == "" || targetNodeID == f.localNodeID {
		if localGet == nil {
			return NodeDrainStatus{NodeID: f.localNodeID}, nil
		}
		return NodeDrainStatus{NodeID: f.localNodeID, Draining: localGet()}, nil
	}

	peer, ok := f.findPeer(targetNodeID)
	if !ok {
		return NodeDrainStatus{}, fmt.Errorf("%w: %s", ErrPeerNotFound, targetNodeID)
	}

	return f.fetchPeerDrain(ctx, peer)
}

// GetAllDrainStatuses queries drain state for the local node and all cluster
// peers concurrently. Errors on individual peers are reported on their entry.
func (f *ClusterFanout) GetAllDrainStatuses(ctx context.Context, localGet func() bool) []NodeDrainStatus {
	var (
		mu       sync.Mutex
		statuses []NodeDrainStatus
	)
	if f.localNodeID != "" {
		var draining bool
		if localGet != nil {
			draining = localGet()
		}
		statuses = append(statuses, NodeDrainStatus{NodeID: f.localNodeID, Draining: draining})
	}

	var peers []ClusterPeer
	if f.peers != nil {
		peers = f.peers()
	}

	sem := make(chan struct{}, f.concurrency)
	var wg sync.WaitGroup
	for _, peer := range peers {
		if peer.NodeID == "" || peer.NodeID == f.localNodeID || peer.InternalAddr == "" {
			continue
		}
		p := peer
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			st, err := f.fetchPeerDrain(ctx, p)
			if err != nil {
				st = NodeDrainStatus{NodeID: p.NodeID, Error: err.Error()}
			}
			mu.Lock()
			statuses = append(statuses, st)
			mu.Unlock()
		}()
	}

	wg.Wait()
	sort.Slice(statuses, func(i, j int) bool {
		return statuses[i].NodeID < statuses[j].NodeID
	})
	return statuses
}

func (f *ClusterFanout) findPeer(nodeID string) (ClusterPeer, bool) {
	if f.peers == nil {
		return ClusterPeer{}, false
	}
	for _, p := range f.peers() {
		if p.NodeID == nodeID && p.InternalAddr != "" {
			return p, true
		}
	}
	return ClusterPeer{}, false
}

func (f *ClusterFanout) fetchPeerDrain(ctx context.Context, peer ClusterPeer) (NodeDrainStatus, error) {
	reqCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()

	url := fmt.Sprintf("%s://%s%s", f.scheme, peer.InternalAddr, InternalNodeDrainPath)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return NodeDrainStatus{}, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return NodeDrainStatus{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return NodeDrainStatus{}, fmt.Errorf("peer %s returned HTTP %d", peer.NodeID, resp.StatusCode)
	}
	var st NodeDrainStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxInternalBodyBytes)).Decode(&st); err != nil {
		return NodeDrainStatus{}, err
	}
	if st.NodeID == "" {
		st.NodeID = peer.NodeID
	}
	return st, nil
}

// NewInternalPurgeHandler returns an HTTP handler for POST /internal/cache/purge
// to mount on the internal mTLS mux (:4648). Supports purging a single domain
// or "*" (when purgeAllFn is non-nil or via Cache.PurgeAll).
func NewInternalPurgeHandler(purgeDomain func(string), purgeAll func()) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
			return
		}
		var req purgeRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, maxInternalBodyBytes)).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid json"})
			return
		}
		domain := strings.TrimSpace(req.Domain)
		if domain == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "domain is required"})
			return
		}
		if domain == "*" {
			if purgeAll != nil {
				purgeAll()
			}
		} else if purgeDomain != nil {
			purgeDomain(domain)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "purged", "domain": domain})
	})
}

// NewInternalDrainHandler returns an HTTP handler for GET/POST /internal/node/drain
// to mount on the internal mTLS mux (:4648).
func NewInternalDrainHandler(nodeID string, getDraining func() bool, setDraining func(bool)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			var draining bool
			if getDraining != nil {
				draining = getDraining()
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(NodeDrainStatus{
				NodeID:   nodeID,
				Draining: draining,
			})

		case http.MethodPost:
			var req drainRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, maxInternalBodyBytes)).Decode(&req); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid json"})
				return
			}
			if setDraining != nil {
				setDraining(req.Draining)
			}
			draining := req.Draining
			if getDraining != nil {
				draining = getDraining()
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(NodeDrainStatus{
				NodeID:   nodeID,
				Draining: draining,
			})

		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
		}
	})
}
