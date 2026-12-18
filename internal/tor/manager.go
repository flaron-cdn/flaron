package tor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// Internal mTLS (:4648) paths for Tor key distribution and fleet status.
const (
	InternalKeysPrefix = "/internal/tor/keys/"
	InternalStatusPath = "/internal/tor/status"

	defaultReconcileInterval = 30 * time.Second
	defaultPeerHTTPTimeout   = 10 * time.Second
	defaultKeyStagingTTL     = 30 * time.Second
)

// PeerNode describes a remote cluster edge node reachable over mTLS (:4648).
type PeerNode struct {
	ID           string
	InternalAddr string // host:port or https://host:port
}

// PeerResolver lists active peer edge nodes in the cluster.
type PeerResolver interface {
	ListPeers() []PeerNode
}

// ActiveServiceStatus reports runtime status of a single onion service on a node.
type ActiveServiceStatus struct {
	ID           string `json:"id"`
	OnionAddress string `json:"onion_address"`
	Active       bool   `json:"active"`
	Error        string `json:"error,omitempty"`
}

// NodeStatus reports a single edge node's Tor daemon & exit-list status,
// matching the canonical Admin REST JSON contract.
type NodeStatus struct {
	NodeID            string                `json:"node_id"`
	TorOnionEligible  string                `json:"tor_onion_eligible"`
	Connected         bool                  `json:"connected"`
	TorVersion        string                `json:"tor_version,omitempty"`
	SingleOnionMode   bool                  `json:"single_onion_mode"`
	ActiveServices    []ActiveServiceStatus `json:"active_services"`
	ExitListCount     int                   `json:"exit_list_count"`
	ExitListUpdatedAt string                `json:"exit_list_updated_at,omitempty"`
	Error             string                `json:"error,omitempty"`
}

// ManagerConfig configures the Tor Manager.
type ManagerConfig struct {
	DataDir           string // e.g. "<dataDir>/tor"
	NodeID            string
	ClusterSecret     []byte
	Store             *config.Store
	ControlAddr       string
	ControlPassword   string
	OnionListenAddr   string // loopback HTTP listener e.g. "127.0.0.1:8053"
	PeerResolver      PeerResolver
	PeerHTTPClient    *http.Client
	ExitListClient    *http.Client
	ReconcileInterval time.Duration
	Logger            *slog.Logger
}

type runningOnion struct {
	serviceID    string // 56-char base32 without .onion
	onionAddress string
	keyVersion   uint64
}

// Manager coordinates Tor Exit awareness, encrypted v3 onion key residency,
// ControlPort ADD_ONION/DEL_ONION lifecycle, and clearnet/.onion HTTP handling.
type Manager struct {
	nodeID          string
	store           *config.Store
	keyStore        *KeyStore
	control         *ControlClient
	exitList        *ExitList
	onionListenAddr string
	peerResolver    PeerResolver
	peerClient      *http.Client
	reconcileEvery  time.Duration
	stagingTTL      time.Duration
	logger          *slog.Logger

	mu              sync.RWMutex
	connected       bool
	torVersion      string
	singleOnionMode bool
	lastControlErr  string
	running         map[string]runningOnion // svc.Id -> runningOnion
	serviceErrors   map[string]string       // svc.Id -> last error
	stagedKeys      map[string]time.Time    // svc.Id -> staging expiry awaiting Raft commit

	triggerCh chan struct{}
	cancelMu  sync.Mutex
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// NewManager initializes the Tor KeyStore, ExitList, and ControlPort client.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.Store == nil {
		return nil, errors.New("tor manager: config.Store is required")
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("tor manager: DataDir is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	ks, err := NewKeyStore(filepath.Join(cfg.DataDir, "keys"), cfg.ClusterSecret)
	if err != nil {
		return nil, err
	}

	exitEnabled := true
	exitURL := DefaultExitListURL
	if g := cfg.Store.GetGlobalSettings(); g != nil {
		if g.TorExitListEnabled == pb.TriState_TRI_STATE_DISABLED {
			exitEnabled = false
		}
		if strings.TrimSpace(g.TorExitListUrl) != "" {
			exitURL = strings.TrimSpace(g.TorExitListUrl)
		}
	}

	exitList := NewExitList(ExitListConfig{
		CachePath: filepath.Join(cfg.DataDir, "exits.txt"),
		URL:       exitURL,
		Enabled:   exitEnabled,
		Client:    cfg.ExitListClient,
		Logger:    logger,
	})

	ctrl := NewControlClient(ControlConfig{
		Addr:     cfg.ControlAddr,
		Password: cfg.ControlPassword,
	})

	reconcileEvery := cfg.ReconcileInterval
	if reconcileEvery <= 0 {
		reconcileEvery = defaultReconcileInterval
	}

	return &Manager{
		nodeID:          cfg.NodeID,
		store:           cfg.Store,
		keyStore:        ks,
		control:         ctrl,
		exitList:        exitList,
		onionListenAddr: strings.TrimSpace(cfg.OnionListenAddr),
		peerResolver:    cfg.PeerResolver,
		peerClient:      cfg.PeerHTTPClient,
		reconcileEvery:  reconcileEvery,
		stagingTTL:      defaultKeyStagingTTL,
		logger:          logger,
		running:         make(map[string]runningOnion),
		serviceErrors:   make(map[string]string),
		stagedKeys:      make(map[string]time.Time),
		triggerCh:       make(chan struct{}, 1),
	}, nil
}

// KeyStore returns the underlying encrypted per-node KeyStore.
func (m *Manager) KeyStore() *KeyStore { return m.keyStore }

// ExitList returns the Tor exit-node IP matcher.
func (m *Manager) ExitList() *ExitList { return m.exitList }

// Start begins background exit-list refreshing and ControlPort reconciliation.
func (m *Manager) Start(ctx context.Context) {
	m.cancelMu.Lock()
	if m.cancel != nil {
		m.cancelMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.wg.Add(1)
	m.cancelMu.Unlock()

	m.exitList.Start(runCtx)
	go m.reconcileLoop(runCtx)
}

// Stop stops background loops and closes the Tor ControlPort connection.
func (m *Manager) Stop() {
	m.cancelMu.Lock()
	cancel := m.cancel
	m.cancel = nil
	m.cancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.exitList.Stop()
	m.wg.Wait()
	_ = m.control.Close()
}

// TriggerReconcile requests an asynchronous reconciliation pass.
func (m *Manager) TriggerReconcile() {
	select {
	case m.triggerCh <- struct{}{}:
	default:
	}
}

func (m *Manager) reconcileLoop(ctx context.Context) {
	defer m.wg.Done()
	m.Reconcile(ctx)

	ticker := time.NewTicker(m.reconcileEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.Reconcile(ctx)
		case <-m.triggerCh:
			m.Reconcile(ctx)
		}
	}
}

// SetOnionListenAddr updates the loopback address passed to ADD_ONION Port=80,<addr>.
func (m *Manager) SetOnionListenAddr(addr string) {
	m.mu.Lock()
	m.onionListenAddr = strings.TrimSpace(addr)
	m.mu.Unlock()
}

// HasKey reports whether this node holds an encrypted local key for service id.
func (m *Manager) HasKey(id string) bool {
	return m.keyStore.Has(id)
}

func (m *Manager) stageKey(id string) {
	ttl := m.stagingTTL
	if ttl <= 0 {
		ttl = defaultKeyStagingTTL
	}
	m.mu.Lock()
	m.stagedKeys[id] = time.Now().Add(ttl)
	m.mu.Unlock()
}

func (m *Manager) unstageKey(id string) {
	m.mu.Lock()
	delete(m.stagedKeys, id)
	m.mu.Unlock()
}

func (m *Manager) isKeyStaged(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.stagedKeys[id]
	if !ok {
		return false
	}
	if time.Now().Before(exp) {
		return true
	}
	delete(m.stagedKeys, id)
	return false
}

// ElectActiveNode deterministically elects a single compliant, eligible edge node
// to host svc using Rendezvous (HRW) hashing, preferring nodes explicitly marked
// tor_onion_eligible=enabled before unspecified nodes.
func (m *Manager) ElectActiveNode(svc *pb.OnionServiceConfig) string {
	if svc == nil || !svc.Enabled {
		return ""
	}
	nodes := m.store.ListEdgeNodes()
	if len(nodes) == 0 {
		// Standalone / single-node mode when no EdgeNodes are registered yet.
		if m.nodeID != "" {
			if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID); ok {
				return m.nodeID
			}
		}
		return ""
	}

	type candidate struct {
		id       string
		explicit bool
		hash     [32]byte
	}
	var cands []candidate
	for _, n := range nodes {
		if n == nil || n.Id == "" {
			continue
		}
		if n.TorOnionEligible == pb.TriState_TRI_STATE_DISABLED {
			continue
		}
		if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, n.Id); !ok {
			continue
		}
		cands = append(cands, candidate{
			id:       n.Id,
			explicit: n.TorOnionEligible == pb.TriState_TRI_STATE_ENABLED,
			hash:     sha256.Sum256([]byte(svc.Id + "\x00" + n.Id)),
		})
	}
	if len(cands) == 0 {
		return ""
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].explicit != cands[j].explicit {
			return cands[i].explicit
		}
		return bytes.Compare(cands[i].hash[:], cands[j].hash[:]) > 0
	})
	return cands[0].id
}

// StoreKeyAndDistribute persists key on this node (ONLY if compliant under
// Edge Sovereignty!) and pushes it over mTLS (:4648) strictly to compliant peers.
func (m *Manager) StoreKeyAndDistribute(ctx context.Context, svc *pb.OnionServiceConfig, key *V3Key) error {
	if svc == nil || key == nil {
		return ErrInvalidV3Key
	}

	localCompliant, _ := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID)
	storedAnywhere := false
	if localCompliant {
		m.stageKey(svc.Id)
		if err := m.keyStore.Put(svc.Id, key); err != nil {
			m.unstageKey(svc.Id)
			return err
		}
		storedAnywhere = true
	} else {
		// Ensure excluded local node never retains the key.
		m.unstageKey(svc.Id)
		m.keyStore.PurgeAndScrub(svc.Id)
	}

	if m.peerResolver != nil && m.peerClient != nil {
		blob := key.ControlBlob()
		for _, peer := range m.peerResolver.ListPeers() {
			if peer.ID == "" || peer.ID == m.nodeID || strings.TrimSpace(peer.InternalAddr) == "" {
				continue
			}
			if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, peer.ID); !ok {
				continue
			}
			if err := m.pushKeyToPeer(ctx, peer, svc.Id, blob); err != nil {
				m.logger.Warn("tor: push key to compliant peer failed", "service", svc.Id, "peer", peer.ID, "err", err)
			} else {
				storedAnywhere = true
			}
		}
	}

	if !storedAnywhere {
		return fmt.Errorf("tor: no compliant node accepted key for service %q", svc.Id)
	}
	return nil
}

// DeleteKeyClusterWide stops any local onion for id, zero-scrubs the local key,
// and notifies all cluster peers to stop and scrub their copies.
func (m *Manager) DeleteKeyClusterWide(ctx context.Context, serviceID string) {
	m.unstageKey(serviceID)
	m.stopRunningOnion(ctx, serviceID)
	m.keyStore.PurgeAndScrub(serviceID)

	if m.peerResolver != nil && m.peerClient != nil {
		for _, peer := range m.peerResolver.ListPeers() {
			if peer.ID == "" || peer.ID == m.nodeID || strings.TrimSpace(peer.InternalAddr) == "" {
				continue
			}
			_ = m.deleteKeyOnPeer(ctx, peer, serviceID)
		}
	}
}

// ScrubExcludedKeys immediately tears down and zero-scrubs any local .onion
// private key whose service was deleted or whose Edge Sovereignty policy now
// excludes this node. Returns the number of scrubbed keys.
func (m *Manager) ScrubExcludedKeys() int {
	scrubbed := 0
	for _, id := range m.keyStore.ListIDs() {
		svc, exists := m.store.GetOnionService(id)
		if !exists || svc == nil {
			if m.isKeyStaged(id) {
				continue
			}
			m.stopRunningOnion(context.Background(), id)
			if m.keyStore.PurgeAndScrub(id) {
				scrubbed++
			}
			continue
		}
		m.unstageKey(id)
		if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID); !ok {
			m.stopRunningOnion(context.Background(), id)
			if m.keyStore.PurgeAndScrub(id) {
				scrubbed++
				m.logger.Info("sovereignty_onion_key_purged", "service", id, "node", m.nodeID)
			}
		}
	}
	return scrubbed
}

// Reconcile synchronizes ExitList settings, enforces sovereignty key scrubbing,
// pulls missing keys from compliant peers, and reconciles Tor ControlPort
// ADD_ONION / DEL_ONION registrations.
func (m *Manager) Reconcile(ctx context.Context) {
	// 1. Update exit list configuration from GlobalSettings.
	if g := m.store.GetGlobalSettings(); g != nil {
		enabled := g.TorExitListEnabled != pb.TriState_TRI_STATE_DISABLED
		m.exitList.SetConfig(enabled, g.TorExitListUrl)
	}

	// 2. Scrub any keys excluded by sovereignty or deleted from Raft.
	m.ScrubExcludedKeys()

	// 3. Check local node Tor eligibility.
	localEligible := true
	if n, ok := m.store.GetEdgeNode(m.nodeID); ok && n != nil {
		if n.TorOnionEligible == pb.TriState_TRI_STATE_DISABLED {
			localEligible = false
		}
	}

	// 4. Probe Tor ControlPort.
	ver, pingErr := m.control.GetVersion(ctx)
	var singleOnion, nonAnonymous bool
	if pingErr == nil {
		if so, err := m.control.IsSingleOnionMode(ctx); err == nil {
			singleOnion = so
		}
		if na, err := m.control.IsNonAnonymousMode(ctx); err == nil {
			nonAnonymous = na
		} else {
			nonAnonymous = singleOnion
		}
	}
	m.mu.Lock()
	m.connected = pingErr == nil
	m.torVersion = ver
	m.singleOnionMode = singleOnion
	if pingErr != nil {
		m.lastControlErr = pingErr.Error()
	} else {
		m.lastControlErr = ""
	}
	listenAddr := m.onionListenAddr
	m.mu.Unlock()

	services := m.store.ListOnionServices()
	desired := make(map[string]*pb.OnionServiceConfig, len(services))

	for _, svc := range services {
		if svc == nil || svc.Id == "" {
			continue
		}
		compliant, _ := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID)
		if !compliant {
			continue
		}
		// Ensure compliant nodes hold a local encrypted copy for fast failover.
		if !m.keyStore.Has(svc.Id) && m.peerResolver != nil && m.peerClient != nil {
			m.pullKeyFromCompliantPeers(ctx, svc)
		}
		if svc.Enabled && localEligible && m.ElectActiveNode(svc) == m.nodeID {
			desired[svc.Id] = svc
		}
	}

	if pingErr != nil {
		return
	}

	// 5. Remove onions that are no longer desired on this node.
	m.mu.RLock()
	var toStop []string
	for id := range m.running {
		if _, want := desired[id]; !want {
			toStop = append(toStop, id)
		}
	}
	m.mu.RUnlock()
	for _, id := range toStop {
		m.stopRunningOnion(ctx, id)
	}

	// 6. Register or rotate desired onions via ADD_ONION.
	for id, svc := range desired {
		key, err := m.keyStore.Get(id)
		if err != nil {
			m.setServiceError(id, "private key not present on node")
			continue
		}
		defer key.Zero()

		m.mu.RLock()
		cur, isRunning := m.running[id]
		m.mu.RUnlock()

		if isRunning && cur.keyVersion == svc.KeyVersion && cur.onionAddress == key.OnionAddress {
			m.setServiceError(id, "")
			continue
		}
		if isRunning {
			m.stopRunningOnion(ctx, id)
		}
		if listenAddr == "" {
			m.setServiceError(id, "onion loopback listener not configured")
			continue
		}

		sid, err := m.control.AddOnion(ctx, key, 80, listenAddr, nonAnonymous)
		if err != nil {
			m.setServiceError(id, err.Error())
			m.logger.Warn("tor: ADD_ONION failed", "service", id, "err", err)
			continue
		}

		m.mu.Lock()
		m.running[id] = runningOnion{
			serviceID:    sid,
			onionAddress: sid + ".onion",
			keyVersion:   svc.KeyVersion,
		}
		delete(m.serviceErrors, id)
		m.mu.Unlock()
	}
}

func (m *Manager) stopRunningOnion(ctx context.Context, id string) {
	m.mu.Lock()
	cur, ok := m.running[id]
	if ok {
		delete(m.running, id)
	}
	delete(m.serviceErrors, id)
	m.mu.Unlock()

	if ok && cur.serviceID != "" {
		if err := m.control.DelOnion(ctx, cur.serviceID); err != nil {
			m.logger.Debug("tor: DEL_ONION failed", "service", id, "err", err)
		}
	}
}

func (m *Manager) setServiceError(id, msg string) {
	m.mu.Lock()
	if msg == "" {
		delete(m.serviceErrors, id)
	} else {
		m.serviceErrors[id] = msg
	}
	m.mu.Unlock()
}

// Status returns this node's live Tor daemon, active services, and exit-list status.
func (m *Manager) Status() NodeStatus {
	eligible := ""
	if n, ok := m.store.GetEdgeNode(m.nodeID); ok && n != nil {
		switch n.TorOnionEligible {
		case pb.TriState_TRI_STATE_ENABLED:
			eligible = "enabled"
		case pb.TriState_TRI_STATE_DISABLED:
			eligible = "disabled"
		}
	}

	exitCount, exitUpdated := m.exitList.Stats()
	exitUpdatedStr := ""
	if !exitUpdated.IsZero() {
		exitUpdatedStr = exitUpdated.UTC().Format(time.RFC3339)
	}

	m.mu.RLock()
	st := NodeStatus{
		NodeID:            m.nodeID,
		TorOnionEligible:  eligible,
		Connected:         m.connected,
		TorVersion:        m.torVersion,
		SingleOnionMode:   m.singleOnionMode,
		ActiveServices:    make([]ActiveServiceStatus, 0, len(m.running)),
		ExitListCount:     exitCount,
		ExitListUpdatedAt: exitUpdatedStr,
		Error:             m.lastControlErr,
	}
	for id, run := range m.running {
		st.ActiveServices = append(st.ActiveServices, ActiveServiceStatus{
			ID:           id,
			OnionAddress: run.onionAddress,
			Active:       true,
		})
	}
	for id, errMsg := range m.serviceErrors {
		if _, isRun := m.running[id]; isRun {
			continue
		}
		addr := ""
		if svc, ok := m.store.GetOnionService(id); ok && svc != nil {
			addr = svc.OnionAddress
		}
		st.ActiveServices = append(st.ActiveServices, ActiveServiceStatus{
			ID:           id,
			OnionAddress: addr,
			Active:       false,
			Error:        errMsg,
		})
	}
	m.mu.RUnlock()

	sort.Slice(st.ActiveServices, func(i, j int) bool {
		return st.ActiveServices[i].ID < st.ActiveServices[j].ID
	})
	return st
}

// --- Internal :4648 mTLS Handlers & Peer Helpers ---

// ServeInternalStatus serves GET /internal/tor/status on :4648.
func (m *Manager) ServeInternalStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m.Status())
}

// ServeInternalKey serves GET/PUT/DELETE /internal/tor/keys/{id} on :4648 with
// strict mTLS peer-CN Edge Sovereignty enforcement (403 Forbidden to excluded peers).
func (m *Manager) ServeInternalKey(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, InternalKeysPrefix)
	id = strings.TrimSpace(id)
	if err := validateServiceIDForFile(id); err != nil {
		http.Error(w, "invalid service id", http.StatusBadRequest)
		return
	}

	callerPeerID := extractPeerCN(r)
	svc, hasSvc := m.store.GetOnionService(id)

	switch r.Method {
	case http.MethodGet:
		if hasSvc {
			if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID); !ok {
				http.Error(w, "local node excluded by sovereignty policy", http.StatusForbidden)
				return
			}
			if callerPeerID != "" {
				if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, callerPeerID); !ok {
					http.Error(w, "peer excluded by sovereignty policy", http.StatusForbidden)
					return
				}
			}
		}
		key, err := m.keyStore.Get(id)
		if err != nil {
			if errors.Is(err, ErrKeyNotFound) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "key read error", http.StatusInternalServerError)
			return
		}
		defer key.Zero()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, key.ControlBlob())

	case http.MethodPut:
		if hasSvc {
			if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID); !ok {
				http.Error(w, "local node excluded by sovereignty policy", http.StatusForbidden)
				return
			}
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err != nil {
			http.Error(w, "read body failed", http.StatusBadRequest)
			return
		}
		key, err := ParseV3Key(string(raw))
		clear(raw)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer key.Zero()
		m.stageKey(id)
		if err := m.keyStore.Put(id, key); err != nil {
			m.unstageKey(id)
			http.Error(w, "key store failed", http.StatusInternalServerError)
			return
		}
		if hasSvc {
			m.TriggerReconcile()
		}
		w.WriteHeader(http.StatusOK)

	case http.MethodDelete:
		m.unstageKey(id)
		m.stopRunningOnion(r.Context(), id)
		m.keyStore.PurgeAndScrub(id)
		w.WriteHeader(http.StatusOK)

	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (m *Manager) pushKeyToPeer(ctx context.Context, peer PeerNode, id, controlBlob string) error {
	reqCtx, cancel := context.WithTimeout(ctx, defaultPeerHTTPTimeout)
	defer cancel()
	reqURL := peerBaseURL(peer.InternalAddr) + InternalKeysPrefix + id
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, reqURL, strings.NewReader(controlBlob))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := m.peerClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("peer %s returned HTTP %d", peer.ID, resp.StatusCode)
	}
	return nil
}

func (m *Manager) deleteKeyOnPeer(ctx context.Context, peer PeerNode, id string) error {
	reqCtx, cancel := context.WithTimeout(ctx, defaultPeerHTTPTimeout)
	defer cancel()
	reqURL := peerBaseURL(peer.InternalAddr) + InternalKeysPrefix + id
	req, err := http.NewRequestWithContext(reqCtx, http.MethodDelete, reqURL, nil)
	if err != nil {
		return err
	}
	resp, err := m.peerClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return nil
}

func (m *Manager) pullKeyFromCompliantPeers(ctx context.Context, svc *pb.OnionServiceConfig) {
	for _, peer := range m.peerResolver.ListPeers() {
		if peer.ID == "" || peer.ID == m.nodeID || strings.TrimSpace(peer.InternalAddr) == "" {
			continue
		}
		if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, peer.ID); !ok {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, defaultPeerHTTPTimeout)
		reqURL := peerBaseURL(peer.InternalAddr) + InternalKeysPrefix + svc.Id
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, reqURL, nil)
		if err != nil {
			cancel()
			continue
		}
		resp, err := m.peerClient.Do(req)
		if err != nil {
			cancel()
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			clear(raw)
			continue
		}
		key, parseErr := ParseV3Key(string(raw))
		clear(raw)
		if parseErr != nil {
			continue
		}
		if svc.OnionAddress != "" && !strings.EqualFold(key.OnionAddress, svc.OnionAddress) {
			key.Zero()
			continue
		}
		_ = m.keyStore.Put(svc.Id, key)
		key.Zero()
		return
	}
}

func peerBaseURL(addr string) string {
	addr = strings.TrimRight(strings.TrimSpace(addr), "/")
	if strings.HasPrefix(addr, "https://") || strings.HasPrefix(addr, "http://") {
		return addr
	}
	return "https://" + addr
}

func extractPeerCN(r *http.Request) string {
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	cn := strings.TrimSpace(r.TLS.PeerCertificates[0].Subject.CommonName)
	cn = strings.TrimSuffix(cn, ".flaron.internal")
	cn = strings.TrimPrefix(cn, "flaron-")
	return strings.TrimSpace(cn)
}
