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
	"os"
	"path/filepath"
	"sort"
	"strconv"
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

	// DefaultOBDir is the default Tor HiddenServiceDir for the OnionBalance backend instance.
	DefaultOBDir = "/var/lib/tor/flaron-ob-backend"

	defaultReconcileInterval = 30 * time.Second
	defaultPeerHTTPTimeout   = 10 * time.Second
	defaultKeyStagingTTL     = 30 * time.Second
	defaultOBPublishInterval = 5 * time.Minute
	defaultOBRetryInterval   = 30 * time.Second
	defaultOBMaxBackends     = 4
	defaultHSDirCacheTTL     = 15 * time.Minute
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

// OnionBalanceBackendStatus reports fetch/decryption health of a single
// OnionBalance backend node contributing introduction points.
type OnionBalanceBackendStatus struct {
	NodeID         string `json:"node_id"`
	BackendAddress string `json:"backend_address,omitempty"`
	Healthy        bool   `json:"healthy"`
	IntroPoints    int    `json:"intro_points"`
	LastFetchedAt  string `json:"last_fetched_at,omitempty"`
	Error          string `json:"error,omitempty"`
}

// OnionBalanceStatus reports live OnionBalance v3 coordinator status for a service.
type OnionBalanceStatus struct {
	Mode              string                      `json:"mode"`
	CoordinatorNodeID string                      `json:"coordinator_node_id"`
	BackendCount      int                         `json:"backend_count"`
	HealthyBackends   int                         `json:"healthy_backends"`
	IntroPointCount   int                         `json:"intro_point_count"`
	LastPublishedAt   string                      `json:"last_published_at,omitempty"`
	Backends          []OnionBalanceBackendStatus `json:"backends"`
}

func (s *OnionBalanceStatus) clone() *OnionBalanceStatus {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.Backends) > 0 {
		cp.Backends = make([]OnionBalanceBackendStatus, len(s.Backends))
		copy(cp.Backends, s.Backends)
	} else {
		cp.Backends = []OnionBalanceBackendStatus{}
	}
	return &cp
}

// ActiveServiceStatus reports runtime status of a single onion service on a node.
type ActiveServiceStatus struct {
	ID           string              `json:"id"`
	OnionAddress string              `json:"onion_address"`
	Active       bool                `json:"active"`
	Error        string              `json:"error,omitempty"`
	OnionBalance *OnionBalanceStatus `json:"onionbalance,omitempty"`
}

// NodeStatus reports a single edge node's Tor daemon & exit-list status,
// matching the canonical Admin REST JSON contract.
type NodeStatus struct {
	NodeID            string                `json:"node_id"`
	TorOnionEligible  string                `json:"tor_onion_eligible"`
	Connected         bool                  `json:"connected"`
	TorVersion        string                `json:"tor_version,omitempty"`
	SingleOnionMode   bool                  `json:"single_onion_mode"`
	OBBackendAddress  string                `json:"ob_backend_address,omitempty"`
	ActiveServices    []ActiveServiceStatus `json:"active_services"`
	ExitListCount     int                   `json:"exit_list_count"`
	ExitListUpdatedAt string                `json:"exit_list_updated_at,omitempty"`
	Error             string                `json:"error,omitempty"`
}

// ManagerConfig configures the Tor Manager.
type ManagerConfig struct {
	DataDir           string // e.g. "<dataDir>/tor"
	OBDir             string // Tor HiddenServiceDir for OB backend (default /var/lib/tor/flaron-ob-backend)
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

type obPublishState struct {
	configSig     string
	lastPublished time.Time
	lastAttempt   time.Time
	lastErr       string
	onionAddress  string
	revCounters   map[uint64]uint64 // time period -> last revision counter
	status        *OnionBalanceStatus
}

// Manager coordinates Tor Exit awareness, encrypted v3 onion key residency,
// ControlPort ADD_ONION/DEL_ONION lifecycle, native pure-Go OnionBalance v3
// descriptor aggregation/publishing, and clearnet/.onion HTTP handling.
type Manager struct {
	dataDir           string
	obDir             string
	nodeID            string
	store             *config.Store
	keyStore          *KeyStore
	control           *ControlClient
	exitList          *ExitList
	onionListenAddr   string
	peerResolver      PeerResolver
	peerClient        *http.Client
	reconcileEvery    time.Duration
	stagingTTL        time.Duration
	obPublishInterval time.Duration
	obRetryInterval   time.Duration
	logger            *slog.Logger

	mu              sync.RWMutex
	connected       bool
	torVersion      string
	singleOnionMode bool
	obBackendAddr   string
	lastControlErr  string
	running         map[string]runningOnion    // svc.Id -> runningOnion
	serviceErrors   map[string]string          // svc.Id -> last error
	stagedKeys      map[string]time.Time       // svc.Id -> staging expiry awaiting Raft commit
	obStates        map[string]*obPublishState // svc.Id -> OnionBalance coordinator state

	hsdirCacheValidAfter time.Time
	hsdirCacheFetchedAt  time.Time
	hsdirCache           []HSDirNode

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

	obDir := strings.TrimSpace(cfg.OBDir)
	if obDir == "" {
		obDir = DefaultOBDir
	}

	m := &Manager{
		dataDir:           cfg.DataDir,
		obDir:             obDir,
		nodeID:            cfg.NodeID,
		store:             cfg.Store,
		keyStore:          ks,
		control:           ctrl,
		exitList:          exitList,
		onionListenAddr:   strings.TrimSpace(cfg.OnionListenAddr),
		peerResolver:      cfg.PeerResolver,
		peerClient:        cfg.PeerHTTPClient,
		reconcileEvery:    reconcileEvery,
		stagingTTL:        defaultKeyStagingTTL,
		obPublishInterval: defaultOBPublishInterval,
		obRetryInterval:   defaultOBRetryInterval,
		logger:            logger,
		running:           make(map[string]runningOnion),
		serviceErrors:     make(map[string]string),
		stagedKeys:        make(map[string]time.Time),
		obStates:          make(map[string]*obPublishState),
		triggerCh:         make(chan struct{}, 1),
	}
	m.obBackendAddr = m.readLocalOBBackendAddress()
	return m, nil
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

type torNodeCandidate struct {
	id       string
	explicit bool
	hash     [32]byte
}

func (m *Manager) rankedCompliantNodes(svc *pb.OnionServiceConfig) []torNodeCandidate {
	if svc == nil || !svc.Enabled {
		return nil
	}
	nodes := m.store.ListEdgeNodes()
	if len(nodes) == 0 {
		if m.nodeID != "" {
			if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID); ok {
				return []torNodeCandidate{{
					id:   m.nodeID,
					hash: sha256.Sum256([]byte(svc.Id + "\x00" + m.nodeID)),
				}}
			}
		}
		return nil
	}

	var cands []torNodeCandidate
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
		cands = append(cands, torNodeCandidate{
			id:       n.Id,
			explicit: n.TorOnionEligible == pb.TriState_TRI_STATE_ENABLED,
			hash:     sha256.Sum256([]byte(svc.Id + "\x00" + n.Id)),
		})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].explicit != cands[j].explicit {
			return cands[i].explicit
		}
		return bytes.Compare(cands[i].hash[:], cands[j].hash[:]) > 0
	})
	return cands
}

// ResolveOnionBalanceNodes returns the compliant, eligible edge node IDs that
// serve as OnionBalance v3 backends for svc. If svc.OnionbalanceNodes is
// non-empty, returns its compliant eligible subset; otherwise returns the top 4
// compliant eligible HRW-ranked nodes.
func (m *Manager) ResolveOnionBalanceNodes(svc *pb.OnionServiceConfig) []string {
	if svc == nil || !svc.Enabled {
		return nil
	}
	ranked := m.rankedCompliantNodes(svc)
	if len(ranked) == 0 {
		return nil
	}
	if len(svc.OnionbalanceNodes) > 0 {
		allowed := make(map[string]struct{}, len(ranked))
		for _, c := range ranked {
			allowed[c.id] = struct{}{}
		}
		seen := make(map[string]struct{}, len(svc.OnionbalanceNodes))
		var out []string
		for _, rawID := range svc.OnionbalanceNodes {
			id := strings.TrimSpace(rawID)
			if id == "" {
				continue
			}
			if _, ok := allowed[id]; !ok {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
		return out
	}

	limit := defaultOBMaxBackends
	if len(ranked) < limit {
		limit = len(ranked)
	}
	out := make([]string, limit)
	for i := 0; i < limit; i++ {
		out[i] = ranked[i].id
	}
	return out
}

// ElectActiveNode deterministically elects a single compliant, eligible edge node
// to host svc (or act as the OnionBalance coordinator when onionbalance_enabled)
// using Rendezvous (HRW) hashing, preferring nodes explicitly marked
// tor_onion_eligible=enabled before unspecified nodes.
func (m *Manager) ElectActiveNode(svc *pb.OnionServiceConfig) string {
	ranked := m.rankedCompliantNodes(svc)
	if len(ranked) == 0 {
		return ""
	}
	if svc.OnionbalanceEnabled {
		if obNodes := m.ResolveOnionBalanceNodes(svc); len(obNodes) > 0 {
			obSet := make(map[string]struct{}, len(obNodes))
			for _, id := range obNodes {
				obSet[id] = struct{}{}
			}
			for _, c := range ranked {
				if _, ok := obSet[c.id]; ok {
					return c.id
				}
			}
		}
	}
	return ranked[0].id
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

	// 4. Probe Tor ControlPort and local OnionBalance backend hostname.
	localOBAddr := m.readLocalOBBackendAddress()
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
	m.obBackendAddr = localOBAddr
	if pingErr != nil {
		m.lastControlErr = pingErr.Error()
	} else {
		m.lastControlErr = ""
	}
	listenAddr := m.onionListenAddr
	m.mu.Unlock()

	services := m.store.ListOnionServices()
	desired := make(map[string]*pb.OnionServiceConfig, len(services))
	desiredOB := make(map[string]*pb.OnionServiceConfig)

	// 4b. Sync <dataDir>/ob_config for OnionBalance v3 backends on this node.
	obConfigChanged, obActiveCount, obConfigErr := m.syncOBConfig(services)
	if obConfigErr != nil {
		m.logger.Warn("tor: sync ob_config failed", "err", obConfigErr)
	} else if obConfigChanged && pingErr == nil && localOBAddr != "" {
		if obActiveCount == 0 {
			m.logger.Warn("tor: skipping SIGNAL HUP for empty ob_config to avoid upstream Tor SIGSEGV", "path", m.OBConfigPath())
		} else if err := m.control.SignalReload(ctx); err != nil {
			m.logger.Warn("tor: SIGNAL HUP after ob_config update failed", "err", err)
		}
	}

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
		if !svc.Enabled || !localEligible {
			continue
		}
		if svc.OnionbalanceEnabled {
			// OnionBalance services NEVER run standalone ADD_ONION; only the
			// elected compliant coordinator publishes the master superdescriptor.
			if m.ElectActiveNode(svc) == m.nodeID {
				desiredOB[svc.Id] = svc
			}
			continue
		}
		if m.ElectActiveNode(svc) == m.nodeID {
			desired[svc.Id] = svc
		}
	}

	// Clean up stale OnionBalance coordinator state for services no longer coordinated here.
	m.mu.Lock()
	for id := range m.obStates {
		if _, want := desiredOB[id]; !want {
			delete(m.obStates, id)
			delete(m.serviceErrors, id)
		}
	}
	m.mu.Unlock()

	if pingErr != nil {
		return
	}

	// 5. Remove standalone onions that are no longer desired (including any switched to OB).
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

	// 6. Register or rotate desired standalone onions via ADD_ONION.
	for id, svc := range desired {
		key, err := m.keyStore.Get(id)
		if err != nil {
			m.setServiceError(id, "private key not present on node")
			continue
		}

		m.mu.RLock()
		cur, isRunning := m.running[id]
		m.mu.RUnlock()

		if isRunning && cur.keyVersion == svc.KeyVersion && cur.onionAddress == key.OnionAddress {
			key.Zero()
			m.setServiceError(id, "")
			continue
		}
		if isRunning {
			m.stopRunningOnion(ctx, id)
		}
		if listenAddr == "" {
			key.Zero()
			m.setServiceError(id, "onion loopback listener not configured")
			continue
		}

		sid, err := m.control.AddOnion(ctx, key, 80, listenAddr, nonAnonymous)
		key.Zero()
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

	// 7. Reconcile OnionBalance v3 master superdescriptors on elected coordinator.
	for _, svc := range desiredOB {
		m.reconcileOnionBalanceService(ctx, svc, localOBAddr, singleOnion)
	}
}

func (m *Manager) readLocalOBBackendAddress() string {
	if strings.TrimSpace(m.obDir) == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(m.obDir, "hostname"))
	if err != nil {
		return ""
	}
	addr := strings.ToLower(strings.TrimSpace(string(raw)))
	if _, err := DecodeOnionAddress(addr); err != nil {
		return ""
	}
	return addr
}

// OBConfigPath returns the path to this node's managed OnionBalance ob_config file.
func (m *Manager) OBConfigPath() string {
	return filepath.Join(m.dataDir, "ob_config")
}

func (m *Manager) syncOBConfig(services []*pb.OnionServiceConfig) (changed bool, activeCount int, err error) {
	if strings.TrimSpace(m.dataDir) == "" {
		return false, 0, nil
	}
	addrSet := make(map[string]struct{})
	for _, svc := range services {
		if svc == nil || !svc.Enabled || !svc.OnionbalanceEnabled || strings.TrimSpace(svc.OnionAddress) == "" {
			continue
		}
		if ok, _ := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID); !ok {
			continue
		}
		inBackendSet := false
		for _, nodeID := range m.ResolveOnionBalanceNodes(svc) {
			if nodeID == m.nodeID {
				inBackendSet = true
				break
			}
		}
		if !inBackendSet {
			continue
		}
		addrSet[strings.ToLower(strings.TrimSpace(svc.OnionAddress))] = struct{}{}
	}

	addrs := make([]string, 0, len(addrSet))
	for a := range addrSet {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)

	var sb strings.Builder
	sb.WriteString("# Managed by Flaron OnionBalance v3\n")
	for _, a := range addrs {
		sb.WriteString("MasterOnionAddress ")
		sb.WriteString(a)
		sb.WriteByte('\n')
	}
	desiredBytes := []byte(sb.String())

	cfgPath := m.OBConfigPath()
	existing, readErr := os.ReadFile(cfgPath)
	if readErr == nil && bytes.Equal(existing, desiredBytes) {
		return false, len(addrs), nil
	}
	if errors.Is(readErr, os.ErrNotExist) && len(addrs) == 0 {
		// No OB services assigned to this node and no existing file to clear.
		return false, 0, nil
	}

	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		return false, len(addrs), err
	}
	tmp, err := os.CreateTemp(filepath.Dir(cfgPath), ".tmp-ob-config-*")
	if err != nil {
		return false, len(addrs), err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		return false, len(addrs), err
	}
	if _, err := tmp.Write(desiredBytes); err != nil {
		return false, len(addrs), err
	}
	if err := tmp.Sync(); err != nil {
		return false, len(addrs), err
	}
	if err := tmp.Close(); err != nil {
		return false, len(addrs), err
	}
	if err := os.Rename(tmpName, cfgPath); err != nil {
		return false, len(addrs), err
	}
	cleanup = false
	return true, len(addrs), nil
}

func (m *Manager) reconcileOnionBalanceService(ctx context.Context, svc *pb.OnionServiceConfig, localOBAddr string, localSingleOnion bool) {
	obNodes := m.ResolveOnionBalanceNodes(svc)
	configSig := svc.OnionAddress + "|" + strconv.FormatUint(svc.KeyVersion, 10) + "|" + strings.Join(obNodes, ",")

	pubInterval := m.obPublishInterval
	if pubInterval <= 0 {
		pubInterval = defaultOBPublishInterval
	}
	retryInterval := m.obRetryInterval
	if retryInterval <= 0 {
		retryInterval = defaultOBRetryInterval
	}

	now := time.Now().UTC()
	m.mu.RLock()
	st := m.obStates[svc.Id]
	needPublish := st == nil || st.configSig != configSig || st.lastPublished.IsZero() || now.Sub(st.lastPublished) >= pubInterval
	if !needPublish && st != nil && st.lastErr != "" && now.Sub(st.lastAttempt) >= retryInterval {
		needPublish = true
	}
	m.mu.RUnlock()

	if !needPublish {
		return
	}

	key, err := m.keyStore.Get(svc.Id)
	if err != nil {
		m.recordOBFailure(svc, obNodes, configSig, now, nil, "private key not present on coordinator node")
		return
	}
	defer key.Zero()

	// 1. Discover backend .onion addresses via local hostname + mTLS :4648 /internal/tor/status.
	backendAddrs := m.discoverOBBackendAddresses(ctx, obNodes, localOBAddr)

	// 2. Fetch & decrypt backend descriptors concurrently.
	type fetchResult struct {
		status      OnionBalanceBackendStatus
		intros      []IntroPoint
		singleOnion bool
	}
	results := make([]fetchResult, len(obNodes))
	var wg sync.WaitGroup
	for i, nodeID := range obNodes {
		wg.Add(1)
		go func(idx int, nID string) {
			defer wg.Done()
			addr := backendAddrs[nID]
			bst := OnionBalanceBackendStatus{
				NodeID:         nID,
				BackendAddress: addr,
			}
			if addr == "" {
				bst.Error = "backend onion address unavailable"
				results[idx] = fetchResult{status: bst}
				return
			}
			rawDesc, ferr := m.control.FetchDescriptor(ctx, addr)
			if ferr != nil {
				bst.Error = ferr.Error()
				results[idx] = fetchResult{status: bst}
				return
			}
			parsed, perr := ParseAndDecryptV3Descriptor(rawDesc, addr)
			if perr != nil {
				bst.Error = perr.Error()
				results[idx] = fetchResult{status: bst}
				return
			}
			if len(parsed.IntroPoints) == 0 {
				bst.Error = "backend descriptor has 0 introduction points"
				results[idx] = fetchResult{status: bst}
				return
			}
			intros := make([]IntroPoint, len(parsed.IntroPoints))
			for j, ip := range parsed.IntroPoints {
				ip.BackendID = nID
				intros[j] = ip
			}
			bst.Healthy = true
			bst.IntroPoints = len(intros)
			bst.LastFetchedAt = time.Now().UTC().Format(time.RFC3339)
			results[idx] = fetchResult{
				status:      bst,
				intros:      intros,
				singleOnion: parsed.SingleOnion,
			}
		}(i, nodeID)
	}
	wg.Wait()

	backendStatuses := make([]OnionBalanceBackendStatus, 0, len(results))
	var allIntros []IntroPoint
	healthyCount := 0
	anySingleOnion := localSingleOnion
	for _, r := range results {
		backendStatuses = append(backendStatuses, r.status)
		if r.status.Healthy {
			healthyCount++
			allIntros = append(allIntros, r.intros...)
			if r.singleOnion {
				anySingleOnion = true
			}
		}
	}

	if healthyCount == 0 || len(allIntros) == 0 {
		m.recordOBFailure(svc, obNodes, configSig, now, backendStatuses, "no healthy onionbalance backends with introduction points")
		return
	}

	// 3. Determine active HSDir time periods + SRV targets and publish master superdescriptor(s).
	validAfter, err := m.control.GetConsensusValidAfter(ctx)
	if err != nil {
		validAfter = now
	}
	curSRV, prevSRV, hasCur, hasPrev, srvErr := m.control.GetSharedRandomValues(ctx)
	if srvErr != nil {
		m.logger.Warn("tor: fetch shared random values failed; falling back to default HSPOST", "err", srvErr)
	}
	targets := ActiveTimePeriodTargets(validAfter, curSRV, prevSRV, hasCur, hasPrev)

	var hsdirs []HSDirNode
	if srvErr == nil && (hasCur || hasPrev) {
		hsdirs = m.getCachedHSDirNodes(ctx, validAfter)
		if len(hsdirs) == 0 {
			m.logger.Warn("tor: 0 eligible HSDir nodes resolved from consensus; falling back to default HSPOST without explicit SERVER=", "service", svc.Id, "valid_after", validAfter.Format(time.RFC3339))
		}
	}

	selectedCount := min(len(allIntros), MaxDescriptorIntroPoints)

	m.mu.Lock()
	curState := m.obStates[svc.Id]
	if curState == nil {
		curState = &obPublishState{revCounters: make(map[uint64]uint64)}
		m.obStates[svc.Id] = curState
	}
	if curState.revCounters == nil {
		curState.revCounters = make(map[uint64]uint64)
	}
	revs := make(map[uint64]uint64, len(targets))
	// Tor standalone ADD_ONION uses 48-bit Order-Preserving Encryption (<= 2^48-1)
	// for revision-counter (rend-spec-v3 §2.5.3). Offset by 2^48 so OnionBalance
	// superdescriptors always supersede prior standalone descriptors in the same TP
	// while remaining strictly monotonic across restarts and coordinator failovers.
	baseRev := (uint64(1) << 48) + uint64(now.Unix())
	for _, target := range targets {
		rev := baseRev
		if prev := curState.revCounters[target.PeriodNum]; rev <= prev {
			rev = prev + 1
		}
		curState.revCounters[target.PeriodNum] = rev
		revs[target.PeriodNum] = rev
	}
	m.mu.Unlock()

	var pubErrs []string
	publishedAny := false
	for _, target := range targets {
		descBody, berr := BuildMasterV3Descriptor(key, target.PeriodNum, DefaultTimePeriodLength, revs[target.PeriodNum], allIntros, anySingleOnion)
		if berr != nil {
			pubErrs = append(pubErrs, fmt.Sprintf("tp %d build: %v", target.PeriodNum, berr))
			continue
		}
		var servers []string
		if target.HasSRV && len(hsdirs) > 0 {
			if blindedPub, perr := BlindV3PublicKey(key.PublicKey, target.PeriodNum, DefaultTimePeriodLength); perr == nil {
				servers = ComputeResponsibleHSDirs(hsdirs, blindedPub, target.SRV, target.PeriodNum, DefaultTimePeriodLength, 2, 4)
			}
		}
		if perr := m.control.PostDescriptor(ctx, key.OnionAddress, descBody, servers...); perr != nil {
			pubErrs = append(pubErrs, fmt.Sprintf("tp %d post: %v", target.PeriodNum, perr))
			continue
		}
		publishedAny = true
	}

	pubAt := time.Now().UTC()
	obStatus := &OnionBalanceStatus{
		Mode:              "onionbalance",
		CoordinatorNodeID: m.nodeID,
		BackendCount:      len(obNodes),
		HealthyBackends:   healthyCount,
		IntroPointCount:   selectedCount,
		Backends:          backendStatuses,
	}
	if publishedAny {
		obStatus.LastPublishedAt = pubAt.Format(time.RFC3339)
	}

	errMsg := strings.Join(pubErrs, "; ")
	m.mu.Lock()
	state := m.obStates[svc.Id]
	if state == nil {
		state = &obPublishState{revCounters: make(map[uint64]uint64)}
		m.obStates[svc.Id] = state
	}
	state.configSig = configSig
	state.lastAttempt = pubAt
	state.onionAddress = key.OnionAddress
	state.status = obStatus
	state.lastErr = errMsg
	if publishedAny {
		state.lastPublished = pubAt
	}
	if errMsg != "" {
		m.serviceErrors[svc.Id] = errMsg
	} else {
		delete(m.serviceErrors, svc.Id)
	}
	m.mu.Unlock()
}

func (m *Manager) getCachedHSDirNodes(ctx context.Context, validAfter time.Time) []HSDirNode {
	now := time.Now().UTC()
	m.mu.RLock()
	if len(m.hsdirCache) > 0 && m.hsdirCacheValidAfter.Equal(validAfter) && now.Sub(m.hsdirCacheFetchedAt) < defaultHSDirCacheTTL {
		cached := make([]HSDirNode, len(m.hsdirCache))
		copy(cached, m.hsdirCache)
		m.mu.RUnlock()
		return cached
	}
	fallback := m.hsdirCache
	fallbackAge := now.Sub(m.hsdirCacheFetchedAt)
	m.mu.RUnlock()

	nodes, err := m.control.GetHSDirNodes(ctx)
	if err != nil {
		m.logger.Warn("tor: fetch consensus HSDir nodes failed; using fallback", "err", err)
		if len(fallback) > 0 && fallbackAge < time.Hour {
			cp := make([]HSDirNode, len(fallback))
			copy(cp, fallback)
			return cp
		}
		return nil
	}
	if len(nodes) > 0 {
		m.mu.Lock()
		m.hsdirCache = append([]HSDirNode(nil), nodes...)
		m.hsdirCacheValidAfter = validAfter
		m.hsdirCacheFetchedAt = now
		m.mu.Unlock()
	}
	return nodes
}

func (m *Manager) recordOBFailure(svc *pb.OnionServiceConfig, obNodes []string, configSig string, now time.Time, backends []OnionBalanceBackendStatus, errMsg string) {
	if backends == nil {
		backends = make([]OnionBalanceBackendStatus, 0, len(obNodes))
		for _, id := range obNodes {
			backends = append(backends, OnionBalanceBackendStatus{NodeID: id, Error: errMsg})
		}
	}
	m.mu.Lock()
	state := m.obStates[svc.Id]
	if state == nil {
		state = &obPublishState{revCounters: make(map[uint64]uint64)}
		m.obStates[svc.Id] = state
	}
	lastPubStr := ""
	if !state.lastPublished.IsZero() {
		lastPubStr = state.lastPublished.UTC().Format(time.RFC3339)
	}
	state.configSig = configSig
	state.lastAttempt = now
	state.lastErr = errMsg
	state.onionAddress = svc.OnionAddress
	state.status = &OnionBalanceStatus{
		Mode:              "onionbalance",
		CoordinatorNodeID: m.nodeID,
		BackendCount:      len(obNodes),
		HealthyBackends:   0,
		IntroPointCount:   0,
		LastPublishedAt:   lastPubStr,
		Backends:          backends,
	}
	m.serviceErrors[svc.Id] = errMsg
	m.mu.Unlock()
}

func (m *Manager) discoverOBBackendAddresses(ctx context.Context, nodeIDs []string, localOBAddr string) map[string]string {
	addrs := make(map[string]string, len(nodeIDs))
	if localOBAddr != "" && m.nodeID != "" {
		addrs[m.nodeID] = localOBAddr
	}
	if m.peerResolver == nil || m.peerClient == nil {
		return addrs
	}
	peerByID := make(map[string]PeerNode)
	for _, p := range m.peerResolver.ListPeers() {
		if p.ID != "" && strings.TrimSpace(p.InternalAddr) != "" {
			peerByID[p.ID] = p
		}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, id := range nodeIDs {
		if id == m.nodeID {
			continue
		}
		peer, ok := peerByID[id]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(p PeerNode) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, defaultPeerHTTPTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, peerBaseURL(p.InternalAddr)+InternalStatusPath, nil)
			if err != nil {
				return
			}
			resp, err := m.peerClient.Do(req)
			if err != nil {
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				return
			}
			var st NodeStatus
			if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&st); err != nil {
				return
			}
			addr := strings.ToLower(strings.TrimSpace(st.OBBackendAddress))
			if _, err := DecodeOnionAddress(addr); err != nil {
				return
			}
			mu.Lock()
			addrs[p.ID] = addr
			mu.Unlock()
		}(peer)
	}
	wg.Wait()
	return addrs
}

func (m *Manager) stopRunningOnion(ctx context.Context, id string) {
	m.mu.Lock()
	cur, ok := m.running[id]
	if ok {
		delete(m.running, id)
	}
	delete(m.obStates, id)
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
		OBBackendAddress:  m.obBackendAddr,
		ActiveServices:    make([]ActiveServiceStatus, 0, len(m.running)+len(m.obStates)),
		ExitListCount:     exitCount,
		ExitListUpdatedAt: exitUpdatedStr,
		Error:             m.lastControlErr,
	}
	emitted := make(map[string]struct{}, len(m.running)+len(m.obStates))
	for id, run := range m.running {
		emitted[id] = struct{}{}
		st.ActiveServices = append(st.ActiveServices, ActiveServiceStatus{
			ID:           id,
			OnionAddress: run.onionAddress,
			Active:       true,
		})
	}
	for id, ob := range m.obStates {
		if ob == nil {
			continue
		}
		emitted[id] = struct{}{}
		errMsg := m.serviceErrors[id]
		active := ob.status != nil && ob.status.HealthyBackends > 0 && ob.status.LastPublishedAt != "" && errMsg == ""
		st.ActiveServices = append(st.ActiveServices, ActiveServiceStatus{
			ID:           id,
			OnionAddress: ob.onionAddress,
			Active:       active,
			Error:        errMsg,
			OnionBalance: ob.status.clone(),
		})
	}
	for id, errMsg := range m.serviceErrors {
		if _, done := emitted[id]; done {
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
