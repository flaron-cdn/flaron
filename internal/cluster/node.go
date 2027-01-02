package cluster

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"
	"google.golang.org/protobuf/proto"
)

// NodeConfig holds configuration for a Raft cluster node.
type NodeConfig struct {
	NodeID        string
	BindAddr      string
	AdvertiseAddr string // If set, used as the Raft advertised address instead of BindAddr.
	DataDir       string
	Bootstrap     bool
	Peers         []raft.Server
	Logger        *slog.Logger
	TLS           *TLSConfig
	PeerFilter    *PeerFilter
}

// Node wraps a hashicorp/raft instance with the flaron FSM.
type Node struct {
	raft         *raft.Raft
	fsm          *FSM
	boltStore    *raftboltdb.BoltStore
	config       NodeConfig
	logger       *slog.Logger
	localAddr    raft.ServerAddress
	peerFilter   *PeerFilter
	peerSyncCh   chan struct{}
	peerSyncStop chan struct{}
	peerSyncOnce sync.Once
}

func NewNode(cfg NodeConfig) (*Node, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	store := config.NewStore()
	fsm := NewFSM(store, cfg.Logger)

	raftConfig := raft.DefaultConfig()
	raftConfig.LocalID = raft.ServerID(cfg.NodeID)
	raftConfig.HeartbeatTimeout = 1500 * time.Millisecond
	raftConfig.ElectionTimeout = 3000 * time.Millisecond
	raftConfig.CommitTimeout = 100 * time.Millisecond
	raftConfig.SnapshotInterval = 5 * time.Minute
	raftConfig.SnapshotThreshold = 512
	raftConfig.TrailingLogs = 1024
	raftConfig.LogOutput = &slogWriter{logger: cfg.Logger.With("component", "raft")}

	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	boltPath := filepath.Join(cfg.DataDir, "raft.db")
	boltStore, err := raftboltdb.NewBoltStore(boltPath)
	if err != nil {
		return nil, fmt.Errorf("create bolt store: %w", err)
	}

	raftWriter := &slogWriter{logger: cfg.Logger.With("component", "raft")}
	snapshotStore, err := raft.NewFileSnapshotStore(cfg.DataDir, 2, raftWriter)
	if err != nil {
		return nil, fmt.Errorf("create snapshot store: %w", err)
	}

	transport, localAddr, tlsLayer, err := createTransport(cfg, raftWriter)
	if err != nil {
		return nil, err
	}

	r, err := raft.NewRaft(raftConfig, fsm, boltStore, boltStore, snapshotStore, transport)
	if err != nil {
		return nil, fmt.Errorf("create raft: %w", err)
	}

	if cfg.Bootstrap {
		servers := []raft.Server{
			{
				ID:      raft.ServerID(cfg.NodeID),
				Address: localAddr,
			},
		}
		servers = append(servers, cfg.Peers...)

		future := r.BootstrapCluster(raft.Configuration{Servers: servers})
		if err := future.Error(); err != nil && err != raft.ErrCantBootstrap {
			return nil, fmt.Errorf("bootstrap: %w", err)
		}
	}

	node := &Node{
		raft:         r,
		fsm:          fsm,
		boltStore:    boltStore,
		config:       cfg,
		logger:       cfg.Logger,
		localAddr:    localAddr,
		peerFilter:   cfg.PeerFilter,
		peerSyncCh:   make(chan struct{}, 1),
		peerSyncStop: make(chan struct{}),
	}

	if tlsLayer != nil {
		tlsLayer.SetPeerCNChecker(func(cn string) bool {
			if cn == node.config.NodeID {
				return true
			}
			future := node.raft.GetConfiguration()
			if future.Error() != nil {
				return false
			}
			servers := future.Configuration().Servers
			if len(servers) == 0 {
				// Unbootstrapped joining follower receiving initial AppendEntries
				// before its first Raft configuration replicates.
				return true
			}
			for _, srv := range servers {
				if string(srv.ID) == cn {
					return true
				}
			}
			return false
		})
	}

	if cfg.PeerFilter != nil {
		node.syncPeerFilter()
		go node.peerSyncLoop()
		fsm.SetPeerAllowlistChangeFunc(func() {
			// Coalesce async syncs off the Raft FSM goroutine so Restore/Apply
			// never deadlocks calling raft.GetConfiguration() synchronously.
			select {
			case node.peerSyncCh <- struct{}{}:
			default:
			}
		})
	}

	return node, nil
}

func (n *Node) peerSyncLoop() {
	for {
		select {
		case <-n.peerSyncStop:
			return
		case <-n.peerSyncCh:
			n.syncPeerFilter()
		}
	}
}

// PeerFilter returns the node's in-process cluster peer IP allowlist, if configured.
func (n *Node) PeerFilter() *PeerFilter {
	return n.peerFilter
}

// SyncPeerFilter refreshes the node's PeerFilter from both the current Raft
// voter configuration and the FSM config store (EdgeNodes + AllowedPeers).
func (n *Node) SyncPeerFilter() {
	n.syncPeerFilter()
}

func (n *Node) syncPeerFilter() {
	if n == nil || n.peerFilter == nil {
		return
	}
	if future := n.raft.GetConfiguration(); future.Error() == nil {
		addrs := make([]string, 0, len(future.Configuration().Servers))
		for _, srv := range future.Configuration().Servers {
			if srv.Address != "" {
				addrs = append(addrs, string(srv.Address))
			}
		}
		n.peerFilter.SetVoterAddrs(addrs)
	}
	n.peerFilter.SyncFromStore(n.fsm.Store())
}

func (n *Node) Raft() *raft.Raft {
	return n.raft
}

func (n *Node) FSM() *FSM {
	return n.fsm
}

func (n *Node) Store() *config.Store {
	return n.fsm.Store()
}

// LocalAddr returns the Raft transport's bound address (useful when binding to :0).
func (n *Node) LocalAddr() raft.ServerAddress {
	return n.localAddr
}

// LocalID returns this node's Raft ServerID — used by the UI and status API to
// identify which node is serving the current request.
func (n *Node) LocalID() string {
	return n.config.NodeID
}

// Apply proposes a log entry to the Raft cluster. Only succeeds on the leader.
func (n *Node) Apply(entry *pb.RaftLogEntry, timeout time.Duration) error {
	data, err := proto.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal entry: %w", err)
	}
	future := n.raft.Apply(data, timeout)
	if err := future.Error(); err != nil {
		return fmt.Errorf("raft apply: %w", err)
	}
	if resp := future.Response(); resp != nil {
		if err, ok := resp.(error); ok {
			return err
		}
	}
	return nil
}

// RaftState returns the current Raft state as a string (Leader, Follower, Candidate, Shutdown).
func (n *Node) RaftState() string {
	return n.raft.State().String()
}

// IsLeader returns true if this node is the Raft leader.
func (n *Node) IsLeader() bool {
	return n.raft.State() == raft.Leader
}

// LeaderAddress returns the address of the current leader.
func (n *Node) LeaderAddress() string {
	addr, _ := n.raft.LeaderWithID()
	return string(addr)
}

// AddVoter requests the leader to add a new voter to the cluster.
func (n *Node) AddVoter(id string, addr raft.ServerAddress) error {
	future := n.raft.AddVoter(raft.ServerID(id), addr, 0, 30*time.Second)
	if err := future.Error(); err != nil {
		return fmt.Errorf("add voter %s at %s: %w", id, addr, err)
	}
	return nil
}

// GetEdgeNode looks up an EdgeNode by id from the replicated registry.
// Returns the entry and true if found, or nil and false otherwise.
func (n *Node) GetEdgeNode(id string) (*pb.EdgeNode, bool) {
	return n.Store().GetEdgeNode(id)
}

// RegisterEdgeNode proposes a NODE_JOIN entry to register this node in the
// cluster's edge node registry. Idempotent — updates existing entries.
func (n *Node) RegisterEdgeNode(edge *pb.EdgeNode) error {
	payload, err := proto.Marshal(edge)
	if err != nil {
		return fmt.Errorf("marshal edge node: %w", err)
	}
	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_NODE_JOIN,
		Payload: payload,
	}
	return n.Apply(entry, 10*time.Second)
}

// DeregisterEdgeNode proposes a NODE_LEAVE entry to remove an edge node
// from the cluster's registry. DNS stops routing to it automatically.
func (n *Node) DeregisterEdgeNode(id string) error {
	payload, err := proto.Marshal(&pb.EdgeNode{Id: id})
	if err != nil {
		return fmt.Errorf("marshal edge node id: %w", err)
	}
	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_NODE_LEAVE,
		Payload: payload,
	}
	return n.Apply(entry, 10*time.Second)
}

// AddAllowedPeer proposes an ALLOWED_PEER_ADD Raft entry authorizing ip/CIDR
// across all cluster nodes.
func (n *Node) AddAllowedPeer(peer *pb.AllowedPeer) error {
	if peer == nil {
		return fmt.Errorf("allowed peer is required")
	}
	canonical, _, err := config.NormalizePeerIP(peer.Ip)
	if err != nil {
		return err
	}
	cp := &pb.AllowedPeer{
		Ip:      canonical,
		Label:   peer.Label,
		AddedAt: peer.AddedAt,
		AddedBy: peer.AddedBy,
	}
	payload, err := proto.Marshal(cp)
	if err != nil {
		return fmt.Errorf("marshal allowed peer: %w", err)
	}
	return n.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_ALLOWED_PEER_ADD,
		Payload: payload,
	}, 10*time.Second)
}

// RemoveAllowedPeer proposes an ALLOWED_PEER_REMOVE Raft entry revoking an
// authorized peer IP/CIDR across all cluster nodes.
func (n *Node) RemoveAllowedPeer(ip string) error {
	canonical, _, err := config.NormalizePeerIP(ip)
	if err != nil {
		return err
	}
	payload, err := proto.Marshal(&pb.AllowedPeer{Ip: canonical})
	if err != nil {
		return fmt.Errorf("marshal allowed peer remove: %w", err)
	}
	return n.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_ALLOWED_PEER_REMOVE,
		Payload: payload,
	}, 10*time.Second)
}

// SetAuroraMap proposes an AURORA_MAP_SET Raft entry for a domain lookup map.
func (n *Node) SetAuroraMap(m *pb.AuroraMapEntry) error {
	if m == nil || m.Domain == "" || m.Name == "" {
		return fmt.Errorf("aurora map requires domain and name")
	}
	payload, err := proto.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal aurora map: %w", err)
	}
	return n.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_AURORA_MAP_SET,
		Payload: payload,
	}, 10*time.Second)
}

// DeleteAuroraMap proposes an AURORA_MAP_DELETE Raft entry for a domain lookup map.
func (n *Node) DeleteAuroraMap(domain, name string) error {
	if domain == "" || name == "" {
		return fmt.Errorf("aurora map delete requires domain and name")
	}
	payload, err := proto.Marshal(&pb.AuroraMapEntry{Domain: domain, Name: name})
	if err != nil {
		return fmt.Errorf("marshal aurora map delete: %w", err)
	}
	return n.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_AURORA_MAP_DELETE,
		Payload: payload,
	}, 10*time.Second)
}

// SetQuasarClusterConfig proposes a QUASAR_CLUSTER_CONFIG_SET Raft entry.
func (n *Node) SetQuasarClusterConfig(cfg *pb.QuasarClusterConfig) error {
	if cfg == nil {
		return fmt.Errorf("quasar cluster config is required")
	}
	payload, err := proto.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal quasar cluster config: %w", err)
	}
	return n.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_QUASAR_CLUSTER_CONFIG_SET,
		Payload: payload,
	}, 10*time.Second)
}

// SetMitigation proposes a MITIGATION_SET Raft entry for a dynamic security mitigation rule.
func (n *Node) SetMitigation(rule *pb.MitigationRule) error {
	if rule == nil || rule.Id == "" {
		return fmt.Errorf("mitigation rule requires id")
	}
	payload, err := proto.Marshal(rule)
	if err != nil {
		return fmt.Errorf("marshal mitigation rule: %w", err)
	}
	return n.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_MITIGATION_SET,
		Payload: payload,
	}, 10*time.Second)
}

// DeleteMitigation proposes a MITIGATION_DELETE Raft entry removing a dynamic mitigation rule.
func (n *Node) DeleteMitigation(id string) error {
	if id == "" {
		return fmt.Errorf("mitigation id is required")
	}
	payload, err := proto.Marshal(&pb.MitigationRule{Id: id})
	if err != nil {
		return fmt.Errorf("marshal mitigation delete: %w", err)
	}
	return n.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_MITIGATION_DELETE,
		Payload: payload,
	}, 10*time.Second)
}

// AddTrustedOriginCA proposes a TRUSTED_CA_ADD Raft entry for a private origin CA issuer.
func (n *Node) AddTrustedOriginCA(ca *pb.TrustedOriginCA) error {
	if ca == nil || ca.Id == "" {
		return fmt.Errorf("trusted origin ca requires id")
	}
	payload, err := proto.Marshal(ca)
	if err != nil {
		return fmt.Errorf("marshal trusted origin ca: %w", err)
	}
	return n.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_TRUSTED_CA_ADD,
		Payload: payload,
	}, 10*time.Second)
}

// DeleteTrustedOriginCA proposes a TRUSTED_CA_DELETE Raft entry removing a trusted private origin CA.
func (n *Node) DeleteTrustedOriginCA(id string) error {
	if id == "" {
		return fmt.Errorf("trusted origin ca id is required")
	}
	payload, err := proto.Marshal(&pb.TrustedOriginCA{Id: id})
	if err != nil {
		return fmt.Errorf("marshal trusted origin ca delete: %w", err)
	}
	return n.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_TRUSTED_CA_DELETE,
		Payload: payload,
	}, 10*time.Second)
}

// LeaderID returns the ServerID of the current Raft leader.
func (n *Node) LeaderID() string {
	_, id := n.raft.LeaderWithID()
	return string(id)
}

// RaftTerm returns the current Raft term.
func (n *Node) RaftTerm() uint64 {
	stats := n.raft.Stats()
	var term uint64
	if v, ok := stats["term"]; ok {
		_, _ = fmt.Sscanf(v, "%d", &term)
	}
	return term
}

// VoterCount returns the number of voters in the current Raft configuration.
func (n *Node) VoterCount() int {
	future := n.raft.GetConfiguration()
	if err := future.Error(); err != nil {
		return 0
	}
	count := 0
	for _, srv := range future.Configuration().Servers {
		if srv.Suffrage == raft.Voter {
			count++
		}
	}
	return count
}

// PeerAddresses returns the internal HTTP addresses of all other Raft voters.
func (n *Node) PeerAddresses() []string {
	future := n.raft.GetConfiguration()
	if err := future.Error(); err != nil {
		return nil
	}

	localID := n.config.NodeID
	var addrs []string
	for _, srv := range future.Configuration().Servers {
		if string(srv.ID) == localID {
			continue
		}
		addrs = append(addrs, InternalAddrFromRaft(string(srv.Address)))
	}
	return addrs
}

// PeerInternalAddresses returns a map of NodeID -> internal :4648 HTTP address
// for all other members in the Raft configuration.
func (n *Node) PeerInternalAddresses() map[string]string {
	future := n.raft.GetConfiguration()
	if err := future.Error(); err != nil {
		return nil
	}
	localID := n.config.NodeID
	peers := make(map[string]string)
	for _, srv := range future.Configuration().Servers {
		id := string(srv.ID)
		if id == localID {
			continue
		}
		peers[id] = InternalAddrFromRaft(string(srv.Address))
	}
	return peers
}

// LeaderInternalAddress returns the current Raft leader's internal :4648 HTTP address,
// or "" if no leader is currently known.
func (n *Node) LeaderInternalAddress() string {
	addr := n.LeaderAddress()
	if addr == "" {
		return ""
	}
	return InternalAddrFromRaft(addr)
}

// KnownNodeIDSet returns a NodeIDLister that reports whether a given node ID
// identifies an active member in the current Raft configuration. Self-registered
// EdgeNode records are intentionally excluded so removed/revoked peers cannot
// regain cluster privileges by re-registering.
func (n *Node) KnownNodeIDSet() NodeIDLister {
	ids := make(map[string]struct{})
	if future := n.raft.GetConfiguration(); future.Error() == nil {
		for _, srv := range future.Configuration().Servers {
			ids[string(srv.ID)] = struct{}{}
		}
	}
	return NodeIDListerFunc(func(id string) bool {
		_, ok := ids[id]
		return ok
	})
}

// Shutdown gracefully shuts down the Raft node and closes the underlying
// BoltDB log/stable store so its exclusive file lock is released immediately
// (required for in-place SIGUSR2 handoff before the parent finishes draining).
func (n *Node) Shutdown() error {
	n.peerSyncOnce.Do(func() {
		if n.peerSyncStop != nil {
			close(n.peerSyncStop)
		}
	})
	future := n.raft.Shutdown()
	err := future.Error()
	if n.boltStore != nil {
		if closeErr := n.boltStore.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}
	return err
}

func createTransport(cfg NodeConfig, logOutput *slogWriter) (raft.Transport, raft.ServerAddress, *tlsStreamLayer, error) {
	var advertise net.Addr
	if cfg.AdvertiseAddr != "" {
		addr, err := net.ResolveTCPAddr("tcp", cfg.AdvertiseAddr)
		if err != nil {
			return nil, "", nil, fmt.Errorf("resolve advertise addr %q: %w", cfg.AdvertiseAddr, err)
		}
		advertise = addr
	}

	if cfg.TLS != nil {
		tlsCfg, err := LoadTLSConfig(*cfg.TLS)
		if err != nil {
			return nil, "", nil, fmt.Errorf("load TLS config: %w", err)
		}

		stream, err := newTLSStreamLayer(cfg.BindAddr, tlsCfg, cfg.PeerFilter)
		if err != nil {
			return nil, "", nil, fmt.Errorf("create TLS stream: %w", err)
		}

		transport := raft.NewNetworkTransport(stream, 3, 10*time.Second, logOutput)
		localAddr := raft.ServerAddress(stream.Addr().String())
		if advertise != nil {
			localAddr = raft.ServerAddress(advertise.String())
		}
		return transport, localAddr, stream, nil
	}

	if cfg.PeerFilter != nil {
		stream, err := newPlainStreamLayer(cfg.BindAddr, advertise, cfg.PeerFilter)
		if err != nil {
			return nil, "", nil, fmt.Errorf("create filtered tcp stream: %w", err)
		}
		transport := raft.NewNetworkTransport(stream, 3, 10*time.Second, logOutput)
		return transport, raft.ServerAddress(stream.Addr().String()), nil, nil
	}

	transport, err := raft.NewTCPTransport(cfg.BindAddr, advertise, 3, 10*time.Second, logOutput)
	if err != nil {
		return nil, "", nil, fmt.Errorf("create transport: %w", err)
	}
	return transport, transport.LocalAddr(), nil, nil
}

// slogWriter adapts slog.Logger to io.Writer for Raft's log output.
type slogWriter struct {
	logger *slog.Logger
}

func (w *slogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\n")
	if msg != "" {
		w.logger.Debug(msg)
	}
	return len(p), nil
}
