package cluster

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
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
}

// Node wraps a hashicorp/raft instance with the flaron FSM.
type Node struct {
	raft      *raft.Raft
	fsm       *FSM
	config    NodeConfig
	logger    *slog.Logger
	localAddr raft.ServerAddress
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

	transport, localAddr, err := createTransport(cfg, raftWriter)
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

	return &Node{
		raft:      r,
		fsm:       fsm,
		config:    cfg,
		logger:    cfg.Logger,
		localAddr: localAddr,
	}, nil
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
		fmt.Sscanf(v, "%d", &term)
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

// KnownNodeIDSet returns a NodeIDLister that reports whether a given node ID
// identifies a current cluster member. Membership is the union of: nodes in
// the active Raft configuration, and nodes registered in the edge node
// registry. Each call takes a fresh snapshot, so newly admitted members are
// visible to subsequent requests without restart.
func (n *Node) KnownNodeIDSet() NodeIDLister {
	ids := make(map[string]struct{})
	if future := n.raft.GetConfiguration(); future.Error() == nil {
		for _, srv := range future.Configuration().Servers {
			ids[string(srv.ID)] = struct{}{}
		}
	}
	for _, edge := range n.Store().ListEdgeNodes() {
		if edge.GetId() != "" {
			ids[edge.GetId()] = struct{}{}
		}
	}
	return NodeIDListerFunc(func(id string) bool {
		_, ok := ids[id]
		return ok
	})
}

// Shutdown gracefully shuts down the Raft node.
func (n *Node) Shutdown() error {
	future := n.raft.Shutdown()
	return future.Error()
}

func createTransport(cfg NodeConfig, logOutput *slogWriter) (raft.Transport, raft.ServerAddress, error) {
	var advertise net.Addr
	if cfg.AdvertiseAddr != "" {
		addr, err := net.ResolveTCPAddr("tcp", cfg.AdvertiseAddr)
		if err != nil {
			return nil, "", fmt.Errorf("resolve advertise addr %q: %w", cfg.AdvertiseAddr, err)
		}
		advertise = addr
	}

	if cfg.TLS != nil {
		tlsCfg, err := LoadTLSConfig(*cfg.TLS)
		if err != nil {
			return nil, "", fmt.Errorf("load TLS config: %w", err)
		}

		stream, err := newTLSStreamLayer(cfg.BindAddr, tlsCfg)
		if err != nil {
			return nil, "", fmt.Errorf("create TLS stream: %w", err)
		}

		transport := raft.NewNetworkTransport(stream, 3, 10*time.Second, logOutput)
		localAddr := raft.ServerAddress(stream.Addr().String())
		if advertise != nil {
			localAddr = raft.ServerAddress(advertise.String())
		}
		return transport, localAddr, nil
	}

	transport, err := raft.NewTCPTransport(cfg.BindAddr, advertise, 3, 10*time.Second, logOutput)
	if err != nil {
		return nil, "", fmt.Errorf("create transport: %w", err)
	}
	return transport, transport.LocalAddr(), nil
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
