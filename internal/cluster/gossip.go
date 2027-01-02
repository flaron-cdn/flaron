package cluster

import (
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/memberlist"
)

// DefaultGossipPort is the default UDP+TCP port used for plasma gossip.
// Chosen to sit alongside Raft (4647) and internal HTTP (4648) without
// colliding.
const DefaultGossipPort = 4649

// GossipConfig configures the plasma gossip transport.
type GossipConfig struct {
	// NodeID uniquely identifies this node in the gossip cluster. Must
	// match the node's Raft LocalID for trace/debug correlation.
	NodeID string

	// BindAddr is the "host:port" the gossip UDP+TCP listeners bind to.
	BindAddr string

	// AdvertiseAddr is the "host:port" other nodes use to reach this node.
	// Leave empty to advertise BindAddr (default memberlist behaviour).
	AdvertiseAddr string

	// Delegate receives gossip callbacks and feeds the local store.
	// Must implement memberlist.Delegate (plasma.Delegate does).
	Delegate memberlist.Delegate

	// SharedSecret seeds the symmetric encryption key used on the wire.
	// memberlist requires 16/24/32 bytes for AES-128/192/256. Any byte
	// slice is accepted here and normalised via SHA-256 down to 32 bytes.
	// Nodes sharing the same cluster must pass the same secret.
	SharedSecret []byte

	// Logger is the slog sink used for gossip events. Defaults to slog.Default().
	Logger *slog.Logger

	// PeerFilter optionally wraps the gossip TCP+UDP transport to silently drop
	// incoming packets and connections from unwhitelisted remote IPs.
	PeerFilter *PeerFilter
}

// Gossip owns a memberlist instance configured for Plasma delta propagation.
// It is safe to construct with a nil delegate for tests that only want to
// validate configuration, but production use must pass a real delegate.
type Gossip struct {
	ml     *memberlist.Memberlist
	cfg    GossipConfig
	logger *slog.Logger
}

// parseHostPort splits a "host:port" string into its components,
// using label in error messages for context.
func parseHostPort(addr, label string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("gossip: parse %s %q: %w", label, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("gossip: parse %s port %q: %w", label, portStr, err)
	}
	return host, port, nil
}

// NewGossip creates the gossip transport but does not join a cluster yet.
// Call Join afterwards to enter an existing cluster, or leave the peer list
// empty to operate as the seed node.
func NewGossip(cfg GossipConfig) (*Gossip, error) {
	if cfg.NodeID == "" {
		return nil, fmt.Errorf("gossip: NodeID is required")
	}
	if cfg.BindAddr == "" {
		cfg.BindAddr = fmt.Sprintf("0.0.0.0:%d", DefaultGossipPort)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	bindHost, bindPort, err := parseHostPort(cfg.BindAddr, "bind address")
	if err != nil {
		return nil, err
	}

	advHost, advPort := bindHost, bindPort
	if cfg.AdvertiseAddr != "" {
		advHost, advPort, err = parseHostPort(cfg.AdvertiseAddr, "advertise address")
		if err != nil {
			return nil, err
		}
	}

	mlCfg := memberlist.DefaultLANConfig()
	mlCfg.Name = cfg.NodeID
	mlCfg.BindAddr = bindHost
	mlCfg.BindPort = bindPort
	mlCfg.AdvertiseAddr = advHost
	mlCfg.AdvertisePort = advPort
	mlCfg.Delegate = cfg.Delegate
	mlCfg.Logger = nil
	mlCfg.LogOutput = slogWriterAdapter{cfg.Logger.With("component", "memberlist")}

	// Encrypt gossip with a symmetric key derived from the shared secret.
	// The cluster trust boundary is already established by Raft mTLS; this
	// is defence-in-depth against off-cluster traffic reaching the gossip
	// port. Tests that pass an empty secret get unencrypted transport.
	if len(cfg.SharedSecret) > 0 {
		sum := sha256.Sum256(cfg.SharedSecret)
		mlCfg.SecretKey = sum[:]
		mlCfg.GossipVerifyIncoming = true
		mlCfg.GossipVerifyOutgoing = true
	}

	if cfg.PeerFilter != nil {
		netTr, err := memberlist.NewNetTransport(&memberlist.NetTransportConfig{
			BindAddrs: []string{bindHost},
			BindPort:  bindPort,
			Logger:    log.New(mlCfg.LogOutput, "", 0),
		})
		if err != nil {
			return nil, fmt.Errorf("gossip: create net transport: %w", err)
		}
		mlCfg.Transport = newFilteredGossipTransport(netTr, cfg.PeerFilter)
	}

	ml, err := memberlist.Create(mlCfg)
	if err != nil {
		return nil, fmt.Errorf("gossip: create memberlist: %w", err)
	}

	return &Gossip{
		ml:     ml,
		cfg:    cfg,
		logger: cfg.Logger,
	}, nil
}

// Join contacts the given peer addresses and enters the cluster. Returns the
// number of peers successfully contacted. An empty or nil peer list is a
// no-op — the caller becomes the seed node. Missing peers are logged and
// skipped so a transiently unreachable node doesn't block startup.
func (g *Gossip) Join(peers []string) (int, error) {
	peers = g.filterSelf(peers)
	if len(peers) == 0 {
		g.logger.Info("plasma: gossip started as seed node",
			"node_id", g.cfg.NodeID, "bind", g.cfg.BindAddr)
		return 0, nil
	}

	n, err := g.ml.Join(peers)
	if err != nil {
		// memberlist.Join returns a multi-error that wraps every failed peer;
		// surface as a warning so the node still starts if any peer is down.
		g.logger.Warn("plasma: gossip join encountered errors",
			"node_id", g.cfg.NodeID, "peers", peers, "contacted", n, "err", err)
	}
	g.logger.Info("plasma: gossip started",
		"node_id", g.cfg.NodeID, "bind", g.cfg.BindAddr, "contacted", n, "peers", len(peers))
	return n, err
}

// NumMembers returns the current known cluster size (including this node).
// Exposed for health checks and tests.
func (g *Gossip) NumMembers() int {
	return g.ml.NumMembers()
}

// LiveNodeIDs returns a snapshot of NodeIDs currently considered alive by memberlist.
func (g *Gossip) LiveNodeIDs() map[string]bool {
	if g == nil || g.ml == nil {
		return nil
	}
	members := g.ml.Members()
	out := make(map[string]bool, len(members))
	for _, m := range members {
		if m != nil && m.Name != "" {
			out[m.Name] = true
		}
	}
	return out
}

// LocalNode returns the memberlist node entry for this process.
func (g *Gossip) LocalNode() *memberlist.Node {
	return g.ml.LocalNode()
}

// Shutdown leaves the cluster gracefully and stops the gossip transport.
// The Leave timeout is bounded so a slow network can't block shutdown.
func (g *Gossip) Shutdown() error {
	if g == nil || g.ml == nil {
		return nil
	}
	// Best-effort Leave with a bounded 2s timeout — propagate a graceful
	// goodbye to peers without ever blocking shutdown or SIGUSR2 handoff.
	if err := g.ml.Leave(2 * time.Second); err != nil {
		g.logger.Warn("plasma: gossip leave failed", "err", err)
	}
	return g.ml.Shutdown()
}

// PeersFromEdgeNodes turns the replicated edge-node registry into a gossip
// peer list, skipping this node's own entry. If an edge node has no known
// public IP the entry is dropped (there's nothing to dial).
func PeersFromEdgeNodes(nodes []*pb.EdgeNode, selfID string, port int) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || n.Id == selfID {
			continue
		}
		host := n.PublicIp
		if host == "" {
			host = n.PublicIpv6
			if host == "" {
				continue
			}
		}
		out = append(out, net.JoinHostPort(host, strconv.Itoa(port)))
	}
	return out
}

// filterSelf drops peer addresses that obviously point back at this node.
// memberlist tolerates this but emits noisy error logs.
func (g *Gossip) filterSelf(peers []string) []string {
	if len(peers) == 0 {
		return peers
	}
	nodeID, advertiseAddr, bindAddr := g.cfg.NodeID, g.cfg.AdvertiseAddr, g.cfg.BindAddr
	self := map[string]struct{}{}
	for _, addr := range []string{advertiseAddr, bindAddr} {
		if addr == "" {
			continue
		}
		self[addr] = struct{}{}
		if host, port, err := net.SplitHostPort(addr); err == nil {
			if host == "0.0.0.0" || host == "::" {
				self[net.JoinHostPort("127.0.0.1", port)] = struct{}{}
			}
		}
	}
	out := peers[:0]
	for _, p := range peers {
		if _, match := self[p]; match {
			continue
		}
		if strings.EqualFold(p, nodeID) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// slogWriterAdapter wraps a *slog.Logger so memberlist's LogOutput (a plain
// io.Writer) funnels through structured logging. memberlist lines are verbose
// enough that we emit them at debug level.
type slogWriterAdapter struct {
	logger *slog.Logger
}

var _ io.Writer = slogWriterAdapter{}

func (w slogWriterAdapter) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\n")
	if msg == "" {
		return len(p), nil
	}
	// memberlist prefixes every line with a level tag ("[ERR] ", "[WARN] ",
	// "[INFO] ", "[DEBUG] "). Map the first three to their slog equivalents
	// so operators see errors without cranking the global level to debug.
	switch {
	case strings.HasPrefix(msg, "[ERR] "):
		w.logger.Error(strings.TrimPrefix(msg, "[ERR] "))
	case strings.HasPrefix(msg, "[WARN] "):
		w.logger.Warn(strings.TrimPrefix(msg, "[WARN] "))
	case strings.HasPrefix(msg, "[INFO] "):
		w.logger.Info(strings.TrimPrefix(msg, "[INFO] "))
	default:
		w.logger.Debug(msg)
	}
	return len(p), nil
}

// filteredGossipTransport wraps memberlist.NetTransport to silently drop
// incoming UDP packets and immediately close incoming TCP connections from
// remote IPs not permitted by PeerFilter (zero reply bytes).
type filteredGossipTransport struct {
	inner    *memberlist.NetTransport
	filter   *PeerFilter
	packetCh chan *memberlist.Packet
	streamCh chan net.Conn
	done     chan struct{}
	once     sync.Once
}

var _ memberlist.NodeAwareTransport = (*filteredGossipTransport)(nil)

func newFilteredGossipTransport(inner *memberlist.NetTransport, filter *PeerFilter) *filteredGossipTransport {
	t := &filteredGossipTransport{
		inner:    inner,
		filter:   filter,
		packetCh: make(chan *memberlist.Packet),
		streamCh: make(chan net.Conn),
		done:     make(chan struct{}),
	}
	go t.pumpPackets()
	go t.pumpStreams()
	return t
}

func (t *filteredGossipTransport) pumpPackets() {
	in := t.inner.PacketCh()
	for {
		select {
		case <-t.done:
			return
		case pkt, ok := <-in:
			if !ok {
				return
			}
			if pkt == nil {
				continue
			}
			if !t.filter.AllowAddr(pkt.From) {
				if ip, ok := addrToNetip(pkt.From); ok {
					t.filter.logDrop("gossip-udp", ip)
				}
				continue
			}
			select {
			case t.packetCh <- pkt:
			case <-t.done:
				return
			}
		}
	}
}

func (t *filteredGossipTransport) pumpStreams() {
	in := t.inner.StreamCh()
	for {
		select {
		case <-t.done:
			return
		case conn, ok := <-in:
			if !ok {
				return
			}
			if conn == nil {
				continue
			}
			if !t.filter.AllowAddr(conn.RemoteAddr()) {
				if ip, ok := addrToNetip(conn.RemoteAddr()); ok {
					t.filter.logDrop("gossip-tcp", ip)
				}
				_ = conn.Close()
				continue
			}
			select {
			case t.streamCh <- conn:
			case <-t.done:
				_ = conn.Close()
				return
			}
		}
	}
}

func (t *filteredGossipTransport) FinalAdvertiseAddr(ip string, port int) (net.IP, int, error) {
	return t.inner.FinalAdvertiseAddr(ip, port)
}

func (t *filteredGossipTransport) WriteTo(b []byte, addr string) (time.Time, error) {
	return t.inner.WriteTo(b, addr)
}

func (t *filteredGossipTransport) WriteToAddress(b []byte, addr memberlist.Address) (time.Time, error) {
	return t.inner.WriteToAddress(b, addr)
}

func (t *filteredGossipTransport) PacketCh() <-chan *memberlist.Packet {
	return t.packetCh
}

func (t *filteredGossipTransport) DialTimeout(addr string, timeout time.Duration) (net.Conn, error) {
	return t.inner.DialTimeout(addr, timeout)
}

func (t *filteredGossipTransport) DialAddressTimeout(addr memberlist.Address, timeout time.Duration) (net.Conn, error) {
	return t.inner.DialAddressTimeout(addr, timeout)
}

func (t *filteredGossipTransport) StreamCh() <-chan net.Conn {
	return t.streamCh
}

func (t *filteredGossipTransport) Shutdown() error {
	var err error
	t.once.Do(func() {
		close(t.done)
		err = t.inner.Shutdown()
	})
	return err
}
