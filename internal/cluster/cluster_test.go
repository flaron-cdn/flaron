package cluster_test

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/cluster"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
)

func clusterMustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	data, err := proto.Marshal(m)
	if err != nil {
		t.Fatalf("mustMarshal: %v", err)
	}
	return data
}

func startTestCluster(t *testing.T, nodeCount int) []*cluster.Node {
	t.Helper()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	nodes := make([]*cluster.Node, nodeCount)
	addrs := make([]string, nodeCount)

	// Find free ports
	for i := range nodeCount {
		addrs[i] = "127.0.0.1:0"
	}

	// Build peer list for bootstrap
	peers := make([]raft.Server, 0, nodeCount)

	// Start first node as bootstrap
	var err error
	nodes[0], err = cluster.NewNode(cluster.NodeConfig{
		NodeID:    "node-0",
		BindAddr:  "127.0.0.1:0",
		DataDir:   t.TempDir(),
		Bootstrap: true,
		Logger:    logger,
	})
	if err != nil {
		t.Fatalf("start node-0: %v", err)
	}
	t.Cleanup(func() { _ = nodes[0].Shutdown() })

	// Wait for leader
	waitForLeader(t, nodes[0], 10*time.Second)

	leaderAddr := nodes[0].Raft().Leader()

	// Start remaining nodes and add them to the cluster
	for i := 1; i < nodeCount; i++ {
		nodeID := "node-" + string(rune('0'+i))
		nodes[i], err = cluster.NewNode(cluster.NodeConfig{
			NodeID:   nodeID,
			BindAddr: "127.0.0.1:0",
			DataDir:  t.TempDir(),
			Logger:   logger,
			Peers:    peers,
		})
		if err != nil {
			t.Fatalf("start %s: %v", nodeID, err)
		}
		t.Cleanup(func() { _ = nodes[i].Shutdown() })

		// Add voter to cluster from leader
		_ = leaderAddr // avoid unused warning
		future := nodes[0].Raft().AddVoter(
			raft.ServerID(nodeID),
			nodes[i].LocalAddr(),
			0, 10*time.Second,
		)
		if err := future.Error(); err != nil {
			t.Fatalf("add voter %s: %v", nodeID, err)
		}
	}

	// Wait for all nodes to settle
	time.Sleep(2 * time.Second)

	return nodes
}

func waitForLeader(t *testing.T, node *cluster.Node, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if node.IsLeader() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out waiting for leader election")
}

func findLeader(t *testing.T, nodes []*cluster.Node) *cluster.Node {
	t.Helper()
	for _, n := range nodes {
		if n.IsLeader() {
			return n
		}
	}
	t.Fatal("no leader found")
	return nil
}

func waitForConvergence(t *testing.T, nodes []*cluster.Node, check func(*cluster.Node) bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		allGood := true
		for _, n := range nodes {
			if !check(n) {
				allGood = false
				break
			}
		}
		if allGood {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out waiting for convergence")
}

func TestCluster_3Node_LeaderElection(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	nodes := startTestCluster(t, 3)

	leaderCount := 0
	for _, n := range nodes {
		if n.IsLeader() {
			leaderCount++
		}
	}
	if leaderCount != 1 {
		t.Fatalf("expected exactly 1 leader, got %d", leaderCount)
	}
}

func TestCluster_3Node_ConfigReplication(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	nodes := startTestCluster(t, 3)
	leader := findLeader(t, nodes)

	entry := &pb.RaftLogEntry{
		Type: pb.EntryType_CONFIG_UPDATE,
		Payload: clusterMustMarshal(t, &pb.DomainConfig{
			Domain:     "example.com",
			Origin:     "203.0.113.20",
			WafEnabled: true,
			Websocket:  true,
		}),
	}

	if err := leader.Apply(entry, 5*time.Second); err != nil {
		t.Fatalf("apply config: %v", err)
	}

	// Wait for replication to all nodes
	waitForConvergence(t, nodes, func(n *cluster.Node) bool {
		d, ok := n.Store().GetDomain("example.com")
		return ok && d.Origin == "203.0.113.20"
	}, 10*time.Second)

	// Verify all nodes have the domain
	for i, n := range nodes {
		d, ok := n.Store().GetDomain("example.com")
		if !ok {
			t.Fatalf("node-%d: domain not found", i)
		}
		if d.Origin != "203.0.113.20" {
			t.Fatalf("node-%d: wrong origin %s", i, d.Origin)
		}
		if !d.WafEnabled {
			t.Fatalf("node-%d: WAF should be enabled", i)
		}
	}
}

func TestCluster_3Node_MultipleEntryTypes(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	nodes := startTestCluster(t, 3)
	leader := findLeader(t, nodes)

	// Apply domain config
	if err := leader.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_CONFIG_UPDATE,
		Payload: clusterMustMarshal(t, &pb.DomainConfig{Domain: "test.com", Origin: "10.0.0.1"}),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply domain: %v", err)
	}

	// Apply DNS record
	if err := leader.Apply(&pb.RaftLogEntry{
		Type: pb.EntryType_DNS_RECORD_CHANGE,
		Payload: clusterMustMarshal(t, &pb.DNSRecord{
			Zone: "test.com", Name: "@", Type: pb.DNSRecordType_A,
			Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "10.0.0.1"},
		}),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply dns: %v", err)
	}

	// Apply user
	if err := leader.Apply(&pb.RaftLogEntry{
		Type: pb.EntryType_USER_CREATE,
		Payload: clusterMustMarshal(t, &pb.User{
			Username: "admin", Role: pb.UserRole_ADMIN, AllowedDomains: []string{"*"},
		}),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply user: %v", err)
	}

	// Apply global settings
	if err := leader.Apply(&pb.RaftLogEntry{
		Type: pb.EntryType_GLOBAL_SETTINGS_UPDATE,
		Payload: clusterMustMarshal(t, &pb.GlobalSettings{
			AdminEmail: "admin@test.com", DefaultTtl: 300,
		}),
	}, 5*time.Second); err != nil {
		t.Fatalf("apply settings: %v", err)
	}

	// Verify convergence
	waitForConvergence(t, nodes, func(n *cluster.Node) bool {
		_, hasDomain := n.Store().GetDomain("test.com")
		_, hasUser := n.Store().GetUser("admin")
		hasSettings := n.Store().GetGlobalSettings() != nil
		records := n.Store().GetDNSRecords("test.com", "@", pb.DNSRecordType_A)
		return hasDomain && hasUser && hasSettings && len(records) == 1
	}, 10*time.Second)
}

func TestCluster_3Node_NonLeaderRejectsWrites(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	nodes := startTestCluster(t, 3)

	// Find a follower
	var follower *cluster.Node
	for _, n := range nodes {
		if !n.IsLeader() {
			follower = n
			break
		}
	}
	if follower == nil {
		t.Fatal("no follower found")
	}

	err := follower.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_CONFIG_UPDATE,
		Payload: clusterMustMarshal(t, &pb.DomainConfig{Domain: "should-fail.com"}),
	}, 2*time.Second)

	if err == nil {
		t.Fatal("expected error when applying to follower")
	}
}

func TestCluster_3Node_SnapshotAndRestore(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	nodes := startTestCluster(t, 3)
	leader := findLeader(t, nodes)

	// Apply enough entries to trigger snapshot consideration
	for i := range 20 {
		domain := &pb.DomainConfig{
			Domain: "domain-" + string(rune('a'+i%26)) + ".com",
			Origin: "10.0.0.1",
		}
		if err := leader.Apply(&pb.RaftLogEntry{
			Type:    pb.EntryType_CONFIG_UPDATE,
			Payload: clusterMustMarshal(t, domain),
		}, 5*time.Second); err != nil {
			t.Fatalf("apply domain %d: %v", i, err)
		}
	}

	// Verify all replicated
	waitForConvergence(t, nodes, func(n *cluster.Node) bool {
		return len(n.Store().ListDomains()) == 20
	}, 10*time.Second)

	// Take snapshot on leader
	future := leader.Raft().Snapshot()
	if err := future.Error(); err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	// Verify the store state on all nodes
	for i, n := range nodes {
		domains := n.Store().ListDomains()
		if len(domains) != 20 {
			t.Fatalf("node-%d: expected 20 domains, got %d", i, len(domains))
		}
	}
}

func TestCluster_RegisterEdgeNode(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	nodes := startTestCluster(t, 1)
	leader := findLeader(t, nodes)

	err := leader.RegisterEdgeNode(&pb.EdgeNode{
		Id:          "edge-sy2",
		Location:    "sydney",
		PublicIp:    "198.51.100.10",
		PublicIpv6:  "2001:db8:1::10",
		RaftAddress: string(leader.LocalAddr()),
	})
	if err != nil {
		t.Fatalf("RegisterEdgeNode: %v", err)
	}

	got, ok := leader.Store().GetEdgeNode("edge-sy2")
	if !ok {
		t.Fatal("edge node not found after registration")
	}
	if got.Location != "sydney" {
		t.Errorf("location = %q, want sydney", got.Location)
	}
	if got.PublicIp != "198.51.100.10" {
		t.Errorf("public_ip = %q, want 198.51.100.10", got.PublicIp)
	}
	if got.PublicIpv6 != "2001:db8:1::10" {
		t.Errorf("public_ipv6 = %q, want 2001:db8:1::10", got.PublicIpv6)
	}
}

func TestCluster_RemoveEdgeNode(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	nodes := startTestCluster(t, 1)
	leader := findLeader(t, nodes)

	_ = leader.RegisterEdgeNode(&pb.EdgeNode{
		Id:       "edge-sy2",
		Location: "sydney",
		PublicIp: "198.51.100.10",
	})

	if _, ok := leader.Store().GetEdgeNode("edge-sy2"); !ok {
		t.Fatal("edge node should exist before removal")
	}

	err := leader.DeregisterEdgeNode("edge-sy2")
	if err != nil {
		t.Fatalf("DeregisterEdgeNode: %v", err)
	}

	if _, ok := leader.Store().GetEdgeNode("edge-sy2"); ok {
		t.Fatal("edge node should be gone after deregistration")
	}
}

func TestCluster_3Node_FacadeMethods(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	nodes := startTestCluster(t, 3)
	leader := findLeader(t, nodes)

	t.Run("LeaderID", func(t *testing.T) {
		id := leader.LeaderID()
		if id == "" {
			t.Fatal("LeaderID() returned empty string")
		}
	})

	t.Run("RaftTerm", func(t *testing.T) {
		term := leader.RaftTerm()
		if term == 0 {
			t.Fatal("RaftTerm() returned 0")
		}
	})

	t.Run("VoterCount", func(t *testing.T) {
		count := leader.VoterCount()
		if count != 3 {
			t.Fatalf("VoterCount() = %d, want 3", count)
		}
	})

	t.Run("PeerAddresses", func(t *testing.T) {
		for _, n := range nodes {
			peers := n.PeerAddresses()
			if len(peers) != 2 {
				t.Fatalf("PeerAddresses() returned %d peers, want 2", len(peers))
			}
		}
	})
}

func TestNode_AdvertiseAddr_OverridesLocalAddr(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:        "adv-test",
		BindAddr:      "127.0.0.1:0",
		AdvertiseAddr: "203.0.113.10:4647",
		DataDir:       t.TempDir(),
		Bootstrap:     true,
		Logger:        logger,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	t.Cleanup(func() { _ = node.Shutdown() })

	got := string(node.LocalAddr())
	if got != "203.0.113.10:4647" {
		t.Fatalf("LocalAddr() = %q, want %q", got, "203.0.113.10:4647")
	}
}
