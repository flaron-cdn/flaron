package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
)

type mockClusterInfo struct {
	localID    string
	state      string
	leaderID   string
	leaderAddr string
	term       uint64
	voters     int
	peers      []string
}

func (m *mockClusterInfo) LocalID() string         { return m.localID }
func (m *mockClusterInfo) RaftState() string       { return m.state }
func (m *mockClusterInfo) LeaderID() string        { return m.leaderID }
func (m *mockClusterInfo) LeaderAddress() string   { return m.leaderAddr }
func (m *mockClusterInfo) RaftTerm() uint64        { return m.term }
func (m *mockClusterInfo) VoterCount() int         { return m.voters }
func (m *mockClusterInfo) PeerAddresses() []string { return m.peers }

func TestClusterStatus_Success(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	ci := &mockClusterInfo{
		localID:    "node-2",
		state:      "Leader",
		leaderID:   "node-1",
		leaderAddr: "10.0.0.1:4647",
		term:       42,
		voters:     3,
		peers:      []string{"10.0.0.2:4648", "10.0.0.3:4648"},
	}
	h := admin.NewHandler(store, proposer, admin.WithClusterInfo(ci))

	w := doRequest(t, h.Routes(), "GET", "/api/v1/cluster/status", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.ClusterStatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.LocalID != "node-2" {
		t.Errorf("expected local_id node-2, got %q", resp.LocalID)
	}
	if resp.State != "Leader" {
		t.Errorf("expected state Leader, got %q", resp.State)
	}
	if resp.Term != 42 {
		t.Errorf("expected term 42, got %d", resp.Term)
	}
	if resp.Voters != 3 {
		t.Errorf("expected 3 voters, got %d", resp.Voters)
	}
	if len(resp.Peers) != 2 {
		t.Errorf("expected 2 peers, got %d", len(resp.Peers))
	}
}

func TestClusterStatus_NotConfigured_Returns501(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/cluster/status", "", adminAuth())
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501, got %d", w.Code)
	}
}

func TestClusterStatus_OperatorCanView(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	ci := &mockClusterInfo{state: "Follower", voters: 3}
	h := admin.NewHandler(store, proposer, admin.WithClusterInfo(ci))

	w := doRequest(t, h.Routes(), "GET", "/api/v1/cluster/status", "", operatorAuth("*"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (cluster status is read-only), got %d", w.Code)
	}
}

func TestClusterStatus_NilPeers_ReturnsEmptyArray(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	ci := &mockClusterInfo{state: "Leader", peers: nil}
	h := admin.NewHandler(store, proposer, admin.WithClusterInfo(ci))

	w := doRequest(t, h.Routes(), "GET", "/api/v1/cluster/status", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp admin.ClusterStatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Peers == nil {
		t.Error("expected non-nil peers array")
	}
}
