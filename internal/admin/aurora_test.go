package admin_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/aurora"
)

func newAuroraTestHandler(isLeader bool) (*admin.Handler, *aurora.Store) {
	store := newTestStore()
	aStore := aurora.NewStore()
	proposer := &mockRaftProposer{
		isLeader:   isLeader,
		leaderAddr: "10.0.0.1:4647",
	}
	h := admin.NewHandler(store, proposer,
		admin.WithAuroraStore(aStore),
	)
	return h, aStore
}

func seedAuroraRules(aStore *aurora.Store) {
	_ = aStore.SetRuleSet(&aurora.RuleSet{
		Domain: "example.com",
		Rules: []*aurora.Rule{
			{ID: "r1", Name: "test-rule", Position: 1, Enabled: true},
		},
	})
}

func TestListAuroras_ReadsFromFollower(t *testing.T) {
	h, aStore := newAuroraTestHandler(false)
	seedAuroraRules(aStore)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/auroras", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("GET auroras on follower: status %d, want 200; body: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "test-rule") {
		t.Error("response should contain the aurora rule")
	}
}

func TestGetAurora_ReadsFromFollower(t *testing.T) {
	h, aStore := newAuroraTestHandler(false)
	seedAuroraRules(aStore)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/auroras/r1", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("GET aurora rule on follower: status %d, want 200; body: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "test-rule") {
		t.Error("response should contain the aurora rule")
	}
}

func TestSimulateAurora_RunsOnFollower(t *testing.T) {
	h, aStore := newAuroraTestHandler(false)
	_ = aStore.SetRuleSet(&aurora.RuleSet{
		Domain: "example.com",
		Rules: []*aurora.Rule{
			{
				ID: "r1", Name: "block-admin", Position: 1, Enabled: true,
				Conditions: []aurora.Condition{
					{Field: aurora.FieldPath, Operator: aurora.OpStartWith, Value: "/admin"},
				},
				Actions: []aurora.Action{
					{Type: aurora.ActionBlock, Status: 403},
				},
			},
		},
	})

	body := `{"method":"GET","path":"/admin/users","headers":{}}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains/example.com/auroras/simulate", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("simulate on follower: status %d, want 200; body: %s", w.Code, w.Body.String())
	}
}

func TestCreateAurora_ProxiesToLeader(t *testing.T) {
	leaderCalled := false
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaderCalled = true
		if r.URL.Path != "/api/v1/domains/example.com/auroras" {
			t.Errorf("leader got path %q", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("leader got method %q", r.Method)
		}
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), "new-rule") {
			t.Error("leader should receive the request body")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"id": "r1", "name": "new-rule"})
	}))
	defer leader.Close()

	store := newTestStore()
	aStore := aurora.NewStore()
	// InternalAddrFromRaft adds 1 to the port, so set raft addr to port-1
	serverAddr := strings.TrimPrefix(leader.URL, "http://")
	host, portStr, _ := net.SplitHostPort(serverAddr)
	port, _ := strconv.Atoi(portStr)
	raftAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port-1))
	proposer := &mockRaftProposer{
		isLeader:   false,
		leaderAddr: raftAddr,
	}
	h := admin.NewHandler(store, proposer,
		admin.WithAuroraStore(aStore),
		admin.WithInternalClient(leader.Client()),
	)

	body := `{"name":"new-rule","position":1,"enabled":true,"conditions":[],"actions":[]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains/example.com/auroras", body, adminAuth())

	if !leaderCalled {
		t.Fatal("leader was not called — proxy not working")
	}
	if w.Code != http.StatusCreated {
		t.Fatalf("proxy response: status %d, want 201; body: %s", w.Code, w.Body.String())
	}
}

func TestCreateAurora_NoClient_Returns307(t *testing.T) {
	h, _ := newAuroraTestHandler(false)

	body := `{"name":"rule","position":1,"enabled":true,"conditions":[],"actions":[]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains/example.com/auroras", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("without internal client: status %d, want 307", w.Code)
	}
}
