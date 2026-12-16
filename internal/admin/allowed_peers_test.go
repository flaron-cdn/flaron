package admin_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestListAllowedPeers_IncludesExplicitAndEdgeNodeIPs(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)

	store.SetAllowedPeer(&pb.AllowedPeer{
		Ip:      "203.0.113.50",
		Label:   "edge-lon",
		AddedAt: 1700000000,
		AddedBy: "admin",
	})
	store.SetAllowedPeer(&pb.AllowedPeer{
		Ip:      "2001:db8::50",
		Label:   "edge-lon-v6",
		AddedAt: 1700000001,
		AddedBy: "admin",
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id:          "edge-syd",
		PublicIp:    "198.51.100.10",
		PublicIpv6:  "2001:db8:1::10",
		RaftAddress: "198.51.100.10:4647", // duplicates PublicIp; should be deduplicated
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id:          "edge-nyc",
		PublicIp:    "198.51.100.20",
		RaftAddress: "192.0.2.20:4647", // separate Raft bind IP
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/cluster/allowed-peers", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.AllowedPeersListResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if len(resp.AllowedPeers) != 2 {
		t.Fatalf("allowed_peers count = %d, want 2: %+v", len(resp.AllowedPeers), resp.AllowedPeers)
	}
	if resp.AllowedPeers[0].IP != "2001:db8::50" || resp.AllowedPeers[1].IP != "203.0.113.50" {
		t.Errorf("unexpected allowed_peers order/values: %+v", resp.AllowedPeers)
	}
	if resp.AllowedPeers[1].Label != "edge-lon" || resp.AllowedPeers[1].AddedBy != "admin" {
		t.Errorf("unexpected peer metadata: %+v", resp.AllowedPeers[1])
	}

	wantEffective := []string{
		"192.0.2.20",
		"198.51.100.10",
		"198.51.100.20",
		"2001:db8:1::10",
		"2001:db8::50",
		"203.0.113.50",
	}
	if !slices.Equal(resp.EffectiveIPs, wantEffective) {
		t.Errorf("effective_ips = %v, want %v", resp.EffectiveIPs, wantEffective)
	}
}

func TestListAllowedPeers_AuthChecks(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/cluster/allowed-peers", "", nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: got %d, want 401", w.Code)
	}

	w = doRequest(t, h.Routes(), "GET", "/api/v1/cluster/allowed-peers", "", operatorAuth("example.com"))
	if w.Code != http.StatusForbidden {
		t.Errorf("operator: got %d, want 403", w.Code)
	}
}

func TestAddAllowedPeer_ValidFormats(t *testing.T) {
	cases := []struct {
		name   string
		inIP   string
		label  string
		wantIP string
	}{
		{"ipv4", "203.0.113.10", "edge-lon", "203.0.113.10"},
		{"ipv4 single host cidr", "203.0.113.11/32", "edge-fra", "203.0.113.11"},
		{"ipv4 cidr /24", "203.0.113.99/24", "office-net", "203.0.113.0/24"},
		{"ipv6 canonicalized", "2001:0db8:0000:0000::000a", "edge-v6", "2001:db8::a"},
		{"ipv6 bracketed", "[2001:db8::b]", "edge-v6-brackets", "2001:db8::b"},
		{"ipv6 cidr /64", "2001:db8:abcd:0001::1/64", "dc-v6", "2001:db8:abcd:1::/64"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, proposer := newTestAPIHandler(true)
			body, _ := json.Marshal(admin.AllowedPeerRequest{IP: tc.inIP, Label: tc.label})
			w := doRequest(t, h.Routes(), "POST", "/api/v1/cluster/allowed-peers", string(body), adminAuth())
			if w.Code != http.StatusCreated {
				t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
			}

			var resp admin.AllowedPeerResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if resp.IP != tc.wantIP {
				t.Errorf("ip = %q, want %q", resp.IP, tc.wantIP)
			}
			if resp.Label != tc.label {
				t.Errorf("label = %q, want %q", resp.Label, tc.label)
			}
			if resp.AddedAt == "" || resp.AddedBy != "admin" {
				t.Errorf("unexpected audit fields: added_at=%q added_by=%q", resp.AddedAt, resp.AddedBy)
			}

			entries := proposer.appliedEntries()
			if len(entries) != 1 {
				t.Fatalf("expected 1 raft entry, got %d", len(entries))
			}
			if entries[0].Type != pb.EntryType_ALLOWED_PEER_ADD {
				t.Fatalf("entry type = %v, want ALLOWED_PEER_ADD", entries[0].Type)
			}
			var got pb.AllowedPeer
			if err := proto.Unmarshal(entries[0].Payload, &got); err != nil {
				t.Fatalf("unmarshal raft payload: %v", err)
			}
			if got.Ip != tc.wantIP || got.Label != tc.label {
				t.Errorf("raft payload = %+v, want ip=%q label=%q", &got, tc.wantIP, tc.label)
			}
		})
	}
}

func TestAddAllowedPeer_RejectsInvalidAndOverlyBroad(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"invalid json", `{bad`},
		{"empty ip", `{"ip":""}`},
		{"garbage ip", `{"ip":"not-an-ip"}`},
		{"ipv4 /0", `{"ip":"0.0.0.0/0"}`},
		{"ipv4 /8 too broad", `{"ip":"10.0.0.0/8"}`},
		{"ipv4 /15 too broad", `{"ip":"198.51.0.0/15"}`},
		{"ipv4 unspecified", `{"ip":"0.0.0.0"}`},
		{"ipv6 /0", `{"ip":"::/0"}`},
		{"ipv6 /32 too broad", `{"ip":"2001:db8::/32"}`},
		{"ipv6 unspecified", `{"ip":"::"}`},
		{"label too long", `{"ip":"203.0.113.10","label":"` + strings.Repeat("x", 129) + `"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, proposer := newTestAPIHandler(true)
			w := doRequest(t, h.Routes(), "POST", "/api/v1/cluster/allowed-peers", tc.body, adminAuth())
			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d: %s", w.Code, w.Body.String())
			}
			if len(proposer.appliedEntries()) != 0 {
				t.Errorf("expected 0 raft entries on invalid request")
			}
		})
	}
}

func TestAddAllowedPeer_NonLeaderAndOperator(t *testing.T) {
	hFollower, _, _ := newTestAPIHandler(false)
	w := doRequest(t, hFollower.Routes(), "POST", "/api/v1/cluster/allowed-peers", `{"ip":"203.0.113.10"}`, adminAuth())
	if w.Code != http.StatusTemporaryRedirect {
		t.Errorf("non-leader: expected 307, got %d: %s", w.Code, w.Body.String())
	}

	hLeader, _, _ := newTestAPIHandler(true)
	w = doRequest(t, hLeader.Routes(), "POST", "/api/v1/cluster/allowed-peers", `{"ip":"203.0.113.10"}`, operatorAuth("example.com"))
	if w.Code != http.StatusForbidden {
		t.Errorf("operator: expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteAllowedPeer_QueryPathAndBody(t *testing.T) {
	cases := []struct {
		name   string
		seedIP string
		target string
		body   string
		wantIP string
	}{
		{
			name:   "query param ipv4",
			seedIP: "203.0.113.10",
			target: "/api/v1/cluster/allowed-peers?ip=203.0.113.10",
			wantIP: "203.0.113.10",
		},
		{
			name:   "query param ipv6",
			seedIP: "2001:db8::10",
			target: "/api/v1/cluster/allowed-peers?ip=" + url.QueryEscape("2001:0db8::0010"),
			wantIP: "2001:db8::10",
		},
		{
			name:   "query param cidr",
			seedIP: "203.0.113.0/24",
			target: "/api/v1/cluster/allowed-peers?ip=" + url.QueryEscape("203.0.113.0/24"),
			wantIP: "203.0.113.0/24",
		},
		{
			name:   "path param ipv4",
			seedIP: "203.0.113.20",
			target: "/api/v1/cluster/allowed-peers/203.0.113.20",
			wantIP: "203.0.113.20",
		},
		{
			name:   "path param ipv6",
			seedIP: "2001:db8::20",
			target: "/api/v1/cluster/allowed-peers/2001:db8::20",
			wantIP: "2001:db8::20",
		},
		{
			name:   "path param cidr",
			seedIP: "203.0.113.0/24",
			target: "/api/v1/cluster/allowed-peers/203.0.113.0/24",
			wantIP: "203.0.113.0/24",
		},
		{
			name:   "json body fallback",
			seedIP: "203.0.113.30",
			target: "/api/v1/cluster/allowed-peers",
			body:   `{"ip":"203.0.113.30"}`,
			wantIP: "203.0.113.30",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, store, proposer := newTestAPIHandler(true)
			store.SetAllowedPeer(&pb.AllowedPeer{Ip: tc.seedIP, Label: "test"})

			w := doRequest(t, h.Routes(), "DELETE", tc.target, tc.body, adminAuth())
			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
			}

			entries := proposer.appliedEntries()
			if len(entries) != 1 || entries[0].Type != pb.EntryType_ALLOWED_PEER_REMOVE {
				t.Fatalf("expected 1 ALLOWED_PEER_REMOVE entry, got %+v", entries)
			}
			var got pb.AllowedPeer
			if err := proto.Unmarshal(entries[0].Payload, &got); err != nil {
				t.Fatalf("unmarshal payload: %v", err)
			}
			if got.Ip != tc.wantIP {
				t.Errorf("removed ip = %q, want %q", got.Ip, tc.wantIP)
			}
		})
	}
}

func TestDeleteAllowedPeer_Errors(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/cluster/allowed-peers", "", adminAuth())
	if w.Code != http.StatusBadRequest {
		t.Errorf("missing ip: expected 400, got %d", w.Code)
	}

	w = doRequest(t, h.Routes(), "DELETE", "/api/v1/cluster/allowed-peers?ip=bad-ip", "", adminAuth())
	if w.Code != http.StatusBadRequest {
		t.Errorf("invalid ip: expected 400, got %d", w.Code)
	}

	w = doRequest(t, h.Routes(), "DELETE", "/api/v1/cluster/allowed-peers?ip=203.0.113.99", "", adminAuth())
	if w.Code != http.StatusNotFound {
		t.Errorf("not found: expected 404, got %d", w.Code)
	}

	w = doRequest(t, h.Routes(), "DELETE", "/api/v1/cluster/allowed-peers?ip=203.0.113.99", "", operatorAuth("example.com"))
	if w.Code != http.StatusForbidden {
		t.Errorf("operator: expected 403, got %d", w.Code)
	}

	hFollower, store, _ := newTestAPIHandler(false)
	store.SetAllowedPeer(&pb.AllowedPeer{Ip: "203.0.113.10"})
	w = doRequest(t, hFollower.Routes(), "DELETE", "/api/v1/cluster/allowed-peers?ip=203.0.113.10", "", adminAuth())
	if w.Code != http.StatusTemporaryRedirect {
		t.Errorf("non-leader: expected 307, got %d", w.Code)
	}
}

func TestNodesPage_RendersAllowedPeersCardForAdminOnly(t *testing.T) {
	srv := newTestUIServer(t)

	// Admin session sees the Add / Authorize New Node card.
	adminCookie := loginCookie(t, srv, "admin", "admin-password-12")
	reqAdmin := httptest.NewRequest(http.MethodGet, "/nodes", nil)
	reqAdmin.AddCookie(adminCookie)
	wAdmin := httptest.NewRecorder()
	srv.Routes().ServeHTTP(wAdmin, reqAdmin)
	if wAdmin.Code != http.StatusOK {
		t.Fatalf("admin GET /nodes: expected 200, got %d", wAdmin.Code)
	}
	bodyAdmin := wAdmin.Body.String()
	for _, want := range []string{"Add / Authorize New Node", "/api/v1/cluster/allowed-peers", "allowedPeersManager", "Edge Network"} {
		if !strings.Contains(bodyAdmin, want) {
			t.Errorf("admin /nodes HTML missing %q", want)
		}
	}

	// Operator session does NOT see the admin peer authorization card.
	opCookie := loginCookie(t, srv, "operator", "operator-pass-12")
	reqOp := httptest.NewRequest(http.MethodGet, "/nodes", nil)
	reqOp.AddCookie(opCookie)
	wOp := httptest.NewRecorder()
	srv.Routes().ServeHTTP(wOp, reqOp)
	if wOp.Code != http.StatusOK {
		t.Fatalf("operator GET /nodes: expected 200, got %d", wOp.Code)
	}
	bodyOp := wOp.Body.String()
	if strings.Contains(bodyOp, "Add / Authorize New Node") {
		t.Errorf("operator /nodes HTML should not render admin peer allowlist card")
	}
	if !strings.Contains(bodyOp, "Edge Network") {
		t.Errorf("operator /nodes HTML missing Edge Network card")
	}
}
