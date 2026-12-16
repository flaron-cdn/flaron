package cluster_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/cluster"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// fakeTLSState builds a *tls.ConnectionState containing a single peer
// certificate whose Subject.CommonName matches cn. Good enough for handler
// tests that only inspect r.TLS.PeerCertificates[0].Subject.CommonName.
func fakeTLSState(cn string) *tls.ConnectionState {
	return &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{
			{Subject: pkix.Name{CommonName: cn}},
		},
	}
}

func TestStripFlaronCN(t *testing.T) {
	cases := []struct {
		name string
		cn   string
		want string
	}{
		{"strips standard suffix", "edge-syd.flaron.internal", "edge-syd"},
		{"leaves node-id unchanged", "edge-syd", "edge-syd"},
		{"empty string", "", ""},
		{"suffix-only returns empty", ".flaron.internal", ""},
		{"different domain unchanged", "edge-syd.example.com", "edge-syd.example.com"},
		{"suffix not at end unchanged", "flaron.internal.example", "flaron.internal.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cluster.StripFlaronCN(tc.cn); got != tc.want {
				t.Errorf("StripFlaronCN(%q) = %q, want %q", tc.cn, got, tc.want)
			}
		})
	}
}

// fakeRegisterNode is a minimal RegisterNode implementation for handler tests.
type fakeRegisterNode struct {
	isLeader   bool
	leaderAddr string
	existing   map[string]*pb.EdgeNode
	applyErr   error
	applied    []*pb.EdgeNode
	applyCalls atomic.Int32
}

func newFakeRegisterNode() *fakeRegisterNode {
	return &fakeRegisterNode{existing: make(map[string]*pb.EdgeNode)}
}

func (f *fakeRegisterNode) IsLeader() bool        { return f.isLeader }
func (f *fakeRegisterNode) LeaderAddress() string { return f.leaderAddr }
func (f *fakeRegisterNode) GetEdgeNode(id string) (*pb.EdgeNode, bool) {
	n, ok := f.existing[id]
	return n, ok
}
func (f *fakeRegisterNode) RegisterEdgeNode(e *pb.EdgeNode) error {
	f.applyCalls.Add(1)
	if f.applyErr != nil {
		return f.applyErr
	}
	f.applied = append(f.applied, e)
	f.existing[e.Id] = e
	return nil
}

// withTLSCN wraps a handler so TLS peer certs can be injected for tests.
func withTLSCN(h http.Handler, cn string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cn != "" {
			r.TLS = fakeTLSState(cn)
		}
		h.ServeHTTP(w, r)
	})
}

func postRegister(t *testing.T, h http.Handler, cn string, body cluster.RegisterRequest) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/internal/cluster/register", bytes.NewReader(raw))
	if cn != "" {
		req.TLS = fakeTLSState(cn)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRegisterHandler_LeaderAppliesNodeJoin(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		Location: "Sydney",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(node.applied) != 1 {
		t.Fatalf("expected 1 applied entry, got %d", len(node.applied))
	}
	entry := node.applied[0]
	if entry.Id != "edge-syd" {
		t.Errorf("Id = %q, want edge-syd", entry.Id)
	}
	if entry.CertCn != "edge-syd" {
		t.Errorf("CertCn = %q, want edge-syd (stripped from CN)", entry.CertCn)
	}
	if entry.PublicIp != "1.2.3.4" {
		t.Errorf("PublicIp = %q, want 1.2.3.4", entry.PublicIp)
	}
}

func TestRegisterHandler_NoClientCertReturns403(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if node.applyCalls.Load() != 0 {
		t.Error("Apply should not be called without a client cert")
	}
}

func TestRegisterHandler_CNMismatchReturns403(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	// Peer presents edge-alpha cert but claims to be edge-beta.
	rec := postRegister(t, h, "edge-alpha.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-beta",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for CN/node_id mismatch, got %d: %s", rec.Code, rec.Body.String())
	}
	if node.applyCalls.Load() != 0 {
		t.Error("Apply should not be called on CN mismatch")
	}
}

func TestRegisterHandler_CNWithoutFlaronSuffix(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	// CN has no .flaron.internal suffix — must match node_id verbatim.
	rec := postRegister(t, h, "edge-syd", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for matching plain CN, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRegisterHandler_MissingRequiredFields(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	cases := []struct {
		name string
		req  cluster.RegisterRequest
	}{
		{"missing node_id", cluster.RegisterRequest{PublicIP: "1.2.3.4"}},
		{"missing public_ip", cluster.RegisterRequest{NodeID: "edge-syd"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postRegister(t, h, "edge-syd.flaron.internal", tc.req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d", rec.Code)
			}
		})
	}
}

func TestRegisterHandler_DuplicateCNMatchingReRegisters(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	node.existing["edge-syd"] = &pb.EdgeNode{
		Id:       "edge-syd",
		PublicIp: "1.1.1.1",
		CertCn:   "edge-syd",
	}
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "2.2.2.2",
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for matching-CN re-registration, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(node.applied) != 1 {
		t.Fatalf("expected 1 applied entry, got %d", len(node.applied))
	}
	if node.applied[0].PublicIp != "2.2.2.2" {
		t.Errorf("PublicIp = %q, want 2.2.2.2", node.applied[0].PublicIp)
	}
}

// TestRegisterHandler_CNHijackAttemptReturns403 covers the case where a peer
// presents its own cert but tries to claim someone else's node_id. The
// peer-CN vs node_id check fires first (403), before the 409 cn-conflict path.
func TestRegisterHandler_CNHijackAttemptReturns403(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	node.existing["edge-syd"] = &pb.EdgeNode{
		Id:     "edge-syd",
		CertCn: "edge-syd", // original registrant
	}
	h := cluster.NewRegisterHandler(node)

	// Different cert CN attempts to hijack edge-syd's node_id.
	rec := postRegister(t, h, "attacker.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 (peer CN doesn't match claimed node_id), got %d", rec.Code)
	}
}

func TestRegisterHandler_DuplicateConflictWithMatchingNodeIDDifferentCN(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	// Existing entry registered under a different CN than the current peer cert
	// somehow presents. Peer CN == node_id is validated first, so this scenario
	// requires the EXISTING entry to have a stale/different cert_cn.
	node.existing["edge-syd"] = &pb.EdgeNode{
		Id:     "edge-syd",
		CertCn: "old-edge-syd", // someone registered under a stale CN
	}
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for CN-conflict on existing entry, got %d: %s", rec.Code, rec.Body.String())
	}
	if node.applyCalls.Load() != 0 {
		t.Error("Apply should not be called on conflict")
	}
}

func TestRegisterHandler_LegacyEntryWithEmptyCertCNAllowed(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	// Pre-hotfix entry with empty cert_cn — treat as legacy, allow any CN
	// to take ownership on re-registration.
	node.existing["edge-syd"] = &pb.EdgeNode{
		Id:     "edge-syd",
		CertCn: "",
	}
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for legacy entry re-registration, got %d", rec.Code)
	}
	if node.applied[0].CertCn != "edge-syd" {
		t.Errorf("CertCn = %q, want edge-syd (stamped on re-registration)", node.applied[0].CertCn)
	}
}

func TestRegisterHandler_FollowerRedirectsToLeader(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = false
	node.leaderAddr = "10.0.0.1:4647"
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://10.0.0.1:4648") {
		t.Errorf("Location = %q, want prefix https://10.0.0.1:4648", loc)
	}
	if !strings.HasSuffix(loc, "/internal/cluster/register") {
		t.Errorf("Location = %q, want suffix /internal/cluster/register", loc)
	}
	if node.applyCalls.Load() != 0 {
		t.Error("Apply should not be called on non-leader")
	}
}

func TestRegisterHandler_FollowerNoLeaderReturns503(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = false
	node.leaderAddr = ""
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
}

func TestRegisterHandler_ApplyFailureReturns500(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	node.applyErr = errors.New("raft apply: something went wrong")
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	// Generic marker only — internal error text must not leak.
	if strings.Contains(rec.Body.String(), "something went wrong") {
		t.Errorf("500 body leaks internal error: %s", rec.Body.String())
	}
}

func TestRegisterHandler_RejectsInvalidIP(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	cases := []struct {
		name string
		req  cluster.RegisterRequest
	}{
		{"garbage public_ip", cluster.RegisterRequest{NodeID: "edge-syd", PublicIP: "not-an-ip"}},
		{"newline in public_ip", cluster.RegisterRequest{NodeID: "edge-syd", PublicIP: "1.2.3.4\ninjected"}},
		{"garbage public_ipv6", cluster.RegisterRequest{NodeID: "edge-syd", PublicIP: "1.2.3.4", PublicIPv6: "::notv6"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postRegister(t, h, "edge-syd.flaron.internal", tc.req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d: %s", rec.Code, rec.Body.String())
			}
			if node.applyCalls.Load() != 0 {
				t.Error("Apply should not be called on invalid IP")
			}
		})
	}
}

func TestRegisterHandler_RejectsOversizedFields(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	longNodeID := strings.Repeat("a", 65) // over 64 cap
	longText := strings.Repeat("x", 129)  // over 128 cap
	longIP := strings.Repeat("9", 46)     // over 45 cap (still fails ParseIP but length fires first)

	cases := []struct {
		name string
		req  cluster.RegisterRequest
		cn   string
	}{
		{"node_id over 64", cluster.RegisterRequest{NodeID: longNodeID, PublicIP: "1.2.3.4"}, longNodeID + ".flaron.internal"},
		{"location over 128", cluster.RegisterRequest{NodeID: "edge-syd", PublicIP: "1.2.3.4", Location: longText}, "edge-syd.flaron.internal"},
		{"public_ip over 45", cluster.RegisterRequest{NodeID: "edge-syd", PublicIP: longIP}, "edge-syd.flaron.internal"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postRegister(t, h, tc.cn, tc.req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRegisterHandler_RejectsWhitespaceOnlyFields(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:   "   ",
		PublicIP: "1.2.3.4",
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for whitespace-only node_id, got %d", rec.Code)
	}
}

func TestRegisterHandler_AcceptsValidIPv6(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:     "edge-syd",
		PublicIP:   "1.2.3.4",
		PublicIPv6: "2001:db8::1",
	})
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200 for valid IPv6, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRegisterHandler_ApplyErrorReturnsGenericMessage(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	node.applyErr = errors.New("raft apply: internal-state-leaked-here bolt:/var/lib/foo term=42")
	h := cluster.NewRegisterHandler(node)

	rec := postRegister(t, h, "edge-syd.flaron.internal", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	body := rec.Body.String()
	// Response must NOT leak internal state to client.
	if strings.Contains(body, "internal-state-leaked-here") || strings.Contains(body, "bolt:") || strings.Contains(body, "term=") {
		t.Errorf("500 body leaks internal raft error: %s", body)
	}
	// But must still indicate apply_failed category.
	if !strings.Contains(body, "apply_failed") {
		t.Errorf("500 body missing apply_failed marker: %s", body)
	}
}

func TestRegisterHandler_RejectsNonPOST(t *testing.T) {
	node := newFakeRegisterNode()
	node.isLeader = true
	h := cluster.NewRegisterHandler(node)

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/internal/cluster/register", nil)
			req.TLS = fakeTLSState("edge-syd.flaron.internal")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("expected 405, got %d", rec.Code)
			}
		})
	}
}

// --- SelfRegister client tests ---

func TestSelfRegister_FollowsLeaderRedirect(t *testing.T) {
	var leaderCalls atomic.Int32
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaderCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"registered"}`))
	}))
	defer leader.Close()

	follower := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, leader.URL+"/internal/cluster/register", http.StatusTemporaryRedirect)
	}))
	defer follower.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := cluster.SelfRegister(ctx, http.DefaultClient, follower.URL+"/internal/cluster/register", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})
	if err != nil {
		t.Fatalf("SelfRegister: %v", err)
	}
	if resp.Status != "registered" {
		t.Errorf("status = %q, want registered", resp.Status)
	}
	if leaderCalls.Load() != 1 {
		t.Errorf("leader received %d calls, want 1 (client must follow redirect)", leaderCalls.Load())
	}
}

func TestSelfRegister_ReturnsErrorOn503(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"no_leader"}`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := cluster.SelfRegister(ctx, http.DefaultClient, srv.URL+"/internal/cluster/register", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})
	if err == nil {
		t.Fatal("expected error on 503, got nil")
	}
	if !strings.Contains(err.Error(), "no_leader") {
		t.Errorf("error = %v, want contains 'no_leader'", err)
	}
}

func TestSelfRegister_ReturnsErrorOn409(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"node_id_cn_conflict"}`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := cluster.SelfRegister(ctx, http.DefaultClient, srv.URL+"/internal/cluster/register", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})
	if err == nil {
		t.Fatal("expected error on 409, got nil")
	}
}

func TestSelfRegister_RespectsContextCancellation(t *testing.T) {
	// Handler blocks on its own request context OR a bounded deadline. The
	// bound is a test hygiene safeguard — if the client's ctx-cancel doesn't
	// close the connection promptly, we still exit so httptest.Server.Close
	// isn't held up draining a stuck handler.
	blockingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	// Use a dedicated client with keep-alives disabled so ctx-cancel closes
	// the underlying TCP connection and the server-side handler unblocks
	// immediately via r.Context().Done().
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer blockingSrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	_, err := cluster.SelfRegister(ctx, client, blockingSrv.URL+"/internal/cluster/register", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})
	if err == nil {
		t.Fatal("expected context-cancel error, got nil")
	}
}

func TestSelfRegister_SendsJSONBody(t *testing.T) {
	var got cluster.RegisterRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", ct)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"registered"}`))
	}))
	defer srv.Close()

	req := cluster.RegisterRequest{
		NodeID:      "edge-syd",
		Location:    "Sydney",
		PublicIP:    "1.2.3.4",
		PublicIPv6:  "::1",
		Continent:   "OC",
		Country:     "AU",
		RaftAddress: "1.2.3.4:4647",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := cluster.SelfRegister(ctx, http.DefaultClient, srv.URL+"/internal/cluster/register", req); err != nil {
		t.Fatalf("SelfRegister: %v", err)
	}
	if got.NodeID != req.NodeID || got.PublicIP != req.PublicIP || got.Country != req.Country {
		t.Errorf("received req = %+v, want %+v", got, req)
	}
}

func TestSelfRegister_CapsOversizedResponseBody(t *testing.T) {
	// Hostile/broken peer returns a huge body. SelfRegister must bound it so
	// a single bad peer can't pin megabytes of RAM per registration attempt.
	huge := bytes.Repeat([]byte("x"), 256*1024) // 256KiB, well over the 64KiB cap
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(huge)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Either an unmarshal error or a truncated read is acceptable — what
	// matters is that we don't buffer the whole 256KiB.
	_, err := cluster.SelfRegister(ctx, http.DefaultClient, srv.URL+"/internal/cluster/register", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})
	if err == nil {
		t.Fatal("expected error from oversized response body, got nil")
	}
}

func TestSelfRegister_LeaderRedirectChain(t *testing.T) {
	// Leader that succeeds.
	var leaderURL string
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"status":"registered"}`)
	}))
	defer leader.Close()
	leaderURL = leader.URL + "/internal/cluster/register"

	// Intermediate redirecting to leader.
	intermediate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, leaderURL, http.StatusTemporaryRedirect)
	}))
	defer intermediate.Close()

	// First follower redirects to intermediate.
	follower := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, intermediate.URL+"/internal/cluster/register", http.StatusTemporaryRedirect)
	}))
	defer follower.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := cluster.SelfRegister(ctx, http.DefaultClient, follower.URL+"/internal/cluster/register", cluster.RegisterRequest{
		NodeID:   "edge-syd",
		PublicIP: "1.2.3.4",
	})
	if err != nil {
		t.Fatalf("SelfRegister: %v", err)
	}
	if resp.Status != "registered" {
		t.Errorf("status = %q, want registered", resp.Status)
	}
}
