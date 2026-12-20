package cluster

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
)

func TestPeerFilterMatchingIPv4IPv6AndCIDR(t *testing.T) {
	pf := NewPeerFilter(PeerFilterConfig{Enabled: true})

	// Loopback is always allowed.
	if !pf.AllowIP(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("expected 127.0.0.1 allowed")
	}
	if !pf.AllowIP(netip.MustParseAddr("::1")) {
		t.Fatal("expected ::1 allowed")
	}
	if pf.AllowIP(netip.MustParseAddr("203.0.113.10")) {
		t.Fatal("expected unlisted IP rejected")
	}

	// Sync from config.Store with EdgeNodes + AllowedPeers (IPv4, IPv6, CIDR).
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{
		Id:          "edge-1",
		PublicIp:    "198.51.100.10",
		PublicIpv6:  "2001:0db8:0000:0000::1",
		RaftAddress: "198.51.100.11:4647",
	})
	store.SetAllowedPeer(&pb.AllowedPeer{
		Ip:    "203.0.113.20/32",
		Label: "edge-new",
	})
	store.SetAllowedPeer(&pb.AllowedPeer{
		Ip:    "2001:db8:abcd::/48",
		Label: "v6-subnet",
	})

	pf.SyncFromStore(store)

	for _, allowed := range []string{
		"127.0.0.1",
		"::1",
		"198.51.100.10",
		"2001:db8::1",
		"::ffff:198.51.100.10", // IPv4-mapped IPv6
		"198.51.100.11",
		"203.0.113.20",
		"2001:db8:abcd:1234::99",
	} {
		if !pf.AllowIP(netip.MustParseAddr(allowed)) {
			t.Fatalf("expected %s to be allowed", allowed)
		}
	}

	for _, denied := range []string{
		"198.51.100.12",
		"203.0.113.21",
		"2001:db8:ffff::1",
	} {
		if pf.AllowIP(netip.MustParseAddr(denied)) {
			t.Fatalf("expected %s to be denied", denied)
		}
	}

	// Disabling PeerFilter permits all valid IPs.
	pf.SetEnabled(false)
	if !pf.AllowIP(netip.MustParseAddr("203.0.113.21")) {
		t.Fatal("expected disabled filter to allow all IPs")
	}
}

func TestPeerFilterWrapListenerSilentDropZeroBytes(t *testing.T) {
	// Fake listener producing one disallowed remote IP followed by one allowed loopback conn.
	disallowedServer, disallowedClient := net.Pipe()
	allowedServer, allowedClient := net.Pipe()
	defer func() { _ = disallowedClient.Close() }()
	defer func() { _ = allowedClient.Close() }()

	fakeLn := &stubListener{
		conns: []net.Conn{
			&stubAddrConn{Conn: disallowedServer, remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.99"), Port: 54321}},
			&stubAddrConn{Conn: allowedServer, remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.5"), Port: 54322}},
		},
	}

	pf := NewPeerFilter(PeerFilterConfig{Enabled: true})
	pf.AddStaticAddr("198.51.100.5")

	wrapped := pf.WrapListener(fakeLn, "test-tcp")
	conn, err := wrapped.Accept()
	if err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if conn.RemoteAddr().String() != "198.51.100.5:54322" {
		t.Fatalf("expected allowed conn, got %s", conn.RemoteAddr())
	}

	// Disallowed client must observe immediate EOF with ZERO bytes read!
	_ = disallowedClient.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	n, readErr := disallowedClient.Read(buf)
	if n != 0 || readErr == nil {
		t.Fatalf("expected silent EOF with 0 bytes on disallowed conn, got n=%d err=%v", n, readErr)
	}
}

func TestPeerFilterSilentDropHTTPMiddlewareZeroBytes(t *testing.T) {
	pf := NewPeerFilter(PeerFilterConfig{Enabled: true})
	pf.AddStaticAddr("198.51.100.5")

	var handlerCalled bool
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalled = true
		w.WriteHeader(http.StatusOK)
	})
	mw := pf.SilentDropHTTPMiddleware(inner)

	// Disallowed IP on non-hijackable httptest recorder panics with http.ErrAbortHandler and writes 0 bytes.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "http://example.com/internal/join", nil)
	req.RemoteAddr = "203.0.113.88:12345"
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		mw.ServeHTTP(rec, req)
	}()
	if recovered != http.ErrAbortHandler {
		t.Fatalf("expected http.ErrAbortHandler on non-hijackable silent drop, got %v", recovered)
	}
	if handlerCalled {
		t.Fatal("inner handler must not be invoked for disallowed IP")
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("expected 0 response bytes on silent drop, got %d", rec.Body.Len())
	}

	// Allowed IP passes cleanly.
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest("POST", "http://example.com/internal/join", nil)
	reqOK.RemoteAddr = "198.51.100.5:12345"
	mw.ServeHTTP(recOK, reqOK)
	if !handlerCalled || recOK.Code != http.StatusOK {
		t.Fatalf("expected allowed IP to succeed, called=%v code=%d", handlerCalled, recOK.Code)
	}
}

func TestFSMAllowedPeerReplicationSnapshotAndNodeSync(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.Default())

	pf := NewPeerFilter(PeerFilterConfig{Enabled: true})
	var cbCount int
	fsm.SetPeerAllowlistChangeFunc(func() {
		cbCount++
		pf.SyncFromStore(store)
	})

	// 1. Apply ALLOWED_PEER_ADD with non-canonical IPv6 -> normalized & immediately allowed!
	addPayload, err := proto.Marshal(&pb.AllowedPeer{
		Ip:      "2001:0db8:0000:0000::42",
		Label:   "edge-lon",
		AddedAt: 1750000000,
		AddedBy: "admin",
	})
	if err != nil {
		t.Fatalf("marshal add: %v", err)
	}
	addLog, _ := proto.Marshal(&pb.RaftLogEntry{Type: pb.EntryType_ALLOWED_PEER_ADD, Payload: addPayload})
	if res := fsm.Apply(&raft.Log{Index: 1, Data: addLog}); res != nil {
		t.Fatalf("apply ALLOWED_PEER_ADD failed: %v", res)
	}

	if cbCount != 1 {
		t.Fatalf("expected 1 callback, got %d", cbCount)
	}
	if !pf.AllowIP(netip.MustParseAddr("2001:db8::42")) {
		t.Fatal("expected newly added IPv6 peer allowed immediately")
	}

	// 2. Snapshot & Restore preserves AllowedPeers and fires callback.
	snap, err := fsm.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	var buf bytes.Buffer
	if err := snap.Persist(&peerTestSnapshotSink{buf: &buf}); err != nil {
		t.Fatalf("persist snapshot: %v", err)
	}

	store2 := config.NewStore()
	fsm2 := NewFSM(store2, slog.Default())
	pf2 := NewPeerFilter(PeerFilterConfig{Enabled: true})
	fsm2.SetPeerAllowlistChangeFunc(func() { pf2.SyncFromStore(store2) })
	if err := fsm2.Restore(io.NopCloser(&buf)); err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	if !pf2.AllowIP(netip.MustParseAddr("2001:db8::42")) {
		t.Fatal("expected restored snapshot to allow 2001:db8::42")
	}
	peers := store2.ListAllowedPeers()
	if len(peers) != 1 || peers[0].Ip != "2001:db8::42" || peers[0].Label != "edge-lon" {
		t.Fatalf("unexpected restored allowed peers: %+v", peers)
	}

	// 3. Apply ALLOWED_PEER_REMOVE -> revoked immediately!
	remPayload, _ := proto.Marshal(&pb.AllowedPeer{Ip: "2001:db8::42"})
	remLog, _ := proto.Marshal(&pb.RaftLogEntry{Type: pb.EntryType_ALLOWED_PEER_REMOVE, Payload: remPayload})
	if res := fsm.Apply(&raft.Log{Index: 2, Data: remLog}); res != nil {
		t.Fatalf("apply ALLOWED_PEER_REMOVE failed: %v", res)
	}
	if pf.AllowIP(netip.MustParseAddr("2001:db8::42")) {
		t.Fatal("expected revoked peer to be denied immediately")
	}
}

func TestGossipWithPeerFilterStartsAndShutsDown(t *testing.T) {
	pf := NewPeerFilter(PeerFilterConfig{Enabled: true})
	g, err := NewGossip(GossipConfig{
		NodeID:     "gossip-pf-test",
		BindAddr:   "127.0.0.1:0",
		PeerFilter: pf,
		Logger:     slog.Default(),
	})
	if err != nil {
		t.Fatalf("NewGossip with PeerFilter failed: %v", err)
	}
	if err := g.Shutdown(); err != nil {
		t.Fatalf("gossip shutdown failed: %v", err)
	}
}

type stubListener struct {
	conns []net.Conn
	idx   int
}

func (l *stubListener) Accept() (net.Conn, error) {
	if l.idx >= len(l.conns) {
		return nil, net.ErrClosed
	}
	c := l.conns[l.idx]
	l.idx++
	return c, nil
}
func (l *stubListener) Close() error   { return nil }
func (l *stubListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4647} }

type stubAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *stubAddrConn) RemoteAddr() net.Addr { return c.remote }

type peerTestSnapshotSink struct{ buf *bytes.Buffer }

func (s *peerTestSnapshotSink) Write(p []byte) (int, error) { return s.buf.Write(p) }
func (s *peerTestSnapshotSink) Close() error                { return nil }
func (s *peerTestSnapshotSink) Cancel() error               { return nil }
func (s *peerTestSnapshotSink) ID() string                  { return "peer-test-snap" }
