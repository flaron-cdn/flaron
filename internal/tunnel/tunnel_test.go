package tunnel

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestTunnel_HTTPWebSocketRevocationAndPeerFallback(t *testing.T) {
	store := config.NewStore()
	store.SetOrigin(&pb.OriginServer{
		Name:          "chat",
		Address:       "127.0.0.1",
		TunnelEnabled: true,
	})
	plainTok, rec, err := MintToken("chat", "primary", "ops")
	if err != nil {
		t.Fatalf("MintToken: %v", err)
	}
	store.SetOriginTunnelToken(rec)

	// Local upstream supporting HTTP POST echo + WebSocket echo.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer func() { _ = ws.Close(websocket.StatusNormalClosure, "bye") }()
			typ, data, err := ws.Read(r.Context())
			if err != nil {
				return
			}
			_ = ws.Write(r.Context(), typ, append([]byte("echo:"), data...))
			return
		}
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(append([]byte("post:"), b...))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-from-tunnel"))
	}))
	defer upstream.Close()

	// Edge A accepts tunnel connections and serves internal mTLS endpoints.
	hubA := NewHub(HubConfig{NodeID: "edge-a", Store: store})
	edgeAMux := http.NewServeMux()
	edgeAMux.HandleFunc("GET "+ConnectPath, hubA.HandleConnect)
	edgeAMux.Handle("/internal/tunnel/", hubA.InternalHandler())
	edgeASrv := httptest.NewTLSServer(edgeAMux)
	defer edgeASrv.Close()

	// Edge B has NO local tunnel session; it forwards via Edge A.
	hubB := NewHub(HubConfig{
		NodeID:     "edge-b",
		Store:      store,
		PeerClient: edgeASrv.Client(),
		ListPeers: func() []PeerTarget {
			return []PeerTarget{{NodeID: "edge-a", BaseURL: edgeASrv.URL}}
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wssURL := "wss" + strings.TrimPrefix(edgeASrv.URL, "https") + ConnectPath
	go func() {
		_ = RunClientSession(ctx, ClientConfig{
			EdgeURL:         wssURL,
			Token:           plainTok,
			UpstreamURL:     upstream.URL,
			InsecureEdgeTLS: true,
		})
	}()

	// Wait for tunnel to register on Edge A.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hubA.LocalCounts()["chat"] > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if hubA.LocalCounts()["chat"] == 0 {
		t.Fatal("tunnel did not connect to edge-a")
	}

	// 1. Direct HTTP GET over Edge A tunnel.
	reqGet := httptest.NewRequest(http.MethodGet, "https://chat.example.com/hi", nil)
	respGet, err := hubA.RoundTrip("chat", reqGet)
	if err != nil {
		t.Fatalf("hubA GET failed: %v", err)
	}
	b, _ := io.ReadAll(respGet.Body)
	_ = respGet.Body.Close()
	if respGet.StatusCode != http.StatusOK || string(b) != "hello-from-tunnel" {
		t.Fatalf("unexpected GET response: %d %q", respGet.StatusCode, string(b))
	}

	// 2. HTTP POST via Edge B peer forwarding -> Edge A -> upstream.
	reqPost := httptest.NewRequest(http.MethodPost, "https://chat.example.com/msg", strings.NewReader("world"))
	respPost, err := hubB.RoundTrip("chat", reqPost)
	if err != nil {
		t.Fatalf("hubB peer-forwarded POST failed: %v", err)
	}
	bp, _ := io.ReadAll(respPost.Body)
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusOK || string(bp) != "post:world" {
		t.Fatalf("unexpected forwarded POST response: %d %q", respPost.StatusCode, string(bp))
	}

	// 3. WebSocket echo over Edge A tunnel.
	wsEdge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := hubA.ProxyWebSocket("chat", w, r); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
	}))
	defer wsEdge.Close()
	wsURL := "ws" + strings.TrimPrefix(wsEdge.URL, "http") + "/live"
	wsConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("client websocket dial failed: %v", err)
	}
	if err := wsConn.Write(ctx, websocket.MessageText, []byte("ping")); err != nil {
		t.Fatalf("ws write: %v", err)
	}
	_, msg, err := wsConn.Read(ctx)
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	_ = wsConn.Close(websocket.StatusNormalClosure, "done")
	if string(msg) != "echo:ping" {
		t.Fatalf("unexpected ws echo: %q", string(msg))
	}

	// 4. Token revocation drops live sessions immediately.
	hubA.RevokeToken(rec.Id)
	time.Sleep(100 * time.Millisecond)
	if hubA.LocalCounts()["chat"] != 0 {
		t.Fatalf("expected 0 active sessions after revoke, got %d", hubA.LocalCounts()["chat"])
	}
}
