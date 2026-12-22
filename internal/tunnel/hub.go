package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/net/http2"
)

const (
	// ConnectPath is the flat /.edge/ endpoint tunnel agents dial over WSS.
	ConnectPath = "/.edge/tunnel"
	// TokenPrefix identifies Flaron origin tunnel bearer tokens.
	TokenPrefix = "ftun_"
	// HeaderUpgrade marks an HTTP/2 stream carrying a hijacked WebSocket byte pipe.
	HeaderUpgrade = "X-Flaron-Tunnel-Upgrade"
	// HeaderHop prevents peer-forwarding loops across internal mTLS :4648.
	HeaderHop = "X-Flaron-Tunnel-Hop"
	// HeaderOrigMethod / HeaderOrigPath carry the real request metadata for WS tunnels.
	HeaderOrigMethod = "X-Flaron-Tunnel-Method"
	HeaderOrigPath   = "X-Flaron-Tunnel-Path"
	HeaderOrigHost   = "X-Flaron-Tunnel-Host"

	pingInterval    = 20 * time.Second
	pingTimeout     = 10 * time.Second
	peerStatusCache = 3 * time.Second
)

// PeerTarget describes a peer edge's internal mTLS base URL (e.g. "https://198.51.100.2:4648").
type PeerTarget struct {
	NodeID  string
	BaseURL string
}

// OriginTunnelStatus describes live tunnel connectivity for one origin.
type OriginTunnelStatus struct {
	Origin         string   `json:"origin"`
	Connected      bool     `json:"connected"`
	LocalCount     int      `json:"local_count"`
	TotalCount     int      `json:"total_count"`
	ConnectedNodes []string `json:"connected_nodes"`
}

// MintToken creates a new plaintext tunnel token ("ftun_<id>.<secret>") and its
// Raft-safe OriginTunnelToken record (storing only SHA-256(secret)).
func MintToken(originName, label, createdBy string) (plaintext string, record *pb.OriginTunnelToken, err error) {
	originName = strings.TrimSpace(originName)
	if originName == "" {
		return "", nil, errors.New("origin name is required")
	}
	var idBytes [8]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", nil, fmt.Errorf("generate token id: %w", err)
	}
	var secretBytes [32]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return "", nil, fmt.Errorf("generate token secret: %w", err)
	}
	id := hex.EncodeToString(idBytes[:])
	secret := base64.RawURLEncoding.EncodeToString(secretBytes[:])
	sum := sha256.Sum256([]byte(secret))
	return TokenPrefix + id + "." + secret, &pb.OriginTunnelToken{
		Id:         id,
		OriginName: originName,
		Label:      strings.TrimSpace(label),
		TokenHash:  sum[:],
		CreatedAt:  time.Now().UTC().Unix(),
		CreatedBy:  createdBy,
	}, nil
}

// VerifyToken validates a raw "ftun_<id>.<secret>" token against the store and
// checks that the target origin exists and has tunnel_enabled == true.
func VerifyToken(store *config.Store, rawToken string) (*pb.OriginTunnelToken, error) {
	if store == nil {
		return nil, errors.New("store unavailable")
	}
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, TokenPrefix) {
		return nil, errors.New("invalid tunnel token prefix")
	}
	rest := strings.TrimPrefix(rawToken, TokenPrefix)
	id, secret, ok := strings.Cut(rest, ".")
	if !ok || id == "" || secret == "" {
		return nil, errors.New("malformed tunnel token")
	}
	tok, exists := store.GetOriginTunnelToken(id)
	if !exists || tok == nil || len(tok.TokenHash) != sha256.Size {
		return nil, errors.New("unknown tunnel token")
	}
	sum := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(sum[:], tok.TokenHash) != 1 {
		return nil, errors.New("invalid tunnel token secret")
	}
	origin, ok := store.GetOrigin(tok.OriginName)
	if !ok || origin == nil || !origin.TunnelEnabled {
		return nil, errors.New("tunnel is not enabled for this origin")
	}
	return tok, nil
}

type session struct {
	id         string
	tokenID    string
	originName string
	cc         *http2.ClientConn
	cancel     context.CancelFunc
	closed     atomic.Bool
}

// Hub manages outbound origin tunnel connections on an edge node and optionally
// forwards requests to peer edges over internal mTLS :4648 when an origin's
// tunnel is connected elsewhere in the cluster.
type Hub struct {
	nodeID     string
	store      *config.Store
	peerClient *http.Client
	listPeers  func() []PeerTarget
	logger     *slog.Logger

	mu       sync.RWMutex
	sessions map[string][]*session // originName -> active sessions
	rr       map[string]uint64     // originName -> round-robin counter

	peerMu        sync.Mutex
	peerCache     map[string][]PeerTarget // originName -> peers with active tunnel
	peerCacheTime time.Time
}

// HubConfig configures a tunnel Hub.
type HubConfig struct {
	NodeID     string
	Store      *config.Store
	PeerClient *http.Client
	ListPeers  func() []PeerTarget
	Logger     *slog.Logger
}

// NewHub constructs a Hub.
func NewHub(cfg HubConfig) *Hub {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Hub{
		nodeID:     cfg.NodeID,
		store:      cfg.Store,
		peerClient: cfg.PeerClient,
		listPeers:  cfg.ListPeers,
		logger:     cfg.Logger,
		sessions:   make(map[string][]*session),
		rr:         make(map[string]uint64),
		peerCache:  make(map[string][]PeerTarget),
	}
}

// HandleConnect handles GET /.edge/tunnel WebSocket upgrades from flaron-tunnel agents.
func (h *Hub) HandleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	rawTok := strings.TrimSpace(authz[7:])
	tok, err := VerifyToken(h.store, rawTok)
	if err != nil {
		h.logger.Warn("rejected tunnel connect", "remote", r.RemoteAddr, "err", err)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Authenticated via Bearer ftun_ token, not browser cookies.
		Subprotocols:       []string{"flaron-tunnel-v1"},
	})
	if err != nil {
		h.logger.Debug("tunnel websocket accept failed", "origin", tok.OriginName, "err", err)
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	netConn := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	h2t := &http2.Transport{
		AllowHTTP:        true,
		ReadIdleTimeout:  pingInterval,
		PingTimeout:      pingTimeout,
		WriteByteTimeout: 30 * time.Second,
	}
	cc, err := h2t.NewClientConn(netConn)
	if err != nil {
		cancel()
		_ = ws.Close(websocket.StatusInternalError, "http2 setup failed")
		return
	}

	var sidBytes [6]byte
	_, _ = rand.Read(sidBytes[:])
	sess := &session{
		id:         hex.EncodeToString(sidBytes[:]),
		tokenID:    tok.Id,
		originName: tok.OriginName,
		cc:         cc,
		cancel:     cancel,
	}
	h.addSession(sess)
	// Re-verify token & origin flag after registering to close any TOCTOU window
	// if RevokeToken ran concurrently during WebSocket/HTTP2 handshake setup.
	if _, stillValid := h.store.GetOriginTunnelToken(tok.Id); !stillValid {
		h.removeSession(sess)
		cancel()
		_ = cc.Close()
		_ = ws.Close(websocket.StatusPolicyViolation, "token revoked")
		return
	}
	if orig, ok := h.store.GetOrigin(tok.OriginName); !ok || orig == nil || !orig.TunnelEnabled {
		h.removeSession(sess)
		cancel()
		_ = cc.Close()
		_ = ws.Close(websocket.StatusPolicyViolation, "tunnel disabled")
		return
	}
	h.logger.Info("origin tunnel connected", "origin", tok.OriginName, "token_id", tok.Id, "session", sess.id)

	defer func() {
		h.removeSession(sess)
		_ = cc.Close()
		_ = ws.Close(websocket.StatusNormalClosure, "closing")
		h.logger.Info("origin tunnel disconnected", "origin", tok.OriginName, "token_id", tok.Id, "session", sess.id)
	}()

	// Periodically ping over HTTP/2 to detect dead links quickly.
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if sess.closed.Load() {
				return
			}
			pctx, pcancel := context.WithTimeout(ctx, pingTimeout)
			err := cc.Ping(pctx)
			pcancel()
			if err != nil {
				return
			}
		}
	}
}

func (h *Hub) addSession(s *session) {
	h.mu.Lock()
	h.sessions[s.originName] = append(h.sessions[s.originName], s)
	h.mu.Unlock()
}

func (h *Hub) removeSession(s *session) {
	s.closed.Store(true)
	h.mu.Lock()
	list := h.sessions[s.originName]
	out := list[:0]
	for _, item := range list {
		if item.id != s.id {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		delete(h.sessions, s.originName)
	} else {
		h.sessions[s.originName] = out
	}
	h.mu.Unlock()
}

// RevokeToken immediately closes all active tunnel sessions authenticated by tokenID.
func (h *Hub) RevokeToken(tokenID string) {
	if tokenID == "" {
		return
	}
	var toClose []*session
	h.mu.Lock()
	for origin, list := range h.sessions {
		var keep []*session
		for _, s := range list {
			if s.tokenID == tokenID {
				toClose = append(toClose, s)
				continue
			}
			keep = append(keep, s)
		}
		if len(keep) == 0 {
			delete(h.sessions, origin)
		} else {
			h.sessions[origin] = keep
		}
	}
	h.mu.Unlock()
	for _, s := range toClose {
		s.closed.Store(true)
		s.cancel()
		_ = s.cc.Close()
	}
}

func (h *Hub) pickSession(originName string) *session {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := h.sessions[originName]
	if len(list) == 0 {
		return nil
	}
	idx := h.rr[originName] % uint64(len(list))
	h.rr[originName]++
	for i := 0; i < len(list); i++ {
		s := list[(int(idx)+i)%len(list)]
		if !s.closed.Load() && s.cc.CanTakeNewRequest() {
			return s
		}
	}
	return nil
}

// RoundTrip sends an HTTP request to originName over a local tunnel session, or
// forwards it to a peer edge over internal mTLS :4648 if connected elsewhere.
func (h *Hub) RoundTrip(originName string, req *http.Request) (*http.Response, error) {
	if s := h.pickSession(originName); s != nil {
		outReq := req.Clone(req.Context())
		outReq.URL.Scheme = "http"
		outReq.URL.Host = "tunnel.internal"
		outReq.RequestURI = ""
		if outReq.Host == "" {
			outReq.Host = req.Host
		}
		return s.cc.RoundTrip(outReq)
	}

	// Avoid peer forwarding loops.
	if req.Header.Get(HeaderHop) != "" {
		return nil, fmt.Errorf("tunnel: origin %q has no local tunnel session", originName)
	}
	peer, ok := h.findPeerWithTunnel(req.Context(), originName)
	if !ok {
		return nil, fmt.Errorf("tunnel: origin %q is not connected to any edge", originName)
	}

	fwdReq := req.Clone(req.Context())
	fwdReq.URL.Scheme = "https"
	if strings.HasPrefix(peer.BaseURL, "http://") {
		fwdReq.URL.Scheme = "http"
	}
	host := strings.TrimPrefix(strings.TrimPrefix(peer.BaseURL, "https://"), "http://")
	fwdReq.URL.Host = host
	fwdReq.URL.Path = "/internal/tunnel/forward/" + originName
	fwdReq.URL.RawQuery = ""
	fwdReq.RequestURI = ""
	fwdReq.Header.Set(HeaderHop, "1")
	fwdReq.Header.Set(HeaderOrigMethod, req.Method)
	fwdReq.Header.Set(HeaderOrigPath, req.URL.RequestURI())
	fwdReq.Header.Set(HeaderOrigHost, req.Host)
	return h.peerClient.Do(fwdReq)
}

// ProxyWebSocket upgrades a client WebSocket connection and splices raw bytes
// bidirectionally across an HTTP/2 POST stream to the origin's flaron-tunnel agent.
func (h *Hub) ProxyWebSocket(originName string, w http.ResponseWriter, r *http.Request) error {
	s := h.pickSession(originName)
	if s == nil {
		return fmt.Errorf("tunnel: origin %q has no local websocket tunnel session", originName)
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return errors.New("tunnel: response writer does not support hijack")
	}

	pr, pw := io.Pipe()
	tunReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://tunnel.internal/.edge/tunnel-ws", pr)
	if err != nil {
		_ = pw.Close()
		return err
	}
	tunReq.Header = r.Header.Clone()
	// HTTP/2 client strips/rejects Connection/Upgrade headers in requests; send
	// the WebSocket handshake metadata over clean HTTP/2 headers and reconstruct
	// the HTTP/1.1 Upgrade request inside flaron-tunnel.
	if u := tunReq.Header.Get("Upgrade"); u != "" {
		tunReq.Header.Set("X-Flaron-Tunnel-WS-Upgrade", u)
		tunReq.Header.Del("Upgrade")
	}
	tunReq.Header.Del("Connection")
	tunReq.Header.Del("Keep-Alive")
	tunReq.Header.Del("Proxy-Connection")
	tunReq.Header.Del("Transfer-Encoding")
	tunReq.Header.Set(HeaderUpgrade, "websocket")
	tunReq.Header.Set(HeaderOrigMethod, r.Method)
	tunReq.Header.Set(HeaderOrigPath, r.URL.RequestURI())
	tunReq.Header.Set(HeaderOrigHost, r.Host)
	tunReq.Host = r.Host

	resp, err := s.cc.RoundTrip(tunReq)
	if err != nil {
		_ = pw.Close()
		return err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols && resp.StatusCode != http.StatusOK {
		_ = pw.Close()
		_ = resp.Body.Close()
		return fmt.Errorf("tunnel: upstream websocket upgrade returned %d", resp.StatusCode)
	}

	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		_ = pw.Close()
		_ = resp.Body.Close()
		return err
	}

	// Send HTTP/1.1 101 Switching Protocols response back to client using upstream headers.
	var sb strings.Builder
	sb.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "upgrade" || lk == "connection" || lk == "content-length" || lk == "server" || lk == "x-edge" || strings.HasPrefix(lk, "x-flaron-") {
			continue
		}
		for _, v := range vals {
			sb.WriteString(k)
			sb.WriteString(": ")
			sb.WriteString(v)
			sb.WriteString("\r\n")
		}
	}
	sb.WriteString("\r\n")
	if _, err := clientConn.Write([]byte(sb.String())); err != nil {
		_ = pw.Close()
		_ = resp.Body.Close()
		_ = clientConn.Close()
		return err
	}

	// Splice bytes bidirectionally until either side closes.
	done := make(chan struct{}, 2)
	go func() {
		if n := clientBuf.Reader.Buffered(); n > 0 {
			_, _ = io.CopyN(pw, clientBuf, int64(n))
		}
		_, _ = io.Copy(pw, clientConn)
		_ = pw.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, resp.Body)
		_ = resp.Body.Close()
		_ = clientConn.Close()
		done <- struct{}{}
	}()
	<-done
	return nil
}

// LocalCounts returns a snapshot map of originName -> active local tunnel count.
func (h *Hub) LocalCounts() map[string]int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string]int, len(h.sessions))
	for origin, list := range h.sessions {
		var n int
		for _, s := range list {
			if !s.closed.Load() {
				n++
			}
		}
		if n > 0 {
			out[origin] = n
		}
	}
	return out
}

// InternalHandler returns an http.Handler mounted on internal mTLS :4648 for
// /internal/tunnel/status and /internal/tunnel/forward/{origin}.
func (h *Hub) InternalHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/tunnel/status", h.handleInternalStatus)
	mux.HandleFunc("/internal/tunnel/forward/{origin}", h.handleInternalForward)
	return mux
}

func (h *Hub) handleInternalStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"node_id": h.nodeID,
		"origins": h.LocalCounts(),
	})
}

func (h *Hub) handleInternalForward(w http.ResponseWriter, r *http.Request) {
	originName := r.PathValue("origin")
	if originName == "" || r.Header.Get(HeaderHop) != "1" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	s := h.pickSession(originName)
	if s == nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	origMethod := r.Header.Get(HeaderOrigMethod)
	if origMethod == "" {
		origMethod = r.Method
	}
	origPath := r.Header.Get(HeaderOrigPath)
	if origPath == "" {
		origPath = "/"
	}
	if !strings.HasPrefix(origPath, "/") {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	origHost := r.Header.Get(HeaderOrigHost)

	upReq, err := http.NewRequestWithContext(r.Context(), origMethod, "http://tunnel.internal"+origPath, r.Body)
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	upReq.Header = r.Header.Clone()
	upReq.Header.Del(HeaderHop)
	upReq.Header.Del(HeaderOrigMethod)
	upReq.Header.Del(HeaderOrigPath)
	upReq.Header.Del(HeaderOrigHost)
	if origHost != "" {
		upReq.Host = origHost
	}

	resp, err := s.cc.RoundTrip(upReq)
	if err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (h *Hub) findPeerWithTunnel(ctx context.Context, originName string) (PeerTarget, bool) {
	if h.peerClient == nil || h.listPeers == nil {
		return PeerTarget{}, false
	}
	h.peerMu.Lock()
	if time.Since(h.peerCacheTime) < peerStatusCache {
		if peers := h.peerCache[originName]; len(peers) > 0 {
			p := peers[0]
			h.peerMu.Unlock()
			return p, true
		}
		h.peerMu.Unlock()
		return PeerTarget{}, false
	}
	h.peerMu.Unlock()

	h.refreshPeerCache(ctx)

	h.peerMu.Lock()
	defer h.peerMu.Unlock()
	if peers := h.peerCache[originName]; len(peers) > 0 {
		return peers[0], true
	}
	return PeerTarget{}, false
}

func (h *Hub) refreshPeerCache(ctx context.Context) {
	peers := h.listPeers()
	next := make(map[string][]PeerTarget)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, peer := range peers {
		peer := peer
		if peer.NodeID == h.nodeID || peer.BaseURL == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(pctx, http.MethodGet, strings.TrimRight(peer.BaseURL, "/")+"/internal/tunnel/status", nil)
			if err != nil {
				return
			}
			resp, err := h.peerClient.Do(req)
			if err != nil {
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				return
			}
			var payload struct {
				NodeID  string         `json:"node_id"`
				Origins map[string]int `json:"origins"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
				return
			}
			mu.Lock()
			for orig, count := range payload.Origins {
				if count > 0 {
					next[orig] = append(next[orig], peer)
				}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	h.peerMu.Lock()
	h.peerCache = next
	h.peerCacheTime = time.Now()
	h.peerMu.Unlock()
}

// OriginStatus aggregates local and cluster peer tunnel counts for Admin API / UI.
func (h *Hub) OriginStatus(ctx context.Context, originName string) OriginTunnelStatus {
	local := h.LocalCounts()[originName]
	st := OriginTunnelStatus{
		Origin:         originName,
		LocalCount:     local,
		TotalCount:     local,
		ConnectedNodes: []string{},
	}
	if local > 0 && h.nodeID != "" {
		st.ConnectedNodes = append(st.ConnectedNodes, h.nodeID)
	}
	if h.peerClient != nil && h.listPeers != nil {
		h.refreshPeerCache(ctx)
		h.peerMu.Lock()
		for _, p := range h.peerCache[originName] {
			st.TotalCount++
			st.ConnectedNodes = append(st.ConnectedNodes, p.NodeID)
		}
		h.peerMu.Unlock()
	}
	sort.Strings(st.ConnectedNodes)
	st.Connected = st.TotalCount > 0
	return st
}
