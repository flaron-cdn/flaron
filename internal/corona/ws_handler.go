package corona

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

// WSRouter is an http.Handler that routes WebSocket upgrade requests to
// matching Corona Flares. If no Flare matches the route (or the matching
// Flare does not declare RequiresWebSocket), the router delegates to its
// fallback handler — typically the origin proxy.
type WSRouter struct {
	runtime  *Runtime
	store    *FlareStore
	connMgr  *WSConnManager
	fallback http.Handler
	logger   *slog.Logger

	// origins authorized for cross-origin WS handshakes; if empty, only
	// same-host upgrades are accepted (coder/websocket default).
	originPatterns []string

	connSeq atomic.Uint64
}

// WSRouterConfig configures a WSRouter.
type WSRouterConfig struct {
	Runtime        *Runtime
	Store          *FlareStore
	ConnMgr        *WSConnManager
	Fallback       http.Handler
	OriginPatterns []string
	Logger         *slog.Logger
}

// NewWSRouter constructs a WebSocket router for Corona flares.
func NewWSRouter(cfg WSRouterConfig) *WSRouter {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &WSRouter{
		runtime:        cfg.Runtime,
		store:          cfg.Store,
		connMgr:        cfg.ConnMgr,
		fallback:       cfg.Fallback,
		originPatterns: cfg.OriginPatterns,
		logger:         logger,
	}
}

// ServeHTTP implements http.Handler. It is the entry point for the WS branch
// of the proxy pipeline. Aurora rules should already have run before this
// handler executes (the WS chain wraps this handler with auroraMW.Wrap).
func (r *WSRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	host := myhttp.StripPort(req.Host)

	cfg := r.matchFlare(host, req.URL.Path, req.Method)
	if cfg == nil {
		if r.fallback != nil {
			r.fallback.ServeHTTP(w, req)
			return
		}
		http.Error(w, "No WebSocket Flare for route", http.StatusNotFound)
		return
	}

	r.serveFlare(w, req, host, cfg)
}

// matchFlare returns the WS-capable flare configured for this route, or nil.
func (r *WSRouter) matchFlare(host, path, method string) *FlareConfig {
	if r.store == nil {
		return nil
	}
	cfg := r.store.MatchRoute(host, path, method)
	if cfg == nil || !cfg.Enabled || !cfg.RequiresWebSocket {
		return nil
	}
	return cfg
}

func (r *WSRouter) serveFlare(w http.ResponseWriter, req *http.Request, domain string, fc *FlareConfig) {
	acceptOpts := &websocket.AcceptOptions{
		OriginPatterns: r.originPatterns,
	}
	if len(r.originPatterns) == 0 {
		// Default: same-origin only. coder/websocket already enforces this.
		acceptOpts = &websocket.AcceptOptions{}
	}

	conn, err := websocket.Accept(w, req, acceptOpts)
	if err != nil {
		r.logger.Warn("corona: ws upgrade failed",
			"flare", fc.Name, "domain", domain, "error", err)
		return
	}
	// Default to going-away on unexpected exit. Explicit close paths below
	// override this with the right status code via Close().
	defer func() { _ = conn.CloseNow() }()

	connID := r.newConnID()

	sess, err := NewWSSession(WSSessionConfig{
		ConnID:      connID,
		Domain:      domain,
		FlareName:   fc.Name,
		Runtime:     r.runtime,
		ConnMgr:     r.connMgr,
		FlareConfig: fc,
		Logger:      r.logger,
		Method:      req.Method,
		URL:         req.URL.String(),
		Headers:     sanitizeRequestHeaders(req.Header, fc),
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrWSNodeLimit), errors.Is(err, ErrWSSiteLimit):
			_ = conn.Close(websocket.StatusTryAgainLater, "connection limit")
		default:
			r.logger.Warn("corona: ws session init failed",
				"flare", fc.Name, "domain", domain, "error", err)
			_ = conn.Close(websocket.StatusInternalError, "session init failed")
		}
		return
	}
	defer sess.Close()

	// Bind the connection to event-callback closures the host functions invoke.
	send := func(data []byte) error {
		return conn.Write(req.Context(), websocket.MessageText, data)
	}
	closeFn := func(code int) error {
		return conn.Close(websocket.StatusCode(code), "")
	}

	// Dispatch ws_open
	if err := sess.HandleEvent(req.Context(), WSEvent{
		ConnID:    connID,
		Type:      WSEventOpen,
		SendFunc:  send,
		CloseFunc: closeFn,
	}); err != nil {
		r.logger.Warn("corona: ws_open dispatch failed",
			"flare", fc.Name, "domain", domain, "conn", connID, "error", err)
		_ = conn.Close(websocket.StatusInternalError, "open failed")
		return
	}

	r.runReadLoop(req.Context(), conn, sess, fc, domain, send, closeFn)
}

// runReadLoop reads messages from the websocket and dispatches each one as a
// ws_message event. Exits on client close, error, session expiry, or context
// cancellation. Always dispatches a final ws_close event before returning.
func (r *WSRouter) runReadLoop(
	ctx context.Context,
	conn *websocket.Conn,
	sess *WSSession,
	fc *FlareConfig,
	domain string,
	send func([]byte) error,
	closeFn func(int) error,
) {
	closeCode := wsCloseNormalClosure
	connID := sess.ConnID

	for {
		// Check session caps before each read.
		if sess.IsExpired() {
			closeCode = int(websocket.StatusPolicyViolation)
			_ = conn.Close(websocket.StatusPolicyViolation, "session expired")
			break
		}
		if sess.IsIdle() {
			closeCode = int(websocket.StatusPolicyViolation)
			_ = conn.Close(websocket.StatusPolicyViolation, "idle timeout")
			break
		}

		// Bound each blocking Read by the remaining session/idle timeout so
		// silent peers cannot park a goroutine indefinitely.
		readTimeout := defaultWSIdleTimeout
		if rem := time.Until(sess.startedAt.Add(defaultWSSessionMax)); rem < readTimeout {
			readTimeout = rem
		}
		if readTimeout <= 0 {
			closeCode = int(websocket.StatusPolicyViolation)
			_ = conn.Close(websocket.StatusPolicyViolation, "session expired")
			break
		}
		readCtx, readCancel := context.WithTimeout(ctx, readTimeout)
		_, data, err := conn.Read(readCtx)
		readCancel()
		if err != nil {
			if readCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
				closeCode = int(websocket.StatusPolicyViolation)
				_ = conn.Close(websocket.StatusPolicyViolation, "idle timeout")
			} else if status := websocket.CloseStatus(err); status != -1 {
				closeCode = int(status)
			} else {
				closeCode = wsCloseGoingAway
			}
			break
		}

		if err := sess.HandleEvent(ctx, WSEvent{
			ConnID:    connID,
			Type:      WSEventMessage,
			Data:      data,
			SendFunc:  send,
			CloseFunc: closeFn,
		}); err != nil {
			switch {
			case errors.Is(err, ErrWSSessionExpiry), errors.Is(err, ErrWSIdleTimeout):
				closeCode = int(websocket.StatusPolicyViolation)
				_ = conn.Close(websocket.StatusPolicyViolation, "session limit")
			default:
				r.logger.Warn("corona: ws_message dispatch failed",
					"flare", fc.Name, "domain", domain, "conn", connID, "error", err)
				closeCode = int(websocket.StatusInternalError)
				_ = conn.Close(websocket.StatusInternalError, "dispatch failed")
			}
			break
		}
	}

	// Final ws_close event — best-effort, errors only logged.
	_ = sess.HandleEvent(context.Background(), WSEvent{
		ConnID:    connID,
		Type:      WSEventClose,
		CloseCode: closeCode,
		SendFunc:  send,
		CloseFunc: closeFn,
	})
}

// newConnID returns a per-router monotonic connection identifier.
func (r *WSRouter) newConnID() string {
	n := r.connSeq.Add(1)
	return formatConnID(n)
}

func formatConnID(n uint64) string {
	const hex = "0123456789abcdef"
	buf := [16]byte{}
	for i := 15; i >= 0; i-- {
		buf[i] = hex[n&0xF]
		n >>= 4
	}
	return "ws-" + string(buf[:])
}
