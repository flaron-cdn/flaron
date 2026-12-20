package corona

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxWSPerSite  int32 = 1000
	defaultMaxWSPerNode  int32 = 50000
	defaultWSSessionMax        = 3600 * time.Second
	defaultWSIdleTimeout       = 300 * time.Second
	wsCloseNormalClosure       = 1000
	wsCloseGoingAway           = 1001
)

// WSConnManager tracks active WebSocket connections with per-site and per-node limits.
type WSConnManager struct {
	mu        sync.Mutex
	sites     map[string]*siteConns // domain -> site tracking
	nodeCount atomic.Int32
	nodeMax   int32
	logger    *slog.Logger
}

type siteConns struct {
	count atomic.Int32
}

// WSConnManagerConfig configures the connection manager.
type WSConnManagerConfig struct {
	NodeMax int32
	Logger  *slog.Logger
}

// NewWSConnManager creates a connection manager with node-level limits.
func NewWSConnManager(cfg WSConnManagerConfig) *WSConnManager {
	nodeMax := cfg.NodeMax
	if nodeMax <= 0 {
		nodeMax = defaultMaxWSPerNode
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &WSConnManager{
		sites:   make(map[string]*siteConns),
		nodeMax: nodeMax,
		logger:  logger,
	}
}

func (m *WSConnManager) siteMaxConns(fc *FlareConfig) int32 {
	if fc != nil && fc.MaxWSConnections > 0 {
		return fc.MaxWSConnections
	}
	return defaultMaxWSPerSite
}

// Acquire attempts to reserve a WS connection slot for a domain.
// Returns a release function on success.
func (m *WSConnManager) Acquire(domain string, fc *FlareConfig) (release func(), err error) {
	if m.nodeCount.Load() >= m.nodeMax {
		return nil, ErrWSNodeLimit
	}

	m.mu.Lock()
	sc, ok := m.sites[domain]
	if !ok {
		sc = &siteConns{}
		m.sites[domain] = sc
	}
	m.mu.Unlock()

	siteMax := m.siteMaxConns(fc)
	if sc.count.Load() >= siteMax {
		return nil, ErrWSSiteLimit
	}

	// Atomically claim both slots — node first, then site.
	newNode := m.nodeCount.Add(1)
	if newNode > m.nodeMax {
		m.nodeCount.Add(-1)
		return nil, ErrWSNodeLimit
	}

	newSite := sc.count.Add(1)
	if newSite > siteMax {
		sc.count.Add(-1)
		m.nodeCount.Add(-1)
		return nil, ErrWSSiteLimit
	}

	released := atomic.Bool{}
	return func() {
		if released.CompareAndSwap(false, true) {
			remaining := sc.count.Add(-1)
			m.nodeCount.Add(-1)
			// When this site drops to zero connections, drop the map entry
			// so sites that come and go don't leak map slots forever.
			if remaining == 0 {
				m.mu.Lock()
				if sc.count.Load() == 0 {
					delete(m.sites, domain)
				}
				m.mu.Unlock()
			}
		}
	}, nil
}

// SiteCount returns active connections for a domain.
func (m *WSConnManager) SiteCount(domain string) int32 {
	m.mu.Lock()
	sc, ok := m.sites[domain]
	m.mu.Unlock()
	if !ok {
		return 0
	}
	return sc.count.Load()
}

// NodeCount returns total active connections on this node.
func (m *WSConnManager) NodeCount() int32 {
	return m.nodeCount.Load()
}

// WSEventType identifies the WebSocket lifecycle event.
type WSEventType string

const (
	WSEventOpen    WSEventType = "open"
	WSEventMessage WSEventType = "message"
	WSEventClose   WSEventType = "close"
)

// WSEvent describes a single WebSocket event dispatched to a Flare.
//
// Method, URL, and Headers describe the original HTTP upgrade request and
// stay constant for the lifetime of the WebSocket. They are propagated to
// the InvocationContext so guest code can read them via req_method/req_url/
// req_header from inside ws_open/ws_message/ws_close handlers — many flares
// extract identifiers (e.g. card_serial) from the upgrade URL.
type WSEvent struct {
	ConnID    string
	Type      WSEventType
	Data      []byte
	CloseCode int
	Method    string
	URL       string
	Headers   http.Header
	SendFunc  func([]byte) error
	CloseFunc func(int) error
}

// DispatchEvent invokes the matching Wasm export for a WebSocket event.
// Each event gets a fresh Wasm instance — modules do not stay resident.
func DispatchEvent(ctx context.Context, rt *Runtime, flareName string, event WSEvent) error {
	cf, ok := rt.GetModule(flareName)
	if !ok {
		return ErrFlareNotFound
	}

	cfg := cf.Config()
	if !cfg.RequiresWebSocket {
		return ErrWSNotSupported
	}

	if !rt.AcquireGlobal() {
		return ErrGlobalLimit
	}
	defer rt.ReleaseGlobal()

	select {
	case cf.sem <- struct{}{}:
		defer func() { <-cf.sem }()
	default:
		return ErrConcurrencyLimit
	}

	cf.active.Add(1)
	defer cf.active.Add(-1)

	durationMS := cfg.Limits.MaxDurationMS
	if durationMS <= 0 {
		durationMS = 50
	}
	if durationMS > hardCapDurationMS {
		durationMS = hardCapDurationMS
	}

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(durationMS)*time.Millisecond)
	defer cancel()

	invCtx := &InvocationContext{
		Method:      event.Method,
		URL:         event.URL,
		Headers:     event.Headers,
		FlareConfig: cfg,
		RespStatus:  200,
		RespHeaders: make(map[string]string),
		WsConnID:    event.ConnID,
		WsEventType: string(event.Type),
		WsEventData: event.Data,
		WsCloseCode: event.CloseCode,
		WsSend:      event.SendFunc,
		WsClose:     event.CloseFunc,
		stdout:      &bytes.Buffer{},
		stderr:      &bytes.Buffer{},
	}

	wazCtx := WithInvocationContext(execCtx, invCtx)

	inst, err := cf.getInstance(wazCtx, invCtx)
	if err != nil {
		return fmt.Errorf("corona: ws dispatch instantiate %q: %w", flareName, err)
	}
	defer func() { _ = inst.mod.Close(wazCtx) }()

	exportName := "ws_" + string(event.Type)
	fn := inst.mod.ExportedFunction(exportName)
	if fn == nil {
		return fmt.Errorf("corona: flare %q does not export %s", flareName, exportName)
	}

	if _, err := fn.Call(wazCtx); err != nil {
		return fmt.Errorf("corona: %s call on %q: %w", exportName, flareName, err)
	}

	return nil
}

// WSSession manages the lifecycle of a single WebSocket connection to a Flare.
type WSSession struct {
	ConnID    string
	Domain    string
	FlareName string
	Runtime   *Runtime
	ConnMgr   *WSConnManager
	Logger    *slog.Logger

	// HTTP upgrade request metadata, captured once and propagated to every
	// dispatched event so guest handlers can read req_method/req_url/req_header.
	Method  string
	URL     string
	Headers http.Header

	release     func()
	lastMessage atomic.Int64 // unix timestamp
	startedAt   time.Time
	closed      atomic.Bool
}

// WSSessionConfig configures a new WebSocket session.
type WSSessionConfig struct {
	ConnID      string
	Domain      string
	FlareName   string
	Runtime     *Runtime
	ConnMgr     *WSConnManager
	FlareConfig *FlareConfig
	Logger      *slog.Logger
	Method      string
	URL         string
	Headers     http.Header
}

// NewWSSession creates and starts a WebSocket session.
// Acquires a connection slot — caller must call Close when done.
func NewWSSession(cfg WSSessionConfig) (*WSSession, error) {
	release, err := cfg.ConnMgr.Acquire(cfg.Domain, cfg.FlareConfig)
	if err != nil {
		return nil, fmt.Errorf("corona: ws session acquire for %q: %w", cfg.Domain, err)
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &WSSession{
		ConnID:    cfg.ConnID,
		Domain:    cfg.Domain,
		FlareName: cfg.FlareName,
		Runtime:   cfg.Runtime,
		ConnMgr:   cfg.ConnMgr,
		Logger:    logger,
		Method:    cfg.Method,
		URL:       cfg.URL,
		Headers:   cfg.Headers,
		release:   release,
		startedAt: time.Now(),
	}
	s.lastMessage.Store(time.Now().Unix())
	return s, nil
}

// HandleEvent dispatches a WS event to the Flare for this session.
func (s *WSSession) HandleEvent(ctx context.Context, event WSEvent) error {
	if s.closed.Load() {
		return ErrWSSessionExpiry
	}

	elapsed := time.Since(s.startedAt)
	if elapsed > defaultWSSessionMax && event.Type != WSEventClose {
		return ErrWSSessionExpiry
	}

	idle := time.Since(time.Unix(s.lastMessage.Load(), 0))
	if idle > defaultWSIdleTimeout && event.Type != WSEventClose {
		return ErrWSIdleTimeout
	}

	s.lastMessage.Store(time.Now().Unix())

	event.ConnID = s.ConnID
	if event.Method == "" {
		event.Method = s.Method
	}
	if event.URL == "" {
		event.URL = s.URL
	}
	if event.Headers == nil {
		event.Headers = s.Headers
	}
	return DispatchEvent(ctx, s.Runtime, s.FlareName, event)
}

// Close releases the connection slot.
func (s *WSSession) Close() {
	if s.closed.CompareAndSwap(false, true) {
		if s.release != nil {
			s.release()
		}
	}
}

// IsExpired checks session max duration.
func (s *WSSession) IsExpired() bool {
	return time.Since(s.startedAt) > defaultWSSessionMax
}

// IsIdle checks idle timeout.
func (s *WSSession) IsIdle() bool {
	idle := time.Since(time.Unix(s.lastMessage.Load(), 0))
	return idle > defaultWSIdleTimeout
}
