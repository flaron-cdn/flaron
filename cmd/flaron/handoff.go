package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/config"
	"github.com/flaron-cdn/flaron/internal/dns"
	"github.com/flaron-cdn/flaron/internal/handoff"
	"github.com/flaron-cdn/flaron/internal/sdnotify"
	"google.golang.org/protobuf/proto"
)

const (
	defaultDrainTimeout   = 30 * time.Second
	defaultPrewarmTimeout = handoff.DefaultPrewarmTimeout
	defaultCutoverTimeout = handoff.DefaultCutoverTimeout
)

func envDuration(key string, fallback time.Duration) time.Duration {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

func drainTimeout() time.Duration {
	return envDuration("FLARON_DRAIN_TIMEOUT", defaultDrainTimeout)
}

// liveListenerRegistry tracks raw TCP/UDP sockets so SIGUSR2 can duplicate
// their FDs cleanly before handing them to a pre-warmed replacement process.
type liveListenerRegistry struct {
	mu      sync.Mutex
	tcp     map[string]net.Listener
	udp     map[string]net.PacketConn
	servers []*namedHTTPServer
}

type namedHTTPServer struct {
	name      string
	srv       *http.Server
	ln        net.Listener
	tracker   *handoff.HTTPDrainTracker
	serveDone chan struct{}
	draining  atomic.Bool
}

func newLiveListenerRegistry() *liveListenerRegistry {
	return &liveListenerRegistry{
		tcp: make(map[string]net.Listener),
		udp: make(map[string]net.PacketConn),
	}
}

func (r *liveListenerRegistry) SetTCP(name string, ln net.Listener) {
	if r == nil || name == "" || ln == nil {
		return
	}
	r.mu.Lock()
	r.tcp[name] = ln
	r.mu.Unlock()
}

func (r *liveListenerRegistry) SetUDP(name string, pc net.PacketConn) {
	if r == nil || name == "" || pc == nil {
		return
	}
	r.mu.Lock()
	r.udp[name] = pc
	r.mu.Unlock()
}

func (r *liveListenerRegistry) TrackHTTPServer(name string, srv *http.Server) {
	if r == nil || srv == nil {
		return
	}
	tracker := handoff.NewHTTPDrainTracker()
	tracker.Attach(srv)
	r.mu.Lock()
	ln := r.tcp[name]
	r.servers = append(r.servers, &namedHTTPServer{
		name:      name,
		srv:       srv,
		ln:        ln,
		tracker:   tracker,
		serveDone: make(chan struct{}),
	})
	r.mu.Unlock()
}

func (r *liveListenerRegistry) MarkServeDone(name string) {
	if r == nil || name == "" {
		return
	}
	r.mu.Lock()
	for _, entry := range r.servers {
		if entry.name == name {
			select {
			case <-entry.serveDone:
			default:
				close(entry.serveDone)
			}
		}
	}
	r.mu.Unlock()
}

func (r *liveListenerRegistry) IsDraining(name string) bool {
	if r == nil || name == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, entry := range r.servers {
		if entry.name == name {
			return entry.draining.Load()
		}
	}
	return false
}

func (r *liveListenerRegistry) ShutdownServer(name string, timeout time.Duration, logger *slog.Logger) {
	if r == nil {
		return
	}
	r.mu.Lock()
	var target *namedHTTPServer
	for _, entry := range r.servers {
		if entry.name == name {
			target = entry
			break
		}
	}
	r.mu.Unlock()
	if target == nil {
		return
	}
	target.draining.Store(true)
	if timeout <= 0 {
		timeout = defaultDrainTimeout
	}
	if err := target.tracker.Drain(target.srv, target.ln, target.serveDone, timeout); err != nil && err != context.Canceled {
		logger.Warn("graceful http shutdown timed out", "server", target.name, "timeout", timeout, "error", err)
	}
}

func (r *liveListenerRegistry) Export() ([]handoff.ExportedListener, func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var exported []handoff.ExportedListener
	cleanup := func() {
		for _, el := range exported {
			if el.File != nil {
				_ = el.File.Close()
			}
		}
	}

	for name, ln := range r.tcp {
		tl, ok := ln.(*net.TCPListener)
		if !ok {
			continue
		}
		f, err := tl.File()
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("dup tcp listener %s: %w", name, err)
		}
		exported = append(exported, handoff.ExportedListener{Name: name, File: f})
	}
	for name, pc := range r.udp {
		uc, ok := pc.(*net.UDPConn)
		if !ok {
			continue
		}
		f, err := uc.File()
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("dup udp socket %s: %w", name, err)
		}
		exported = append(exported, handoff.ExportedListener{Name: name, File: f})
	}
	return exported, cleanup, nil
}

func (r *liveListenerRegistry) ShutdownAllHTTP(timeout time.Duration, logger *slog.Logger) {
	r.mu.Lock()
	srvs := append([]*namedHTTPServer(nil), r.servers...)
	r.mu.Unlock()

	var wg sync.WaitGroup
	for _, entry := range srvs {
		entry := entry
		entry.draining.Store(true)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if timeout <= 0 {
				timeout = defaultDrainTimeout
			}
			if err := entry.tracker.Drain(entry.srv, entry.ln, entry.serveDone, timeout); err != nil && err != context.Canceled {
				logger.Warn("graceful http shutdown timed out", "server", entry.name, "timeout", timeout, "error", err)
			}
		}()
	}
	wg.Wait()
}

// raftReadyGate briefly holds mutating Admin API requests while a handoff child
// finishes opening Raft after cutover.
func raftReadyGate(raftReady <-chan struct{}, next http.Handler) http.Handler {
	if raftReady == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			select {
			case <-raftReady:
			case <-r.Context().Done():
				http.Error(w, "raft initializing", http.StatusServiceUnavailable)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type handoffRuntime struct {
	child        *handoff.ChildSession
	systemd      *sdnotify.ListenerSet
	prewarmStore *config.Store
	dnsServer    *dns.Server
	dnsCancel    context.CancelFunc
	dnsDone      chan struct{}
	raftReady    chan struct{}
	live         *liveListenerRegistry
	mu           sync.Mutex
	dnsStarted   bool
}

func newHandoffRuntime(live *liveListenerRegistry) *handoffRuntime {
	return &handoffRuntime{
		raftReady: make(chan struct{}),
		live:      live,
	}
}

func (hr *handoffRuntime) takeTCP(name string, port int) net.Listener {
	if hr == nil {
		return nil
	}
	if hr.child != nil && hr.child.Listeners != nil {
		if ln := hr.child.Listeners.TakeTCP(name); ln != nil {
			return ln
		}
	}
	if hr.systemd != nil {
		if ln := hr.systemd.TakeTCP(name, port); ln != nil {
			return ln
		}
	}
	return nil
}

func (hr *handoffRuntime) takeUDP(name string, port int) net.PacketConn {
	if hr == nil {
		return nil
	}
	if hr.child != nil && hr.child.Listeners != nil {
		if pc := hr.child.Listeners.TakeUDP(name); pc != nil {
			return pc
		}
	}
	if hr.systemd != nil {
		if pc := hr.systemd.TakeUDP(name, port); pc != nil {
			return pc
		}
	}
	return nil
}

func (hr *handoffRuntime) startPrewarmedDNS(logger *slog.Logger) {
	if hr == nil || hr.child == nil {
		return
	}
	hr.mu.Lock()
	if hr.dnsStarted {
		hr.mu.Unlock()
		return
	}
	hr.mu.Unlock()

	dnsAddr := envOr("FLARON_DNS_ADDR", "0.0.0.0:53")
	dnsPort := portFromAddr(dnsAddr, 53)
	udpConn := hr.takeUDP("dns-udp", dnsPort)
	tcpLn := hr.takeTCP("dns-tcp", dnsPort)
	if udpConn != nil || tcpLn != nil {
		hr.mu.Lock()
		hr.dnsStarted = true
		hr.mu.Unlock()
		if udpConn != nil {
			hr.live.SetUDP("dns-udp", udpConn)
		}
		if tcpLn != nil {
			hr.live.SetTCP("dns-tcp", tcpLn)
		}
		preDNSHandler := dns.NewHandler(hr.prewarmStore, nil, logger.With("component", "prewarm-dns"))
		ds := dns.NewServer(dnsAddr, preDNSHandler, logger.With("component", "dns"))
		hr.dnsServer = ds
		dnsCtx, dnsCancel := context.WithCancel(context.Background())
		dnsDone := make(chan struct{})
		hr.dnsCancel = dnsCancel
		hr.dnsDone = dnsDone
		go func() {
			defer close(dnsDone)
			if err := ds.StartWithListeners(dnsCtx, udpConn, tcpLn); err != nil {
				logger.Warn("prewarm dns serve error", "error", err)
			}
		}()
		logger.Info("handoff child serving prewarmed DNS on inherited sockets; HTTP/TLS sockets held open in kernel backlog until full live pipeline starts")
	}
}

func wireSIGUSR2Handoff(
	ctx context.Context,
	node *cluster.Node,
	p *proxySetup,
	live *liveListenerRegistry,
	releaseExtraLocks func(),
	logger *slog.Logger,
) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGUSR2)
	var coord handoff.Coordinator

	go func() {
		defer signal.Stop(sigCh)
		for {
			select {
			case <-ctx.Done():
				return
			case <-sigCh:
				logger.Info("received SIGUSR2, initiating zero-downtime pre-start handoff")
				snap := node.Store().Snapshot()
				snapBytes, err := proto.Marshal(snap)
				if err != nil {
					logger.Error("handoff: marshal config snapshot failed", "error", err)
					continue
				}
				exported, cleanup, err := live.Export()
				if err != nil {
					logger.Error("handoff: export live listeners failed", "error", err)
					continue
				}
				drainDone := make(chan struct{})
				dt := drainTimeout()
				reloadErr := coord.InitiateReload(handoff.ParentConfig{
					Snapshot:       snapBytes,
					Listeners:      exported,
					PrewarmTimeout: envDuration("FLARON_HANDOFF_PREWARM_TIMEOUT", defaultPrewarmTimeout),
					CutoverTimeout: envDuration("FLARON_HANDOFF_CUTOVER_TIMEOUT", defaultCutoverTimeout),
					Logger:         logger.With("component", "handoff"),
					OnPrewarmReady: func() error {
						_ = sdnotify.Reloading()
						p.proxySrv.SetDraining(true)

						// Stop accepting new connections and wait a bounded grace period for
						// active HTTP requests to complete against intact BoltDB/Comet/Spark/
						// Quasar/Audit stores before releasing exclusive locks to the child.
						// Inherited listener copies in the child keep accepting into the kernel
						// listen backlog throughout the drain.
						go func() {
							defer close(drainDone)
							live.ShutdownAllHTTP(dt, logger)
						}()
						dbGrace := envDuration("FLARON_HANDOFF_DB_GRACE", 5*time.Second)
						if dbGrace > dt {
							dbGrace = dt
						}
						select {
						case <-drainDone:
						case <-time.After(dbGrace):
							logger.Warn("handoff: http drain still running after db grace; releasing locks so child can start", "grace", dbGrace)
						}

						tStep := time.Now()
						if node.IsLeader() {
							logger.Info("handoff: transferring raft leadership before lock release")
							if err := node.Raft().LeadershipTransfer().Error(); err != nil {
								logger.Warn("handoff: leadership transfer failed", "error", err)
							}
						}
						if p.analyticsEngine != nil && p.analyticsDB != nil {
							p.analyticsEngine.WaitLoad()
							if err := p.analyticsEngine.FlushToDB(p.analyticsDB); err != nil {
								logger.Warn("handoff: flush analytics failed", "error", err)
							}
							_ = p.analyticsDB.Close()
							logger.Info("handoff: analytics db closed", "elapsed_ms", time.Since(tStep).Milliseconds())
						}
						tStep = time.Now()
						if p.plasmaGossip != nil {
							if err := p.plasmaGossip.Shutdown(); err != nil {
								logger.Warn("handoff: plasma gossip shutdown failed", "error", err)
							}
							logger.Info("handoff: plasma gossip stopped", "elapsed_ms", time.Since(tStep).Milliseconds())
						}
						tStep = time.Now()
						if p.sparkStore != nil {
							p.sparkStore.Close()
						}
						if p.cometMgr != nil {
							if err := p.cometMgr.Close(); err != nil {
								logger.Warn("handoff: comet close failed", "error", err)
							}
						}
						if releaseExtraLocks != nil {
							releaseExtraLocks()
						}
						err := node.Shutdown()
						logger.Info("handoff: all locks released", "elapsed_ms", time.Since(tStep).Milliseconds(), "raft_err", err)
						return err
					},
					OnCutoverComplete: func() {
						// Wait for the full parent HTTP drain so zero slow uploads or
						// HTTP/2 streams are aborted prematurely.
						<-drainDone
						logger.Info("handoff: parent drain complete, exiting cleanly")
						os.Exit(0)
					},
				})
				cleanup()
				if reloadErr != nil {
					logger.Error("handoff aborted; continuing to serve uninterrupted", "error", reloadErr)
				}
			}
		}
	}()
}
