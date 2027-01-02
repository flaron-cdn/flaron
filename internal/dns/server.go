package dns

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultDNSReadTimeout  = 5 * time.Second
	defaultDNSWriteTimeout = 5 * time.Second
	defaultDNSIdleTimeout  = 10 * time.Second
	defaultDNSMaxTCPQuery  = 100
	defaultDNSUDPSize      = 1232
)

type atomicDNSHandler struct {
	cur atomic.Pointer[dns.Handler]
}

func (a *atomicDNSHandler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if p := a.cur.Load(); p != nil && *p != nil {
		(*p).ServeDNS(w, r)
		return
	}
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeServerFailure)
	_ = w.WriteMsg(m)
}

func (a *atomicDNSHandler) Store(h dns.Handler) {
	if h == nil {
		a.cur.Store(nil)
		return
	}
	a.cur.Store(&h)
}

// Server runs authoritative DNS on UDP and TCP.
type Server struct {
	udp     *dns.Server
	tcp     *dns.Server
	handler *atomicDNSHandler
	logger  *slog.Logger
}

func NewServer(addr string, handler *Handler, logger *slog.Logger) *Server {
	var tsigProvider dns.TsigProvider
	if handler != nil {
		tsigProvider = handler.TSIGProvider()
	}
	ah := &atomicDNSHandler{}
	if handler != nil {
		ah.Store(handler)
	}
	return &Server{
		udp: &dns.Server{
			Addr:          addr,
			Net:           "udp",
			Handler:       ah,
			TsigProvider:  tsigProvider,
			MsgAcceptFunc: serverMsgAcceptFunc,
			UDPSize:       defaultDNSUDPSize,
			ReadTimeout:   defaultDNSReadTimeout,
			WriteTimeout:  defaultDNSWriteTimeout,
		},
		tcp: &dns.Server{
			Addr:          addr,
			Net:           "tcp",
			Handler:       ah,
			TsigProvider:  tsigProvider,
			MsgAcceptFunc: serverMsgAcceptFunc,
			ReadTimeout:   defaultDNSReadTimeout,
			WriteTimeout:  defaultDNSWriteTimeout,
			IdleTimeout:   func() time.Duration { return defaultDNSIdleTimeout },
			MaxTCPQueries: defaultDNSMaxTCPQuery,
		},
		handler: ah,
		logger:  logger,
	}
}

// SetHandler atomically swaps the active DNS request handler without reopening sockets.
func (s *Server) SetHandler(h dns.Handler) {
	if s != nil && s.handler != nil {
		s.handler.Store(h)
	}
}

// serverMsgAcceptFunc extends dns.DefaultMsgAcceptFunc to accept bounded
// RFC 2136 dynamic UPDATE packets (OpcodeUpdate) while keeping strict section
// limits on QUERY and NOTIFY packets.
func serverMsgAcceptFunc(dh dns.Header) dns.MsgAcceptAction {
	if isResponse := dh.Bits&(1<<15) != 0; isResponse {
		return dns.MsgIgnore
	}
	opcode := int(dh.Bits>>11) & 0xF
	if opcode == dns.OpcodeUpdate {
		if dh.Qdcount != 1 || dh.Ancount > 32 || dh.Nscount > 64 || dh.Arcount > 16 {
			return dns.MsgReject
		}
		return dns.MsgAccept
	}
	return dns.DefaultMsgAcceptFunc(dh)
}

// Start runs UDP and TCP DNS servers until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	return s.StartWithListeners(ctx, nil, nil)
}

// StartWithListeners runs UDP and TCP DNS servers on inherited sockets when
// provided, falling back to binding s.udp.Addr / s.tcp.Addr otherwise.
func (s *Server) StartWithListeners(ctx context.Context, udpConn net.PacketConn, tcpLn net.Listener) error {
	errCh := make(chan error, 2)

	go func() {
		if udpConn != nil {
			s.logger.Info("dns server starting on inherited socket", "addr", udpConn.LocalAddr().String(), "proto", "udp")
			s.udp.PacketConn = udpConn
			errCh <- s.udp.ActivateAndServe()
			return
		}
		s.logger.Info("dns server starting", "addr", s.udp.Addr, "proto", "udp")
		errCh <- s.udp.ListenAndServe()
	}()

	go func() {
		if tcpLn != nil {
			s.logger.Info("dns server starting on inherited listener", "addr", tcpLn.Addr().String(), "proto", "tcp")
			s.tcp.Listener = tcpLn
			errCh <- s.tcp.ActivateAndServe()
			return
		}
		s.logger.Info("dns server starting", "addr", s.tcp.Addr, "proto", "tcp")
		errCh <- s.tcp.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("dns server error: %w", err)
	case <-ctx.Done():
		s.logger.Info("dns server shutting down")
		udpErr := s.udp.Shutdown()
		tcpErr := s.tcp.Shutdown()
		if udpErr != nil {
			return fmt.Errorf("udp shutdown: %w", udpErr)
		}
		if tcpErr != nil {
			return fmt.Errorf("tcp shutdown: %w", tcpErr)
		}
		return nil
	}
}
