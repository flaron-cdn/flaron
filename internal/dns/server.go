package dns

import (
	"context"
	"fmt"
	"log/slog"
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

// Server runs authoritative DNS on UDP and TCP.
type Server struct {
	udp    *dns.Server
	tcp    *dns.Server
	logger *slog.Logger
}

func NewServer(addr string, handler *Handler, logger *slog.Logger) *Server {
	var tsigProvider dns.TsigProvider
	if handler != nil {
		tsigProvider = handler.TSIGProvider()
	}
	return &Server{
		udp: &dns.Server{
			Addr:          addr,
			Net:           "udp",
			Handler:       handler,
			TsigProvider:  tsigProvider,
			MsgAcceptFunc: serverMsgAcceptFunc,
			UDPSize:       defaultDNSUDPSize,
			ReadTimeout:   defaultDNSReadTimeout,
			WriteTimeout:  defaultDNSWriteTimeout,
		},
		tcp: &dns.Server{
			Addr:          addr,
			Net:           "tcp",
			Handler:       handler,
			TsigProvider:  tsigProvider,
			MsgAcceptFunc: serverMsgAcceptFunc,
			ReadTimeout:   defaultDNSReadTimeout,
			WriteTimeout:  defaultDNSWriteTimeout,
			IdleTimeout:   func() time.Duration { return defaultDNSIdleTimeout },
			MaxTCPQueries: defaultDNSMaxTCPQuery,
		},
		logger: logger,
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
	errCh := make(chan error, 2)

	go func() {
		s.logger.Info("dns server starting", "addr", s.udp.Addr, "proto", "udp")
		errCh <- s.udp.ListenAndServe()
	}()

	go func() {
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
