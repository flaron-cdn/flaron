package dns

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/miekg/dns"
)

// Server runs authoritative DNS on UDP and TCP.
type Server struct {
	udp    *dns.Server
	tcp    *dns.Server
	logger *slog.Logger
}

func NewServer(addr string, handler *Handler, logger *slog.Logger) *Server {
	return &Server{
		udp: &dns.Server{
			Addr:    addr,
			Net:     "udp",
			Handler: handler,
		},
		tcp: &dns.Server{
			Addr:    addr,
			Net:     "tcp",
			Handler: handler,
		},
		logger: logger,
	}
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
