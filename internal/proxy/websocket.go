package proxy

import (
	"errors"
	"net/http"
	"net/http/httputil"
	"strings"
)

var errWSNonSwitchingProtocols = errors.New("proxy: upstream did not return 101 Switching Protocols")

func (s *Server) proxyWebSocket(w http.ResponseWriter, r *http.Request, domain *DomainInfo) {
	if domain == nil || !domain.Websocket {
		http.Error(w, "WebSocket not enabled", http.StatusForbidden)
		return
	}

	scrubIncomingHeaders(r)
	s.enrichGeoHeaders(r, clientIP(r))

	target, tlsOpts, ok := s.resolveProxyTarget(r, domain)
	if !ok {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	if tlsOpts.tunnelEnabled && s.tunnelHub != nil && tlsOpts.originName != "" {
		if err := s.tunnelHub.ProxyWebSocket(tlsOpts.originName, w, r); err != nil {
			s.logger.Error("tunneled websocket proxy error", "host", r.Host, "origin", tlsOpts.originName, "err", err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		}
		return
	}
	transport := s.transportForOrigin(target, tlsOpts)

	wsProxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			s.rewriteRequest(pr, target)
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode != http.StatusSwitchingProtocols {
				return errWSNonSwitchingProtocols
			}
			resp.Header.Del("Server")
			resp.Header.Del("X-Edge")
			for k := range resp.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-flaron-") {
					delete(resp.Header, k)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, errWSNonSwitchingProtocols) {
				http.Error(w, "WebSocket Upgrade Required", http.StatusUpgradeRequired)
				return
			}
			s.logger.Error("websocket proxy error", "host", r.Host, "err", err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}

	// No timeout — WebSocket connections are long-lived (Matrix chat, live
	// dashboards). The parent context handles shutdown cancellation.
	wsProxy.ServeHTTP(w, r)
}
