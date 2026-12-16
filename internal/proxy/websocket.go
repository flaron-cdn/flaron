package proxy

import (
	"net/http"
	"net/http/httputil"
)

func (s *Server) proxyWebSocket(w http.ResponseWriter, r *http.Request, domain *DomainInfo) {
	target := s.resolveDomainOrigin(r, domain)
	transport := s.transportForOrigin(target, upstreamSNI(r, domain), domain.OriginTLSInsecureSkipVerify || s.originTLSInsecureSkipVerify)

	wsProxy := &httputil.ReverseProxy{
		Transport: transport,
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			if host := req.Header.Get("Host"); host != "" {
				req.Host = host
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.logger.Error("websocket proxy error", "host", r.Host, "err", err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}

	// No timeout — WebSocket connections are long-lived (Matrix chat, live
	// dashboards). The parent context handles shutdown cancellation.
	wsProxy.ServeHTTP(w, r)
}
