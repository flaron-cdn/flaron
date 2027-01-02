package proxy

import (
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/probe"
	"github.com/flaron-cdn/flaron/internal/rum"
)

// ProbeEndpointsMiddleware intercepts flat /.edge/probe.js, /.edge/ping, and
// /.edge/probe-report endpoints on configured domains inside SovereigntyMiddleware
// so sites can collect same-origin real-user latency and page-load RUM with zero
// external probe host or CSP changes.
func ProbeEndpointsMiddleware(store *config.Store, nodeID string, rumGate *atomic.Bool, rumHandler *rum.Handler, next http.Handler) http.Handler {
	scriptBytes := probe.ScriptBytes()
	pingLimiter := newPWRateLimiter(120, 30)
	edgeHeader := strings.TrimSpace(nodeID)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p != probe.EndpointProbeJS && p != probe.EndpointPing && p != probe.EndpointProbeReport {
			next.ServeHTTP(w, r)
			return
		}

		host := myhttp.NormalizeHost(r.Host)
		cfgDomain := host
		if store != nil {
			dc, ok := store.LookupDomainWithWildcard(host)
			if !ok {
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
			if dc != nil && strings.TrimSpace(dc.Domain) != "" {
				cfgDomain = strings.ToLower(strings.TrimSpace(dc.Domain))
			}
		}

		switch p {
		case probe.EndpointProbeJS:
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", probe.ScriptContentType)
			w.Header().Set("Cache-Control", "public, max-age=3600")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(scriptBytes)
			}

		case probe.EndpointPing:
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				clientIP = strings.TrimSpace(r.RemoteAddr)
			}
			if !pingLimiter.allow(clientIP, time.Now()) {
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Timing-Allow-Origin", "*")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if edgeHeader != "" {
				w.Header().Set("X-Flaron-Edge", edgeHeader)
			}
			w.WriteHeader(http.StatusNoContent)

		case probe.EndpointProbeReport:
			if rumHandler == nil || (rumGate != nil && !rumGate.Load()) {
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
			rumHandler.ServeEdgeReport(w, r, cfgDomain)
		}
	})
}
