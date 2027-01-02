package cors

import (
	"bufio"
	"net"
	"net/http"
	"strconv"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

// PolicyProvider resolves the DomainCORSPolicy for an incoming request host.
type PolicyProvider interface {
	LookupDomainCORSPolicy(host string) (cfgDomain string, policy *pb.DomainCORSPolicy, ok bool)
}

// Middleware handles edge CORS preflights, injects CORS headers on edge-generated
// error responses, and optionally learns origin CORS policies from OPTIONS traffic.
type Middleware struct {
	provider PolicyProvider
	learner  *Learner
}

// NewMiddleware constructs an edge CORS Middleware.
func NewMiddleware(provider PolicyProvider, learner *Learner) *Middleware {
	return &Middleware{
		provider: provider,
		learner:  learner,
	}
}

func appendVaryToken(h http.Header, token string) {
	want := strings.ToLower(strings.TrimSpace(token))
	if want == "" {
		return
	}
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.ToLower(strings.TrimSpace(part)) == want {
				return
			}
		}
	}
	h.Add("Vary", token)
}

// Wrap wraps next with edge CORS preflight handling, error-header injection, and learning.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m == nil || m.provider == nil {
			next.ServeHTTP(w, r)
			return
		}
		host := myhttp.NormalizeHost(r.Host)
		cfgDomain, policy, ok := m.provider.LookupDomainCORSPolicy(host)
		if !ok || policy == nil || (!policy.Enabled && !policy.LearningMode) {
			next.ServeHTTP(w, r)
			return
		}
		reqOrigin := strings.TrimSpace(r.Header.Get("Origin"))
		if reqOrigin == "" {
			next.ServeHTTP(w, r)
			return
		}

		// Fast-path edge preflight OPTIONS response.
		if policy.Enabled && r.Method == http.MethodOptions {
			acrm := strings.TrimSpace(r.Header.Get("Access-Control-Request-Method"))
			if acrm != "" {
				if rule := MatchRule(r.URL.Path, policy.Rules); rule != nil && rule.HandlePreflight {
					acrh := r.Header.Get("Access-Control-Request-Headers")
					if acaoVal, originOK := MatchOrigin(reqOrigin, rule.AllowOrigins, rule.AllowCredentials); originOK &&
						MethodsAllowed(acrm, rule.AllowMethods) &&
						HeadersAllowed(acrh, rule.AllowHeaders, rule.AllowCredentials) {
						h := w.Header()
						h.Set("Access-Control-Allow-Origin", acaoVal)
						if rule.AllowCredentials {
							h.Set("Access-Control-Allow-Credentials", "true")
						}
						if len(rule.AllowMethods) > 0 {
							h.Set("Access-Control-Allow-Methods", strings.Join(rule.AllowMethods, ", "))
						}
						if len(rule.AllowHeaders) > 0 {
							h.Set("Access-Control-Allow-Headers", strings.Join(rule.AllowHeaders, ", "))
						}
						if rule.MaxAgeSeconds > 0 {
							h.Set("Access-Control-Max-Age", strconv.Itoa(int(rule.MaxAgeSeconds)))
						}
						appendVaryToken(h, "Origin")
						appendVaryToken(h, "Access-Control-Request-Method")
						appendVaryToken(h, "Access-Control-Request-Headers")
						h.Set("X-Flaron-CORS", "edge-preflight")
						w.WriteHeader(http.StatusNoContent)
						return
					}
				}
			}
		}

		// Never wrap protocol-upgrade / WebSocket handshakes.
		if strings.TrimSpace(r.Header.Get("Upgrade")) != "" {
			next.ServeHTTP(w, r)
			return
		}

		// Wrap response writer only when learning OPTIONS or enabled for error injection.
		needLearn := policy.LearningMode && m.learner != nil && r.Method == http.MethodOptions
		needErrorInject := policy.Enabled
		if !needLearn && !needErrorInject {
			next.ServeHTTP(w, r)
			return
		}

		cw := &corsResponseWriter{
			ResponseWriter:  w,
			reqPath:         r.URL.Path,
			reqOrigin:       reqOrigin,
			cfgDomain:       cfgDomain,
			policy:          policy,
			learner:         m.learner,
			needLearn:       needLearn,
			needErrorInject: needErrorInject,
		}
		next.ServeHTTP(cw, r)
		if !cw.wroteHeader {
			cw.onStatus(http.StatusOK)
		}
	})
}

type corsResponseWriter struct {
	http.ResponseWriter
	reqPath         string
	reqOrigin       string
	cfgDomain       string
	policy          *pb.DomainCORSPolicy
	learner         *Learner
	needLearn       bool
	needErrorInject bool
	wroteHeader     bool
}

func (w *corsResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *corsResponseWriter) onStatus(status int) {
	if w.needLearn && w.learner != nil {
		w.learner.Observe(w.cfgDomain, w.reqPath, w.reqOrigin, status, w.Header())
	}
	if w.needErrorInject && status >= 400 && w.Header().Get("Access-Control-Allow-Origin") == "" {
		if rule := MatchRule(w.reqPath, w.policy.Rules); rule != nil && rule.InjectOnEdgeErrors {
			if acaoVal, ok := MatchOrigin(w.reqOrigin, rule.AllowOrigins, rule.AllowCredentials); ok {
				h := w.Header()
				h.Set("Access-Control-Allow-Origin", acaoVal)
				if rule.AllowCredentials {
					h.Set("Access-Control-Allow-Credentials", "true")
				}
				appendVaryToken(h, "Origin")
			}
		}
	}
}

func (w *corsResponseWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.onStatus(status)
	w.ResponseWriter.WriteHeader(status)
}

func (w *corsResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *corsResponseWriter) Flush() {
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *corsResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}
