package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/flaron-cdn/flaron/internal/routectx"
)

const (
	defaultProxyTimeout    = 30 * time.Second
	defaultMaxBodyBytes    = 0 // unlimited unless Domain.MaxBodyBytes or GlobalSettings sets a cap
	compressMinSize        = 256
	healthEdgeInternalHost = "health.edge.internal"
	deadlineExtendInterval = 5 * time.Second
)

type GeoResult struct {
	CountryCode string
	CityName    string
	Latitude    float64
	Longitude   float64
}

type GeoResolver interface {
	Lookup(ip net.IP) *GeoResult
}

type CertProvider interface {
	GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
}

type PortMapping struct {
	Port       int32
	OriginPort int32
	Protocol   string
}

type DomainInfo struct {
	Domain                      string
	OriginAddr                  string
	OriginPort                  int32
	OriginTLS                   bool
	OriginSNI                   string
	OriginTLSInsecureSkipVerify bool
	Websocket                   bool
	MaxBodyBytes                int64
	IPv6Preferred               bool
	RedirectTo                  string
	RedirectStatus              int
	Wildcard                    bool
	ExtraPorts                  []PortMapping
}

type DomainStore interface {
	LookupDomain(host string) (*DomainInfo, bool)
}

// OriginInfo is the resolution result for a named origin. Its fields mirror
// the subset of DomainInfo needed to build a proxy target URL.
type OriginInfo struct {
	Addr                  string
	Port                  int32
	TLS                   bool
	SNI                   string
	TLSInsecureSkipVerify bool
}

// OriginResolver resolves a named origin to an OriginInfo. Used when an
// Aurora routectx.Directive selects origin://<name>. Implementations should
// return ok=false for unknown names so the proxy can emit 502 instead of
// silently falling back to the domain default.
type OriginResolver interface {
	LookupOrigin(name string) (*OriginInfo, bool)
}

type Config struct {
	Store                       DomainStore
	Geo                         GeoResolver
	Certs                       CertProvider
	OriginResolver              OriginResolver
	OriginCATrust               *OriginCATrustStore
	AdminHost                   string
	NodeID                      string
	Logger                      *slog.Logger
	OriginTLSInsecureSkipVerify bool
}

type transportKey struct {
	originHost         string
	serverName         string
	insecureSkipVerify bool
}

type Server struct {
	store                       DomainStore
	geo                         GeoResolver
	certs                       CertProvider
	originResolver              OriginResolver
	originCATrust               *OriginCATrustStore
	adminHost                   string
	nodeID                      string
	logger                      *slog.Logger
	originTLSInsecureSkipVerify bool
	draining                    atomic.Bool
	defaultMaxBodyBytes         atomic.Int64
	proxyTimeoutNanos           atomic.Int64
	dialer                      *net.Dialer
	transports                  sync.Map // map[transportKey]*http.Transport
	proxy                       *httputil.ReverseProxy
}

func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("proxy: DomainStore is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	s := &Server{
		store:                       cfg.Store,
		geo:                         cfg.Geo,
		certs:                       cfg.Certs,
		originResolver:              cfg.OriginResolver,
		originCATrust:               cfg.OriginCATrust,
		adminHost:                   myhttp.NormalizeHost(cfg.AdminHost),
		nodeID:                      cfg.NodeID,
		logger:                      cfg.Logger,
		originTLSInsecureSkipVerify: cfg.OriginTLSInsecureSkipVerify,
		dialer: &net.Dialer{
			Timeout:   defaultProxyTimeout,
			KeepAlive: 30 * time.Second,
		},
	}

	if s.originCATrust != nil {
		s.originCATrust.AddOnChange(s.ClearTransports)
	}

	s.proxyTimeoutNanos.Store(int64(defaultProxyTimeout))
	s.proxy = &httputil.ReverseProxy{
		Rewrite:       s.rewrite,
		Transport:     roundTripperFunc(s.roundTrip),
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Server")
			// X-Edge is already set on w.Header() in HTTPSHandler; delete any
			// upstream X-Edge here so ReverseProxy.copyHeader neither leaks an
			// origin value nor appends a duplicate header.
			resp.Header.Del("X-Edge")
			// Strip origin-forged X-Flaron-* response headers.
			for k := range resp.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-flaron-") {
					delete(resp.Header, k)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) || errors.Is(r.Context().Err(), context.Canceled) {
				s.logger.Debug("proxy request canceled by client", "host", r.Host, "path", r.URL.Path, "err", err)
				return
			}
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			s.logger.Error("proxy error", "host", r.Host, "path", r.URL.Path, "err", err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}

	return s, nil
}

// ClearTransports evicts all cached upstream HTTP transports and closes their
// idle connections so newly trusted/revoked origin CAs take effect immediately.
func (s *Server) ClearTransports() {
	s.transports.Range(func(k, v any) bool {
		s.transports.Delete(k)
		if tr, ok := v.(*http.Transport); ok && tr != nil {
			tr.CloseIdleConnections()
		}
		return true
	})
}

// SetDraining toggles the drain state for http://health.edge.internal on port 80.
// When draining is true, health probes receive 503 Service Unavailable so gdnsd
// removes this edge from rotation cleanly.
func (s *Server) SetDraining(draining bool) {
	s.draining.Store(draining)
}

// IsDraining reports whether the server is currently draining health probes.
func (s *Server) IsDraining() bool {
	return s.draining.Load()
}

// WithListenerPort attaches an explicit listener port (e.g. 8448 for Matrix
// federation) to the request context so extra-port mapping works even behind
// wrappers or test harnesses.
func WithListenerPort(port int32, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), ctxKeyListenerPort, port)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) Start(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func (s *Server) ServeHTTPS(w http.ResponseWriter, r *http.Request) {
	s.HTTPSHandler().ServeHTTP(w, r)
}

// SetDefaultMaxBodyBytes updates the fallback request body size limit used
// when a domain does not specify its own MaxBodyBytes. Zero disables the default limit.
func (s *Server) SetDefaultMaxBodyBytes(n int64) {
	if n < 0 {
		n = 0
	}
	s.defaultMaxBodyBytes.Store(n)
}

// SetProxyTimeout updates the upstream dial timeout applied to new origin connections.
func (s *Server) SetProxyTimeout(d time.Duration) {
	if d <= 0 {
		d = defaultProxyTimeout
	}
	s.proxyTimeoutNanos.Store(int64(d))
}

func (s *Server) dialOriginContext(ctx context.Context, network, addr string) (net.Conn, error) {
	timeout := time.Duration(s.proxyTimeoutNanos.Load())
	if timeout <= 0 {
		timeout = defaultProxyTimeout
	}
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	return d.DialContext(ctx, network, addr)
}

func (s *Server) HTTPSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if state := pipeline.FromContext(r.Context()); state != nil {
			state.MarkCurrent("proxy")
		}
		if s.nodeID != "" {
			w.Header().Set("X-Edge", s.nodeID)
		}

		if r.ProtoMajor == 2 {
			if hdrHost := strings.TrimSpace(r.Header.Get("Host")); hdrHost != "" && !strings.EqualFold(hdrHost, strings.TrimSpace(r.Host)) {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
		}

		host := myhttp.NormalizeHost(r.Host)

		domain, ok := s.lookupDomain(host)
		if !ok {
			http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
			return
		}

		if domain.RedirectTo != "" {
			target := buildRedirectTarget(domain.RedirectTo, r.URL.RequestURI())
			status := domain.RedirectStatus
			if status == 0 {
				status = http.StatusMovedPermanently
			}
			http.Redirect(w, r, target, status)
			return
		}

		maxBody := domain.MaxBodyBytes
		if maxBody <= 0 {
			maxBody = s.defaultMaxBodyBytes.Load()
		}
		if maxBody > 0 {
			if r.ContentLength > maxBody {
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			if r.Body != nil && r.Body != http.NoBody {
				r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			}
		}

		scrubIncomingHeaders(r)
		clientAddr := clientIP(r)
		s.enrichGeoHeaders(r, clientAddr)

		if myhttp.IsWebSocketUpgrade(r) {
			s.proxyWebSocket(w, r, domain)
			return
		}

		target, tlsOpts, ok := s.resolveProxyTarget(r, domain)
		if !ok {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyOrigin, target)
		ctx = context.WithValue(ctx, ctxKeyUpstreamTLS, tlsOpts)
		r = r.WithContext(ctx)

		// Skip gzip buffering on SSE requests so small events stream immediately.
		if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream") {
			sw := newSSEWriter(w, w, r)
			s.proxy.ServeHTTP(sw, r)
			return
		}

		cw := newCompressWriter(w, r, compressMinSize)
		sw := newSSEWriter(cw, w, r)
		s.proxy.ServeHTTP(sw, r)
		cw.Close()
	})
}

// WithWebSocketBypass returns a handler that intercepts WebSocket Upgrade
// requests before they reach the middleware chain. Middleware wrappers
// (cache, probe) don't implement http.Hijacker, which breaks WebSocket
// hijack. This handler routes WS directly to proxyWebSocket, bypassing
// all middleware.
//
// Equivalent to WithWebSocketRouter(inner, nil).
func (s *Server) WithWebSocketBypass(inner http.Handler) http.Handler {
	return s.WithWebSocketRouter(inner, nil)
}

// WithWebSocketRouter is the WS-aware variant of WithWebSocketBypass. If
// wsHandler is non-nil, all WebSocket upgrade requests are routed through it
// (Aurora rules, then a Corona Flare router that may fall through to origin).
// When wsHandler is nil, WS upgrades are bypassed straight to the origin
// proxy as in the legacy behavior.
//
// Non-WS requests always flow through inner.
func (s *Server) WithWebSocketRouter(inner http.Handler, wsHandler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !myhttp.IsWebSocketUpgrade(r) {
			inner.ServeHTTP(w, r)
			return
		}

		host := myhttp.NormalizeHost(r.Host)
		domain, ok := s.lookupDomain(host)
		if !ok {
			http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
			return
		}

		if wsHandler != nil {
			// Stash the resolved DomainInfo so the fallback handler can
			// reach it without a second store lookup. The wsHandler chain is
			// responsible for ingress scrubbing, analytics, WAF, Halo, Shield,
			// and Aurora checks before reaching WebSocketOriginHandler.
			ctx := context.WithValue(r.Context(), ctxKeyWSDomain, domain)
			wsHandler.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		if !domain.Websocket {
			http.Error(w, "WebSocket not enabled", http.StatusForbidden)
			return
		}

		ScrubUntrustedIngressHeaders(r)
		clientAddr := clientIP(r)
		s.enrichGeoHeaders(r, clientAddr)
		s.proxyWebSocket(w, r, domain)
	})
}

// WebSocketOriginHandler returns an http.Handler that proxies websocket
// upgrades to the origin server for the request's domain. Intended to be
// used as the fallback inside a Corona WSRouter chain — when no Flare
// matches, control flows here and the upgrade goes to origin.
//
// The handler trusts the upstream WS bypass to have already populated
// the resolved DomainInfo via WithWebSocketRouter. If missing, it falls
// back to a fresh lookup.
func (s *Server) WebSocketOriginHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if domain, ok := r.Context().Value(ctxKeyWSDomain).(*DomainInfo); ok && domain != nil {
			s.proxyWebSocket(w, r, domain)
			return
		}
		host := myhttp.NormalizeHost(r.Host)
		domain, ok := s.lookupDomain(host)
		if !ok {
			http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
			return
		}
		s.proxyWebSocket(w, r, domain)
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.HTTPHandler().ServeHTTP(w, r)
}

func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if state := pipeline.FromContext(r.Context()); state != nil {
			state.MarkCurrent("proxy")
		}
		host := myhttp.NormalizeHost(r.Host)
		if strings.EqualFold(host, healthEdgeInternalHost) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if s.IsDraining() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("draining\n"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK\n"))
			return
		}
		if !isSafeRedirectHost(host) {
			http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
			return
		}
		if _, ok := s.lookupDomain(host); !ok && (s.adminHost == "" || !strings.EqualFold(host, s.adminHost)) {
			http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
			return
		}
		reqURI := r.URL.RequestURI()
		if !isSafeRedirectRequestURI(reqURI) {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		target := "https://" + host + reqURI
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
}

func isSafeRedirectHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f || c == '@' || c == '/' || c == '\\' || c == '?' || c == '#' {
			return false
		}
	}
	return true
}

func isSafeRedirectRequestURI(reqURI string) bool {
	if !strings.HasPrefix(reqURI, "/") {
		return false
	}
	if strings.HasPrefix(reqURI, "//") || strings.HasPrefix(reqURI, "/\\") {
		return false
	}
	for i := 0; i < len(reqURI); i++ {
		c := reqURI[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func (s *Server) rewrite(pr *httputil.ProxyRequest) {
	origin, _ := pr.In.Context().Value(ctxKeyOrigin).(*url.URL)
	if origin == nil {
		return
	}
	s.rewriteRequest(pr, origin)
}

func (s *Server) rewriteRequest(pr *httputil.ProxyRequest, origin *url.URL) {
	pr.Out.URL.Scheme = origin.Scheme
	pr.Out.URL.Host = origin.Host
	// Preserve incoming Host (from HTTP/1.1 Host or HTTP/2 :authority) without
	// trusting a separate header override.
	pr.Out.Host = pr.In.Host
	pr.Out.Header.Del("Host")

	// Stamp authoritative forwarding headers directly from the verified client
	// connection, never inheriting client-forged X-Forwarded-* values.
	clientAddr := clientIP(pr.In)
	if clientAddr != "" {
		pr.Out.Header.Set("X-Forwarded-For", clientAddr)
		pr.Out.Header.Set("X-Real-Ip", clientAddr)
	}
	if pr.In.TLS != nil {
		pr.Out.Header.Set("X-Forwarded-Proto", "https")
	} else {
		pr.Out.Header.Set("X-Forwarded-Proto", "http")
	}
	if pr.In.Host != "" {
		pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
	}
	if s.nodeID != "" {
		pr.Out.Header.Set("X-Edge-Location", s.nodeID)
	}

	// Restore authoritative Flaron-stamped headers onto pr.Out in case a client
	// listed them in a Connection hop-by-hop header before ReverseProxy stripped
	// hop-by-hop headers prior to calling Rewrite.
	for k, vals := range pr.In.Header {
		if isAuthoritativeForwardHeader(k) && len(vals) > 0 {
			copied := make([]string, len(vals))
			copy(copied, vals)
			pr.Out.Header[k] = copied
		}
	}
}

func isAuthoritativeForwardHeader(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "x-flaron-") ||
		strings.HasPrefix(lower, "x-geo-") ||
		lower == "x-edge-location" ||
		lower == "x-real-ip" ||
		lower == "x-halo-user" ||
		lower == "x-trace-id"
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type upstreamTLSOpts struct {
	serverName         string
	insecureSkipVerify bool
}

func (s *Server) roundTrip(req *http.Request) (*http.Response, error) {
	opts, _ := req.Context().Value(ctxKeyUpstreamTLS).(upstreamTLSOpts)
	tr := s.transportForOrigin(req.URL, opts.serverName, opts.insecureSkipVerify)
	return tr.RoundTrip(req)
}

func (s *Server) transportForOrigin(target *url.URL, serverName string, insecureSkipVerify bool) *http.Transport {
	isHTTPS := target != nil && strings.EqualFold(target.Scheme, "https")
	originHost := ""
	if !isHTTPS {
		serverName = ""
		insecureSkipVerify = false
	} else if s.originCATrust != nil {
		originHost = target.Host
	}
	key := transportKey{
		originHost:         originHost,
		serverName:         serverName,
		insecureSkipVerify: insecureSkipVerify,
	}
	if cached, ok := s.transports.Load(key); ok {
		return cached.(*http.Transport)
	}

	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           s.dialOriginContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if isHTTPS {
		if s.originCATrust != nil {
			tr.TLSClientConfig = s.originCATrust.TLSConfig(originHost, serverName, insecureSkipVerify)
		} else if serverName != "" || insecureSkipVerify {
			tr.TLSClientConfig = &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // explicitly configured per origin
				MinVersion:         tls.VersionTLS12,
			}
		}
	}

	actual, _ := s.transports.LoadOrStore(key, tr)
	return actual.(*http.Transport)
}

func (s *Server) lookupDomain(host string) (*DomainInfo, bool) {
	host = myhttp.NormalizeHost(host)
	if host == "" {
		return nil, false
	}
	if d, ok := s.store.LookupDomain(host); ok {
		return d, true
	}

	parts := strings.SplitN(host, ".", 2)
	if len(parts) == 2 {
		wildcard := "*." + parts[1]
		if d, ok := s.store.LookupDomain(wildcard); ok {
			return d, true
		}
	}

	return nil, false
}

// ScrubUntrustedIngressHeaders removes all spoofable Flaron/edge/geo/auth/forwarding
// headers supplied by external clients and sanitizes Connection tokens so clients
// cannot strip authoritative headers via RFC 9110 hop-by-hop nomination.
// Must run as the outermost ingress stage BEFORE Flaron's own geo, analytics,
// halo, shield, or proxy middlewares stamp authoritative values.
func ScrubUntrustedIngressHeaders(r *http.Request) {
	for k := range r.Header {
		lower := strings.ToLower(k)
		if strings.HasPrefix(lower, "x-flaron-") ||
			strings.HasPrefix(lower, "x-away-") ||
			strings.HasPrefix(lower, "x-tls-fingerprint-") ||
			strings.HasPrefix(lower, "x-geo-") ||
			strings.HasPrefix(lower, "x-forwarded-") ||
			lower == "x-edge-location" ||
			lower == "x-halo-user" ||
			lower == "x-real-ip" ||
			lower == "forwarded" ||
			lower == "x-original-url" ||
			lower == "x-rewrite-url" ||
			lower == "x-host" ||
			lower == "x-http-method-override" {
			delete(r.Header, k)
		}
	}
	sanitizeConnectionHeader(r.Header)
}

func sanitizeConnectionHeader(h http.Header) {
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return
	}
	var kept []string
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			tok := strings.TrimSpace(part)
			switch strings.ToLower(tok) {
			case "close", "keep-alive", "upgrade", "http2-settings":
				kept = append(kept, tok)
			}
		}
	}
	h.Del("Connection")
	if len(kept) > 0 {
		h.Set("Connection", strings.Join(kept, ", "))
	}
}

// ScrubIngressHeaders is an HTTP middleware that strips untrusted client-forged
// Flaron/geo/legacy headers at the outermost pipeline boundary.
func ScrubIngressHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ScrubUntrustedIngressHeaders(r)
		next.ServeHTTP(w, r)
	})
}

// scrubIncomingHeaders removes spoofable legacy edge headers right before
// forwarding a request to an origin (defense-in-depth; intentionally preserves
// authoritative X-Flaron-* and X-Geo-* headers stamped by earlier Flaron stages).
func scrubIncomingHeaders(r *http.Request) {
	for k := range r.Header {
		lower := strings.ToLower(k)
		if strings.HasPrefix(lower, "x-away-") || strings.HasPrefix(lower, "x-tls-fingerprint-") {
			delete(r.Header, k)
		}
	}
}

func (s *Server) enrichGeoHeaders(r *http.Request, ip string) {
	r.Header.Set("X-Real-Ip", ip)
	r.Header.Set("X-Edge-Location", s.nodeID)

	if s.geo == nil {
		return
	}

	parsed := net.ParseIP(ip)
	if parsed == nil {
		return
	}

	result := s.geo.Lookup(parsed)
	if result == nil {
		return
	}

	r.Header.Set("X-Geo-Country", result.CountryCode)
	r.Header.Set("X-Geo-City", result.CityName)
	r.Header.Set("X-Geo-Lat", fmt.Sprintf("%g", result.Latitude))
	r.Header.Set("X-Geo-Lon", fmt.Sprintf("%g", result.Longitude))
}

// SecurityHeadersHook returns a static pipeline hook that stamps the standard
// edge security headers onto every response just before headers are flushed.
// Owner is "proxy" and priority is 99 — knox reserves 99 for security headers
// so this hook always runs last in PhaseResponseHeaders, overriding anything
// else in the chain that tried to set the same headers.
func SecurityHeadersHook() pipeline.Hook {
	return pipeline.Hook{
		Name:     "security_headers",
		Owner:    "proxy",
		Phase:    pipeline.PhaseResponseHeaders,
		Priority: 99,
		Fn: func(snap *pipeline.ResponseSnapshot) error {
			h := snap.Headers()
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "SAMEORIGIN")
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			return nil
		},
	}
}

func buildRedirectTarget(redirectTo, requestURI string) string {
	if strings.HasPrefix(redirectTo, "http://") || strings.HasPrefix(redirectTo, "https://") {
		return strings.TrimRight(redirectTo, "/") + requestURI
	}
	return "https://" + strings.TrimRight(redirectTo, "/") + requestURI
}

func joinHostPort(addr string, port int32) string {
	clean := strings.TrimPrefix(strings.TrimSuffix(addr, "]"), "[")
	return net.JoinHostPort(clean, strconv.Itoa(int(port)))
}

func originURL(d *DomainInfo) *url.URL {
	scheme := "http"
	if d.OriginTLS {
		scheme = "https"
	}
	return &url.URL{
		Scheme: scheme,
		Host:   joinHostPort(d.OriginAddr, d.OriginPort),
	}
}

// originInfoURL constructs a proxy target URL from an OriginInfo record.
func originInfoURL(o *OriginInfo) *url.URL {
	scheme := "http"
	if o.TLS {
		scheme = "https"
	}
	return &url.URL{
		Scheme: scheme,
		Host:   joinHostPort(o.Addr, o.Port),
	}
}

func incomingPort(r *http.Request) int32 {
	if p, ok := r.Context().Value(ctxKeyListenerPort).(int32); ok && p > 0 {
		return p
	}
	if localAddr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && localAddr != nil {
		if tcpAddr, ok := localAddr.(*net.TCPAddr); ok && tcpAddr.Port > 0 {
			return int32(tcpAddr.Port)
		}
		if _, portStr, err := net.SplitHostPort(localAddr.String()); err == nil {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
				return int32(p)
			}
		}
	}
	if _, portStr, err := net.SplitHostPort(r.Host); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
			return int32(p)
		}
	}
	return 0
}

func (s *Server) resolveDomainOrigin(r *http.Request, domain *DomainInfo) *url.URL {
	if len(domain.ExtraPorts) > 0 {
		if port := incomingPort(r); port > 0 {
			for _, ep := range domain.ExtraPorts {
				if ep.Port == port {
					targetPort := ep.OriginPort
					if targetPort <= 0 {
						targetPort = ep.Port
					}
					scheme := "http"
					if strings.EqualFold(ep.Protocol, "https") {
						scheme = "https"
					} else if strings.EqualFold(ep.Protocol, "http") {
						scheme = "http"
					} else if domain.OriginTLS {
						scheme = "https"
					}
					return &url.URL{
						Scheme: scheme,
						Host:   joinHostPort(domain.OriginAddr, targetPort),
					}
				}
			}
		}
	}
	return originURL(domain)
}

func upstreamSNI(r *http.Request, domain *DomainInfo) string {
	if domain.OriginSNI != "" {
		return strings.TrimPrefix(domain.OriginSNI, "*.")
	}
	if domain.Wildcard || strings.HasPrefix(domain.Domain, "*.") {
		return strings.TrimPrefix(domain.Domain, "*.")
	}
	if host := myhttp.StripPort(r.Host); host != "" {
		return host
	}
	return strings.TrimPrefix(domain.Domain, "*.")
}

// resolveProxyTarget picks the upstream URL and TLS options for a request.
// If an Aurora routectx.Directive selected origin://<name>, the named origin
// is resolved via the OriginResolver; origin:// with an empty name falls
// through to the domain default. Unknown named origins return ok=false so
// the caller can emit 502 rather than silently misrouting the request.
func (s *Server) resolveProxyTarget(r *http.Request, domain *DomainInfo) (*url.URL, upstreamTLSOpts, bool) {
	d := routectx.FromRequest(r)
	if d == nil || !d.HasOrigin || d.OriginName == "" {
		return s.resolveDomainOrigin(r, domain), upstreamTLSOpts{
			serverName:         upstreamSNI(r, domain),
			insecureSkipVerify: domain.OriginTLSInsecureSkipVerify || s.originTLSInsecureSkipVerify,
		}, true
	}
	if s.originResolver == nil {
		s.logger.Error("aurora origin:// directive but no OriginResolver configured",
			"domain", domain.Domain, "origin_name", d.OriginName)
		return nil, upstreamTLSOpts{}, false
	}
	info, ok := s.originResolver.LookupOrigin(d.OriginName)
	if !ok {
		s.logger.Error("aurora origin:// directive references unknown origin",
			"domain", domain.Domain, "origin_name", d.OriginName)
		return nil, upstreamTLSOpts{}, false
	}
	sni := strings.TrimPrefix(info.SNI, "*.")
	if sni == "" {
		sni = upstreamSNI(r, domain)
	}
	return originInfoURL(info), upstreamTLSOpts{
		serverName:         sni,
		insecureSkipVerify: info.TLSInsecureSkipVerify || s.originTLSInsecureSkipVerify,
	}, true
}

type contextKey int

const (
	ctxKeyOrigin contextKey = iota
	ctxKeyWSDomain
	ctxKeyUpstreamTLS
	ctxKeyListenerPort
)

// clientIP extracts the client IP from RemoteAddr. As the edge proxy (first
// hop), we never trust X-Forwarded-For from the client — an attacker could
// spoof it to bypass GeoIP. We SET XFF for the origin, we don't READ it.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type sseWriter struct {
	http.ResponseWriter
	rc          *http.ResponseController
	isSSE       bool
	isSSEReq    bool
	wroteHeader bool
	deadlineExt time.Duration
	lastExt     time.Time
}

// newSSEWriter wraps w for response writing and builds a ResponseController
// against deadlineTarget (the underlying ResponseWriter) so SetWriteDeadline
// works reliably even when an intermediate wrapper does not implement Unwrap.
func newSSEWriter(w http.ResponseWriter, deadlineTarget http.ResponseWriter, r *http.Request) *sseWriter {
	accept := strings.ToLower(r.Header.Get("Accept"))
	return &sseWriter{
		ResponseWriter: w,
		rc:             http.NewResponseController(deadlineTarget),
		isSSEReq:       strings.Contains(accept, "text/event-stream"),
		deadlineExt:    30 * time.Second,
	}
}

// Unwrap exposes the wrapped ResponseWriter for http.ResponseController.
func (w *sseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *sseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true

	ct := w.Header().Get("Content-Type")
	w.isSSE = w.isSSEReq || myhttp.IsSSEContentType(ct)

	if w.isSSE {
		now := time.Now()
		_ = w.rc.SetWriteDeadline(now.Add(w.deadlineExt))
		w.lastExt = now
	}

	w.ResponseWriter.WriteHeader(code)
}

func (w *sseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}

	now := time.Now()
	if w.isSSE || (len(p) > 0 && now.Sub(w.lastExt) >= deadlineExtendInterval) {
		_ = w.rc.SetWriteDeadline(now.Add(w.deadlineExt))
		w.lastExt = now
	}

	return w.ResponseWriter.Write(p)
}

func (w *sseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
