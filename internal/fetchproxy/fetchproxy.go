package fetchproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	maxRequestBody = 4096
	maxRedirects   = 5
	userAgent      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " +
		"AppleWebKit/537.36 (KHTML, like Gecko) " +
		"Chrome/131.0.0.0 Safari/537.36"
)

// KeyValidator checks whether an API key is valid.
type KeyValidator interface {
	ValidateKey(key string) bool
}

// FetchRequest is the JSON body for a fetch proxy request.
type FetchRequest struct {
	URL string `json:"url"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// Config configures the fetch proxy handler.
type Config struct {
	Validator        KeyValidator
	AllowedHosts     map[string]struct{}
	MaxResponseBytes int64
	Timeout          time.Duration
	Logger           *slog.Logger
	DisableSSRFCheck bool // for testing only — allows connections to private IPs
}

// Handler serves authenticated URL fetch requests.
type Handler struct {
	validator        KeyValidator
	allowedHosts     map[string]struct{}
	maxResponseBytes atomic.Int64
	client           *http.Client
	logger           *slog.Logger
}

// NewHandler creates a fetch proxy handler.
func NewHandler(cfg Config) *Handler {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = 50 << 20
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}

	transport := &http.Transport{}
	if !cfg.DisableSSRFCheck {
		transport.DialContext = safeDialer().DialContext
	}

	allowedHosts := cfg.AllowedHosts
	client := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("too many redirects")
			}
			if req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
				return fmt.Errorf("redirect to unsupported scheme denied")
			}
			if req.URL.User != nil {
				return fmt.Errorf("redirect with userinfo denied")
			}
			targetHost := strings.ToLower(req.URL.Hostname())
			if targetHost == "" || !hostAllowed(allowedHosts, targetHost) {
				return fmt.Errorf("redirect to disallowed host %q denied", targetHost)
			}
			return nil
		},
	}

	h := &Handler{
		validator:    cfg.Validator,
		allowedHosts: cfg.AllowedHosts,
		client:       client,
		logger:       cfg.Logger,
	}
	h.maxResponseBytes.Store(cfg.MaxResponseBytes)
	return h
}

// SetMaxResponseBytes updates the maximum fetch proxy response size live.
func (h *Handler) SetMaxResponseBytes(n int64) {
	if n <= 0 {
		n = 50 << 20
	}
	h.maxResponseBytes.Store(n)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "POST required"})
		return
	}

	apiKey := r.Header.Get("X-Proxy-Key")
	if apiKey == "" || !h.validator.ValidateKey(apiKey) {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid or missing API key"})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "failed to read body"})
		return
	}
	if len(body) > maxRequestBody {
		writeJSON(w, http.StatusRequestEntityTooLarge, errorResponse{Error: "request body too large"})
		return
	}

	var req FetchRequest
	if err := json.Unmarshal(body, &req); err != nil || req.URL == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "expected JSON with 'url' field"})
		return
	}

	parsed, err := url.Parse(req.URL)
	if err != nil || parsed.Host == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "invalid URL"})
		return
	}

	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		writeJSON(w, http.StatusBadRequest, errorResponse{
			Error: fmt.Sprintf("unsupported scheme: %s", parsed.Scheme),
		})
		return
	}

	if parsed.User != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "userinfo in URL not allowed"})
		return
	}

	hostname := strings.ToLower(parsed.Hostname())
	if !hostAllowed(h.allowedHosts, hostname) {
		writeJSON(w, http.StatusForbidden, errorResponse{
			Error: fmt.Sprintf("domain not allowed: %s", hostname),
		})
		return
	}

	h.doFetch(w, r.Context(), req.URL)
}

func (h *Handler) doFetch(w http.ResponseWriter, ctx context.Context, fetchURL string) {
	upstream, err := http.NewRequestWithContext(ctx, http.MethodGet, fetchURL, nil)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "failed to create request"})
		return
	}
	upstream.Header.Set("User-Agent", userAgent)
	upstream.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	upstream.Header.Set("Accept-Language", "en-AU,en;q=0.9")

	resp, err := h.client.Do(upstream)
	if err != nil {
		if isTimeoutErr(err) || ctx.Err() != nil {
			writeJSON(w, http.StatusGatewayTimeout, errorResponse{Error: "upstream request timed out"})
			return
		}
		h.logger.Error("upstream request failed", "url", fetchURL, "error", err)
		writeJSON(w, http.StatusBadGateway, errorResponse{Error: "upstream request failed"})
		return
	}
	defer resp.Body.Close()

	// Check Content-Length before reading body
	maxBytes := h.maxResponseBytes.Load()
	if cl := resp.Header.Get("Content-Length"); cl != "" {
		if size, err := strconv.ParseInt(cl, 10, 64); err == nil && size > maxBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, errorResponse{Error: "response too large"})
			return
		}
	}

	// Read body with limit; read one extra byte to detect overflow
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, errorResponse{Error: "failed to read upstream response"})
		return
	}

	if int64(len(respBody)) > maxBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, errorResponse{Error: "response too large"})
		return
	}

	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

var blockedSSRFPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT / cloud IMDS
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // IPv4 multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved & broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 local-use
	netip.MustParsePrefix("100::/64"),        // RFC 6666 discard-only
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation
	netip.MustParsePrefix("ff00::/8"),        // IPv6 multicast
}

// isBlockedSSRFAddr reports whether an IP address belongs to a non-global,
// internal, CGNAT, NAT64, multicast, or special-purpose network.
func isBlockedSSRFAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedSSRFPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func safeDialer() *net.Dialer {
	return &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("invalid address: %w", err)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("invalid IP: %s", host)
			}
			if isBlockedSSRFAddr(addr) {
				return fmt.Errorf("request to private or reserved network denied")
			}
			return nil
		},
	}
}

func hostAllowed(allowed map[string]struct{}, hostname string) bool {
	if _, ok := allowed["*"]; ok {
		return true
	}
	if _, ok := allowed[hostname]; ok {
		return true
	}
	for h := range allowed {
		if strings.HasSuffix(hostname, "."+h) {
			return true
		}
	}
	return false
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	// net.Error timeout check
	if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
		return true
	}
	return strings.Contains(err.Error(), "context deadline exceeded")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
