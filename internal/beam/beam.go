package beam

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultTimeout         = 10 * time.Second
	DefaultMaxResponseBody = 1 << 20 // 1MB
	DefaultMaxFetchPerCall = 5
	HardMaxFetchPerCall    = 20
)

// Fetcher is the interface satisfied by the Beam client. Corona host
// functions and the coronatest mock both implement this. Accept Fetcher in
// configuration structs; pass *Client in production.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string, opts *FetchOptions) (*FetchResult, error)
}

// FetchOptions configures a single Beam fetch request.
type FetchOptions struct {
	Method  string
	Headers map[string]string
	Body    []byte
}

// FetchResult is the response from a Beam fetch.
type FetchResult struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

// Client performs SSRF-protected outbound HTTP fetches for Wasm edge functions.
// Satisfies the Fetcher interface.
type Client struct {
	httpClient      *http.Client
	maxResponseBody int64
	disableSSRF     bool // testing only
}

// Config configures the Beam client.
type Config struct {
	Timeout         time.Duration
	MaxResponseBody int64
	DisableSSRF     bool // testing only — allows private IPs
}

// NewClient creates a Beam fetch client with SSRF protection.
func NewClient(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxResponseBody <= 0 {
		cfg.MaxResponseBody = DefaultMaxResponseBody
	}

	transport := &http.Transport{}
	if !cfg.DisableSSRF {
		transport.DialContext = ssrfSafeDialer(cfg.Timeout)
	}

	return &Client{
		httpClient: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: transport,
			// No redirect following — each redirect could target a private IP.
			// Users must follow redirects explicitly in Flare code so each
			// hop goes through SSRF checks.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxResponseBody: cfg.MaxResponseBody,
		disableSSRF:     cfg.DisableSSRF,
	}
}

// Fetch performs an SSRF-protected HTTP request.
func (c *Client) Fetch(ctx context.Context, rawURL string, opts *FetchOptions) (*FetchResult, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("beam: invalid URL: %w", err)
	}

	if parsed.Scheme != "https" {
		return nil, fmt.Errorf("beam: only HTTPS allowed, got %q", parsed.Scheme)
	}

	// Pre-flight DNS resolution SSRF check (defense in depth — the dialer also checks)
	if !c.disableSSRF {
		if err := validateHost(ctx, parsed.Hostname()); err != nil {
			return nil, err
		}
	}

	method := http.MethodGet
	var body io.Reader
	if opts != nil {
		if opts.Method != "" {
			method = opts.Method
		}
		if len(opts.Body) > 0 {
			body = strings.NewReader(string(opts.Body))
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("beam: create request: %w", err)
	}

	if opts != nil {
		for k, v := range opts.Headers {
			req.Header.Set(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "Flaron-Beam/1.0")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("beam: request timed out: %w", ctx.Err())
		}
		return nil, fmt.Errorf("beam: request failed: %w", err)
	}
	defer resp.Body.Close()

	// Read response with size limit — return error on overflow, don't truncate
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBody+1))
	if err != nil {
		return nil, fmt.Errorf("beam: read response body: %w", err)
	}
	if int64(len(respBody)) > c.maxResponseBody {
		return nil, fmt.Errorf("beam: response body exceeds %d bytes", c.maxResponseBody)
	}

	respHeaders := make(map[string]string, len(resp.Header))
	for k := range resp.Header {
		respHeaders[k] = resp.Header.Get(k)
	}

	return &FetchResult{
		Status:  resp.StatusCode,
		Headers: respHeaders,
		Body:    respBody,
	}, nil
}

// validateHost resolves the hostname and checks all IPs against the blocklist.
func validateHost(ctx context.Context, host string) error {
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return fmt.Errorf("beam: DNS resolution failed for %q: %w", host, err)
	}
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return fmt.Errorf("beam: invalid resolved IP %q for host %q", ipStr, host)
		}
		if isBlockedIP(ip) {
			return fmt.Errorf("beam: blocked address %s (resolved from %s)", ipStr, host)
		}
	}
	return nil
}

// ssrfSafeDialer returns a DialContext that validates resolved IPs at connection time.
// This is the primary SSRF defense — it catches DNS rebinding attacks where the
// hostname resolves to a safe IP at parse time but a private IP at dial time.
func ssrfSafeDialer(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("beam: invalid address: %w", err)
		}

		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("beam: DNS resolution failed: %w", err)
		}

		for _, ipStr := range ips {
			ip := net.ParseIP(ipStr)
			if ip == nil {
				continue
			}
			if isBlockedIP(ip) {
				return nil, fmt.Errorf("beam: blocked address %s", ipStr)
			}
		}

		if len(ips) == 0 {
			return nil, fmt.Errorf("beam: no addresses resolved for %s", host)
		}

		// Connect to first valid resolved IP
		dialer := &net.Dialer{Timeout: timeout}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0], port))
	}
}

// isBlockedIP returns true if the IP is in a range that must be blocked for SSRF protection.
func isBlockedIP(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	if ip.IsPrivate() {
		return true
	}
	if ip.IsLinkLocalUnicast() {
		return true
	}
	if ip.IsLinkLocalMulticast() {
		return true
	}
	if ip.IsUnspecified() {
		return true
	}

	// Carrier-grade NAT (RFC 6598): 100.64.0.0/10
	cgnat := net.IPNet{
		IP:   net.ParseIP("100.64.0.0"),
		Mask: net.CIDRMask(10, 32),
	}
	if cgnat.Contains(ip) {
		return true
	}

	// IPv4-mapped IPv6 — check the mapped IPv4 part
	if ip4 := ip.To4(); ip4 != nil && !ip.Equal(ip4) {
		return isBlockedIP(ip4)
	}

	return false
}

var _ Fetcher = (*Client)(nil)
