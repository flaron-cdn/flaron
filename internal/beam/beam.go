package beam

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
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
	defer func() { _ = resp.Body.Close() }()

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

var beamBlockedPrefixes = []netip.Prefix{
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

// ssrfSafeDialer returns a DialContext that validates resolved IPs at connection time.
// Fails closed on unparseable or scoped IP addresses and blocks all non-global CIDRs.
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
		if len(ips) == 0 {
			return nil, fmt.Errorf("beam: no addresses resolved for %s", host)
		}

		validated := make([]netip.Addr, 0, len(ips))
		for _, ipStr := range ips {
			parsed, parseErr := netip.ParseAddr(ipStr)
			if parseErr != nil {
				return nil, fmt.Errorf("beam: unparseable resolved IP %q denied", ipStr)
			}
			if isBlockedAddr(parsed) {
				return nil, fmt.Errorf("beam: blocked address %s", ipStr)
			}
			validated = append(validated, parsed.Unmap())
		}

		dialer := &net.Dialer{
			Timeout: timeout,
			Control: func(_, address string, _ syscall.RawConn) error {
				h, _, splitErr := net.SplitHostPort(address)
				if splitErr != nil {
					return fmt.Errorf("beam: invalid dial target: %w", splitErr)
				}
				a, parseErr := netip.ParseAddr(h)
				if parseErr != nil || isBlockedAddr(a) {
					return fmt.Errorf("beam: blocked dial address %s", h)
				}
				return nil
			},
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(validated[0].String(), port))
	}
}

// isBlockedAddr returns true if addr is invalid, scoped, or belongs to a
// non-global / private / CGNAT / NAT64 / multicast / reserved network.
func isBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range beamBlockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// isBlockedIP returns true if the IP is in a range that must be blocked for SSRF protection.
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return isBlockedAddr(addr)
}

var _ Fetcher = (*Client)(nil)
