package email

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	// ProviderType constants supported by Halo AAA (HTTP-only, zero SMTP).
	ProviderSES     = "ses"
	ProviderMailgun = "mailgun"
	ProviderResend  = "resend"
	ProviderCustom  = "custom"

	defaultHTTPTimeout   = 15 * time.Second
	maxResponseBodyBytes = 64 << 10 // 64 KiB cap on provider API responses
)

// ProviderConfig holds the configuration for an HTTP-based transactional email
// provider. It is intentionally decoupled from protobuf generated types so this
// package can be used independently and wired cleanly from config.Store.
type ProviderConfig struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Type               string            `json:"type"` // "ses" | "mailgun" | "resend" | "custom"
	FromAddress        string            `json:"from_address"`
	FromName           string            `json:"from_name,omitempty"`
	ReplyTo            string            `json:"reply_to,omitempty"`
	APIKey             string            `json:"api_key,omitempty"`
	AWSAccessKeyID     string            `json:"aws_access_key_id,omitempty"`
	AWSSecretAccessKey string            `json:"aws_secret_access_key,omitempty"`
	AWSRegion          string            `json:"aws_region,omitempty"`
	MailgunDomain      string            `json:"mailgun_domain,omitempty"`
	MailgunBaseURL     string            `json:"mailgun_base_url,omitempty"`
	CustomURL          string            `json:"custom_url,omitempty"`
	CustomHeaders      map[string]string `json:"custom_headers,omitempty"`
	CustomBodyTemplate string            `json:"custom_body_template,omitempty"`
}

// Message describes a single transactional email to deliver.
type Message struct {
	To       string
	Subject  string
	HTMLBody string
	TextBody string
	Tags     map[string]string
	Headers  map[string]string
}

// SendResult captures provider delivery metadata returned by Send.
type SendResult struct {
	ProviderMessageID string
	ProviderType      string
	StatusCode        int
}

// Sender delivers transactional emails over HTTPS APIs.
type Sender interface {
	Send(ctx context.Context, msg Message) (*SendResult, error)
	Type() string
}

type senderOptions struct {
	httpClient        *http.Client
	allowInsecureHTTP bool
	endpointOverride  string
	nowFunc           func() time.Time
}

// Option configures optional behavior on NewSender.
type Option func(*senderOptions)

// WithHTTPClient supplies a custom *http.Client for outbound provider API calls.
// Redirects remain disabled unless the client's CheckRedirect is explicitly set
// and insecure HTTP is allowed for testing.
func WithHTTPClient(c *http.Client) Option {
	return func(o *senderOptions) {
		o.httpClient = c
	}
}

// WithAllowInsecureHTTPForTest permits plain http:// URLs and loopback/private
// targets strictly for unit tests against local httptest.Server instances.
func WithAllowInsecureHTTPForTest() Option {
	return func(o *senderOptions) {
		o.allowInsecureHTTP = true
	}
}

// WithEndpointOverrideForTest overrides the fixed upstream API base URL (for
// providers like SES and Resend) in unit tests.
func WithEndpointOverrideForTest(baseURL string) Option {
	return func(o *senderOptions) {
		o.endpointOverride = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
}

// WithClockForTest injects a deterministic clock for SigV4 timestamp tests.
func WithClockForTest(fn func() time.Time) Option {
	return func(o *senderOptions) {
		o.nowFunc = fn
	}
}

// NewSender validates cfg and constructs the appropriate HTTP email Sender.
func NewSender(cfg ProviderConfig, opts ...Option) (Sender, error) {
	var o senderOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if err := validateProviderConfig(cfg, o.allowInsecureHTTP); err != nil {
		return nil, err
	}

	client := buildHTTPClient(o)
	nowFn := o.nowFunc
	if nowFn == nil {
		nowFn = time.Now
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Type)) {
	case ProviderSES:
		return newSESSender(cfg, client, o.endpointOverride, o.allowInsecureHTTP, nowFn)
	case ProviderMailgun:
		return newMailgunSender(cfg, client, o.allowInsecureHTTP)
	case ProviderResend:
		return newResendSender(cfg, client, o.endpointOverride, o.allowInsecureHTTP)
	case ProviderCustom:
		return newCustomSender(cfg, client, o.allowInsecureHTTP)
	default:
		return nil, fmt.Errorf("email: unsupported provider type %q", cfg.Type)
	}
}

// ValidateProviderConfig checks cfg for required fields, header injection,
// SSRF-safe HTTPS URLs, and valid custom JSON templates.
func ValidateProviderConfig(cfg ProviderConfig) error {
	return validateProviderConfig(cfg, false)
}

func validateProviderConfig(cfg ProviderConfig, allowInsecureHTTP bool) error {
	ptype := strings.ToLower(strings.TrimSpace(cfg.Type))
	switch ptype {
	case ProviderSES, ProviderMailgun, ProviderResend, ProviderCustom:
	default:
		return fmt.Errorf("email: unsupported provider type %q (must be ses, mailgun, resend, or custom)", cfg.Type)
	}

	if err := validateSingleAddress("from_address", cfg.FromAddress, true); err != nil {
		return err
	}
	if err := rejectHeaderInjection("from_name", cfg.FromName); err != nil {
		return err
	}
	if err := validateSingleAddress("reply_to", cfg.ReplyTo, false); err != nil {
		return err
	}

	switch ptype {
	case ProviderSES:
		if strings.TrimSpace(cfg.AWSAccessKeyID) == "" {
			return errors.New("email: ses requires aws_access_key_id")
		}
		if strings.TrimSpace(cfg.AWSSecretAccessKey) == "" {
			return errors.New("email: ses requires aws_secret_access_key")
		}
		if err := rejectHeaderInjection("aws_access_key_id", cfg.AWSAccessKeyID); err != nil {
			return err
		}
		if err := rejectHeaderInjection("aws_secret_access_key", cfg.AWSSecretAccessKey); err != nil {
			return err
		}
		if err := validateAWSRegion(cfg.AWSRegion); err != nil {
			return err
		}

	case ProviderMailgun:
		if strings.TrimSpace(cfg.APIKey) == "" {
			return errors.New("email: mailgun requires api_key")
		}
		if err := rejectHeaderInjection("api_key", cfg.APIKey); err != nil {
			return err
		}
		if err := validateMailgunDomain(cfg.MailgunDomain); err != nil {
			return err
		}
		baseURL := strings.TrimSpace(cfg.MailgunBaseURL)
		if baseURL != "" {
			if _, err := validateEndpointURL(baseURL, allowInsecureHTTP); err != nil {
				return fmt.Errorf("email: invalid mailgun_base_url: %w", err)
			}
		}

	case ProviderResend:
		if strings.TrimSpace(cfg.APIKey) == "" {
			return errors.New("email: resend requires api_key")
		}
		if err := rejectHeaderInjection("api_key", cfg.APIKey); err != nil {
			return err
		}

	case ProviderCustom:
		if strings.TrimSpace(cfg.CustomURL) == "" {
			return errors.New("email: custom provider requires custom_url")
		}
		if _, err := validateEndpointURL(cfg.CustomURL, allowInsecureHTTP); err != nil {
			return fmt.Errorf("email: invalid custom_url: %w", err)
		}
		if err := validateCustomHeaders(cfg.CustomHeaders); err != nil {
			return err
		}
		if _, err := compileAndValidateCustomTemplate(cfg.CustomBodyTemplate); err != nil {
			return err
		}
	}

	return nil
}

func validateMessage(msg Message) error {
	if err := validateSingleAddress("to", msg.To, true); err != nil {
		return err
	}
	if strings.TrimSpace(msg.Subject) == "" {
		return errors.New("email: message subject is required")
	}
	if err := rejectHeaderInjection("subject", msg.Subject); err != nil {
		return err
	}
	if msg.HTMLBody == "" && msg.TextBody == "" {
		return errors.New("email: message requires html_body or text_body")
	}
	for k, v := range msg.Headers {
		if strings.TrimSpace(k) == "" {
			return errors.New("email: message header key cannot be empty")
		}
		if err := rejectHeaderInjection("header key", k); err != nil {
			return err
		}
		if err := rejectHeaderInjection("header value", v); err != nil {
			return err
		}
		if isForbiddenHeaderName(k) {
			return fmt.Errorf("email: forbidden header %q", k)
		}
	}
	for k, v := range msg.Tags {
		if strings.TrimSpace(k) == "" {
			return errors.New("email: tag key cannot be empty")
		}
		if err := rejectHeaderInjection("tag key", k); err != nil {
			return err
		}
		if err := rejectHeaderInjection("tag value", v); err != nil {
			return err
		}
	}
	return nil
}

func rejectHeaderInjection(field, val string) error {
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("email: %s contains illegal CR/LF/NUL characters", field)
	}
	return nil
}

func validateSingleAddress(field, raw string, required bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if required {
			return fmt.Errorf("email: %s is required", field)
		}
		return nil
	}
	if err := rejectHeaderInjection(field, raw); err != nil {
		return err
	}
	// Disallow comma-separated multiple addresses in single-recipient fields.
	if strings.Contains(raw, ",") {
		return fmt.Errorf("email: %s must be a single address", field)
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil || parsed.Address == "" {
		return fmt.Errorf("email: invalid %s %q", field, raw)
	}
	if !strings.Contains(parsed.Address, "@") {
		return fmt.Errorf("email: invalid %s %q", field, raw)
	}
	return nil
}

func formatFromHeader(name, addr string) string {
	addr = strings.TrimSpace(addr)
	name = strings.TrimSpace(name)
	if name == "" {
		return addr
	}
	return (&mail.Address{Name: name, Address: addr}).String()
}

var forbiddenCustomHeaders = map[string]struct{}{
	"host":                {},
	"content-length":      {},
	"transfer-encoding":   {},
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"trailers":            {},
	"upgrade":             {},
}

func isForbiddenHeaderName(name string) bool {
	_, blocked := forbiddenCustomHeaders[strings.ToLower(strings.TrimSpace(name))]
	return blocked
}

func validateCustomHeaders(headers map[string]string) error {
	for k, v := range headers {
		trimmedKey := strings.TrimSpace(k)
		if trimmedKey == "" {
			return errors.New("email: custom header name cannot be empty")
		}
		if err := rejectHeaderInjection("custom header key", k); err != nil {
			return err
		}
		if err := rejectHeaderInjection("custom header value", v); err != nil {
			return err
		}
		if isForbiddenHeaderName(trimmedKey) {
			return fmt.Errorf("email: custom header %q is not allowed", trimmedKey)
		}
	}
	return nil
}

func buildHTTPClient(o senderOptions) *http.Client {
	rejectRedirect := func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	if o.httpClient != nil {
		cloned := *o.httpClient
		if cloned.Timeout <= 0 {
			cloned.Timeout = defaultHTTPTimeout
		}
		if cloned.CheckRedirect == nil {
			cloned.CheckRedirect = rejectRedirect
		}
		return &cloned
	}

	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
	}
	if !o.allowInsecureHTTP {
		tr.DialContext = ssrfSafeDialer(defaultHTTPTimeout)
	} else {
		tr.DialContext = (&net.Dialer{Timeout: defaultHTTPTimeout}).DialContext
	}

	return &http.Client{
		Timeout:       defaultHTTPTimeout,
		Transport:     tr,
		CheckRedirect: rejectRedirect,
	}
}

func readLimitedBody(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(r, maxResponseBodyBytes))
}

func validateEndpointURL(rawURL string, allowInsecureHTTP bool) (*url.URL, error) {
	rawURL = strings.TrimSpace(rawURL)
	if err := rejectHeaderInjection("url", rawURL); err != nil {
		return nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("malformed URL %q", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (!allowInsecureHTTP || scheme != "http") {
		return nil, fmt.Errorf("scheme %q not allowed (must be https)", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("embedded URL credentials are not allowed")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return nil, errors.New("empty URL host")
	}
	if !allowInsecureHTTP {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
			return nil, fmt.Errorf("blocked host %q", host)
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if isBlockedAddr(addr) {
				return nil, fmt.Errorf("blocked IP address %s", addr.String())
			}
		}
	}
	return u, nil
}

// sanitizeHTTPError strips URL query parameters and userinfo from *url.Error so
// webhook tokens or API keys embedded in CustomURL never leak into audit logs.
func sanitizeHTTPError(err error) error {
	if err == nil {
		return nil
	}
	var uErr *url.Error
	if errors.As(err, &uErr) {
		redactedURL := uErr.URL
		if parsed, parseErr := url.Parse(uErr.URL); parseErr == nil {
			parsed.User = nil
			parsed.RawQuery = ""
			parsed.Fragment = ""
			redactedURL = parsed.String()
		}
		return fmt.Errorf("%s %q: %w", uErr.Op, redactedURL, uErr.Err)
	}
	return err
}

// validateResolvedHost performs a pre-flight DNS resolution check against the
// SSRF IP blocklist (defense in depth alongside net.Dialer.Control).
func validateResolvedHost(ctx context.Context, host string) error {
	if addr, err := netip.ParseAddr(host); err == nil {
		if isBlockedAddr(addr) {
			return fmt.Errorf("email: blocked IP address %s", addr.String())
		}
		return nil
	}
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return fmt.Errorf("email: DNS resolution failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("email: no IP addresses resolved for %q", host)
	}
	for _, ipStr := range ips {
		addr, parseErr := netip.ParseAddr(ipStr)
		if parseErr != nil {
			return fmt.Errorf("email: unparseable resolved IP %q denied", ipStr)
		}
		if isBlockedAddr(addr) {
			return fmt.Errorf("email: blocked address %s (resolved from %s)", ipStr, host)
		}
	}
	return nil
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT / cloud IMDS
	netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 link-local / cloud metadata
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
	netip.MustParsePrefix("fc00::/7"),        // IPv6 Unique Local (ULA)
	netip.MustParsePrefix("fe80::/10"),       // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),        // IPv6 multicast
}

// isBlockedAddr returns true for any invalid, scoped, loopback, RFC 1918,
// link-local, CGNAT, ULA, multicast, or non-global address.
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
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ssrfSafeDialer returns a DialContext that validates resolved IPs both before
// dialing and at socket connect time via net.Dialer.Control to prevent DNS
// rebinding.
func ssrfSafeDialer(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("email: invalid dial address %q: %w", addr, err)
		}

		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("email: DNS resolution failed for %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("email: no addresses resolved for %q", host)
		}

		validated := make([]netip.Addr, 0, len(ips))
		for _, ipStr := range ips {
			parsed, parseErr := netip.ParseAddr(ipStr)
			if parseErr != nil {
				return nil, fmt.Errorf("email: unparseable resolved IP %q denied", ipStr)
			}
			if isBlockedAddr(parsed) {
				return nil, fmt.Errorf("email: blocked address %s", ipStr)
			}
			validated = append(validated, parsed.Unmap())
		}

		dialer := &net.Dialer{
			Timeout: timeout,
			Control: func(_, targetAddr string, _ syscall.RawConn) error {
				h, _, splitErr := net.SplitHostPort(targetAddr)
				if splitErr != nil {
					return fmt.Errorf("email: invalid dial target: %w", splitErr)
				}
				a, parseErr := netip.ParseAddr(h)
				if parseErr != nil || isBlockedAddr(a) {
					return fmt.Errorf("email: blocked dial address %s", h)
				}
				return nil
			},
		}

		var lastErr error
		for _, ip := range validated {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}
