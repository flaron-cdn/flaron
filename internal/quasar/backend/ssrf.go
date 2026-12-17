package backend

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxListXMLBytes = 4 << 20 // 4 MiB cap for S3/WebDAV XML list responses

var (
	// ErrInvalidKey is returned when an object key contains unsafe segments or characters.
	ErrInvalidKey = errors.New("quasar backend: invalid object key")

	s3BucketNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	bucketIDRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
)

// blockedClusterPorts prevents Quasar remote backends from ever dialing internal
// Flaron Raft, cluster HTTP, or gossip ports even if an operator misconfigures a target.
var blockedClusterPorts = map[int]bool{
	4647: true,
	4648: true,
	7946: true,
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

// isBlockedSSRFAddr reports whether addr targets a non-global, internal, CGNAT,
// NAT64, multicast, or special-purpose network.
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

// ValidateBackendURL validates an S3 endpoint or WebDAV base URL against SSRF
// and credential-injection hazards.
func ValidateBackendURL(rawURL string) error {
	if rawURL == "" {
		return errors.New("backend url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid backend url: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("backend url must use https scheme")
	}
	if u.User != nil {
		return errors.New("backend url must not contain userinfo")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("backend url must include a host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return errors.New("backend url must not target localhost")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isBlockedSSRFAddr(addr) {
			return errors.New("backend url must not target private or reserved IP")
		}
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return errors.New("backend url has invalid port")
		}
		if blockedClusterPorts[port] {
			return errors.New("backend url must not target internal cluster port")
		}
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("backend url must not contain query or fragment")
	}
	return nil
}

// ValidateS3BucketName checks that name is a safe DNS-compatible S3 bucket name.
func ValidateS3BucketName(name string) error {
	if !s3BucketNameRe.MatchString(name) || strings.Contains(name, "..") {
		return errors.New("invalid s3 bucket name: must match ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ without '..'")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return errors.New("invalid s3 bucket name: must not be an IP address")
	}
	return nil
}

// ValidateBucketID checks that an internal Quasar bucket ID uses only lowercase
// alphanumeric characters and hyphens.
func ValidateBucketID(id string) error {
	if !bucketIDRe.MatchString(id) {
		return errors.New("invalid bucket id: must match ^[a-z0-9][a-z0-9-]{1,62}$")
	}
	return nil
}

// ValidateAndEscapeKey validates an object key against path traversal and URL
// metacharacter injection, returning the per-segment percent-escaped path.
func ValidateAndEscapeKey(key string) (string, error) {
	if key == "" {
		return "", fmt.Errorf("%w: empty key", ErrInvalidKey)
	}
	if strings.HasPrefix(key, "/") || strings.ContainsRune(key, '\x00') || strings.ContainsRune(key, '\\') {
		return "", fmt.Errorf("%w: disallowed character or leading slash", ErrInvalidKey)
	}
	parts := strings.Split(key, "/")
	escaped := make([]string, len(parts))
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: invalid path segment %q", ErrInvalidKey, seg)
		}
		esc := url.PathEscape(seg)
		esc = strings.ReplaceAll(esc, "@", "%40")
		escaped[i] = esc
	}
	return strings.Join(escaped, "/"), nil
}

func ssrfSafeDialer() *net.Dialer {
	return &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, portStr, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("quasar ssrf: invalid address: %w", err)
			}
			if port, err := strconv.Atoi(portStr); err != nil || blockedClusterPorts[port] {
				return fmt.Errorf("quasar ssrf: target port %q denied", portStr)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("quasar ssrf: invalid IP %q", host)
			}
			if isBlockedSSRFAddr(addr) {
				return fmt.Errorf("quasar ssrf: connection to private or reserved network denied")
			}
			return nil
		},
	}
}

func newSafeHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: ssrfSafeDialer().DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
