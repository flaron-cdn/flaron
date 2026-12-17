package httputil

import (
	"net"
	"net/http"
	"strings"
)

// StripPort removes the port suffix from a host string.
func StripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// NormalizeHost canonicalizes an HTTP Host header value by trimming whitespace,
// stripping any port suffix, lowercasing, and removing any trailing DNS dot.
func NormalizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = StripPort(h)
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

// headerContainsToken reports whether any comma-separated token in vals matches
// want case-insensitively (per RFC 9110 header list syntax).
func headerContainsToken(vals []string, want string) bool {
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), want) {
				return true
			}
		}
	}
	return false
}

// IsWebSocketUpgrade returns true only if r is a valid RFC 6455 WebSocket
// opening handshake: GET method, Connection token containing "upgrade"
// (preserving multi-token values like Firefox's "keep-alive, Upgrade"),
// Upgrade token "websocket", non-empty Sec-WebSocket-Key, and
// Sec-WebSocket-Version equal to "13".
func IsWebSocketUpgrade(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet {
		return false
	}
	if !headerContainsToken(r.Header.Values("Connection"), "upgrade") {
		return false
	}
	if !headerContainsToken(r.Header.Values("Upgrade"), "websocket") {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) == "" {
		return false
	}
	return strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) == "13"
}

// IsSSEContentType returns true if the Content-Type header is text/event-stream,
// with or without parameters (e.g., "text/event-stream; charset=utf-8").
func IsSSEContentType(ct string) bool {
	return ct == "text/event-stream" || (len(ct) > len("text/event-stream") &&
		ct[:len("text/event-stream")] == "text/event-stream" &&
		ct[len("text/event-stream")] == ';')
}
