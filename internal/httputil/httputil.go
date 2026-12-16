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

// IsWebSocketUpgrade returns true if the request has an Upgrade: websocket header.
func IsWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// IsSSEContentType returns true if the Content-Type header is text/event-stream,
// with or without parameters (e.g., "text/event-stream; charset=utf-8").
func IsSSEContentType(ct string) bool {
	return ct == "text/event-stream" || (len(ct) > len("text/event-stream") &&
		ct[:len("text/event-stream")] == "text/event-stream" &&
		ct[len("text/event-stream")] == ';')
}
