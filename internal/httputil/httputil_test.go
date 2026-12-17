package httputil_test

import (
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/httputil"
)

func TestStripPort(t *testing.T) {
	tests := []struct {
		name string
		host string
		want string
	}{
		{"host with port", "example.com:443", "example.com"},
		{"host without port", "example.com", "example.com"},
		{"ipv6 with port", "[::1]:443", "::1"},
		{"ipv6 without port", "::1", "::1"},
		{"empty string", "", ""},
		{"localhost with port", "localhost:8080", "localhost"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := httputil.StripPort(tc.host)
			if got != tc.want {
				t.Errorf("StripPort(%q) = %q, want %q", tc.host, got, tc.want)
			}
		})
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"Example.COM:443", "example.com"},
		{"example.com.", "example.com"},
		{"SUB.Example.COM.:8443", "sub.example.com"},
		{"  example.com  ", "example.com"},
		{"[::1]:443", "::1"},
	}
	for _, tc := range tests {
		if got := httputil.NormalizeHost(tc.in); got != tc.want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIsWebSocketUpgrade(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		connection string
		upgrade    string
		wsKey      string
		wsVersion  string
		want       bool
	}{
		{"valid RFC 6455", http.MethodGet, "Upgrade", "websocket", "dGhlIHNhbXBsZSBub25jZQ==", "13", true},
		{"firefox multi-token connection", http.MethodGet, "keep-alive, Upgrade", "WebSocket", "dGhlIHNhbXBsZSBub25jZQ==", "13", true},
		{"bare upgrade header only (bypass attempt)", http.MethodGet, "", "websocket", "", "", false},
		{"POST with valid ws headers", http.MethodPost, "Upgrade", "websocket", "dGhlIHNhbXBsZSBub25jZQ==", "13", false},
		{"missing connection upgrade", http.MethodGet, "keep-alive", "websocket", "dGhlIHNhbXBsZSBub25jZQ==", "13", false},
		{"missing sec-websocket-key", http.MethodGet, "Upgrade", "websocket", "", "13", false},
		{"wrong sec-websocket-version", http.MethodGet, "Upgrade", "websocket", "dGhlIHNhbXBsZSBub25jZQ==", "8", false},
		{"other upgrade", http.MethodGet, "Upgrade", "h2c", "dGhlIHNhbXBsZSBub25jZQ==", "13", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest(tc.method, "/", nil)
			if tc.connection != "" {
				r.Header.Set("Connection", tc.connection)
			}
			if tc.upgrade != "" {
				r.Header.Set("Upgrade", tc.upgrade)
			}
			if tc.wsKey != "" {
				r.Header.Set("Sec-WebSocket-Key", tc.wsKey)
			}
			if tc.wsVersion != "" {
				r.Header.Set("Sec-WebSocket-Version", tc.wsVersion)
			}
			got := httputil.IsWebSocketUpgrade(r)
			if got != tc.want {
				t.Errorf("IsWebSocketUpgrade() = %v, want %v", got, tc.want)
			}
		})
	}
}
