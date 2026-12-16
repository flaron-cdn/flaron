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

func TestIsWebSocketUpgrade(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   bool
	}{
		{"websocket lowercase", "websocket", true},
		{"websocket uppercase", "WebSocket", true},
		{"websocket mixed", "Websocket", true},
		{"empty", "", false},
		{"other upgrade", "h2c", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest("GET", "/", nil)
			if tc.header != "" {
				r.Header.Set("Upgrade", tc.header)
			}
			got := httputil.IsWebSocketUpgrade(r)
			if got != tc.want {
				t.Errorf("IsWebSocketUpgrade() = %v, want %v", got, tc.want)
			}
		})
	}
}
