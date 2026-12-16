package edgeops

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildSetCookie(t *testing.T) {
	tests := []struct {
		name    string
		cfg     CookieConfig
		want    []string
		wantErr bool
	}{
		{
			name: "basic",
			cfg:  CookieConfig{Name: "session", Value: "abc123"},
			want: []string{"session=abc123"},
		},
		{
			name: "full options",
			cfg: CookieConfig{
				Name:     "token",
				Value:    "xyz",
				Path:     "/",
				Domain:   "example.com",
				MaxAge:   3600,
				Secure:   true,
				HTTPOnly: true,
				SameSite: "Strict",
			},
			want: []string{"token=xyz", "Path=/", "Domain=example.com", "Max-Age=3600", "HttpOnly", "Secure", "SameSite=Strict"},
		},
		{
			name: "samesite lax",
			cfg:  CookieConfig{Name: "s", Value: "v", SameSite: "Lax"},
			want: []string{"SameSite=Lax"},
		},
		{
			name: "samesite none",
			cfg:  CookieConfig{Name: "s", Value: "v", SameSite: "None"},
			want: []string{"SameSite=None"},
		},
		{
			name:    "missing name",
			cfg:     CookieConfig{Value: "v"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := BuildSetCookie(tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			for _, sub := range tc.want {
				if !strings.Contains(result, sub) {
					t.Errorf("result %q missing %q", result, sub)
				}
			}
		})
	}
}

func TestTimestamp(t *testing.T) {
	tests := []struct {
		format string
		check  func(string) bool
	}{
		{"unix", func(s string) bool {
			n, err := strconv.ParseInt(s, 10, 64)
			return err == nil && n > 1700000000
		}},
		{"unix_ms", func(s string) bool {
			n, err := strconv.ParseInt(s, 10, 64)
			return err == nil && n > 1700000000000
		}},
		{"unix_ns", func(s string) bool {
			n, err := strconv.ParseInt(s, 10, 64)
			return err == nil && n > 1700000000000000000
		}},
		{"rfc3339", func(s string) bool {
			_, err := time.Parse(time.RFC3339, s)
			return err == nil
		}},
		{"rfc3339_nano", func(s string) bool {
			_, err := time.Parse(time.RFC3339Nano, s)
			return err == nil
		}},
		{"http", func(s string) bool {
			return strings.Contains(s, "GMT")
		}},
		{"iso8601", func(s string) bool {
			return strings.HasSuffix(s, "Z") && strings.Contains(s, "T")
		}},
		{"", func(s string) bool {
			return strings.HasSuffix(s, "Z") && strings.Contains(s, "T")
		}},
	}

	for _, tc := range tests {
		name := tc.format
		if name == "" {
			name = "default"
		}
		t.Run(name, func(t *testing.T) {
			result := Timestamp(tc.format)
			if !tc.check(result) {
				t.Errorf("format %q produced invalid output: %q", tc.format, result)
			}
		})
	}
}
