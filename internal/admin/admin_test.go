package admin_test

import (
	"context"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestAuthInfo_CanAccessDomain(t *testing.T) {
	tests := []struct {
		name    string
		info    admin.AuthInfo
		domain  string
		allowed bool
	}{
		{
			name:    "wildcard allows any domain",
			info:    admin.AuthInfo{AllowedDomains: []string{"*"}},
			domain:  "example.com",
			allowed: true,
		},
		{
			name:    "exact match",
			info:    admin.AuthInfo{AllowedDomains: []string{"example.com", "test.com"}},
			domain:  "example.com",
			allowed: true,
		},
		{
			name:    "no match",
			info:    admin.AuthInfo{AllowedDomains: []string{"example.com"}},
			domain:  "other.com",
			allowed: false,
		},
		{
			name:    "empty allowed list",
			info:    admin.AuthInfo{AllowedDomains: []string{}},
			domain:  "example.com",
			allowed: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.info.CanAccessDomain(tc.domain)
			if got != tc.allowed {
				t.Errorf("CanAccessDomain(%q) = %v, want %v", tc.domain, got, tc.allowed)
			}
		})
	}
}

func TestAuthInfo_FilterDomains(t *testing.T) {
	tests := []struct {
		name  string
		info  admin.AuthInfo
		input []string
		want  []string
	}{
		{
			name:  "wildcard returns all",
			info:  admin.AuthInfo{AllowedDomains: []string{"*"}},
			input: []string{"a.com", "b.com", "c.com"},
			want:  []string{"a.com", "b.com", "c.com"},
		},
		{
			name:  "filters to allowed only",
			info:  admin.AuthInfo{AllowedDomains: []string{"a.com", "c.com"}},
			input: []string{"a.com", "b.com", "c.com"},
			want:  []string{"a.com", "c.com"},
		},
		{
			name:  "none match",
			info:  admin.AuthInfo{AllowedDomains: []string{"x.com"}},
			input: []string{"a.com", "b.com"},
			want:  []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.info.FilterDomains(tc.input)
			if len(got) != len(tc.want) {
				t.Fatalf("FilterDomains() returned %d items, want %d", len(got), len(tc.want))
			}
			for i, v := range got {
				if v != tc.want[i] {
					t.Errorf("FilterDomains()[%d] = %q, want %q", i, v, tc.want[i])
				}
			}
		})
	}
}

func TestAuthInfo_IsAdmin(t *testing.T) {
	tests := []struct {
		name string
		role pb.UserRole
		want bool
	}{
		{"admin", pb.UserRole_ADMIN, true},
		{"operator", pb.UserRole_OPERATOR, false},
		{"unspecified", pb.UserRole_USER_ROLE_UNSPECIFIED, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			info := admin.AuthInfo{Role: tc.role}
			if got := info.IsAdmin(); got != tc.want {
				t.Errorf("IsAdmin() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestContextRoundtrip(t *testing.T) {
	info := admin.AuthInfo{
		Username:       "alice",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}

	ctx := admin.SetAuthInfo(context.Background(), info)
	got, ok := admin.GetAuthInfo(ctx)
	if !ok {
		t.Fatal("GetAuthInfo returned false")
	}
	if got.Username != info.Username {
		t.Errorf("Username = %q, want %q", got.Username, info.Username)
	}
	if got.Role != info.Role {
		t.Errorf("Role = %v, want %v", got.Role, info.Role)
	}
}

func TestContextMissing(t *testing.T) {
	_, ok := admin.GetAuthInfo(context.Background())
	if ok {
		t.Fatal("GetAuthInfo should return false for empty context")
	}
}
