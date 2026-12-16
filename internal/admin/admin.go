package admin

import (
	"context"
	"net/http"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

type contextKey int

const (
	authInfoKey contextKey = iota
)

// UserReader provides read access to user accounts from the config store.
type UserReader interface {
	GetUser(username string) (*pb.User, bool)
	ListUsers() []*pb.User
}

// APIKeyReader provides read access to API keys from the config store.
type APIKeyReader interface {
	GetAPIKey(keyID string) (*pb.APIKey, bool)
}

// SettingsReader provides access to global settings (signing key, lockout config).
type SettingsReader interface {
	GetGlobalSettings() *pb.GlobalSettings
}

// AuthInfo holds the authenticated identity attached to a request context.
type AuthInfo struct {
	Username       string
	Role           pb.UserRole
	AllowedDomains []string
	KeyID          string // non-empty when authenticated via API key
}

// IsAdmin returns true if the user has the admin role.
func (a AuthInfo) IsAdmin() bool {
	return a.Role == pb.UserRole_ADMIN
}

// CanAccessDomain returns true if the user is allowed to access the given domain.
// Admins with allowed_domains containing "*" can access everything.
func (a AuthInfo) CanAccessDomain(domain string) bool {
	for _, d := range a.AllowedDomains {
		if d == "*" || d == domain {
			return true
		}
	}
	return false
}

// FilterDomains returns only the domains the user is allowed to access.
func (a AuthInfo) FilterDomains(domains []string) []string {
	for _, d := range a.AllowedDomains {
		if d == "*" {
			result := make([]string, len(domains))
			copy(result, domains)
			return result
		}
	}
	filtered := make([]string, 0, len(domains))
	for _, d := range domains {
		if a.CanAccessDomain(d) {
			filtered = append(filtered, d)
		}
	}
	return filtered
}

// SetAuthInfo attaches authentication info to a request context.
func SetAuthInfo(ctx context.Context, info AuthInfo) context.Context {
	return context.WithValue(ctx, authInfoKey, info)
}

// GetAuthInfo retrieves authentication info from a request context.
func GetAuthInfo(ctx context.Context) (AuthInfo, bool) {
	info, ok := ctx.Value(authInfoKey).(AuthInfo)
	return info, ok
}

// GetAuthInfoFromRequest retrieves authentication info from an HTTP request context.
func GetAuthInfoFromRequest(r *http.Request) (AuthInfo, bool) {
	return GetAuthInfo(r.Context())
}

// AuditEntry records a security-relevant event.
type AuditEntry struct {
	Timestamp time.Time
	User      string
	KeyID     string
	Action    string
	SourceIP  string
	Result    string
}
