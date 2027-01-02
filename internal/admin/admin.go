package admin

import (
	"context"
	"net/http"
	"slices"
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
	Username            string
	Role                pb.UserRole
	AllowedDomains      []string
	KeyID               string           // non-empty when authenticated via API key
	Scopes              []pb.APIKeyScope // populated when authenticated via API key
	AllowedSites        []string         // optional site restriction for deploy_sites API keys
	AllowedHaloRealms   []string         // optional realm restriction for halo_read/halo_write API keys
	PasswordFingerprint string           // session-only hash derivative of user.PasswordHash
	SessionEpoch        uint64           // monotonic revocation counter from pb.User.SessionEpoch
	AMR                 []string         // authentication methods reference (e.g. pwd, totp, webauthn, uv, recovery)
	IssuedAt            time.Time        // session issuance timestamp (used for step-up re-auth recency checks)
	EnrollmentOnly      bool             // true only during forced inline MFA enrollment
}

// IsAdmin returns true if the user has the admin role.
// When authenticated via API key, also requires SCOPE_ADMIN.
func (a AuthInfo) IsAdmin() bool {
	if a.Role != pb.UserRole_ADMIN {
		return false
	}
	if a.KeyID != "" {
		return a.HasScope(pb.APIKeyScope_SCOPE_ADMIN)
	}
	return true
}

// CanManage reports whether the identity can perform operational site and
// infrastructure management (origins, certs, per-domain Shield/Cache/Halo,
// Comet, Nebula, DNS ops, Sovereignty groups, Tor services, security mitigations).
// Requires an ADMIN user role, and when authenticated via API key, requires
// SCOPE_MANAGE or SCOPE_ADMIN.
func (a AuthInfo) CanManage() bool {
	if a.Role != pb.UserRole_ADMIN {
		return false
	}
	if a.KeyID != "" {
		return a.HasScope(pb.APIKeyScope_SCOPE_MANAGE)
	}
	return true
}

// HasScope reports whether the identity carries the specified API key scope.
// Session-authenticated requests (KeyID == "") inherit their user role directly.
func (a AuthInfo) HasScope(target pb.APIKeyScope) bool {
	if a.KeyID == "" {
		if target == pb.APIKeyScope_SCOPE_ADMIN || target == pb.APIKeyScope_SCOPE_MANAGE {
			return a.Role == pb.UserRole_ADMIN
		}
		return true
	}
	for _, s := range a.Scopes {
		if s == target || s == pb.APIKeyScope_SCOPE_ADMIN {
			return true
		}
		if s == pb.APIKeyScope_SCOPE_MANAGE {
			switch target {
			case pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE, pb.APIKeyScope_SCOPE_MANAGE:
				return true
			}
		}
	}
	return false
}

// CanRead reports whether the identity is permitted to perform read operations.
func (a AuthInfo) CanRead() bool {
	if a.KeyID == "" {
		return true
	}
	for _, s := range a.Scopes {
		switch s {
		case pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE, pb.APIKeyScope_SCOPE_MANAGE, pb.APIKeyScope_SCOPE_ADMIN:
			return true
		}
	}
	return false
}

// CanWrite reports whether the identity is permitted to perform general write mutations.
func (a AuthInfo) CanWrite() bool {
	if a.KeyID == "" {
		return true
	}
	for _, s := range a.Scopes {
		switch s {
		case pb.APIKeyScope_SCOPE_WRITE, pb.APIKeyScope_SCOPE_MANAGE, pb.APIKeyScope_SCOPE_ADMIN:
			return true
		}
	}
	return false
}

// CanDeploySite reports whether the identity can deploy to siteID via Nebula.
// Always enforces the underlying user's domain authorization in addition to key scope/site limits.
func (a AuthInfo) CanDeploySite(siteID string) bool {
	if a.Role != pb.UserRole_ADMIN && !a.CanAccessDomain(siteID) {
		return false
	}
	if a.KeyID == "" {
		return true
	}
	if !a.CanManage() && !a.HasScope(pb.APIKeyScope_SCOPE_DEPLOY_SITES) {
		return false
	}
	if !a.CanManage() && len(a.AllowedSites) > 0 {
		for _, s := range a.AllowedSites {
			if (s == "*" && a.Role == pb.UserRole_ADMIN) || s == siteID {
				return true
			}
		}
		return false
	}
	return true
}

// CanReadHaloRealm reports whether the identity can read resources inside realmID.
// Requires Role == ADMIN; admins and managers have full access, while scoped
// halo_read/halo_write API keys must explicitly list realmID in AllowedHaloRealms
// (no wildcard match).
func (a AuthInfo) CanReadHaloRealm(realmID string) bool {
	if a.Role != pb.UserRole_ADMIN {
		return false
	}
	if a.IsAdmin() || a.CanManage() {
		return true
	}
	if a.KeyID == "" || realmID == "" {
		return false
	}
	if !a.HasScope(pb.APIKeyScope_SCOPE_HALO_READ) && !a.HasScope(pb.APIKeyScope_SCOPE_HALO_WRITE) {
		return false
	}
	return slices.Contains(a.AllowedHaloRealms, realmID)
}

// CanWriteHaloRealm reports whether the identity can mutate users/tokens inside realmID.
// Requires Role == ADMIN; admins and managers have full access, while scoped
// halo_write API keys must explicitly list realmID in AllowedHaloRealms
// (no wildcard match).
func (a AuthInfo) CanWriteHaloRealm(realmID string) bool {
	if a.Role != pb.UserRole_ADMIN {
		return false
	}
	if a.IsAdmin() || a.CanManage() {
		return true
	}
	if a.KeyID == "" || realmID == "" {
		return false
	}
	if !a.HasScope(pb.APIKeyScope_SCOPE_HALO_WRITE) {
		return false
	}
	return slices.Contains(a.AllowedHaloRealms, realmID)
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

// AuditEntry records a security-relevant or state-mutating event.
type AuditEntry struct {
	ID        string    `json:"id,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	User      string    `json:"user"`
	KeyID     string    `json:"key_id,omitempty"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource,omitempty"`
	SourceIP  string    `json:"source_ip,omitempty"`
	Result    string    `json:"result"`
	Detail    string    `json:"detail,omitempty"`
}

// AuditFilter defines query parameters for paginated audit log searches.
type AuditFilter struct {
	Actor    string
	Action   string
	Resource string
	Result   string
	From     time.Time
	To       time.Time
	Limit    int
	Offset   int
}

// AuditQueryResult is the paginated response returned by AuditStore.Query.
type AuditQueryResult struct {
	Entries []AuditEntry `json:"entries"`
	Total   int          `json:"total"`
	Limit   int          `json:"limit"`
	Offset  int          `json:"offset"`
}

// AuditStore is the persistence abstraction for audit logging (implemented by
// both the in-memory AuditLog and persistent bbolt audit stores).
type AuditStore interface {
	Record(entry AuditEntry)
	Query(filter AuditFilter) AuditQueryResult
	Entries() []AuditEntry
}
