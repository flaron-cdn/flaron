package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo"
	haloemail "github.com/flaron-cdn/flaron/internal/halo/email"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
	"github.com/oklog/ulid/v2"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

const (
	haloMinPasswordLen  = 12
	haloBcryptCost      = 12
	haloSigningKeyBytes = 32
	maxHaloPathRules    = 64
	maxHaloThemeAssets  = 16
	maxHaloAssetBytes   = 512 << 10
)

var (
	haloRealmIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	haloProvIDRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	haloJWTHeaderRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{1,63}$`)
)

func validateHaloJWTHeaderName(hdr string) error {
	if hdr == "" {
		return nil
	}
	if !haloJWTHeaderRe.MatchString(hdr) {
		return errors.New("jwt_header_name must be a valid HTTP header name (2-64 ASCII letters, digits, or hyphens)")
	}
	lower := strings.ToLower(hdr)
	if !strings.HasPrefix(lower, "x-") {
		return errors.New("jwt_header_name must start with X-")
	}
	switch {
	case strings.HasPrefix(lower, "x-forwarded-"),
		strings.HasPrefix(lower, "x-flaron-"),
		strings.HasPrefix(lower, "x-geo-"),
		strings.HasPrefix(lower, "x-away-"),
		strings.HasPrefix(lower, "x-tls-fingerprint-"):
		return fmt.Errorf("jwt_header_name %q uses a reserved prefix", hdr)
	}
	switch lower {
	case "x-real-ip", "x-edge-location", "x-original-url", "x-rewrite-url",
		"x-host", "x-http-method-override", "x-trace-id",
		"x-halo-csrf", "x-halo-user", "x-halo-user-id", "x-halo-email",
		"x-halo-roles", "x-halo-groups", "x-halo-realm":
		return fmt.Errorf("jwt_header_name %q is reserved", hdr)
	}
	return nil
}

// --- Per-Domain Halo Config DTOs (backwards-compatible + AAA additive fields) ---

type HaloPathRuleDTO struct {
	PathPrefix    string   `json:"path_prefix"`
	Methods       []string `json:"methods,omitempty"`
	RequiredRoles []string `json:"required_roles,omitempty"`
	RequireMFA    bool     `json:"require_mfa,omitempty"`
}

type HaloConfigResponse struct {
	Enabled             bool              `json:"enabled"`
	Users               []string          `json:"users"`
	ExcludePathPrefixes []string          `json:"exclude_path_prefixes"`
	CookieName          string            `json:"cookie_name,omitempty"`
	SessionTTLDays      int32             `json:"session_ttl_days,omitempty"`
	RealmID             string            `json:"realm_id,omitempty"`
	Mode                string            `json:"mode,omitempty"`
	ExposeRootRoutes    bool              `json:"expose_root_routes,omitempty"`
	LoginPath           string            `json:"login_path,omitempty"`
	LogoutPath          string            `json:"logout_path,omitempty"`
	RegisterPath        string            `json:"register_path,omitempty"`
	AccountPath         string            `json:"account_path,omitempty"`
	ProtectedRules      []HaloPathRuleDTO `json:"protected_rules,omitempty"`
	AllowOnionHTTP      bool              `json:"allow_onion_http,omitempty"`
}

type HaloConfigUpdateRequest struct {
	Enabled             *bool             `json:"enabled,omitempty"`
	ExcludePathPrefixes []string          `json:"exclude_path_prefixes,omitempty"`
	CookieName          string            `json:"cookie_name,omitempty"`
	SessionTTLDays      *int32            `json:"session_ttl_days,omitempty"`
	RealmID             *string           `json:"realm_id,omitempty"`
	Mode                *string           `json:"mode,omitempty"`
	ExposeRootRoutes    *bool             `json:"expose_root_routes,omitempty"`
	LoginPath           *string           `json:"login_path,omitempty"`
	LogoutPath          *string           `json:"logout_path,omitempty"`
	RegisterPath        *string           `json:"register_path,omitempty"`
	AccountPath         *string           `json:"account_path,omitempty"`
	ProtectedRules      []HaloPathRuleDTO `json:"protected_rules,omitempty"`
	AllowOnionHTTP      *bool             `json:"allow_onion_http,omitempty"`
}

type HaloUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type HaloPasswordRequest struct {
	Password string `json:"password"`
}

func haloConfigToResponse(hc *pb.HaloConfig) HaloConfigResponse {
	resp := HaloConfigResponse{
		Enabled:             hc.GetEnabled(),
		ExcludePathPrefixes: hc.GetExcludePathPrefixes(),
		CookieName:          hc.GetCookieName(),
		SessionTTLDays:      hc.GetSessionTtlDays(),
		RealmID:             hc.GetRealmId(),
		Mode:                hc.GetMode(),
		ExposeRootRoutes:    hc.GetExposeRootRoutes(),
		LoginPath:           hc.GetLoginPath(),
		LogoutPath:          hc.GetLogoutPath(),
		RegisterPath:        hc.GetRegisterPath(),
		AccountPath:         hc.GetAccountPath(),
		AllowOnionHTTP:      hc.GetAllowOnionHttp(),
	}
	if resp.ExcludePathPrefixes == nil {
		resp.ExcludePathPrefixes = []string{}
	}
	users := make([]string, 0, len(hc.GetUsers()))
	for _, u := range hc.GetUsers() {
		users = append(users, u.Username)
	}
	resp.Users = users
	if len(hc.GetProtectedRules()) > 0 {
		rules := make([]HaloPathRuleDTO, 0, len(hc.GetProtectedRules()))
		for _, r := range hc.GetProtectedRules() {
			if r == nil {
				continue
			}
			rules = append(rules, HaloPathRuleDTO{
				PathPrefix:    r.PathPrefix,
				Methods:       nonNilStrings(r.Methods),
				RequiredRoles: nonNilStrings(r.RequiredRoles),
				RequireMFA:    r.RequireMfa,
			})
		}
		resp.ProtectedRules = rules
	}
	return resp
}

func (h *Handler) handleGetHaloConfig(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	hc := d.Halo
	if hc == nil {
		hc = &pb.HaloConfig{}
	}

	writeJSON(w, http.StatusOK, haloConfigToResponse(hc))
}

func (h *Handler) handleUpdateHaloConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req HaloConfigUpdateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if req.ExcludePathPrefixes != nil {
		if err := validateExcludePaths(req.ExcludePathPrefixes); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	if updated.Halo == nil {
		updated.Halo = &pb.HaloConfig{}
	}

	if req.RealmID != nil {
		rid := strings.TrimSpace(*req.RealmID)
		if rid != "" {
			if _, exists := h.store.GetHaloRealm(rid); !exists {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown halo realm_id %q", rid))
				return
			}
		}
		updated.Halo.RealmId = rid
	}

	if req.Mode != nil {
		mode := strings.ToLower(strings.TrimSpace(*req.Mode))
		if mode != "" && mode != "gate" && mode != "passthrough" {
			writeError(w, http.StatusBadRequest, "mode must be 'gate' or 'passthrough'")
			return
		}
		updated.Halo.Mode = mode
	}

	if req.ExposeRootRoutes != nil {
		updated.Halo.ExposeRootRoutes = *req.ExposeRootRoutes
	}
	for _, pair := range []struct {
		ptr *string
		dst *string
	}{
		{req.LoginPath, &updated.Halo.LoginPath},
		{req.LogoutPath, &updated.Halo.LogoutPath},
		{req.RegisterPath, &updated.Halo.RegisterPath},
		{req.AccountPath, &updated.Halo.AccountPath},
	} {
		if pair.ptr != nil {
			p := strings.TrimSpace(*pair.ptr)
			if p != "" {
				if err := validateExcludePaths([]string{p}); err != nil {
					writeError(w, http.StatusBadRequest, err.Error())
					return
				}
			}
			*pair.dst = p
		}
	}

	if req.ProtectedRules != nil {
		if len(req.ProtectedRules) > maxHaloPathRules {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("protected_rules cannot exceed %d entries", maxHaloPathRules))
			return
		}
		pbRules := make([]*pb.HaloPathRule, 0, len(req.ProtectedRules))
		for _, rule := range req.ProtectedRules {
			pfx := strings.TrimSpace(rule.PathPrefix)
			if err := validateExcludePaths([]string{pfx}); err != nil {
				writeError(w, http.StatusBadRequest, "protected_rules: "+err.Error())
				return
			}
			pbRules = append(pbRules, &pb.HaloPathRule{
				PathPrefix:    pfx,
				Methods:       trimStrings(rule.Methods),
				RequiredRoles: trimStrings(rule.RequiredRoles),
				RequireMfa:    rule.RequireMFA,
			})
		}
		updated.Halo.ProtectedRules = pbRules
	}

	if req.AllowOnionHTTP != nil {
		updated.Halo.AllowOnionHttp = *req.AllowOnionHTTP
	}

	if req.Enabled != nil {
		if *req.Enabled && updated.Halo.RealmId == "" && len(updated.Halo.Users) == 0 {
			writeError(w, http.StatusBadRequest, "cannot enable halo without a connected realm or at least one user")
			return
		}
		updated.Halo.Enabled = *req.Enabled
	}

	if req.ExcludePathPrefixes != nil {
		updated.Halo.ExcludePathPrefixes = req.ExcludePathPrefixes
	}
	if req.CookieName != "" {
		if !strings.HasPrefix(req.CookieName, "__Host-") {
			writeError(w, http.StatusBadRequest, "cookie name must start with __Host-")
			return
		}
		updated.Halo.CookieName = req.CookieName
	}
	if req.SessionTTLDays != nil {
		updated.Halo.SessionTtlDays = *req.SessionTTLDays
	}

	if updated.Halo.Enabled && len(updated.Halo.CookieSigningKey) == 0 {
		key := make([]byte, haloSigningKeyBytes)
		if _, err := rand.Read(key); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate signing key")
			return
		}
		updated.Halo.CookieSigningKey = key
	}

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, haloConfigToResponse(updated.Halo))
}

func (h *Handler) handleCreateHaloUser(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req HaloUserRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Username) > 128 {
		writeError(w, http.StatusBadRequest, "username must be 1-128 characters")
		return
	}
	for _, ch := range req.Username {
		if ch == '|' || ch < 0x20 || ch == 0x7f {
			writeError(w, http.StatusBadRequest, "username contains disallowed characters")
			return
		}
	}
	if len(req.Password) < haloMinPasswordLen {
		writeError(w, http.StatusBadRequest, "password must be at least 12 characters")
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	if updated.Halo == nil {
		updated.Halo = &pb.HaloConfig{}
	}

	for _, u := range updated.Halo.Users {
		if u.Username == req.Username {
			writeError(w, http.StatusConflict, "user already exists")
			return
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), haloBcryptCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	updated.Halo.Users = append(updated.Halo.Users, &pb.HaloUser{
		Username:     req.Username,
		PasswordHash: hash,
	})

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"username": req.Username})
}

func (h *Handler) handleDeleteHaloUser(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	username := r.PathValue("username")
	if domain == "" || username == "" {
		writeError(w, http.StatusBadRequest, "domain and username required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	if updated.Halo == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	found := false
	users := make([]*pb.HaloUser, 0, len(updated.Halo.Users))
	for _, u := range updated.Halo.Users {
		if u.Username == username {
			found = true
			continue
		}
		users = append(users, u)
	}
	if !found {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	updated.Halo.Users = users

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handleUpdateHaloUserPassword(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	username := r.PathValue("username")
	if domain == "" || username == "" {
		writeError(w, http.StatusBadRequest, "domain and username required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req HaloPasswordRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if len(req.Password) < haloMinPasswordLen {
		writeError(w, http.StatusBadRequest, "password must be at least 12 characters")
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	if updated.Halo == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	var target *pb.HaloUser
	for _, u := range updated.Halo.Users {
		if u.Username == username {
			target = u
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), haloBcryptCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	target.PasswordHash = hash

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "password updated"})
}

func validateExcludePaths(paths []string) error {
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") {
			return errors.New("exclude paths must start with /")
		}
		if strings.Contains(p, "..") || strings.ContainsRune(p, 0) {
			return errors.New("exclude paths must not contain .. or null bytes")
		}
	}
	return nil
}

// --- Halo AAA Realms, Signing Keys, Users, Tokens, Email Providers & Audit ---

type HaloSigningKeyDTO struct {
	Kid           string `json:"kid"`
	Algorithm     string `json:"algorithm"`
	PublicJWKJSON string `json:"public_jwk_json,omitempty"`
	CreatedAtUnix int64  `json:"created_at_unix,omitempty"`
	RetireAtUnix  int64  `json:"retire_at_unix,omitempty"`
	Primary       bool   `json:"primary"`
}

type HaloProfileFieldPolicyDTO struct {
	FieldName    string `json:"field_name"`
	Requirement  string `json:"requirement"`
	UserEditable bool   `json:"user_editable"`
	IncludeInJWT bool   `json:"include_in_jwt"`
}

type HaloCustomFieldDefDTO struct {
	Key          string   `json:"key"`
	Label        string   `json:"label"`
	FieldType    string   `json:"field_type"`
	Options      []string `json:"options,omitempty"`
	Requirement  string   `json:"requirement"`
	UserEditable bool     `json:"user_editable"`
	IncludeInJWT bool     `json:"include_in_jwt"`
}

type HaloPasswordPolicyDTO struct {
	MinLength         int32    `json:"min_length,omitempty"`
	MinStrength       int32    `json:"min_strength,omitempty"`
	MinCharClasses    int32    `json:"min_char_classes,omitempty"`
	MinCharsPerClass  int32    `json:"min_chars_per_class,omitempty"`
	RequiredClasses   []string `json:"required_classes,omitempty"`
	CombinationMode   string   `json:"combination_mode,omitempty"`
	CheckHIBP         bool     `json:"check_hibp,omitempty"`
	HIBPMinCount      int32    `json:"hibp_min_count,omitempty"`
	RejectUserContext bool     `json:"reject_user_context,omitempty"`
}

type HaloAuthPolicyDTO struct {
	RegistrationMode       string                      `json:"registration_mode,omitempty"`
	EmailMode              string                      `json:"email_mode,omitempty"`
	AllowedLoginMethods    []string                    `json:"allowed_login_methods,omitempty"`
	MFAPolicy              string                      `json:"mfa_policy,omitempty"`
	CheckBreachedPasswords bool                        `json:"check_breached_passwords,omitempty"`
	PasswordPolicy         *HaloPasswordPolicyDTO      `json:"password_policy,omitempty"`
	DisableDeviceApproval  bool                        `json:"disable_device_approval,omitempty"`
	RequireFormGate        bool                        `json:"require_form_gate,omitempty"`
	PoWDifficulty          int32                       `json:"pow_difficulty,omitempty"`
	ResetTokenTTLMinutes   int32                       `json:"reset_token_ttl_minutes,omitempty"`
	InviteTokenTTLHours    int32                       `json:"invite_token_ttl_hours,omitempty"`
	MagicTokenTTLMinutes   int32                       `json:"magic_token_ttl_minutes,omitempty"`
	VerifyTokenTTLHours    int32                       `json:"verify_token_ttl_hours,omitempty"`
	FieldPolicies          []HaloProfileFieldPolicyDTO `json:"field_policies,omitempty"`
	CustomFields           []HaloCustomFieldDefDTO     `json:"custom_fields,omitempty"`
}

type HaloThemeDTO struct {
	BrandName      string                     `json:"brand_name,omitempty"`
	LogoURL        string                     `json:"logo_url,omitempty"`
	AccentColor    string                     `json:"accent_color,omitempty"`
	ColorMode      string                     `json:"color_mode,omitempty"`
	CustomCSS      string                     `json:"custom_css,omitempty"`
	PageTemplates  map[string]string          `json:"page_templates,omitempty"`
	EmailTemplates map[string]string          `json:"email_templates,omitempty"`
	EmailSubjects  map[string]string          `json:"email_subjects,omitempty"`
	Assets         map[string]ShieldAssetMeta `json:"assets,omitempty"`
	SupportURL     string                     `json:"support_url,omitempty"`
	PrivacyURL     string                     `json:"privacy_url,omitempty"`
	TermsURL       string                     `json:"terms_url,omitempty"`
}

type HaloThemeUpdateDTO struct {
	BrandName      string                        `json:"brand_name,omitempty"`
	LogoURL        string                        `json:"logo_url,omitempty"`
	AccentColor    string                        `json:"accent_color,omitempty"`
	ColorMode      string                        `json:"color_mode,omitempty"`
	CustomCSS      string                        `json:"custom_css,omitempty"`
	PageTemplates  map[string]string             `json:"page_templates,omitempty"`
	EmailTemplates map[string]string             `json:"email_templates,omitempty"`
	EmailSubjects  map[string]string             `json:"email_subjects,omitempty"`
	Assets         map[string]ShieldAssetPayload `json:"assets,omitempty"`
	SupportURL     string                        `json:"support_url,omitempty"`
	PrivacyURL     string                        `json:"privacy_url,omitempty"`
	TermsURL       string                        `json:"terms_url,omitempty"`
}

type HaloEffectiveSovereigntyDTO struct {
	Source         string   `json:"source"`
	SourceLabel    string   `json:"source_label,omitempty"`
	GroupID        string   `json:"group_id,omitempty"`
	GroupName      string   `json:"group_name,omitempty"`
	Restricted     bool     `json:"restricted"`
	CompliantCount int      `json:"compliant_count"`
	ExcludedCount  int      `json:"excluded_count"`
	CompliantNodes []string `json:"compliant_nodes,omitempty"`
	ExcludedNodes  []string `json:"excluded_nodes,omitempty"`
}

type HaloRoleDefDTO struct {
	Name        string `json:"name"`
	Label       string `json:"label,omitempty"`
	Description string `json:"description,omitempty"`
}

type HaloGroupDefDTO struct {
	Name           string   `json:"name"`
	Label          string   `json:"label,omitempty"`
	Description    string   `json:"description,omitempty"`
	Roles          []string `json:"roles,omitempty"`
	IncludedGroups []string `json:"included_groups,omitempty"`
}

type HaloRealmDTO struct {
	ID                   string                       `json:"id"`
	DisplayName          string                       `json:"display_name,omitempty"`
	RPID                 string                       `json:"rp_id,omitempty"`
	RPName               string                       `json:"rp_name,omitempty"`
	CookieDomain         string                       `json:"cookie_domain,omitempty"`
	CookieName           string                       `json:"cookie_name,omitempty"`
	SessionTTLDays       int32                        `json:"session_ttl_days,omitempty"`
	JWTAlgorithm         string                       `json:"jwt_algorithm,omitempty"`
	JWTTTLSeconds        int32                        `json:"jwt_ttl_seconds,omitempty"`
	JWTHeaderName        string                       `json:"jwt_header_name,omitempty"`
	JWTIssuer            string                       `json:"jwt_issuer,omitempty"`
	JWTAudience          string                       `json:"jwt_audience,omitempty"`
	DefaultReturnURL     string                       `json:"default_return_url,omitempty"`
	SigningKeys          []HaloSigningKeyDTO          `json:"signing_keys,omitempty"`
	EmailProviderID      string                       `json:"email_provider_id,omitempty"`
	AuthPolicy           *HaloAuthPolicyDTO           `json:"auth_policy,omitempty"`
	Theme                *HaloThemeDTO                `json:"theme,omitempty"`
	BoundDomains         []string                     `json:"bound_domains"`
	SovereigntyGroupID   string                       `json:"sovereignty_group_id,omitempty"`
	Sovereignty          *EdgeSovereigntyPolicyDTO    `json:"sovereignty,omitempty"`
	EncryptUsersAtRest   bool                         `json:"encrypt_users_at_rest,omitempty"`
	DEKVersion           uint32                       `json:"dek_version,omitempty"`
	EffectiveSovereignty *HaloEffectiveSovereigntyDTO `json:"effective_sovereignty,omitempty"`
	RealmAdminRoles      []string                     `json:"realm_admin_roles,omitempty"`
	RealmOwnerRoles      []string                     `json:"realm_owner_roles,omitempty"`
	RoleDefinitions      []HaloRoleDefDTO             `json:"role_definitions,omitempty"`
	GroupDefinitions     []HaloGroupDefDTO            `json:"group_definitions,omitempty"`
	CreatedAtUnix        int64                        `json:"created_at_unix,omitempty"`
	UpdatedAtUnix        int64                        `json:"updated_at_unix,omitempty"`
}

type HaloRealmRequest struct {
	ID                 string                    `json:"id,omitempty"`
	DisplayName        string                    `json:"display_name,omitempty"`
	RPID               string                    `json:"rp_id,omitempty"`
	RPName             string                    `json:"rp_name,omitempty"`
	CookieDomain       string                    `json:"cookie_domain,omitempty"`
	CookieName         string                    `json:"cookie_name,omitempty"`
	SessionTTLDays     int32                     `json:"session_ttl_days,omitempty"`
	JWTAlgorithm       string                    `json:"jwt_algorithm,omitempty"`
	JWTTTLSeconds      int32                     `json:"jwt_ttl_seconds,omitempty"`
	JWTHeaderName      string                    `json:"jwt_header_name,omitempty"`
	JWTIssuer          string                    `json:"jwt_issuer,omitempty"`
	JWTAudience        string                    `json:"jwt_audience,omitempty"`
	DefaultReturnURL   *string                   `json:"default_return_url,omitempty"`
	EmailProviderID    string                    `json:"email_provider_id,omitempty"`
	AuthPolicy         *HaloAuthPolicyDTO        `json:"auth_policy,omitempty"`
	Theme              *HaloThemeUpdateDTO       `json:"theme,omitempty"`
	SovereigntyGroupID *string                   `json:"sovereignty_group_id,omitempty"`
	Sovereignty        *EdgeSovereigntyPolicyDTO `json:"sovereignty,omitempty"`
	EncryptUsersAtRest *bool                     `json:"encrypt_users_at_rest,omitempty"`
	RealmAdminRoles    []string                  `json:"realm_admin_roles,omitempty"`
	RealmOwnerRoles    []string                  `json:"realm_owner_roles,omitempty"`
	RoleDefinitions    []HaloRoleDefDTO          `json:"role_definitions,omitempty"`
	GroupDefinitions   []HaloGroupDefDTO         `json:"group_definitions,omitempty"`
}

type HaloKeyRotateRequest struct {
	Algorithm  string `json:"algorithm,omitempty"`
	GraceHours int    `json:"grace_hours,omitempty"`
}

type HaloTemplatePreviewRequest struct {
	Kind     string              `json:"kind"`     // "page" | "email"
	Template string              `json:"template"` // "login", "invite", etc.
	Theme    *HaloThemeUpdateDTO `json:"theme,omitempty"`
}

type HaloAddressDTO struct {
	Formatted     string `json:"formatted,omitempty"`
	StreetAddress string `json:"street_address,omitempty"`
	Locality      string `json:"locality,omitempty"`
	Region        string `json:"region,omitempty"`
	PostalCode    string `json:"postal_code,omitempty"`
	Country       string `json:"country,omitempty"`
}

type HaloPasskeySummaryDTO struct {
	ID             string   `json:"id"`
	Name           string   `json:"name,omitempty"`
	SignCount      uint32   `json:"sign_count"`
	BackupEligible bool     `json:"backup_eligible,omitempty"`
	BackupState    bool     `json:"backup_state,omitempty"`
	Transports     []string `json:"transports,omitempty"`
	CreatedAtUnix  int64    `json:"created_at_unix,omitempty"`
	LastUsedAtUnix int64    `json:"last_used_at_unix,omitempty"`
}

type HaloUserRecordDTO struct {
	ID                  string                  `json:"id"`
	RealmID             string                  `json:"realm_id"`
	Username            string                  `json:"username,omitempty"`
	Email               string                  `json:"email,omitempty"`
	EmailVerified       bool                    `json:"email_verified"`
	PendingEmail        string                  `json:"pending_email,omitempty"`
	DisplayName         string                  `json:"display_name,omitempty"`
	GivenName           string                  `json:"given_name,omitempty"`
	FamilyName          string                  `json:"family_name,omitempty"`
	PhoneNumber         string                  `json:"phone_number,omitempty"`
	Address             *HaloAddressDTO         `json:"address,omitempty"`
	Locale              string                  `json:"locale,omitempty"`
	Timezone            string                  `json:"timezone,omitempty"`
	CustomFields        map[string]string       `json:"custom_fields,omitempty"`
	HasPassword         bool                    `json:"has_password"`
	PasswordDisabled    bool                    `json:"password_disabled"`
	EnabledLoginMethods []string                `json:"enabled_login_methods,omitempty"`
	Disabled            bool                    `json:"disabled"`
	Roles               []string                `json:"roles"`
	Groups              []string                `json:"groups"`
	EffectiveRoles      []string                `json:"effective_roles,omitempty"`
	EffectiveGroups     []string                `json:"effective_groups,omitempty"`
	RealmRole           string                  `json:"realm_role,omitempty"`
	SessionEpoch        uint64                  `json:"session_epoch"`
	TOTPEnabled         bool                    `json:"totp_enabled"`
	PasskeyCount        int                     `json:"passkey_count"`
	Passkeys            []HaloPasskeySummaryDTO `json:"passkeys,omitempty"`
	CreatedAtUnix       int64                   `json:"created_at_unix,omitempty"`
	UpdatedAtUnix       int64                   `json:"updated_at_unix,omitempty"`
	LastLoginAtUnix     int64                   `json:"last_login_at_unix,omitempty"`
}

type HaloRealmUserCreateRequest struct {
	Invite              bool              `json:"invite,omitempty"`
	InviteBaseURL       string            `json:"invite_base_url,omitempty"`
	InviteTTLHours      int               `json:"invite_ttl_hours,omitempty"`
	LockUsername        bool              `json:"lock_username,omitempty"`
	SendEmail           *bool             `json:"send_email,omitempty"`
	Username            string            `json:"username,omitempty"`
	Email               string            `json:"email,omitempty"`
	EmailVerified       bool              `json:"email_verified,omitempty"`
	Password            string            `json:"password,omitempty"`
	PasswordDisabled    bool              `json:"password_disabled,omitempty"`
	DisplayName         string            `json:"display_name,omitempty"`
	GivenName           string            `json:"given_name,omitempty"`
	FamilyName          string            `json:"family_name,omitempty"`
	PhoneNumber         string            `json:"phone_number,omitempty"`
	Address             *HaloAddressDTO   `json:"address,omitempty"`
	Locale              string            `json:"locale,omitempty"`
	Timezone            string            `json:"timezone,omitempty"`
	CustomFields        map[string]string `json:"custom_fields,omitempty"`
	EnabledLoginMethods []string          `json:"enabled_login_methods,omitempty"`
	Disabled            bool              `json:"disabled,omitempty"`
	Roles               []string          `json:"roles,omitempty"`
	Groups              []string          `json:"groups,omitempty"`
	RealmRole           string            `json:"realm_role,omitempty"`
}

type HaloRealmUserUpdateRequest struct {
	Username            *string           `json:"username,omitempty"`
	Email               *string           `json:"email,omitempty"`
	EmailVerified       *bool             `json:"email_verified,omitempty"`
	Password            *string           `json:"password,omitempty"`
	PasswordDisabled    *bool             `json:"password_disabled,omitempty"`
	DisplayName         *string           `json:"display_name,omitempty"`
	GivenName           *string           `json:"given_name,omitempty"`
	FamilyName          *string           `json:"family_name,omitempty"`
	PhoneNumber         *string           `json:"phone_number,omitempty"`
	Address             *HaloAddressDTO   `json:"address,omitempty"`
	Locale              *string           `json:"locale,omitempty"`
	Timezone            *string           `json:"timezone,omitempty"`
	CustomFields        map[string]string `json:"custom_fields,omitempty"`
	EnabledLoginMethods []string          `json:"enabled_login_methods,omitempty"`
	Disabled            *bool             `json:"disabled,omitempty"`
	Roles               []string          `json:"roles,omitempty"`
	Groups              []string          `json:"groups,omitempty"`
	RealmRole           *string           `json:"realm_role,omitempty"`
}

type HaloTokenRecordDTO struct {
	RealmID       string   `json:"realm_id"`
	TokenHash     string   `json:"token_hash"`
	Purpose       string   `json:"purpose"`
	UserID        string   `json:"user_id,omitempty"`
	Email         string   `json:"email,omitempty"`
	Roles         []string `json:"roles,omitempty"`
	Groups        []string `json:"groups,omitempty"`
	ExpiresAtUnix int64    `json:"expires_at_unix"`
	CreatedAtUnix int64    `json:"created_at_unix"`
}

type HaloEmailProviderDTO struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	ProviderType       string            `json:"provider_type"`
	FromAddress        string            `json:"from_address"`
	FromName           string            `json:"from_name,omitempty"`
	ReplyTo            string            `json:"reply_to,omitempty"`
	HasAPIKey          bool              `json:"has_api_key"`
	AWSAccessKeyID     string            `json:"aws_access_key_id,omitempty"`
	HasAWSSecret       bool              `json:"has_aws_secret"`
	AWSRegion          string            `json:"aws_region,omitempty"`
	MailgunDomain      string            `json:"mailgun_domain,omitempty"`
	MailgunBaseURL     string            `json:"mailgun_base_url,omitempty"`
	CustomURL          string            `json:"custom_url,omitempty"`
	CustomHeaders      map[string]string `json:"custom_headers,omitempty"`
	CustomBodyTemplate string            `json:"custom_body_template,omitempty"`
	CreatedAtUnix      int64             `json:"created_at_unix,omitempty"`
	UpdatedAtUnix      int64             `json:"updated_at_unix,omitempty"`
}

type HaloEmailProviderRequest struct {
	ID                 string            `json:"id,omitempty"`
	Name               string            `json:"name"`
	ProviderType       string            `json:"provider_type"`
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

type HaloEmailTestRequest struct {
	To string `json:"to"`
}

func (h *Handler) boundDomainsForRealm(realmID string) []string {
	var out []string
	for _, d := range h.store.ListDomains() {
		if d != nil && d.Halo != nil && d.Halo.RealmId == realmID {
			out = append(out, d.Domain)
		}
	}
	sort.Strings(out)
	if out == nil {
		return []string{}
	}
	return out
}

func (h *Handler) haloEffectiveSovereigntyDTO(r *pb.HaloRealm) *HaloEffectiveSovereigntyDTO {
	if h.store == nil || r == nil {
		return nil
	}
	eff := h.store.ResolveHaloRealmSovereignty(r)
	eval := h.store.EvaluateFleet(eff.Policy, nil)
	compliantIDs := make([]string, 0, len(eval.Compliant))
	for _, n := range eval.Compliant {
		compliantIDs = append(compliantIDs, n.ID)
	}
	excludedIDs := make([]string, 0, len(eval.Excluded))
	for _, n := range eval.Excluded {
		excludedIDs = append(excludedIDs, n.ID)
	}
	return &HaloEffectiveSovereigntyDTO{
		Source:         eff.Source,
		SourceLabel:    eff.SourceLabel,
		GroupID:        eff.GroupID,
		GroupName:      eff.GroupName,
		Restricted:     eff.IsRestricted(),
		CompliantCount: eval.CompliantCount,
		ExcludedCount:  eval.ExcludedCount,
		CompliantNodes: compliantIDs,
		ExcludedNodes:  excludedIDs,
	}
}

func (h *Handler) haloRealmToDTO(r *pb.HaloRealm) HaloRealmDTO {
	dto := HaloRealmDTO{
		ID:                   r.Id,
		DisplayName:          r.DisplayName,
		RPID:                 r.RpId,
		RPName:               r.RpName,
		CookieDomain:         r.CookieDomain,
		CookieName:           r.CookieName,
		SessionTTLDays:       r.SessionTtlDays,
		JWTAlgorithm:         r.JwtAlgorithm,
		JWTTTLSeconds:        r.JwtTtlSeconds,
		JWTHeaderName:        r.JwtHeaderName,
		JWTIssuer:            r.JwtIssuer,
		JWTAudience:          r.JwtAudience,
		DefaultReturnURL:     r.DefaultReturnUrl,
		EmailProviderID:      r.EmailProviderId,
		BoundDomains:         h.boundDomainsForRealm(r.Id),
		SovereigntyGroupID:   r.SovereigntyGroupId,
		Sovereignty:          sovereigntyPolicyToDTO(r.Sovereignty),
		EncryptUsersAtRest:   r.EncryptUsersAtRest,
		DEKVersion:           r.DekVersion,
		EffectiveSovereignty: h.haloEffectiveSovereigntyDTO(r),
		RealmAdminRoles:      nonNilStrings(r.RealmAdminRoles),
		RealmOwnerRoles:      nonNilStrings(r.RealmOwnerRoles),
		RoleDefinitions:      haloRoleDefsToDTO(r.RoleDefinitions),
		GroupDefinitions:     haloGroupDefsToDTO(r.GroupDefinitions),
		CreatedAtUnix:        r.CreatedAtUnix,
		UpdatedAtUnix:        r.UpdatedAtUnix,
	}
	for _, k := range r.SigningKeys {
		if k == nil {
			continue
		}
		dto.SigningKeys = append(dto.SigningKeys, HaloSigningKeyDTO{
			Kid:           k.Kid,
			Algorithm:     k.Algorithm,
			PublicJWKJSON: k.PublicJwkJson,
			CreatedAtUnix: k.CreatedAtUnix,
			RetireAtUnix:  k.RetireAtUnix,
			Primary:       k.Primary,
		})
	}
	if p := r.AuthPolicy; p != nil {
		ap := &HaloAuthPolicyDTO{
			RegistrationMode:       p.RegistrationMode,
			EmailMode:              p.EmailMode,
			AllowedLoginMethods:    nonNilStrings(p.AllowedLoginMethods),
			MFAPolicy:              p.MfaPolicy,
			CheckBreachedPasswords: p.CheckBreachedPasswords,
			DisableDeviceApproval:  p.DisableDeviceApproval,
			RequireFormGate:        p.RequireFormGate,
			PoWDifficulty:          p.PowDifficulty,
			ResetTokenTTLMinutes:   p.ResetTokenTtlMinutes,
			InviteTokenTTLHours:    p.InviteTokenTtlHours,
			MagicTokenTTLMinutes:   p.MagicTokenTtlMinutes,
			VerifyTokenTTLHours:    p.VerifyTokenTtlHours,
		}
		if pp := p.PasswordPolicy; pp != nil {
			ap.PasswordPolicy = &HaloPasswordPolicyDTO{
				MinLength:         pp.MinLength,
				MinStrength:       pp.MinStrength,
				MinCharClasses:    pp.MinCharClasses,
				MinCharsPerClass:  pp.MinCharsPerClass,
				RequiredClasses:   nonNilStrings(pp.RequiredClasses),
				CombinationMode:   pp.CombinationMode,
				CheckHIBP:         pp.CheckHibp,
				HIBPMinCount:      pp.HibpMinCount,
				RejectUserContext: pp.RejectUserContext,
			}
		}
		for _, fp := range p.FieldPolicies {
			if fp == nil {
				continue
			}
			ap.FieldPolicies = append(ap.FieldPolicies, HaloProfileFieldPolicyDTO{
				FieldName:    fp.FieldName,
				Requirement:  fp.Requirement,
				UserEditable: fp.UserEditable,
				IncludeInJWT: fp.IncludeInJwt,
			})
		}
		for _, cf := range p.CustomFields {
			if cf == nil {
				continue
			}
			ap.CustomFields = append(ap.CustomFields, HaloCustomFieldDefDTO{
				Key:          cf.Key,
				Label:        cf.Label,
				FieldType:    cf.FieldType,
				Options:      nonNilStrings(cf.Options),
				Requirement:  cf.Requirement,
				UserEditable: cf.UserEditable,
				IncludeInJWT: cf.IncludeInJwt,
			})
		}
		dto.AuthPolicy = ap
	}
	if t := r.Theme; t != nil {
		td := &HaloThemeDTO{
			BrandName:      t.BrandName,
			LogoURL:        t.LogoUrl,
			AccentColor:    t.AccentColor,
			ColorMode:      t.ColorMode,
			CustomCSS:      t.CustomCss,
			PageTemplates:  cloneStringMap(t.PageTemplates),
			EmailTemplates: cloneStringMap(t.EmailTemplates),
			EmailSubjects:  cloneStringMap(t.EmailSubjects),
			SupportURL:     t.SupportUrl,
			PrivacyURL:     t.PrivacyUrl,
			TermsURL:       t.TermsUrl,
		}
		if len(t.Assets) > 0 {
			td.Assets = make(map[string]ShieldAssetMeta, len(t.Assets))
			for name, a := range t.Assets {
				td.Assets[name] = ShieldAssetMeta{ContentType: a.GetContentType(), Size: len(a.GetData())}
			}
		}
		dto.Theme = td
	}
	return dto
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func buildHaloAuthPolicyProto(in *HaloAuthPolicyDTO) (*pb.HaloAuthPolicy, error) {
	if in == nil {
		return nil, nil
	}
	regMode := strings.ToLower(strings.TrimSpace(in.RegistrationMode))
	switch regMode {
	case "", "closed", "invite_only", "open":
	default:
		return nil, fmt.Errorf("invalid registration_mode %q", in.RegistrationMode)
	}
	emailMode := strings.ToLower(strings.TrimSpace(in.EmailMode))
	switch emailMode {
	case "", "required_verified", "required_unverified", "optional", "none":
	default:
		return nil, fmt.Errorf("invalid email_mode %q", in.EmailMode)
	}
	mfaPol := strings.ToLower(strings.TrimSpace(in.MFAPolicy))
	switch mfaPol {
	case "", "off", "optional", "required":
	default:
		return nil, fmt.Errorf("invalid mfa_policy %q", in.MFAPolicy)
	}
	var methods []string
	for _, m := range in.AllowedLoginMethods {
		v := strings.ToLower(strings.TrimSpace(m))
		switch v {
		case "password", "passkey", "magic_link", "totp":
			methods = append(methods, v)
		case "":
		default:
			return nil, fmt.Errorf("invalid login method %q", m)
		}
	}
	if in.PoWDifficulty < 0 || in.PoWDifficulty > 32 {
		return nil, errors.New("pow_difficulty must be between 0 and 32")
	}

	out := &pb.HaloAuthPolicy{
		RegistrationMode:       regMode,
		EmailMode:              emailMode,
		AllowedLoginMethods:    methods,
		MfaPolicy:              mfaPol,
		CheckBreachedPasswords: in.CheckBreachedPasswords,
		DisableDeviceApproval:  in.DisableDeviceApproval,
		RequireFormGate:        in.RequireFormGate,
		PowDifficulty:          in.PoWDifficulty,
		ResetTokenTtlMinutes:   in.ResetTokenTTLMinutes,
		InviteTokenTtlHours:    in.InviteTokenTTLHours,
		MagicTokenTtlMinutes:   in.MagicTokenTTLMinutes,
		VerifyTokenTtlHours:    in.VerifyTokenTTLHours,
	}
	for _, fp := range in.FieldPolicies {
		req := strings.ToLower(strings.TrimSpace(fp.Requirement))
		switch req {
		case "", "hidden", "optional", "required":
		default:
			return nil, fmt.Errorf("invalid field policy requirement %q for %q", fp.Requirement, fp.FieldName)
		}
		out.FieldPolicies = append(out.FieldPolicies, &pb.HaloProfileFieldPolicy{
			FieldName:    strings.TrimSpace(fp.FieldName),
			Requirement:  req,
			UserEditable: fp.UserEditable,
			IncludeInJwt: fp.IncludeInJWT,
		})
	}
	for _, cf := range in.CustomFields {
		key := strings.TrimSpace(cf.Key)
		if key == "" {
			return nil, errors.New("custom field key is required")
		}
		if halo.IsReservedJWTClaimKey(key) {
			return nil, fmt.Errorf("custom field key %q is reserved", key)
		}
		ft := strings.ToLower(strings.TrimSpace(cf.FieldType))
		switch ft {
		case "", "text", "email", "tel", "url", "select", "boolean":
		default:
			return nil, fmt.Errorf("invalid custom field type %q for %q", cf.FieldType, cf.Key)
		}
		out.CustomFields = append(out.CustomFields, &pb.HaloCustomFieldDef{
			Key:          key,
			Label:        strings.TrimSpace(cf.Label),
			FieldType:    ft,
			Options:      trimStrings(cf.Options),
			Requirement:  strings.ToLower(strings.TrimSpace(cf.Requirement)),
			UserEditable: cf.UserEditable,
			IncludeInJwt: cf.IncludeInJWT,
		})
	}
	if in.PasswordPolicy != nil {
		pp := in.PasswordPolicy
		reqClasses := make([]string, 0, len(pp.RequiredClasses))
		for _, c := range pp.RequiredClasses {
			v := strings.ToLower(strings.TrimSpace(c))
			if v != "" {
				reqClasses = append(reqClasses, v)
			}
		}
		pbPP := &pb.HaloPasswordPolicy{
			MinLength:         pp.MinLength,
			MinStrength:       pp.MinStrength,
			MinCharClasses:    pp.MinCharClasses,
			MinCharsPerClass:  pp.MinCharsPerClass,
			RequiredClasses:   reqClasses,
			CombinationMode:   strings.ToLower(strings.TrimSpace(pp.CombinationMode)),
			CheckHibp:         pp.CheckHIBP,
			HibpMinCount:      pp.HIBPMinCount,
			RejectUserContext: pp.RejectUserContext,
		}
		if err := pwstrength.ValidatePolicyConfig(pwstrength.Policy{
			MinLength:            int(pbPP.MinLength),
			MinStrength:          int(pbPP.MinStrength),
			MinCharClasses:       int(pbPP.MinCharClasses),
			MinCharsPerClass:     int(pbPP.MinCharsPerClass),
			RequiredClasses:      pbPP.RequiredClasses,
			CombinationMode:      pbPP.CombinationMode,
			CheckBreachedOffline: in.CheckBreachedPasswords,
			CheckHIBP:            pbPP.CheckHibp,
			HIBPMinCount:         int(pbPP.HibpMinCount),
			RejectUserContext:    pbPP.RejectUserContext,
		}); err != nil {
			return nil, err
		}
		out.PasswordPolicy = pbPP
	}
	return out, nil
}

func buildHaloThemeProto(in *HaloThemeUpdateDTO, existingAssets map[string]*pb.ShieldAsset) (*pb.HaloThemeConfig, error) {
	if in == nil {
		if len(existingAssets) > 0 {
			return &pb.HaloThemeConfig{Assets: cloneAssetsMap(existingAssets)}, nil
		}
		return nil, nil
	}
	var assets map[string]*pb.ShieldAsset
	if in.Assets != nil {
		if len(in.Assets) > maxHaloThemeAssets {
			return nil, fmt.Errorf("too many halo theme assets (max %d)", maxHaloThemeAssets)
		}
		assets = make(map[string]*pb.ShieldAsset, len(in.Assets))
		for name, a := range in.Assets {
			if err := validateShieldAssetName(name); err != nil {
				return nil, err
			}
			ct, err := validateShieldAssetContentType(a.ContentType)
			if err != nil {
				return nil, fmt.Errorf("asset %q: %w", name, err)
			}
			raw, err := base64.StdEncoding.DecodeString(a.Data)
			if err != nil {
				return nil, fmt.Errorf("asset %q: invalid base64 data", name)
			}
			if len(raw) == 0 || len(raw) > maxHaloAssetBytes {
				return nil, fmt.Errorf("asset %q: size must be between 1 and %d bytes", name, maxHaloAssetBytes)
			}
			assets[name] = &pb.ShieldAsset{ContentType: ct, Data: raw}
		}
	} else if len(existingAssets) > 0 {
		assets = cloneAssetsMap(existingAssets)
	}

	theme := &pb.HaloThemeConfig{
		BrandName:      strings.TrimSpace(in.BrandName),
		LogoUrl:        strings.TrimSpace(in.LogoURL),
		AccentColor:    strings.TrimSpace(in.AccentColor),
		ColorMode:      strings.ToLower(strings.TrimSpace(in.ColorMode)),
		CustomCss:      in.CustomCSS,
		PageTemplates:  cloneStringMap(in.PageTemplates),
		EmailTemplates: cloneStringMap(in.EmailTemplates),
		EmailSubjects:  cloneStringMap(in.EmailSubjects),
		Assets:         assets,
		SupportUrl:     strings.TrimSpace(in.SupportURL),
		PrivacyUrl:     strings.TrimSpace(in.PrivacyURL),
		TermsUrl:       strings.TrimSpace(in.TermsURL),
	}
	if err := halo.ValidateThemeTemplates(theme); err != nil {
		return nil, err
	}
	return theme, nil
}

func (h *Handler) checkHaloRealmCompliant(w http.ResponseWriter, realm *pb.HaloRealm) bool {
	if realm == nil || !realm.EncryptUsersAtRest || h.nodeID == "" {
		return true
	}
	compliant, _ := h.store.IsNodeIDCompliantForHaloRealm(realm, h.nodeID)
	if !compliant {
		writeError(w, http.StatusUnavailableForLegalReasons, "node excluded by realm sovereignty policy; manage this realm via a compliant edge node")
		return false
	}
	return true
}

func (h *Handler) validateHaloRealmSovereignty(realm *pb.HaloRealm) error {
	if gid := strings.TrimSpace(realm.SovereigntyGroupId); gid != "" {
		if _, ok := h.store.GetSovereigntyGroup(gid); !ok {
			return fmt.Errorf("unknown sovereignty_group_id %q", gid)
		}
	}
	if realm.Sovereignty != nil {
		if err := config.ValidateSovereigntyPolicy(realm.Sovereignty); err != nil {
			return err
		}
	}
	if realm.EncryptUsersAtRest {
		eff := h.store.ResolveHaloRealmSovereignty(realm)
		eval := h.store.EvaluateFleet(eff.Policy, nil)
		if eval.TotalNodes > 0 && eval.CompliantCount == 0 {
			return errors.New("sovereignty policy leaves zero compliant edge nodes for encryption")
		}
	}
	return nil
}

func (h *Handler) listDecryptedHaloUsers(realm *pb.HaloRealm) []*pb.HaloUserRecord {
	if !realm.EncryptUsersAtRest {
		return h.store.ListHaloUserRecords(realm.Id)
	}
	if h.haloStore != nil {
		if users := h.haloStore.ListUsersByRealm(realm.Id); len(users) > 0 {
			return users
		}
	}
	raw := h.store.ListHaloUserRecords(realm.Id)
	if h.haloDEKMgr == nil {
		return nil
	}
	out := make([]*pb.HaloUserRecord, 0, len(raw))
	for _, u := range raw {
		plain, err := halo.OpenUserRecord(u, h.haloDEKMgr.GetDEK)
		if err != nil {
			continue
		}
		out = append(out, plain)
	}
	return out
}

func (h *Handler) getDecryptedHaloUser(realm *pb.HaloRealm, userID string) (*pb.HaloUserRecord, bool) {
	if !realm.EncryptUsersAtRest {
		return h.store.GetHaloUserRecord(realm.Id, userID)
	}
	if h.haloStore != nil {
		if u, ok := h.haloStore.GetUserByID(realm.Id, userID); ok {
			return u, true
		}
	}
	raw, ok := h.store.GetHaloUserRecord(realm.Id, userID)
	if !ok || h.haloDEKMgr == nil {
		return nil, false
	}
	plain, err := halo.OpenUserRecord(raw, h.haloDEKMgr.GetDEK)
	if err != nil {
		return nil, false
	}
	return plain, true
}

func (h *Handler) findDecryptedHaloUserByUsername(realm *pb.HaloRealm, username string) (*pb.HaloUserRecord, bool) {
	if !realm.EncryptUsersAtRest {
		return h.store.GetHaloUserRecordByUsername(realm.Id, username)
	}
	if h.haloStore != nil {
		if u, ok := h.haloStore.GetUserByUsername(realm.Id, username); ok {
			return u, true
		}
	}
	for _, u := range h.listDecryptedHaloUsers(realm) {
		if strings.EqualFold(u.Username, username) {
			return u, true
		}
	}
	return nil, false
}

func (h *Handler) findDecryptedHaloUserByEmail(realm *pb.HaloRealm, emailAddr string) (*pb.HaloUserRecord, bool) {
	if !realm.EncryptUsersAtRest {
		return h.store.GetHaloUserRecordByEmail(realm.Id, emailAddr)
	}
	if h.haloStore != nil {
		if u, ok := h.haloStore.GetUserByEmail(realm.Id, emailAddr); ok {
			return u, true
		}
	}
	for _, u := range h.listDecryptedHaloUsers(realm) {
		if strings.EqualFold(u.Email, emailAddr) {
			return u, true
		}
	}
	return nil, false
}

func (h *Handler) listDecryptedHaloTokens(realm *pb.HaloRealm) []*pb.HaloTokenRecord {
	if !realm.EncryptUsersAtRest {
		return h.store.ListHaloTokens(realm.Id)
	}
	if h.haloStore != nil {
		if tokens := h.haloStore.ListTokensByRealm(realm.Id); len(tokens) > 0 {
			return tokens
		}
	}
	raw := h.store.ListHaloTokens(realm.Id)
	if h.haloDEKMgr == nil {
		return nil
	}
	out := make([]*pb.HaloTokenRecord, 0, len(raw))
	for _, tok := range raw {
		plain, err := halo.OpenTokenRecord(tok, h.haloDEKMgr.GetDEK)
		if err != nil {
			continue
		}
		out = append(out, plain)
	}
	return out
}

func (h *Handler) getDecryptedHaloToken(realm *pb.HaloRealm, tokHash string) (*pb.HaloTokenRecord, bool) {
	if !realm.EncryptUsersAtRest {
		return h.store.GetHaloToken(realm.Id, tokHash)
	}
	if h.haloStore != nil {
		if tok, ok := h.haloStore.GetToken(realm.Id, tokHash); ok {
			return tok, true
		}
	}
	raw, ok := h.store.GetHaloToken(realm.Id, tokHash)
	if !ok || h.haloDEKMgr == nil {
		return nil, false
	}
	plain, err := halo.OpenTokenRecord(raw, h.haloDEKMgr.GetDEK)
	if err != nil {
		return nil, false
	}
	return plain, true
}

func (h *Handler) ensureHaloWriteTarget(w http.ResponseWriter, r *http.Request, realm *pb.HaloRealm) bool {
	if realm.EncryptUsersAtRest && !h.proposer.IsLeader() && h.haloMutator != nil {
		return true
	}
	return h.requireLeader(w, r)
}

func (h *Handler) writeHaloUserRecord(ctx context.Context, realm *pb.HaloRealm, user *pb.HaloUserRecord) error {
	toWrite := user
	if realm.EncryptUsersAtRest {
		if h.haloDEKMgr == nil {
			return halo.ErrDEKUnavailable
		}
		dek, ok := h.haloDEKMgr.GetDEK(realm.Id, realm.DekVersion)
		if !ok {
			return halo.ErrDEKUnavailable
		}
		var err error
		toWrite, err = halo.SealUserRecord(user, dek, realm.DekVersion)
		if err != nil {
			return err
		}
	}
	if realm.EncryptUsersAtRest && !h.proposer.IsLeader() && h.haloMutator != nil {
		return h.haloMutator.UpsertUser(ctx, toWrite)
	}
	return h.propose(pb.EntryType_HALO_USER_UPSERT, toWrite)
}

func (h *Handler) deleteHaloUserRecord(ctx context.Context, realm *pb.HaloRealm, userID string) error {
	if realm.EncryptUsersAtRest && !h.proposer.IsLeader() && h.haloMutator != nil {
		return h.haloMutator.DeleteUser(ctx, realm.Id, userID)
	}
	return h.propose(pb.EntryType_HALO_USER_DELETE, &pb.HaloUserRecord{RealmId: realm.Id, Id: userID})
}

func (h *Handler) writeHaloTokenRecord(ctx context.Context, realm *pb.HaloRealm, tok *pb.HaloTokenRecord) error {
	toWrite := tok
	if realm.EncryptUsersAtRest {
		if h.haloDEKMgr == nil {
			return halo.ErrDEKUnavailable
		}
		dek, ok := h.haloDEKMgr.GetDEK(realm.Id, realm.DekVersion)
		if !ok {
			return halo.ErrDEKUnavailable
		}
		var err error
		toWrite, err = halo.SealTokenRecord(tok, dek, realm.DekVersion)
		if err != nil {
			return err
		}
	}
	if realm.EncryptUsersAtRest && !h.proposer.IsLeader() && h.haloMutator != nil {
		return h.haloMutator.UpsertToken(ctx, toWrite)
	}
	return h.propose(pb.EntryType_HALO_TOKEN_UPSERT, toWrite)
}

func (h *Handler) deleteHaloTokenRecord(ctx context.Context, realm *pb.HaloRealm, tokHash string) error {
	if realm.EncryptUsersAtRest && !h.proposer.IsLeader() && h.haloMutator != nil {
		return h.haloMutator.DeleteToken(ctx, realm.Id, tokHash)
	}
	return h.propose(pb.EntryType_HALO_TOKEN_DELETE, &pb.HaloTokenRecord{RealmId: realm.Id, TokenHash: tokHash})
}

func (h *Handler) ensureHaloWebhookWriteTarget(w http.ResponseWriter, r *http.Request, realm *pb.HaloRealm) bool {
	if realm.EncryptUsersAtRest && !h.proposer.IsLeader() && h.haloMutator != nil {
		return true
	}
	return h.requireLeader(w, r)
}

func (h *Handler) writeHaloWebhookRecord(ctx context.Context, realm *pb.HaloRealm, wh *pb.HaloWebhook) error {
	if realm.EncryptUsersAtRest && !h.proposer.IsLeader() && h.haloMutator != nil {
		return h.haloMutator.UpsertWebhook(ctx, wh)
	}
	return h.propose(pb.EntryType_HALO_WEBHOOK_UPSERT, wh)
}

func (h *Handler) haloRealmHasRecords(realmID string) bool {
	return len(h.store.ListHaloUserRecords(realmID)) > 0 ||
		len(h.store.ListHaloTokens(realmID)) > 0 ||
		len(h.store.ListHaloWebhooks(realmID)) > 0
}

func (h *Handler) reencryptHaloRealmRecords(ctx context.Context, oldRealm, newRealm *pb.HaloRealm) error {
	if !newRealm.EncryptUsersAtRest {
		return nil
	}
	users := h.store.ListHaloUserRecords(newRealm.Id)
	tokens := h.store.ListHaloTokens(newRealm.Id)
	webhooks := h.store.ListHaloWebhooks(newRealm.Id)
	if len(users) == 0 && len(tokens) == 0 && len(webhooks) == 0 {
		return nil
	}
	if h.haloDEKMgr == nil {
		return halo.ErrDEKUnavailable
	}
	if _, ok := h.haloDEKMgr.GetDEK(newRealm.Id, newRealm.DekVersion); !ok {
		return halo.ErrDEKUnavailable
	}
	for _, u := range users {
		plain, err := halo.OpenUserRecord(u, h.haloDEKMgr.GetDEK)
		if err != nil {
			return fmt.Errorf("open user %s: %w", u.Id, err)
		}
		if err := h.writeHaloUserRecord(ctx, newRealm, plain); err != nil {
			return fmt.Errorf("re-encrypt user %s: %w", u.Id, err)
		}
	}
	for _, tok := range tokens {
		plain, err := halo.OpenTokenRecord(tok, h.haloDEKMgr.GetDEK)
		if err != nil {
			return fmt.Errorf("open token %s: %w", tok.TokenHash, err)
		}
		if err := h.writeHaloTokenRecord(ctx, newRealm, plain); err != nil {
			return fmt.Errorf("re-encrypt token %s: %w", tok.TokenHash, err)
		}
	}
	for _, wh := range webhooks {
		if len(wh.SecretEncrypted) == 0 {
			continue
		}
		plainSecret, err := halo.DecryptWebhookSecret(wh.SecretEncrypted, oldRealm, h.haloDEKMgr, h.haloClusterSecret)
		if err != nil {
			return fmt.Errorf("decrypt webhook %s secret: %w", wh.Id, err)
		}
		reenc, err := halo.EncryptWebhookSecret(plainSecret, newRealm, h.haloDEKMgr, h.haloClusterSecret)
		if err != nil {
			return fmt.Errorf("re-encrypt webhook %s secret: %w", wh.Id, err)
		}
		updatedWH := proto.Clone(wh).(*pb.HaloWebhook)
		updatedWH.SecretEncrypted = reenc
		updatedWH.UpdatedAtUnix = time.Now().Unix()
		if err := h.writeHaloWebhookRecord(ctx, newRealm, updatedWH); err != nil {
			return fmt.Errorf("upsert re-encrypted webhook %s: %w", wh.Id, err)
		}
	}
	return nil
}

func (h *Handler) emitHaloUserWebhook(realmID, event string, user *pb.HaloUserRecord, extra map[string]any) {
	if h.haloWebhooks == nil || user == nil {
		return
	}
	data := map[string]any{
		"user_id":       user.Id,
		"username":      user.Username,
		"email":         user.Email,
		"display_name":  user.DisplayName,
		"disabled":      user.Disabled,
		"roles":         nonNilStrings(user.Roles),
		"groups":        nonNilStrings(user.Groups),
		"session_epoch": user.SessionEpoch,
	}
	for k, v := range extra {
		data[k] = v
	}
	h.haloWebhooks.Emit(realmID, event, data)
}

func stringSlicesEqualUnordered(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ca := slices.Clone(a)
	cb := slices.Clone(b)
	sort.Strings(ca)
	sort.Strings(cb)
	return slices.Equal(ca, cb)
}

func (h *Handler) handleListHaloRealms(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	realms := h.store.ListHaloRealms()
	out := make([]HaloRealmDTO, 0, len(realms))
	for _, realm := range realms {
		if !info.IsAdmin() && !info.CanManage() && !info.CanReadHaloRealm(realm.Id) {
			continue
		}
		out = append(out, h.haloRealmToDTO(realm))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleGetHaloRealm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	writeJSON(w, http.StatusOK, h.haloRealmToDTO(realm))
}

func (h *Handler) handleCreateHaloRealm(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	var req HaloRealmRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	id := strings.ToLower(strings.TrimSpace(req.ID))
	if id == "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		id = "realm_" + hex.EncodeToString(b[:])
	} else if !haloRealmIDRe.MatchString(id) {
		writeError(w, http.StatusBadRequest, "id must match ^[a-z0-9][a-z0-9._-]{0,63}$")
		return
	}
	if _, exists := h.store.GetHaloRealm(id); exists {
		writeError(w, http.StatusConflict, "halo realm already exists")
		return
	}

	provID := strings.TrimSpace(req.EmailProviderID)
	if provID != "" {
		if _, exists := h.store.GetHaloEmailProvider(provID); !exists {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown email_provider_id %q", provID))
			return
		}
	}

	alg := strings.TrimSpace(req.JWTAlgorithm)
	if alg == "" {
		alg = halo.JWTAlgES256
	}
	if alg != halo.JWTAlgES256 && alg != halo.JWTAlgRS256 && alg != halo.JWTAlgEdDSA {
		writeError(w, http.StatusBadRequest, "jwt_algorithm must be 'ES256', 'RS256', or 'EdDSA'")
		return
	}

	jwtHeaderName := strings.TrimSpace(req.JWTHeaderName)
	if err := validateHaloJWTHeaderName(jwtHeaderName); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	authPolicy, err := buildHaloAuthPolicyProto(req.AuthPolicy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	theme, err := buildHaloThemeProto(req.Theme, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cookieKey := make([]byte, haloSigningKeyBytes)
	if _, err := rand.Read(cookieKey); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate cookie signing key")
		return
	}
	signingKey, err := halo.GenerateSigningKey(alg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	sovPolicy, err := sovereigntyPolicyFromDTO(req.Sovereignty)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var sovGroupID string
	if req.SovereigntyGroupID != nil {
		sovGroupID = strings.TrimSpace(*req.SovereigntyGroupID)
	}
	encryptAtRest := false
	if req.EncryptUsersAtRest != nil {
		encryptAtRest = *req.EncryptUsersAtRest
	}
	var dekVersion uint32
	if encryptAtRest {
		dekVersion = 1
	}

	adminRoles, err := normalizeRBACSlugList(req.RealmAdminRoles)
	if err != nil {
		writeError(w, http.StatusBadRequest, "realm_admin_roles: "+err.Error())
		return
	}
	ownerRoles, err := normalizeRBACSlugList(req.RealmOwnerRoles)
	if err != nil {
		writeError(w, http.StatusBadRequest, "realm_owner_roles: "+err.Error())
		return
	}
	roleDefs, err := haloRoleDefsFromDTO(req.RoleDefinitions)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	groupDefs, err := haloGroupDefsFromDTO(req.GroupDefinitions)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var defaultReturnURL string
	if req.DefaultReturnURL != nil {
		var rErr error
		defaultReturnURL, rErr = halo.ValidateDefaultReturnURL(*req.DefaultReturnURL)
		if rErr != nil {
			writeError(w, http.StatusBadRequest, rErr.Error())
			return
		}
	}

	now := time.Now().Unix()
	realm := &pb.HaloRealm{
		Id:                 id,
		DisplayName:        strings.TrimSpace(req.DisplayName),
		RpId:               strings.TrimSpace(req.RPID),
		RpName:             strings.TrimSpace(req.RPName),
		CookieDomain:       strings.TrimSpace(req.CookieDomain),
		CookieName:         strings.TrimSpace(req.CookieName),
		CookieSigningKey:   cookieKey,
		SessionTtlDays:     req.SessionTTLDays,
		JwtAlgorithm:       alg,
		JwtTtlSeconds:      req.JWTTTLSeconds,
		JwtHeaderName:      jwtHeaderName,
		JwtIssuer:          strings.TrimSpace(req.JWTIssuer),
		JwtAudience:        strings.TrimSpace(req.JWTAudience),
		DefaultReturnUrl:   defaultReturnURL,
		SigningKeys:        []*pb.HaloSigningKey{signingKey},
		EmailProviderId:    provID,
		AuthPolicy:         authPolicy,
		Theme:              theme,
		SovereigntyGroupId: sovGroupID,
		Sovereignty:        sovPolicy,
		EncryptUsersAtRest: encryptAtRest,
		DekVersion:         dekVersion,
		RealmAdminRoles:    adminRoles,
		RealmOwnerRoles:    ownerRoles,
		RoleDefinitions:    roleDefs,
		GroupDefinitions:   groupDefs,
		CreatedAtUnix:      now,
		UpdatedAtUnix:      now,
	}
	if realm.DisplayName == "" {
		realm.DisplayName = id
	}
	if err := h.validateHaloRealmSovereignty(realm); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_HALO_REALM_UPSERT, realm); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if realm.EncryptUsersAtRest && h.haloDEKMgr != nil {
		if err := h.haloDEKMgr.GenerateAndDistribute(r.Context(), realm, realm.DekVersion); err != nil {
			_ = h.propose(pb.EntryType_HALO_REALM_DELETE, &pb.HaloRealm{Id: id})
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusCreated, h.haloRealmToDTO(realm))
}

func (h *Handler) handleUpdateHaloRealm(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	existing, ok := h.store.GetHaloRealm(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}

	var req HaloRealmRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	provID := strings.TrimSpace(req.EmailProviderID)
	if provID != "" {
		if _, exists := h.store.GetHaloEmailProvider(provID); !exists {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown email_provider_id %q", provID))
			return
		}
	}

	alg := strings.TrimSpace(req.JWTAlgorithm)
	if alg == "" {
		alg = existing.JwtAlgorithm
	}
	if alg == "" {
		alg = halo.JWTAlgES256
	}
	if alg != halo.JWTAlgES256 && alg != halo.JWTAlgRS256 && alg != halo.JWTAlgEdDSA {
		writeError(w, http.StatusBadRequest, "jwt_algorithm must be 'ES256', 'RS256', or 'EdDSA'")
		return
	}

	jwtHeaderName := strings.TrimSpace(req.JWTHeaderName)
	if err := validateHaloJWTHeaderName(jwtHeaderName); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	authPolicy, err := buildHaloAuthPolicyProto(req.AuthPolicy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var existingAssets map[string]*pb.ShieldAsset
	if existing.Theme != nil {
		existingAssets = existing.Theme.Assets
	}
	theme, err := buildHaloThemeProto(req.Theme, existingAssets)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated := proto.Clone(existing).(*pb.HaloRealm)
	if dn := strings.TrimSpace(req.DisplayName); dn != "" {
		updated.DisplayName = dn
	}
	updated.RpId = strings.TrimSpace(req.RPID)
	updated.RpName = strings.TrimSpace(req.RPName)
	updated.CookieDomain = strings.TrimSpace(req.CookieDomain)
	updated.CookieName = strings.TrimSpace(req.CookieName)
	updated.SessionTtlDays = req.SessionTTLDays
	updated.JwtAlgorithm = alg
	updated.JwtTtlSeconds = req.JWTTTLSeconds
	updated.JwtHeaderName = jwtHeaderName
	updated.JwtIssuer = strings.TrimSpace(req.JWTIssuer)
	updated.JwtAudience = strings.TrimSpace(req.JWTAudience)
	if req.DefaultReturnURL != nil {
		defaultReturnURL, rErr := halo.ValidateDefaultReturnURL(*req.DefaultReturnURL)
		if rErr != nil {
			writeError(w, http.StatusBadRequest, rErr.Error())
			return
		}
		updated.DefaultReturnUrl = defaultReturnURL
	}
	updated.EmailProviderId = provID
	if req.AuthPolicy != nil {
		updated.AuthPolicy = authPolicy
	}
	if req.Theme != nil {
		updated.Theme = theme
	}
	if req.SovereigntyGroupID != nil {
		updated.SovereigntyGroupId = strings.TrimSpace(*req.SovereigntyGroupID)
	}
	if req.Sovereignty != nil {
		sovPolicy, err := sovereigntyPolicyFromDTO(req.Sovereignty)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.Sovereignty = sovPolicy
	}
	if req.EncryptUsersAtRest != nil {
		if existing.EncryptUsersAtRest && !*req.EncryptUsersAtRest {
			writeError(w, http.StatusBadRequest, "cannot disable encrypt_users_at_rest once enabled")
			return
		}
		updated.EncryptUsersAtRest = *req.EncryptUsersAtRest
	}
	if req.RealmAdminRoles != nil {
		adminRoles, err := normalizeRBACSlugList(req.RealmAdminRoles)
		if err != nil {
			writeError(w, http.StatusBadRequest, "realm_admin_roles: "+err.Error())
			return
		}
		updated.RealmAdminRoles = adminRoles
	}
	if req.RealmOwnerRoles != nil {
		ownerRoles, err := normalizeRBACSlugList(req.RealmOwnerRoles)
		if err != nil {
			writeError(w, http.StatusBadRequest, "realm_owner_roles: "+err.Error())
			return
		}
		updated.RealmOwnerRoles = ownerRoles
	}
	defsChanged := false
	if req.RoleDefinitions != nil {
		roleDefs, err := haloRoleDefsFromDTO(req.RoleDefinitions)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.RoleDefinitions = roleDefs
		defsChanged = true
	}
	if req.GroupDefinitions != nil {
		groupDefs, err := haloGroupDefsFromDTO(req.GroupDefinitions)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.GroupDefinitions = groupDefs
		defsChanged = true
	}
	if err := h.validateHaloRealmSovereignty(updated); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sovChanged := updated.SovereigntyGroupId != existing.SovereigntyGroupId || !sovereigntyPoliciesEqual(updated.Sovereignty, existing.Sovereignty)
	enablingEnc := !existing.EncryptUsersAtRest && updated.EncryptUsersAtRest
	if enablingEnc && h.haloRealmHasRecords(updated.Id) {
		if !h.checkHaloRealmCompliant(w, updated) {
			return
		}
	}
	if enablingEnc && updated.DekVersion == 0 {
		updated.DekVersion = 1
	}
	updated.UpdatedAtUnix = time.Now().Unix()

	if err := h.propose(pb.EntryType_HALO_REALM_UPSERT, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if enablingEnc && h.haloDEKMgr != nil {
		if err := h.haloDEKMgr.GenerateAndDistribute(r.Context(), updated, updated.DekVersion); err != nil {
			_ = h.propose(pb.EntryType_HALO_REALM_UPSERT, existing)
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := h.reencryptHaloRealmRecords(r.Context(), existing, updated); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else if updated.EncryptUsersAtRest && sovChanged && h.haloDEKMgr != nil {
		if err := h.haloDEKMgr.DistributeToCompliantPeers(r.Context(), updated); err != nil {
			h.logger.Warn("halo dek distribution after sovereignty change failed", "realm", updated.Id, "error", err)
		}
		h.haloDEKMgr.PurgeFromExcludedPeers(r.Context(), updated)
		if h.nodeID != "" {
			if compliant, _ := h.store.IsNodeIDCompliantForHaloRealm(updated, h.nodeID); !compliant {
				h.haloDEKMgr.PurgeRealm(updated.Id)
			}
		}
	}
	if defsChanged {
		h.fanoutEffectiveRolesChanged(existing, updated)
	}
	writeJSON(w, http.StatusOK, h.haloRealmToDTO(updated))
}

func (h *Handler) handleDeleteHaloRealm(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, ok := h.store.GetHaloRealm(id); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if bound := h.boundDomainsForRealm(id); len(bound) > 0 && r.URL.Query().Get("force") != "1" {
		writeError(w, http.StatusConflict, fmt.Sprintf("realm %q is still bound to domains: %s", id, strings.Join(bound, ", ")))
		return
	}
	if err := h.propose(pb.EntryType_HALO_REALM_DELETE, &pb.HaloRealm{Id: id}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if h.haloDEKMgr != nil {
		h.haloDEKMgr.DeleteRealmEverywhere(r.Context(), id)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
}

func (h *Handler) handleRotateHaloRealmDEK(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !realm.EncryptUsersAtRest {
		writeError(w, http.StatusBadRequest, "encrypt_users_at_rest is not enabled for this realm")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	useMutator := !h.proposer.IsLeader() && h.haloMutator != nil
	if !useMutator && !h.requireLeader(w, r) {
		return
	}
	nextVer := realm.DekVersion + 1
	if nextVer < 1 {
		nextVer = 1
	}
	updated := proto.Clone(realm).(*pb.HaloRealm)
	updated.DekVersion = nextVer
	updated.UpdatedAtUnix = time.Now().Unix()

	if h.haloDEKMgr != nil {
		if err := h.haloDEKMgr.GenerateAndDistribute(r.Context(), updated, nextVer); err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
	}
	if useMutator {
		if err := h.haloMutator.ApplyRealm(r.Context(), updated); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		if err := h.propose(pb.EntryType_HALO_REALM_UPSERT, updated); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := h.reencryptHaloRealmRecords(r.Context(), realm, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, h.haloRealmToDTO(updated))
}

func (h *Handler) handleRotateHaloRealmKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}

	var req HaloKeyRotateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	_ = json.NewDecoder(r.Body).Decode(&req)

	graceHours := req.GraceHours
	if graceHours <= 0 {
		graceHours = 48
	}
	if graceHours > 24*30 {
		writeError(w, http.StatusBadRequest, "grace_hours cannot exceed 720")
		return
	}

	rotated, newKey, err := halo.RotateSigningKey(realm, req.Algorithm, time.Duration(graceHours)*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_HALO_REALM_UPSERT, rotated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	dto := h.haloRealmToDTO(rotated)
	writeJSON(w, http.StatusOK, map[string]any{
		"kid":          newKey.Kid,
		"algorithm":    newKey.Algorithm,
		"signing_keys": dto.SigningKeys,
	})
}

func (h *Handler) handleGetHaloRealmJWKS(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	halo.ServeJWKS(w, r, realm, time.Now())
}

func (h *Handler) handlePreviewHaloTemplates(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}

	var req HaloTemplatePreviewRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	theme := realm.Theme
	if req.Theme != nil {
		var existingAssets map[string]*pb.ShieldAsset
		if realm.Theme != nil {
			existingAssets = realm.Theme.Assets
		}
		var err error
		theme, err = buildHaloThemeProto(req.Theme, existingAssets)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	renderer := halo.NewRenderer()
	brand := realm.DisplayName
	if theme != nil && theme.BrandName != "" {
		brand = theme.BrandName
	}
	if brand == "" {
		brand = "Example"
	}

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	tmplName := strings.ToLower(strings.TrimSpace(req.Template))
	if kind == "" {
		kind = "page"
	}
	if tmplName == "" {
		if kind == "email" {
			tmplName = "verify"
		} else {
			tmplName = "login"
		}
	}

	switch kind {
	case "page":
		htmlOut, err := renderer.RenderPage(tmplName, theme, halo.PageData{
			BrandName: brand,
			Domain:    "app.example.com",
			CSPNonce:  "previewnonce",
			CSRFToken: "previewcsrf",
			ActionURL: "/.edge/" + tmplName,
			Username:  "alice",
			Email:     "alice@example.com",
			Links: halo.PageLinks{
				LoginURL:    "/.edge/login",
				RegisterURL: "/.edge/register",
				ForgotURL:   "/.edge/forgot",
				MagicURL:    "/.edge/magic",
				LogoutURL:   "/.edge/logout",
				AccountURL:  "/.edge/account",
			},
			AllowedMethods: halo.PageAllowedMethods{Password: true, Passkey: true, MagicLink: true, TOTP: true},
		})
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"html": string(htmlOut)})
	case "email":
		subject, htmlOut, textOut, err := renderer.RenderEmail(tmplName, theme, halo.EmailData{
			BrandName:  brand,
			Domain:     "app.example.com",
			ActionURL:  "https://app.example.com/.edge/verify?token=preview",
			Username:   "alice",
			Email:      "alice@example.com",
			ExpiresIn:  "30 minutes",
			IPAddress:  "198.51.100.10",
			UserAgent:  "ExampleBrowser/1.0",
			OccurredAt: time.Now().UTC().Format(time.RFC3339),
		})
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"subject": subject,
			"html":    htmlOut,
			"text":    textOut,
		})
	default:
		writeError(w, http.StatusBadRequest, "kind must be 'page' or 'email'")
	}
}

func haloUserRecordToDTO(realm *pb.HaloRealm, u *pb.HaloUserRecord) HaloUserRecordDTO {
	effRoles, effGroups := halo.ResolveEffectiveRolesAndGroups(realm, u.Roles, u.Groups)
	dto := HaloUserRecordDTO{
		ID:                  u.Id,
		RealmID:             u.RealmId,
		Username:            u.Username,
		Email:               u.Email,
		EmailVerified:       u.EmailVerified,
		PendingEmail:        u.PendingEmail,
		DisplayName:         u.DisplayName,
		GivenName:           u.GivenName,
		FamilyName:          u.FamilyName,
		PhoneNumber:         u.PhoneNumber,
		Locale:              u.Locale,
		Timezone:            u.Timezone,
		CustomFields:        cloneStringMap(u.CustomFields),
		HasPassword:         len(u.PasswordHash) > 0,
		PasswordDisabled:    u.PasswordDisabled,
		EnabledLoginMethods: nonNilStrings(u.EnabledLoginMethods),
		Disabled:            u.Disabled,
		Roles:               nonNilStrings(u.Roles),
		Groups:              nonNilStrings(u.Groups),
		EffectiveRoles:      nonNilStrings(effRoles),
		EffectiveGroups:     nonNilStrings(effGroups),
		RealmRole:           u.RealmRole,
		SessionEpoch:        u.SessionEpoch,
		TOTPEnabled:         u.Totp != nil && u.Totp.Enabled,
		PasskeyCount:        len(u.Passkeys),
		CreatedAtUnix:       u.CreatedAtUnix,
		UpdatedAtUnix:       u.UpdatedAtUnix,
		LastLoginAtUnix:     u.LastLoginAtUnix,
	}
	if u.Address != nil {
		dto.Address = &HaloAddressDTO{
			Formatted:     u.Address.Formatted,
			StreetAddress: u.Address.StreetAddress,
			Locality:      u.Address.Locality,
			Region:        u.Address.Region,
			PostalCode:    u.Address.PostalCode,
			Country:       u.Address.Country,
		}
	}
	for _, pk := range u.Passkeys {
		if pk == nil {
			continue
		}
		dto.Passkeys = append(dto.Passkeys, HaloPasskeySummaryDTO{
			ID:             pk.Id,
			Name:           pk.Name,
			SignCount:      pk.SignCount,
			BackupEligible: pk.BackupEligible,
			BackupState:    pk.BackupState,
			Transports:     nonNilStrings(pk.Transports),
			CreatedAtUnix:  pk.CreatedAtUnix,
			LastUsedAtUnix: pk.LastUsedAtUnix,
		})
	}
	return dto
}

func (h *Handler) handleListHaloRealmUsers(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	users := h.listDecryptedHaloUsers(realm)
	out := make([]HaloUserRecordDTO, 0, len(users))
	for _, u := range users {
		out = append(out, haloUserRecordToDTO(realm, u))
	}
	writeJSON(w, http.StatusOK, out)
}

func haloAdminEffectiveMinPasswordLen(realm *pb.HaloRealm) int {
	var minLen int
	if realm != nil && realm.AuthPolicy != nil && realm.AuthPolicy.PasswordPolicy != nil {
		minLen = int(realm.AuthPolicy.PasswordPolicy.MinLength)
	}
	return pwstrength.EffectiveMinLength(minLen)
}

func validateHaloAdminPassword(realm *pb.HaloRealm, password string) error {
	minLen := haloAdminEffectiveMinPasswordLen(realm)
	if utf8.RuneCountInString(password) < minLen {
		return fmt.Errorf("password must be at least %d characters", minLen)
	}
	if len(password) > pwstrength.MaxBcryptBytes {
		return fmt.Errorf("password cannot exceed %d bytes", pwstrength.MaxBcryptBytes)
	}
	return nil
}

func (h *Handler) handleCreateHaloRealmUser(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWriteTarget(w, r, realm) {
		return
	}

	var req HaloRealmUserCreateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if req.Invite {
		h.handleCreateHaloInvite(w, r, realm, &req)
		return
	}

	uname := strings.TrimSpace(req.Username)
	emailAddr := strings.TrimSpace(req.Email)
	if uname == "" && emailAddr == "" {
		writeError(w, http.StatusBadRequest, "username or email is required")
		return
	}
	if uname != "" {
		if _, dup := h.findDecryptedHaloUserByUsername(realm, uname); dup {
			writeError(w, http.StatusConflict, "username already exists in realm")
			return
		}
	}
	if emailAddr != "" {
		if _, err := mail.ParseAddress(emailAddr); err != nil {
			writeError(w, http.StatusBadRequest, "invalid email address")
			return
		}
		if _, dup := h.findDecryptedHaloUserByEmail(realm, emailAddr); dup {
			writeError(w, http.StatusConflict, "email already exists in realm")
			return
		}
	}

	var pwHash []byte
	if req.Password != "" {
		if err := validateHaloAdminPassword(realm, req.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var err error
		pwHash, err = bcrypt.GenerateFromPassword([]byte(req.Password), haloBcryptCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to hash password")
			return
		}
	}

	realmRole, err := halo.ValidateRealmRole(req.RealmRole)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	userRoles := trimStrings(req.Roles)
	userGroups := trimStrings(req.Groups)

	now := time.Now().Unix()
	user := &pb.HaloUserRecord{
		Id:                  ulid.Make().String(),
		RealmId:             realmID,
		Username:            uname,
		Email:               emailAddr,
		EmailVerified:       req.EmailVerified,
		DisplayName:         strings.TrimSpace(req.DisplayName),
		GivenName:           strings.TrimSpace(req.GivenName),
		FamilyName:          strings.TrimSpace(req.FamilyName),
		PhoneNumber:         strings.TrimSpace(req.PhoneNumber),
		Locale:              strings.TrimSpace(req.Locale),
		Timezone:            strings.TrimSpace(req.Timezone),
		CustomFields:        cloneStringMap(req.CustomFields),
		PasswordHash:        pwHash,
		PasswordDisabled:    req.PasswordDisabled,
		EnabledLoginMethods: trimStrings(req.EnabledLoginMethods),
		Disabled:            req.Disabled,
		Roles:               userRoles,
		Groups:              userGroups,
		RealmRole:           realmRole,
		SessionEpoch:        1,
		CreatedAtUnix:       now,
		UpdatedAtUnix:       now,
	}
	if req.Address != nil {
		user.Address = &pb.HaloAddress{
			Formatted:     req.Address.Formatted,
			StreetAddress: req.Address.StreetAddress,
			Locality:      req.Address.Locality,
			Region:        req.Address.Region,
			PostalCode:    req.Address.PostalCode,
			Country:       req.Address.Country,
		}
	}

	if changed, updatedRealm, err := halo.EnsureAdHocDefinitions(realm, user.Roles, user.Groups); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	} else if changed {
		updatedRealm.UpdatedAtUnix = now
		if err := h.writeHaloRealm(r.Context(), updatedRealm); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		realm = updatedRealm
	}
	if err := h.writeHaloUserRecord(r.Context(), realm, user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.emitHaloUserWebhook(realmID, halo.WebhookEventUserCreated, user, nil)
	writeJSON(w, http.StatusCreated, haloUserRecordToDTO(realm, user))
}

func (h *Handler) handleCreateHaloInvite(w http.ResponseWriter, r *http.Request, realm *pb.HaloRealm, req *HaloRealmUserCreateRequest) {
	emailAddr := strings.TrimSpace(req.Email)
	username := strings.TrimSpace(req.Username)
	if emailAddr == "" && username == "" {
		writeError(w, http.StatusBadRequest, "email or username is required for invite")
		return
	}
	if emailAddr != "" {
		if _, err := mail.ParseAddress(emailAddr); err != nil {
			writeError(w, http.StatusBadRequest, "invalid email address")
			return
		}
		if _, dup := h.findDecryptedHaloUserByEmail(realm, emailAddr); dup {
			writeError(w, http.StatusConflict, "user with this email already exists in realm")
			return
		}
	}
	if username != "" {
		if _, dup := h.findDecryptedHaloUserByUsername(realm, username); dup {
			writeError(w, http.StatusConflict, "username already exists in realm")
			return
		}
	}
	baseURL, err := h.validateHaloActionBaseURL(req.InviteBaseURL, realm)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	realmRole, err := halo.ValidateRealmRole(req.RealmRole)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate invite token")
		return
	}
	plainToken := base64.RawURLEncoding.EncodeToString(rawTok[:])
	sum := sha256.Sum256([]byte(plainToken))
	tokHash := hex.EncodeToString(sum[:])

	ttlHours := req.InviteTTLHours
	if ttlHours <= 0 && realm.AuthPolicy != nil && realm.AuthPolicy.InviteTokenTtlHours > 0 {
		ttlHours = int(realm.AuthPolicy.InviteTokenTtlHours)
	}
	if ttlHours <= 0 {
		ttlHours = 72
	}
	now := time.Now()
	exp := now.Add(time.Duration(ttlHours) * time.Hour)

	info, _ := GetAuthInfoFromRequest(r)
	roles := trimStrings(req.Roles)
	groups := trimStrings(req.Groups)
	if changed, updatedRealm, err := halo.EnsureAdHocDefinitions(realm, roles, groups); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	} else if changed {
		updatedRealm.UpdatedAtUnix = now.Unix()
		if err := h.writeHaloRealm(r.Context(), updatedRealm); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		realm = updatedRealm
	}

	tok := &pb.HaloTokenRecord{
		RealmId:       realm.Id,
		TokenHash:     tokHash,
		Purpose:       "invite",
		Email:         emailAddr,
		Username:      username,
		DisplayName:   strings.TrimSpace(req.DisplayName),
		RealmRole:     realmRole,
		CreatedBy:     info.Username,
		LockUsername:  req.LockUsername,
		Roles:         roles,
		Groups:        groups,
		ExpiresAtUnix: exp.Unix(),
		CreatedAtUnix: now.Unix(),
	}
	if err := h.writeHaloTokenRecord(r.Context(), realm, tok); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	inviteURL := baseURL + halo.EndpointRegister + "?invite=" + plainToken

	resp := map[string]any{
		"invited":         true,
		"realm_id":        realm.Id,
		"email":           emailAddr,
		"username":        username,
		"lock_username":   req.LockUsername,
		"display_name":    tok.DisplayName,
		"realm_role":      realmRole,
		"roles":           nonNilStrings(roles),
		"groups":          nonNilStrings(groups),
		"created_by":      info.Username,
		"token_hash":      tokHash,
		"expires_at_unix": exp.Unix(),
		"invite_url":      inviteURL,
		"email_sent":      false,
	}

	shouldSendEmail := emailAddr != "" && (req.SendEmail == nil || *req.SendEmail)
	if shouldSendEmail && realm.EmailProviderId != "" {
		if prov, ok := h.store.GetHaloEmailProvider(realm.EmailProviderId); ok {
			sender, err := haloemail.NewSender(haloEmailProviderToConfig(prov), h.haloEmailSenderOpts...)
			if err == nil {
				subject, htmlBody, textBody, rErr := halo.NewRenderer().RenderEmail("invite", realm.Theme, halo.EmailData{
					BrandName: realm.DisplayName,
					Domain:    strings.TrimPrefix(strings.TrimPrefix(baseURL, "https://"), "http://"),
					ActionURL: inviteURL,
					Email:     emailAddr,
					ExpiresIn: fmt.Sprintf("%d hours", ttlHours),
				})
				if rErr == nil {
					if sendRes, sErr := sender.Send(r.Context(), haloemail.Message{
						To:       emailAddr,
						Subject:  subject,
						HTMLBody: htmlBody,
						TextBody: textBody,
					}); sErr == nil {
						resp["email_sent"] = true
						resp["provider_message_id"] = sendRes.ProviderMessageID
					} else {
						resp["email_error"] = sErr.Error()
					}
				}
			}
		}
	}

	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handler) handleUpdateHaloRealmUser(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	userID := r.PathValue("userId")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWriteTarget(w, r, realm) {
		return
	}
	existing, ok := h.getDecryptedHaloUser(realm, userID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo user not found")
		return
	}

	var req HaloRealmUserUpdateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	updated := proto.Clone(existing).(*pb.HaloUserRecord)
	if req.Username != nil {
		uname := strings.TrimSpace(*req.Username)
		if uname != "" && !strings.EqualFold(uname, existing.Username) {
			if dup, exists := h.findDecryptedHaloUserByUsername(realm, uname); exists && dup.Id != userID {
				writeError(w, http.StatusConflict, "username already exists in realm")
				return
			}
		}
		updated.Username = uname
	}
	if req.Email != nil {
		em := strings.TrimSpace(*req.Email)
		if em != "" {
			if _, err := mail.ParseAddress(em); err != nil {
				writeError(w, http.StatusBadRequest, "invalid email address")
				return
			}
			if dup, exists := h.findDecryptedHaloUserByEmail(realm, em); exists && dup.Id != userID {
				writeError(w, http.StatusConflict, "email already exists in realm")
				return
			}
		}
		updated.Email = em
	}
	if req.EmailVerified != nil {
		updated.EmailVerified = *req.EmailVerified
	}
	passwordChanged := false
	if req.Password != nil && *req.Password != "" {
		if err := validateHaloAdminPassword(realm, *req.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*req.Password), haloBcryptCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to hash password")
			return
		}
		updated.PasswordHash = hash
		updated.SessionEpoch++
		passwordChanged = true
	}
	if req.PasswordDisabled != nil {
		updated.PasswordDisabled = *req.PasswordDisabled
	}
	if req.DisplayName != nil {
		updated.DisplayName = strings.TrimSpace(*req.DisplayName)
	}
	if req.GivenName != nil {
		updated.GivenName = strings.TrimSpace(*req.GivenName)
	}
	if req.FamilyName != nil {
		updated.FamilyName = strings.TrimSpace(*req.FamilyName)
	}
	if req.PhoneNumber != nil {
		updated.PhoneNumber = strings.TrimSpace(*req.PhoneNumber)
	}
	if req.Address != nil {
		updated.Address = &pb.HaloAddress{
			Formatted:     req.Address.Formatted,
			StreetAddress: req.Address.StreetAddress,
			Locality:      req.Address.Locality,
			Region:        req.Address.Region,
			PostalCode:    req.Address.PostalCode,
			Country:       req.Address.Country,
		}
	}
	if req.Locale != nil {
		updated.Locale = strings.TrimSpace(*req.Locale)
	}
	if req.Timezone != nil {
		updated.Timezone = strings.TrimSpace(*req.Timezone)
	}
	if req.CustomFields != nil {
		updated.CustomFields = cloneStringMap(req.CustomFields)
	}
	if req.EnabledLoginMethods != nil {
		updated.EnabledLoginMethods = trimStrings(req.EnabledLoginMethods)
	}
	if req.Disabled != nil {
		updated.Disabled = *req.Disabled
		if updated.Disabled {
			updated.SessionEpoch++
		}
	}
	if req.Roles != nil {
		updated.Roles = trimStrings(req.Roles)
	}
	if req.Groups != nil {
		updated.Groups = trimStrings(req.Groups)
	}
	if req.RealmRole != nil {
		rr, err := halo.ValidateRealmRole(*req.RealmRole)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.RealmRole = rr
	}
	updated.UpdatedAtUnix = time.Now().Unix()

	origRealm := realm
	if changed, updatedRealm, err := halo.EnsureAdHocDefinitions(realm, updated.Roles, updated.Groups); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	} else if changed {
		updatedRealm.UpdatedAtUnix = updated.UpdatedAtUnix
		if err := h.writeHaloRealm(r.Context(), updatedRealm); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		realm = updatedRealm
	}
	if err := h.writeHaloUserRecord(r.Context(), realm, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.emitHaloUserWebhook(realmID, halo.WebhookEventUserUpdated, updated, nil)
	if !existing.Disabled && updated.Disabled {
		h.emitHaloUserWebhook(realmID, halo.WebhookEventUserDisabled, updated, nil)
	}
	oldEffRoles, oldEffGroups := halo.ResolveEffectiveRolesAndGroups(origRealm, existing.Roles, existing.Groups)
	newEffRoles, newEffGroups := halo.ResolveEffectiveRolesAndGroups(realm, updated.Roles, updated.Groups)
	if !stringSlicesEqualUnordered(existing.Roles, updated.Roles) ||
		!stringSlicesEqualUnordered(existing.Groups, updated.Groups) ||
		!stringSlicesEqualUnordered(oldEffRoles, newEffRoles) ||
		!stringSlicesEqualUnordered(oldEffGroups, newEffGroups) {
		h.emitHaloUserWebhook(realmID, halo.WebhookEventUserRolesChanged, updated, map[string]any{
			"previous_roles":   nonNilStrings(existing.Roles),
			"previous_groups":  nonNilStrings(existing.Groups),
			"effective_roles":  nonNilStrings(newEffRoles),
			"effective_groups": nonNilStrings(newEffGroups),
		})
	}
	if passwordChanged {
		h.emitHaloUserWebhook(realmID, halo.WebhookEventUserSessionRevoked, updated, map[string]any{
			"reason": "password_changed",
		})
	}
	writeJSON(w, http.StatusOK, haloUserRecordToDTO(realm, updated))
}

func (h *Handler) handleDeleteHaloRealmUser(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	userID := r.PathValue("userId")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWriteTarget(w, r, realm) {
		return
	}
	existing, ok := h.getDecryptedHaloUser(realm, userID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo user not found")
		return
	}
	if err := h.deleteHaloUserRecord(r.Context(), realm, userID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.emitHaloUserWebhook(realmID, halo.WebhookEventUserDeleted, existing, nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": userID})
}

func (h *Handler) handleRevokeHaloRealmUserSessions(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	userID := r.PathValue("userId")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWriteTarget(w, r, realm) {
		return
	}
	existing, ok := h.getDecryptedHaloUser(realm, userID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo user not found")
		return
	}
	updated := proto.Clone(existing).(*pb.HaloUserRecord)
	updated.SessionEpoch++
	updated.UpdatedAtUnix = time.Now().Unix()
	if err := h.writeHaloUserRecord(r.Context(), realm, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.emitHaloUserWebhook(realmID, halo.WebhookEventUserSessionRevoked, updated, map[string]any{
		"session_epoch": updated.SessionEpoch,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "revoked",
		"session_epoch": updated.SessionEpoch,
	})
}

func (h *Handler) handleResetHaloRealmUserMFA(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	userID := r.PathValue("userId")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWriteTarget(w, r, realm) {
		return
	}
	existing, ok := h.getDecryptedHaloUser(realm, userID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo user not found")
		return
	}
	updated := proto.Clone(existing).(*pb.HaloUserRecord)
	updated.Totp = nil
	if r.URL.Query().Get("passkeys") == "1" {
		updated.Passkeys = nil
	}
	updated.SessionEpoch++
	updated.UpdatedAtUnix = time.Now().Unix()
	if err := h.writeHaloUserRecord(r.Context(), realm, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "mfa_reset",
		"session_epoch": updated.SessionEpoch,
	})
}

func (h *Handler) handleListHaloRealmTokens(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	tokens := h.listDecryptedHaloTokens(realm)
	out := make([]HaloTokenRecordDTO, 0, len(tokens))
	for _, tok := range tokens {
		out = append(out, HaloTokenRecordDTO{
			RealmID:       tok.RealmId,
			TokenHash:     tok.TokenHash,
			Purpose:       tok.Purpose,
			UserID:        tok.UserId,
			Email:         tok.Email,
			Roles:         nonNilStrings(tok.Roles),
			Groups:        nonNilStrings(tok.Groups),
			ExpiresAtUnix: tok.ExpiresAtUnix,
			CreatedAtUnix: tok.CreatedAtUnix,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleDeleteHaloRealmToken(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	tokHash := r.PathValue("tokenHash")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWriteTarget(w, r, realm) {
		return
	}
	if _, ok := h.getDecryptedHaloToken(realm, tokHash); !ok {
		writeError(w, http.StatusNotFound, "halo token not found")
		return
	}
	if err := h.deleteHaloTokenRecord(r.Context(), realm, tokHash); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "token_hash": tokHash})
}

func haloEmailProviderToDTO(p *pb.HaloEmailProvider) HaloEmailProviderDTO {
	return HaloEmailProviderDTO{
		ID:                 p.Id,
		Name:               p.Name,
		ProviderType:       p.ProviderType,
		FromAddress:        p.FromAddress,
		FromName:           p.FromName,
		ReplyTo:            p.ReplyTo,
		HasAPIKey:          p.ApiKey != "",
		AWSAccessKeyID:     p.AwsAccessKeyId,
		HasAWSSecret:       p.AwsSecretAccessKey != "",
		AWSRegion:          p.AwsRegion,
		MailgunDomain:      p.MailgunDomain,
		MailgunBaseURL:     p.MailgunBaseUrl,
		CustomURL:          p.CustomUrl,
		CustomHeaders:      cloneStringMap(p.CustomHeaders),
		CustomBodyTemplate: p.CustomBodyTemplate,
		CreatedAtUnix:      p.CreatedAtUnix,
		UpdatedAtUnix:      p.UpdatedAtUnix,
	}
}

func haloEmailProviderToConfig(p *pb.HaloEmailProvider) haloemail.ProviderConfig {
	return haloemail.ProviderConfig{
		ID:                 p.Id,
		Name:               p.Name,
		Type:               p.ProviderType,
		FromAddress:        p.FromAddress,
		FromName:           p.FromName,
		ReplyTo:            p.ReplyTo,
		APIKey:             p.ApiKey,
		AWSAccessKeyID:     p.AwsAccessKeyId,
		AWSSecretAccessKey: p.AwsSecretAccessKey,
		AWSRegion:          p.AwsRegion,
		MailgunDomain:      p.MailgunDomain,
		MailgunBaseURL:     p.MailgunBaseUrl,
		CustomURL:          p.CustomUrl,
		CustomHeaders:      cloneStringMap(p.CustomHeaders),
		CustomBodyTemplate: p.CustomBodyTemplate,
	}
}

func (h *Handler) handleListHaloEmailProviders(w http.ResponseWriter, _ *http.Request) {
	provs := h.store.ListHaloEmailProviders()
	out := make([]HaloEmailProviderDTO, 0, len(provs))
	for _, p := range provs {
		out = append(out, haloEmailProviderToDTO(p))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleGetHaloEmailProvider(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := h.store.GetHaloEmailProvider(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo email provider not found")
		return
	}
	writeJSON(w, http.StatusOK, haloEmailProviderToDTO(p))
}

func (h *Handler) handleCreateHaloEmailProvider(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	var req HaloEmailProviderRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	id := strings.ToLower(strings.TrimSpace(req.ID))
	if id == "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		id = "mail_" + hex.EncodeToString(b[:])
	} else if !haloProvIDRe.MatchString(id) {
		writeError(w, http.StatusBadRequest, "id must match ^[a-z0-9][a-z0-9._-]{0,63}$")
		return
	}
	if _, exists := h.store.GetHaloEmailProvider(id); exists {
		writeError(w, http.StatusConflict, "halo email provider already exists")
		return
	}

	now := time.Now().Unix()
	prov := &pb.HaloEmailProvider{
		Id:                 id,
		Name:               strings.TrimSpace(req.Name),
		ProviderType:       strings.ToLower(strings.TrimSpace(req.ProviderType)),
		FromAddress:        strings.TrimSpace(req.FromAddress),
		FromName:           strings.TrimSpace(req.FromName),
		ReplyTo:            strings.TrimSpace(req.ReplyTo),
		ApiKey:             req.APIKey,
		AwsAccessKeyId:     strings.TrimSpace(req.AWSAccessKeyID),
		AwsSecretAccessKey: req.AWSSecretAccessKey,
		AwsRegion:          strings.ToLower(strings.TrimSpace(req.AWSRegion)),
		MailgunDomain:      strings.TrimSpace(req.MailgunDomain),
		MailgunBaseUrl:     strings.TrimSpace(req.MailgunBaseURL),
		CustomUrl:          strings.TrimSpace(req.CustomURL),
		CustomHeaders:      cloneStringMap(req.CustomHeaders),
		CustomBodyTemplate: req.CustomBodyTemplate,
		CreatedAtUnix:      now,
		UpdatedAtUnix:      now,
	}
	if prov.Name == "" {
		prov.Name = id
	}
	if err := haloemail.ValidateProviderConfig(haloEmailProviderToConfig(prov)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.propose(pb.EntryType_HALO_EMAIL_PROVIDER_UPSERT, prov); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, haloEmailProviderToDTO(prov))
}

func (h *Handler) handleUpdateHaloEmailProvider(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	existing, ok := h.store.GetHaloEmailProvider(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo email provider not found")
		return
	}

	var req HaloEmailProviderRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	// Blank secrets on update preserve existing stored secrets.
	apiKey := req.APIKey
	if apiKey == "" {
		apiKey = existing.ApiKey
	}
	awsSecret := req.AWSSecretAccessKey
	if awsSecret == "" {
		awsSecret = existing.AwsSecretAccessKey
	}

	prov := &pb.HaloEmailProvider{
		Id:                 id,
		Name:               strings.TrimSpace(req.Name),
		ProviderType:       strings.ToLower(strings.TrimSpace(req.ProviderType)),
		FromAddress:        strings.TrimSpace(req.FromAddress),
		FromName:           strings.TrimSpace(req.FromName),
		ReplyTo:            strings.TrimSpace(req.ReplyTo),
		ApiKey:             apiKey,
		AwsAccessKeyId:     strings.TrimSpace(req.AWSAccessKeyID),
		AwsSecretAccessKey: awsSecret,
		AwsRegion:          strings.ToLower(strings.TrimSpace(req.AWSRegion)),
		MailgunDomain:      strings.TrimSpace(req.MailgunDomain),
		MailgunBaseUrl:     strings.TrimSpace(req.MailgunBaseURL),
		CustomUrl:          strings.TrimSpace(req.CustomURL),
		CustomHeaders:      cloneStringMap(req.CustomHeaders),
		CustomBodyTemplate: req.CustomBodyTemplate,
		CreatedAtUnix:      existing.CreatedAtUnix,
		UpdatedAtUnix:      time.Now().Unix(),
	}
	if prov.Name == "" {
		prov.Name = existing.Name
	}
	if prov.ProviderType == "" {
		prov.ProviderType = existing.ProviderType
	}
	if err := haloemail.ValidateProviderConfig(haloEmailProviderToConfig(prov)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.propose(pb.EntryType_HALO_EMAIL_PROVIDER_UPSERT, prov); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, haloEmailProviderToDTO(prov))
}

func (h *Handler) handleDeleteHaloEmailProvider(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, ok := h.store.GetHaloEmailProvider(id); !ok {
		writeError(w, http.StatusNotFound, "halo email provider not found")
		return
	}
	for _, realm := range h.store.ListHaloRealms() {
		if realm.EmailProviderId == id {
			writeError(w, http.StatusConflict, fmt.Sprintf("email provider %q is in use by realm %q", id, realm.Id))
			return
		}
	}
	if err := h.propose(pb.EntryType_HALO_EMAIL_PROVIDER_DELETE, &pb.HaloEmailProvider{Id: id}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
}

func (h *Handler) handleTestHaloEmailProvider(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	prov, ok := h.store.GetHaloEmailProvider(id)
	if !ok {
		writeError(w, http.StatusNotFound, "halo email provider not found")
		return
	}

	var req HaloEmailTestRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	to := strings.TrimSpace(req.To)
	if to == "" {
		writeError(w, http.StatusBadRequest, "recipient 'to' email is required")
		return
	}
	if _, err := mail.ParseAddress(to); err != nil {
		writeError(w, http.StatusBadRequest, "invalid recipient email")
		return
	}

	sender, err := haloemail.NewSender(haloEmailProviderToConfig(prov), h.haloEmailSenderOpts...)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := sender.Send(r.Context(), haloemail.Message{
		To:       to,
		Subject:  "Flaron Halo Email Provider Test",
		HTMLBody: "<p>This is a test email from Flaron Halo Identity &amp; Access.</p>",
		TextBody: "This is a test email from Flaron Halo Identity & Access.",
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"provider_message_id": res.ProviderMessageID,
		"provider_type":       res.ProviderType,
		"status_code":         res.StatusCode,
	})
}

func (h *Handler) handleListHaloAudit(w http.ResponseWriter, r *http.Request) {
	if h.auditStore == nil {
		writeJSON(w, http.StatusOK, AuditQueryResult{Entries: []AuditEntry{}, Limit: 50})
		return
	}
	q := r.URL.Query()
	limit := 50
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			offset = n
		}
	}
	actionFilter := "halo."
	if ev := strings.TrimSpace(q.Get("event")); ev != "" {
		if strings.HasPrefix(ev, "halo.") {
			actionFilter = ev
		} else {
			actionFilter = "halo." + ev
		}
	}
	resourceFilter := strings.TrimSpace(q.Get("realm_id"))
	res := h.auditStore.Query(AuditFilter{
		Action:   actionFilter,
		Resource: resourceFilter,
		Limit:    limit,
		Offset:   offset,
	})
	writeJSON(w, http.StatusOK, res)
}
