package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo"
	"google.golang.org/protobuf/proto"
)

const (
	maxHaloOIDCRedirectURIs       = 32
	maxHaloOIDCURILen             = 2048
	maxHaloOIDCNameLen            = 128
	defaultHaloOIDCAccessTTLSec   = 300
	minHaloOIDCAccessTTLSec       = 60
	maxHaloOIDCAccessTTLSec       = 86400
	defaultHaloOIDCRefreshTTLDays = 30
	minHaloOIDCRefreshTTLDays     = 1
	maxHaloOIDCRefreshTTLDays     = 365
	haloOIDCSecretPrefix          = "flaron_oidc_"
	haloOIDCSecretBytes           = 32
)

var (
	haloOIDCClientIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
	haloOIDCSchemeRe   = regexp.MustCompile(`^[a-z][a-z0-9+.-]{1,63}$`)

	validHaloOIDCScopes = map[string]bool{
		"openid":         true,
		"profile":        true,
		"email":          true,
		"groups":         true,
		"roles":          true,
		"offline_access": true,
	}

	blockedHaloOIDCCustomSchemes = map[string]bool{
		"javascript":  true,
		"data":        true,
		"vbscript":    true,
		"file":        true,
		"blob":        true,
		"about":       true,
		"ftp":         true,
		"ftps":        true,
		"mailto":      true,
		"tel":         true,
		"sms":         true,
		"ws":          true,
		"wss":         true,
		"view-source": true,
		"filesystem":  true,
		"jar":         true,
		"gopher":      true,
	}
)

type HaloOIDCClientDTO struct {
	ClientID               string   `json:"client_id"`
	RealmID                string   `json:"realm_id"`
	Name                   string   `json:"name"`
	Enabled                bool     `json:"enabled"`
	Public                 bool     `json:"public"`
	HasClientSecret        bool     `json:"has_client_secret"`
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	AllowedScopes          []string `json:"allowed_scopes"`
	RequiredRoles          []string `json:"required_roles"`
	RequiredGroups         []string `json:"required_groups"`
	RequirePKCE            bool     `json:"require_pkce"`
	SkipConsent            bool     `json:"skip_consent"`
	IDTokenAlg             string   `json:"id_token_alg"`
	AccessTokenTTLSeconds  int32    `json:"access_token_ttl_seconds"`
	RefreshTokenTTLDays    int32    `json:"refresh_token_ttl_days"`
	RevokedBeforeUnix      int64    `json:"revoked_before_unix"`
	CreatedAtUnix          int64    `json:"created_at_unix"`
	UpdatedAtUnix          int64    `json:"updated_at_unix"`
}

type HaloOIDCClientSecretResponse struct {
	HaloOIDCClientDTO
	ClientSecret string `json:"client_secret"`
}

type HaloOIDCClientRequest struct {
	ClientID               string   `json:"client_id,omitempty"`
	Name                   string   `json:"name"`
	Enabled                *bool    `json:"enabled,omitempty"`
	Public                 *bool    `json:"public,omitempty"`
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`
	AllowedScopes          []string `json:"allowed_scopes,omitempty"`
	RequiredRoles          []string `json:"required_roles,omitempty"`
	RequiredGroups         []string `json:"required_groups,omitempty"`
	RequirePKCE            *bool    `json:"require_pkce,omitempty"`
	SkipConsent            *bool    `json:"skip_consent,omitempty"`
	IDTokenAlg             *string  `json:"id_token_alg,omitempty"`
	AccessTokenTTLSeconds  *int32   `json:"access_token_ttl_seconds,omitempty"`
	RefreshTokenTTLDays    *int32   `json:"refresh_token_ttl_days,omitempty"`
}

func haloOIDCClientToDTO(c *pb.HaloOIDCClient) HaloOIDCClientDTO {
	accessTTL := c.AccessTokenTtlSeconds
	if accessTTL == 0 {
		accessTTL = defaultHaloOIDCAccessTTLSec
	}
	refreshTTL := c.RefreshTokenTtlDays
	if refreshTTL == 0 {
		refreshTTL = defaultHaloOIDCRefreshTTLDays
	}
	return HaloOIDCClientDTO{
		ClientID:               c.ClientId,
		RealmID:                c.RealmId,
		Name:                   c.Name,
		Enabled:                c.Enabled,
		Public:                 c.Public,
		HasClientSecret:        len(c.ClientSecretHash) > 0,
		RedirectURIs:           nonNilStrings(c.RedirectUris),
		PostLogoutRedirectURIs: nonNilStrings(c.PostLogoutRedirectUris),
		AllowedScopes:          nonNilStrings(c.AllowedScopes),
		RequiredRoles:          nonNilStrings(c.RequiredRoles),
		RequiredGroups:         nonNilStrings(c.RequiredGroups),
		RequirePKCE:            c.RequirePkce || c.Public,
		SkipConsent:            c.SkipConsent,
		IDTokenAlg:             c.IdTokenAlg,
		AccessTokenTTLSeconds:  accessTTL,
		RefreshTokenTTLDays:    refreshTTL,
		RevokedBeforeUnix:      c.RevokedBeforeUnix,
		CreatedAtUnix:          c.CreatedAtUnix,
		UpdatedAtUnix:          c.UpdatedAtUnix,
	}
}

func generateHaloOIDCClientSecret() (plaintext string, hash []byte, err error) {
	var raw [haloOIDCSecretBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, fmt.Errorf("generate client secret: %w", err)
	}
	plaintext = haloOIDCSecretPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(plaintext))
	return plaintext, sum[:], nil
}

func validateHaloOIDCRedirectURI(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("redirect uri must not be empty")
	}
	if len(s) > maxHaloOIDCURILen {
		return "", fmt.Errorf("redirect uri exceeds max length %d", maxHaloOIDCURILen)
	}
	for _, ch := range s {
		if ch <= 0x20 || ch == 0x7f {
			return "", fmt.Errorf("redirect uri %q contains invalid characters", s)
		}
	}
	if strings.Contains(s, "#") {
		return "", fmt.Errorf("redirect uri %q must not contain a fragment", s)
	}

	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid redirect uri %q", s)
	}
	if u.User != nil {
		return "", fmt.Errorf("redirect uri %q must not contain userinfo", s)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		return "", fmt.Errorf("redirect uri %q must include a scheme", s)
	}

	switch scheme {
	case "https":
		host := strings.ToLower(u.Hostname())
		if host == "" || strings.Contains(host, "*") {
			return "", fmt.Errorf("redirect uri %q must have a valid https host", s)
		}
	case "http":
		host := strings.ToLower(u.Hostname())
		isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
		isOnion := strings.HasSuffix(host, ".onion") && len(host) > len(".onion") && !strings.Contains(host, "*")
		if !isLoopback && !isOnion {
			return "", fmt.Errorf("http redirect uri %q is only allowed for localhost, 127.0.0.1, [::1], or .onion", s)
		}
	default:
		if blockedHaloOIDCCustomSchemes[scheme] {
			return "", fmt.Errorf("redirect uri scheme %q is not allowed", scheme)
		}
		if !haloOIDCSchemeRe.MatchString(scheme) {
			return "", fmt.Errorf("invalid redirect uri scheme %q", scheme)
		}
		rest := s[len(u.Scheme):]
		if !strings.HasPrefix(rest, ":/") {
			return "", fmt.Errorf("custom scheme redirect uri %q must include :// or :/", s)
		}
	}
	return s, nil
}

func validateHaloOIDCURIList(field string, uris []string, required bool) ([]string, error) {
	if len(uris) > maxHaloOIDCRedirectURIs {
		return nil, fmt.Errorf("%s cannot exceed %d entries", field, maxHaloOIDCRedirectURIs)
	}
	seen := make(map[string]bool, len(uris))
	out := make([]string, 0, len(uris))
	for _, raw := range uris {
		cleaned, err := validateHaloOIDCRedirectURI(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		if seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	if required && len(out) == 0 {
		return nil, fmt.Errorf("%s must contain at least one uri", field)
	}
	return out, nil
}

func validateHaloOIDCScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("allowed_scopes must contain openid")
	}
	seen := make(map[string]bool, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		sc := strings.TrimSpace(raw)
		if sc == "" {
			continue
		}
		if !validHaloOIDCScopes[sc] {
			return nil, fmt.Errorf("invalid scope %q", sc)
		}
		if seen[sc] {
			continue
		}
		seen[sc] = true
		out = append(out, sc)
	}
	if !seen["openid"] {
		return nil, errors.New("allowed_scopes must contain openid")
	}
	return out, nil
}

func validateHaloOIDCIDTokenAlg(alg string) (string, error) {
	v := strings.TrimSpace(alg)
	switch v {
	case "", halo.JWTAlgES256, halo.JWTAlgRS256, halo.JWTAlgEdDSA:
		return v, nil
	default:
		return "", errors.New("id_token_alg must be empty, 'ES256', 'RS256', or 'EdDSA'")
	}
}

func validateHaloOIDCAccessTTL(v int32) (int32, error) {
	if v == 0 {
		return defaultHaloOIDCAccessTTLSec, nil
	}
	if v < minHaloOIDCAccessTTLSec || v > maxHaloOIDCAccessTTLSec {
		return 0, fmt.Errorf("access_token_ttl_seconds must be between %d and %d", minHaloOIDCAccessTTLSec, maxHaloOIDCAccessTTLSec)
	}
	return v, nil
}

func validateHaloOIDCRefreshTTL(v int32) (int32, error) {
	if v == 0 {
		return defaultHaloOIDCRefreshTTLDays, nil
	}
	if v < minHaloOIDCRefreshTTLDays || v > maxHaloOIDCRefreshTTLDays {
		return 0, fmt.Errorf("refresh_token_ttl_days must be between %d and %d", minHaloOIDCRefreshTTLDays, maxHaloOIDCRefreshTTLDays)
	}
	return v, nil
}

func (h *Handler) handleListHaloOIDCClients(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	clients := h.store.ListHaloOIDCClients(realmID)
	out := make([]HaloOIDCClientDTO, 0, len(clients))
	for _, c := range clients {
		out = append(out, haloOIDCClientToDTO(c))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleGetHaloOIDCClient(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	clientID := r.PathValue("clientId")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	client, ok := h.store.GetHaloOIDCClient(realmID, clientID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo oidc client not found")
		return
	}
	writeJSON(w, http.StatusOK, haloOIDCClientToDTO(client))
}

func (h *Handler) handleCreateHaloOIDCClient(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	realmID := r.PathValue("id")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}

	var req HaloOIDCClientRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if len(name) > maxHaloOIDCNameLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("name cannot exceed %d characters", maxHaloOIDCNameLen))
		return
	}

	clientID := strings.TrimSpace(req.ClientID)
	if clientID == "" {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate client_id")
			return
		}
		clientID = "halo_" + hex.EncodeToString(b[:])
	} else if !haloOIDCClientIDRe.MatchString(clientID) {
		writeError(w, http.StatusBadRequest, "client_id must match ^[a-z0-9][a-z0-9_-]{1,63}$")
		return
	}
	if _, exists := h.store.GetHaloOIDCClient(realmID, clientID); exists {
		writeError(w, http.StatusConflict, "halo oidc client already exists")
		return
	}

	redirectURIs, err := validateHaloOIDCURIList("redirect_uris", req.RedirectURIs, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	postLogoutURIs, err := validateHaloOIDCURIList("post_logout_redirect_uris", req.PostLogoutRedirectURIs, false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var allowedScopes []string
	if req.AllowedScopes == nil {
		allowedScopes = []string{"openid", "profile", "email"}
	} else {
		allowedScopes, err = validateHaloOIDCScopes(req.AllowedScopes)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	var idTokenAlg string
	if req.IDTokenAlg != nil {
		idTokenAlg, err = validateHaloOIDCIDTokenAlg(*req.IDTokenAlg)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	accessTTL := int32(defaultHaloOIDCAccessTTLSec)
	if req.AccessTokenTTLSeconds != nil {
		accessTTL, err = validateHaloOIDCAccessTTL(*req.AccessTokenTTLSeconds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	refreshTTL := int32(defaultHaloOIDCRefreshTTLDays)
	if req.RefreshTokenTTLDays != nil {
		refreshTTL, err = validateHaloOIDCRefreshTTL(*req.RefreshTokenTTLDays)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	isPublic := false
	if req.Public != nil {
		isPublic = *req.Public
	}
	requirePKCE := true
	if req.RequirePKCE != nil {
		requirePKCE = *req.RequirePKCE
	}
	skipConsent := false
	if req.SkipConsent != nil {
		skipConsent = *req.SkipConsent
	}

	var plainSecret string
	var secretHash []byte
	if isPublic {
		requirePKCE = true
	} else {
		plainSecret, secretHash, err = generateHaloOIDCClientSecret()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	now := time.Now().Unix()
	client := &pb.HaloOIDCClient{
		ClientId:               clientID,
		RealmId:                realmID,
		Name:                   name,
		Enabled:                enabled,
		Public:                 isPublic,
		ClientSecretHash:       secretHash,
		RedirectUris:           redirectURIs,
		PostLogoutRedirectUris: postLogoutURIs,
		AllowedScopes:          allowedScopes,
		RequiredRoles:          trimStrings(req.RequiredRoles),
		RequiredGroups:         trimStrings(req.RequiredGroups),
		RequirePkce:            requirePKCE,
		SkipConsent:            skipConsent,
		IdTokenAlg:             idTokenAlg,
		AccessTokenTtlSeconds:  accessTTL,
		RefreshTokenTtlDays:    refreshTTL,
		CreatedAtUnix:          now,
		UpdatedAtUnix:          now,
	}

	if err := h.propose(pb.EntryType_HALO_OIDC_CLIENT_UPSERT, client); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	dto := haloOIDCClientToDTO(client)
	if !isPublic {
		writeJSON(w, http.StatusCreated, HaloOIDCClientSecretResponse{
			HaloOIDCClientDTO: dto,
			ClientSecret:      plainSecret,
		})
		return
	}
	writeJSON(w, http.StatusCreated, dto)
}

func (h *Handler) handleUpdateHaloOIDCClient(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	realmID := r.PathValue("id")
	clientID := r.PathValue("clientId")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	existing, ok := h.store.GetHaloOIDCClient(realmID, clientID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo oidc client not found")
		return
	}

	var req HaloOIDCClientRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if len(name) > maxHaloOIDCNameLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("name cannot exceed %d characters", maxHaloOIDCNameLen))
		return
	}

	redirectURIs, err := validateHaloOIDCURIList("redirect_uris", req.RedirectURIs, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated := proto.Clone(existing).(*pb.HaloOIDCClient)
	updated.Name = name
	updated.RedirectUris = redirectURIs

	if req.PostLogoutRedirectURIs != nil {
		postLogoutURIs, err := validateHaloOIDCURIList("post_logout_redirect_uris", req.PostLogoutRedirectURIs, false)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.PostLogoutRedirectUris = postLogoutURIs
	}
	if req.AllowedScopes != nil {
		allowedScopes, err := validateHaloOIDCScopes(req.AllowedScopes)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.AllowedScopes = allowedScopes
	}
	if req.RequiredRoles != nil {
		updated.RequiredRoles = trimStrings(req.RequiredRoles)
	}
	if req.RequiredGroups != nil {
		updated.RequiredGroups = trimStrings(req.RequiredGroups)
	}
	if req.Enabled != nil {
		updated.Enabled = *req.Enabled
	}
	if req.SkipConsent != nil {
		updated.SkipConsent = *req.SkipConsent
	}
	if req.IDTokenAlg != nil {
		alg, err := validateHaloOIDCIDTokenAlg(*req.IDTokenAlg)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.IdTokenAlg = alg
	}
	if req.AccessTokenTTLSeconds != nil {
		ttl, err := validateHaloOIDCAccessTTL(*req.AccessTokenTTLSeconds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.AccessTokenTtlSeconds = ttl
	}
	if req.RefreshTokenTTLDays != nil {
		ttl, err := validateHaloOIDCRefreshTTL(*req.RefreshTokenTTLDays)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.RefreshTokenTtlDays = ttl
	}

	isPublic := existing.Public
	if req.Public != nil {
		isPublic = *req.Public
	}
	requirePKCE := existing.RequirePkce
	if req.RequirePKCE != nil {
		requirePKCE = *req.RequirePKCE
	}

	var plainSecret string
	revealSecret := false
	if isPublic {
		updated.Public = true
		updated.RequirePkce = true
		updated.ClientSecretHash = nil
	} else {
		updated.Public = false
		updated.RequirePkce = requirePKCE
		if existing.Public || len(existing.ClientSecretHash) == 0 {
			plainSecret, updated.ClientSecretHash, err = generateHaloOIDCClientSecret()
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			revealSecret = true
		}
	}
	updated.UpdatedAtUnix = time.Now().Unix()

	if err := h.propose(pb.EntryType_HALO_OIDC_CLIENT_UPSERT, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	dto := haloOIDCClientToDTO(updated)
	if revealSecret {
		writeJSON(w, http.StatusOK, HaloOIDCClientSecretResponse{
			HaloOIDCClientDTO: dto,
			ClientSecret:      plainSecret,
		})
		return
	}
	writeJSON(w, http.StatusOK, dto)
}

func (h *Handler) handleDeleteHaloOIDCClient(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	realmID := r.PathValue("id")
	clientID := r.PathValue("clientId")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if _, ok := h.store.GetHaloOIDCClient(realmID, clientID); !ok {
		writeError(w, http.StatusNotFound, "halo oidc client not found")
		return
	}
	if err := h.propose(pb.EntryType_HALO_OIDC_CLIENT_DELETE, &pb.HaloOIDCClient{RealmId: realmID, ClientId: clientID}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "client_id": clientID})
}

func (h *Handler) handleRotateHaloOIDCClientSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	realmID := r.PathValue("id")
	clientID := r.PathValue("clientId")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	existing, ok := h.store.GetHaloOIDCClient(realmID, clientID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo oidc client not found")
		return
	}
	if existing.Public {
		writeError(w, http.StatusBadRequest, "cannot rotate secret for a public client")
		return
	}

	plainSecret, secretHash, err := generateHaloOIDCClientSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated := proto.Clone(existing).(*pb.HaloOIDCClient)
	updated.ClientSecretHash = secretHash
	updated.UpdatedAtUnix = time.Now().Unix()

	if err := h.propose(pb.EntryType_HALO_OIDC_CLIENT_UPSERT, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, HaloOIDCClientSecretResponse{
		HaloOIDCClientDTO: haloOIDCClientToDTO(updated),
		ClientSecret:      plainSecret,
	})
}

func (h *Handler) handleRevokeHaloOIDCClient(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	realmID := r.PathValue("id")
	clientID := r.PathValue("clientId")
	if _, ok := h.store.GetHaloRealm(realmID); !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	existing, ok := h.store.GetHaloOIDCClient(realmID, clientID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo oidc client not found")
		return
	}

	now := time.Now().Unix()
	if now <= existing.RevokedBeforeUnix {
		now = existing.RevokedBeforeUnix + 1
	}
	updated := proto.Clone(existing).(*pb.HaloOIDCClient)
	updated.RevokedBeforeUnix = now
	updated.UpdatedAtUnix = now

	if err := h.propose(pb.EntryType_HALO_OIDC_CLIENT_UPSERT, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, haloOIDCClientToDTO(updated))
}
