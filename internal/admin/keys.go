package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// APIKeyListReader provides read access to API keys.
type APIKeyListReader interface {
	GetAPIKey(keyID string) (*pb.APIKey, bool)
	ListAPIKeys() []*pb.APIKey
}

type APIKeyResponse struct {
	KeyID                 string   `json:"key_id"`
	Owner                 string   `json:"owner"`
	Scopes                []string `json:"scopes,omitempty"`
	AllowedSites          []string `json:"allowed_sites,omitempty"`
	AllowedHaloRealms     []string `json:"allowed_halo_realms,omitempty"`
	Description           string   `json:"description,omitempty"`
	CreatedAt             string   `json:"created_at,omitempty"`
	LastUsed              string   `json:"last_used,omitempty"`
	FetchAllowedHosts     []string `json:"fetch_allowed_hosts,omitempty"`
	FetchMaxResponseBytes int64    `json:"fetch_max_response_bytes,omitempty"`
}

type CreateAPIKeyResponse struct {
	APIKeyResponse
	PlaintextKey string `json:"plaintext_key"`
}

type CreateAPIKeyRequest struct {
	Description           string   `json:"description"`
	Scopes                []string `json:"scopes"`
	AllowedSites          []string `json:"allowed_sites,omitempty"`
	AllowedHaloRealms     []string `json:"allowed_halo_realms,omitempty"`
	FetchAllowedHosts     []string `json:"fetch_allowed_hosts,omitempty"`
	FetchMaxResponseBytes int64    `json:"fetch_max_response_bytes,omitempty"`
}

func apiKeyToResponse(k *pb.APIKey) APIKeyResponse {
	resp := APIKeyResponse{
		KeyID:                 k.KeyId,
		Owner:                 k.Owner,
		AllowedSites:          k.AllowedSites,
		AllowedHaloRealms:     k.AllowedHaloRealms,
		Description:           k.Description,
		FetchAllowedHosts:     k.FetchAllowedHosts,
		FetchMaxResponseBytes: k.FetchMaxResponseBytes,
	}
	if len(k.Scopes) > 0 {
		resp.Scopes = make([]string, len(k.Scopes))
		for i, s := range k.Scopes {
			resp.Scopes[i] = scopeToString(s)
		}
	}
	if k.CreatedAt != nil {
		resp.CreatedAt = k.CreatedAt.AsTime().Format(time.RFC3339)
	}
	if k.LastUsed != nil {
		resp.LastUsed = k.LastUsed.AsTime().Format(time.RFC3339)
	}
	return resp
}

var scopeStringMap = map[string]pb.APIKeyScope{
	"read":               pb.APIKeyScope_SCOPE_READ,
	"write":              pb.APIKeyScope_SCOPE_WRITE,
	"manage":             pb.APIKeyScope_SCOPE_MANAGE,
	"admin":              pb.APIKeyScope_SCOPE_ADMIN,
	"deploy_sites":       pb.APIKeyScope_SCOPE_DEPLOY_SITES,
	"halo_read":          pb.APIKeyScope_SCOPE_HALO_READ,
	"halo_write":         pb.APIKeyScope_SCOPE_HALO_WRITE,
	"SCOPE_READ":         pb.APIKeyScope_SCOPE_READ,
	"SCOPE_WRITE":        pb.APIKeyScope_SCOPE_WRITE,
	"SCOPE_MANAGE":       pb.APIKeyScope_SCOPE_MANAGE,
	"SCOPE_ADMIN":        pb.APIKeyScope_SCOPE_ADMIN,
	"SCOPE_DEPLOY_SITES": pb.APIKeyScope_SCOPE_DEPLOY_SITES,
	"SCOPE_HALO_READ":    pb.APIKeyScope_SCOPE_HALO_READ,
	"SCOPE_HALO_WRITE":   pb.APIKeyScope_SCOPE_HALO_WRITE,
}

var scopeEnumMap = map[pb.APIKeyScope]string{
	pb.APIKeyScope_SCOPE_READ:         "read",
	pb.APIKeyScope_SCOPE_WRITE:        "write",
	pb.APIKeyScope_SCOPE_MANAGE:       "manage",
	pb.APIKeyScope_SCOPE_ADMIN:        "admin",
	pb.APIKeyScope_SCOPE_DEPLOY_SITES: "deploy_sites",
	pb.APIKeyScope_SCOPE_HALO_READ:    "halo_read",
	pb.APIKeyScope_SCOPE_HALO_WRITE:   "halo_write",
}

func scopeToString(s pb.APIKeyScope) string {
	if v, ok := scopeEnumMap[s]; ok {
		return v
	}
	return s.String()
}

func parseScopes(names []string) ([]pb.APIKeyScope, error) {
	if len(names) == 0 {
		return nil, nil
	}
	seen := make(map[pb.APIKeyScope]struct{}, len(names))
	scopes := make([]pb.APIKeyScope, 0, len(names))
	for _, name := range names {
		s, ok := scopeStringMap[strings.TrimSpace(name)]
		if !ok {
			return nil, fmt.Errorf("unknown scope: %s", name)
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		scopes = append(scopes, s)
	}
	return scopes, nil
}

func (h *Handler) handleListKeys(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	keys := h.store.ListAPIKeys()

	result := make([]APIKeyResponse, 0, len(keys))
	for _, k := range keys {
		if info.IsAdmin() || k.Owner == info.Username {
			result = append(result, apiKeyToResponse(k))
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req CreateAPIKeyRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)

	scopes, err := parseScopes(req.Scopes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Non-admins cannot mint SCOPE_ADMIN API keys; non-managers cannot mint SCOPE_MANAGE.
	if !info.IsAdmin() {
		for _, s := range scopes {
			if s == pb.APIKeyScope_SCOPE_ADMIN {
				writeError(w, http.StatusForbidden, "only admins can create admin-scoped keys")
				return
			}
			if s == pb.APIKeyScope_SCOPE_MANAGE && !info.CanManage() {
				writeError(w, http.StatusForbidden, "only admins or managers can create manage-scoped keys")
				return
			}
		}
	}

	// Prevent scoped API keys from horizontally minting scopes or site access
	// they do not themselves possess (MED-01).
	if info.KeyID != "" && !info.HasScope(pb.APIKeyScope_SCOPE_ADMIN) {
		if len(scopes) == 0 {
			writeError(w, http.StatusBadRequest, "scopes are required when creating a key via API key")
			return
		}
		for _, s := range scopes {
			if !info.HasScope(s) {
				writeError(w, http.StatusForbidden, fmt.Sprintf("cannot mint scope %q not held by caller key", scopeToString(s)))
				return
			}
		}
	}

	allowedSites := trimStrings(req.AllowedSites)
	hasDeployScope := false
	for _, s := range scopes {
		if s == pb.APIKeyScope_SCOPE_DEPLOY_SITES {
			hasDeployScope = true
			break
		}
	}
	if !info.IsAdmin() {
		if hasDeployScope && len(allowedSites) == 0 {
			writeError(w, http.StatusBadRequest, "allowed_sites is required for non-admin deploy_sites keys")
			return
		}
		for _, site := range allowedSites {
			if site == "*" {
				writeError(w, http.StatusForbidden, "only admins can grant wildcard site access")
				return
			}
			if !info.CanAccessDomain(site) {
				writeError(w, http.StatusForbidden, fmt.Sprintf("access denied for site %q", site))
				return
			}
		}
	}
	if info.KeyID != "" && !info.HasScope(pb.APIKeyScope_SCOPE_ADMIN) && len(info.AllowedSites) > 0 {
		if len(allowedSites) == 0 {
			writeError(w, http.StatusForbidden, "cannot widen allowed_sites beyond caller key restrictions")
			return
		}
		callerSites := make(map[string]struct{}, len(info.AllowedSites))
		for _, s := range info.AllowedSites {
			callerSites[s] = struct{}{}
		}
		for _, site := range allowedSites {
			if _, ok := callerSites[site]; !ok {
				writeError(w, http.StatusForbidden, fmt.Sprintf("caller key is not authorized for site %q", site))
				return
			}
		}
	}

	allowedHaloRealms := trimStrings(req.AllowedHaloRealms)
	hasHaloScope := false
	hasAdminOrManageScope := false
	for _, s := range scopes {
		switch s {
		case pb.APIKeyScope_SCOPE_HALO_READ, pb.APIKeyScope_SCOPE_HALO_WRITE:
			hasHaloScope = true
		case pb.APIKeyScope_SCOPE_ADMIN, pb.APIKeyScope_SCOPE_MANAGE:
			hasAdminOrManageScope = true
		}
	}
	if hasHaloScope {
		if !info.IsAdmin() && !info.CanManage() {
			if info.KeyID == "" {
				writeError(w, http.StatusForbidden, "only admins or managers can create halo-scoped keys")
				return
			}
			for _, s := range scopes {
				if (s == pb.APIKeyScope_SCOPE_HALO_READ || s == pb.APIKeyScope_SCOPE_HALO_WRITE) && !info.HasScope(s) {
					writeError(w, http.StatusForbidden, fmt.Sprintf("cannot mint scope %q not held by caller key", scopeToString(s)))
					return
				}
			}
		}
		if !hasAdminOrManageScope && len(allowedHaloRealms) == 0 {
			writeError(w, http.StatusBadRequest, "allowed_halo_realms is required for halo_read and halo_write keys")
			return
		}
		for _, rid := range allowedHaloRealms {
			if rid == "*" {
				writeError(w, http.StatusBadRequest, "wildcard '*' is not allowed in allowed_halo_realms")
				return
			}
			if _, ok := h.store.GetHaloRealm(rid); !ok {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown halo realm_id %q", rid))
				return
			}
		}
	}
	if info.KeyID != "" && !info.HasScope(pb.APIKeyScope_SCOPE_ADMIN) && len(info.AllowedHaloRealms) > 0 {
		if len(allowedHaloRealms) == 0 {
			writeError(w, http.StatusForbidden, "cannot widen allowed_halo_realms beyond caller key restrictions")
			return
		}
		callerRealms := make(map[string]struct{}, len(info.AllowedHaloRealms))
		for _, rID := range info.AllowedHaloRealms {
			callerRealms[rID] = struct{}{}
		}
		for _, rID := range allowedHaloRealms {
			if _, ok := callerRealms[rID]; !ok {
				writeError(w, http.StatusForbidden, fmt.Sprintf("caller key is not authorized for halo realm %q", rID))
				return
			}
		}
	}

	if req.FetchMaxResponseBytes < 0 {
		writeError(w, http.StatusBadRequest, "fetch_max_response_bytes must be >= 0")
		return
	}
	fetchAllowedHosts, err := sanitizeHostList(req.FetchAllowedHosts)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("fetch_allowed_hosts: %v", err))
		return
	}
	if !info.IsAdmin() && (len(fetchAllowedHosts) > 0 || req.FetchMaxResponseBytes > 0) {
		writeError(w, http.StatusForbidden, "admin role required to configure fetch proxy overrides on API keys")
		return
	}

	keyIDBytes := make([]byte, 8)
	if _, err := rand.Read(keyIDBytes); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("generate key id: %v", err))
		return
	}
	keyID := hex.EncodeToString(keyIDBytes)

	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("generate secret: %v", err))
		return
	}
	secret := hex.EncodeToString(secretBytes)

	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcryptCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("hash key: %v", err))
		return
	}

	apiKey := &pb.APIKey{
		KeyId:                 keyID,
		KeyHash:               hash,
		Owner:                 info.Username,
		Scopes:                scopes,
		AllowedSites:          allowedSites,
		AllowedHaloRealms:     allowedHaloRealms,
		Description:           req.Description,
		CreatedAt:             timestamppb.Now(),
		FetchAllowedHosts:     fetchAllowedHosts,
		FetchMaxResponseBytes: req.FetchMaxResponseBytes,
	}

	if err := h.propose(pb.EntryType_API_KEY_CHANGE, apiKey); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	resp := CreateAPIKeyResponse{
		APIKeyResponse: apiKeyToResponse(apiKey),
		PlaintextKey:   keyID + "." + secret,
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handler) handleDeleteKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	keyID := r.PathValue("id")
	apiKey, ok := h.store.GetAPIKey(keyID)
	if !ok {
		writeError(w, http.StatusNotFound, "api key not found")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	if !info.IsAdmin() && apiKey.Owner != info.Username {
		writeError(w, http.StatusForbidden, "can only revoke your own keys")
		return
	}
	// A non-admin scoped API key may only revoke itself, not sibling/higher-privilege keys (MED-01).
	if info.KeyID != "" && !info.HasScope(pb.APIKeyScope_SCOPE_ADMIN) && keyID != info.KeyID {
		writeError(w, http.StatusForbidden, "scoped api keys may only revoke themselves")
		return
	}

	if err := h.propose(pb.EntryType_API_KEY_CHANGE, &pb.APIKey{KeyId: keyID}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}
