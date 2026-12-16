package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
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
	KeyID       string   `json:"key_id"`
	Owner       string   `json:"owner"`
	Scopes      []string `json:"scopes,omitempty"`
	Description string   `json:"description,omitempty"`
	CreatedAt   string   `json:"created_at,omitempty"`
	LastUsed    string   `json:"last_used,omitempty"`
}

type CreateAPIKeyResponse struct {
	APIKeyResponse
	PlaintextKey string `json:"plaintext_key"`
}

type CreateAPIKeyRequest struct {
	Description string   `json:"description"`
	Scopes      []string `json:"scopes"`
}

func apiKeyToResponse(k *pb.APIKey) APIKeyResponse {
	resp := APIKeyResponse{
		KeyID:       k.KeyId,
		Owner:       k.Owner,
		Description: k.Description,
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
	"read":  pb.APIKeyScope_SCOPE_READ,
	"write": pb.APIKeyScope_SCOPE_WRITE,
	"admin": pb.APIKeyScope_SCOPE_ADMIN,
}

var scopeEnumMap = map[pb.APIKeyScope]string{
	pb.APIKeyScope_SCOPE_READ:  "read",
	pb.APIKeyScope_SCOPE_WRITE: "write",
	pb.APIKeyScope_SCOPE_ADMIN: "admin",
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
	scopes := make([]pb.APIKeyScope, 0, len(names))
	for _, name := range names {
		s, ok := scopeStringMap[name]
		if !ok {
			return nil, fmt.Errorf("unknown scope: %s", name)
		}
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

	scopes, err := parseScopes(req.Scopes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	apiKey := &pb.APIKey{
		KeyId:       keyID,
		KeyHash:     hash,
		Owner:       info.Username,
		Scopes:      scopes,
		Description: req.Description,
		CreatedAt:   timestamppb.Now(),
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

	if err := h.propose(pb.EntryType_API_KEY_CHANGE, &pb.APIKey{KeyId: keyID}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}
