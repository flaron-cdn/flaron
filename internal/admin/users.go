package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const bcryptCost = 12

type MeResponse struct {
	Username               string   `json:"username"`
	Role                   string   `json:"role"`
	IsAdmin                bool     `json:"is_admin"`
	CanManage              bool     `json:"can_manage"`
	AllowedDomains         []string `json:"allowed_domains"`
	Scopes                 []string `json:"scopes,omitempty"`
	KeyID                  string   `json:"key_id,omitempty"`
	LastLogin              string   `json:"last_login,omitempty"`
	MFAEnabled             bool     `json:"mfa_enabled"`
	TOTPEnabled            bool     `json:"totp_enabled"`
	PasskeyCount           int      `json:"passkey_count"`
	RecoveryCodesRemaining int      `json:"recovery_codes_remaining"`
	MFARequired            bool     `json:"mfa_required"`
	MFAEnrollRequired      bool     `json:"mfa_enroll_required,omitempty"`
	AMR                    []string `json:"amr,omitempty"`
}

type ChangeOwnPasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type UserResponse struct {
	Username       string   `json:"username"`
	Role           string   `json:"role"`
	AllowedDomains []string `json:"allowed_domains"`
	CreatedAt      string   `json:"created_at,omitempty"`
	LastLogin      string   `json:"last_login,omitempty"`
	Locked         bool     `json:"locked,omitempty"`
	FailedAttempts int      `json:"failed_attempts,omitempty"`
	LockedUntil    string   `json:"locked_until,omitempty"`
	MFAEnabled     bool     `json:"mfa_enabled"`
	TOTPEnabled    bool     `json:"totp_enabled"`
	PasskeyCount   int      `json:"passkey_count"`
}

type CreateUserRequest struct {
	Username       string   `json:"username"`
	Password       string   `json:"password"`
	Role           string   `json:"role"`
	AllowedDomains []string `json:"allowed_domains"`
}

type UpdateUserRequest struct {
	Password       *string  `json:"password,omitempty"`
	Role           *string  `json:"role,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
}

func (h *Handler) userToResponse(u *pb.User) UserResponse {
	resp := UserResponse{
		Username:       u.Username,
		Role:           u.Role.String(),
		AllowedDomains: nonNilStrings(u.AllowedDomains),
		MFAEnabled:     userHasMFA(u),
		TOTPEnabled:    u.TotpEnabled,
		PasskeyCount:   len(u.Passkeys),
	}
	if u.CreatedAt != nil {
		resp.CreatedAt = u.CreatedAt.AsTime().Format(time.RFC3339)
	}
	if u.LastLogin != nil {
		resp.LastLogin = u.LastLogin.AsTime().Format(time.RFC3339)
	}
	if h.authSvc != nil {
		lock := h.authSvc.LockoutStatus(u.Username)
		resp.Locked = lock.Locked
		resp.FailedAttempts = lock.FailedAttempts
		resp.LockedUntil = lock.LockedUntil
	}
	return resp
}

func (h *Handler) handleGetMe(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	scopes := make([]string, 0, len(info.Scopes))
	for _, s := range info.Scopes {
		scopes = append(scopes, scopeToString(s))
	}
	resp := MeResponse{
		Username:       info.Username,
		Role:           info.Role.String(),
		IsAdmin:        info.IsAdmin(),
		CanManage:      info.CanManage(),
		AllowedDomains: nonNilStrings(info.AllowedDomains),
		Scopes:         scopes,
		KeyID:          info.KeyID,
	}
	if h.store != nil {
		if u, ok := h.store.GetUser(info.Username); ok {
			if u.LastLogin != nil {
				resp.LastLogin = u.LastLogin.AsTime().UTC().Format(time.RFC3339)
			}
			populateMeResponseMFA(&resp, u, info, h.store)
		} else {
			populateMeResponseMFA(&resp, nil, info, h.store)
		}
	} else {
		populateMeResponseMFA(&resp, nil, info, nil)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "password changes require a session login")
		return
	}

	existing, ok := h.store.GetUser(info.Username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	var req ChangeOwnPasswordRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if err := bcrypt.CompareHashAndPassword(existing.PasswordHash, []byte(req.CurrentPassword)); err != nil {
		writeError(w, http.StatusForbidden, "current password is incorrect")
		return
	}
	if err := validateAdminPassword(req.NewPassword, existing.Username); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcryptCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("hash password: %v", err))
		return
	}

	updated := proto.Clone(existing).(*pb.User)
	updated.PasswordHash = hash
	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users := h.store.ListUsers()
	result := make([]UserResponse, 0, len(users))
	for _, u := range users {
		result = append(result, h.userToResponse(u))
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetUser(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	u, ok := h.store.GetUser(username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	writeJSON(w, http.StatusOK, h.userToResponse(u))
}

func (h *Handler) handleGetUserLockout(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if _, ok := h.store.GetUser(username); !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if h.authSvc == nil {
		writeJSON(w, http.StatusOK, LockoutInfo{Username: username})
		return
	}
	writeJSON(w, http.StatusOK, h.authSvc.LockoutStatus(username))
}

func (h *Handler) handleUnlockUser(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	username := r.PathValue("username")
	if _, ok := h.store.GetUser(username); !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if h.authSvc != nil {
		h.authSvc.UnlockUser(username)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "unlocked", "username": username})
}

func (h *Handler) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req CreateUserRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if req.Username == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	if err := validateAdminPassword(req.Password, req.Username); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if _, exists := h.store.GetUser(req.Username); exists {
		writeError(w, http.StatusConflict, "user already exists")
		return
	}

	role, ok := parseUserRole(req.Role)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid role: must be ADMIN or OPERATOR")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcryptCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("hash password: %v", err))
		return
	}

	user := &pb.User{
		Username:       req.Username,
		PasswordHash:   hash,
		Role:           role,
		AllowedDomains: req.AllowedDomains,
		CreatedAt:      timestamppb.Now(),
	}

	if err := h.propose(pb.EntryType_USER_CREATE, user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, h.userToResponse(user))
}

func (h *Handler) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	username := r.PathValue("username")
	existing, ok := h.store.GetUser(username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	var req UpdateUserRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	updated := proto.Clone(existing).(*pb.User)

	if req.Password != nil {
		if err := validateAdminPassword(*req.Password, existing.Username); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcryptCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("hash password: %v", err))
			return
		}
		updated.PasswordHash = hash
	}

	if req.Role != nil {
		role, ok := parseUserRole(*req.Role)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid role: must be ADMIN or OPERATOR")
			return
		}
		updated.Role = role
	}

	if req.AllowedDomains != nil {
		updated.AllowedDomains = req.AllowedDomains
	}

	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, h.userToResponse(updated))
}

func (h *Handler) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	username := r.PathValue("username")
	if _, ok := h.store.GetUser(username); !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	if info.Username == username {
		writeError(w, http.StatusBadRequest, "cannot delete yourself")
		return
	}

	if err := h.propose(pb.EntryType_USER_DELETE, &pb.User{Username: username}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Revoke all API keys owned by the deleted user so they cannot be inherited if
	// the username is ever recreated (HIGH-03).
	for _, k := range h.store.ListAPIKeys() {
		if k.Owner == username {
			if err := h.propose(pb.EntryType_API_KEY_CHANGE, &pb.APIKey{KeyId: k.KeyId}); err != nil {
				h.logger.Warn("failed to revoke api key for deleted user", "user", username, "key_id", k.KeyId, "error", err)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func parseUserRole(s string) (pb.UserRole, bool) {
	switch s {
	case "ADMIN", "admin":
		return pb.UserRole_ADMIN, true
	case "OPERATOR", "operator":
		return pb.UserRole_OPERATOR, true
	default:
		return pb.UserRole_USER_ROLE_UNSPECIFIED, false
	}
}
