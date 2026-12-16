package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/flaron-cdn/flaron/internal/breachedpw"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const bcryptCost = 12

type UserResponse struct {
	Username       string   `json:"username"`
	Role           string   `json:"role"`
	AllowedDomains []string `json:"allowed_domains"`
	CreatedAt      string   `json:"created_at,omitempty"`
	LastLogin      string   `json:"last_login,omitempty"`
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

func userToResponse(u *pb.User) UserResponse {
	resp := UserResponse{
		Username:       u.Username,
		Role:           u.Role.String(),
		AllowedDomains: u.AllowedDomains,
	}
	if u.CreatedAt != nil {
		resp.CreatedAt = u.CreatedAt.AsTime().Format(time.RFC3339)
	}
	if u.LastLogin != nil {
		resp.LastLogin = u.LastLogin.AsTime().Format(time.RFC3339)
	}
	return resp
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users := h.store.ListUsers()
	result := make([]UserResponse, 0, len(users))
	for _, u := range users {
		result = append(result, userToResponse(u))
	}
	writeJSON(w, http.StatusOK, result)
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
	if len(req.Password) < minPasswordLength {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("password must be at least %d characters", minPasswordLength))
		return
	}
	if breachedpw.IsBreached(req.Password) {
		writeError(w, http.StatusBadRequest, "password appears in known breach list")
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

	writeJSON(w, http.StatusCreated, userToResponse(user))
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

	updated := &pb.User{
		Username:       existing.Username,
		PasswordHash:   existing.PasswordHash,
		Role:           existing.Role,
		AllowedDomains: existing.AllowedDomains,
		CreatedAt:      existing.CreatedAt,
		LastLogin:      existing.LastLogin,
	}

	if req.Password != nil {
		if len(*req.Password) < minPasswordLength {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("password must be at least %d characters", minPasswordLength))
			return
		}
		if breachedpw.IsBreached(*req.Password) {
			writeError(w, http.StatusBadRequest, "password appears in known breach list")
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

	writeJSON(w, http.StatusOK, userToResponse(updated))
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

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func parseUserRole(s string) (pb.UserRole, bool) {
	switch s {
	case "ADMIN":
		return pb.UserRole_ADMIN, true
	case "OPERATOR":
		return pb.UserRole_OPERATOR, true
	default:
		return pb.UserRole_USER_ROLE_UNSPECIFIED, false
	}
}
