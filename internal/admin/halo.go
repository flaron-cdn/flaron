package admin

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

const (
	haloMinPasswordLen  = 12
	haloBcryptCost      = 12
	haloSigningKeyBytes = 32
)

type HaloConfigResponse struct {
	Enabled             bool     `json:"enabled"`
	Users               []string `json:"users"`
	ExcludePathPrefixes []string `json:"exclude_path_prefixes"`
	CookieName          string   `json:"cookie_name,omitempty"`
	SessionTTLDays      int32    `json:"session_ttl_days,omitempty"`
}

type HaloConfigUpdateRequest struct {
	Enabled             *bool    `json:"enabled,omitempty"`
	ExcludePathPrefixes []string `json:"exclude_path_prefixes,omitempty"`
	CookieName          string   `json:"cookie_name,omitempty"`
	SessionTTLDays      *int32   `json:"session_ttl_days,omitempty"`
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
	}
	if resp.ExcludePathPrefixes == nil {
		resp.ExcludePathPrefixes = []string{}
	}
	users := make([]string, 0, len(hc.GetUsers()))
	for _, u := range hc.GetUsers() {
		users = append(users, u.Username)
	}
	resp.Users = users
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

	if req.Enabled != nil {
		if *req.Enabled && len(updated.Halo.Users) == 0 {
			writeError(w, http.StatusBadRequest, "cannot enable halo without at least one user")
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
