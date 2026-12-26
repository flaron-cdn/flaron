package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	shieldProfileIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	shieldProfileSlugRe = regexp.MustCompile(`[^a-z0-9]+`)
)

// ShieldProfileRequest is the JSON payload for creating or updating a reusable Shield profile.
type ShieldProfileRequest struct {
	ID                  string             `json:"id,omitempty"`
	Name                string             `json:"name"`
	Description         string             `json:"description,omitempty"`
	AllowCIDRs          []string           `json:"allow_cidrs,omitempty"`
	AllowUserAgents     []string           `json:"allow_user_agents,omitempty"`
	AllowPathPrefixes   []string           `json:"allow_path_prefixes,omitempty"`
	AllowPathRegexes    []string           `json:"allow_path_regexes,omitempty"`
	ExemptAcceptHeaders []string           `json:"exempt_accept_headers,omitempty"`
	ExtraDropUserAgents []string           `json:"extra_drop_user_agents,omitempty"`
	RateLimitTiers      []RateLimitTierDTO `json:"rate_limit_tiers,omitempty"`
}

// ShieldProfileResponse is the JSON representation of a reusable Shield profile.
type ShieldProfileResponse struct {
	ID                  string             `json:"id"`
	Name                string             `json:"name"`
	Description         string             `json:"description,omitempty"`
	AllowCIDRs          []string           `json:"allow_cidrs"`
	AllowUserAgents     []string           `json:"allow_user_agents"`
	AllowPathPrefixes   []string           `json:"allow_path_prefixes"`
	AllowPathRegexes    []string           `json:"allow_path_regexes"`
	ExemptAcceptHeaders []string           `json:"exempt_accept_headers"`
	ExtraDropUserAgents []string           `json:"extra_drop_user_agents"`
	RateLimitTiers      []RateLimitTierDTO `json:"rate_limit_tiers"`
	Domains             []string           `json:"domains"`
	CreatedAt           string             `json:"created_at,omitempty"`
	UpdatedAt           string             `json:"updated_at,omitempty"`
}

func slugifyShieldProfileID(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = shieldProfileSlugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 64 {
		s = strings.TrimRight(s[:64], "-")
	}
	if s == "" || !shieldProfileIDRe.MatchString(s) {
		var b [6]byte
		_, _ = rand.Read(b[:])
		return "profile-" + hex.EncodeToString(b[:])
	}
	return s
}

func buildShieldProfileProto(id string, req *ShieldProfileRequest, createdAt, updatedAt *timestamppb.Timestamp) (*pb.ShieldProfile, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		return nil, errors.New("name is required (1-128 characters)")
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 256 {
		return nil, errors.New("description exceeds 256 characters")
	}

	allowCIDRs, err := validateAllowCIDRs(req.AllowCIDRs)
	if err != nil {
		return nil, err
	}
	if err := validatePathPrefixList("allow_path_prefixes", req.AllowPathPrefixes); err != nil {
		return nil, err
	}
	allowPathRegexes, err := validateAllowPathRegexes(req.AllowPathRegexes)
	if err != nil {
		return nil, err
	}
	tiers, err := buildRateLimitTiersProto(req.RateLimitTiers)
	if err != nil {
		return nil, err
	}

	return &pb.ShieldProfile{
		Id:                  id,
		Name:                name,
		Description:         desc,
		AllowCidrs:          allowCIDRs,
		AllowUserAgents:     trimStrings(req.AllowUserAgents),
		AllowPathPrefixes:   trimStrings(req.AllowPathPrefixes),
		AllowPathRegexes:    allowPathRegexes,
		ExemptAcceptHeaders: trimStrings(req.ExemptAcceptHeaders),
		ExtraDropUserAgents: trimStrings(req.ExtraDropUserAgents),
		RateLimitTiers:      tiers,
		CreatedAt:           createdAt,
		UpdatedAt:           updatedAt,
	}, nil
}

func (h *Handler) shieldProfileUsage(profileID string) []string {
	domains := []string{}
	for _, d := range h.store.ListDomains() {
		if slices.Contains(d.GetShield().GetProfileIds(), profileID) {
			domains = append(domains, d.Domain)
		}
	}
	sort.Strings(domains)
	return domains
}

func shieldProfileToResponse(p *pb.ShieldProfile, domains []string) ShieldProfileResponse {
	if domains == nil {
		domains = []string{}
	}
	resp := ShieldProfileResponse{
		ID:                  p.GetId(),
		Name:                p.GetName(),
		Description:         p.GetDescription(),
		AllowCIDRs:          nonNilStrings(p.GetAllowCidrs()),
		AllowUserAgents:     nonNilStrings(p.GetAllowUserAgents()),
		AllowPathPrefixes:   nonNilStrings(p.GetAllowPathPrefixes()),
		AllowPathRegexes:    nonNilStrings(p.GetAllowPathRegexes()),
		ExemptAcceptHeaders: nonNilStrings(p.GetExemptAcceptHeaders()),
		ExtraDropUserAgents: nonNilStrings(p.GetExtraDropUserAgents()),
		RateLimitTiers:      rateLimitTiersToDTO(p.GetRateLimitTiers()),
		Domains:             domains,
	}
	if p.CreatedAt != nil {
		resp.CreatedAt = p.CreatedAt.AsTime().UTC().Format(time.RFC3339)
	}
	if p.UpdatedAt != nil {
		resp.UpdatedAt = p.UpdatedAt.AsTime().UTC().Format(time.RFC3339)
	}
	return resp
}

func (h *Handler) handleListShieldProfiles(w http.ResponseWriter, r *http.Request) {
	profiles := h.store.ListShieldProfiles()
	domByProfile := make(map[string][]string)
	for _, d := range h.store.ListDomains() {
		for _, pid := range d.GetShield().GetProfileIds() {
			if pid != "" {
				domByProfile[pid] = append(domByProfile[pid], d.Domain)
			}
		}
	}
	info, hasAuth := GetAuthInfoFromRequest(r)
	res := make([]ShieldProfileResponse, 0, len(profiles))
	for _, p := range profiles {
		doms := domByProfile[p.GetId()]
		sort.Strings(doms)
		if hasAuth && !info.IsAdmin() {
			doms = info.FilterDomains(doms)
		}
		res = append(res, shieldProfileToResponse(p, doms))
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleGetShieldProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := h.store.GetShieldProfile(id)
	if !ok {
		writeError(w, http.StatusNotFound, "shield profile not found")
		return
	}
	doms := h.shieldProfileUsage(id)
	if info, hasAuth := GetAuthInfoFromRequest(r); hasAuth && !info.IsAdmin() {
		doms = info.FilterDomains(doms)
	}
	writeJSON(w, http.StatusOK, shieldProfileToResponse(p, doms))
}

func (h *Handler) handleCreateShieldProfile(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	var req ShieldProfileRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	id := strings.ToLower(strings.TrimSpace(req.ID))
	if id == "" {
		if strings.TrimSpace(req.Name) == "" {
			writeError(w, http.StatusBadRequest, "name is required (1-128 characters)")
			return
		}
		id = slugifyShieldProfileID(req.Name)
	} else if !shieldProfileIDRe.MatchString(id) {
		writeError(w, http.StatusBadRequest, "id must match ^[a-z0-9][a-z0-9-]{0,63}$")
		return
	}
	if _, exists := h.store.GetShieldProfile(id); exists {
		writeError(w, http.StatusConflict, "shield profile already exists")
		return
	}

	now := timestamppb.Now()
	profile, err := buildShieldProfileProto(id, &req, now, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_SHIELD_PROFILE_UPSERT, profile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, shieldProfileToResponse(profile, []string{}))
}

func (h *Handler) handleUpdateShieldProfile(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	existing, ok := h.store.GetShieldProfile(id)
	if !ok {
		writeError(w, http.StatusNotFound, "shield profile not found")
		return
	}

	var req ShieldProfileRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	createdAt := existing.CreatedAt
	if createdAt == nil {
		createdAt = timestamppb.Now()
	}
	profile, err := buildShieldProfileProto(id, &req, createdAt, timestamppb.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_SHIELD_PROFILE_UPSERT, profile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	doms := h.shieldProfileUsage(id)
	writeJSON(w, http.StatusOK, shieldProfileToResponse(profile, doms))
}

func (h *Handler) handleDeleteShieldProfile(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, ok := h.store.GetShieldProfile(id); !ok {
		writeError(w, http.StatusNotFound, "shield profile not found")
		return
	}
	doms := h.shieldProfileUsage(id)
	if len(doms) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "shield profile is in use by domains",
			"domains": doms,
		})
		return
	}
	if err := h.propose(pb.EntryType_SHIELD_PROFILE_DELETE, &pb.ShieldProfile{Id: id}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
}
