package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/cors"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// CORSPeerError reports a peer node that failed to respond during CORS fan-out.
type CORSPeerError struct {
	NodeID string `json:"node_id"`
	Error  string `json:"error"`
}

// CORSFanout queries and clears learned CORS preflight observations across the edge fleet.
type CORSFanout interface {
	ListLearnedCORS(ctx context.Context, domain string) ([]cors.LearnedObservation, []CORSPeerError)
	ClearLearnedCORS(ctx context.Context, domain string)
}

// CORSRuleDTO is the JSON representation of a single edge CORS rule.
type CORSRuleDTO struct {
	ID                 string   `json:"id,omitempty"`
	PathPrefix         string   `json:"path_prefix"`
	AllowOrigins       []string `json:"allow_origins"`
	AllowMethods       []string `json:"allow_methods"`
	AllowHeaders       []string `json:"allow_headers,omitempty"`
	ExposeHeaders      []string `json:"expose_headers,omitempty"`
	AllowCredentials   bool     `json:"allow_credentials"`
	MaxAgeSeconds      int32    `json:"max_age_seconds"`
	HandlePreflight    bool     `json:"handle_preflight"`
	InjectOnEdgeErrors bool     `json:"inject_on_edge_errors"`
}

// DomainCORSPolicyDTO is the JSON representation of a domain's edge CORS policy.
type DomainCORSPolicyDTO struct {
	Enabled      bool          `json:"enabled"`
	LearningMode bool          `json:"learning_mode"`
	Rules        []CORSRuleDTO `json:"rules"`
}

// LearnedCORSResponse is the JSON output for GET /api/v1/domains/{domain}/cors/learned.
type LearnedCORSResponse struct {
	Observations []cors.LearnedObservation `json:"observations"`
	PeerErrors   []CORSPeerError           `json:"peer_errors,omitempty"`
}

// CORSBakeRequest is the JSON input for POST /api/v1/domains/{domain}/cors/bake.
type CORSBakeRequest struct {
	DisableLearning *bool    `json:"disable_learning,omitempty"`
	Prefixes        []string `json:"prefixes,omitempty"`
}

// CORSBakeResponse is the JSON output for POST /api/v1/domains/{domain}/cors/bake.
type CORSBakeResponse struct {
	Policy     DomainCORSPolicyDTO `json:"policy"`
	BakedCount int                 `json:"baked_count"`
}

func domainCORSPolicyToDTO(p *pb.DomainCORSPolicy) DomainCORSPolicyDTO {
	if p == nil {
		return DomainCORSPolicyDTO{Rules: []CORSRuleDTO{}}
	}
	rules := make([]CORSRuleDTO, 0, len(p.Rules))
	for _, r := range p.Rules {
		if r == nil {
			continue
		}
		rules = append(rules, CORSRuleDTO{
			ID:                 r.Id,
			PathPrefix:         r.PathPrefix,
			AllowOrigins:       nonNilStrings(r.AllowOrigins),
			AllowMethods:       nonNilStrings(r.AllowMethods),
			AllowHeaders:       append([]string(nil), r.AllowHeaders...),
			ExposeHeaders:      append([]string(nil), r.ExposeHeaders...),
			AllowCredentials:   r.AllowCredentials,
			MaxAgeSeconds:      r.MaxAgeSeconds,
			HandlePreflight:    r.HandlePreflight,
			InjectOnEdgeErrors: r.InjectOnEdgeErrors,
		})
	}
	return DomainCORSPolicyDTO{
		Enabled:      p.Enabled,
		LearningMode: p.LearningMode,
		Rules:        rules,
	}
}

func domainCORSPolicyFromDTO(dto *DomainCORSPolicyDTO) *pb.DomainCORSPolicy {
	if dto == nil {
		return &pb.DomainCORSPolicy{}
	}
	rules := make([]*pb.CORSRule, 0, len(dto.Rules))
	for _, r := range dto.Rules {
		rules = append(rules, &pb.CORSRule{
			Id:                 r.ID,
			PathPrefix:         r.PathPrefix,
			AllowOrigins:       r.AllowOrigins,
			AllowMethods:       r.AllowMethods,
			AllowHeaders:       r.AllowHeaders,
			ExposeHeaders:      r.ExposeHeaders,
			AllowCredentials:   r.AllowCredentials,
			MaxAgeSeconds:      r.MaxAgeSeconds,
			HandlePreflight:    r.HandlePreflight,
			InjectOnEdgeErrors: r.InjectOnEdgeErrors,
		})
	}
	return &pb.DomainCORSPolicy{
		Enabled:      dto.Enabled,
		LearningMode: dto.LearningMode,
		Rules:        rules,
	}
}

func (h *Handler) handleGetDomainCORS(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "access denied for domain")
		return
	}
	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	writeJSON(w, http.StatusOK, domainCORSPolicyToDTO(d.CorsPolicy))
}

func (h *Handler) handleUpdateDomainCORS(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "access denied for domain")
		return
	}
	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req DomainCORSPolicyDTO
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	pbPolicy := domainCORSPolicyFromDTO(&req)
	if err := cors.ValidatePolicy(pbPolicy); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pbPolicy = cors.NormalizePolicy(pbPolicy)

	updated := proto.Clone(d).(*pb.DomainConfig)
	updated.CorsPolicy = pbPolicy
	updated.UpdatedAt = timestamppb.Now()

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, domainCORSPolicyToDTO(pbPolicy))
}

func (h *Handler) handleListLearnedCORS(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "access denied for domain")
		return
	}
	if _, ok := h.store.GetDomain(domain); !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var (
		obs      []cors.LearnedObservation
		peerErrs []CORSPeerError
	)
	if h.corsFanout != nil {
		obs, peerErrs = h.corsFanout.ListLearnedCORS(r.Context(), domain)
	}
	if obs == nil {
		obs = []cors.LearnedObservation{}
	}
	writeJSON(w, http.StatusOK, LearnedCORSResponse{
		Observations: obs,
		PeerErrors:   peerErrs,
	})
}

func (h *Handler) handleBakeDomainCORS(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "access denied for domain")
		return
	}
	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req CORSBakeRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	disableLearning := true
	if req.DisableLearning != nil {
		disableLearning = *req.DisableLearning
	}

	var obs []cors.LearnedObservation
	if h.corsFanout != nil {
		obs, _ = h.corsFanout.ListLearnedCORS(r.Context(), domain)
	}
	baked, count, err := cors.BakeObservationsIntoPolicy(d.CorsPolicy, obs, req.Prefixes, disableLearning)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	updated.CorsPolicy = baked
	updated.UpdatedAt = timestamppb.Now()
	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if h.corsFanout != nil {
		h.corsFanout.ClearLearnedCORS(r.Context(), domain)
	}
	writeJSON(w, http.StatusOK, CORSBakeResponse{
		Policy:     domainCORSPolicyToDTO(baked),
		BakedCount: count,
	})
}

func (h *Handler) handleClearLearnedCORS(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "access denied for domain")
		return
	}
	if _, ok := h.store.GetDomain(domain); !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	if h.corsFanout != nil {
		h.corsFanout.ClearLearnedCORS(r.Context(), domain)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared", "domain": domain})
}
