package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var sovereigntyGroupIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// EdgeSovereigntyPolicyDTO is the canonical JSON representation of a jurisdiction policy.
type EdgeSovereigntyPolicyDTO struct {
	Mode                 string   `json:"mode,omitempty"`
	Countries            []string `json:"countries,omitempty"`
	Continents           []string `json:"continents,omitempty"`
	NodeIDs              []string `json:"node_ids,omitempty"`
	StrictCertResidency  bool     `json:"strict_cert_residency,omitempty"`
	StrictCacheResidency bool     `json:"strict_cache_residency,omitempty"`
	BlockedHTTPStatus    int32    `json:"blocked_http_status,omitempty"`
	FailClosedUnknownGeo bool     `json:"fail_closed_unknown_geo,omitempty"`
}

// SovereigntyNodeSummaryDTO represents a single edge PoP's compliance status in previews.
type SovereigntyNodeSummaryDTO struct {
	ID        string `json:"id"`
	Location  string `json:"location,omitempty"`
	Country   string `json:"country,omitempty"`
	Continent string `json:"continent,omitempty"`
	Healthy   bool   `json:"healthy"`
	Reason    string `json:"reason,omitempty"`
}

// EffectiveSovereigntySummaryDTO summarizes the resolved sovereignty policy and fleet coverage.
type EffectiveSovereigntySummaryDTO struct {
	Source                 string                   `json:"source"`
	SourceLabel            string                   `json:"source_label"`
	GroupID                string                   `json:"group_id,omitempty"`
	GroupName              string                   `json:"group_name,omitempty"`
	Policy                 EdgeSovereigntyPolicyDTO `json:"policy"`
	CompliantCount         int                      `json:"compliant_count"`
	ExcludedCount          int                      `json:"excluded_count"`
	TotalNodes             int                      `json:"total_nodes"`
	WildcardOverlapWarning string                   `json:"wildcard_overlap_warning,omitempty"`
}

// CertKeyResidencyDTO summarizes TLS private key residency for a certificate on /api/v1/certs.
type CertKeyResidencyDTO struct {
	Strict                 bool   `json:"strict"`
	CompliantCount         int    `json:"compliant_count"`
	ExcludedCount          int    `json:"excluded_count"`
	TotalNodes             int    `json:"total_nodes"`
	Source                 string `json:"source"`
	WildcardOverlapWarning string `json:"wildcard_overlap_warning,omitempty"`
}

// SovereigntyPolicyGroupRequest is the JSON input for creating or updating a reusable policy group.
type SovereigntyPolicyGroupRequest struct {
	ID              string                    `json:"id,omitempty"`
	Name            string                    `json:"name"`
	Description     string                    `json:"description,omitempty"`
	Policy          *EdgeSovereigntyPolicyDTO `json:"policy"`
	ForceEmptyFleet bool                      `json:"force_empty_fleet,omitempty"`
}

// SovereigntyPolicyGroupResponse is the JSON representation of a reusable policy group.
type SovereigntyPolicyGroupResponse struct {
	ID             string                   `json:"id"`
	Name           string                   `json:"name"`
	Description    string                   `json:"description,omitempty"`
	Policy         EdgeSovereigntyPolicyDTO `json:"policy"`
	CompliantCount int                      `json:"compliant_count"`
	ExcludedCount  int                      `json:"excluded_count"`
	TotalNodes     int                      `json:"total_nodes"`
	Domains        []string                 `json:"domains,omitempty"`
	Zones          []string                 `json:"zones,omitempty"`
	CreatedAt      string                   `json:"created_at,omitempty"`
	UpdatedAt      string                   `json:"updated_at,omitempty"`
}

// SovereigntyPreviewRequest is the JSON input for POST /api/v1/sovereignty/preview.
type SovereigntyPreviewRequest struct {
	Policy  *EdgeSovereigntyPolicyDTO `json:"policy,omitempty"`
	GroupID string                    `json:"group_id,omitempty"`
	Domain  string                    `json:"domain,omitempty"`
	Zone    string                    `json:"zone,omitempty"`
}

// SovereigntyPreviewResponse is the JSON output for POST /api/v1/sovereignty/preview.
type SovereigntyPreviewResponse struct {
	Source                 string                      `json:"source"`
	SourceLabel            string                      `json:"source_label"`
	Policy                 EdgeSovereigntyPolicyDTO    `json:"policy"`
	CompliantNodes         []SovereigntyNodeSummaryDTO `json:"compliant_nodes"`
	ExcludedNodes          []SovereigntyNodeSummaryDTO `json:"excluded_nodes"`
	CompliantCount         int                         `json:"compliant_count"`
	ExcludedCount          int                         `json:"excluded_count"`
	HealthyCompliantCount  int                         `json:"healthy_compliant_count"`
	TotalNodes             int                         `json:"total_nodes"`
	AffectedDomains        []string                    `json:"affected_domains,omitempty"`
	Warnings               []string                    `json:"warnings,omitempty"`
	WildcardOverlapWarning string                      `json:"wildcard_overlap_warning,omitempty"`
}

func formatSovereigntyMode(m pb.EdgeSovereigntyMode) string {
	switch m {
	case pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW:
		return "allow"
	case pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY:
		return "deny"
	case pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED:
		return "unrestricted"
	default:
		return ""
	}
}

func parseSovereigntyMode(s string) (pb.EdgeSovereigntyMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "inherit", "unspecified":
		return pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED, nil
	case "allow", "edge_sovereignty_allow":
		return pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW, nil
	case "deny", "edge_sovereignty_deny":
		return pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY, nil
	case "unrestricted", "edge_sovereignty_unrestricted":
		return pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED, nil
	default:
		return pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED, fmt.Errorf("sovereignty.mode must be '', 'allow', 'deny', or 'unrestricted' (got %q)", s)
	}
}

func sovereigntyPolicyToDTO(p *pb.EdgeSovereigntyPolicy) *EdgeSovereigntyPolicyDTO {
	if p == nil || p.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		return nil
	}
	return &EdgeSovereigntyPolicyDTO{
		Mode:                 formatSovereigntyMode(p.Mode),
		Countries:            p.Countries,
		Continents:           p.Continents,
		NodeIDs:              p.NodeIds,
		StrictCertResidency:  p.StrictCertResidency,
		StrictCacheResidency: p.StrictCacheResidency,
		BlockedHTTPStatus:    p.BlockedHttpStatus,
		FailClosedUnknownGeo: p.FailClosedUnknownGeo,
	}
}

func sovereigntyPolicyToValueDTO(p *pb.EdgeSovereigntyPolicy) EdgeSovereigntyPolicyDTO {
	if p == nil {
		return EdgeSovereigntyPolicyDTO{Mode: "unrestricted"}
	}
	return EdgeSovereigntyPolicyDTO{
		Mode:                 formatSovereigntyMode(p.Mode),
		Countries:            p.Countries,
		Continents:           p.Continents,
		NodeIDs:              p.NodeIds,
		StrictCertResidency:  p.StrictCertResidency,
		StrictCacheResidency: p.StrictCacheResidency,
		BlockedHTTPStatus:    p.BlockedHttpStatus,
		FailClosedUnknownGeo: p.FailClosedUnknownGeo,
	}
}

func sovereigntyPolicyFromDTO(dto *EdgeSovereigntyPolicyDTO) (*pb.EdgeSovereigntyPolicy, error) {
	if dto == nil {
		return nil, nil
	}
	mode, err := parseSovereigntyMode(dto.Mode)
	if err != nil {
		return nil, err
	}
	if mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		return nil, nil
	}
	raw := &pb.EdgeSovereigntyPolicy{
		Mode:                 mode,
		Countries:            dto.Countries,
		Continents:           dto.Continents,
		NodeIds:              dto.NodeIDs,
		StrictCertResidency:  dto.StrictCertResidency,
		StrictCacheResidency: dto.StrictCacheResidency,
		BlockedHttpStatus:    dto.BlockedHTTPStatus,
		FailClosedUnknownGeo: dto.FailClosedUnknownGeo,
	}
	norm := config.NormalizeSovereigntyPolicy(raw)
	if err := config.ValidateSovereigntyPolicy(norm); err != nil {
		return nil, err
	}
	return norm, nil
}

func sovereigntyPoliciesEqual(a, b *pb.EdgeSovereigntyPolicy) bool {
	na := config.NormalizeSovereigntyPolicy(a)
	nb := config.NormalizeSovereigntyPolicy(b)
	if na != nil && na.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		na = nil
	}
	if nb != nil && nb.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		nb = nil
	}
	return proto.Equal(na, nb)
}

func fleetEvalNodesToDTO(items []config.FleetNodeEvaluation) []SovereigntyNodeSummaryDTO {
	out := make([]SovereigntyNodeSummaryDTO, 0, len(items))
	for _, it := range items {
		out = append(out, SovereigntyNodeSummaryDTO{
			ID:        it.ID,
			Location:  it.Location,
			Country:   it.Country,
			Continent: it.Continent,
			Healthy:   it.Healthy,
			Reason:    it.Reason,
		})
	}
	return out
}

func (h *Handler) checkZeroCompliantGuard(w http.ResponseWriter, policy *pb.EdgeSovereigntyPolicy, forceEmptyFleet bool) bool {
	if h == nil || h.store == nil || policy == nil {
		return true
	}
	if policy.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW &&
		policy.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY {
		return true
	}
	eval := h.store.EvaluateFleet(policy, nil)
	if eval.TotalNodes > 0 && eval.CompliantCount == 0 && !forceEmptyFleet {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":           "sovereignty policy excludes all registered edge nodes; pass force_empty_fleet: true to confirm",
			"compliant_count": 0,
			"excluded_nodes":  fleetEvalNodesToDTO(eval.Excluded),
		})
		return false
	}
	return true
}

func (h *Handler) effectiveSovereigntySummary(eff config.EffectiveSovereignty, domainForWarning string) *EffectiveSovereigntySummaryDTO {
	if h == nil || h.store == nil {
		return nil
	}
	eval := h.store.EvaluateFleet(eff.Policy, nil)
	var wcWarn string
	if domainForWarning != "" {
		wcWarn = h.store.WildcardOverlapWarning(domainForWarning)
	}
	return &EffectiveSovereigntySummaryDTO{
		Source:                 eff.Source,
		SourceLabel:            eff.SourceLabel,
		GroupID:                eff.GroupID,
		GroupName:              eff.GroupName,
		Policy:                 sovereigntyPolicyToValueDTO(eff.Policy),
		CompliantCount:         eval.CompliantCount,
		ExcludedCount:          eval.ExcludedCount,
		TotalNodes:             eval.TotalNodes,
		WildcardOverlapWarning: wcWarn,
	}
}

func (h *Handler) certKeyResidency(domain string) *CertKeyResidencyDTO {
	if h == nil || h.store == nil {
		return nil
	}
	eff := h.store.ResolveEffectiveSovereignty(domain)
	if !eff.IsRestricted() {
		return nil
	}
	eval := h.store.EvaluateFleet(eff.Policy, nil)
	return &CertKeyResidencyDTO{
		Strict:                 eff.StrictCertResidency(),
		CompliantCount:         eval.CompliantCount,
		ExcludedCount:          eval.ExcludedCount,
		TotalNodes:             eval.TotalNodes,
		Source:                 eff.SourceLabel,
		WildcardOverlapWarning: h.store.WildcardOverlapWarning(domain),
	}
}

func (h *Handler) sovereigntyGroupUsage(groupID string) ([]string, []string) {
	var domains, zones []string
	for _, d := range h.store.ListDomains() {
		if d.SovereigntyGroupId == groupID {
			domains = append(domains, d.Domain)
		}
	}
	for _, z := range h.store.ListDNSZones() {
		if z.SovereigntyGroupId == groupID {
			zones = append(zones, z.Zone)
		}
	}
	sort.Strings(domains)
	sort.Strings(zones)
	return domains, zones
}

func (h *Handler) sovereigntyGroupToResponse(g *pb.SovereigntyPolicyGroup, domains, zones []string) SovereigntyPolicyGroupResponse {
	eval := h.store.EvaluateFleet(g.Policy, nil)
	resp := SovereigntyPolicyGroupResponse{
		ID:             g.Id,
		Name:           g.Name,
		Description:    g.Description,
		Policy:         sovereigntyPolicyToValueDTO(g.Policy),
		CompliantCount: eval.CompliantCount,
		ExcludedCount:  eval.ExcludedCount,
		TotalNodes:     eval.TotalNodes,
		Domains:        domains,
		Zones:          zones,
	}
	if g.CreatedAt != nil {
		resp.CreatedAt = g.CreatedAt.AsTime().UTC().Format(time.RFC3339)
	}
	if g.UpdatedAt != nil {
		resp.UpdatedAt = g.UpdatedAt.AsTime().UTC().Format(time.RFC3339)
	}
	return resp
}

func generateSovereigntyGroupID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "grp_" + hex.EncodeToString(b[:])
}

func (h *Handler) handleListSovereigntyGroups(w http.ResponseWriter, r *http.Request) {
	groups := h.store.ListSovereigntyGroups()
	domByGrp := make(map[string][]string)
	zoneByGrp := make(map[string][]string)
	for _, d := range h.store.ListDomains() {
		if d.SovereigntyGroupId != "" {
			domByGrp[d.SovereigntyGroupId] = append(domByGrp[d.SovereigntyGroupId], d.Domain)
		}
	}
	for _, z := range h.store.ListDNSZones() {
		if z.SovereigntyGroupId != "" {
			zoneByGrp[z.SovereigntyGroupId] = append(zoneByGrp[z.SovereigntyGroupId], z.Zone)
		}
	}
	res := make([]SovereigntyPolicyGroupResponse, 0, len(groups))
	for _, g := range groups {
		doms := domByGrp[g.Id]
		zns := zoneByGrp[g.Id]
		sort.Strings(doms)
		sort.Strings(zns)
		res = append(res, h.sovereigntyGroupToResponse(g, doms, zns))
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleGetSovereigntyGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g, ok := h.store.GetSovereigntyGroup(id)
	if !ok {
		writeError(w, http.StatusNotFound, "sovereignty policy group not found")
		return
	}
	doms, zns := h.sovereigntyGroupUsage(id)
	writeJSON(w, http.StatusOK, h.sovereigntyGroupToResponse(g, doms, zns))
}

func (h *Handler) handleCreateSovereigntyGroup(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	var req SovereigntyPolicyGroupRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	id := strings.ToLower(strings.TrimSpace(req.ID))
	if id == "" {
		id = generateSovereigntyGroupID()
	} else if !sovereigntyGroupIDRe.MatchString(id) {
		writeError(w, http.StatusBadRequest, "id must match ^[a-z0-9][a-z0-9._-]{0,63}$")
		return
	}
	if _, exists := h.store.GetSovereigntyGroup(id); exists {
		writeError(w, http.StatusConflict, "sovereignty policy group already exists")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name is required (1-128 characters)")
		return
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 256 {
		writeError(w, http.StatusBadRequest, "description exceeds 256 characters")
		return
	}
	if req.Policy == nil {
		writeError(w, http.StatusBadRequest, "policy is required")
		return
	}
	policy, err := sovereigntyPolicyFromDTO(req.Policy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if policy == nil || policy.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		writeError(w, http.StatusBadRequest, "policy.mode must be 'allow', 'deny', or 'unrestricted'")
		return
	}
	if !h.checkZeroCompliantGuard(w, policy, req.ForceEmptyFleet) {
		return
	}

	now := timestamppb.Now()
	grp := &pb.SovereigntyPolicyGroup{
		Id:          id,
		Name:        name,
		Description: desc,
		Policy:      policy,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := h.propose(pb.EntryType_SOVEREIGNTY_GROUP_UPSERT, grp); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, h.sovereigntyGroupToResponse(grp, nil, nil))
}

func (h *Handler) handleUpdateSovereigntyGroup(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	existing, ok := h.store.GetSovereigntyGroup(id)
	if !ok {
		writeError(w, http.StatusNotFound, "sovereignty policy group not found")
		return
	}

	var req SovereigntyPolicyGroupRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name is required (1-128 characters)")
		return
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 256 {
		writeError(w, http.StatusBadRequest, "description exceeds 256 characters")
		return
	}
	if req.Policy == nil {
		writeError(w, http.StatusBadRequest, "policy is required")
		return
	}
	policy, err := sovereigntyPolicyFromDTO(req.Policy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if policy == nil || policy.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		writeError(w, http.StatusBadRequest, "policy.mode must be 'allow', 'deny', or 'unrestricted'")
		return
	}
	if !h.checkZeroCompliantGuard(w, policy, req.ForceEmptyFleet) {
		return
	}

	createdAt := existing.CreatedAt
	if createdAt == nil {
		createdAt = timestamppb.Now()
	}
	grp := &pb.SovereigntyPolicyGroup{
		Id:          id,
		Name:        name,
		Description: desc,
		Policy:      policy,
		CreatedAt:   createdAt,
		UpdatedAt:   timestamppb.Now(),
	}
	if err := h.propose(pb.EntryType_SOVEREIGNTY_GROUP_UPSERT, grp); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	doms, zns := h.sovereigntyGroupUsage(id)
	writeJSON(w, http.StatusOK, h.sovereigntyGroupToResponse(grp, doms, zns))
}

func (h *Handler) handleDeleteSovereigntyGroup(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, ok := h.store.GetSovereigntyGroup(id); !ok {
		writeError(w, http.StatusNotFound, "sovereignty policy group not found")
		return
	}
	doms, zns := h.sovereigntyGroupUsage(id)
	if len(doms) > 0 || len(zns) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "sovereignty policy group is in use by domains or zones",
			"domains": doms,
			"zones":   zns,
		})
		return
	}
	if err := h.propose(pb.EntryType_SOVEREIGNTY_GROUP_DELETE, &pb.SovereigntyPolicyGroup{Id: id}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
}

func (h *Handler) candidateWildcardOverlapWarning(domainName string, candidatePolicy *pb.EdgeSovereigntyPolicy) string {
	norm := config.NormalizeSovereigntyDomain(domainName)
	if norm == "" || strings.HasPrefix(norm, "*.") || candidatePolicy == nil {
		return ""
	}
	if !candidatePolicy.StrictCertResidency ||
		(candidatePolicy.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW &&
			candidatePolicy.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY) {
		return ""
	}
	idx := strings.IndexByte(norm, '.')
	if idx <= 0 || idx >= len(norm)-1 {
		return ""
	}
	wildcard := "*." + norm[idx+1:]
	_, hasWildcardCert := h.store.GetCertMeta(wildcard)
	_, hasWildcardDom := h.store.GetDomain(wildcard)
	if !hasWildcardCert && !hasWildcardDom {
		return ""
	}
	wcEff := h.store.ResolveEffectiveSovereignty(wildcard)
	if !wcEff.StrictCertResidency() {
		return fmt.Sprintf("Covering wildcard %s does not enforce strict key residency; its private key may still be distributed to PoPs excluded by %s. Apply the policy to %s or the parent zone for complete wildcard key isolation.", wildcard, norm, wildcard)
	}
	for _, n := range h.store.ListEdgeNodes() {
		if !config.AllowsNode(candidatePolicy, n) && config.AllowsNode(wcEff.Policy, n) {
			return fmt.Sprintf("Covering wildcard %s allows PoPs (such as %s) that %s excludes; apply the stricter policy to %s or the parent zone to prevent wildcard key overlap.", wildcard, n.Id, norm, wildcard)
		}
	}
	return ""
}

func (h *Handler) handlePreviewSovereignty(w http.ResponseWriter, r *http.Request) {
	var req SovereigntyPreviewRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	var eff config.EffectiveSovereignty
	if req.Policy != nil {
		p, err := sovereigntyPolicyFromDTO(req.Policy)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if p != nil && p.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
			eff = config.EffectiveSovereignty{
				Source:      config.SovereigntySourceCustom,
				SourceLabel: config.SovereigntySourceCustom,
				Policy:      p,
			}
		}
	}
	if eff.Policy == nil && strings.TrimSpace(req.GroupID) != "" {
		gid := strings.TrimSpace(req.GroupID)
		grp, ok := h.store.GetSovereigntyGroup(gid)
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("sovereignty_group_id %q not found", gid))
			return
		}
		name := grp.Name
		if name == "" {
			name = grp.Id
		}
		eff = config.EffectiveSovereignty{
			Source:      "group",
			SourceLabel: "group:" + name,
			GroupID:     grp.Id,
			GroupName:   name,
			Policy:      config.NormalizeSovereigntyPolicy(grp.Policy),
		}
	}
	if eff.Policy == nil {
		if strings.TrimSpace(req.Domain) != "" {
			eff = h.store.ResolveEffectiveSovereignty(req.Domain)
		} else if strings.TrimSpace(req.Zone) != "" {
			eff = h.store.ResolveZoneSovereignty(req.Zone)
		} else if g := h.store.GetGlobalSettings(); g != nil && g.DefaultSovereignty != nil &&
			g.DefaultSovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
			eff = config.EffectiveSovereignty{
				Source:      config.SovereigntySourceGlobal,
				SourceLabel: config.SovereigntySourceGlobal,
				Policy:      config.NormalizeSovereigntyPolicy(g.DefaultSovereignty),
			}
		} else {
			eff = config.EffectiveSovereignty{
				Source:      config.SovereigntySourceUnrestricted,
				SourceLabel: config.SovereigntySourceUnrestricted,
				Policy:      &pb.EdgeSovereigntyPolicy{Mode: pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED},
			}
		}
	}

	eval := h.store.EvaluateFleet(eff.Policy, nil)
	var affected []string
	if strings.TrimSpace(req.Zone) != "" {
		affected = h.store.ListDomainsAffectedByZone(req.Zone)
	} else if strings.TrimSpace(req.Domain) != "" {
		affected = []string{config.NormalizeSovereigntyDomain(req.Domain)}
	}

	var warnings []string
	if eval.TotalNodes > 0 && eval.CompliantCount == 0 {
		warnings = append(warnings, "Zero edge nodes match this policy — saving will fail closed for all traffic.")
	} else if eval.TotalNodes > 1 && eval.HealthyCompliantCount == 1 {
		warnings = append(warnings, "Only 1 healthy compliant edge node remains (single point of failure).")
	} else if eval.TotalNodes > 0 && eval.CompliantCount > 0 && eval.HealthyCompliantCount == 0 {
		warnings = append(warnings, "All compliant edge nodes are currently draining or unhealthy.")
	}
	if eval.UnknownGeoExcludedCount > 0 {
		warnings = append(warnings, fmt.Sprintf("%d edge node(s) have unset country/continent metadata and are excluded by fail-closed geography.", eval.UnknownGeoExcludedCount))
	}

	var wcWarn string
	if strings.TrimSpace(req.Domain) != "" {
		wcWarn = h.candidateWildcardOverlapWarning(req.Domain, eff.Policy)
	}

	writeJSON(w, http.StatusOK, SovereigntyPreviewResponse{
		Source:                 eff.Source,
		SourceLabel:            eff.SourceLabel,
		Policy:                 sovereigntyPolicyToValueDTO(eff.Policy),
		CompliantNodes:         fleetEvalNodesToDTO(eval.Compliant),
		ExcludedNodes:          fleetEvalNodesToDTO(eval.Excluded),
		CompliantCount:         eval.CompliantCount,
		ExcludedCount:          eval.ExcludedCount,
		HealthyCompliantCount:  eval.HealthyCompliantCount,
		TotalNodes:             eval.TotalNodes,
		AffectedDomains:        affected,
		Warnings:               warnings,
		WildcardOverlapWarning: wcWarn,
	})
}

func validateSovereigntyGroupRef(store *config.Store, groupID string) (string, error) {
	gid := strings.TrimSpace(groupID)
	if gid == "" {
		return "", nil
	}
	if store != nil {
		if _, ok := store.GetSovereigntyGroup(gid); !ok {
			return "", fmt.Errorf("sovereignty_group_id %q not found", gid)
		}
	}
	return gid, nil
}

func (h *Handler) effectiveSovereigntyForDomain(d *pb.DomainConfig) *EffectiveSovereigntySummaryDTO {
	if h == nil || h.store == nil || d == nil {
		return nil
	}
	if d.Sovereignty != nil && d.Sovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		eff := config.EffectiveSovereignty{
			Source:      config.SovereigntySourceDomain,
			SourceLabel: "domain:" + d.Domain,
			Policy:      config.NormalizeSovereigntyPolicy(d.Sovereignty),
		}
		summary := h.effectiveSovereigntySummary(eff, "")
		summary.WildcardOverlapWarning = h.candidateWildcardOverlapWarning(d.Domain, eff.Policy)
		return summary
	}
	if gid := strings.TrimSpace(d.SovereigntyGroupId); gid != "" {
		if grp, ok := h.store.GetSovereigntyGroup(gid); ok && grp != nil && grp.Policy != nil {
			name := grp.Name
			if name == "" {
				name = grp.Id
			}
			eff := config.EffectiveSovereignty{
				Source:      config.SovereigntySourceDomainGroup,
				SourceLabel: "group:" + name,
				GroupID:     grp.Id,
				GroupName:   name,
				Policy:      config.NormalizeSovereigntyPolicy(grp.Policy),
			}
			summary := h.effectiveSovereigntySummary(eff, "")
			summary.WildcardOverlapWarning = h.candidateWildcardOverlapWarning(d.Domain, eff.Policy)
			return summary
		}
	}
	return h.effectiveSovereigntySummary(h.store.ResolveEffectiveSovereignty(d.Domain), d.Domain)
}

func (h *Handler) effectiveSovereigntyForZone(z *pb.ZoneConfig) *EffectiveSovereigntySummaryDTO {
	if h == nil || h.store == nil || z == nil {
		return nil
	}
	if z.Sovereignty != nil && z.Sovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		eff := config.EffectiveSovereignty{
			Source:      config.SovereigntySourceZone,
			SourceLabel: "zone:" + z.Zone,
			Policy:      config.NormalizeSovereigntyPolicy(z.Sovereignty),
		}
		return h.effectiveSovereigntySummary(eff, "")
	}
	if gid := strings.TrimSpace(z.SovereigntyGroupId); gid != "" {
		if grp, ok := h.store.GetSovereigntyGroup(gid); ok && grp != nil && grp.Policy != nil {
			name := grp.Name
			if name == "" {
				name = grp.Id
			}
			eff := config.EffectiveSovereignty{
				Source:      config.SovereigntySourceZoneGroup,
				SourceLabel: "zone:" + z.Zone + " (" + name + ")",
				GroupID:     grp.Id,
				GroupName:   name,
				Policy:      config.NormalizeSovereigntyPolicy(grp.Policy),
			}
			return h.effectiveSovereigntySummary(eff, "")
		}
	}
	return h.effectiveSovereigntySummary(h.store.ResolveZoneSovereignty(z.Zone), "")
}

func (h *Handler) effectivePolicyForCheck(direct *pb.EdgeSovereigntyPolicy, groupID string) (*pb.EdgeSovereigntyPolicy, error) {
	if direct != nil && direct.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		return direct, nil
	}
	if groupID != "" {
		grp, ok := h.store.GetSovereigntyGroup(groupID)
		if !ok {
			return nil, errors.New("sovereignty_group_id not found")
		}
		return grp.Policy, nil
	}
	return nil, nil
}
