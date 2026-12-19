package admin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const maxOnionBalanceNodes = 10

var (
	onionServiceIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	onionAliasLabelRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	onionDomainHostRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	validTorExitPolicy = map[string]bool{"": true, "allow": true, "challenge": true, "rate_limit": true, "block": true}
)

// TorOnionBalanceBackendStatus reports the health and intro-point count of one
// OnionBalance v3 backend edge node for a service.
type TorOnionBalanceBackendStatus struct {
	NodeID         string `json:"node_id"`
	BackendAddress string `json:"backend_address,omitempty"`
	Healthy        bool   `json:"healthy"`
	IntroPoints    int    `json:"intro_points"`
	LastFetchedAt  string `json:"last_fetched_at,omitempty"`
	Error          string `json:"error,omitempty"`
}

// TorOnionBalanceStatus reports live native OnionBalance v3 coordinator status for a service.
type TorOnionBalanceStatus struct {
	Mode              string                         `json:"mode"`
	CoordinatorNodeID string                         `json:"coordinator_node_id,omitempty"`
	BackendCount      int                            `json:"backend_count"`
	HealthyBackends   int                            `json:"healthy_backends"`
	IntroPointCount   int                            `json:"intro_point_count"`
	LastPublishedAt   string                         `json:"last_published_at,omitempty"`
	Backends          []TorOnionBalanceBackendStatus `json:"backends,omitempty"`
}

// TorServiceStatus describes the runtime state of a single v3 .onion service on one node.
type TorServiceStatus struct {
	ID           string                 `json:"id"`
	OnionAddress string                 `json:"onion_address"`
	Active       bool                   `json:"active"`
	Error        string                 `json:"error,omitempty"`
	OnionBalance *TorOnionBalanceStatus `json:"onionbalance,omitempty"`
}

// TorNodeStatus reports Tor daemon connectivity, Single Onion mode, hosted services,
// and exit-list freshness for a single edge node.
type TorNodeStatus struct {
	NodeID           string             `json:"node_id"`
	TorOnionEligible string             `json:"tor_onion_eligible,omitempty"`
	Connected        bool               `json:"connected"`
	TorVersion       string             `json:"tor_version,omitempty"`
	SingleOnionMode  bool               `json:"single_onion_mode"`
	OBBackendAddress string             `json:"ob_backend_address,omitempty"`
	ActiveServices   []TorServiceStatus `json:"active_services"`
	ExitListCount    int                `json:"exit_list_count"`
	ExitListUpdated  string             `json:"exit_list_updated_at,omitempty"`
	Error            string             `json:"error,omitempty"`
}

// TorPeerError records a fan-out failure when querying a remote peer's Tor status.
type TorPeerError struct {
	NodeID string `json:"node_id"`
	Error  string `json:"error"`
}

// TorFleetStatus is the aggregated response for GET /api/v1/tor/status.
type TorFleetStatus struct {
	ExitListEnabled  bool            `json:"exit_list_enabled"`
	ExitListCount    int             `json:"exit_list_count"`
	ExitListUpdated  string          `json:"exit_list_updated_at,omitempty"`
	ConnectedNodes   int             `json:"connected_nodes"`
	TotalNodes       int             `json:"total_nodes"`
	ActiveOnionCount int             `json:"active_onion_count"`
	Nodes            []TorNodeStatus `json:"nodes"`
	PeerErrors       []TorPeerError  `json:"peer_errors,omitempty"`
}

// TorController abstracts the pure-Go Tor manager (internal/tor) for key generation/import,
// sovereignty-aware key distribution/scrubbing, and fleet status fan-out.
type TorController interface {
	GenerateAndStoreKey(ctx context.Context, svc *pb.OnionServiceConfig) (onionAddr string, err error)
	ImportAndStoreKey(ctx context.Context, svc *pb.OnionServiceConfig, rawOrB64 string) (onionAddr string, err error)
	HasKey(serviceID string) bool
	ActiveNodeID(serviceID string) string
	ResolveOnionBalanceNodes(svc *pb.OnionServiceConfig) []string
	DeleteKey(ctx context.Context, serviceID string) error
	FleetStatus(ctx context.Context, node string) (TorFleetStatus, error)
}

// OnionServiceRequest is the JSON payload for POST /api/v1/tor/services and PUT /api/v1/tor/services/{id}.
// PrivateKeyB64 is strictly write-only and is never returned in any API response.
type OnionServiceRequest struct {
	ID                     string                    `json:"id,omitempty"`
	Name                   string                    `json:"name,omitempty"`
	Enabled                *bool                     `json:"enabled,omitempty"`
	BaseDomain             string                    `json:"base_domain"`
	DomainAliases          map[string]string         `json:"domain_aliases,omitempty"`
	AdvertiseOnionLocation *bool                     `json:"advertise_onion_location,omitempty"`
	RewriteResponseBodies  *bool                     `json:"rewrite_response_bodies,omitempty"`
	IncludeSubdomains      *bool                     `json:"include_subdomains,omitempty"`
	KeyMode                string                    `json:"key_mode,omitempty"`
	PrivateKeyB64          string                    `json:"private_key_b64,omitempty"`
	Sovereignty            *EdgeSovereigntyPolicyDTO `json:"sovereignty,omitempty"`
	SovereigntyGroupID     string                    `json:"sovereignty_group_id,omitempty"`
	ForceEmptyFleet        bool                      `json:"force_empty_fleet,omitempty"`
	OnionbalanceEnabled    *bool                     `json:"onionbalance_enabled,omitempty"`
	OnionbalanceNodes      []string                  `json:"onionbalance_nodes,omitempty"`
}

// OnionServiceDTO is the JSON response representation of a Tor v3 Onion Service.
// It intentionally contains no private key material.
type OnionServiceDTO struct {
	ID                     string                          `json:"id"`
	Name                   string                          `json:"name,omitempty"`
	Enabled                bool                            `json:"enabled"`
	OnionAddress           string                          `json:"onion_address"`
	BaseDomain             string                          `json:"base_domain"`
	DomainAliases          map[string]string               `json:"domain_aliases,omitempty"`
	AdvertiseOnionLocation bool                            `json:"advertise_onion_location"`
	RewriteResponseBodies  bool                            `json:"rewrite_response_bodies"`
	IncludeSubdomains      bool                            `json:"include_subdomains"`
	KeyVersion             uint64                          `json:"key_version"`
	HasKey                 bool                            `json:"has_key"`
	ActiveNodeID           string                          `json:"active_node_id,omitempty"`
	OnionbalanceEnabled    bool                            `json:"onionbalance_enabled"`
	OnionbalanceNodes      []string                        `json:"onionbalance_nodes,omitempty"`
	EffectiveBackendNodes  []string                        `json:"effective_backend_nodes,omitempty"`
	Sovereignty            *EdgeSovereigntyPolicyDTO       `json:"sovereignty,omitempty"`
	SovereigntyGroupID     string                          `json:"sovereignty_group_id,omitempty"`
	EffectiveSovereignty   *EffectiveSovereigntySummaryDTO `json:"effective_sovereignty,omitempty"`
	CreatedAt              string                          `json:"created_at,omitempty"`
	UpdatedAt              string                          `json:"updated_at,omitempty"`
}

func generateOnionServiceID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "onion_" + hex.EncodeToString(b[:])
}

func normalizeOnionDomainAliases(raw map[string]string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > 64 {
		return nil, fmt.Errorf("domain_aliases exceeds maximum of 64 entries")
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		label := strings.ToLower(strings.TrimSpace(k))
		target := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(v, ".")))
		if !onionAliasLabelRe.MatchString(label) {
			return nil, fmt.Errorf("invalid domain_aliases key %q: must be a valid DNS label", k)
		}
		if len(target) > 253 || !onionDomainHostRe.MatchString(target) {
			return nil, fmt.Errorf("invalid domain_aliases target %q for label %q", v, label)
		}
		out[label] = target
	}
	return out, nil
}

func (h *Handler) onionServiceToDTO(svc *pb.OnionServiceConfig) OnionServiceDTO {
	if svc == nil {
		return OnionServiceDTO{}
	}
	var aliases map[string]string
	if len(svc.DomainAliases) > 0 {
		aliases = make(map[string]string, len(svc.DomainAliases))
		for k, v := range svc.DomainAliases {
			aliases[k] = v
		}
	}
	var obNodes []string
	if len(svc.OnionbalanceNodes) > 0 {
		obNodes = make([]string, len(svc.OnionbalanceNodes))
		copy(obNodes, svc.OnionbalanceNodes)
	}
	eff := h.store.ResolveOnionSovereignty(svc)
	dto := OnionServiceDTO{
		ID:                     svc.Id,
		Name:                   svc.Name,
		Enabled:                svc.Enabled,
		OnionAddress:           svc.OnionAddress,
		BaseDomain:             svc.BaseDomain,
		DomainAliases:          aliases,
		AdvertiseOnionLocation: svc.AdvertiseOnionLocation,
		RewriteResponseBodies:  svc.RewriteResponseBodies,
		IncludeSubdomains:      svc.IncludeSubdomains,
		KeyVersion:             svc.KeyVersion,
		OnionbalanceEnabled:    svc.OnionbalanceEnabled,
		OnionbalanceNodes:      obNodes,
		Sovereignty:            sovereigntyPolicyToDTO(svc.Sovereignty),
		SovereigntyGroupID:     svc.SovereigntyGroupId,
		EffectiveSovereignty:   h.effectiveSovereigntySummary(eff, svc.BaseDomain),
	}
	if h.torController != nil {
		dto.HasKey = h.torController.HasKey(svc.Id)
		dto.ActiveNodeID = h.torController.ActiveNodeID(svc.Id)
		if svc.OnionbalanceEnabled {
			dto.EffectiveBackendNodes = h.torController.ResolveOnionBalanceNodes(svc)
		}
	}
	if svc.CreatedAt != nil {
		dto.CreatedAt = svc.CreatedAt.AsTime().UTC().Format(time.RFC3339)
	}
	if svc.UpdatedAt != nil {
		dto.UpdatedAt = svc.UpdatedAt.AsTime().UTC().Format(time.RFC3339)
	}
	return dto
}

func (h *Handler) validateOnionSovereignty(w http.ResponseWriter, req *OnionServiceRequest, baseDomain string) (*pb.EdgeSovereigntyPolicy, string, config.EffectiveSovereignty, bool) {
	policy, err := sovereigntyPolicyFromDTO(req.Sovereignty)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return nil, "", config.EffectiveSovereignty{}, false
	}
	groupID := strings.TrimSpace(req.SovereigntyGroupID)
	if groupID != "" {
		if _, exists := h.store.GetSovereigntyGroup(groupID); !exists {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown sovereignty_group_id %q", groupID))
			return nil, "", config.EffectiveSovereignty{}, false
		}
	}
	candidate := &pb.OnionServiceConfig{
		Id:                 req.ID,
		BaseDomain:         baseDomain,
		Sovereignty:        policy,
		SovereigntyGroupId: groupID,
	}
	eff := h.store.ResolveOnionSovereignty(candidate)
	if !h.checkZeroCompliantGuard(w, eff.Policy, req.ForceEmptyFleet) {
		return nil, "", config.EffectiveSovereignty{}, false
	}
	return policy, groupID, eff, true
}

func (h *Handler) validateOnionBalanceNodes(w http.ResponseWriter, raw []string, eff config.EffectiveSovereignty) ([]string, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	seen := make(map[string]struct{}, len(raw))
	dedup := make([]string, 0, len(raw))
	for _, entry := range raw {
		id := strings.TrimSpace(entry)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		dedup = append(dedup, id)
	}
	if len(dedup) == 0 {
		return nil, true
	}
	if len(dedup) > maxOnionBalanceNodes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("onionbalance_nodes exceeds maximum of %d nodes", maxOnionBalanceNodes))
		return nil, false
	}

	edges := h.store.ListEdgeNodes()
	edgeMap := make(map[string]*pb.EdgeNode, len(edges))
	for _, e := range edges {
		if e != nil && e.Id != "" {
			edgeMap[e.Id] = e
		}
	}

	for _, id := range dedup {
		node, ok := edgeMap[id]
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown edge node %q in onionbalance_nodes", id))
			return nil, false
		}
		if node.TorOnionEligible == pb.TriState_TRI_STATE_DISABLED {
			writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("edge node %q is not eligible for Tor onion hosting (tor_onion_eligible=disabled)", id))
			return nil, false
		}
		if compliant, reason := config.IsNodeCompliant(eff.Policy, node); !compliant {
			msg := fmt.Sprintf("edge node %q is excluded by the service's effective Edge Sovereignty policy", id)
			if reason != "" {
				msg = fmt.Sprintf("%s (%s)", msg, reason)
			}
			writeError(w, http.StatusUnprocessableEntity, msg)
			return nil, false
		}
	}
	return dedup, true
}

func (h *Handler) handleListTorServices(w http.ResponseWriter, r *http.Request) {
	svcs := h.store.ListOnionServices()
	sort.Slice(svcs, func(i, j int) bool { return svcs[i].Id < svcs[j].Id })
	res := make([]OnionServiceDTO, 0, len(svcs))
	for _, svc := range svcs {
		res = append(res, h.onionServiceToDTO(svc))
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleGetTorService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	svc, ok := h.store.GetOnionService(id)
	if !ok {
		writeError(w, http.StatusNotFound, "onion service not found")
		return
	}
	writeJSON(w, http.StatusOK, h.onionServiceToDTO(svc))
}

func (h *Handler) handleCreateTorService(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	var req OnionServiceRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	id := strings.ToLower(strings.TrimSpace(req.ID))
	if id == "" {
		id = generateOnionServiceID()
	} else if !onionServiceIDRe.MatchString(id) {
		writeError(w, http.StatusBadRequest, "id must match ^[a-z0-9][a-z0-9._-]{0,63}$")
		return
	}
	if _, exists := h.store.GetOnionService(id); exists {
		writeError(w, http.StatusConflict, "onion service already exists")
		return
	}

	name := strings.TrimSpace(req.Name)
	if len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name exceeds 128 characters")
		return
	}
	if name == "" {
		name = id
	}

	baseDomain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(req.BaseDomain, ".")))
	if baseDomain == "" || len(baseDomain) > 253 || !onionDomainHostRe.MatchString(baseDomain) {
		writeError(w, http.StatusBadRequest, "base_domain must be a valid domain name")
		return
	}

	aliases, err := normalizeOnionDomainAliases(req.DomainAliases)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	keyMode := strings.ToLower(strings.TrimSpace(req.KeyMode))
	rawKey := strings.TrimSpace(req.PrivateKeyB64)
	if keyMode == "" {
		if rawKey != "" {
			keyMode = "import"
		} else {
			keyMode = "generate"
		}
	}
	if keyMode != "generate" && keyMode != "import" {
		writeError(w, http.StatusBadRequest, "key_mode must be 'generate' or 'import'")
		return
	}
	if keyMode == "import" && rawKey == "" {
		writeError(w, http.StatusBadRequest, "private_key_b64 is required when key_mode is 'import'")
		return
	}

	req.ID = id
	policy, groupID, eff, ok := h.validateOnionSovereignty(w, &req, baseDomain)
	if !ok {
		return
	}
	obNodes, ok := h.validateOnionBalanceNodes(w, req.OnionbalanceNodes, eff)
	if !ok {
		return
	}

	if h.torController == nil {
		writeError(w, http.StatusServiceUnavailable, "tor manager is not initialized on this node")
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	advertise := true
	if req.AdvertiseOnionLocation != nil {
		advertise = *req.AdvertiseOnionLocation
	}
	rewrite := false
	if req.RewriteResponseBodies != nil {
		rewrite = *req.RewriteResponseBodies
	}
	includeSubs := true
	if req.IncludeSubdomains != nil {
		includeSubs = *req.IncludeSubdomains
	}
	obEnabled := false
	if req.OnionbalanceEnabled != nil {
		obEnabled = *req.OnionbalanceEnabled
	}

	now := timestamppb.Now()
	svc := &pb.OnionServiceConfig{
		Id:                     id,
		Name:                   name,
		Enabled:                enabled,
		BaseDomain:             baseDomain,
		DomainAliases:          aliases,
		AdvertiseOnionLocation: advertise,
		RewriteResponseBodies:  rewrite,
		IncludeSubdomains:      includeSubs,
		KeyVersion:             1,
		CreatedAt:              now,
		UpdatedAt:              now,
		Sovereignty:            policy,
		SovereigntyGroupId:     groupID,
		OnionbalanceEnabled:    obEnabled,
		OnionbalanceNodes:      obNodes,
	}

	var onionAddr string
	if keyMode == "import" {
		onionAddr, err = h.torController.ImportAndStoreKey(r.Context(), svc, rawKey)
	} else {
		onionAddr, err = h.torController.GenerateAndStoreKey(r.Context(), svc)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid tor v3 key: %v", err))
		return
	}
	onionAddr = strings.ToLower(strings.TrimSpace(onionAddr))

	if dup, exists := h.store.GetOnionServiceByAddress(onionAddr); exists && dup.Id != id {
		_ = h.torController.DeleteKey(r.Context(), id)
		writeError(w, http.StatusConflict, fmt.Sprintf("onion_address %s is already assigned to service %q", onionAddr, dup.Id))
		return
	}
	svc.OnionAddress = onionAddr

	if err := h.propose(pb.EntryType_ONION_SERVICE_UPSERT, svc); err != nil {
		_ = h.torController.DeleteKey(r.Context(), id)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, h.onionServiceToDTO(svc))
}

func (h *Handler) handleUpdateTorService(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	existing, ok := h.store.GetOnionService(id)
	if !ok {
		writeError(w, http.StatusNotFound, "onion service not found")
		return
	}

	var req OnionServiceRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	name := strings.TrimSpace(req.Name)
	if len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name exceeds 128 characters")
		return
	}
	if name == "" {
		name = existing.Name
	}

	baseDomain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(req.BaseDomain, ".")))
	if baseDomain == "" {
		baseDomain = existing.BaseDomain
	}
	if len(baseDomain) > 253 || !onionDomainHostRe.MatchString(baseDomain) {
		writeError(w, http.StatusBadRequest, "base_domain must be a valid domain name")
		return
	}

	aliases, err := normalizeOnionDomainAliases(req.DomainAliases)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	keyMode := strings.ToLower(strings.TrimSpace(req.KeyMode))
	rawKey := strings.TrimSpace(req.PrivateKeyB64)
	if keyMode != "" && keyMode != "generate" && keyMode != "import" {
		writeError(w, http.StatusBadRequest, "key_mode must be '', 'generate', or 'import'")
		return
	}
	if keyMode == "import" && rawKey == "" {
		writeError(w, http.StatusBadRequest, "private_key_b64 is required when key_mode is 'import'")
		return
	}
	if keyMode == "" && rawKey != "" {
		keyMode = "import"
	}

	req.ID = id
	policy, groupID, eff, ok := h.validateOnionSovereignty(w, &req, baseDomain)
	if !ok {
		return
	}

	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	advertise := existing.AdvertiseOnionLocation
	if req.AdvertiseOnionLocation != nil {
		advertise = *req.AdvertiseOnionLocation
	}
	rewrite := existing.RewriteResponseBodies
	if req.RewriteResponseBodies != nil {
		rewrite = *req.RewriteResponseBodies
	}
	includeSubs := existing.IncludeSubdomains
	if req.IncludeSubdomains != nil {
		includeSubs = *req.IncludeSubdomains
	}
	obEnabled := existing.OnionbalanceEnabled
	if req.OnionbalanceEnabled != nil {
		obEnabled = *req.OnionbalanceEnabled
	}
	var obNodes []string
	if req.OnionbalanceNodes != nil {
		obNodes, ok = h.validateOnionBalanceNodes(w, req.OnionbalanceNodes, eff)
		if !ok {
			return
		}
	} else if len(existing.OnionbalanceNodes) > 0 {
		if obEnabled {
			obNodes, ok = h.validateOnionBalanceNodes(w, existing.OnionbalanceNodes, eff)
			if !ok {
				return
			}
		} else {
			obNodes = make([]string, len(existing.OnionbalanceNodes))
			copy(obNodes, existing.OnionbalanceNodes)
		}
	}

	svc := &pb.OnionServiceConfig{
		Id:                     id,
		Name:                   name,
		Enabled:                enabled,
		OnionAddress:           existing.OnionAddress,
		BaseDomain:             baseDomain,
		DomainAliases:          aliases,
		AdvertiseOnionLocation: advertise,
		RewriteResponseBodies:  rewrite,
		IncludeSubdomains:      includeSubs,
		KeyVersion:             existing.KeyVersion,
		CreatedAt:              existing.CreatedAt,
		UpdatedAt:              timestamppb.Now(),
		Sovereignty:            policy,
		SovereigntyGroupId:     groupID,
		OnionbalanceEnabled:    obEnabled,
		OnionbalanceNodes:      obNodes,
	}

	if keyMode != "" {
		if h.torController == nil {
			writeError(w, http.StatusServiceUnavailable, "tor manager is not initialized on this node")
			return
		}
		var newAddr string
		if keyMode == "import" {
			newAddr, err = h.torController.ImportAndStoreKey(r.Context(), svc, rawKey)
		} else {
			newAddr, err = h.torController.GenerateAndStoreKey(r.Context(), svc)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid tor v3 key: %v", err))
			return
		}
		newAddr = strings.ToLower(strings.TrimSpace(newAddr))
		if dup, exists := h.store.GetOnionServiceByAddress(newAddr); exists && dup.Id != id {
			writeError(w, http.StatusConflict, fmt.Sprintf("onion_address %s is already assigned to service %q", newAddr, dup.Id))
			return
		}
		svc.OnionAddress = newAddr
		svc.KeyVersion = existing.KeyVersion + 1
	}

	if err := h.propose(pb.EntryType_ONION_SERVICE_UPSERT, svc); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, h.onionServiceToDTO(svc))
}

func (h *Handler) handleDeleteTorService(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, ok := h.store.GetOnionService(id); !ok {
		writeError(w, http.StatusNotFound, "onion service not found")
		return
	}
	if err := h.propose(pb.EntryType_ONION_SERVICE_DELETE, &pb.OnionServiceConfig{Id: id}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if h.torController != nil {
		_ = h.torController.DeleteKey(r.Context(), id)
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "deleted",
		"id":     id,
	})
}

func (h *Handler) handleTorStatus(w http.ResponseWriter, r *http.Request) {
	nodeParam := strings.TrimSpace(r.URL.Query().Get("node"))
	if nodeParam == "" {
		nodeParam = "all"
	}

	g := h.store.GetGlobalSettings()
	exitListEnabled := g == nil || g.TorExitListEnabled != pb.TriState_TRI_STATE_DISABLED

	if h.torController == nil {
		edges := h.store.ListEdgeNodes()
		sort.Slice(edges, func(i, j int) bool { return edges[i].Id < edges[j].Id })
		nodes := make([]TorNodeStatus, 0, len(edges))
		for _, e := range edges {
			if nodeParam != "all" && e.Id != nodeParam {
				continue
			}
			nodes = append(nodes, TorNodeStatus{
				NodeID:           e.Id,
				TorOnionEligible: formatTriState(e.TorOnionEligible),
				Connected:        false,
				ActiveServices:   []TorServiceStatus{},
				Error:            "tor manager not initialized",
			})
		}
		writeJSON(w, http.StatusOK, TorFleetStatus{
			ExitListEnabled: exitListEnabled,
			TotalNodes:      len(nodes),
			Nodes:           nodes,
		})
		return
	}

	status, err := h.torController.FleetStatus(r.Context(), nodeParam)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	status.ExitListEnabled = exitListEnabled
	if status.Nodes == nil {
		status.Nodes = []TorNodeStatus{}
	}
	for i := range status.Nodes {
		if status.Nodes[i].ActiveServices == nil {
			status.Nodes[i].ActiveServices = []TorServiceStatus{}
		}
		if status.Nodes[i].TorOnionEligible == "" {
			if edge, ok := h.store.GetEdgeNode(status.Nodes[i].NodeID); ok {
				status.Nodes[i].TorOnionEligible = formatTriState(edge.TorOnionEligible)
			}
		}
	}
	writeJSON(w, http.StatusOK, status)
}
