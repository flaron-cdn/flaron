package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// WAFReloader reloads the WAF engine rules.
type WAFReloader interface {
	Reload() error
}

type WAFExclusionResponse struct {
	Domain  string  `json:"domain"`
	RuleIDs []int32 `json:"rule_ids,omitempty"`
	Reason  string  `json:"reason,omitempty"`
}

type WAFConfigResponse struct {
	GlobalEnabled        bool                   `json:"global_enabled"`
	DefaultParanoiaLevel int32                  `json:"default_paranoia_level"`
	Exclusions           []WAFExclusionResponse `json:"exclusions"`
	CustomRules          []string               `json:"custom_rules"`
}

type WAFExclusionRequest struct {
	Domain  string  `json:"domain"`
	RuleIDs []int32 `json:"rule_ids"`
	Reason  string  `json:"reason"`
}

type WAFConfigRequest struct {
	GlobalEnabled        bool                  `json:"global_enabled"`
	DefaultParanoiaLevel int32                 `json:"default_paranoia_level"`
	Exclusions           []WAFExclusionRequest `json:"exclusions"`
	CustomRules          []string              `json:"custom_rules"`
}

func wafConfigToResponse(w *pb.WAFConfig) WAFConfigResponse {
	resp := WAFConfigResponse{
		GlobalEnabled:        w.GlobalEnabled,
		DefaultParanoiaLevel: w.DefaultParanoiaLevel,
		Exclusions:           make([]WAFExclusionResponse, 0, len(w.Exclusions)),
		CustomRules:          w.CustomRules,
	}
	if resp.CustomRules == nil {
		resp.CustomRules = []string{}
	}
	for _, e := range w.Exclusions {
		resp.Exclusions = append(resp.Exclusions, WAFExclusionResponse{
			Domain:  e.Domain,
			RuleIDs: e.RuleIds,
			Reason:  e.Reason,
		})
	}
	return resp
}

func (h *Handler) handleGetWAFConfig(w http.ResponseWriter, r *http.Request) {
	cfg := h.store.GetWAFConfig()
	if cfg == nil {
		cfg = &pb.WAFConfig{}
	}
	writeJSON(w, http.StatusOK, wafConfigToResponse(cfg))
}

func (h *Handler) handleUpdateWAFConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req WAFConfigRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	cfg := &pb.WAFConfig{
		GlobalEnabled:        req.GlobalEnabled,
		DefaultParanoiaLevel: req.DefaultParanoiaLevel,
		CustomRules:          req.CustomRules,
	}
	if len(req.Exclusions) > 0 {
		cfg.Exclusions = make([]*pb.WAFExclusion, len(req.Exclusions))
		for i, e := range req.Exclusions {
			cfg.Exclusions[i] = &pb.WAFExclusion{
				Domain:  e.Domain,
				RuleIds: e.RuleIDs,
				Reason:  e.Reason,
			}
		}
	}

	if err := h.propose(pb.EntryType_WAF_RULE_UPDATE, cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, wafConfigToResponse(cfg))
}

func (h *Handler) handleWAFReload(w http.ResponseWriter, r *http.Request) {
	if h.wafReloader == nil || reflect.ValueOf(h.wafReloader).IsNil() {
		writeError(w, http.StatusNotImplemented, "waf not configured")
		return
	}

	if err := h.wafReloader.Reload(); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("waf reload: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}
