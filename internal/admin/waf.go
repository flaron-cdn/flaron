package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/waf"
)

var (
	wafExclusionDomainRe   = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	wafForbiddenRuleDirect = regexp.MustCompile(`(?i)(^|[\s;"])(include|@inspectfile|@pmfromfile|@ipmatchfromfile|secauditlog|secauditlogtype|secdebuglog|secremoterules|secunicodemapfile)\b`)
)

func validateWAFConfigRequest(req *WAFConfigRequest) error {
	if req.DefaultParanoiaLevel < 0 || req.DefaultParanoiaLevel > 4 {
		return fmt.Errorf("default_paranoia_level must be between 0 and 4")
	}
	if req.DefaultMaxBodyBytes < 0 {
		return fmt.Errorf("default_max_body_bytes must be >= 0")
	}
	if len(req.CustomRules) > 256 {
		return fmt.Errorf("custom_rules cannot exceed 256 entries")
	}
	for i, rule := range req.CustomRules {
		if strings.ContainsRune(rule, 0) {
			return fmt.Errorf("custom_rules[%d] contains null byte", i)
		}
		if wafForbiddenRuleDirect.MatchString(rule) {
			return fmt.Errorf("custom_rules[%d] contains a forbidden filesystem or remote directive", i)
		}
	}
	if err := waf.ValidateCustomRules(req.CustomRules); err != nil {
		return err
	}
	for i, e := range req.Exclusions {
		d := strings.ToLower(strings.TrimSpace(e.Domain))
		if d != "" && d != "*" && !wafExclusionDomainRe.MatchString(d) {
			return fmt.Errorf("exclusions[%d]: invalid domain %q", i, e.Domain)
		}
		if len(e.RuleIDs) == 0 {
			return fmt.Errorf("exclusions[%d]: at least one rule_id is required", i)
		}
		for _, id := range e.RuleIDs {
			if id <= 0 {
				return fmt.Errorf("exclusions[%d]: rule_id must be positive", i)
			}
		}
	}
	return nil
}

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
	DefaultMaxBodyBytes  int64                  `json:"default_max_body_bytes,omitempty"`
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
	DefaultMaxBodyBytes  int64                 `json:"default_max_body_bytes,omitempty"`
	Exclusions           []WAFExclusionRequest `json:"exclusions"`
	CustomRules          []string              `json:"custom_rules"`
}

func wafConfigToResponse(w *pb.WAFConfig) WAFConfigResponse {
	resp := WAFConfigResponse{
		GlobalEnabled:        w.GlobalEnabled,
		DefaultParanoiaLevel: w.DefaultParanoiaLevel,
		DefaultMaxBodyBytes:  w.DefaultMaxBodyBytes,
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

	if err := validateWAFConfigRequest(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg := &pb.WAFConfig{
		GlobalEnabled:        req.GlobalEnabled,
		DefaultParanoiaLevel: req.DefaultParanoiaLevel,
		DefaultMaxBodyBytes:  req.DefaultMaxBodyBytes,
		CustomRules:          req.CustomRules,
	}
	if len(req.Exclusions) > 0 {
		cfg.Exclusions = make([]*pb.WAFExclusion, len(req.Exclusions))
		for i, e := range req.Exclusions {
			cfg.Exclusions[i] = &pb.WAFExclusion{
				Domain:  strings.ToLower(strings.TrimSpace(e.Domain)),
				RuleIds: e.RuleIDs,
				Reason:  strings.TrimSpace(e.Reason),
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
		h.logger.Error("waf reload failed", "error", err)
		writeError(w, http.StatusInternalServerError, "waf reload failed")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}
