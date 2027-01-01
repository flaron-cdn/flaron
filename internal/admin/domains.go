package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/waf"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type ExtraPortResponse struct {
	Port       int32  `json:"port"`
	OriginPort int32  `json:"origin_port,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

type HealthCheckResponse struct {
	Path             string `json:"path,omitempty"`
	IntervalSeconds  int32  `json:"interval_seconds,omitempty"`
	TimeoutSeconds   int32  `json:"timeout_seconds,omitempty"`
	FailureThreshold int32  `json:"failure_threshold,omitempty"`
}

type BucketCapabilityDTO struct {
	CanRead   bool `json:"can_read"`
	CanWrite  bool `json:"can_write"`
	CanList   bool `json:"can_list"`
	CanDelete bool `json:"can_delete"`
}

type BucketBindingDTO struct {
	LogicalName        string               `json:"logical_name"`
	BucketID           string               `json:"bucket_id"`
	Capabilities       *BucketCapabilityDTO `json:"capabilities,omitempty"`
	QuotaBytes         int64                `json:"quota_bytes,omitempty"`
	MaxObjectSizeBytes int32                `json:"max_object_size_bytes,omitempty"`
}

type DomainResponse struct {
	Domain                     string                          `json:"domain"`
	Origin                     string                          `json:"origin"`
	Websocket                  bool                            `json:"websocket,omitempty"`
	WafEnabled                 bool                            `json:"waf_enabled,omitempty"`
	WafParanoiaLevel           int32                           `json:"waf_paranoia_level,omitempty"`
	WafDetectionOnly           bool                            `json:"waf_detection_only,omitempty"`
	WafMaxBodyBytes            int64                           `json:"waf_max_body_bytes,omitempty"`
	WafCustomRules             []string                        `json:"waf_custom_rules,omitempty"`
	WafBodyBypassPrefixes      []string                        `json:"waf_body_bypass_prefixes,omitempty"`
	WafBodyLimitAction         string                          `json:"waf_body_limit_action,omitempty"`
	CacheEnabled               bool                            `json:"cache_enabled,omitempty"`
	ProbeInject                bool                            `json:"probe_inject,omitempty"`
	ProbeInjectExcludePrefixes []string                        `json:"probe_inject_exclude_prefixes,omitempty"`
	MaxBodyBytes               int64                           `json:"max_body_bytes,omitempty"`
	ProxyTimeoutSeconds        int32                           `json:"proxy_timeout_seconds,omitempty"`
	AcmeStaging                string                          `json:"acme_staging,omitempty"`
	AcmeChallengeMode          string                          `json:"acme_challenge_mode,omitempty"`
	ACMEHTTP01Passthrough      bool                            `json:"acme_http01_passthrough,omitempty"`
	ACMEHTTP01Port             int32                           `json:"acme_http01_port,omitempty"`
	SecurityHeaders            *SecurityHeadersDTO             `json:"security_headers,omitempty"`
	Ipv6Preferred              bool                            `json:"ipv6_preferred,omitempty"`
	RedirectTo                 string                          `json:"redirect_to,omitempty"`
	RedirectStatus             int32                           `json:"redirect_status,omitempty"`
	Wildcard                   bool                            `json:"wildcard,omitempty"`
	ExtraPorts                 []ExtraPortResponse             `json:"extra_ports,omitempty"`
	HealthCheck                *HealthCheckResponse            `json:"health_check,omitempty"`
	AllowedEdges               []string                        `json:"allowed_edges,omitempty"`
	BucketBindings             []BucketBindingDTO              `json:"bucket_bindings,omitempty"`
	ShieldEnabled              bool                            `json:"shield_enabled,omitempty"`
	ShieldMode                 string                          `json:"shield_mode,omitempty"`
	CORSEnabled                bool                            `json:"cors_enabled,omitempty"`
	CORSLearning               bool                            `json:"cors_learning,omitempty"`
	HaloEnabled                bool                            `json:"halo_enabled,omitempty"`
	NebulaEnabled              bool                            `json:"nebula_enabled,omitempty"`
	PasswordConfig             *DomainPasswordConfigDTO        `json:"password_config,omitempty"`
	CometProfile               string                          `json:"comet_profile,omitempty"`
	CometPathPrefixes          []string                        `json:"comet_path_prefixes,omitempty"`
	Sovereignty                *EdgeSovereigntyPolicyDTO       `json:"sovereignty,omitempty"`
	SovereigntyGroupID         string                          `json:"sovereignty_group_id,omitempty"`
	EffectiveSovereignty       *EffectiveSovereigntySummaryDTO `json:"effective_sovereignty,omitempty"`
	HasCert                    bool                            `json:"has_cert,omitempty"`
	CreatedAt                  string                          `json:"created_at,omitempty"`
	UpdatedAt                  string                          `json:"updated_at,omitempty"`
}

type ExtraPortRequest struct {
	Port       int32  `json:"port"`
	OriginPort int32  `json:"origin_port,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

type HealthCheckRequest struct {
	Path             string `json:"path,omitempty"`
	IntervalSeconds  int32  `json:"interval_seconds,omitempty"`
	TimeoutSeconds   int32  `json:"timeout_seconds,omitempty"`
	FailureThreshold int32  `json:"failure_threshold,omitempty"`
}

type DomainRequest struct {
	Domain                     string                    `json:"domain"`
	Origin                     string                    `json:"origin"`
	Websocket                  bool                      `json:"websocket"`
	WafEnabled                 bool                      `json:"waf_enabled"`
	WafParanoiaLevel           int32                     `json:"waf_paranoia_level"`
	WafDetectionOnly           bool                      `json:"waf_detection_only"`
	WafMaxBodyBytes            int64                     `json:"waf_max_body_bytes,omitempty"`
	WafCustomRules             []string                  `json:"waf_custom_rules,omitempty"`
	WafBodyBypassPrefixes      []string                  `json:"waf_body_bypass_prefixes,omitempty"`
	WafBodyLimitAction         string                    `json:"waf_body_limit_action,omitempty"`
	CacheEnabled               bool                      `json:"cache_enabled"`
	ProbeInject                bool                      `json:"probe_inject"`
	ProbeInjectExcludePrefixes []string                  `json:"probe_inject_exclude_prefixes"`
	MaxBodyBytes               int64                     `json:"max_body_bytes"`
	ProxyTimeoutSeconds        int32                     `json:"proxy_timeout_seconds,omitempty"`
	AcmeStaging                string                    `json:"acme_staging,omitempty"`
	AcmeChallengeMode          string                    `json:"acme_challenge_mode,omitempty"`
	ACMEHTTP01Passthrough      bool                      `json:"acme_http01_passthrough,omitempty"`
	ACMEHTTP01Port             int32                     `json:"acme_http01_port,omitempty"`
	SecurityHeaders            *SecurityHeadersDTO       `json:"security_headers,omitempty"`
	Ipv6Preferred              bool                      `json:"ipv6_preferred"`
	RedirectTo                 string                    `json:"redirect_to"`
	RedirectStatus             int32                     `json:"redirect_status"`
	ExtraPorts                 []ExtraPortRequest        `json:"extra_ports"`
	HealthCheck                *HealthCheckRequest       `json:"health_check"`
	AllowedEdges               []string                  `json:"allowed_edges"`
	BucketBindings             []BucketBindingDTO        `json:"bucket_bindings,omitempty"`
	CometProfile               string                    `json:"comet_profile,omitempty"`
	CometPathPrefixes          []string                  `json:"comet_path_prefixes,omitempty"`
	Sovereignty                *EdgeSovereigntyPolicyDTO `json:"sovereignty,omitempty"`
	SovereigntyGroupID         string                    `json:"sovereignty_group_id,omitempty"`
	ForceEmptyFleet            bool                      `json:"force_empty_fleet,omitempty"`
	PasswordConfig             *DomainPasswordConfigDTO  `json:"password_config,omitempty"`
}

type BulkDomainUpdateRequest struct {
	Domains       []string `json:"domains"`
	WafEnabled    *bool    `json:"waf_enabled,omitempty"`
	CacheEnabled  *bool    `json:"cache_enabled,omitempty"`
	ProbeInject   *bool    `json:"probe_inject,omitempty"`
	ShieldEnabled *bool    `json:"shield_enabled,omitempty"`
	ShieldMode    *string  `json:"shield_mode,omitempty"`
}

type BulkDomainUpdateResponse struct {
	Updated []string          `json:"updated"`
	Errors  map[string]string `json:"errors,omitempty"`
}

func (h *Handler) domainToResponse(d *pb.DomainConfig) DomainResponse {
	resp := DomainResponse{
		Domain:                     d.Domain,
		Origin:                     d.Origin,
		Websocket:                  d.Websocket,
		WafEnabled:                 d.WafEnabled,
		WafParanoiaLevel:           d.WafParanoiaLevel,
		WafDetectionOnly:           d.WafDetectionOnly,
		WafMaxBodyBytes:            d.WafMaxBodyBytes,
		WafCustomRules:             d.WafCustomRules,
		WafBodyBypassPrefixes:      d.WafBodyBypassPrefixes,
		WafBodyLimitAction:         d.WafBodyLimitAction,
		CacheEnabled:               d.CacheEnabled,
		ProbeInject:                d.ProbeInject,
		ProbeInjectExcludePrefixes: d.ProbeInjectExcludePrefixes,
		MaxBodyBytes:               d.MaxBodyBytes,
		ProxyTimeoutSeconds:        d.ProxyTimeoutSeconds,
		AcmeStaging:                formatTriState(d.AcmeStaging),
		AcmeChallengeMode:          d.AcmeChallengeMode,
		ACMEHTTP01Passthrough:      d.AcmeHttp01Passthrough,
		ACMEHTTP01Port:             d.AcmeHttp01Port,
		SecurityHeaders:            securityHeadersToDTO(d.SecurityHeaders),
		Ipv6Preferred:              d.Ipv6Preferred,
		RedirectTo:                 d.RedirectTo,
		RedirectStatus:             d.RedirectStatus,
		Wildcard:                   d.Wildcard,
		AllowedEdges:               d.AllowedEdges,
		ShieldEnabled:              d.GetShield().GetEnabled(),
		ShieldMode:                 d.GetShield().GetMode(),
		CORSEnabled:                d.GetCorsPolicy().GetEnabled(),
		CORSLearning:               d.GetCorsPolicy().GetLearningMode(),
		HaloEnabled:                d.GetHalo().GetEnabled(),
		NebulaEnabled:              d.GetNebula().GetEnabled(),
		PasswordConfig:             domainPasswordConfigToDTO(d.PasswordConfig),
		CometProfile:               d.CometProfile,
		CometPathPrefixes:          d.CometPathPrefixes,
		Sovereignty:                sovereigntyPolicyToDTO(d.Sovereignty),
		SovereigntyGroupID:         d.SovereigntyGroupId,
		EffectiveSovereignty:       h.effectiveSovereigntyForDomain(d),
	}
	if h != nil && h.store != nil {
		_, resp.HasCert = h.store.GetCertMeta(d.Domain)
	}
	if d.CreatedAt != nil {
		resp.CreatedAt = d.CreatedAt.AsTime().UTC().Format(time.RFC3339)
	}
	if d.UpdatedAt != nil {
		resp.UpdatedAt = d.UpdatedAt.AsTime().UTC().Format(time.RFC3339)
	}

	if len(d.ExtraPorts) > 0 {
		resp.ExtraPorts = make([]ExtraPortResponse, len(d.ExtraPorts))
		for i, ep := range d.ExtraPorts {
			resp.ExtraPorts[i] = ExtraPortResponse{
				Port:       ep.Port,
				OriginPort: ep.OriginPort,
				Protocol:   ep.Protocol,
			}
		}
	}

	if d.HealthCheck != nil {
		resp.HealthCheck = &HealthCheckResponse{
			Path:             d.HealthCheck.Path,
			IntervalSeconds:  d.HealthCheck.IntervalSeconds,
			TimeoutSeconds:   d.HealthCheck.TimeoutSeconds,
			FailureThreshold: d.HealthCheck.FailureThreshold,
		}
	}

	if len(d.BucketBindings) > 0 {
		resp.BucketBindings = make([]BucketBindingDTO, len(d.BucketBindings))
		for i, b := range d.BucketBindings {
			dto := BucketBindingDTO{
				LogicalName:        b.LogicalName,
				BucketID:           b.BucketId,
				QuotaBytes:         b.QuotaBytes,
				MaxObjectSizeBytes: b.MaxObjectSizeBytes,
			}
			if b.Capabilities != nil {
				dto.Capabilities = &BucketCapabilityDTO{
					CanRead:   b.Capabilities.CanRead,
					CanWrite:  b.Capabilities.CanWrite,
					CanList:   b.Capabilities.CanList,
					CanDelete: b.Capabilities.CanDelete,
				}
			}
			resp.BucketBindings[i] = dto
		}
	}

	return resp
}

func bucketBindingsFromDTO(in []BucketBindingDTO) []*pb.BucketBinding {
	out := make([]*pb.BucketBinding, 0, len(in))
	for _, b := range in {
		pbBind := &pb.BucketBinding{
			LogicalName:        strings.TrimSpace(b.LogicalName),
			BucketId:           strings.TrimSpace(b.BucketID),
			QuotaBytes:         b.QuotaBytes,
			MaxObjectSizeBytes: b.MaxObjectSizeBytes,
		}
		if b.Capabilities != nil {
			pbBind.Capabilities = &pb.BucketCapability{
				CanRead:   b.Capabilities.CanRead,
				CanWrite:  b.Capabilities.CanWrite,
				CanList:   b.Capabilities.CanList,
				CanDelete: b.Capabilities.CanDelete,
			}
		}
		out = append(out, pbBind)
	}
	return out
}

func validateDomainWAFCustomRules(rules []string) error {
	if len(rules) == 0 {
		return nil
	}
	if len(rules) > 256 {
		return fmt.Errorf("waf_custom_rules cannot exceed 256 entries")
	}
	for i, rule := range rules {
		if strings.ContainsRune(rule, 0) {
			return fmt.Errorf("waf_custom_rules[%d] contains null byte", i)
		}
		if wafForbiddenRuleDirect.MatchString(rule) {
			return fmt.Errorf("waf_custom_rules[%d] contains a forbidden filesystem or remote directive", i)
		}
	}
	return waf.ValidateCustomRules(rules)
}

func validateWAFBodyBypassPrefixes(prefixes []string) ([]string, error) {
	if len(prefixes) == 0 {
		return nil, nil
	}
	if len(prefixes) > 64 {
		return nil, fmt.Errorf("waf_body_bypass_prefixes cannot exceed 64 entries")
	}
	seen := make(map[string]struct{}, len(prefixes))
	out := make([]string, 0, len(prefixes))
	for i, raw := range prefixes {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if strings.ContainsRune(p, 0) || strings.Contains(p, "\\") || strings.Contains(p, "..") {
			return nil, fmt.Errorf("waf_body_bypass_prefixes[%d] contains invalid path characters", i)
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("waf_body_bypass_prefixes[%d] must start with /", i)
		}
		if len(p) > 1 {
			p = strings.TrimRight(p, "/")
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

func validateWAFBodyLimitAction(action string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(action))
	switch a {
	case "", waf.BodyLimitActionReject, waf.BodyLimitActionSkip:
		return a, nil
	default:
		return "", fmt.Errorf("waf_body_limit_action must be 'reject' or 'skip'")
	}
}

func validateACMEChallengeMode(mode string, isWildcard bool) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case "", "auto":
		return "", nil
	case "dns01":
		return "dns01", nil
	case "http01":
		if isWildcard {
			return "", fmt.Errorf("acme_challenge_mode 'http01' cannot be used with wildcard domains; use 'auto' or 'dns01'")
		}
		return "http01", nil
	default:
		return "", fmt.Errorf("acme_challenge_mode must be 'auto', 'dns01', or 'http01'")
	}
}

func domainFromRequest(req *DomainRequest) (*pb.DomainConfig, error) {
	if req.WafParanoiaLevel < 0 || req.WafParanoiaLevel > 4 {
		return nil, fmt.Errorf("waf_paranoia_level must be between 0 and 4")
	}
	if req.MaxBodyBytes < 0 {
		return nil, fmt.Errorf("max_body_bytes must be >= 0")
	}
	if req.WafMaxBodyBytes < 0 {
		return nil, fmt.Errorf("waf_max_body_bytes must be >= 0")
	}
	if req.ProxyTimeoutSeconds < 0 {
		return nil, fmt.Errorf("proxy_timeout_seconds must be >= 0")
	}
	acmeStaging, err := parseTriState(req.AcmeStaging)
	if err != nil {
		return nil, fmt.Errorf("acme_staging: %w", err)
	}
	isWildcard := strings.HasPrefix(strings.TrimSpace(req.Domain), "*.")
	acmeChallengeMode, err := validateACMEChallengeMode(req.AcmeChallengeMode, isWildcard)
	if err != nil {
		return nil, err
	}
	secHeaders, err := securityHeadersFromDTO(req.SecurityHeaders)
	if err != nil {
		return nil, err
	}
	if err := validateDomainWAFCustomRules(req.WafCustomRules); err != nil {
		return nil, err
	}
	wafBypassPrefixes, err := validateWAFBodyBypassPrefixes(req.WafBodyBypassPrefixes)
	if err != nil {
		return nil, err
	}
	wafBodyLimitAction, err := validateWAFBodyLimitAction(req.WafBodyLimitAction)
	if err != nil {
		return nil, err
	}
	sovereignty, err := sovereigntyPolicyFromDTO(req.Sovereignty)
	if err != nil {
		return nil, err
	}

	cometProfile := strings.ToLower(strings.TrimSpace(req.CometProfile))
	var cometPrefixes []string
	if len(req.CometPathPrefixes) > 0 {
		seen := make(map[string]struct{}, len(req.CometPathPrefixes))
		for _, rawPrefix := range req.CometPathPrefixes {
			p, err := normalizeCometPathPrefix(rawPrefix)
			if err != nil {
				return nil, fmt.Errorf("comet_path_prefixes: %w", err)
			}
			if p == "" {
				continue
			}
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			cometPrefixes = append(cometPrefixes, p)
		}
	}

	if req.ACMEHTTP01Port < 0 || req.ACMEHTTP01Port > 65535 {
		return nil, fmt.Errorf("acme_http01_port must be between 0 and 65535")
	}

	d := &pb.DomainConfig{
		Domain:                     req.Domain,
		Origin:                     req.Origin,
		Websocket:                  req.Websocket,
		WafEnabled:                 req.WafEnabled,
		WafParanoiaLevel:           req.WafParanoiaLevel,
		WafDetectionOnly:           req.WafDetectionOnly,
		WafMaxBodyBytes:            req.WafMaxBodyBytes,
		WafCustomRules:             req.WafCustomRules,
		WafBodyBypassPrefixes:      wafBypassPrefixes,
		WafBodyLimitAction:         wafBodyLimitAction,
		CacheEnabled:               req.CacheEnabled,
		ProbeInject:                req.ProbeInject,
		ProbeInjectExcludePrefixes: req.ProbeInjectExcludePrefixes,
		MaxBodyBytes:               req.MaxBodyBytes,
		ProxyTimeoutSeconds:        req.ProxyTimeoutSeconds,
		AcmeStaging:                acmeStaging,
		AcmeChallengeMode:          acmeChallengeMode,
		AcmeHttp01Passthrough:      req.ACMEHTTP01Passthrough,
		AcmeHttp01Port:             req.ACMEHTTP01Port,
		SecurityHeaders:            secHeaders,
		Ipv6Preferred:              req.Ipv6Preferred,
		RedirectTo:                 req.RedirectTo,
		RedirectStatus:             req.RedirectStatus,
		Wildcard:                   strings.HasPrefix(req.Domain, "*."),
		AllowedEdges:               req.AllowedEdges,
		CometProfile:               cometProfile,
		CometPathPrefixes:          cometPrefixes,
		Sovereignty:                sovereignty,
		SovereigntyGroupId:         strings.TrimSpace(req.SovereigntyGroupID),
	}

	if len(req.ExtraPorts) > 0 {
		d.ExtraPorts = make([]*pb.ExtraPort, len(req.ExtraPorts))
		for i, ep := range req.ExtraPorts {
			d.ExtraPorts[i] = &pb.ExtraPort{
				Port:       ep.Port,
				OriginPort: ep.OriginPort,
				Protocol:   ep.Protocol,
			}
		}
	}

	if req.HealthCheck != nil {
		hc, err := validateHealthCheckRequest(req.HealthCheck)
		if err != nil {
			return nil, err
		}
		d.HealthCheck = hc
	}

	if req.BucketBindings != nil {
		d.BucketBindings = bucketBindingsFromDTO(req.BucketBindings)
	}

	return d, nil
}

func (h *Handler) handleListDomains(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	domains := h.store.ListDomains()

	result := make([]DomainResponse, 0, len(domains))
	for _, d := range domains {
		if info.CanAccessDomain(d.Domain) {
			result = append(result, h.domainToResponse(d))
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetDomain(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)

	if !info.CanAccessDomain(domainName) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	d, ok := h.store.GetDomain(domainName)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	writeJSON(w, http.StatusOK, h.domainToResponse(d))
}

func (h *Handler) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req DomainRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(req.Domain) {
		writeError(w, http.StatusForbidden, "access denied for domain")
		return
	}

	// Prevent overwriting existing domains via POST (which would wipe admin-managed
	// Halo/Shield/Nebula/CachePolicy sub-configs) (CRIT-09).
	if _, exists := h.store.GetDomain(req.Domain); exists {
		writeError(w, http.StatusConflict, "domain already exists")
		return
	}

	// Restrict admin-only routing primitives for non-admin operators (CRIT-09):
	// bucket_bindings and waf_custom_rules require full admin; extra_ports,
	// sovereignty, and unknown-origin checks allow manage or admin scope.
	if !info.IsAdmin() {
		if len(req.BucketBindings) > 0 {
			writeError(w, http.StatusForbidden, "admin role required to configure bucket_bindings")
			return
		}
		if len(req.WafCustomRules) > 0 {
			writeError(w, http.StatusForbidden, "admin role required to configure waf_custom_rules")
			return
		}
	}
	if !info.CanManage() {
		if len(req.ExtraPorts) > 0 {
			writeError(w, http.StatusForbidden, "manage or admin scope required to configure extra_ports")
			return
		}
		if (req.Sovereignty != nil && strings.TrimSpace(req.Sovereignty.Mode) != "") || strings.TrimSpace(req.SovereigntyGroupID) != "" {
			writeError(w, http.StatusForbidden, "manage or admin scope required to configure sovereignty policy")
			return
		}
		if req.PasswordConfig != nil {
			writeError(w, http.StatusForbidden, "manage or admin scope required to configure password_config")
			return
		}
		if req.Origin != "" {
			if _, ok := h.store.GetOrigin(req.Origin); !ok {
				writeError(w, http.StatusBadRequest, "origin must reference an existing named origin")
				return
			}
		}
	}

	now := timestamppb.Now()
	domain, err := domainFromRequest(&req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if domain.CometProfile != "" {
		if _, ok := h.store.GetCometProfile(domain.CometProfile); !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("comet_profile %q not found", domain.CometProfile))
			return
		}
	}
	if _, err := validateSovereigntyGroupRef(h.store, domain.SovereigntyGroupId); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if effPol, err := h.effectivePolicyForCheck(domain.Sovereignty, domain.SovereigntyGroupId); err == nil {
		if !h.checkZeroCompliantGuard(w, effPol, req.ForceEmptyFleet) {
			return
		}
	}
	if req.PasswordConfig != nil {
		pc, err := buildDomainPasswordConfig(req.PasswordConfig, nil)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		domain.PasswordConfig = pc
	}
	domain.CreatedAt = now
	domain.UpdatedAt = now

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, domain); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.autoCreateDYNA(req.Domain, info)

	if h.certCheckTrigger != nil {
		h.certCheckTrigger()
	}

	writeJSON(w, http.StatusCreated, h.domainToResponse(domain))
}

func (h *Handler) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domainName := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)

	if !info.CanAccessDomain(domainName) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	existing, ok := h.store.GetDomain(domainName)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req DomainRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	req.Domain = domainName

	// Restrict high-risk routing primitives for non-admin/non-manager operators (CRIT-09).
	if !info.IsAdmin() {
		if req.BucketBindings != nil {
			writeError(w, http.StatusForbidden, "admin role required to modify bucket_bindings")
			return
		}
		if req.WafCustomRules != nil && !stringSlicesEqual(req.WafCustomRules, existing.WafCustomRules) {
			writeError(w, http.StatusForbidden, "admin role required to modify waf_custom_rules")
			return
		}
	}
	if !info.CanManage() {
		if len(req.ExtraPorts) > 0 {
			writeError(w, http.StatusForbidden, "manage or admin scope required to modify extra_ports")
			return
		}
		if req.Sovereignty != nil {
			parsedSov, sovErr := sovereigntyPolicyFromDTO(req.Sovereignty)
			if sovErr != nil {
				writeError(w, http.StatusBadRequest, sovErr.Error())
				return
			}
			if !sovereigntyPoliciesEqual(parsedSov, existing.Sovereignty) {
				writeError(w, http.StatusForbidden, "manage or admin scope required to modify sovereignty policy")
				return
			}
		}
		if gid := strings.TrimSpace(req.SovereigntyGroupID); gid != "" && gid != existing.SovereigntyGroupId {
			writeError(w, http.StatusForbidden, "manage or admin scope required to modify sovereignty_group_id")
			return
		}
		if req.Origin != "" && req.Origin != existing.Origin {
			if _, ok := h.store.GetOrigin(req.Origin); !ok {
				writeError(w, http.StatusBadRequest, "origin must reference an existing named origin")
				return
			}
		}
	}

	domain, err := domainFromRequest(&req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if domain.CometProfile != "" {
		if _, ok := h.store.GetCometProfile(domain.CometProfile); !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("comet_profile %q not found", domain.CometProfile))
			return
		}
	}

	// Preserve sub-configs managed by dedicated endpoints
	domain.Halo = existing.Halo
	domain.Nebula = existing.Nebula
	if req.BucketBindings == nil || !info.IsAdmin() {
		domain.BucketBindings = existing.BucketBindings
	}
	if !info.CanManage() {
		domain.ExtraPorts = existing.ExtraPorts
		domain.Sovereignty = existing.Sovereignty
		domain.SovereigntyGroupId = existing.SovereigntyGroupId
	}
	if req.WafCustomRules == nil || !info.IsAdmin() {
		domain.WafCustomRules = existing.WafCustomRules
	}
	if info.CanManage() {
		if _, err := validateSovereigntyGroupRef(h.store, domain.SovereigntyGroupId); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if effPol, err := h.effectivePolicyForCheck(domain.Sovereignty, domain.SovereigntyGroupId); err == nil {
			if !h.checkZeroCompliantGuard(w, effPol, req.ForceEmptyFleet) {
				return
			}
		}
	}
	domain.Shield = existing.Shield
	domain.CachePolicy = existing.CachePolicy
	domain.CorsPolicy = existing.CorsPolicy
	if req.PasswordConfig != nil {
		if !info.CanManage() {
			writeError(w, http.StatusForbidden, "manage or admin scope required to modify password_config")
			return
		}
		pc, err := buildDomainPasswordConfig(req.PasswordConfig, existing.PasswordConfig)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		domain.PasswordConfig = pc
	} else {
		domain.PasswordConfig = existing.PasswordConfig
	}
	domain.CreatedAt = existing.CreatedAt
	if domain.CreatedAt == nil {
		domain.CreatedAt = timestamppb.Now()
	}
	domain.UpdatedAt = timestamppb.Now()

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, domain); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if (domain.AcmeChallengeMode != existing.AcmeChallengeMode || domain.AcmeStaging != existing.AcmeStaging) && h.certCheckTrigger != nil {
		h.certCheckTrigger()
	}

	writeJSON(w, http.StatusOK, h.domainToResponse(domain))
}

func (h *Handler) handleBulkUpdateDomains(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req BulkDomainUpdateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(req.Domains) == 0 {
		writeError(w, http.StatusBadRequest, "domains list is required")
		return
	}
	if req.ShieldMode != nil && *req.ShieldMode != "enforce" && *req.ShieldMode != "monitor" {
		writeError(w, http.StatusBadRequest, "shield_mode must be 'enforce' or 'monitor'")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	updated := make([]string, 0, len(req.Domains))
	errs := make(map[string]string)

	for _, name := range req.Domains {
		if !info.CanAccessDomain(name) {
			errs[name] = "access denied"
			continue
		}
		existing, ok := h.store.GetDomain(name)
		if !ok {
			errs[name] = "not found"
			continue
		}
		dc := proto.Clone(existing).(*pb.DomainConfig)
		if req.WafEnabled != nil {
			dc.WafEnabled = *req.WafEnabled
		}
		if req.CacheEnabled != nil {
			dc.CacheEnabled = *req.CacheEnabled
		}
		if req.ProbeInject != nil {
			dc.ProbeInject = *req.ProbeInject
		}
		if req.ShieldEnabled != nil || req.ShieldMode != nil {
			if !info.CanManage() {
				errs[name] = "manage or admin scope required to modify shield"
				continue
			}
			if dc.Shield == nil {
				dc.Shield = &pb.ShieldConfig{Mode: "enforce"}
			}
			if req.ShieldEnabled != nil {
				dc.Shield.Enabled = *req.ShieldEnabled
			}
			if req.ShieldMode != nil {
				dc.Shield.Mode = *req.ShieldMode
			}
		}
		dc.UpdatedAt = timestamppb.Now()
		if err := h.propose(pb.EntryType_CONFIG_UPDATE, dc); err != nil {
			errs[name] = err.Error()
			continue
		}
		updated = append(updated, name)
	}

	resp := BulkDomainUpdateResponse{Updated: updated}
	if len(errs) > 0 {
		resp.Errors = errs
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domainName := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)

	if !info.CanAccessDomain(domainName) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	// Prevent non-admin/non-manager operators from deleting domains with managed security
	// controls (then recreating them without Halo/Shield/Nebula/CachePolicy) (CRIT-09).
	if !info.CanManage() {
		if existing, ok := h.store.GetDomain(domainName); ok {
			if existing.GetHalo().GetEnabled() ||
				existing.GetShield().GetEnabled() ||
				existing.GetNebula().GetEnabled() ||
				existing.GetCachePolicy() != nil {
				writeError(w, http.StatusForbidden, "admin role required to delete domains with active security or storage policies")
				return
			}
		}
	}

	if err := h.propose(pb.EntryType_DOMAIN_DELETE, &pb.DomainConfig{Domain: domainName}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) autoCreateDYNA(domain string, info AuthInfo) {
	h.logger.Debug("autoCreateDYNA called", "domain", domain)

	zones := h.store.ListDNSZones()
	var matchedZone string
	var subdomain string
	for _, z := range zones {
		suffix := "." + z.Zone
		if strings.HasSuffix(domain, suffix) {
			sub := strings.TrimSuffix(domain, suffix)
			if matchedZone == "" || len(z.Zone) > len(matchedZone) {
				matchedZone = z.Zone
				subdomain = sub
			}
		}
		if domain == z.Zone {
			matchedZone = z.Zone
			subdomain = "@"
		}
	}
	if matchedZone == "" || subdomain == "" {
		h.logger.Debug("no matching zone for domain", "domain", domain, "zones", len(zones))
		return
	}
	// Verify operator has access to the parent DNS zone before proposing a DYNA record (LOW-08).
	if !info.CanManage() && !info.CanAccessDomain(matchedZone) {
		h.logger.Debug("caller lacks access to parent DNS zone, skipping auto-DYNA", "domain", domain, "zone", matchedZone)
		return
	}

	// Never shadow existing static A, AAAA, or CNAME records at this owner name.
	if len(h.store.GetDNSRecords(matchedZone, subdomain, pb.DNSRecordType_A)) > 0 ||
		len(h.store.GetDNSRecords(matchedZone, subdomain, pb.DNSRecordType_AAAA)) > 0 ||
		len(h.store.GetDNSRecords(matchedZone, subdomain, pb.DNSRecordType_CNAME)) > 0 {
		h.logger.Info("skipping auto-created DYNA record; static A/AAAA/CNAME already exists",
			"domain", domain, "zone", matchedZone, "name", subdomain)
		return
	}

	h.logger.Debug("matched zone for DYNA", "domain", domain, "zone", matchedZone, "subdomain", subdomain)

	targets := h.buildEdgeTargets()
	if len(targets) == 0 {
		h.logger.Warn("no edge targets available for DYNA record", "domain", domain)
		return
	}

	record := &pb.DNSRecord{
		Zone: matchedZone,
		Name: subdomain,
		Type: pb.DNSRecordType_DYNA,
		Ttl:  300,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets: targets,
		}},
	}

	if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, record); err != nil {
		h.logger.Error("propose DYNA record failed", "domain", domain, "error", err)
		return
	}
	h.logger.Info("auto-created DYNA record", "domain", domain, "zone", matchedZone, "name", subdomain, "targets", len(targets))
}

func (h *Handler) buildEdgeTargets() []*pb.GeoTarget {
	nodes := h.store.ListEdgeNodes()
	if len(nodes) > 0 {
		targets := make([]*pb.GeoTarget, 0, len(nodes))
		for _, n := range nodes {
			if n.PublicIp == "" {
				continue
			}
			gt := &pb.GeoTarget{
				Datacenter: n.Id,
				Ips:        []string{n.PublicIp},
			}
			if n.PublicIpv6 != "" {
				gt.Ips = append(gt.Ips, n.PublicIpv6)
			}
			if cont := strings.ToUpper(strings.TrimSpace(n.Continent)); cont != "" {
				gt.Continents = []string{cont}
			}
			if cc := strings.ToUpper(strings.TrimSpace(n.Country)); cc != "" {
				gt.Countries = []string{cc}
			}
			targets = append(targets, gt)
		}
		if len(targets) > 0 {
			sort.Slice(targets, func(i, j int) bool {
				return targets[i].Datacenter < targets[j].Datacenter
			})
			return targets
		}
	}

	for _, zone := range h.store.ListDNSZones() {
		records := h.store.GetDNSRecords(zone.Zone, "@", pb.DNSRecordType_DYNA)
		for _, r := range records {
			if dyna := r.GetDyna(); dyna != nil && len(dyna.Targets) > 0 {
				return dyna.Targets
			}
		}
	}

	return nil
}
