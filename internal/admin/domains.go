package admin

import (
	"encoding/json"
	"net/http"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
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

type DomainResponse struct {
	Domain                     string               `json:"domain"`
	Origin                     string               `json:"origin"`
	Websocket                  bool                 `json:"websocket,omitempty"`
	WafEnabled                 bool                 `json:"waf_enabled,omitempty"`
	WafParanoiaLevel           int32                `json:"waf_paranoia_level,omitempty"`
	WafDetectionOnly           bool                 `json:"waf_detection_only,omitempty"`
	CacheEnabled               bool                 `json:"cache_enabled,omitempty"`
	ProbeInject                bool                 `json:"probe_inject,omitempty"`
	ProbeInjectExcludePrefixes []string             `json:"probe_inject_exclude_prefixes,omitempty"`
	MaxBodyBytes               int64                `json:"max_body_bytes,omitempty"`
	Ipv6Preferred              bool                 `json:"ipv6_preferred,omitempty"`
	RedirectTo                 string               `json:"redirect_to,omitempty"`
	RedirectStatus             int32                `json:"redirect_status,omitempty"`
	Wildcard                   bool                 `json:"wildcard,omitempty"`
	ExtraPorts                 []ExtraPortResponse  `json:"extra_ports,omitempty"`
	HealthCheck                *HealthCheckResponse `json:"health_check,omitempty"`
	AllowedEdges               []string             `json:"allowed_edges,omitempty"`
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
	Domain                     string              `json:"domain"`
	Origin                     string              `json:"origin"`
	Websocket                  bool                `json:"websocket"`
	WafEnabled                 bool                `json:"waf_enabled"`
	WafParanoiaLevel           int32               `json:"waf_paranoia_level"`
	WafDetectionOnly           bool                `json:"waf_detection_only"`
	CacheEnabled               bool                `json:"cache_enabled"`
	ProbeInject                bool                `json:"probe_inject"`
	ProbeInjectExcludePrefixes []string            `json:"probe_inject_exclude_prefixes"`
	MaxBodyBytes               int64               `json:"max_body_bytes"`
	Ipv6Preferred              bool                `json:"ipv6_preferred"`
	RedirectTo                 string              `json:"redirect_to"`
	RedirectStatus             int32               `json:"redirect_status"`
	ExtraPorts                 []ExtraPortRequest  `json:"extra_ports"`
	HealthCheck                *HealthCheckRequest `json:"health_check"`
	AllowedEdges               []string            `json:"allowed_edges"`
}

func domainToResponse(d *pb.DomainConfig) DomainResponse {
	resp := DomainResponse{
		Domain:                     d.Domain,
		Origin:                     d.Origin,
		Websocket:                  d.Websocket,
		WafEnabled:                 d.WafEnabled,
		WafParanoiaLevel:           d.WafParanoiaLevel,
		WafDetectionOnly:           d.WafDetectionOnly,
		CacheEnabled:               d.CacheEnabled,
		ProbeInject:                d.ProbeInject,
		ProbeInjectExcludePrefixes: d.ProbeInjectExcludePrefixes,
		MaxBodyBytes:               d.MaxBodyBytes,
		Ipv6Preferred:              d.Ipv6Preferred,
		RedirectTo:                 d.RedirectTo,
		RedirectStatus:             d.RedirectStatus,
		Wildcard:                   d.Wildcard,
		AllowedEdges:               d.AllowedEdges,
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

	return resp
}

func domainFromRequest(req *DomainRequest) *pb.DomainConfig {
	d := &pb.DomainConfig{
		Domain:                     req.Domain,
		Origin:                     req.Origin,
		Websocket:                  req.Websocket,
		WafEnabled:                 req.WafEnabled,
		WafParanoiaLevel:           req.WafParanoiaLevel,
		WafDetectionOnly:           req.WafDetectionOnly,
		CacheEnabled:               req.CacheEnabled,
		ProbeInject:                req.ProbeInject,
		ProbeInjectExcludePrefixes: req.ProbeInjectExcludePrefixes,
		MaxBodyBytes:               req.MaxBodyBytes,
		Ipv6Preferred:              req.Ipv6Preferred,
		RedirectTo:                 req.RedirectTo,
		RedirectStatus:             req.RedirectStatus,
		Wildcard:                   strings.HasPrefix(req.Domain, "*."),
		AllowedEdges:               req.AllowedEdges,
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
		d.HealthCheck = &pb.HealthCheckConfig{
			Path:             req.HealthCheck.Path,
			IntervalSeconds:  req.HealthCheck.IntervalSeconds,
			TimeoutSeconds:   req.HealthCheck.TimeoutSeconds,
			FailureThreshold: req.HealthCheck.FailureThreshold,
		}
	}

	return d
}

func (h *Handler) handleListDomains(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	domains := h.store.ListDomains()

	result := make([]DomainResponse, 0, len(domains))
	for _, d := range domains {
		if info.CanAccessDomain(d.Domain) {
			result = append(result, domainToResponse(d))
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

	writeJSON(w, http.StatusOK, domainToResponse(d))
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

	domain := domainFromRequest(&req)

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, domain); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.autoCreateDYNA(req.Domain)

	if h.certCheckTrigger != nil {
		h.certCheckTrigger()
	}

	writeJSON(w, http.StatusCreated, domainToResponse(domain))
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
	domain := domainFromRequest(&req)

	// Preserve sub-configs managed by dedicated endpoints
	domain.Halo = existing.Halo
	domain.Nebula = existing.Nebula
	domain.BucketBindings = existing.BucketBindings
	domain.Shield = existing.Shield
	domain.CachePolicy = existing.CachePolicy
	domain.CreatedAt = existing.CreatedAt

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, domain); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, domainToResponse(domain))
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

	if err := h.propose(pb.EntryType_DOMAIN_DELETE, &pb.DomainConfig{Domain: domainName}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) autoCreateDYNA(domain string) {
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
			targets = append(targets, gt)
		}
		if len(targets) > 0 {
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
