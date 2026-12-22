package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// OriginResponse is the JSON representation of an origin server.
type OriginResponse struct {
	Name                         string               `json:"name"`
	Address                      string               `json:"address"`
	Port                         int32                `json:"port,omitempty"`
	TLS                          bool                 `json:"tls,omitempty"`
	SNIHostname                  string               `json:"sni_hostname,omitempty"`
	IPv4Addresses                []string             `json:"ipv4_addresses,omitempty"`
	IPv6Addresses                []string             `json:"ipv6_addresses,omitempty"`
	TLSVerifyMode                string               `json:"tls_verify_mode,omitempty"`
	CATrustPolicy                string               `json:"ca_trust_policy,omitempty"`
	TrustedCAIDs                 []string             `json:"trusted_ca_ids,omitempty"`
	DialTimeoutSeconds           int32                `json:"dial_timeout_seconds,omitempty"`
	TLSHandshakeTimeoutSeconds   int32                `json:"tls_handshake_timeout_seconds,omitempty"`
	ResponseHeaderTimeoutSeconds int32                `json:"response_header_timeout_seconds,omitempty"`
	IdleConnTimeoutSeconds       int32                `json:"idle_conn_timeout_seconds,omitempty"`
	MaxIdleConnsPerHost          int32                `json:"max_idle_conns_per_host,omitempty"`
	HTTPProtocol                 string               `json:"http_protocol,omitempty"`
	IPv6Preferred                string               `json:"ipv6_preferred,omitempty"`
	MaxBodyBytes                 int64                `json:"max_body_bytes,omitempty"`
	ACMEHTTP01Passthrough        bool                 `json:"acme_http01_passthrough,omitempty"`
	ACMEHTTP01Port               int32                `json:"acme_http01_port,omitempty"`
	MTLSMode                     string               `json:"mtls_mode,omitempty"`
	TunnelEnabled                bool                 `json:"tunnel_enabled,omitempty"`
	HealthCheck                  *HealthCheckResponse `json:"health_check,omitempty"`
}

// OriginDetailResponse includes the origin plus domains that reference it.
type OriginDetailResponse struct {
	Name                         string               `json:"name"`
	Address                      string               `json:"address"`
	Port                         int32                `json:"port,omitempty"`
	TLS                          bool                 `json:"tls,omitempty"`
	SNIHostname                  string               `json:"sni_hostname,omitempty"`
	IPv4Addresses                []string             `json:"ipv4_addresses,omitempty"`
	IPv6Addresses                []string             `json:"ipv6_addresses,omitempty"`
	TLSVerifyMode                string               `json:"tls_verify_mode,omitempty"`
	CATrustPolicy                string               `json:"ca_trust_policy,omitempty"`
	TrustedCAIDs                 []string             `json:"trusted_ca_ids,omitempty"`
	DialTimeoutSeconds           int32                `json:"dial_timeout_seconds,omitempty"`
	TLSHandshakeTimeoutSeconds   int32                `json:"tls_handshake_timeout_seconds,omitempty"`
	ResponseHeaderTimeoutSeconds int32                `json:"response_header_timeout_seconds,omitempty"`
	IdleConnTimeoutSeconds       int32                `json:"idle_conn_timeout_seconds,omitempty"`
	MaxIdleConnsPerHost          int32                `json:"max_idle_conns_per_host,omitempty"`
	HTTPProtocol                 string               `json:"http_protocol,omitempty"`
	IPv6Preferred                string               `json:"ipv6_preferred,omitempty"`
	MaxBodyBytes                 int64                `json:"max_body_bytes,omitempty"`
	ACMEHTTP01Passthrough        bool                 `json:"acme_http01_passthrough,omitempty"`
	ACMEHTTP01Port               int32                `json:"acme_http01_port,omitempty"`
	MTLSMode                     string               `json:"mtls_mode,omitempty"`
	TunnelEnabled                bool                 `json:"tunnel_enabled,omitempty"`
	HealthCheck                  *HealthCheckResponse `json:"health_check,omitempty"`
	Domains                      []string             `json:"domains"`
}

// OriginRequest is the JSON input for creating/updating an origin server.
type OriginRequest struct {
	Name                         string              `json:"name"`
	Address                      string              `json:"address"`
	Port                         int32               `json:"port,omitempty"`
	TLS                          bool                `json:"tls,omitempty"`
	SNIHostname                  string              `json:"sni_hostname,omitempty"`
	IPv4Addresses                []string            `json:"ipv4_addresses,omitempty"`
	IPv6Addresses                []string            `json:"ipv6_addresses,omitempty"`
	TLSVerifyMode                string              `json:"tls_verify_mode,omitempty"`
	CATrustPolicy                string              `json:"ca_trust_policy,omitempty"`
	TrustedCAIDs                 []string            `json:"trusted_ca_ids,omitempty"`
	DialTimeoutSeconds           int32               `json:"dial_timeout_seconds,omitempty"`
	TLSHandshakeTimeoutSeconds   int32               `json:"tls_handshake_timeout_seconds,omitempty"`
	ResponseHeaderTimeoutSeconds int32               `json:"response_header_timeout_seconds,omitempty"`
	IdleConnTimeoutSeconds       int32               `json:"idle_conn_timeout_seconds,omitempty"`
	MaxIdleConnsPerHost          int32               `json:"max_idle_conns_per_host,omitempty"`
	HTTPProtocol                 string              `json:"http_protocol,omitempty"`
	IPv6Preferred                string              `json:"ipv6_preferred,omitempty"`
	MaxBodyBytes                 int64               `json:"max_body_bytes,omitempty"`
	ACMEHTTP01Passthrough        bool                `json:"acme_http01_passthrough,omitempty"`
	ACMEHTTP01Port               int32               `json:"acme_http01_port,omitempty"`
	MTLSMode                     string              `json:"mtls_mode,omitempty"`
	TunnelEnabled                bool                `json:"tunnel_enabled,omitempty"`
	HealthCheck                  *HealthCheckRequest `json:"health_check,omitempty"`
}

func originToResponse(o *pb.OriginServer) OriginResponse {
	return OriginResponse{
		Name:                         o.Name,
		Address:                      o.Address,
		Port:                         o.Port,
		TLS:                          o.Tls,
		SNIHostname:                  o.SniHostname,
		IPv4Addresses:                o.Ipv4Addresses,
		IPv6Addresses:                o.Ipv6Addresses,
		TLSVerifyMode:                formatOriginTLSVerifyMode(o.TlsVerifyMode),
		CATrustPolicy:                formatOriginCATrustPolicy(o.CaTrustPolicy),
		TrustedCAIDs:                 o.TrustedCaIds,
		DialTimeoutSeconds:           o.DialTimeoutSeconds,
		TLSHandshakeTimeoutSeconds:   o.TlsHandshakeTimeoutSeconds,
		ResponseHeaderTimeoutSeconds: o.ResponseHeaderTimeoutSeconds,
		IdleConnTimeoutSeconds:       o.IdleConnTimeoutSeconds,
		MaxIdleConnsPerHost:          o.MaxIdleConnsPerHost,
		HTTPProtocol:                 formatOriginHTTPProtocol(o.HttpProtocol),
		IPv6Preferred:                formatTriState(o.Ipv6Preferred),
		MaxBodyBytes:                 o.MaxBodyBytes,
		ACMEHTTP01Passthrough:        o.AcmeHttp01Passthrough,
		ACMEHTTP01Port:               o.AcmeHttp01Port,
		MTLSMode:                     formatOriginMTLSMode(o.MtlsMode),
		TunnelEnabled:                o.TunnelEnabled,
		HealthCheck:                  healthCheckToResponse(o.HealthCheck),
	}
}

func (h *Handler) originFromRequest(name string, req *OriginRequest) (*pb.OriginServer, error) {
	if req.Port < 0 || req.Port > 65535 {
		return nil, fmt.Errorf("port must be between 0 and 65535")
	}
	verifyMode, err := parseOriginTLSVerifyMode(req.TLSVerifyMode)
	if err != nil {
		return nil, fmt.Errorf("tls_verify_mode: %w", err)
	}
	caPolicy, err := parseOriginCATrustPolicy(req.CATrustPolicy)
	if err != nil {
		return nil, fmt.Errorf("ca_trust_policy: %w", err)
	}
	httpProto, err := parseOriginHTTPProtocol(req.HTTPProtocol)
	if err != nil {
		return nil, fmt.Errorf("http_protocol: %w", err)
	}
	mtlsMode, err := parseOriginMTLSMode(req.MTLSMode)
	if err != nil {
		return nil, fmt.Errorf("mtls_mode: %w", err)
	}
	if req.ACMEHTTP01Port < 0 || req.ACMEHTTP01Port > 65535 {
		return nil, fmt.Errorf("acme_http01_port must be between 0 and 65535")
	}
	ipv6Pref, err := parseTriState(req.IPv6Preferred)
	if err != nil {
		return nil, fmt.Errorf("ipv6_preferred: %w", err)
	}
	if req.DialTimeoutSeconds < 0 {
		return nil, fmt.Errorf("dial_timeout_seconds must be >= 0")
	}
	if req.TLSHandshakeTimeoutSeconds < 0 {
		return nil, fmt.Errorf("tls_handshake_timeout_seconds must be >= 0")
	}
	if req.ResponseHeaderTimeoutSeconds < 0 {
		return nil, fmt.Errorf("response_header_timeout_seconds must be >= 0")
	}
	if req.IdleConnTimeoutSeconds < 0 {
		return nil, fmt.Errorf("idle_conn_timeout_seconds must be >= 0")
	}
	if req.MaxIdleConnsPerHost < 0 {
		return nil, fmt.Errorf("max_idle_conns_per_host must be >= 0")
	}
	if req.MaxBodyBytes < 0 {
		return nil, fmt.Errorf("max_body_bytes must be >= 0")
	}

	var trustedCAIDs []string
	if len(req.TrustedCAIDs) > 0 {
		seen := make(map[string]struct{}, len(req.TrustedCAIDs))
		for _, rawID := range req.TrustedCAIDs {
			id := strings.TrimSpace(rawID)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			if h != nil && h.store != nil {
				ca, ok := h.store.GetTrustedOriginCA(id)
				if !ok {
					return nil, fmt.Errorf("trusted_ca_ids: unknown CA id %q", id)
				}
				if scoped := strings.TrimSpace(ca.GetScopedOrigin()); scoped != "" && scoped != name {
					return nil, fmt.Errorf("trusted_ca_ids: CA %q is scoped to origin %q", id, scoped)
				}
			}
			seen[id] = struct{}{}
			trustedCAIDs = append(trustedCAIDs, id)
		}
	}
	if caPolicy == pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY && len(trustedCAIDs) == 0 {
		return nil, fmt.Errorf("ca_trust_policy 'pinned_only' requires at least one trusted_ca_id")
	}

	hc, err := validateHealthCheckRequest(req.HealthCheck)
	if err != nil {
		return nil, err
	}

	return &pb.OriginServer{
		Name:                         name,
		Address:                      req.Address,
		Port:                         req.Port,
		Tls:                          req.TLS,
		SniHostname:                  req.SNIHostname,
		Ipv4Addresses:                req.IPv4Addresses,
		Ipv6Addresses:                req.IPv6Addresses,
		TlsVerifyMode:                verifyMode,
		CaTrustPolicy:                caPolicy,
		TrustedCaIds:                 trustedCAIDs,
		DialTimeoutSeconds:           req.DialTimeoutSeconds,
		TlsHandshakeTimeoutSeconds:   req.TLSHandshakeTimeoutSeconds,
		ResponseHeaderTimeoutSeconds: req.ResponseHeaderTimeoutSeconds,
		IdleConnTimeoutSeconds:       req.IdleConnTimeoutSeconds,
		MaxIdleConnsPerHost:          req.MaxIdleConnsPerHost,
		HttpProtocol:                 httpProto,
		Ipv6Preferred:                ipv6Pref,
		MaxBodyBytes:                 req.MaxBodyBytes,
		AcmeHttp01Passthrough:        req.ACMEHTTP01Passthrough,
		AcmeHttp01Port:               req.ACMEHTTP01Port,
		MtlsMode:                     mtlsMode,
		TunnelEnabled:                req.TunnelEnabled,
		HealthCheck:                  hc,
	}, nil
}

func (h *Handler) handleListOrigins(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	origins := h.store.ListOrigins()
	result := make([]OriginResponse, 0, len(origins))
	if info.CanManage() {
		for _, o := range origins {
			result = append(result, originToResponse(o))
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	// Non-admin operators only see origins referenced by their permitted domains (HIGH-02).
	allowedOrigins := make(map[string]struct{})
	for _, d := range h.store.ListDomains() {
		if info.CanAccessDomain(d.Domain) && d.Origin != "" {
			allowedOrigins[d.Origin] = struct{}{}
		}
	}
	for _, o := range origins {
		if _, ok := allowedOrigins[o.Name]; ok {
			result = append(result, originToResponse(o))
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleCreateOrigin(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req OriginRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Name == "" || req.Address == "" {
		writeError(w, http.StatusBadRequest, "name and address are required")
		return
	}

	if _, ok := h.store.GetOrigin(req.Name); ok {
		writeError(w, http.StatusConflict, "origin already exists")
		return
	}

	origin, err := h.originFromRequest(req.Name, &req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_ORIGIN_UPDATE, origin); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, originToResponse(origin))
}

func (h *Handler) handleGetOrigin(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	name := r.PathValue("name")
	origin, ok := h.store.GetOrigin(name)
	if !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}

	domains := h.domainsUsingOrigin(name)
	if !info.CanManage() {
		filtered := info.FilterDomains(domains)
		if len(filtered) == 0 {
			writeError(w, http.StatusNotFound, "origin not found")
			return
		}
		domains = filtered
	}
	base := originToResponse(origin)
	writeJSON(w, http.StatusOK, OriginDetailResponse{
		Name:                         base.Name,
		Address:                      base.Address,
		Port:                         base.Port,
		TLS:                          base.TLS,
		SNIHostname:                  base.SNIHostname,
		IPv4Addresses:                base.IPv4Addresses,
		IPv6Addresses:                base.IPv6Addresses,
		TLSVerifyMode:                base.TLSVerifyMode,
		CATrustPolicy:                base.CATrustPolicy,
		TrustedCAIDs:                 base.TrustedCAIDs,
		DialTimeoutSeconds:           base.DialTimeoutSeconds,
		TLSHandshakeTimeoutSeconds:   base.TLSHandshakeTimeoutSeconds,
		ResponseHeaderTimeoutSeconds: base.ResponseHeaderTimeoutSeconds,
		IdleConnTimeoutSeconds:       base.IdleConnTimeoutSeconds,
		MaxIdleConnsPerHost:          base.MaxIdleConnsPerHost,
		HTTPProtocol:                 base.HTTPProtocol,
		IPv6Preferred:                base.IPv6Preferred,
		MaxBodyBytes:                 base.MaxBodyBytes,
		ACMEHTTP01Passthrough:        base.ACMEHTTP01Passthrough,
		ACMEHTTP01Port:               base.ACMEHTTP01Port,
		MTLSMode:                     base.MTLSMode,
		TunnelEnabled:                base.TunnelEnabled,
		HealthCheck:                  base.HealthCheck,
		Domains:                      domains,
	})
}

func (h *Handler) handleUpdateOrigin(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	name := r.PathValue("name")
	if _, ok := h.store.GetOrigin(name); !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}

	var req OriginRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Address == "" {
		writeError(w, http.StatusBadRequest, "address is required")
		return
	}

	origin, err := h.originFromRequest(name, &req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_ORIGIN_UPDATE, origin); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, originToResponse(origin))
}

func (h *Handler) handleDeleteOrigin(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	name := r.PathValue("name")
	if _, ok := h.store.GetOrigin(name); !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}

	if domains := h.domainsUsingOrigin(name); len(domains) > 0 {
		writeError(w, http.StatusConflict, "origin is in use by domains")
		return
	}

	if err := h.propose(pb.EntryType_ORIGIN_UPDATE, &pb.OriginServer{Name: name}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) domainsUsingOrigin(name string) []string {
	domains := h.store.ListDomains()
	var result []string
	for _, d := range domains {
		if d.Origin == name {
			result = append(result, d.Domain)
		}
	}
	return result
}
