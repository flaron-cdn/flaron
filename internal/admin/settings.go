package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// SettingsRequest is the JSON input for updating global settings.
type SettingsRequest struct {
	AdminEmail                   string                    `json:"admin_email"`
	DefaultTTL                   uint32                    `json:"default_ttl"`
	DefaultMaxBodyBytes          int64                     `json:"default_max_body_bytes"`
	ProxyTimeoutSeconds          int32                     `json:"proxy_timeout_seconds"`
	SessionTTLHours              int32                     `json:"session_ttl_hours"`
	AdminRateLimit               int32                     `json:"admin_rate_limit"`
	AuthLockoutThreshold         int32                     `json:"auth_lockout_threshold"`
	AuthLockoutMinutes           int32                     `json:"auth_lockout_minutes"`
	SpeedProbeIntervalSeconds    int32                     `json:"speed_probe_interval_seconds"`
	HealthCheckIntervalSeconds   int32                     `json:"health_check_interval_seconds"`
	MetricsRollupIntervalSeconds int32                     `json:"metrics_rollup_interval_seconds"`
	WebRTCSessionTimeoutSeconds  int32                     `json:"webrtc_session_timeout_seconds"`
	FetchProxyMaxResponseBytes   int64                     `json:"fetch_proxy_max_response_bytes"`
	AcmeStaging                  bool                      `json:"acme_staging"`
	DefaultOriginTLSVerifyMode   string                    `json:"default_origin_tls_verify_mode,omitempty"`
	AdminHost                    string                    `json:"admin_host,omitempty"`
	NSDomain                     string                    `json:"ns_domain,omitempty"`
	ProbeHost                    string                    `json:"probe_host,omitempty"`
	FetchProxyAllowedHosts       []string                  `json:"fetch_proxy_allowed_hosts,omitempty"`
	GeoDNSHealthCheckEnabled     string                    `json:"geodns_health_check_enabled,omitempty"`
	ProxyCacheEnabled            string                    `json:"proxy_cache_enabled,omitempty"`
	ProbeInjectEnabled           string                    `json:"probe_inject_enabled,omitempty"`
	DefaultCometCacheMaxBytes    int64                     `json:"default_comet_cache_max_bytes,omitempty"`
	DNSRRL                       *DNSRRLConfigDTO          `json:"dns_rrl,omitempty"`
	DefaultSovereignty           *EdgeSovereigntyPolicyDTO `json:"default_sovereignty,omitempty"`
	TorExitListEnabled           string                    `json:"tor_exit_list_enabled,omitempty"`
	TorExitListURL               string                    `json:"tor_exit_list_url,omitempty"`
	AdminRequireMFA              bool                      `json:"admin_require_mfa"`
	GeoDNSDynaTTL                uint32                    `json:"geodns_dyna_ttl"`
	GeoDNSMaxIPsPerFamily        int32                     `json:"geodns_max_ips_per_family"`
	ForceEmptyFleet              bool                      `json:"force_empty_fleet,omitempty"`
}

// SettingsResponse is the JSON representation of global settings.
type SettingsResponse struct {
	AdminEmail                   string                    `json:"admin_email"`
	DefaultTTL                   uint32                    `json:"default_ttl"`
	DefaultMaxBodyBytes          int64                     `json:"default_max_body_bytes,omitempty"`
	ProxyTimeoutSeconds          int32                     `json:"proxy_timeout_seconds"`
	SessionTTLHours              int32                     `json:"session_ttl_hours"`
	AdminRateLimit               int32                     `json:"admin_rate_limit"`
	AuthLockoutThreshold         int32                     `json:"auth_lockout_threshold,omitempty"`
	AuthLockoutMinutes           int32                     `json:"auth_lockout_minutes,omitempty"`
	SpeedProbeIntervalSeconds    int32                     `json:"speed_probe_interval_seconds,omitempty"`
	HealthCheckIntervalSeconds   int32                     `json:"health_check_interval_seconds,omitempty"`
	MetricsRollupIntervalSeconds int32                     `json:"metrics_rollup_interval_seconds,omitempty"`
	WebRTCSessionTimeoutSeconds  int32                     `json:"webrtc_session_timeout_seconds,omitempty"`
	FetchProxyMaxResponseBytes   int64                     `json:"fetch_proxy_max_response_bytes,omitempty"`
	AcmeStaging                  bool                      `json:"acme_staging,omitempty"`
	DefaultOriginTLSVerifyMode   string                    `json:"default_origin_tls_verify_mode,omitempty"`
	AdminHost                    string                    `json:"admin_host,omitempty"`
	NSDomain                     string                    `json:"ns_domain,omitempty"`
	ProbeHost                    string                    `json:"probe_host,omitempty"`
	FetchProxyAllowedHosts       []string                  `json:"fetch_proxy_allowed_hosts,omitempty"`
	GeoDNSHealthCheckEnabled     string                    `json:"geodns_health_check_enabled,omitempty"`
	ProxyCacheEnabled            string                    `json:"proxy_cache_enabled,omitempty"`
	ProbeInjectEnabled           string                    `json:"probe_inject_enabled,omitempty"`
	DefaultCometCacheMaxBytes    int64                     `json:"default_comet_cache_max_bytes,omitempty"`
	DNSRRL                       *DNSRRLConfigDTO          `json:"dns_rrl,omitempty"`
	DefaultSovereignty           *EdgeSovereigntyPolicyDTO `json:"default_sovereignty,omitempty"`
	TorExitListEnabled           string                    `json:"tor_exit_list_enabled,omitempty"`
	TorExitListURL               string                    `json:"tor_exit_list_url,omitempty"`
	AdminRequireMFA              bool                      `json:"admin_require_mfa"`
	GeoDNSDynaTTL                uint32                    `json:"geodns_dyna_ttl"`
	GeoDNSMaxIPsPerFamily        int32                     `json:"geodns_max_ips_per_family"`
}

func settingsToResponse(g *pb.GlobalSettings) SettingsResponse {
	if g == nil {
		return SettingsResponse{}
	}
	return SettingsResponse{
		AdminEmail:                   g.AdminEmail,
		DefaultTTL:                   g.DefaultTtl,
		DefaultMaxBodyBytes:          g.DefaultMaxBodyBytes,
		ProxyTimeoutSeconds:          g.ProxyTimeoutSeconds,
		SessionTTLHours:              g.SessionTtlHours,
		AdminRateLimit:               g.AdminRateLimit,
		AuthLockoutThreshold:         g.AuthLockoutThreshold,
		AuthLockoutMinutes:           g.AuthLockoutMinutes,
		SpeedProbeIntervalSeconds:    g.SpeedProbeIntervalSeconds,
		HealthCheckIntervalSeconds:   g.HealthCheckIntervalSeconds,
		MetricsRollupIntervalSeconds: g.MetricsRollupIntervalSeconds,
		WebRTCSessionTimeoutSeconds:  g.WebrtcSessionTimeoutSeconds,
		FetchProxyMaxResponseBytes:   g.FetchProxyMaxResponseBytes,
		AcmeStaging:                  g.AcmeStaging,
		DefaultOriginTLSVerifyMode:   formatOriginTLSVerifyMode(g.DefaultOriginTlsVerifyMode),
		AdminHost:                    g.AdminHost,
		NSDomain:                     g.NsDomain,
		ProbeHost:                    g.ProbeHost,
		FetchProxyAllowedHosts:       g.FetchProxyAllowedHosts,
		GeoDNSHealthCheckEnabled:     formatTriState(g.GeodnsHealthCheckEnabled),
		ProxyCacheEnabled:            formatTriState(g.ProxyCacheEnabled),
		ProbeInjectEnabled:           formatTriState(g.ProbeInjectEnabled),
		DefaultCometCacheMaxBytes:    g.DefaultCometCacheMaxBytes,
		DNSRRL:                       dnsRRLToDTO(g.DnsRrl),
		DefaultSovereignty:           sovereigntyPolicyToDTO(g.DefaultSovereignty),
		TorExitListEnabled:           formatTriState(g.TorExitListEnabled),
		TorExitListURL:               g.TorExitListUrl,
		AdminRequireMFA:              g.AdminRequireMfa,
		GeoDNSDynaTTL:                g.GeodnsDynaTtl,
		GeoDNSMaxIPsPerFamily:        g.GeodnsMaxIpsPerFamily,
	}
}

func (h *Handler) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	g := h.store.GetGlobalSettings()
	writeJSON(w, http.StatusOK, settingsToResponse(g))
}

func (h *Handler) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req SettingsRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	defaultOriginTLS, err := parseOriginTLSVerifyMode(req.DefaultOriginTLSVerifyMode)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("default_origin_tls_verify_mode: %v", err))
		return
	}
	geodnsHC, err := parseTriState(req.GeoDNSHealthCheckEnabled)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("geodns_health_check_enabled: %v", err))
		return
	}
	proxyCache, err := parseTriState(req.ProxyCacheEnabled)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("proxy_cache_enabled: %v", err))
		return
	}
	probeInject, err := parseTriState(req.ProbeInjectEnabled)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("probe_inject_enabled: %v", err))
		return
	}
	fetchHosts, err := sanitizeHostList(req.FetchProxyAllowedHosts)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("fetch_proxy_allowed_hosts: %v", err))
		return
	}
	adminHost := strings.ToLower(strings.TrimSpace(req.AdminHost))
	nsDomain := strings.ToLower(strings.TrimSpace(req.NSDomain))
	probeHost := strings.ToLower(strings.TrimSpace(req.ProbeHost))
	for field, val := range map[string]string{
		"admin_host": adminHost,
		"ns_domain":  nsDomain,
		"probe_host": probeHost,
	} {
		for _, ch := range val {
			if ch <= 0x20 || ch == 0x7f {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("%s contains whitespace or control characters", field))
				return
			}
		}
	}
	if req.DefaultMaxBodyBytes < 0 || req.ProxyTimeoutSeconds < 0 || req.FetchProxyMaxResponseBytes < 0 || req.DefaultCometCacheMaxBytes < 0 {
		writeError(w, http.StatusBadRequest, "timeout and size limits must be >= 0")
		return
	}
	dnsRRL, err := dnsRRLFromDTO(req.DNSRRL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defaultSov, err := sovereigntyPolicyFromDTO(req.DefaultSovereignty)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !h.checkZeroCompliantGuard(w, defaultSov, req.ForceEmptyFleet) {
		return
	}
	torExitListEnabled, err := parseTriState(req.TorExitListEnabled)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("tor_exit_list_enabled: %v", err))
		return
	}
	torExitListURL := strings.TrimSpace(req.TorExitListURL)
	if torExitListURL != "" {
		u, err := url.Parse(torExitListURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeError(w, http.StatusBadRequest, "tor_exit_list_url must be a valid http:// or https:// URL")
			return
		}
	}

	if req.GeoDNSDynaTTL != 0 && (req.GeoDNSDynaTTL < 10 || req.GeoDNSDynaTTL > 3600) {
		writeError(w, http.StatusBadRequest, "geodns_dyna_ttl must be 0 or between 10 and 3600")
		return
	}
	if req.GeoDNSMaxIPsPerFamily != 0 && (req.GeoDNSMaxIPsPerFamily < 1 || req.GeoDNSMaxIPsPerFamily > 4) {
		writeError(w, http.StatusBadRequest, "geodns_max_ips_per_family must be 0 or between 1 and 4")
		return
	}

	// Preserve the session signing key from existing settings — it must only
	// be rotated via POST /api/v1/settings/rotate-session-key.
	var signingKey []byte
	if existing := h.store.GetGlobalSettings(); existing != nil {
		signingKey = existing.SessionSigningKey
	}

	settings := &pb.GlobalSettings{
		AdminEmail:                   req.AdminEmail,
		DefaultTtl:                   req.DefaultTTL,
		DefaultMaxBodyBytes:          req.DefaultMaxBodyBytes,
		ProxyTimeoutSeconds:          req.ProxyTimeoutSeconds,
		SessionTtlHours:              req.SessionTTLHours,
		AdminRateLimit:               req.AdminRateLimit,
		AuthLockoutThreshold:         req.AuthLockoutThreshold,
		AuthLockoutMinutes:           req.AuthLockoutMinutes,
		SpeedProbeIntervalSeconds:    req.SpeedProbeIntervalSeconds,
		HealthCheckIntervalSeconds:   req.HealthCheckIntervalSeconds,
		MetricsRollupIntervalSeconds: req.MetricsRollupIntervalSeconds,
		WebrtcSessionTimeoutSeconds:  req.WebRTCSessionTimeoutSeconds,
		FetchProxyMaxResponseBytes:   req.FetchProxyMaxResponseBytes,
		AcmeStaging:                  req.AcmeStaging,
		DefaultOriginTlsVerifyMode:   defaultOriginTLS,
		AdminHost:                    adminHost,
		NsDomain:                     nsDomain,
		ProbeHost:                    probeHost,
		FetchProxyAllowedHosts:       fetchHosts,
		GeodnsHealthCheckEnabled:     geodnsHC,
		ProxyCacheEnabled:            proxyCache,
		ProbeInjectEnabled:           probeInject,
		DefaultCometCacheMaxBytes:    req.DefaultCometCacheMaxBytes,
		DnsRrl:                       dnsRRL,
		DefaultSovereignty:           defaultSov,
		TorExitListEnabled:           torExitListEnabled,
		TorExitListUrl:               torExitListURL,
		AdminRequireMfa:              req.AdminRequireMFA,
		GeodnsDynaTtl:                req.GeoDNSDynaTTL,
		GeodnsMaxIpsPerFamily:        req.GeoDNSMaxIPsPerFamily,
		SessionSigningKey:            signingKey,
	}

	if err := h.propose(pb.EntryType_GLOBAL_SETTINGS_UPDATE, settings); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, settingsToResponse(settings))
}

// handleRotateSessionKey generates a fresh 32-byte HMAC session signing key
// and replicates it across the cluster via Raft. Existing sessions are invalidated.
func (h *Handler) handleRotateSessionKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate session signing key")
		return
	}

	var settings *pb.GlobalSettings
	if existing := h.store.GetGlobalSettings(); existing != nil {
		settings = proto.Clone(existing).(*pb.GlobalSettings)
	} else {
		settings = &pb.GlobalSettings{}
	}
	settings.SessionSigningKey = newKey

	if err := h.propose(pb.EntryType_GLOBAL_SETTINGS_UPDATE, settings); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if h.sessionManager != nil {
		h.sessionManager.UpdateKeyAndTTL(newKey, 0)
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "rotated"})
}
