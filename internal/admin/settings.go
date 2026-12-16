package admin

import (
	"crypto/rand"
	"encoding/json"
	"net/http"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// SettingsRequest is the JSON input for updating global settings.
type SettingsRequest struct {
	AdminEmail                   string `json:"admin_email"`
	DefaultTTL                   uint32 `json:"default_ttl"`
	DefaultMaxBodyBytes          int64  `json:"default_max_body_bytes"`
	ProxyTimeoutSeconds          int32  `json:"proxy_timeout_seconds"`
	SessionTTLHours              int32  `json:"session_ttl_hours"`
	AdminRateLimit               int32  `json:"admin_rate_limit"`
	AuthLockoutThreshold         int32  `json:"auth_lockout_threshold"`
	AuthLockoutMinutes           int32  `json:"auth_lockout_minutes"`
	SpeedProbeIntervalSeconds    int32  `json:"speed_probe_interval_seconds"`
	HealthCheckIntervalSeconds   int32  `json:"health_check_interval_seconds"`
	MetricsRollupIntervalSeconds int32  `json:"metrics_rollup_interval_seconds"`
	WebRTCSessionTimeoutSeconds  int32  `json:"webrtc_session_timeout_seconds"`
	FetchProxyMaxResponseBytes   int64  `json:"fetch_proxy_max_response_bytes"`
	AcmeStaging                  bool   `json:"acme_staging"`
}

// SettingsResponse is the JSON representation of global settings.
type SettingsResponse struct {
	AdminEmail                   string `json:"admin_email"`
	DefaultTTL                   uint32 `json:"default_ttl"`
	DefaultMaxBodyBytes          int64  `json:"default_max_body_bytes,omitempty"`
	ProxyTimeoutSeconds          int32  `json:"proxy_timeout_seconds"`
	SessionTTLHours              int32  `json:"session_ttl_hours"`
	AdminRateLimit               int32  `json:"admin_rate_limit"`
	AuthLockoutThreshold         int32  `json:"auth_lockout_threshold,omitempty"`
	AuthLockoutMinutes           int32  `json:"auth_lockout_minutes,omitempty"`
	SpeedProbeIntervalSeconds    int32  `json:"speed_probe_interval_seconds,omitempty"`
	HealthCheckIntervalSeconds   int32  `json:"health_check_interval_seconds,omitempty"`
	MetricsRollupIntervalSeconds int32  `json:"metrics_rollup_interval_seconds,omitempty"`
	WebRTCSessionTimeoutSeconds  int32  `json:"webrtc_session_timeout_seconds,omitempty"`
	FetchProxyMaxResponseBytes   int64  `json:"fetch_proxy_max_response_bytes,omitempty"`
	AcmeStaging                  bool   `json:"acme_staging,omitempty"`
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
