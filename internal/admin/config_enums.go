package admin

import (
	"fmt"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func formatTriState(v pb.TriState) string {
	switch v {
	case pb.TriState_TRI_STATE_ENABLED:
		return "enabled"
	case pb.TriState_TRI_STATE_DISABLED:
		return "disabled"
	default:
		return ""
	}
}

func parseTriState(s string) (pb.TriState, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "inherit", "unspecified":
		return pb.TriState_TRI_STATE_UNSPECIFIED, nil
	case "enabled", "true", "on":
		return pb.TriState_TRI_STATE_ENABLED, nil
	case "disabled", "false", "off":
		return pb.TriState_TRI_STATE_DISABLED, nil
	default:
		return pb.TriState_TRI_STATE_UNSPECIFIED, fmt.Errorf("must be '', 'enabled', or 'disabled' (got %q)", s)
	}
}

func formatOriginTLSVerifyMode(v pb.OriginTLSVerifyMode) string {
	switch v {
	case pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT:
		return "strict"
	case pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN:
		return "permissive_warn"
	case pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_INSECURE:
		return "insecure"
	default:
		return ""
	}
}

func parseOriginTLSVerifyMode(s string) (pb.OriginTLSVerifyMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "inherit", "unspecified":
		return pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED, nil
	case "strict":
		return pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT, nil
	case "permissive_warn":
		return pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN, nil
	case "insecure":
		return pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_INSECURE, nil
	default:
		return pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED, fmt.Errorf("must be '', 'strict', 'permissive_warn', or 'insecure' (got %q)", s)
	}
}

func formatOriginCATrustPolicy(v pb.OriginCATrustPolicy) string {
	switch v {
	case pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_AND_CLUSTER:
		return "system_and_cluster"
	case pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY:
		return "pinned_only"
	case pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_ONLY:
		return "system_only"
	case pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_FLARON_CA_ONLY:
		return "flaron_ca_only"
	default:
		return ""
	}
}

func parseOriginCATrustPolicy(s string) (pb.OriginCATrustPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "inherit", "unspecified":
		return pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_UNSPECIFIED, nil
	case "system_and_cluster":
		return pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_AND_CLUSTER, nil
	case "pinned_only":
		return pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY, nil
	case "system_only":
		return pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_ONLY, nil
	case "flaron_ca_only":
		return pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_FLARON_CA_ONLY, nil
	default:
		return pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_UNSPECIFIED, fmt.Errorf("must be '', 'system_and_cluster', 'pinned_only', 'system_only', or 'flaron_ca_only' (got %q)", s)
	}
}

func formatOriginMTLSMode(v pb.OriginMTLSMode) string {
	switch v {
	case pb.OriginMTLSMode_ORIGIN_MTLS_OFF:
		return "off"
	case pb.OriginMTLSMode_ORIGIN_MTLS_CLUSTER:
		return "cluster"
	case pb.OriginMTLSMode_ORIGIN_MTLS_PER_ORIGIN:
		return "per_origin"
	default:
		return ""
	}
}

func parseOriginMTLSMode(s string) (pb.OriginMTLSMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "unspecified":
		return pb.OriginMTLSMode_ORIGIN_MTLS_UNSPECIFIED, nil
	case "off", "disabled", "none":
		return pb.OriginMTLSMode_ORIGIN_MTLS_OFF, nil
	case "cluster":
		return pb.OriginMTLSMode_ORIGIN_MTLS_CLUSTER, nil
	case "per_origin":
		return pb.OriginMTLSMode_ORIGIN_MTLS_PER_ORIGIN, nil
	default:
		return pb.OriginMTLSMode_ORIGIN_MTLS_UNSPECIFIED, fmt.Errorf("must be '', 'off', 'cluster', or 'per_origin' (got %q)", s)
	}
}

func formatOriginHTTPProtocol(v pb.OriginHTTPProtocol) string {
	switch v {
	case pb.OriginHTTPProtocol_ORIGIN_HTTP_1_1:
		return "http1"
	case pb.OriginHTTPProtocol_ORIGIN_HTTP_2:
		return "http2"
	default:
		return ""
	}
}

func parseOriginHTTPProtocol(s string) (pb.OriginHTTPProtocol, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto", "inherit", "unspecified":
		return pb.OriginHTTPProtocol_ORIGIN_HTTP_AUTO, nil
	case "http1", "http_1_1", "http/1.1", "h1":
		return pb.OriginHTTPProtocol_ORIGIN_HTTP_1_1, nil
	case "http2", "http_2", "http/2", "h2":
		return pb.OriginHTTPProtocol_ORIGIN_HTTP_2, nil
	default:
		return pb.OriginHTTPProtocol_ORIGIN_HTTP_AUTO, fmt.Errorf("must be '', 'auto', 'http1', or 'http2' (got %q)", s)
	}
}

func parseLogLevel(s string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	switch norm {
	case "", "debug", "info", "warn", "error":
		return norm, nil
	default:
		return "", fmt.Errorf("log_level must be '', 'debug', 'info', 'warn', or 'error' (got %q)", s)
	}
}

// SecurityHeadersDTO is the JSON representation of per-domain security response headers.
type SecurityHeadersDTO struct {
	Enabled               string `json:"enabled,omitempty"`
	HSTSMaxAgeSeconds     int32  `json:"hsts_max_age_seconds,omitempty"`
	HSTSIncludeSubdomains string `json:"hsts_include_subdomains,omitempty"`
	HSTSPreload           string `json:"hsts_preload,omitempty"`
	XFrameOptions         string `json:"x_frame_options,omitempty"`
	ReferrerPolicy        string `json:"referrer_policy,omitempty"`
	Nosniff               string `json:"nosniff,omitempty"`
}

var validXFrameOptions = map[string]bool{
	"":           true,
	"DENY":       true,
	"SAMEORIGIN": true,
	"OFF":        true,
	"NONE":       true,
}

var validReferrerPolicies = map[string]bool{
	"":                                true,
	"no-referrer":                     true,
	"no-referrer-when-downgrade":      true,
	"origin":                          true,
	"origin-when-cross-origin":        true,
	"same-origin":                     true,
	"strict-origin":                   true,
	"strict-origin-when-cross-origin": true,
	"unsafe-url":                      true,
	"off":                             true,
	"none":                            true,
}

func securityHeadersToDTO(sh *pb.SecurityHeadersConfig) *SecurityHeadersDTO {
	if sh == nil {
		return nil
	}
	dto := &SecurityHeadersDTO{
		Enabled:               formatTriState(sh.Enabled),
		HSTSMaxAgeSeconds:     sh.HstsMaxAgeSeconds,
		HSTSIncludeSubdomains: formatTriState(sh.HstsIncludeSubdomains),
		HSTSPreload:           formatTriState(sh.HstsPreload),
		XFrameOptions:         sh.XFrameOptions,
		ReferrerPolicy:        sh.ReferrerPolicy,
		Nosniff:               formatTriState(sh.Nosniff),
	}
	if dto.Enabled == "" && dto.HSTSMaxAgeSeconds == 0 && dto.HSTSIncludeSubdomains == "" &&
		dto.HSTSPreload == "" && dto.XFrameOptions == "" && dto.ReferrerPolicy == "" && dto.Nosniff == "" {
		return nil
	}
	return dto
}

func securityHeadersFromDTO(dto *SecurityHeadersDTO) (*pb.SecurityHeadersConfig, error) {
	if dto == nil {
		return nil, nil
	}
	enabled, err := parseTriState(dto.Enabled)
	if err != nil {
		return nil, fmt.Errorf("security_headers.enabled: %w", err)
	}
	if dto.HSTSMaxAgeSeconds < 0 {
		return nil, fmt.Errorf("security_headers.hsts_max_age_seconds must be >= 0")
	}
	incSub, err := parseTriState(dto.HSTSIncludeSubdomains)
	if err != nil {
		return nil, fmt.Errorf("security_headers.hsts_include_subdomains: %w", err)
	}
	preload, err := parseTriState(dto.HSTSPreload)
	if err != nil {
		return nil, fmt.Errorf("security_headers.hsts_preload: %w", err)
	}
	nosniff, err := parseTriState(dto.Nosniff)
	if err != nil {
		return nil, fmt.Errorf("security_headers.nosniff: %w", err)
	}

	xfo := strings.ToUpper(strings.TrimSpace(dto.XFrameOptions))
	if !validXFrameOptions[xfo] {
		return nil, fmt.Errorf("security_headers.x_frame_options must be '', 'DENY', 'SAMEORIGIN', or 'OFF' (got %q)", dto.XFrameOptions)
	}
	ref := strings.ToLower(strings.TrimSpace(dto.ReferrerPolicy))
	if !validReferrerPolicies[ref] {
		return nil, fmt.Errorf("security_headers.referrer_policy has unsupported value %q", dto.ReferrerPolicy)
	}

	if enabled == pb.TriState_TRI_STATE_UNSPECIFIED && dto.HSTSMaxAgeSeconds == 0 &&
		incSub == pb.TriState_TRI_STATE_UNSPECIFIED && preload == pb.TriState_TRI_STATE_UNSPECIFIED &&
		xfo == "" && ref == "" && nosniff == pb.TriState_TRI_STATE_UNSPECIFIED {
		return nil, nil
	}
	return &pb.SecurityHeadersConfig{
		Enabled:               enabled,
		HstsMaxAgeSeconds:     dto.HSTSMaxAgeSeconds,
		HstsIncludeSubdomains: incSub,
		HstsPreload:           preload,
		XFrameOptions:         xfo,
		ReferrerPolicy:        ref,
		Nosniff:               nosniff,
	}, nil
}

func validateHealthCheckRequest(hc *HealthCheckRequest) (*pb.HealthCheckConfig, error) {
	if hc == nil {
		return nil, nil
	}
	if hc.IntervalSeconds < 0 {
		return nil, fmt.Errorf("health_check.interval_seconds must be >= 0")
	}
	if hc.TimeoutSeconds < 0 {
		return nil, fmt.Errorf("health_check.timeout_seconds must be >= 0")
	}
	if hc.FailureThreshold < 0 {
		return nil, fmt.Errorf("health_check.failure_threshold must be >= 0")
	}
	path := strings.TrimSpace(hc.Path)
	if path != "" && !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("health_check.path must start with '/'")
	}
	if path == "" && hc.IntervalSeconds == 0 && hc.TimeoutSeconds == 0 && hc.FailureThreshold == 0 {
		return nil, nil
	}
	return &pb.HealthCheckConfig{
		Path:             path,
		IntervalSeconds:  hc.IntervalSeconds,
		TimeoutSeconds:   hc.TimeoutSeconds,
		FailureThreshold: hc.FailureThreshold,
	}, nil
}

func healthCheckToResponse(hc *pb.HealthCheckConfig) *HealthCheckResponse {
	if hc == nil {
		return nil
	}
	return &HealthCheckResponse{
		Path:             hc.Path,
		IntervalSeconds:  hc.IntervalSeconds,
		TimeoutSeconds:   hc.TimeoutSeconds,
		FailureThreshold: hc.FailureThreshold,
	}
}

func sanitizeHostList(hosts []string) ([]string, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, raw := range hosts {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" {
			continue
		}
		for _, ch := range h {
			if ch <= 0x20 || ch == 0x7f {
				return nil, fmt.Errorf("host %q contains whitespace or control characters", raw)
			}
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out, nil
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
