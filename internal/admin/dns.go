package admin

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// DNSForwardRuleDTO represents a per-subzone authoritative forwarding rule.
type DNSForwardRuleDTO struct {
	Subzone            string   `json:"subzone"`
	UpstreamServers    []string `json:"upstream_servers"`
	MaxCacheTTLSeconds uint32   `json:"max_cache_ttl_seconds,omitempty"`
	ForwardEDNSECS     bool     `json:"forward_edns_ecs,omitempty"`
	PassDNSSEC         bool     `json:"pass_dnssec,omitempty"`
	Enabled            bool     `json:"enabled"`
}

// ZoneSecondaryDTO represents inbound secondary AXFR/IXFR + NOTIFY configuration.
// TSIGSecret and ClearTSIGSecret are write-only and NEVER emitted in responses.
type ZoneSecondaryDTO struct {
	Enabled                bool     `json:"enabled"`
	PrimaryServers         []string `json:"primary_servers"`
	TSIGName               string   `json:"tsig_name,omitempty"`
	TSIGAlgorithm          string   `json:"tsig_algorithm,omitempty"`
	TSIGSecret             string   `json:"tsig_secret,omitempty"`
	ClearTSIGSecret        bool     `json:"clear_tsig_secret,omitempty"`
	HasTSIGSecret          bool     `json:"has_tsig_secret,omitempty"`
	RefreshIntervalSeconds uint32   `json:"refresh_interval_seconds,omitempty"`
	LastSyncAt             string   `json:"last_sync_at,omitempty"`
	LastSyncSerial         uint32   `json:"last_sync_serial,omitempty"`
	LastSyncError          string   `json:"last_sync_error,omitempty"`
}

// ZoneTransferDTO represents outbound AXFR transfer authorization.
// TSIGSecret and ClearTSIGSecret are write-only and NEVER emitted in responses.
type ZoneTransferDTO struct {
	Enabled         bool     `json:"enabled"`
	AllowedCIDRs    []string `json:"allowed_cidrs"`
	TSIGName        string   `json:"tsig_name,omitempty"`
	TSIGAlgorithm   string   `json:"tsig_algorithm,omitempty"`
	TSIGSecret      string   `json:"tsig_secret,omitempty"`
	ClearTSIGSecret bool     `json:"clear_tsig_secret,omitempty"`
	HasTSIGSecret   bool     `json:"has_tsig_secret,omitempty"`
}

// DNSRRLConfigDTO represents DNS Response Rate Limiting settings (cluster or per-zone).
type DNSRRLConfigDTO struct {
	Enabled            string   `json:"enabled,omitempty"`
	ResponsesPerSecond uint32   `json:"responses_per_second,omitempty"`
	ErrorsPerSecond    uint32   `json:"errors_per_second,omitempty"`
	WindowSeconds      uint32   `json:"window_seconds,omitempty"`
	SlipRatio          uint32   `json:"slip_ratio,omitempty"`
	IPv4PrefixLen      uint32   `json:"ipv4_prefix_len,omitempty"`
	IPv6PrefixLen      uint32   `json:"ipv6_prefix_len,omitempty"`
	ExemptCIDRs        []string `json:"exempt_cidrs,omitempty"`
}

// ZoneResponse is the JSON representation of a DNS zone.
type ZoneResponse struct {
	Zone                 string                          `json:"zone"`
	PrimaryNs            string                          `json:"primary_ns,omitempty"`
	AdminEmail           string                          `json:"admin_email,omitempty"`
	Serial               uint32                          `json:"serial,omitempty"`
	Refresh              uint32                          `json:"refresh,omitempty"`
	Retry                uint32                          `json:"retry,omitempty"`
	Expire               uint32                          `json:"expire,omitempty"`
	MinTTL               uint32                          `json:"min_ttl,omitempty"`
	Nameservers          []string                        `json:"nameservers,omitempty"`
	NameserverGroup      string                          `json:"nameserver_group,omitempty"`
	DefaultTTL           uint32                          `json:"default_ttl,omitempty"`
	DefaultDatacenter    string                          `json:"default_datacenter,omitempty"`
	GeoRoutingOverride   *GeoRoutingResponse             `json:"geo_routing_override,omitempty"`
	CnameFlattening      bool                            `json:"cname_flattening,omitempty"`
	ForwardRules         []DNSForwardRuleDTO             `json:"forward_rules,omitempty"`
	Secondary            *ZoneSecondaryDTO               `json:"secondary,omitempty"`
	Transfer             *ZoneTransferDTO                `json:"transfer,omitempty"`
	RRLOverride          *DNSRRLConfigDTO                `json:"rrl_override,omitempty"`
	DNSSECEnabled        bool                            `json:"dnssec_enabled,omitempty"`
	Sovereignty          *EdgeSovereigntyPolicyDTO       `json:"sovereignty,omitempty"`
	SovereigntyGroupID   string                          `json:"sovereignty_group_id,omitempty"`
	EffectiveSovereignty *EffectiveSovereigntySummaryDTO `json:"effective_sovereignty,omitempty"`
}

// ZoneRequest is the JSON input for creating a DNS zone.
type ZoneRequest struct {
	Zone               string                    `json:"zone"`
	PrimaryNs          string                    `json:"primary_ns"`
	AdminEmail         string                    `json:"admin_email"`
	Serial             uint32                    `json:"serial"`
	Refresh            uint32                    `json:"refresh"`
	Retry              uint32                    `json:"retry"`
	Expire             uint32                    `json:"expire"`
	MinTTL             uint32                    `json:"min_ttl"`
	Nameservers        []string                  `json:"nameservers"`
	NameserverGroup    string                    `json:"nameserver_group"`
	DefaultTTL         uint32                    `json:"default_ttl,omitempty"`
	DefaultDatacenter  string                    `json:"default_datacenter,omitempty"`
	GeoRoutingOverride *GeoRoutingRequest        `json:"geo_routing_override,omitempty"`
	CnameFlattening    bool                      `json:"cname_flattening,omitempty"`
	ForwardRules       []DNSForwardRuleDTO       `json:"forward_rules,omitempty"`
	Secondary          *ZoneSecondaryDTO         `json:"secondary,omitempty"`
	Transfer           *ZoneTransferDTO          `json:"transfer,omitempty"`
	RRLOverride        *DNSRRLConfigDTO          `json:"rrl_override,omitempty"`
	Sovereignty        *EdgeSovereigntyPolicyDTO `json:"sovereignty,omitempty"`
	SovereigntyGroupID string                    `json:"sovereignty_group_id,omitempty"`
	ForceEmptyFleet    bool                      `json:"force_empty_fleet,omitempty"`
}

// GeoTargetDTO represents a single datacenter target inside a DYNA record.
type GeoTargetDTO struct {
	Datacenter string   `json:"datacenter"`
	IPs        []string `json:"ips"`
	Continents []string `json:"continents,omitempty"`
	Countries  []string `json:"countries,omitempty"`
}

// DYNARecordDTO represents the rdata of a GeoDNS DYNA record.
type DYNARecordDTO struct {
	Targets     []GeoTargetDTO `json:"targets"`
	FallbackIPs []string       `json:"fallback_ips,omitempty"`
}

// CAARecordDTO represents structured CAA rdata.
type CAARecordDTO struct {
	Flags uint32 `json:"flags"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

// SVCBRecordDTO represents structured HTTPS / SVCB rdata.
type SVCBRecordDTO struct {
	Priority uint32            `json:"priority"`
	Target   string            `json:"target"`
	Params   map[string]string `json:"params,omitempty"`
}

// TLSARecordDTO represents structured TLSA (DANE) rdata.
type TLSARecordDTO struct {
	Usage        uint32 `json:"usage"`
	Selector     uint32 `json:"selector"`
	MatchingType uint32 `json:"matching_type"`
	Certificate  string `json:"certificate"`
}

// SSHFPRecordDTO represents structured SSHFP rdata.
type SSHFPRecordDTO struct {
	Algorithm   uint32 `json:"algorithm"`
	FpType      uint32 `json:"fp_type"`
	Fingerprint string `json:"fingerprint"`
}

// RecordResponse is the JSON representation of a DNS record.
type RecordResponse struct {
	ID       string          `json:"id"`
	Zone     string          `json:"zone"`
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	TTL      uint32          `json:"ttl"`
	Value    string          `json:"value,omitempty"`
	Priority uint32          `json:"priority,omitempty"`
	Exchange string          `json:"exchange,omitempty"`
	Weight   uint32          `json:"weight,omitempty"`
	Port     uint32          `json:"port,omitempty"`
	Target   string          `json:"target,omitempty"`
	DYNA     *DYNARecordDTO  `json:"dyna,omitempty"`
	CAA      *CAARecordDTO   `json:"caa,omitempty"`
	SVCB     *SVCBRecordDTO  `json:"svcb,omitempty"`
	TLSA     *TLSARecordDTO  `json:"tlsa,omitempty"`
	SSHFP    *SSHFPRecordDTO `json:"sshfp,omitempty"`
}

// RecordRequest is the JSON input for creating/updating a DNS record.
type RecordRequest struct {
	Name      string          `json:"name"`
	Type      string          `json:"type"`
	TTL       uint32          `json:"ttl"`
	Value     string          `json:"value,omitempty"`
	Priority  uint32          `json:"priority,omitempty"`
	Exchange  string          `json:"exchange,omitempty"`
	Weight    uint32          `json:"weight,omitempty"`
	Port      uint32          `json:"port,omitempty"`
	Target    string          `json:"target,omitempty"`
	DYNA      *DYNARecordDTO  `json:"dyna,omitempty"`
	CAA       *CAARecordDTO   `json:"caa,omitempty"`
	SVCB      *SVCBRecordDTO  `json:"svcb,omitempty"`
	TLSA      *TLSARecordDTO  `json:"tlsa,omitempty"`
	SSHFP     *SSHFPRecordDTO `json:"sshfp,omitempty"`
	MatchID   string          `json:"match_id,omitempty"`
	OldRecord *RecordRequest  `json:"old_record,omitempty"`
}

func geoRoutingOverrideFromRequest(req *GeoRoutingRequest) (*pb.GeoRoutingConfig, error) {
	if req == nil {
		return nil, nil
	}
	defDC := strings.TrimSpace(req.DefaultDatacenter)
	if defDC == "" && len(req.Rules) == 0 {
		return nil, nil
	}
	cfg := &pb.GeoRoutingConfig{
		DefaultDatacenter: defDC,
	}
	if len(req.Rules) > 0 {
		cfg.Rules = make([]*pb.GeoRoutingRule, 0, len(req.Rules))
		for i, rule := range req.Rules {
			dc := strings.TrimSpace(rule.Datacenter)
			if dc == "" {
				return nil, fmt.Errorf("geo_routing_override.rules[%d]: datacenter is required", i)
			}
			cont := strings.ToUpper(strings.TrimSpace(rule.Continent))
			if cont != "" && !validContinents[cont] {
				return nil, fmt.Errorf("geo_routing_override.rules[%d]: invalid continent %q", i, rule.Continent)
			}
			cc := strings.ToUpper(strings.TrimSpace(rule.Country))
			if cc != "" && !edgeCountryCodeRe.MatchString(cc) {
				return nil, fmt.Errorf("geo_routing_override.rules[%d]: invalid country %q", i, rule.Country)
			}
			cfg.Rules = append(cfg.Rules, &pb.GeoRoutingRule{
				Continent:  cont,
				Country:    cc,
				Datacenter: dc,
				Priority:   rule.Priority,
			})
		}
	}
	return cfg, nil
}

var validTSIGAlgorithms = map[string]bool{
	"":            true,
	"hmac-sha256": true,
	"hmac-sha512": true,
	"hmac-sha384": true,
	"hmac-sha1":   true,
}

func validateDNSServerAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("server address cannot be empty")
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("invalid DNS server address %q (expected IP or IP:port)", raw)
	}
	if ip := net.ParseIP(host); ip == nil {
		return "", fmt.Errorf("DNS server host %q must be a valid IP address", host)
	}
	if _, err := net.LookupPort("udp", portStr); err != nil {
		return "", fmt.Errorf("invalid DNS server port %q", portStr)
	}
	return net.JoinHostPort(host, portStr), nil
}

func validateCIDRList(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			if ip.To4() != nil {
				s = ip.String() + "/32"
			} else {
				s = ip.String() + "/128"
			}
		} else if _, _, err := net.ParseCIDR(s); err != nil {
			return nil, fmt.Errorf("invalid CIDR or IP %q", raw)
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out, nil
}

func dnsForwardRulesFromDTO(in []DNSForwardRuleDTO) ([]*pb.DNSForwardRule, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > 64 {
		return nil, errors.New("forward_rules cannot exceed 64 entries")
	}
	out := make([]*pb.DNSForwardRule, 0, len(in))
	for i, r := range in {
		sub := strings.ToLower(strings.TrimSpace(r.Subzone))
		if sub == "" {
			sub = "@"
		}
		if len(r.UpstreamServers) == 0 {
			return nil, fmt.Errorf("forward_rules[%d]: at least one upstream_servers entry is required", i)
		}
		upstreams := make([]string, 0, len(r.UpstreamServers))
		for _, rawSrv := range r.UpstreamServers {
			srv, err := validateDNSServerAddr(rawSrv)
			if err != nil {
				return nil, fmt.Errorf("forward_rules[%d]: %w", i, err)
			}
			upstreams = append(upstreams, srv)
		}
		out = append(out, &pb.DNSForwardRule{
			Subzone:            sub,
			UpstreamServers:    upstreams,
			MaxCacheTtlSeconds: r.MaxCacheTTLSeconds,
			ForwardEdnsEcs:     r.ForwardEDNSECS,
			PassDnssec:         r.PassDNSSEC,
			Enabled:            r.Enabled,
		})
	}
	return out, nil
}

func dnsForwardRulesToDTO(in []*pb.DNSForwardRule) []DNSForwardRuleDTO {
	if len(in) == 0 {
		return nil
	}
	out := make([]DNSForwardRuleDTO, 0, len(in))
	for _, r := range in {
		out = append(out, DNSForwardRuleDTO{
			Subzone:            r.Subzone,
			UpstreamServers:    nonNilStrings(r.UpstreamServers),
			MaxCacheTTLSeconds: r.MaxCacheTtlSeconds,
			ForwardEDNSECS:     r.ForwardEdnsEcs,
			PassDNSSEC:         r.PassDnssec,
			Enabled:            r.Enabled,
		})
	}
	return out
}

func validateTSIGFields(name, alg, secret string, clear bool, existingSecret string) (string, string, string, error) {
	normName := strings.ToLower(strings.TrimSpace(name))
	normAlg := strings.ToLower(strings.TrimSpace(alg))
	if !validTSIGAlgorithms[normAlg] {
		return "", "", "", fmt.Errorf("tsig_algorithm must be hmac-sha256, hmac-sha512, hmac-sha384, or hmac-sha1 (got %q)", alg)
	}
	normSecret := strings.TrimSpace(secret)
	if clear && normSecret != "" {
		return "", "", "", errors.New("cannot specify both tsig_secret and clear_tsig_secret")
	}
	if normSecret != "" {
		if _, err := base64.StdEncoding.DecodeString(normSecret); err != nil {
			return "", "", "", errors.New("tsig_secret must be valid base64")
		}
		if normAlg == "" {
			normAlg = "hmac-sha256"
		}
	} else if clear {
		normSecret = ""
	} else {
		normSecret = existingSecret
	}
	if normSecret != "" && normName == "" {
		return "", "", "", errors.New("tsig_name is required when tsig_secret is set")
	}
	return normName, normAlg, normSecret, nil
}

func zoneSecondaryFromDTO(dto *ZoneSecondaryDTO, existing *pb.ZoneSecondaryConfig) (*pb.ZoneSecondaryConfig, error) {
	if dto == nil {
		return nil, nil
	}
	var existingSecret string
	var lastSyncAt int64
	var lastSyncSerial uint32
	var lastSyncErr string
	if existing != nil {
		existingSecret = existing.TsigSecret
		lastSyncAt = existing.LastSyncAt
		lastSyncSerial = existing.LastSyncSerial
		lastSyncErr = existing.LastSyncError
	}
	if dto.Enabled && len(dto.PrimaryServers) == 0 {
		return nil, errors.New("secondary.primary_servers is required when secondary is enabled")
	}
	primaries := make([]string, 0, len(dto.PrimaryServers))
	for _, rawSrv := range dto.PrimaryServers {
		srv, err := validateDNSServerAddr(rawSrv)
		if err != nil {
			return nil, fmt.Errorf("secondary.primary_servers: %w", err)
		}
		primaries = append(primaries, srv)
	}
	tsigName, tsigAlg, tsigSecret, err := validateTSIGFields(dto.TSIGName, dto.TSIGAlgorithm, dto.TSIGSecret, dto.ClearTSIGSecret, existingSecret)
	if err != nil {
		return nil, fmt.Errorf("secondary: %w", err)
	}
	return &pb.ZoneSecondaryConfig{
		Enabled:                dto.Enabled,
		PrimaryServers:         primaries,
		TsigName:               tsigName,
		TsigAlgorithm:          tsigAlg,
		TsigSecret:             tsigSecret,
		RefreshIntervalSeconds: dto.RefreshIntervalSeconds,
		LastSyncAt:             lastSyncAt,
		LastSyncSerial:         lastSyncSerial,
		LastSyncError:          lastSyncErr,
	}, nil
}

func zoneSecondaryToDTO(s *pb.ZoneSecondaryConfig) *ZoneSecondaryDTO {
	if s == nil {
		return nil
	}
	dto := &ZoneSecondaryDTO{
		Enabled:                s.Enabled,
		PrimaryServers:         nonNilStrings(s.PrimaryServers),
		TSIGName:               s.TsigName,
		TSIGAlgorithm:          s.TsigAlgorithm,
		HasTSIGSecret:          s.TsigSecret != "",
		RefreshIntervalSeconds: s.RefreshIntervalSeconds,
		LastSyncSerial:         s.LastSyncSerial,
		LastSyncError:          s.LastSyncError,
	}
	if s.LastSyncAt > 0 {
		dto.LastSyncAt = time.Unix(s.LastSyncAt, 0).UTC().Format(time.RFC3339)
	}
	return dto
}

func zoneTransferFromDTO(dto *ZoneTransferDTO, existing *pb.ZoneTransferConfig) (*pb.ZoneTransferConfig, error) {
	if dto == nil {
		return nil, nil
	}
	var existingSecret string
	if existing != nil {
		existingSecret = existing.TsigSecret
	}
	cidrs, err := validateCIDRList(dto.AllowedCIDRs)
	if err != nil {
		return nil, fmt.Errorf("transfer.allowed_cidrs: %w", err)
	}
	tsigName, tsigAlg, tsigSecret, err := validateTSIGFields(dto.TSIGName, dto.TSIGAlgorithm, dto.TSIGSecret, dto.ClearTSIGSecret, existingSecret)
	if err != nil {
		return nil, fmt.Errorf("transfer: %w", err)
	}
	if dto.Enabled && len(cidrs) == 0 && tsigSecret == "" {
		return nil, errors.New("transfer requires at least one allowed_cidrs entry or a TSIG key when enabled")
	}
	return &pb.ZoneTransferConfig{
		Enabled:       dto.Enabled,
		AllowedCidrs:  cidrs,
		TsigName:      tsigName,
		TsigAlgorithm: tsigAlg,
		TsigSecret:    tsigSecret,
	}, nil
}

func zoneTransferToDTO(t *pb.ZoneTransferConfig) *ZoneTransferDTO {
	if t == nil {
		return nil
	}
	return &ZoneTransferDTO{
		Enabled:       t.Enabled,
		AllowedCIDRs:  nonNilStrings(t.AllowedCidrs),
		TSIGName:      t.TsigName,
		TSIGAlgorithm: t.TsigAlgorithm,
		HasTSIGSecret: t.TsigSecret != "",
	}
}

func dnsRRLFromDTO(dto *DNSRRLConfigDTO) (*pb.DNSRRLConfig, error) {
	if dto == nil {
		return nil, nil
	}
	enabled, err := parseTriState(dto.Enabled)
	if err != nil {
		return nil, fmt.Errorf("rrl.enabled: %w", err)
	}
	if dto.SlipRatio > 10 {
		return nil, errors.New("rrl.slip_ratio must be between 0 and 10")
	}
	if dto.IPv4PrefixLen != 0 && (dto.IPv4PrefixLen < 8 || dto.IPv4PrefixLen > 32) {
		return nil, errors.New("rrl.ipv4_prefix_len must be between 8 and 32")
	}
	if dto.IPv6PrefixLen != 0 && (dto.IPv6PrefixLen < 32 || dto.IPv6PrefixLen > 128) {
		return nil, errors.New("rrl.ipv6_prefix_len must be between 32 and 128")
	}
	exempt, err := validateCIDRList(dto.ExemptCIDRs)
	if err != nil {
		return nil, fmt.Errorf("rrl.exempt_cidrs: %w", err)
	}
	if enabled == pb.TriState_TRI_STATE_UNSPECIFIED && dto.ResponsesPerSecond == 0 && dto.ErrorsPerSecond == 0 &&
		dto.WindowSeconds == 0 && dto.SlipRatio == 0 && dto.IPv4PrefixLen == 0 && dto.IPv6PrefixLen == 0 && len(exempt) == 0 {
		return nil, nil
	}
	return &pb.DNSRRLConfig{
		Enabled:            enabled,
		ResponsesPerSecond: dto.ResponsesPerSecond,
		ErrorsPerSecond:    dto.ErrorsPerSecond,
		WindowSeconds:      dto.WindowSeconds,
		SlipRatio:          dto.SlipRatio,
		Ipv4PrefixLen:      dto.IPv4PrefixLen,
		Ipv6PrefixLen:      dto.IPv6PrefixLen,
		ExemptCidrs:        exempt,
	}, nil
}

func dnsRRLToDTO(c *pb.DNSRRLConfig) *DNSRRLConfigDTO {
	if c == nil {
		return nil
	}
	dto := &DNSRRLConfigDTO{
		Enabled:            formatTriState(c.Enabled),
		ResponsesPerSecond: c.ResponsesPerSecond,
		ErrorsPerSecond:    c.ErrorsPerSecond,
		WindowSeconds:      c.WindowSeconds,
		SlipRatio:          c.SlipRatio,
		IPv4PrefixLen:      c.Ipv4PrefixLen,
		IPv6PrefixLen:      c.Ipv6PrefixLen,
		ExemptCIDRs:        c.ExemptCidrs,
	}
	if dto.Enabled == "" && dto.ResponsesPerSecond == 0 && dto.ErrorsPerSecond == 0 &&
		dto.WindowSeconds == 0 && dto.SlipRatio == 0 && dto.IPv4PrefixLen == 0 && dto.IPv6PrefixLen == 0 && len(dto.ExemptCIDRs) == 0 {
		return nil
	}
	return dto
}

func (h *Handler) zoneToResponse(z *pb.ZoneConfig) ZoneResponse {
	resp := ZoneResponse{
		Zone:                 z.Zone,
		PrimaryNs:            z.PrimaryNs,
		AdminEmail:           z.AdminEmail,
		Serial:               z.Serial,
		Refresh:              z.Refresh,
		Retry:                z.Retry,
		Expire:               z.Expire,
		MinTTL:               z.MinTtl,
		Nameservers:          z.Nameservers,
		NameserverGroup:      z.NameserverGroup,
		DefaultTTL:           z.DefaultTtl,
		DefaultDatacenter:    z.DefaultDatacenter,
		CnameFlattening:      z.CnameFlattening,
		ForwardRules:         dnsForwardRulesToDTO(z.ForwardRules),
		Secondary:            zoneSecondaryToDTO(z.Secondary),
		Transfer:             zoneTransferToDTO(z.Transfer),
		RRLOverride:          dnsRRLToDTO(z.RrlOverride),
		DNSSECEnabled:        z.GetDnssec().GetEnabled(),
		Sovereignty:          sovereigntyPolicyToDTO(z.Sovereignty),
		SovereigntyGroupID:   z.SovereigntyGroupId,
		EffectiveSovereignty: h.effectiveSovereigntyForZone(z),
	}
	if z.GeoRoutingOverride != nil && (z.GeoRoutingOverride.DefaultDatacenter != "" || len(z.GeoRoutingOverride.Rules) > 0) {
		gr := geoRoutingToResponse(z.GeoRoutingOverride)
		resp.GeoRoutingOverride = &gr
	}
	return resp
}

func formatSVCBValue(s *pb.SVCBRecord) string {
	target := s.Target
	if target == "" {
		target = "."
	}
	if len(s.Params) == 0 {
		return fmt.Sprintf("%d %s", s.Priority, target)
	}
	keys := make([]string, 0, len(s.Params))
	for k := range s.Params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys)+2)
	parts = append(parts, fmt.Sprintf("%d", s.Priority), target)
	for _, k := range keys {
		v := s.Params[k]
		if v == "" {
			parts = append(parts, k)
		} else {
			parts = append(parts, fmt.Sprintf("%s=%s", k, v))
		}
	}
	return strings.Join(parts, " ")
}

func recordToResponse(r *pb.DNSRecord) RecordResponse {
	resp := RecordResponse{
		ID:   config.DNSRecordRdataKey(r),
		Zone: r.Zone,
		Name: r.Name,
		Type: r.Type.String(),
		TTL:  r.Ttl,
	}
	switch v := r.Rdata.(type) {
	case *pb.DNSRecord_Value:
		resp.Value = v.Value
	case *pb.DNSRecord_Mx:
		resp.Priority = v.Mx.Priority
		resp.Exchange = v.Mx.Exchange
	case *pb.DNSRecord_Srv:
		resp.Priority = v.Srv.Priority
		resp.Weight = v.Srv.Weight
		resp.Port = v.Srv.Port
		resp.Target = v.Srv.Target
	case *pb.DNSRecord_Dyna:
		if v.Dyna != nil {
			targets := make([]GeoTargetDTO, 0, len(v.Dyna.Targets))
			for _, t := range v.Dyna.Targets {
				targets = append(targets, GeoTargetDTO{
					Datacenter: t.Datacenter,
					IPs:        nonNilStrings(t.Ips),
					Continents: nonNilStrings(t.Continents),
					Countries:  nonNilStrings(t.Countries),
				})
			}
			resp.DYNA = &DYNARecordDTO{
				Targets:     targets,
				FallbackIPs: nonNilStrings(v.Dyna.FallbackIps),
			}
		}
	case *pb.DNSRecord_Caa:
		if v.Caa != nil {
			resp.CAA = &CAARecordDTO{
				Flags: v.Caa.Flags,
				Tag:   v.Caa.Tag,
				Value: v.Caa.Value,
			}
			resp.Value = fmt.Sprintf(`%d %s "%s"`, v.Caa.Flags, v.Caa.Tag, v.Caa.Value)
		}
	case *pb.DNSRecord_Svcb:
		if v.Svcb != nil {
			resp.SVCB = &SVCBRecordDTO{
				Priority: v.Svcb.Priority,
				Target:   v.Svcb.Target,
				Params:   v.Svcb.Params,
			}
			resp.Value = formatSVCBValue(v.Svcb)
		}
	case *pb.DNSRecord_Tlsa:
		if v.Tlsa != nil {
			resp.TLSA = &TLSARecordDTO{
				Usage:        v.Tlsa.Usage,
				Selector:     v.Tlsa.Selector,
				MatchingType: v.Tlsa.MatchingType,
				Certificate:  v.Tlsa.Certificate,
			}
			resp.Value = fmt.Sprintf("%d %d %d %s", v.Tlsa.Usage, v.Tlsa.Selector, v.Tlsa.MatchingType, v.Tlsa.Certificate)
		}
	case *pb.DNSRecord_Sshfp:
		if v.Sshfp != nil {
			resp.SSHFP = &SSHFPRecordDTO{
				Algorithm:   v.Sshfp.Algorithm,
				FpType:      v.Sshfp.FpType,
				Fingerprint: v.Sshfp.Fingerprint,
			}
			resp.Value = fmt.Sprintf("%d %d %s", v.Sshfp.Algorithm, v.Sshfp.FpType, v.Sshfp.Fingerprint)
		}
	}
	return resp
}

func (h *Handler) handleListZones(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	zones := h.store.ListDNSZones()

	result := make([]ZoneResponse, 0, len(zones))
	for _, z := range zones {
		if info.CanAccessDomain(z.Zone) {
			result = append(result, h.zoneToResponse(z))
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetZone(w http.ResponseWriter, r *http.Request) {
	zoneName := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zoneName) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}
	z, ok := h.store.GetDNSZone(zoneName)
	if !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}
	writeJSON(w, http.StatusOK, h.zoneToResponse(z))
}

func (h *Handler) handleCreateZone(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req ZoneRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Zone == "" {
		writeError(w, http.StatusBadRequest, "zone is required")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(req.Zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}
	if !info.CanManage() && (len(req.ForwardRules) > 0 || req.Secondary != nil || req.Transfer != nil || req.RRLOverride != nil ||
		(req.Sovereignty != nil && strings.TrimSpace(req.Sovereignty.Mode) != "") || strings.TrimSpace(req.SovereigntyGroupID) != "") {
		writeError(w, http.StatusForbidden, "manage or admin scope required to configure forwarding, transfers, secondary sync, RRL, or sovereignty")
		return
	}

	geoOverride, err := geoRoutingOverrideFromRequest(req.GeoRoutingOverride)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	forwardRules, err := dnsForwardRulesFromDTO(req.ForwardRules)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	secondary, err := zoneSecondaryFromDTO(req.Secondary, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	transfer, err := zoneTransferFromDTO(req.Transfer, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rrlOverride, err := dnsRRLFromDTO(req.RRLOverride)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sovereignty, err := sovereigntyPolicyFromDTO(req.Sovereignty)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sovGroupID, err := validateSovereigntyGroupRef(h.store, req.SovereigntyGroupID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if effPol, err := h.effectivePolicyForCheck(sovereignty, sovGroupID); err == nil {
		if !h.checkZeroCompliantGuard(w, effPol, req.ForceEmptyFleet) {
			return
		}
	}

	zone := &pb.ZoneConfig{
		Zone:               req.Zone,
		PrimaryNs:          req.PrimaryNs,
		AdminEmail:         req.AdminEmail,
		Serial:             req.Serial,
		Refresh:            req.Refresh,
		Retry:              req.Retry,
		Expire:             req.Expire,
		MinTtl:             req.MinTTL,
		Nameservers:        req.Nameservers,
		NameserverGroup:    req.NameserverGroup,
		DefaultTtl:         req.DefaultTTL,
		DefaultDatacenter:  strings.TrimSpace(req.DefaultDatacenter),
		GeoRoutingOverride: geoOverride,
		CnameFlattening:    req.CnameFlattening,
		ForwardRules:       forwardRules,
		Secondary:          secondary,
		Transfer:           transfer,
		RrlOverride:        rrlOverride,
		Sovereignty:        sovereignty,
		SovereigntyGroupId: sovGroupID,
	}

	if zone.NameserverGroup != "" {
		group, ok := h.store.GetNameserverGroup(zone.NameserverGroup)
		if !ok {
			writeError(w, http.StatusBadRequest, "nameserver group not found")
			return
		}
		zone.Nameservers = group.Nameservers
		if zone.PrimaryNs == "" && len(group.Nameservers) > 0 {
			zone.PrimaryNs = group.Nameservers[0]
		}
	}

	h.populateZoneDefaults(zone)

	if err := h.propose(pb.EntryType_DNS_ZONE_CHANGE, zone); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, h.zoneToResponse(zone))
}

func (h *Handler) handleListRecords(w http.ResponseWriter, r *http.Request) {
	zone := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)

	if !info.CanAccessDomain(zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	excludeDYNA := r.URL.Query().Get("exclude_dyna") == "true"
	records := h.store.GetAllDNSRecordsForZone(zone)
	result := make([]RecordResponse, 0, len(records))
	for _, rec := range records {
		if excludeDYNA && rec.Type == pb.DNSRecordType_DYNA {
			continue
		}
		result = append(result, recordToResponse(rec))
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleCreateRecord(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zone := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)

	if !info.CanAccessDomain(zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	var req RecordRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Name == "" || req.Type == "" {
		writeError(w, http.StatusBadRequest, "name and type are required")
		return
	}

	rtype, ok := parseDNSRecordType(req.Type)
	if !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown record type: %s", req.Type))
		return
	}

	record := &pb.DNSRecord{
		Zone: zone,
		Name: req.Name,
		Type: rtype,
		Ttl:  req.TTL,
	}

	if err := setRecordRdata(record, rtype, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if rtype == pb.DNSRecordType_POOL {
		poolName := record.GetValue()
		if _, ok := h.store.GetDNSPool(poolName); !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("dns pool %q not found", poolName))
			return
		}
	}

	if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, record); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, recordToResponse(record))
}

func (h *Handler) handleDeleteRecord(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zone := r.PathValue("zone")
	name := r.PathValue("name")
	rtypeStr := r.PathValue("type")

	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	rtype, ok := parseDNSRecordType(rtypeStr)
	if !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown record type: %s", rtypeStr))
		return
	}

	matchID := strings.TrimSpace(r.URL.Query().Get("id"))
	var bodyRec *pb.DNSRecord
	if matchID == "" && r.Body != nil {
		var req RecordRequest
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		if err == nil && (req.Value != "" || req.Exchange != "" || req.Target != "" || req.DYNA != nil || req.CAA != nil || req.SVCB != nil || req.TLSA != nil || req.SSHFP != nil || req.MatchID != "") {
			if req.MatchID != "" {
				matchID = req.MatchID
			} else {
				cand := &pb.DNSRecord{Zone: zone, Name: name, Type: rtype}
				if rErr := setRecordRdata(cand, rtype, req); rErr != nil {
					writeError(w, http.StatusBadRequest, rErr.Error())
					return
				}
				bodyRec = cand
			}
		}
	}

	if matchID != "" || bodyRec != nil {
		existing := h.store.GetDNSRecords(zone, name, rtype)
		var target *pb.DNSRecord
		for _, cur := range existing {
			if matchID != "" && config.DNSRecordRdataKey(cur) == matchID {
				target = cur
				break
			}
			if bodyRec != nil && config.DNSRecordRdataKey(cur) == config.DNSRecordRdataKey(bodyRec) {
				target = cur
				break
			}
		}
		if target == nil {
			writeError(w, http.StatusNotFound, "record not found")
			return
		}
		if err := h.propose(pb.EntryType_DNS_RECORD_DELETE_EXACT, target); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
		return
	}

	// Empty rdata signals whole-RRset deletion in the FSM.
	record := &pb.DNSRecord{Zone: zone, Name: name, Type: rtype}
	if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, record); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handleDeleteZone(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zone := r.PathValue("zone")

	if _, ok := h.store.GetDNSZone(zone); !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}

	// Propose a ZoneConfig with only the zone name set — the FSM interprets
	// zero Serial + empty PrimaryNs as a deletion sentinel.
	if err := h.propose(pb.EntryType_DNS_ZONE_CHANGE, &pb.ZoneConfig{Zone: zone}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) populateZoneDefaults(zone *pb.ZoneConfig) {
	nsDomain := h.defaultNSDomain
	if nsDomain == "" {
		nsDomain = zone.Zone
	}

	if zone.PrimaryNs == "" {
		zone.PrimaryNs = fmt.Sprintf("ns1.%s.", nsDomain)
	}
	if zone.AdminEmail == "" {
		if g := h.store.GetGlobalSettings(); g != nil && g.AdminEmail != "" {
			zone.AdminEmail = strings.ReplaceAll(g.AdminEmail, "@", ".") + "."
		}
	}
	if len(zone.Nameservers) == 0 {
		zone.Nameservers = make([]string, 4)
		for i := range 4 {
			zone.Nameservers[i] = fmt.Sprintf("ns%d.%s.", i+1, nsDomain)
		}
	}
	if zone.Serial == 0 {
		zone.Serial = 1
	}
	if zone.Refresh == 0 {
		zone.Refresh = 3600
	}
	if zone.Retry == 0 {
		zone.Retry = 900
	}
	if zone.Expire == 0 {
		zone.Expire = 604800
	}
	if zone.MinTtl == 0 {
		zone.MinTtl = 300
	}
}

// ZonePatchRequest supports partial updates to zone configuration.
type ZonePatchRequest struct {
	PrimaryNs          *string                   `json:"primary_ns,omitempty"`
	AdminEmail         *string                   `json:"admin_email,omitempty"`
	Serial             *uint32                   `json:"serial,omitempty"`
	Refresh            *uint32                   `json:"refresh,omitempty"`
	Retry              *uint32                   `json:"retry,omitempty"`
	Expire             *uint32                   `json:"expire,omitempty"`
	MinTTL             *uint32                   `json:"min_ttl,omitempty"`
	NameserverGroup    *string                   `json:"nameserver_group,omitempty"`
	Nameservers        []string                  `json:"nameservers,omitempty"`
	DefaultTTL         *uint32                   `json:"default_ttl,omitempty"`
	DefaultDatacenter  *string                   `json:"default_datacenter,omitempty"`
	GeoRoutingOverride *GeoRoutingRequest        `json:"geo_routing_override,omitempty"`
	CnameFlattening    *bool                     `json:"cname_flattening,omitempty"`
	ForwardRules       []DNSForwardRuleDTO       `json:"forward_rules,omitempty"`
	Secondary          *ZoneSecondaryDTO         `json:"secondary,omitempty"`
	Transfer           *ZoneTransferDTO          `json:"transfer,omitempty"`
	RRLOverride        *DNSRRLConfigDTO          `json:"rrl_override,omitempty"`
	Sovereignty        *EdgeSovereigntyPolicyDTO `json:"sovereignty,omitempty"`
	SovereigntyGroupID *string                   `json:"sovereignty_group_id,omitempty"`
	ForceEmptyFleet    bool                      `json:"force_empty_fleet,omitempty"`
}

func (h *Handler) handlePatchZone(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zoneName := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zoneName) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	existing, ok := h.store.GetDNSZone(zoneName)
	if !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	var req ZonePatchRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	var rawFields map[string]json.RawMessage
	_ = json.Unmarshal(rawBody, &rawFields)

	_, hasForwardKey := rawFields["forward_rules"]
	_, hasSecondaryKey := rawFields["secondary"]
	_, hasTransferKey := rawFields["transfer"]
	_, hasRRLKey := rawFields["rrl_override"]
	_, hasSovKey := rawFields["sovereignty"]
	_, hasSovGrpKey := rawFields["sovereignty_group_id"]
	if !info.CanManage() && (hasForwardKey || hasSecondaryKey || hasTransferKey || hasRRLKey || hasSovKey || hasSovGrpKey) {
		writeError(w, http.StatusForbidden, "manage or admin scope required to modify forwarding, transfers, secondary sync, RRL, or sovereignty")
		return
	}

	updated := proto.Clone(existing).(*pb.ZoneConfig)
	if req.Serial != nil {
		updated.Serial = *req.Serial
	} else {
		updated.Serial = existing.Serial + 1
	}

	if req.PrimaryNs != nil {
		updated.PrimaryNs = *req.PrimaryNs
	}
	if req.AdminEmail != nil {
		updated.AdminEmail = *req.AdminEmail
	}
	if req.Refresh != nil {
		updated.Refresh = *req.Refresh
	}
	if req.Retry != nil {
		updated.Retry = *req.Retry
	}
	if req.Expire != nil {
		updated.Expire = *req.Expire
	}
	if req.MinTTL != nil {
		updated.MinTtl = *req.MinTTL
	}
	if req.DefaultTTL != nil {
		updated.DefaultTtl = *req.DefaultTTL
	}
	if req.DefaultDatacenter != nil {
		updated.DefaultDatacenter = strings.TrimSpace(*req.DefaultDatacenter)
	}
	if req.CnameFlattening != nil {
		updated.CnameFlattening = *req.CnameFlattening
	}
	if _, hasGeoKey := rawFields["geo_routing_override"]; hasGeoKey {
		geoOverride, err := geoRoutingOverrideFromRequest(req.GeoRoutingOverride)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.GeoRoutingOverride = geoOverride
	}
	if hasForwardKey {
		rules, err := dnsForwardRulesFromDTO(req.ForwardRules)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.ForwardRules = rules
	}
	if hasSecondaryKey {
		sec, err := zoneSecondaryFromDTO(req.Secondary, existing.Secondary)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.Secondary = sec
	}
	if hasTransferKey {
		tr, err := zoneTransferFromDTO(req.Transfer, existing.Transfer)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.Transfer = tr
	}
	if hasRRLKey {
		rrl, err := dnsRRLFromDTO(req.RRLOverride)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.RrlOverride = rrl
	}
	if hasSovKey {
		sov, err := sovereigntyPolicyFromDTO(req.Sovereignty)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.Sovereignty = sov
	}
	if hasSovGrpKey && req.SovereigntyGroupID != nil {
		gid, err := validateSovereigntyGroupRef(h.store, *req.SovereigntyGroupID)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.SovereigntyGroupId = gid
	} else if hasSovGrpKey {
		updated.SovereigntyGroupId = ""
	}
	if hasSovKey || hasSovGrpKey {
		if effPol, err := h.effectivePolicyForCheck(updated.Sovereignty, updated.SovereigntyGroupId); err == nil {
			if !h.checkZeroCompliantGuard(w, effPol, req.ForceEmptyFleet) {
				return
			}
		}
	}
	// Always preserve DNSSEC state managed via dedicated /dnssec endpoints.
	updated.Dnssec = existing.Dnssec
	if err := h.applyNameserverPatch(updated, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Guard against the FSM zone-deletion sentinel (PrimaryNs=="" && Serial==0 && len(Nameservers)==0) (HIGH-01).
	if updated.Serial == 0 {
		writeError(w, http.StatusBadRequest, "serial must be >= 1")
		return
	}
	if strings.TrimSpace(updated.PrimaryNs) == "" && len(updated.Nameservers) == 0 {
		writeError(w, http.StatusBadRequest, "primary_ns or nameservers must be non-empty")
		return
	}

	if err := h.propose(pb.EntryType_DNS_ZONE_CHANGE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, h.zoneToResponse(updated))
}

func (h *Handler) applyNameserverPatch(zone *pb.ZoneConfig, req ZonePatchRequest) error {
	if req.NameserverGroup != nil {
		groupName := *req.NameserverGroup
		if groupName != "" {
			group, ok := h.store.GetNameserverGroup(groupName)
			if !ok {
				return fmt.Errorf("nameserver group not found")
			}
			zone.NameserverGroup = groupName
			zone.Nameservers = group.Nameservers
		} else {
			zone.NameserverGroup = ""
		}
	}
	if req.Nameservers != nil && (req.NameserverGroup == nil || *req.NameserverGroup == "") {
		zone.Nameservers = req.Nameservers
	}
	return nil
}

func (h *Handler) handleUpdateRecord(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	zone := r.PathValue("zone")
	name := r.PathValue("name")
	rtypeStr := r.PathValue("type")

	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zone) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}

	rtype, ok := parseDNSRecordType(rtypeStr)
	if !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown record type: %s", rtypeStr))
		return
	}

	existing := h.store.GetDNSRecords(zone, name, rtype)
	if len(existing) == 0 {
		writeError(w, http.StatusNotFound, "record not found")
		return
	}

	var req RecordRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	record := &pb.DNSRecord{
		Zone: zone,
		Name: name,
		Type: rtype,
		Ttl:  req.TTL,
	}

	if err := setRecordRdata(record, rtype, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if rtype == pb.DNSRecordType_POOL {
		poolName := record.GetValue()
		if _, ok := h.store.GetDNSPool(poolName); !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("dns pool %q not found", poolName))
			return
		}
	}

	// Find exact existing record to replace cleanly without clobbering siblings.
	var oldRec *pb.DNSRecord
	matchID := strings.TrimSpace(req.MatchID)
	if matchID == "" {
		matchID = strings.TrimSpace(r.URL.Query().Get("id"))
	}
	if matchID != "" {
		for _, cur := range existing {
			if config.DNSRecordRdataKey(cur) == matchID {
				oldRec = cur
				break
			}
		}
		if oldRec == nil {
			writeError(w, http.StatusNotFound, "matching record not found")
			return
		}
	} else if req.OldRecord != nil {
		cand := &pb.DNSRecord{Zone: zone, Name: name, Type: rtype}
		if err := setRecordRdata(cand, rtype, *req.OldRecord); err != nil {
			writeError(w, http.StatusBadRequest, "invalid old_record: "+err.Error())
			return
		}
		oldKey := config.DNSRecordRdataKey(cand)
		for _, cur := range existing {
			if config.DNSRecordRdataKey(cur) == oldKey {
				oldRec = cur
				break
			}
		}
		if oldRec == nil {
			writeError(w, http.StatusNotFound, "matching old_record not found")
			return
		}
	} else if len(existing) == 1 || rtype == pb.DNSRecordType_CNAME || rtype == pb.DNSRecordType_DYNA || rtype == pb.DNSRecordType_POOL {
		oldRec = existing[0]
	} else {
		writeError(w, http.StatusBadRequest, "multiple records exist for this name and type; provide match_id or old_record")
		return
	}

	update := &pb.DNSRecordUpdate{
		OldRecord: oldRec,
		NewRecord: record,
	}
	if err := h.propose(pb.EntryType_DNS_RECORD_UPDATE_EXACT, update); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, recordToResponse(record))
}

func setRecordRdata(record *pb.DNSRecord, rtype pb.DNSRecordType, req RecordRequest) error {
	switch rtype {
	case pb.DNSRecordType_MX:
		if req.Exchange == "" {
			return fmt.Errorf("exchange is required for MX records")
		}
		record.Rdata = &pb.DNSRecord_Mx{Mx: &pb.MXRecord{
			Priority: req.Priority,
			Exchange: req.Exchange,
		}}
	case pb.DNSRecordType_SRV:
		if req.Target == "" {
			return fmt.Errorf("target is required for SRV records")
		}
		record.Rdata = &pb.DNSRecord_Srv{Srv: &pb.SRVRecord{
			Priority: req.Priority,
			Weight:   req.Weight,
			Port:     req.Port,
			Target:   req.Target,
		}}
	case pb.DNSRecordType_DYNA:
		if req.DYNA == nil {
			return fmt.Errorf("dyna payload is required for DYNA records")
		}
		targets := make([]*pb.GeoTarget, 0, len(req.DYNA.Targets))
		for _, t := range req.DYNA.Targets {
			targets = append(targets, &pb.GeoTarget{
				Datacenter: strings.TrimSpace(t.Datacenter),
				Ips:        trimStrings(t.IPs),
				Continents: trimStrings(t.Continents),
				Countries:  trimStrings(t.Countries),
			})
		}
		record.Rdata = &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{
			Targets:     targets,
			FallbackIps: trimStrings(req.DYNA.FallbackIPs),
		}}
	case pb.DNSRecordType_CAA:
		if req.CAA == nil {
			return fmt.Errorf("caa payload is required for CAA records")
		}
		if req.CAA.Flags > 255 {
			return fmt.Errorf("caa.flags must be between 0 and 255")
		}
		tag := strings.ToLower(strings.TrimSpace(req.CAA.Tag))
		switch tag {
		case "issue", "issuewild", "iodef", "contactemail", "contactphone":
		default:
			return fmt.Errorf("caa.tag must be issue, issuewild, iodef, contactemail, or contactphone (got %q)", req.CAA.Tag)
		}
		val := strings.TrimSpace(req.CAA.Value)
		if val == "" {
			return fmt.Errorf("caa.value is required")
		}
		record.Rdata = &pb.DNSRecord_Caa{Caa: &pb.CAARecord{
			Flags: req.CAA.Flags,
			Tag:   tag,
			Value: val,
		}}
	case pb.DNSRecordType_HTTPS, pb.DNSRecordType_SVCB:
		if req.SVCB == nil {
			return fmt.Errorf("svcb payload is required for %s records", rtype.String())
		}
		if req.SVCB.Priority > 65535 {
			return fmt.Errorf("svcb.priority must be between 0 and 65535")
		}
		target := strings.TrimSpace(req.SVCB.Target)
		if target == "" {
			target = "."
		}
		var params map[string]string
		if len(req.SVCB.Params) > 0 {
			params = make(map[string]string, len(req.SVCB.Params))
			for k, v := range req.SVCB.Params {
				nk := strings.ToLower(strings.TrimSpace(k))
				if nk == "" {
					continue
				}
				params[nk] = strings.TrimSpace(v)
			}
		}
		record.Rdata = &pb.DNSRecord_Svcb{Svcb: &pb.SVCBRecord{
			Priority: req.SVCB.Priority,
			Target:   target,
			Params:   params,
		}}
	case pb.DNSRecordType_TLSA:
		if req.TLSA == nil {
			return fmt.Errorf("tlsa payload is required for TLSA records")
		}
		if req.TLSA.Usage > 3 {
			return fmt.Errorf("tlsa.usage must be between 0 and 3")
		}
		if req.TLSA.Selector > 1 {
			return fmt.Errorf("tlsa.selector must be 0 or 1")
		}
		if req.TLSA.MatchingType > 2 {
			return fmt.Errorf("tlsa.matching_type must be 0, 1, or 2")
		}
		certHex := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(req.TLSA.Certificate), " ", ""))
		if certHex == "" {
			return fmt.Errorf("tlsa.certificate is required")
		}
		if _, err := hex.DecodeString(certHex); err != nil {
			return fmt.Errorf("tlsa.certificate must be valid hex")
		}
		record.Rdata = &pb.DNSRecord_Tlsa{Tlsa: &pb.TLSARecord{
			Usage:        req.TLSA.Usage,
			Selector:     req.TLSA.Selector,
			MatchingType: req.TLSA.MatchingType,
			Certificate:  certHex,
		}}
	case pb.DNSRecordType_SSHFP:
		if req.SSHFP == nil {
			return fmt.Errorf("sshfp payload is required for SSHFP records")
		}
		if req.SSHFP.Algorithm < 1 || req.SSHFP.Algorithm > 6 {
			return fmt.Errorf("sshfp.algorithm must be between 1 and 6")
		}
		if req.SSHFP.FpType < 1 || req.SSHFP.FpType > 2 {
			return fmt.Errorf("sshfp.fp_type must be 1 (SHA-1) or 2 (SHA-256)")
		}
		fpHex := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(req.SSHFP.Fingerprint), " ", ""))
		if fpHex == "" {
			return fmt.Errorf("sshfp.fingerprint is required")
		}
		if _, err := hex.DecodeString(fpHex); err != nil {
			return fmt.Errorf("sshfp.fingerprint must be valid hex")
		}
		record.Rdata = &pb.DNSRecord_Sshfp{Sshfp: &pb.SSHFPRecord{
			Algorithm:   req.SSHFP.Algorithm,
			FpType:      req.SSHFP.FpType,
			Fingerprint: fpHex,
		}}
	case pb.DNSRecordType_POOL:
		poolName := strings.ToLower(strings.TrimSpace(req.Value))
		if poolName == "" {
			return fmt.Errorf("value (pool name) is required for POOL records")
		}
		record.Rdata = &pb.DNSRecord_Value{Value: poolName}
	case pb.DNSRecordType_ALIAS, pb.DNSRecordType_PTR:
		target := strings.TrimSpace(req.Value)
		if target == "" {
			return fmt.Errorf("value (target hostname) is required for %s records", rtype.String())
		}
		record.Rdata = &pb.DNSRecord_Value{Value: target}
	default:
		if req.Value == "" {
			return fmt.Errorf("value is required for %s records", rtype.String())
		}
		record.Rdata = &pb.DNSRecord_Value{Value: req.Value}
	}
	return nil
}

func parseDNSRecordType(s string) (pb.DNSRecordType, bool) {
	v, ok := pb.DNSRecordType_value[strings.ToUpper(s)]
	if !ok || v == 0 {
		return pb.DNSRecordType_DNS_RECORD_TYPE_UNSPECIFIED, false
	}
	return pb.DNSRecordType(v), true
}
