package configimport

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

type Config struct {
	AdminEmail        string                   `yaml:"admin_email"`
	PreferIPv6Origins bool                     `yaml:"prefer_ipv6_origins"`
	OriginServers     map[string]Origin        `yaml:"origin_servers"`
	ExtraCertDomains  []string                 `yaml:"extra_cert_domains"`
	ProxyDomains      map[string][]ProxyDomain `yaml:"proxy_domains"`

	Users []ImportUser `yaml:"users"`

	// DNS
	DNSZones        map[string]DNSZone `yaml:"dns_zones"`
	EdgeIPs         map[string]string  `yaml:"edge_ips"`
	EdgeIPsV6       map[string]string  `yaml:"edge_ips_v6"`
	UseCentralNS    bool               `yaml:"use_central_nameservers"`
	CentralNSDomain string             `yaml:"central_ns_domain"`
	DNSTTL          uint32             `yaml:"dns_ttl"`
}

type Origin struct {
	V4   string `yaml:"v4"`
	V6   string `yaml:"v6"`
	Port int32  `yaml:"port,omitempty"`
	TLS  *bool  `yaml:"tls,omitempty"`
}

type ExtraPortSpec struct {
	Port       int32  `yaml:"port"`
	Protocol   string `yaml:"protocol,omitempty"`
	OriginPort int32  `yaml:"origin_port,omitempty"`
}

// UnmarshalYAML accepts either a bare integer (e.g. `8448`) or an object
// (`{port: 8448, protocol: "https", origin_port: 443}`).
func (e *ExtraPortSpec) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var p int32
		if err := value.Decode(&p); err != nil {
			return fmt.Errorf("extra_ports scalar: %w", err)
		}
		e.Port = p
		return nil
	}
	type rawExtraPort ExtraPortSpec
	var raw rawExtraPort
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*e = ExtraPortSpec(raw)
	return nil
}

type ShieldAssetSpec struct {
	ContentType string `yaml:"content_type"`
	DataBase64  string `yaml:"data_base64"`
}

type ShieldThemeSpec struct {
	Title               string                     `yaml:"title,omitempty"`
	Subtitle            string                     `yaml:"subtitle,omitempty"`
	ChallengeMessage    string                     `yaml:"challenge_message,omitempty"`
	RateLimitTitle      string                     `yaml:"rate_limit_title,omitempty"`
	RateLimitMessage    string                     `yaml:"rate_limit_message,omitempty"`
	ContactURL          string                     `yaml:"contact_url,omitempty"`
	LoginURL            string                     `yaml:"login_url,omitempty"`
	LoginLabel          string                     `yaml:"login_label,omitempty"`
	LogoURL             string                     `yaml:"logo_url,omitempty"`
	DoneLogoURL         string                     `yaml:"done_logo_url,omitempty"`
	CustomCSS           string                     `yaml:"custom_css,omitempty"`
	CustomChallengeHTML string                     `yaml:"custom_challenge_html,omitempty"`
	Custom429HTML       string                     `yaml:"custom_429_html,omitempty"`
	Assets              map[string]ShieldAssetSpec `yaml:"assets,omitempty"`
}

type AuthVerifierRuleSpec struct {
	Name                 string   `yaml:"name,omitempty"`
	LocalStorageKey      string   `yaml:"local_storage_key,omitempty"`
	LocalStorageJSONPath string   `yaml:"local_storage_json_path,omitempty"`
	CookieNames          []string `yaml:"cookie_names,omitempty"`
	HeaderBearer         bool     `yaml:"header_bearer,omitempty"`
	HeaderName           string   `yaml:"header_name,omitempty"`
	QueryParam           string   `yaml:"query_param,omitempty"`
	VerifyMethod         string   `yaml:"verify_method,omitempty"`
	VerifyPath           string   `yaml:"verify_path,omitempty"`
	VerifyHost           string   `yaml:"verify_host,omitempty"`
	CredentialPlacement  string   `yaml:"credential_placement,omitempty"`
	JSONBodyField        string   `yaml:"json_body_field,omitempty"`
	VerifyHeaderName     string   `yaml:"verify_header_name,omitempty"`
	VerifyCookieName     string   `yaml:"verify_cookie_name,omitempty"`
	ValidStatusCodes     []int32  `yaml:"valid_status_codes,omitempty"`
	ValidJSONField       string   `yaml:"valid_json_field,omitempty"`
	RequireJWTFormat     bool     `yaml:"require_jwt_format,omitempty"`
	MinTokenLength       int32    `yaml:"min_token_length,omitempty"`
}

type ShieldAuthSpec struct {
	Enabled                 bool                   `yaml:"enabled"`
	CookieName              string                 `yaml:"cookie_name,omitempty"`
	SessionTTLSeconds       int32                  `yaml:"session_ttl_seconds,omitempty"`
	CacheTTLSeconds         int32                  `yaml:"cache_ttl_seconds,omitempty"`
	NegativeCacheTTLSeconds int32                  `yaml:"negative_cache_ttl_seconds,omitempty"`
	InjectSPABridge         bool                   `yaml:"inject_spa_bridge,omitempty"`
	Rules                   []AuthVerifierRuleSpec `yaml:"rules,omitempty"`
}

type RateLimitTierSpec struct {
	Name           string   `yaml:"name,omitempty"`
	PathRegex      string   `yaml:"path_regex,omitempty"`
	QueryRegex     string   `yaml:"query_regex,omitempty"`
	GlobalRPS      float64  `yaml:"global_rps,omitempty"`
	GlobalBurst    int32    `yaml:"global_burst,omitempty"`
	PerIPRPS       float64  `yaml:"per_ip_rps,omitempty"`
	PerIPBurst     int32    `yaml:"per_ip_burst,omitempty"`
	Scope          string   `yaml:"scope,omitempty"`
	KeyBy          string   `yaml:"key_by,omitempty"`
	UAClasses      []string `yaml:"ua_classes,omitempty"`
	PoWVerified    string   `yaml:"pow_verified,omitempty"`
	UserAgentRegex string   `yaml:"user_agent_regex,omitempty"`
	ASNs           []string `yaml:"asns,omitempty"`
	ExemptReasons  []string `yaml:"exempt_reasons,omitempty"`
	Isolated       bool     `yaml:"isolated,omitempty"`
	Bypass         bool     `yaml:"bypass,omitempty"`
}

type ShieldRateLimitSpec struct {
	Enabled               bool                `yaml:"enabled"`
	GlobalRPS             float64             `yaml:"global_rps,omitempty"`
	GlobalBurst           int32               `yaml:"global_burst,omitempty"`
	PerIPRPS              float64             `yaml:"per_ip_rps,omitempty"`
	PerIPBurst            int32               `yaml:"per_ip_burst,omitempty"`
	Tiers                 []RateLimitTierSpec `yaml:"tiers,omitempty"`
	RetryAfterSeconds     int32               `yaml:"retry_after_seconds,omitempty"`
	Scope                 string              `yaml:"scope,omitempty"`
	KeyBy                 string              `yaml:"key_by,omitempty"`
	StrictFactor          float64             `yaml:"strict_factor,omitempty"`
	UnverifiedGlobalRPS   float64             `yaml:"unverified_global_rps,omitempty"`
	UnverifiedGlobalBurst int32               `yaml:"unverified_global_burst,omitempty"`
	UnverifiedPerIPRPS    float64             `yaml:"unverified_per_ip_rps,omitempty"`
	UnverifiedPerIPBurst  int32               `yaml:"unverified_per_ip_burst,omitempty"`
}

type ShieldPoWSpec struct {
	Enabled              bool  `yaml:"enabled"`
	Difficulty           int32 `yaml:"difficulty,omitempty"`
	MaxDifficulty        int32 `yaml:"max_difficulty,omitempty"`
	ClearanceTTLHours    int32 `yaml:"clearance_ttl_hours,omitempty"`
	ChallengeHTTPCode    int32 `yaml:"challenge_http_code,omitempty"`
	ChallengeBeforeCache bool  `yaml:"challenge_before_cache,omitempty"`
	BindIPPrefix         bool  `yaml:"bind_ip_prefix,omitempty"`
}

type ShieldSpec struct {
	Enabled                   bool                 `yaml:"enabled"`
	Mode                      string               `yaml:"mode,omitempty"`
	Theme                     *ShieldThemeSpec     `yaml:"theme,omitempty"`
	DropAIScrapers            bool                 `yaml:"drop_ai_scrapers,omitempty"`
	ExtraDropUserAgents       []string             `yaml:"extra_drop_user_agents,omitempty"`
	AllowPathPrefixes         []string             `yaml:"allow_path_prefixes,omitempty"`
	AllowPathRegexes          []string             `yaml:"allow_path_regexes,omitempty"`
	AllowCIDRs                []string             `yaml:"allow_cidrs,omitempty"`
	AllowUserAgents           []string             `yaml:"allow_user_agents,omitempty"`
	ExemptAPIFromPoW          bool                 `yaml:"exempt_api_from_pow,omitempty"`
	ExemptStaticAssets        bool                 `yaml:"exempt_static_assets,omitempty"`
	ExemptWellKnown           bool                 `yaml:"exempt_well_known,omitempty"`
	ExemptMachineMetadata     bool                 `yaml:"exempt_machine_metadata,omitempty"`
	ExemptNonGETFromPoW       bool                 `yaml:"exempt_non_get_from_pow,omitempty"`
	ExemptAcceptHeaders       []string             `yaml:"exempt_accept_headers,omitempty"`
	ExemptAcceptFromRateLimit bool                 `yaml:"exempt_accept_from_rate_limit,omitempty"`
	ProfileIDs                []string             `yaml:"profile_ids,omitempty"`
	Auth                      *ShieldAuthSpec      `yaml:"auth,omitempty"`
	RateLimit                 *ShieldRateLimitSpec `yaml:"rate_limit,omitempty"`
	PoW                       *ShieldPoWSpec       `yaml:"pow,omitempty"`
}

type CachePathRuleSpec struct {
	PathPrefix string `yaml:"path_prefix"`
	TTLSeconds int32  `yaml:"ttl_seconds,omitempty"`
	Bypass     bool   `yaml:"bypass,omitempty"`
}

type CachePolicySpec struct {
	CacheUnauthHTML             bool                `yaml:"cache_unauth_html,omitempty"`
	CacheUnauthJSON             bool                `yaml:"cache_unauth_json,omitempty"`
	DefaultUnauthTTLSeconds     int32               `yaml:"default_unauth_ttl_seconds,omitempty"`
	StaleWhileRevalidateSeconds int32               `yaml:"stale_while_revalidate_seconds,omitempty"`
	PathRules                   []CachePathRuleSpec `yaml:"path_rules,omitempty"`
	BypassPathPrefixes          []string            `yaml:"bypass_path_prefixes,omitempty"`
}

type ProxyDomain struct {
	Domain         string           `yaml:"domain"`
	Origin         string           `yaml:"origin"`
	Websocket      bool             `yaml:"websocket"`
	WAF            *bool            `yaml:"waf,omitempty"`
	Cache          *bool            `yaml:"cache,omitempty"`
	ProbeInject    *bool            `yaml:"probe_inject,omitempty"`
	MaxBodySize    string           `yaml:"max_body_size,omitempty"`
	RedirectTo     string           `yaml:"redirect_to,omitempty"`
	RedirectStatus int32            `yaml:"redirect_status,omitempty"`
	RedirectCode   string           `yaml:"redirect_code,omitempty"`
	ExtraPorts     []ExtraPortSpec  `yaml:"extra_ports,omitempty"`
	AllowedEdges   []string         `yaml:"allowed_edges,omitempty"`
	Shield         *ShieldSpec      `yaml:"shield,omitempty"`
	CachePolicy    *CachePolicySpec `yaml:"cache_policy,omitempty"`
}

// DNSZone represents a DNS zone from the config.
type DNSZone struct {
	Proxied      *bool               `yaml:"proxied,omitempty"`
	NSDomain     string              `yaml:"ns_domain,omitempty"`
	Subdomains   []string            `yaml:"subdomains,omitempty"`
	ExtraRecords []string            `yaml:"extra_records,omitempty"`
	RootA        []string            `yaml:"root_a,omitempty"`
	RootAAAA     []string            `yaml:"root_aaaa,omitempty"`
	ARecords     map[string][]string `yaml:"a_records,omitempty"`
	AAAARecords  map[string][]string `yaml:"aaaa_records,omitempty"`
	CNAMERecords map[string]string   `yaml:"cname_records,omitempty"`
}

type ImportUser struct {
	Username       string `yaml:"username"`
	Password       string `yaml:"password"`
	Role           string `yaml:"role"`
	AllowedDomains string `yaml:"allowed_domains"`
}

func Parse(data []byte) (*Config, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("config data is empty")
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}

	return &cfg, nil
}

func Validate(cfg *Config) []string {
	var errs []string

	if cfg.AdminEmail == "" {
		errs = append(errs, "admin_email is required")
	}

	for name, origin := range cfg.OriginServers {
		if origin.V4 != "" && net.ParseIP(origin.V4) == nil {
			errs = append(errs, fmt.Sprintf("origin_servers.%s.v4: invalid IP %q", name, origin.V4))
		}
		if origin.V6 != "" && net.ParseIP(origin.V6) == nil {
			errs = append(errs, fmt.Sprintf("origin_servers.%s.v6: invalid IP %q", name, origin.V6))
		}
		if origin.Port < 0 || origin.Port > 65535 {
			errs = append(errs, fmt.Sprintf("origin_servers.%s.port: %d out of range", name, origin.Port))
		}
	}

	for group, domains := range cfg.ProxyDomains {
		for i, d := range domains {
			if d.Domain == "" {
				errs = append(errs, fmt.Sprintf("proxy_domains.%s[%d]: domain is required", group, i))
			}
			if d.Origin == "" && d.RedirectTo == "" {
				errs = append(errs, fmt.Sprintf("proxy_domains.%s[%d] (%s): origin or redirect_to is required", group, i, d.Domain))
			}
			if d.Origin != "" {
				if _, isNamed := cfg.OriginServers[d.Origin]; !isNamed && net.ParseIP(d.Origin) == nil {
					errs = append(errs, fmt.Sprintf("proxy_domains.%s[%d] (%s): invalid origin %q (must be an IP or named origin_server)", group, i, d.Domain, d.Origin))
				}
			}
			for j, ep := range d.ExtraPorts {
				if ep.Port <= 0 || ep.Port > 65535 {
					errs = append(errs, fmt.Sprintf("proxy_domains.%s[%d] (%s): extra_ports[%d].port %d out of range", group, i, d.Domain, j, ep.Port))
				}
				if ep.OriginPort < 0 || ep.OriginPort > 65535 {
					errs = append(errs, fmt.Sprintf("proxy_domains.%s[%d] (%s): extra_ports[%d].origin_port %d out of range", group, i, d.Domain, j, ep.OriginPort))
				}
			}
			if d.Shield != nil {
				if d.Shield.Mode != "" && d.Shield.Mode != "enforce" && d.Shield.Mode != "monitor" {
					errs = append(errs, fmt.Sprintf("proxy_domains.%s[%d] (%s): invalid shield.mode %q", group, i, d.Domain, d.Shield.Mode))
				}
				errs = append(errs, validateShieldSpec(fmt.Sprintf("proxy_domains.%s[%d] (%s)", group, i, d.Domain), d.Shield)...)
				if d.Shield.Theme != nil {
					for name, asset := range d.Shield.Theme.Assets {
						if asset.DataBase64 != "" {
							if _, err := base64.StdEncoding.DecodeString(asset.DataBase64); err != nil {
								errs = append(errs, fmt.Sprintf("proxy_domains.%s[%d] (%s): shield.theme.assets[%q]: invalid base64: %v", group, i, d.Domain, name, err))
							}
						}
					}
				}
				if d.Shield.Auth != nil {
					for j, rule := range d.Shield.Auth.Rules {
						switch rule.CredentialPlacement {
						case "", "bearer_header", "json_body", "forward_cookies", "header", "cookie":
						default:
							errs = append(errs, fmt.Sprintf("proxy_domains.%s[%d] (%s): shield.auth.rules[%d]: invalid credential_placement %q", group, i, d.Domain, j, rule.CredentialPlacement))
						}
					}
				}
			}
		}
	}

	for i, u := range cfg.Users {
		if u.Username == "" {
			errs = append(errs, fmt.Sprintf("users[%d]: username is required", i))
		}
		if u.Password == "" {
			errs = append(errs, fmt.Sprintf("users[%d]: password is required", i))
		}
	}

	return errs
}

type ProtoResult struct {
	Domains          []*pb.DomainConfig
	Origins          []*pb.OriginServer
	Zones            []*pb.ZoneConfig
	Records          []*pb.DNSRecord
	Users            []*pb.User
	NameserverGroups []*pb.NameserverGroup
}

func ToProto(cfg *Config) (*ProtoResult, error) {
	result := &ProtoResult{}

	originNames := make([]string, 0, len(cfg.OriginServers))
	for name := range cfg.OriginServers {
		originNames = append(originNames, name)
	}
	sort.Strings(originNames)

	ipToOrigin := make(map[string]string, len(cfg.OriginServers)*2)
	for _, name := range originNames {
		origin := cfg.OriginServers[name]
		addr := origin.V4
		if cfg.PreferIPv6Origins && origin.V6 != "" {
			addr = origin.V6
		}
		useTLS := origin.TLS == nil || *origin.TLS
		port := origin.Port
		if port == 0 {
			if useTLS {
				port = 443
			} else {
				port = 80
			}
		}
		o := &pb.OriginServer{
			Name:    name,
			Address: addr,
			Port:    port,
			Tls:     useTLS,
		}
		if origin.V4 != "" {
			o.Ipv4Addresses = []string{origin.V4}
			if _, exists := ipToOrigin[origin.V4]; !exists {
				ipToOrigin[origin.V4] = name
			}
		}
		if origin.V6 != "" {
			o.Ipv6Addresses = []string{origin.V6}
			if _, exists := ipToOrigin[origin.V6]; !exists {
				ipToOrigin[origin.V6] = name
			}
		}
		result.Origins = append(result.Origins, o)
	}

	for group, domains := range cfg.ProxyDomains {
		for _, d := range domains {
			originRef := d.Origin
			if _, isNamed := cfg.OriginServers[originRef]; !isNamed && originRef != "" {
				if grpOrigin, ok := cfg.OriginServers[group]; ok && (grpOrigin.V4 == originRef || grpOrigin.V6 == originRef) {
					originRef = group
				} else if mapped, ok := ipToOrigin[originRef]; ok {
					originRef = mapped
				}
			}

			dc := &pb.DomainConfig{
				Domain:         d.Domain,
				Origin:         originRef,
				Websocket:      d.Websocket,
				WafEnabled:     d.WAF == nil || *d.WAF,
				CacheEnabled:   d.Cache == nil || *d.Cache,
				ProbeInject:    d.ProbeInject == nil || *d.ProbeInject,
				MaxBodyBytes:   ParseBodySize(d.MaxBodySize),
				Ipv6Preferred:  cfg.PreferIPv6Origins,
				RedirectTo:     d.RedirectTo,
				RedirectStatus: resolveRedirectStatus(d.RedirectStatus, d.RedirectCode),
			}

			dc.AllowedEdges = d.AllowedEdges

			if strings.HasPrefix(d.Domain, "*.") {
				dc.Wildcard = true
			}

			for _, ep := range d.ExtraPorts {
				dc.ExtraPorts = append(dc.ExtraPorts, &pb.ExtraPort{
					Port:       ep.Port,
					Protocol:   ep.Protocol,
					OriginPort: ep.OriginPort,
				})
			}

			if d.Shield != nil {
				sc, err := shieldSpecToProto(d.Domain, d.Shield)
				if err != nil {
					return nil, err
				}
				dc.Shield = sc
			}

			if d.CachePolicy != nil {
				dc.CachePolicy = cachePolicySpecToProto(d.CachePolicy)
			}

			result.Domains = append(result.Domains, dc)
		}
	}

	// DNS zones and records
	nsGroups := make(map[string]*pb.NameserverGroup)
	for zoneName, zone := range cfg.DNSZones {
		nsDomain := cfg.nsDomainFor(zoneName, zone)
		nameservers := make([]string, 4)
		for i := range 4 {
			nameservers[i] = fmt.Sprintf("ns%d.%s.", i+1, nsDomain)
		}

		zc := &pb.ZoneConfig{
			Zone:        zoneName,
			PrimaryNs:   nameservers[0],
			AdminEmail:  strings.ReplaceAll(cfg.AdminEmail, "@", ".") + ".",
			Serial:      1,
			Refresh:     3600,
			Retry:       900,
			Expire:      604800,
			MinTtl:      cfg.ttl(),
			Nameservers: nameservers,
		}

		zc.NameserverGroup = nsDomain
		if _, exists := nsGroups[nsDomain]; !exists {
			nsGroups[nsDomain] = &pb.NameserverGroup{
				Name:        nsDomain,
				Nameservers: nameservers,
			}
		}

		result.Zones = append(result.Zones, zc)

		ttl := cfg.ttl()
		proxied := zone.Proxied == nil || *zone.Proxied

		if proxied {
			// Root DYNA record
			result.Records = append(result.Records, cfg.dynaRecord(zoneName, "@", ttl))

			// Explicit subdomains
			seen := make(map[string]bool, len(zone.Subdomains))
			for _, sub := range zone.Subdomains {
				result.Records = append(result.Records, cfg.dynaRecord(zoneName, sub, ttl))
				seen[sub] = true
			}

			// Auto-discover subdomains from proxy_domains
			suffix := "." + zoneName
			for _, domains := range cfg.ProxyDomains {
				for _, d := range domains {
					if !strings.HasSuffix(d.Domain, suffix) {
						continue
					}
					sub := strings.TrimSuffix(d.Domain, suffix)
					if sub == "" || seen[sub] {
						continue
					}
					result.Records = append(result.Records, cfg.dynaRecord(zoneName, sub, ttl))
					seen[sub] = true
				}
			}
		} else {
			// Static records for non-proxied zones
			for _, ip := range zone.RootA {
				result.Records = append(result.Records, &pb.DNSRecord{
					Zone: zoneName, Name: "@", Type: pb.DNSRecordType_A, Ttl: ttl,
					Rdata: &pb.DNSRecord_Value{Value: ip},
				})
			}
			for _, ip := range zone.RootAAAA {
				result.Records = append(result.Records, &pb.DNSRecord{
					Zone: zoneName, Name: "@", Type: pb.DNSRecordType_AAAA, Ttl: ttl,
					Rdata: &pb.DNSRecord_Value{Value: ip},
				})
			}
			for name, ips := range zone.ARecords {
				for _, ip := range ips {
					result.Records = append(result.Records, &pb.DNSRecord{
						Zone: zoneName, Name: name, Type: pb.DNSRecordType_A, Ttl: ttl,
						Rdata: &pb.DNSRecord_Value{Value: ip},
					})
				}
			}
			for name, ips := range zone.AAAARecords {
				for _, ip := range ips {
					result.Records = append(result.Records, &pb.DNSRecord{
						Zone: zoneName, Name: name, Type: pb.DNSRecordType_AAAA, Ttl: ttl,
						Rdata: &pb.DNSRecord_Value{Value: ip},
					})
				}
			}
			for name, target := range zone.CNAMERecords {
				result.Records = append(result.Records, &pb.DNSRecord{
					Zone: zoneName, Name: name, Type: pb.DNSRecordType_CNAME, Ttl: ttl,
					Rdata: &pb.DNSRecord_Value{Value: target},
				})
			}
		}

		// Extra records (MX, TXT, SRV, CNAME, A, AAAA, NS)
		for _, raw := range zone.ExtraRecords {
			if rec := parseExtraRecord(zoneName, raw, ttl); rec != nil {
				result.Records = append(result.Records, rec)
			}
		}
	}

	for _, g := range nsGroups {
		result.NameserverGroups = append(result.NameserverGroups, g)
	}

	for _, u := range cfg.Users {
		hash, err := bcrypt.GenerateFromPassword([]byte(u.Password), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("hash password for user %s: %w", u.Username, err)
		}

		role := pb.UserRole_OPERATOR
		if strings.EqualFold(u.Role, "admin") {
			role = pb.UserRole_ADMIN
		}

		var domains []string
		for _, d := range strings.Split(u.AllowedDomains, ",") {
			if trimmed := strings.TrimSpace(d); trimmed != "" {
				domains = append(domains, trimmed)
			}
		}

		result.Users = append(result.Users, &pb.User{
			Username:       u.Username,
			PasswordHash:   hash,
			Role:           role,
			AllowedDomains: domains,
		})
	}

	return result, nil
}

func (cfg *Config) nsDomainFor(zoneName string, zone DNSZone) string {
	if zone.NSDomain != "" {
		return zone.NSDomain
	}
	if cfg.UseCentralNS && cfg.CentralNSDomain != "" {
		return cfg.CentralNSDomain
	}
	return zoneName
}

func (cfg *Config) ttl() uint32 {
	if cfg.DNSTTL > 0 {
		return cfg.DNSTTL
	}
	return 300
}

func (cfg *Config) dynaRecord(zone, name string, ttl uint32) *pb.DNSRecord {
	var targets []*pb.GeoTarget
	for dc, ip := range cfg.EdgeIPs {
		gt := &pb.GeoTarget{
			Datacenter: dc,
			Ips:        []string{ip},
		}
		if v6, ok := cfg.EdgeIPsV6[dc]; ok {
			gt.Ips = append(gt.Ips, v6)
		}
		targets = append(targets, gt)
	}
	return &pb.DNSRecord{
		Zone: zone, Name: name, Type: pb.DNSRecordType_DYNA, Ttl: ttl,
		Rdata: &pb.DNSRecord_Dyna{Dyna: &pb.DYNARecord{Targets: targets}},
	}
}

func parseExtraRecord(zone, raw string, ttl uint32) *pb.DNSRecord {
	// Parse zone file format: "name IN TYPE data"
	fields := strings.Fields(raw)
	if len(fields) < 4 {
		return nil
	}

	name := strings.TrimSpace(fields[0])
	// Skip "IN" keyword — find type field
	typeIdx := 1
	for typeIdx < len(fields) && strings.EqualFold(fields[typeIdx], "IN") {
		typeIdx++
	}
	if typeIdx >= len(fields) {
		return nil
	}

	recType := strings.ToUpper(fields[typeIdx])
	dataFields := fields[typeIdx+1:]

	switch recType {
	case "MX":
		if len(dataFields) < 2 {
			return nil
		}
		priority, err := strconv.ParseUint(dataFields[0], 10, 32)
		if err != nil {
			return nil
		}
		return &pb.DNSRecord{
			Zone: zone, Name: name, Type: pb.DNSRecordType_MX, Ttl: ttl,
			Rdata: &pb.DNSRecord_Mx{Mx: &pb.MXRecord{
				Priority: uint32(priority),
				Exchange: dataFields[1],
			}},
		}

	case "TXT":
		// Rejoin data and strip surrounding quotes
		value := strings.Join(dataFields, " ")
		value = strings.TrimPrefix(value, "\"")
		value = strings.TrimSuffix(value, "\"")
		// Handle multi-part TXT (quoted segments separated by space)
		value = strings.ReplaceAll(value, "\" \"", "")
		return &pb.DNSRecord{
			Zone: zone, Name: name, Type: pb.DNSRecordType_TXT, Ttl: ttl,
			Rdata: &pb.DNSRecord_Value{Value: value},
		}

	case "SRV":
		if len(dataFields) < 4 {
			return nil
		}
		priority, _ := strconv.ParseUint(dataFields[0], 10, 32)
		weight, _ := strconv.ParseUint(dataFields[1], 10, 32)
		port, _ := strconv.ParseUint(dataFields[2], 10, 32)
		return &pb.DNSRecord{
			Zone: zone, Name: name, Type: pb.DNSRecordType_SRV, Ttl: ttl,
			Rdata: &pb.DNSRecord_Srv{Srv: &pb.SRVRecord{
				Priority: uint32(priority),
				Weight:   uint32(weight),
				Port:     uint32(port),
				Target:   dataFields[3],
			}},
		}

	case "CNAME":
		if len(dataFields) < 1 {
			return nil
		}
		return &pb.DNSRecord{
			Zone: zone, Name: name, Type: pb.DNSRecordType_CNAME, Ttl: ttl,
			Rdata: &pb.DNSRecord_Value{Value: dataFields[0]},
		}

	case "A":
		if len(dataFields) < 1 {
			return nil
		}
		return &pb.DNSRecord{
			Zone: zone, Name: name, Type: pb.DNSRecordType_A, Ttl: ttl,
			Rdata: &pb.DNSRecord_Value{Value: dataFields[0]},
		}

	case "AAAA":
		if len(dataFields) < 1 {
			return nil
		}
		return &pb.DNSRecord{
			Zone: zone, Name: name, Type: pb.DNSRecordType_AAAA, Ttl: ttl,
			Rdata: &pb.DNSRecord_Value{Value: dataFields[0]},
		}

	case "NS":
		if len(dataFields) < 1 {
			return nil
		}
		return &pb.DNSRecord{
			Zone: zone, Name: name, Type: pb.DNSRecordType_NS, Ttl: ttl,
			Rdata: &pb.DNSRecord_Value{Value: dataFields[0]},
		}

	default:
		return nil
	}
}

func ParseBodySize(s string) int64 {
	if s == "" {
		return 0
	}

	upper := strings.ToUpper(s)

	multipliers := []struct {
		suffix string
		mult   int64
	}{
		{"GB", 1024 * 1024 * 1024},
		{"MB", 1024 * 1024},
		{"KB", 1024},
	}

	for _, m := range multipliers {
		if strings.HasSuffix(upper, m.suffix) {
			numStr := strings.TrimSuffix(upper, m.suffix)
			n, err := strconv.ParseInt(numStr, 10, 64)
			if err != nil {
				return 0
			}
			return n * m.mult
		}
	}

	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func resolveRedirectStatus(status int32, code string) int32 {
	if status > 0 {
		return status
	}
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "temporary", "temp", "302":
		return 302
	case "307", "temporary_redirect":
		return 307
	case "308", "permanent_redirect":
		return 308
	case "permanent", "301":
		return 301
	default:
		return 0
	}
}

var validShieldUAClasses = map[string]bool{
	"modern_browser":  true,
	"ancient_browser": true,
	"spoofed":         true,
	"cli_library":     true,
	"known_bot":       true,
	"empty":           true,
}

var validShieldExemptReasons = map[string]bool{
	"accept":           true,
	"api":              true,
	"non_get":          true,
	"metadata":         true,
	"allow_path":       true,
	"allow_path_regex": true,
	"allow_ua":         true,
	"allow_cidr":       true,
	"static":           true,
	"well_known":       true,
	"tor_exit_allow":   true,
	"tor_onion_allow":  true,
}

func normalizeASN(raw string) (string, bool) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "AS")
	if s == "" {
		return "", false
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return "", false
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return "", false
	}
	return fmt.Sprintf("AS%d", n), true
}

func dedupeTrimmed(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func validateShieldSpec(prefix string, s *ShieldSpec) []string {
	var errs []string
	if len(s.AllowCIDRs) > 256 {
		errs = append(errs, fmt.Sprintf("%s: shield.allow_cidrs cannot exceed 256 entries", prefix))
	}
	for j, raw := range s.AllowCIDRs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if p, err := netip.ParsePrefix(c); err == nil {
			if p.Bits() == 0 {
				errs = append(errs, fmt.Sprintf("%s: shield.allow_cidrs[%d]: wildcard /0 prefix %q is not allowed", prefix, j, c))
			}
		} else if _, addrErr := netip.ParseAddr(c); addrErr != nil {
			errs = append(errs, fmt.Sprintf("%s: shield.allow_cidrs[%d]: invalid IP or CIDR %q", prefix, j, c))
		}
	}
	if len(s.AllowPathRegexes) > 64 {
		errs = append(errs, fmt.Sprintf("%s: shield.allow_path_regexes cannot exceed 64 entries", prefix))
	}
	for j, raw := range s.AllowPathRegexes {
		re := strings.TrimSpace(raw)
		if re == "" {
			continue
		}
		if len(re) > 256 {
			errs = append(errs, fmt.Sprintf("%s: shield.allow_path_regexes[%d]: exceeds 256 characters", prefix, j))
			continue
		}
		if _, err := regexp.Compile(re); err != nil {
			errs = append(errs, fmt.Sprintf("%s: shield.allow_path_regexes[%d]: invalid regex: %v", prefix, j, err))
		}
	}
	if len(dedupeTrimmed(s.ProfileIDs)) > 16 {
		errs = append(errs, fmt.Sprintf("%s: shield.profile_ids cannot exceed 16 entries", prefix))
	}
	if s.RateLimit != nil {
		rl := s.RateLimit
		if rl.UnverifiedGlobalRPS < 0 || rl.UnverifiedGlobalBurst < 0 || rl.UnverifiedPerIPRPS < 0 || rl.UnverifiedPerIPBurst < 0 {
			errs = append(errs, fmt.Sprintf("%s: shield.rate_limit unverified values must be non-negative", prefix))
		}
		for j, t := range rl.Tiers {
			if len(t.UserAgentRegex) > 256 {
				errs = append(errs, fmt.Sprintf("%s: shield.rate_limit.tiers[%d].user_agent_regex exceeds 256 characters", prefix, j))
			} else if t.UserAgentRegex != "" {
				if _, err := regexp.Compile(t.UserAgentRegex); err != nil {
					errs = append(errs, fmt.Sprintf("%s: shield.rate_limit.tiers[%d].user_agent_regex invalid: %v", prefix, j, err))
				}
			}
			for _, raw := range t.UAClasses {
				c := strings.ToLower(strings.TrimSpace(raw))
				if c != "" && !validShieldUAClasses[c] {
					errs = append(errs, fmt.Sprintf("%s: shield.rate_limit.tiers[%d]: invalid ua_class %q", prefix, j, raw))
				}
			}
			pv := strings.ToLower(strings.TrimSpace(t.PoWVerified))
			if pv != "" && pv != "verified" && pv != "unverified" {
				errs = append(errs, fmt.Sprintf("%s: shield.rate_limit.tiers[%d]: invalid pow_verified %q", prefix, j, t.PoWVerified))
			}
			for _, raw := range t.ASNs {
				if strings.TrimSpace(raw) == "" {
					continue
				}
				if _, ok := normalizeASN(raw); !ok {
					errs = append(errs, fmt.Sprintf("%s: shield.rate_limit.tiers[%d]: invalid asn %q", prefix, j, raw))
				}
			}
			for _, raw := range t.ExemptReasons {
				er := strings.ToLower(strings.TrimSpace(raw))
				if er != "" && !validShieldExemptReasons[er] {
					errs = append(errs, fmt.Sprintf("%s: shield.rate_limit.tiers[%d]: invalid exempt_reason %q", prefix, j, raw))
				}
			}
			hasMatcher := t.PathRegex != "" || t.QueryRegex != "" || t.UserAgentRegex != "" ||
				len(dedupeTrimmed(t.UAClasses)) > 0 || pv != "" ||
				len(dedupeTrimmed(t.ASNs)) > 0 || len(dedupeTrimmed(t.ExemptReasons)) > 0
			if !hasMatcher {
				errs = append(errs, fmt.Sprintf("%s: shield.rate_limit.tiers[%d]: at least one matcher is required", prefix, j))
			}
		}
	}
	return errs
}

func shieldSpecToProto(domain string, s *ShieldSpec) (*pb.ShieldConfig, error) {
	sc := &pb.ShieldConfig{
		Enabled:                   s.Enabled,
		Mode:                      s.Mode,
		DropAiScrapers:            s.DropAIScrapers,
		ExtraDropUserAgents:       append([]string(nil), s.ExtraDropUserAgents...),
		AllowPathPrefixes:         append([]string(nil), s.AllowPathPrefixes...),
		AllowPathRegexes:          append([]string(nil), s.AllowPathRegexes...),
		AllowCidrs:                append([]string(nil), s.AllowCIDRs...),
		AllowUserAgents:           append([]string(nil), s.AllowUserAgents...),
		ExemptApiFromPow:          s.ExemptAPIFromPoW,
		ExemptStaticAssets:        s.ExemptStaticAssets,
		ExemptWellKnown:           s.ExemptWellKnown,
		ExemptMachineMetadata:     s.ExemptMachineMetadata,
		ExemptNonGetFromPow:       s.ExemptNonGETFromPoW,
		ExemptAcceptHeaders:       append([]string(nil), s.ExemptAcceptHeaders...),
		ExemptAcceptFromRateLimit: s.ExemptAcceptFromRateLimit,
		ProfileIds:                dedupeTrimmed(s.ProfileIDs),
	}

	if s.Theme != nil {
		tc := &pb.ShieldThemeConfig{
			Title:               s.Theme.Title,
			Subtitle:            s.Theme.Subtitle,
			ChallengeMessage:    s.Theme.ChallengeMessage,
			RateLimitTitle:      s.Theme.RateLimitTitle,
			RateLimitMessage:    s.Theme.RateLimitMessage,
			ContactUrl:          s.Theme.ContactURL,
			LoginUrl:            s.Theme.LoginURL,
			LoginLabel:          s.Theme.LoginLabel,
			LogoUrl:             s.Theme.LogoURL,
			DoneLogoUrl:         s.Theme.DoneLogoURL,
			CustomCss:           s.Theme.CustomCSS,
			CustomChallengeHtml: s.Theme.CustomChallengeHTML,
			Custom_429Html:      s.Theme.Custom429HTML,
		}
		if len(s.Theme.Assets) > 0 {
			tc.Assets = make(map[string]*pb.ShieldAsset, len(s.Theme.Assets))
			for name, asset := range s.Theme.Assets {
				decoded, err := base64.StdEncoding.DecodeString(asset.DataBase64)
				if err != nil {
					return nil, fmt.Errorf("domain %s: decode shield asset %q: %w", domain, name, err)
				}
				tc.Assets[name] = &pb.ShieldAsset{
					ContentType: asset.ContentType,
					Data:        decoded,
				}
			}
		}
		sc.Theme = tc
	}

	if s.Auth != nil {
		ac := &pb.ShieldAuthConfig{
			Enabled:                 s.Auth.Enabled,
			CookieName:              s.Auth.CookieName,
			SessionTtlSeconds:       s.Auth.SessionTTLSeconds,
			CacheTtlSeconds:         s.Auth.CacheTTLSeconds,
			NegativeCacheTtlSeconds: s.Auth.NegativeCacheTTLSeconds,
			InjectSpaBridge:         s.Auth.InjectSPABridge,
		}
		for _, r := range s.Auth.Rules {
			ac.Rules = append(ac.Rules, &pb.AuthVerifierRule{
				Name:                 r.Name,
				LocalStorageKey:      r.LocalStorageKey,
				LocalStorageJsonPath: r.LocalStorageJSONPath,
				CookieNames:          append([]string(nil), r.CookieNames...),
				HeaderBearer:         r.HeaderBearer,
				HeaderName:           r.HeaderName,
				QueryParam:           r.QueryParam,
				VerifyMethod:         r.VerifyMethod,
				VerifyPath:           r.VerifyPath,
				VerifyHost:           r.VerifyHost,
				CredentialPlacement:  r.CredentialPlacement,
				JsonBodyField:        r.JSONBodyField,
				VerifyHeaderName:     r.VerifyHeaderName,
				VerifyCookieName:     r.VerifyCookieName,
				ValidStatusCodes:     append([]int32(nil), r.ValidStatusCodes...),
				ValidJsonField:       r.ValidJSONField,
				RequireJwtFormat:     r.RequireJWTFormat,
				MinTokenLength:       r.MinTokenLength,
			})
		}
		sc.Auth = ac
	}

	if s.RateLimit != nil {
		rl := &pb.ShieldRateLimitConfig{
			Enabled:               s.RateLimit.Enabled,
			GlobalRps:             s.RateLimit.GlobalRPS,
			GlobalBurst:           s.RateLimit.GlobalBurst,
			PerIpRps:              s.RateLimit.PerIPRPS,
			PerIpBurst:            s.RateLimit.PerIPBurst,
			RetryAfterSeconds:     s.RateLimit.RetryAfterSeconds,
			Scope:                 strings.ToLower(strings.TrimSpace(s.RateLimit.Scope)),
			KeyBy:                 strings.ToLower(strings.TrimSpace(s.RateLimit.KeyBy)),
			StrictFactor:          s.RateLimit.StrictFactor,
			UnverifiedGlobalRps:   s.RateLimit.UnverifiedGlobalRPS,
			UnverifiedGlobalBurst: s.RateLimit.UnverifiedGlobalBurst,
			UnverifiedPerIpRps:    s.RateLimit.UnverifiedPerIPRPS,
			UnverifiedPerIpBurst:  s.RateLimit.UnverifiedPerIPBurst,
		}
		for _, t := range s.RateLimit.Tiers {
			var asns []string
			asnSeen := make(map[string]bool, len(t.ASNs))
			for _, raw := range t.ASNs {
				if norm, ok := normalizeASN(raw); ok && !asnSeen[norm] {
					asnSeen[norm] = true
					asns = append(asns, norm)
				}
			}
			var uaClasses []string
			uaSeen := make(map[string]bool, len(t.UAClasses))
			for _, raw := range t.UAClasses {
				c := strings.ToLower(strings.TrimSpace(raw))
				if c != "" && !uaSeen[c] {
					uaSeen[c] = true
					uaClasses = append(uaClasses, c)
				}
			}
			var exemptReasons []string
			exSeen := make(map[string]bool, len(t.ExemptReasons))
			for _, raw := range t.ExemptReasons {
				er := strings.ToLower(strings.TrimSpace(raw))
				if er != "" && !exSeen[er] {
					exSeen[er] = true
					exemptReasons = append(exemptReasons, er)
				}
			}
			rl.Tiers = append(rl.Tiers, &pb.RateLimitTier{
				Name:           t.Name,
				PathRegex:      t.PathRegex,
				QueryRegex:     t.QueryRegex,
				GlobalRps:      t.GlobalRPS,
				GlobalBurst:    t.GlobalBurst,
				PerIpRps:       t.PerIPRPS,
				PerIpBurst:     t.PerIPBurst,
				Scope:          strings.ToLower(strings.TrimSpace(t.Scope)),
				KeyBy:          strings.ToLower(strings.TrimSpace(t.KeyBy)),
				UaClasses:      uaClasses,
				PowVerified:    strings.ToLower(strings.TrimSpace(t.PoWVerified)),
				UserAgentRegex: t.UserAgentRegex,
				Asns:           asns,
				ExemptReasons:  exemptReasons,
				Isolated:       t.Isolated,
				Bypass:         t.Bypass,
			})
		}
		sc.RateLimit = rl
	}

	if s.PoW != nil {
		sc.Pow = &pb.ShieldPoWConfig{
			Enabled:              s.PoW.Enabled,
			Difficulty:           s.PoW.Difficulty,
			MaxDifficulty:        s.PoW.MaxDifficulty,
			ClearanceTtlHours:    s.PoW.ClearanceTTLHours,
			ChallengeHttpCode:    s.PoW.ChallengeHTTPCode,
			ChallengeBeforeCache: s.PoW.ChallengeBeforeCache,
			BindIpPrefix:         s.PoW.BindIPPrefix,
		}
	}

	return sc, nil
}

func cachePolicySpecToProto(cp *CachePolicySpec) *pb.CachePolicyConfig {
	out := &pb.CachePolicyConfig{
		CacheUnauthHtml:             cp.CacheUnauthHTML,
		CacheUnauthJson:             cp.CacheUnauthJSON,
		DefaultUnauthTtlSeconds:     cp.DefaultUnauthTTLSeconds,
		StaleWhileRevalidateSeconds: cp.StaleWhileRevalidateSeconds,
		BypassPathPrefixes:          append([]string(nil), cp.BypassPathPrefixes...),
	}
	for _, r := range cp.PathRules {
		out.PathRules = append(out.PathRules, &pb.CachePathRule{
			PathPrefix: r.PathPrefix,
			TtlSeconds: r.TTLSeconds,
			Bypass:     r.Bypass,
		})
	}
	return out
}
