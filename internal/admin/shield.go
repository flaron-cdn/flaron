package admin

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/shield"
	"google.golang.org/protobuf/proto"
)

const (
	// MaxShieldAssetBytes caps individual uploaded theme assets (512 KiB).
	MaxShieldAssetBytes = 512 << 10
	// maxShieldCustomCSSBytes caps inline custom CSS (64 KiB).
	maxShieldCustomCSSBytes = 64 << 10
	// maxShieldCustomHTMLBytes caps custom challenge/429 templates (256 KiB).
	maxShieldCustomHTMLBytes = 256 << 10
	// maxShieldAssetsPerDomain caps the number of theme assets per domain.
	maxShieldAssetsPerDomain = 32
)

var allowedShieldAssetContentTypes = map[string]bool{
	"image/svg+xml":            true,
	"image/webp":               true,
	"image/png":                true,
	"image/jpeg":               true,
	"image/gif":                true,
	"image/avif":               true,
	"image/x-icon":             true,
	"image/vnd.microsoft.icon": true,
	"text/css":                 true,
	"font/woff2":               true,
	"font/woff":                true,
	"font/ttf":                 true,
	"font/otf":                 true,
	"application/octet-stream": false,
	"text/html":                false,
	"application/javascript":   false,
	"text/javascript":          false,
	"application/xhtml+xml":    false,
}

var (
	shieldAssetNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	previewThemeManager = shield.MustNewThemeManager()
)

const (
	maxShieldRateLimitTiers   = 32
	maxShieldRegexLength      = 256
	maxShieldAllowCIDRs       = 256
	maxShieldAllowPathRegexes = 64
	maxShieldProfileIDs       = 16
)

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

type ShieldAssetMeta struct {
	ContentType string `json:"content_type"`
	Size        int    `json:"size"`
}

type ShieldAssetPayload struct {
	ContentType string `json:"content_type"`
	Data        string `json:"data"` // base64
}

type ShieldThemeDTO struct {
	Title               string                     `json:"title,omitempty"`
	Subtitle            string                     `json:"subtitle,omitempty"`
	ChallengeMessage    string                     `json:"challenge_message,omitempty"`
	RateLimitTitle      string                     `json:"rate_limit_title,omitempty"`
	RateLimitMessage    string                     `json:"rate_limit_message,omitempty"`
	ContactURL          string                     `json:"contact_url,omitempty"`
	LoginURL            string                     `json:"login_url,omitempty"`
	LoginLabel          string                     `json:"login_label,omitempty"`
	LogoURL             string                     `json:"logo_url,omitempty"`
	DoneLogoURL         string                     `json:"done_logo_url,omitempty"`
	CustomCSS           string                     `json:"custom_css,omitempty"`
	CustomChallengeHTML string                     `json:"custom_challenge_html,omitempty"`
	Custom429HTML       string                     `json:"custom_429_html,omitempty"`
	Assets              map[string]ShieldAssetMeta `json:"assets,omitempty"`
}

type ShieldThemeUpdateDTO struct {
	Title               string                        `json:"title,omitempty"`
	Subtitle            string                        `json:"subtitle,omitempty"`
	ChallengeMessage    string                        `json:"challenge_message,omitempty"`
	RateLimitTitle      string                        `json:"rate_limit_title,omitempty"`
	RateLimitMessage    string                        `json:"rate_limit_message,omitempty"`
	ContactURL          string                        `json:"contact_url,omitempty"`
	LoginURL            string                        `json:"login_url,omitempty"`
	LoginLabel          string                        `json:"login_label,omitempty"`
	LogoURL             string                        `json:"logo_url,omitempty"`
	DoneLogoURL         string                        `json:"done_logo_url,omitempty"`
	CustomCSS           string                        `json:"custom_css,omitempty"`
	CustomChallengeHTML string                        `json:"custom_challenge_html,omitempty"`
	Custom429HTML       string                        `json:"custom_429_html,omitempty"`
	Assets              map[string]ShieldAssetPayload `json:"assets,omitempty"`
}

type AuthVerifierRuleDTO struct {
	Name                 string   `json:"name,omitempty"`
	LocalStorageKey      string   `json:"local_storage_key,omitempty"`
	LocalStorageJSONPath string   `json:"local_storage_json_path,omitempty"`
	CookieNames          []string `json:"cookie_names,omitempty"`
	HeaderBearer         bool     `json:"header_bearer,omitempty"`
	HeaderName           string   `json:"header_name,omitempty"`
	QueryParam           string   `json:"query_param,omitempty"`
	VerifyMethod         string   `json:"verify_method,omitempty"`
	VerifyPath           string   `json:"verify_path,omitempty"`
	VerifyHost           string   `json:"verify_host,omitempty"`
	CredentialPlacement  string   `json:"credential_placement,omitempty"`
	JSONBodyField        string   `json:"json_body_field,omitempty"`
	VerifyHeaderName     string   `json:"verify_header_name,omitempty"`
	VerifyCookieName     string   `json:"verify_cookie_name,omitempty"`
	ValidStatusCodes     []int32  `json:"valid_status_codes,omitempty"`
	ValidJSONField       string   `json:"valid_json_field,omitempty"`
	RequireJWTFormat     bool     `json:"require_jwt_format,omitempty"`
	MinTokenLength       int32    `json:"min_token_length,omitempty"`
}

type ShieldAuthDTO struct {
	Enabled                 bool                  `json:"enabled"`
	CookieName              string                `json:"cookie_name,omitempty"`
	SessionTTLSeconds       int32                 `json:"session_ttl_seconds,omitempty"`
	CacheTTLSeconds         int32                 `json:"cache_ttl_seconds,omitempty"`
	NegativeCacheTTLSeconds int32                 `json:"negative_cache_ttl_seconds,omitempty"`
	InjectSPABridge         bool                  `json:"inject_spa_bridge,omitempty"`
	Rules                   []AuthVerifierRuleDTO `json:"rules,omitempty"`
}

type RateLimitTierDTO struct {
	Name           string   `json:"name,omitempty"`
	PathRegex      string   `json:"path_regex,omitempty"`
	QueryRegex     string   `json:"query_regex,omitempty"`
	GlobalRPS      float64  `json:"global_rps,omitempty"`
	GlobalBurst    int32    `json:"global_burst,omitempty"`
	PerIPRPS       float64  `json:"per_ip_rps,omitempty"`
	PerIPBurst     int32    `json:"per_ip_burst,omitempty"`
	Scope          string   `json:"scope,omitempty"`
	KeyBy          string   `json:"key_by,omitempty"`
	UAClasses      []string `json:"ua_classes,omitempty"`
	PoWVerified    string   `json:"pow_verified,omitempty"`
	UserAgentRegex string   `json:"user_agent_regex,omitempty"`
	ASNs           []string `json:"asns,omitempty"`
	ExemptReasons  []string `json:"exempt_reasons,omitempty"`
	Isolated       bool     `json:"isolated,omitempty"`
	Bypass         bool     `json:"bypass,omitempty"`
}

type ShieldRateLimitDTO struct {
	Enabled               bool               `json:"enabled"`
	GlobalRPS             float64            `json:"global_rps,omitempty"`
	GlobalBurst           int32              `json:"global_burst,omitempty"`
	PerIPRPS              float64            `json:"per_ip_rps,omitempty"`
	PerIPBurst            int32              `json:"per_ip_burst,omitempty"`
	Tiers                 []RateLimitTierDTO `json:"tiers,omitempty"`
	RetryAfterSeconds     int32              `json:"retry_after_seconds,omitempty"`
	Scope                 string             `json:"scope,omitempty"`
	KeyBy                 string             `json:"key_by,omitempty"`
	StrictFactor          float64            `json:"strict_factor,omitempty"`
	UnverifiedGlobalRPS   float64            `json:"unverified_global_rps,omitempty"`
	UnverifiedGlobalBurst int32              `json:"unverified_global_burst,omitempty"`
	UnverifiedPerIPRPS    float64            `json:"unverified_per_ip_rps,omitempty"`
	UnverifiedPerIPBurst  int32              `json:"unverified_per_ip_burst,omitempty"`
}

type ShieldPoWDTO struct {
	Enabled              bool   `json:"enabled"`
	Difficulty           int32  `json:"difficulty,omitempty"`
	MaxDifficulty        int32  `json:"max_difficulty,omitempty"`
	ClearanceTTLHours    int32  `json:"clearance_ttl_hours,omitempty"`
	ChallengeHTTPCode    int32  `json:"challenge_http_code,omitempty"`
	ChallengeBeforeCache bool   `json:"challenge_before_cache,omitempty"`
	BindIPPrefix         bool   `json:"bind_ip_prefix,omitempty"`
	CookieBinding        string `json:"cookie_binding,omitempty"`
	HeadlessThreshold    int32  `json:"headless_threshold,omitempty"`
	HeadlessAction       string `json:"headless_action,omitempty"`
	HeadlessPoWBonus     int32  `json:"headless_pow_bonus,omitempty"`
}

type ShieldPrivacyPassDTO struct {
	Enabled            bool     `json:"enabled"`
	SelfIssuerEnabled  bool     `json:"self_issuer_enabled"`
	BatchSize          int32    `json:"batch_size,omitempty"`
	ExternalIssuerURLs []string `json:"external_issuer_urls,omitempty"`
}

type ShieldBehaviouralDTO struct {
	Enabled          bool  `json:"enabled"`
	HoneypotEnabled  bool  `json:"honeypot_enabled"`
	TimingEnabled    bool  `json:"timing_enabled"`
	MinFormDwellMS   int32 `json:"min_form_dwell_ms,omitempty"`
	EntropyThreshold int32 `json:"entropy_threshold,omitempty"`
	TorSafeMode      bool  `json:"tor_safe_mode"`
}

type ShieldFormGateDTO struct {
	Enabled            bool     `json:"enabled"`
	DefaultMode        string   `json:"default_mode,omitempty"`
	SiteKey            string   `json:"site_key,omitempty"`
	SecretKey          string   `json:"secret_key,omitempty"`
	HasSecretKey       bool     `json:"has_secret_key,omitempty"`
	ProtectedPOSTPaths []string `json:"protected_post_paths,omitempty"`
	TokenTTLSeconds    int32    `json:"token_ttl_seconds,omitempty"`
}

type ShieldConfigResponse struct {
	Enabled                   bool                  `json:"enabled"`
	Mode                      string                `json:"mode"`
	ChallengeMode             string                `json:"challenge_mode,omitempty"`
	Theme                     *ShieldThemeDTO       `json:"theme,omitempty"`
	DropAIScrapers            bool                  `json:"drop_ai_scrapers"`
	ExtraDropUserAgents       []string              `json:"extra_drop_user_agents"`
	AllowPathPrefixes         []string              `json:"allow_path_prefixes"`
	AllowPathRegexes          []string              `json:"allow_path_regexes"`
	AllowCIDRs                []string              `json:"allow_cidrs"`
	AllowUserAgents           []string              `json:"allow_user_agents"`
	ExemptAPIFromPoW          bool                  `json:"exempt_api_from_pow"`
	ExemptStaticAssets        bool                  `json:"exempt_static_assets"`
	ExemptWellKnown           bool                  `json:"exempt_well_known"`
	ExemptMachineMetadata     bool                  `json:"exempt_machine_metadata"`
	ExemptNonGETFromPoW       bool                  `json:"exempt_non_get_from_pow"`
	ExemptAcceptHeaders       []string              `json:"exempt_accept_headers"`
	ExemptAcceptFromRateLimit bool                  `json:"exempt_accept_from_rate_limit"`
	ProfileIDs                []string              `json:"profile_ids"`
	UnderAttack               bool                  `json:"under_attack"`
	UnderAttackPoWBonus       int32                 `json:"under_attack_pow_bonus,omitempty"`
	UnderAttackRPSFactor      float64               `json:"under_attack_rps_factor,omitempty"`
	TorExitPolicy             string                `json:"tor_exit_policy,omitempty"`
	TorRFPTolerance           bool                  `json:"tor_rfp_tolerance,omitempty"`
	TorPoWDifficulty          int32                 `json:"tor_pow_difficulty,omitempty"`
	TorRateLimitRPM           int32                 `json:"tor_rate_limit_rpm,omitempty"`
	Auth                      *ShieldAuthDTO        `json:"auth,omitempty"`
	RateLimit                 *ShieldRateLimitDTO   `json:"rate_limit,omitempty"`
	PoW                       *ShieldPoWDTO         `json:"pow,omitempty"`
	PrivacyPass               *ShieldPrivacyPassDTO `json:"privacy_pass,omitempty"`
	Behavioural               *ShieldBehaviouralDTO `json:"behavioural,omitempty"`
	FormGate                  *ShieldFormGateDTO    `json:"form_gate,omitempty"`
}

type ShieldConfigUpdateRequest struct {
	Enabled                   bool                  `json:"enabled"`
	Mode                      string                `json:"mode"`
	ChallengeMode             string                `json:"challenge_mode,omitempty"`
	Theme                     *ShieldThemeUpdateDTO `json:"theme,omitempty"`
	DropAIScrapers            bool                  `json:"drop_ai_scrapers"`
	ExtraDropUserAgents       []string              `json:"extra_drop_user_agents"`
	AllowPathPrefixes         []string              `json:"allow_path_prefixes"`
	AllowPathRegexes          []string              `json:"allow_path_regexes"`
	AllowCIDRs                []string              `json:"allow_cidrs"`
	AllowUserAgents           []string              `json:"allow_user_agents"`
	ExemptAPIFromPoW          bool                  `json:"exempt_api_from_pow"`
	ExemptStaticAssets        bool                  `json:"exempt_static_assets"`
	ExemptWellKnown           bool                  `json:"exempt_well_known"`
	ExemptMachineMetadata     bool                  `json:"exempt_machine_metadata"`
	ExemptNonGETFromPoW       bool                  `json:"exempt_non_get_from_pow"`
	ExemptAcceptHeaders       []string              `json:"exempt_accept_headers"`
	ExemptAcceptFromRateLimit bool                  `json:"exempt_accept_from_rate_limit"`
	ProfileIDs                []string              `json:"profile_ids"`
	UnderAttack               bool                  `json:"under_attack"`
	UnderAttackPoWBonus       int32                 `json:"under_attack_pow_bonus,omitempty"`
	UnderAttackRPSFactor      float64               `json:"under_attack_rps_factor,omitempty"`
	TorExitPolicy             string                `json:"tor_exit_policy,omitempty"`
	TorRFPTolerance           bool                  `json:"tor_rfp_tolerance,omitempty"`
	TorPoWDifficulty          int32                 `json:"tor_pow_difficulty,omitempty"`
	TorRateLimitRPM           int32                 `json:"tor_rate_limit_rpm,omitempty"`
	Auth                      *ShieldAuthDTO        `json:"auth,omitempty"`
	RateLimit                 *ShieldRateLimitDTO   `json:"rate_limit,omitempty"`
	PoW                       *ShieldPoWDTO         `json:"pow,omitempty"`
	PrivacyPass               *ShieldPrivacyPassDTO `json:"privacy_pass,omitempty"`
	Behavioural               *ShieldBehaviouralDTO `json:"behavioural,omitempty"`
	FormGate                  *ShieldFormGateDTO    `json:"form_gate,omitempty"`
}

type ShieldUnderAttackRequest struct {
	UnderAttack          bool     `json:"under_attack"`
	UnderAttackPoWBonus  *int32   `json:"under_attack_pow_bonus,omitempty"`
	UnderAttackRPSFactor *float64 `json:"under_attack_rps_factor,omitempty"`
}

func shieldConfigToResponse(sc *pb.ShieldConfig) ShieldConfigResponse {
	if sc == nil {
		sc = &pb.ShieldConfig{}
	}
	mode := sc.GetMode()
	if mode == "" {
		mode = "enforce"
	}
	resp := ShieldConfigResponse{
		Enabled:                   sc.GetEnabled(),
		Mode:                      mode,
		ChallengeMode:             sc.GetChallengeMode(),
		DropAIScrapers:            sc.GetDropAiScrapers(),
		ExtraDropUserAgents:       nonNilStrings(sc.GetExtraDropUserAgents()),
		AllowPathPrefixes:         nonNilStrings(sc.GetAllowPathPrefixes()),
		AllowPathRegexes:          nonNilStrings(sc.GetAllowPathRegexes()),
		AllowCIDRs:                nonNilStrings(sc.GetAllowCidrs()),
		AllowUserAgents:           nonNilStrings(sc.GetAllowUserAgents()),
		ExemptAPIFromPoW:          sc.GetExemptApiFromPow(),
		ExemptStaticAssets:        sc.GetExemptStaticAssets(),
		ExemptWellKnown:           sc.GetExemptWellKnown(),
		ExemptMachineMetadata:     sc.GetExemptMachineMetadata(),
		ExemptNonGETFromPoW:       sc.GetExemptNonGetFromPow(),
		ExemptAcceptHeaders:       nonNilStrings(sc.GetExemptAcceptHeaders()),
		ExemptAcceptFromRateLimit: sc.GetExemptAcceptFromRateLimit(),
		ProfileIDs:                nonNilStrings(sc.GetProfileIds()),
		UnderAttack:               sc.GetUnderAttack(),
		UnderAttackPoWBonus:       sc.GetUnderAttackPowBonus(),
		UnderAttackRPSFactor:      sc.GetUnderAttackRpsFactor(),
		TorExitPolicy:             sc.GetTorExitPolicy(),
		TorRFPTolerance:           sc.GetTorRfpTolerance(),
		TorPoWDifficulty:          sc.GetTorPowDifficulty(),
		TorRateLimitRPM:           sc.GetTorRateLimitRpm(),
	}

	if t := sc.GetTheme(); t != nil {
		td := &ShieldThemeDTO{
			Title:               t.GetTitle(),
			Subtitle:            t.GetSubtitle(),
			ChallengeMessage:    t.GetChallengeMessage(),
			RateLimitTitle:      t.GetRateLimitTitle(),
			RateLimitMessage:    t.GetRateLimitMessage(),
			ContactURL:          t.GetContactUrl(),
			LoginURL:            t.GetLoginUrl(),
			LoginLabel:          t.GetLoginLabel(),
			LogoURL:             t.GetLogoUrl(),
			DoneLogoURL:         t.GetDoneLogoUrl(),
			CustomCSS:           t.GetCustomCss(),
			CustomChallengeHTML: t.GetCustomChallengeHtml(),
			Custom429HTML:       t.GetCustom_429Html(),
			Assets:              make(map[string]ShieldAssetMeta, len(t.GetAssets())),
		}
		for name, a := range t.GetAssets() {
			td.Assets[name] = ShieldAssetMeta{
				ContentType: a.GetContentType(),
				Size:        len(a.GetData()),
			}
		}
		resp.Theme = td
	}

	if a := sc.GetAuth(); a != nil {
		ad := &ShieldAuthDTO{
			Enabled:                 a.GetEnabled(),
			CookieName:              a.GetCookieName(),
			SessionTTLSeconds:       a.GetSessionTtlSeconds(),
			CacheTTLSeconds:         a.GetCacheTtlSeconds(),
			NegativeCacheTTLSeconds: a.GetNegativeCacheTtlSeconds(),
			InjectSPABridge:         a.GetInjectSpaBridge(),
			Rules:                   make([]AuthVerifierRuleDTO, 0, len(a.GetRules())),
		}
		for _, r := range a.GetRules() {
			ad.Rules = append(ad.Rules, AuthVerifierRuleDTO{
				Name:                 r.GetName(),
				LocalStorageKey:      r.GetLocalStorageKey(),
				LocalStorageJSONPath: r.GetLocalStorageJsonPath(),
				CookieNames:          nonNilStrings(r.GetCookieNames()),
				HeaderBearer:         r.GetHeaderBearer(),
				HeaderName:           r.GetHeaderName(),
				QueryParam:           r.GetQueryParam(),
				VerifyMethod:         r.GetVerifyMethod(),
				VerifyPath:           r.GetVerifyPath(),
				VerifyHost:           r.GetVerifyHost(),
				CredentialPlacement:  r.GetCredentialPlacement(),
				JSONBodyField:        r.GetJsonBodyField(),
				VerifyHeaderName:     r.GetVerifyHeaderName(),
				VerifyCookieName:     r.GetVerifyCookieName(),
				ValidStatusCodes:     r.GetValidStatusCodes(),
				ValidJSONField:       r.GetValidJsonField(),
				RequireJWTFormat:     r.GetRequireJwtFormat(),
				MinTokenLength:       r.GetMinTokenLength(),
			})
		}
		resp.Auth = ad
	}

	if rl := sc.GetRateLimit(); rl != nil {
		resp.RateLimit = &ShieldRateLimitDTO{
			Enabled:               rl.GetEnabled(),
			GlobalRPS:             rl.GetGlobalRps(),
			GlobalBurst:           rl.GetGlobalBurst(),
			PerIPRPS:              rl.GetPerIpRps(),
			PerIPBurst:            rl.GetPerIpBurst(),
			RetryAfterSeconds:     rl.GetRetryAfterSeconds(),
			Scope:                 rl.GetScope(),
			KeyBy:                 rl.GetKeyBy(),
			StrictFactor:          rl.GetStrictFactor(),
			UnverifiedGlobalRPS:   rl.GetUnverifiedGlobalRps(),
			UnverifiedGlobalBurst: rl.GetUnverifiedGlobalBurst(),
			UnverifiedPerIPRPS:    rl.GetUnverifiedPerIpRps(),
			UnverifiedPerIPBurst:  rl.GetUnverifiedPerIpBurst(),
			Tiers:                 rateLimitTiersToDTO(rl.GetTiers()),
		}
	}

	if p := sc.GetPow(); p != nil {
		resp.PoW = &ShieldPoWDTO{
			Enabled:              p.GetEnabled(),
			Difficulty:           p.GetDifficulty(),
			MaxDifficulty:        p.GetMaxDifficulty(),
			ClearanceTTLHours:    p.GetClearanceTtlHours(),
			ChallengeHTTPCode:    p.GetChallengeHttpCode(),
			ChallengeBeforeCache: p.GetChallengeBeforeCache(),
			BindIPPrefix:         p.GetBindIpPrefix(),
			CookieBinding:        p.GetCookieBinding(),
			HeadlessThreshold:    p.GetHeadlessThreshold(),
			HeadlessAction:       p.GetHeadlessAction(),
			HeadlessPoWBonus:     p.GetHeadlessPowBonus(),
		}
	}

	if pp := sc.GetPrivacyPass(); pp != nil {
		resp.PrivacyPass = &ShieldPrivacyPassDTO{
			Enabled:            pp.GetEnabled(),
			SelfIssuerEnabled:  pp.GetSelfIssuerEnabled(),
			BatchSize:          pp.GetBatchSize(),
			ExternalIssuerURLs: nonNilStrings(pp.GetExternalIssuerUrls()),
		}
	}

	if bh := sc.GetBehavioural(); bh != nil {
		resp.Behavioural = &ShieldBehaviouralDTO{
			Enabled:          bh.GetEnabled(),
			HoneypotEnabled:  bh.GetHoneypotEnabled(),
			TimingEnabled:    bh.GetTimingEnabled(),
			MinFormDwellMS:   bh.GetMinFormDwellMs(),
			EntropyThreshold: bh.GetEntropyThreshold(),
			TorSafeMode:      bh.GetTorSafeMode(),
		}
	}

	if fg := sc.GetFormGate(); fg != nil {
		resp.FormGate = &ShieldFormGateDTO{
			Enabled:            fg.GetEnabled(),
			DefaultMode:        fg.GetDefaultMode(),
			SiteKey:            fg.GetSiteKey(),
			HasSecretKey:       fg.GetSecretKey() != "",
			ProtectedPOSTPaths: nonNilStrings(fg.GetProtectedPostPaths()),
			TokenTTLSeconds:    fg.GetTokenTtlSeconds(),
		}
	}

	return resp
}

func shieldConfigFromRequest(store *config.Store, req *ShieldConfigUpdateRequest, existing *pb.ShieldConfig) (*pb.ShieldConfig, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "enforce"
	}
	if mode != "enforce" && mode != "monitor" {
		return nil, fmt.Errorf("invalid shield mode %q: must be \"enforce\" or \"monitor\"", req.Mode)
	}

	if err := validatePathPrefixList("allow_path_prefixes", req.AllowPathPrefixes); err != nil {
		return nil, err
	}
	allowCIDRs, err := validateAllowCIDRs(req.AllowCIDRs)
	if err != nil {
		return nil, err
	}
	allowPathRegexes, err := validateAllowPathRegexes(req.AllowPathRegexes)
	if err != nil {
		return nil, err
	}
	profileIDs, err := validateShieldProfileIDs(store, req.ProfileIDs)
	if err != nil {
		return nil, err
	}

	if req.UnderAttackPoWBonus < 0 || req.UnderAttackPoWBonus > 16 {
		return nil, errors.New("under_attack_pow_bonus must be between 0 and 16")
	}
	if req.UnderAttackRPSFactor < 0 || req.UnderAttackRPSFactor > 1 {
		return nil, errors.New("under_attack_rps_factor must be between 0 and 1")
	}

	torPolicy := strings.ToLower(strings.TrimSpace(req.TorExitPolicy))
	if !validTorExitPolicy[torPolicy] {
		return nil, fmt.Errorf("invalid tor_exit_policy %q: must be \"\", \"allow\", \"challenge\", \"rate_limit\", or \"block\"", req.TorExitPolicy)
	}
	if req.TorPoWDifficulty < 0 || req.TorPoWDifficulty > 32 {
		return nil, errors.New("tor_pow_difficulty must be between 0 and 32")
	}
	if req.TorRateLimitRPM < 0 {
		return nil, errors.New("tor_rate_limit_rpm must be >= 0")
	}

	challengeMode := strings.ToLower(strings.TrimSpace(req.ChallengeMode))
	switch challengeMode {
	case "", "interstitial", "passive", "off":
	default:
		return nil, fmt.Errorf("invalid challenge_mode %q: must be interstitial, passive, or off", req.ChallengeMode)
	}

	pbCfg := &pb.ShieldConfig{
		Enabled:                   req.Enabled,
		Mode:                      mode,
		ChallengeMode:             challengeMode,
		DropAiScrapers:            req.DropAIScrapers,
		ExtraDropUserAgents:       trimStrings(req.ExtraDropUserAgents),
		AllowPathPrefixes:         trimStrings(req.AllowPathPrefixes),
		AllowPathRegexes:          allowPathRegexes,
		AllowCidrs:                allowCIDRs,
		AllowUserAgents:           trimStrings(req.AllowUserAgents),
		ExemptApiFromPow:          req.ExemptAPIFromPoW,
		ExemptStaticAssets:        req.ExemptStaticAssets,
		ExemptWellKnown:           req.ExemptWellKnown,
		ExemptMachineMetadata:     req.ExemptMachineMetadata,
		ExemptNonGetFromPow:       req.ExemptNonGETFromPoW,
		ExemptAcceptHeaders:       trimStrings(req.ExemptAcceptHeaders),
		ExemptAcceptFromRateLimit: req.ExemptAcceptFromRateLimit,
		ProfileIds:                profileIDs,
		UnderAttack:               req.UnderAttack,
		UnderAttackPowBonus:       req.UnderAttackPoWBonus,
		UnderAttackRpsFactor:      req.UnderAttackRPSFactor,
		TorExitPolicy:             torPolicy,
		TorRfpTolerance:           req.TorRFPTolerance,
		TorPowDifficulty:          req.TorPoWDifficulty,
		TorRateLimitRpm:           req.TorRateLimitRPM,
	}

	if req.Theme != nil {
		themePB, err := buildShieldThemeProto(req.Theme, existing.GetTheme().GetAssets())
		if err != nil {
			return nil, err
		}
		pbCfg.Theme = themePB
	} else if existing != nil && existing.Theme != nil && len(existing.Theme.Assets) > 0 {
		// Preserve uploaded assets if the caller omitted theme on update.
		pbCfg.Theme = &pb.ShieldThemeConfig{
			Assets: cloneAssetsMap(existing.Theme.Assets),
		}
	}

	if req.Auth != nil {
		authPB, err := buildShieldAuthProto(req.Auth)
		if err != nil {
			return nil, err
		}
		pbCfg.Auth = authPB
	}

	if req.RateLimit != nil {
		rlPB, err := buildShieldRateLimitProto(req.RateLimit)
		if err != nil {
			return nil, err
		}
		pbCfg.RateLimit = rlPB
	}

	if req.PoW != nil {
		powPB, err := buildShieldPoWProto(req.PoW)
		if err != nil {
			return nil, err
		}
		pbCfg.Pow = powPB
	}

	if req.PrivacyPass != nil {
		ppPB, err := buildShieldPrivacyPassProto(req.PrivacyPass)
		if err != nil {
			return nil, err
		}
		pbCfg.PrivacyPass = ppPB
	}

	if req.Behavioural != nil {
		bhPB, err := buildShieldBehaviouralProto(req.Behavioural)
		if err != nil {
			return nil, err
		}
		pbCfg.Behavioural = bhPB
	}

	if req.FormGate != nil {
		fgPB, err := buildShieldFormGateProto(req.FormGate, existing.GetFormGate())
		if err != nil {
			return nil, err
		}
		pbCfg.FormGate = fgPB
	}

	return pbCfg, nil
}

func buildShieldThemeProto(in *ShieldThemeUpdateDTO, existingAssets map[string]*pb.ShieldAsset) (*pb.ShieldThemeConfig, error) {
	const (
		legacyShieldAssetsPrefix = "/_edge/shield/assets/"
		legacyShieldNamespace    = "/_edge/shield/"
	)
	logoURL := strings.TrimSpace(in.LogoURL)
	if strings.HasPrefix(logoURL, legacyShieldAssetsPrefix) {
		logoURL = shield.EndpointAssetsPrefix + strings.TrimPrefix(logoURL, legacyShieldAssetsPrefix)
	}
	doneLogoURL := strings.TrimSpace(in.DoneLogoURL)
	if strings.HasPrefix(doneLogoURL, legacyShieldAssetsPrefix) {
		doneLogoURL = shield.EndpointAssetsPrefix + strings.TrimPrefix(doneLogoURL, legacyShieldAssetsPrefix)
	}

	for field, raw := range map[string]string{
		"contact_url":   in.ContactURL,
		"login_url":     in.LoginURL,
		"logo_url":      logoURL,
		"done_logo_url": doneLogoURL,
	} {
		if err := validateSafeThemeURL(field, raw); err != nil {
			return nil, err
		}
	}

	if len(in.CustomCSS) > maxShieldCustomCSSBytes {
		return nil, fmt.Errorf("custom_css exceeds %d bytes", maxShieldCustomCSSBytes)
	}
	if strings.Contains(strings.ToLower(in.CustomCSS), "</style") {
		return nil, errors.New("custom_css must not contain </style")
	}
	if len(in.CustomChallengeHTML) > maxShieldCustomHTMLBytes {
		return nil, fmt.Errorf("custom_challenge_html exceeds %d bytes", maxShieldCustomHTMLBytes)
	}
	if strings.Contains(strings.ToLower(in.CustomChallengeHTML), legacyShieldNamespace) {
		return nil, errors.New("custom_challenge_html contains deprecated /_edge/shield/ path; use /.edge/assets/ instead")
	}
	if len(in.Custom429HTML) > maxShieldCustomHTMLBytes {
		return nil, fmt.Errorf("custom_429_html exceeds %d bytes", maxShieldCustomHTMLBytes)
	}
	if strings.Contains(strings.ToLower(in.Custom429HTML), legacyShieldNamespace) {
		return nil, errors.New("custom_429_html contains deprecated /_edge/shield/ path; use /.edge/assets/ instead")
	}

	var assets map[string]*pb.ShieldAsset
	if in.Assets != nil {
		if len(in.Assets) > maxShieldAssetsPerDomain {
			return nil, fmt.Errorf("too many theme assets (max %d)", maxShieldAssetsPerDomain)
		}
		assets = make(map[string]*pb.ShieldAsset, len(in.Assets))
		for name, a := range in.Assets {
			if err := validateShieldAssetName(name); err != nil {
				return nil, err
			}
			ct, err := validateShieldAssetContentType(a.ContentType)
			if err != nil {
				return nil, fmt.Errorf("asset %q: %w", name, err)
			}
			raw, err := base64.StdEncoding.DecodeString(a.Data)
			if err != nil {
				return nil, fmt.Errorf("asset %q: invalid base64 data", name)
			}
			if len(raw) == 0 || len(raw) > MaxShieldAssetBytes {
				return nil, fmt.Errorf("asset %q: size must be between 1 and %d bytes", name, MaxShieldAssetBytes)
			}
			assets[name] = &pb.ShieldAsset{ContentType: ct, Data: raw}
		}
	} else if len(existingAssets) > 0 {
		assets = cloneAssetsMap(existingAssets)
	}

	return &pb.ShieldThemeConfig{
		Title:               in.Title,
		Subtitle:            in.Subtitle,
		ChallengeMessage:    in.ChallengeMessage,
		RateLimitTitle:      in.RateLimitTitle,
		RateLimitMessage:    in.RateLimitMessage,
		ContactUrl:          strings.TrimSpace(in.ContactURL),
		LoginUrl:            strings.TrimSpace(in.LoginURL),
		LoginLabel:          in.LoginLabel,
		LogoUrl:             logoURL,
		DoneLogoUrl:         doneLogoURL,
		CustomCss:           in.CustomCSS,
		CustomChallengeHtml: in.CustomChallengeHTML,
		Custom_429Html:      in.Custom429HTML,
		Assets:              assets,
	}, nil
}

func buildShieldAuthProto(in *ShieldAuthDTO) (*pb.ShieldAuthConfig, error) {
	if in.SessionTTLSeconds < 0 || in.CacheTTLSeconds < 0 || in.NegativeCacheTTLSeconds < 0 {
		return nil, errors.New("auth TTL values must be non-negative")
	}
	if in.CookieName != "" && strings.ContainsAny(in.CookieName, " \t\r\n;=") {
		return nil, errors.New("invalid auth cookie_name")
	}

	rules := make([]*pb.AuthVerifierRule, 0, len(in.Rules))
	for i, r := range in.Rules {
		method := strings.ToUpper(strings.TrimSpace(r.VerifyMethod))
		if method == "" {
			method = http.MethodGet
		}
		if method != http.MethodGet && method != http.MethodPost && method != http.MethodHead {
			return nil, fmt.Errorf("auth rule %d: invalid verify_method %q (must be GET, POST, or HEAD)", i, r.VerifyMethod)
		}

		vpath := strings.TrimSpace(r.VerifyPath)
		if vpath == "" || !strings.HasPrefix(vpath, "/") || strings.Contains(vpath, "..") || strings.ContainsAny(vpath, "\r\n\x00") {
			return nil, fmt.Errorf("auth rule %d: verify_path must be a clean path starting with /", i)
		}

		vhost := strings.TrimSpace(r.VerifyHost)
		if vhost != "" && (strings.Contains(vhost, "://") || strings.ContainsAny(vhost, "/ \t\r\n")) {
			return nil, fmt.Errorf("auth rule %d: invalid verify_host %q", i, vhost)
		}

		placement := strings.ToLower(strings.TrimSpace(r.CredentialPlacement))
		switch placement {
		case "", "bearer_header", "forward_cookies":
		case "json_body":
			if strings.TrimSpace(r.JSONBodyField) == "" {
				return nil, fmt.Errorf("auth rule %d: json_body_field is required when credential_placement is json_body", i)
			}
		case "header":
			if strings.TrimSpace(r.VerifyHeaderName) == "" {
				return nil, fmt.Errorf("auth rule %d: verify_header_name is required when credential_placement is header", i)
			}
		case "cookie":
			if strings.TrimSpace(r.VerifyCookieName) == "" {
				return nil, fmt.Errorf("auth rule %d: verify_cookie_name is required when credential_placement is cookie", i)
			}
		default:
			return nil, fmt.Errorf("auth rule %d: invalid credential_placement %q", i, r.CredentialPlacement)
		}

		for _, code := range r.ValidStatusCodes {
			if code < 100 || code > 599 {
				return nil, fmt.Errorf("auth rule %d: invalid valid_status_code %d", i, code)
			}
		}
		if r.MinTokenLength < 0 {
			return nil, fmt.Errorf("auth rule %d: min_token_length must be non-negative", i)
		}

		rules = append(rules, &pb.AuthVerifierRule{
			Name:                 strings.TrimSpace(r.Name),
			LocalStorageKey:      strings.TrimSpace(r.LocalStorageKey),
			LocalStorageJsonPath: strings.TrimSpace(r.LocalStorageJSONPath),
			CookieNames:          trimStrings(r.CookieNames),
			HeaderBearer:         r.HeaderBearer,
			HeaderName:           strings.TrimSpace(r.HeaderName),
			QueryParam:           strings.TrimSpace(r.QueryParam),
			VerifyMethod:         method,
			VerifyPath:           vpath,
			VerifyHost:           vhost,
			CredentialPlacement:  placement,
			JsonBodyField:        strings.TrimSpace(r.JSONBodyField),
			VerifyHeaderName:     strings.TrimSpace(r.VerifyHeaderName),
			VerifyCookieName:     strings.TrimSpace(r.VerifyCookieName),
			ValidStatusCodes:     r.ValidStatusCodes,
			ValidJsonField:       strings.TrimSpace(r.ValidJSONField),
			RequireJwtFormat:     r.RequireJWTFormat,
			MinTokenLength:       r.MinTokenLength,
		})
	}

	return &pb.ShieldAuthConfig{
		Enabled:                 in.Enabled,
		CookieName:              strings.TrimSpace(in.CookieName),
		SessionTtlSeconds:       in.SessionTTLSeconds,
		CacheTtlSeconds:         in.CacheTTLSeconds,
		NegativeCacheTtlSeconds: in.NegativeCacheTTLSeconds,
		InjectSpaBridge:         in.InjectSPABridge,
		Rules:                   rules,
	}, nil
}

func validateRateLimitScope(scope string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(scope))
	switch s {
	case "", "node", "cluster":
		return s, nil
	default:
		return "", fmt.Errorf("invalid rate_limit scope %q: must be \"node\" or \"cluster\"", scope)
	}
}

func validateRateLimitKeyBy(keyBy string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(keyBy))
	switch k {
	case "", "ip", "subnet", "asn", "ja4", "global":
		return k, nil
	default:
		return "", fmt.Errorf("invalid rate_limit key_by %q: must be ip, subnet, asn, ja4, or global", keyBy)
	}
}

func validateAllowCIDRs(cidrs []string) ([]string, error) {
	out := make([]string, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if len(out) >= maxShieldAllowCIDRs {
			return nil, fmt.Errorf("allow_cidrs cannot exceed %d entries", maxShieldAllowCIDRs)
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			if p.Bits() == 0 {
				return nil, fmt.Errorf("invalid allow_cidrs entry %q: wildcard /0 prefix is not allowed", s)
			}
		} else if _, addrErr := netip.ParseAddr(s); addrErr != nil {
			return nil, fmt.Errorf("invalid allow_cidrs entry %q: must be a valid IP or CIDR", s)
		}
		out = append(out, s)
	}
	return out, nil
}

func validateAllowPathRegexes(regexes []string) ([]string, error) {
	out := make([]string, 0, len(regexes))
	for _, raw := range regexes {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if len(out) >= maxShieldAllowPathRegexes {
			return nil, fmt.Errorf("allow_path_regexes cannot exceed %d entries", maxShieldAllowPathRegexes)
		}
		if len(s) > maxShieldRegexLength {
			return nil, fmt.Errorf("allow_path_regexes entry exceeds %d characters", maxShieldRegexLength)
		}
		if _, err := regexp.Compile(s); err != nil {
			return nil, fmt.Errorf("invalid allow_path_regexes entry %q: %w", s, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func validateShieldProfileIDs(store *config.Store, ids []string) ([]string, error) {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		if len(out) >= maxShieldProfileIDs {
			return nil, fmt.Errorf("profile_ids cannot exceed %d entries", maxShieldProfileIDs)
		}
		if store != nil {
			if _, ok := store.GetShieldProfile(id); !ok {
				return nil, fmt.Errorf("shield profile %q not found", id)
			}
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func normalizeTierASN(raw string) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "AS")
	if s == "" {
		return "", fmt.Errorf("invalid asn %q: expected AS<digits>", raw)
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return "", fmt.Errorf("invalid asn %q: expected AS<digits>", raw)
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return "", fmt.Errorf("invalid asn %q: expected AS<digits>", raw)
	}
	return fmt.Sprintf("AS%d", n), nil
}

func rateLimitTiersToDTO(tiers []*pb.RateLimitTier) []RateLimitTierDTO {
	out := make([]RateLimitTierDTO, 0, len(tiers))
	for _, t := range tiers {
		if t == nil {
			continue
		}
		out = append(out, RateLimitTierDTO{
			Name:           t.GetName(),
			PathRegex:      t.GetPathRegex(),
			QueryRegex:     t.GetQueryRegex(),
			GlobalRPS:      t.GetGlobalRps(),
			GlobalBurst:    t.GetGlobalBurst(),
			PerIPRPS:       t.GetPerIpRps(),
			PerIPBurst:     t.GetPerIpBurst(),
			Scope:          t.GetScope(),
			KeyBy:          t.GetKeyBy(),
			UAClasses:      append([]string(nil), t.GetUaClasses()...),
			PoWVerified:    t.GetPowVerified(),
			UserAgentRegex: t.GetUserAgentRegex(),
			ASNs:           append([]string(nil), t.GetAsns()...),
			ExemptReasons:  append([]string(nil), t.GetExemptReasons()...),
			Isolated:       t.GetIsolated(),
			Bypass:         t.GetBypass(),
		})
	}
	return out
}

func buildRateLimitTiersProto(in []RateLimitTierDTO) ([]*pb.RateLimitTier, error) {
	if len(in) > maxShieldRateLimitTiers {
		return nil, fmt.Errorf("rate_limit tiers cannot exceed %d entries", maxShieldRateLimitTiers)
	}
	tiers := make([]*pb.RateLimitTier, 0, len(in))
	for i, t := range in {
		if len(t.PathRegex) > maxShieldRegexLength {
			return nil, fmt.Errorf("rate_limit tier %d: path_regex exceeds %d characters", i, maxShieldRegexLength)
		}
		if len(t.QueryRegex) > maxShieldRegexLength {
			return nil, fmt.Errorf("rate_limit tier %d: query_regex exceeds %d characters", i, maxShieldRegexLength)
		}
		if len(t.UserAgentRegex) > maxShieldRegexLength {
			return nil, fmt.Errorf("rate_limit tier %d: user_agent_regex exceeds %d characters", i, maxShieldRegexLength)
		}
		if t.PathRegex != "" {
			if _, err := regexp.Compile(t.PathRegex); err != nil {
				return nil, fmt.Errorf("rate_limit tier %d: invalid path_regex: %w", i, err)
			}
		}
		if t.QueryRegex != "" {
			if _, err := regexp.Compile(t.QueryRegex); err != nil {
				return nil, fmt.Errorf("rate_limit tier %d: invalid query_regex: %w", i, err)
			}
		}
		if t.UserAgentRegex != "" {
			if _, err := regexp.Compile(t.UserAgentRegex); err != nil {
				return nil, fmt.Errorf("rate_limit tier %d: invalid user_agent_regex: %w", i, err)
			}
		}

		uaSeen := make(map[string]bool, len(t.UAClasses))
		var uaClasses []string
		for _, raw := range t.UAClasses {
			c := strings.ToLower(strings.TrimSpace(raw))
			if c == "" || uaSeen[c] {
				continue
			}
			if !validShieldUAClasses[c] {
				return nil, fmt.Errorf("rate_limit tier %d: invalid ua_class %q", i, raw)
			}
			uaSeen[c] = true
			uaClasses = append(uaClasses, c)
		}

		powVerified := strings.ToLower(strings.TrimSpace(t.PoWVerified))
		switch powVerified {
		case "", "verified", "unverified":
		default:
			return nil, fmt.Errorf("rate_limit tier %d: invalid pow_verified %q (must be \"\", \"verified\", or \"unverified\")", i, t.PoWVerified)
		}

		asnSeen := make(map[string]bool, len(t.ASNs))
		var asns []string
		for _, raw := range t.ASNs {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			norm, err := normalizeTierASN(raw)
			if err != nil {
				return nil, fmt.Errorf("rate_limit tier %d: %w", i, err)
			}
			if !asnSeen[norm] {
				asnSeen[norm] = true
				asns = append(asns, norm)
			}
		}

		exSeen := make(map[string]bool, len(t.ExemptReasons))
		var exemptReasons []string
		for _, raw := range t.ExemptReasons {
			reason := strings.ToLower(strings.TrimSpace(raw))
			if reason == "" || exSeen[reason] {
				continue
			}
			if !validShieldExemptReasons[reason] {
				return nil, fmt.Errorf("rate_limit tier %d: invalid exempt_reason %q", i, raw)
			}
			exSeen[reason] = true
			exemptReasons = append(exemptReasons, reason)
		}

		hasMatcher := t.PathRegex != "" ||
			t.QueryRegex != "" ||
			t.UserAgentRegex != "" ||
			len(uaClasses) > 0 ||
			powVerified != "" ||
			len(asns) > 0 ||
			len(exemptReasons) > 0
		if !hasMatcher {
			return nil, fmt.Errorf("rate_limit tier %d: at least one matcher is required", i)
		}

		if t.GlobalRPS < 0 || t.PerIPRPS < 0 || t.GlobalBurst < 0 || t.PerIPBurst < 0 {
			return nil, fmt.Errorf("rate_limit tier %d: rates and bursts must be non-negative", i)
		}
		if t.Isolated && !t.Bypass && t.GlobalRPS <= 0 && t.PerIPRPS <= 0 {
			return nil, fmt.Errorf("rate_limit tier %d: isolated tier requires global_rps or per_ip_rps > 0", i)
		}
		tScope, err := validateRateLimitScope(t.Scope)
		if err != nil {
			return nil, fmt.Errorf("rate_limit tier %d: %w", i, err)
		}
		tKeyBy, err := validateRateLimitKeyBy(t.KeyBy)
		if err != nil {
			return nil, fmt.Errorf("rate_limit tier %d: %w", i, err)
		}
		tiers = append(tiers, &pb.RateLimitTier{
			Name:           strings.TrimSpace(t.Name),
			PathRegex:      t.PathRegex,
			QueryRegex:     t.QueryRegex,
			GlobalRps:      t.GlobalRPS,
			GlobalBurst:    t.GlobalBurst,
			PerIpRps:       t.PerIPRPS,
			PerIpBurst:     t.PerIPBurst,
			Scope:          tScope,
			KeyBy:          tKeyBy,
			UaClasses:      uaClasses,
			PowVerified:    powVerified,
			UserAgentRegex: t.UserAgentRegex,
			Asns:           asns,
			ExemptReasons:  exemptReasons,
			Isolated:       t.Isolated,
			Bypass:         t.Bypass,
		})
	}
	return tiers, nil
}

func buildShieldRateLimitProto(in *ShieldRateLimitDTO) (*pb.ShieldRateLimitConfig, error) {
	if in.GlobalRPS < 0 || in.PerIPRPS < 0 || in.GlobalBurst < 0 || in.PerIPBurst < 0 || in.RetryAfterSeconds < 0 {
		return nil, errors.New("rate_limit values must be non-negative")
	}
	if in.UnverifiedGlobalRPS < 0 || in.UnverifiedPerIPRPS < 0 || in.UnverifiedGlobalBurst < 0 || in.UnverifiedPerIPBurst < 0 {
		return nil, errors.New("rate_limit unverified values must be non-negative")
	}
	if in.StrictFactor < 0 || in.StrictFactor > 1 {
		return nil, errors.New("rate_limit strict_factor must be between 0 and 1")
	}
	scope, err := validateRateLimitScope(in.Scope)
	if err != nil {
		return nil, err
	}
	keyBy, err := validateRateLimitKeyBy(in.KeyBy)
	if err != nil {
		return nil, err
	}

	tiers, err := buildRateLimitTiersProto(in.Tiers)
	if err != nil {
		return nil, err
	}

	return &pb.ShieldRateLimitConfig{
		Enabled:               in.Enabled,
		GlobalRps:             in.GlobalRPS,
		GlobalBurst:           in.GlobalBurst,
		PerIpRps:              in.PerIPRPS,
		PerIpBurst:            in.PerIPBurst,
		Tiers:                 tiers,
		RetryAfterSeconds:     in.RetryAfterSeconds,
		Scope:                 scope,
		KeyBy:                 keyBy,
		StrictFactor:          in.StrictFactor,
		UnverifiedGlobalRps:   in.UnverifiedGlobalRPS,
		UnverifiedGlobalBurst: in.UnverifiedGlobalBurst,
		UnverifiedPerIpRps:    in.UnverifiedPerIPRPS,
		UnverifiedPerIpBurst:  in.UnverifiedPerIPBurst,
	}, nil
}

func buildShieldPoWProto(in *ShieldPoWDTO) (*pb.ShieldPoWConfig, error) {
	if in.Difficulty != 0 && (in.Difficulty < 8 || in.Difficulty > 32) {
		return nil, errors.New("pow difficulty must be 0 (default) or between 8 and 32")
	}
	if in.MaxDifficulty != 0 && (in.MaxDifficulty < 8 || in.MaxDifficulty > 32) {
		return nil, errors.New("pow max_difficulty must be 0 (default) or between 8 and 32")
	}
	if in.Difficulty > 0 && in.MaxDifficulty > 0 && in.MaxDifficulty < in.Difficulty {
		return nil, errors.New("pow max_difficulty must be >= difficulty")
	}
	if in.ClearanceTTLHours < 0 {
		return nil, errors.New("pow clearance_ttl_hours must be non-negative")
	}
	if in.ChallengeHTTPCode != 0 && (in.ChallengeHTTPCode < 200 || in.ChallengeHTTPCode > 599) {
		return nil, errors.New("pow challenge_http_code must be a valid HTTP status code (200-599)")
	}
	cookieBinding := strings.ToLower(strings.TrimSpace(in.CookieBinding))
	switch cookieBinding {
	case "", "none", "ip", "subnet", "asn":
	default:
		return nil, fmt.Errorf("invalid pow cookie_binding %q: must be none, ip, subnet, or asn", in.CookieBinding)
	}
	if in.HeadlessThreshold < 0 || in.HeadlessThreshold > 100 {
		return nil, errors.New("pow headless_threshold must be between 0 and 100")
	}
	headlessAction := strings.ToLower(strings.TrimSpace(in.HeadlessAction))
	switch headlessAction {
	case "", "log", "bump_pow", "strict_ratelimit", "drop":
	default:
		return nil, fmt.Errorf("invalid pow headless_action %q: must be log, bump_pow, strict_ratelimit, or drop", in.HeadlessAction)
	}
	if in.HeadlessPoWBonus < 0 || in.HeadlessPoWBonus > 16 {
		return nil, errors.New("pow headless_pow_bonus must be between 0 and 16")
	}

	return &pb.ShieldPoWConfig{
		Enabled:              in.Enabled,
		Difficulty:           in.Difficulty,
		MaxDifficulty:        in.MaxDifficulty,
		ClearanceTtlHours:    in.ClearanceTTLHours,
		ChallengeHttpCode:    in.ChallengeHTTPCode,
		ChallengeBeforeCache: in.ChallengeBeforeCache,
		BindIpPrefix:         in.BindIPPrefix,
		CookieBinding:        cookieBinding,
		HeadlessThreshold:    in.HeadlessThreshold,
		HeadlessAction:       headlessAction,
		HeadlessPowBonus:     in.HeadlessPoWBonus,
	}, nil
}

func (h *Handler) handleToggleShieldUnderAttack(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req ShieldUnderAttackRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.UnderAttackPoWBonus != nil && (*req.UnderAttackPoWBonus < 0 || *req.UnderAttackPoWBonus > 16) {
		writeError(w, http.StatusBadRequest, "under_attack_pow_bonus must be between 0 and 16")
		return
	}
	if req.UnderAttackRPSFactor != nil && (*req.UnderAttackRPSFactor < 0 || *req.UnderAttackRPSFactor > 1) {
		writeError(w, http.StatusBadRequest, "under_attack_rps_factor must be between 0 and 1")
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	if updated.Shield == nil {
		updated.Shield = &pb.ShieldConfig{
			Enabled: req.UnderAttack,
			Mode:    "enforce",
		}
	}
	updated.Shield.UnderAttack = req.UnderAttack
	if req.UnderAttack && !updated.Shield.Enabled {
		updated.Shield.Enabled = true
	}
	if req.UnderAttackPoWBonus != nil {
		updated.Shield.UnderAttackPowBonus = *req.UnderAttackPoWBonus
	}
	if req.UnderAttackRPSFactor != nil {
		updated.Shield.UnderAttackRpsFactor = *req.UnderAttackRPSFactor
	}

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, shieldConfigToResponse(updated.Shield))
}

func (h *Handler) handleGetShieldConfig(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	writeJSON(w, http.StatusOK, shieldConfigToResponse(d.Shield))
}

func (h *Handler) handleUpdateShieldConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req ShieldConfigUpdateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	shieldPB, err := shieldConfigFromRequest(h.store, &req, d.Shield)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	updated.Shield = shieldPB

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, shieldConfigToResponse(updated.Shield))
}

func (h *Handler) handleDeleteShieldConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	updated.Shield = nil

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func generateShieldGateKey(prefix string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func buildShieldPrivacyPassProto(in *ShieldPrivacyPassDTO) (*pb.ShieldPrivacyPassConfig, error) {
	if in.BatchSize < 0 || in.BatchSize > 20 {
		return nil, errors.New("privacy_pass batch_size must be between 0 and 20")
	}
	var urls []string
	for _, raw := range in.ExternalIssuerURLs {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
			return nil, fmt.Errorf("invalid external_issuer_url %q: must be https://", raw)
		}
		urls = append(urls, u)
	}
	return &pb.ShieldPrivacyPassConfig{
		Enabled:            in.Enabled,
		SelfIssuerEnabled:  in.SelfIssuerEnabled,
		BatchSize:          in.BatchSize,
		ExternalIssuerUrls: urls,
	}, nil
}

func buildShieldBehaviouralProto(in *ShieldBehaviouralDTO) (*pb.ShieldBehaviouralConfig, error) {
	if in.MinFormDwellMS < 0 || in.MinFormDwellMS > 60000 {
		return nil, errors.New("behavioural min_form_dwell_ms must be between 0 and 60000")
	}
	if in.EntropyThreshold < 0 || in.EntropyThreshold > 100 {
		return nil, errors.New("behavioural entropy_threshold must be between 0 and 100")
	}
	return &pb.ShieldBehaviouralConfig{
		Enabled:          in.Enabled,
		HoneypotEnabled:  in.HoneypotEnabled,
		TimingEnabled:    in.TimingEnabled,
		MinFormDwellMs:   in.MinFormDwellMS,
		EntropyThreshold: in.EntropyThreshold,
		TorSafeMode:      in.TorSafeMode,
	}, nil
}

func buildShieldFormGateProto(in *ShieldFormGateDTO, existing *pb.ShieldFormGateConfig) (*pb.ShieldFormGateConfig, error) {
	mode := strings.ToLower(strings.TrimSpace(in.DefaultMode))
	switch mode {
	case "", "invisible", "managed", "interactive":
	default:
		return nil, fmt.Errorf("invalid form_gate default_mode %q: must be invisible, managed, or interactive", in.DefaultMode)
	}
	if in.TokenTTLSeconds < 0 || in.TokenTTLSeconds > 3600 {
		return nil, errors.New("form_gate token_ttl_seconds must be between 0 and 3600")
	}
	if err := validatePathPrefixList("protected_post_paths", in.ProtectedPOSTPaths); err != nil {
		return nil, err
	}

	siteKey := strings.TrimSpace(in.SiteKey)
	if siteKey == "" && existing != nil {
		siteKey = existing.GetSiteKey()
	}
	secretKey := strings.TrimSpace(in.SecretKey)
	if secretKey == "" && existing != nil {
		secretKey = existing.GetSecretKey()
	}
	if in.Enabled {
		if siteKey == "" {
			siteKey = generateShieldGateKey("fg_site_", 12)
		}
		if secretKey == "" {
			secretKey = generateShieldGateKey("fg_sec_", 24)
		}
	}

	return &pb.ShieldFormGateConfig{
		Enabled:            in.Enabled,
		DefaultMode:        mode,
		SiteKey:            siteKey,
		SecretKey:          secretKey,
		ProtectedPostPaths: trimStrings(in.ProtectedPOSTPaths),
		TokenTtlSeconds:    in.TokenTTLSeconds,
	}, nil
}

func (h *Handler) handleRotateShieldGateSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}
	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	if updated.Shield == nil {
		updated.Shield = &pb.ShieldConfig{Mode: "enforce"}
	}
	if updated.Shield.FormGate == nil {
		updated.Shield.FormGate = &pb.ShieldFormGateConfig{}
	}
	if updated.Shield.FormGate.SiteKey == "" {
		updated.Shield.FormGate.SiteKey = generateShieldGateKey("fg_site_", 12)
	}
	newSecret := generateShieldGateKey("fg_sec_", 24)
	updated.Shield.FormGate.SecretKey = newSecret

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"site_key":   updated.Shield.FormGate.SiteKey,
		"secret_key": newSecret,
	})
}

type ShieldPPKeySummaryDTO struct {
	KeyID         string `json:"key_id"`
	TokenKeyIDB64 string `json:"token_key_id_b64,omitempty"`
	TokenKeyB64   string `json:"token_key_b64,omitempty"`
	CreatedAtUnix int64  `json:"created_at_unix,omitempty"`
	RetireAtUnix  int64  `json:"retire_at_unix,omitempty"`
	Primary       bool   `json:"primary"`
}

type ShieldPrivacyPassIssuerSummaryDTO struct {
	Configured    bool                    `json:"configured"`
	KeyID         string                  `json:"key_id,omitempty"`
	TokenKeyIDB64 string                  `json:"token_key_id_b64,omitempty"`
	TokenKeyB64   string                  `json:"token_key_b64,omitempty"`
	CreatedAtUnix int64                   `json:"created_at_unix,omitempty"`
	RetireAtUnix  int64                   `json:"retire_at_unix,omitempty"`
	Primary       bool                    `json:"primary,omitempty"`
	RetiringKeys  []ShieldPPKeySummaryDTO `json:"retiring_keys,omitempty"`
}

func shieldPPIssuerToDTO(iss *pb.ShieldPrivacyPassIssuer) ShieldPrivacyPassIssuerSummaryDTO {
	if iss == nil || iss.KeyId == "" {
		return ShieldPrivacyPassIssuerSummaryDTO{Configured: false}
	}
	dto := ShieldPrivacyPassIssuerSummaryDTO{
		Configured:    true,
		KeyID:         iss.KeyId,
		TokenKeyIDB64: base64.RawURLEncoding.EncodeToString(iss.TokenKeyId),
		TokenKeyB64:   base64.RawURLEncoding.EncodeToString(iss.RsaPublicKeyDer),
		CreatedAtUnix: iss.CreatedAtUnix,
		RetireAtUnix:  iss.RetireAtUnix,
		Primary:       iss.Primary,
	}
	for _, rk := range iss.RetiringKeys {
		if rk == nil {
			continue
		}
		dto.RetiringKeys = append(dto.RetiringKeys, ShieldPPKeySummaryDTO{
			KeyID:         rk.KeyId,
			TokenKeyIDB64: base64.RawURLEncoding.EncodeToString(rk.TokenKeyId),
			TokenKeyB64:   base64.RawURLEncoding.EncodeToString(rk.RsaPublicKeyDer),
			CreatedAtUnix: rk.CreatedAtUnix,
			RetireAtUnix:  rk.RetireAtUnix,
			Primary:       rk.Primary,
		})
	}
	return dto
}

func (h *Handler) handleGetShieldPrivacyPassIssuer(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, shieldPPIssuerToDTO(h.store.GetShieldPPIssuer()))
}

func (h *Handler) handleRotateShieldPrivacyPassIssuer(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	var req struct {
		GraceHours int `json:"grace_hours,omitempty"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	_ = json.NewDecoder(r.Body).Decode(&req)

	graceHours := req.GraceHours
	if graceHours <= 0 {
		graceHours = 48
	}
	if graceHours > 24*30 {
		writeError(w, http.StatusBadRequest, "grace_hours cannot exceed 720")
		return
	}

	now := time.Now().UTC()
	kp, err := shield.GeneratePrivacyPassKeyPair(now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("generate privacy pass key: %v", err))
		return
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(kp.PrivateKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("marshal privacy pass key: %v", err))
		return
	}
	keyID := "pp_" + base64.RawURLEncoding.EncodeToString(kp.TokenKeyID[:12])

	retireAt := now.Add(time.Duration(graceHours) * time.Hour).Unix()
	var retiring []*pb.ShieldPPKey
	if existing := h.store.GetShieldPPIssuer(); existing != nil && existing.KeyId != "" {
		retiring = append(retiring, &pb.ShieldPPKey{
			KeyId:            existing.KeyId,
			RsaPrivateKeyDer: existing.RsaPrivateKeyDer,
			RsaPublicKeyDer:  existing.RsaPublicKeyDer,
			TokenKeyId:       existing.TokenKeyId,
			CreatedAtUnix:    existing.CreatedAtUnix,
			RetireAtUnix:     retireAt,
			Primary:          false,
		})
		for _, old := range existing.RetiringKeys {
			if old != nil && (old.RetireAtUnix == 0 || old.RetireAtUnix > now.Unix()) {
				retiring = append(retiring, old)
			}
		}
	}

	nextIssuer := &pb.ShieldPrivacyPassIssuer{
		KeyId:            keyID,
		RsaPrivateKeyDer: privDER,
		RsaPublicKeyDer:  kp.TokenKeyDER,
		TokenKeyId:       kp.TokenKeyID[:],
		CreatedAtUnix:    now.Unix(),
		Primary:          true,
		RetiringKeys:     retiring,
	}
	if err := h.propose(pb.EntryType_SHIELD_PP_ISSUER_UPSERT, nextIssuer); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, shieldPPIssuerToDTO(nextIssuer))
}

func (h *Handler) handleUploadShieldAsset(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	name := r.PathValue("name")
	if domain == "" || name == "" {
		writeError(w, http.StatusBadRequest, "domain and asset name required")
		return
	}
	if err := validateShieldAssetName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	reqMediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var (
		ct   string
		data []byte
	)

	if reqMediaType == "application/json" {
		// Allow base64 overhead (~4/3 * 512 KiB) + small JSON envelope.
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		var payload ShieldAssetPayload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		validCT, err := validateShieldAssetContentType(payload.ContentType)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		decoded, err := base64.StdEncoding.DecodeString(payload.Data)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid base64 data")
			return
		}
		if len(decoded) == 0 {
			writeError(w, http.StatusBadRequest, "asset data must not be empty")
			return
		}
		if len(decoded) > MaxShieldAssetBytes {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("asset exceeds max size of %d bytes", MaxShieldAssetBytes))
			return
		}
		ct = validCT
		data = decoded
	} else {
		validCT, err := validateShieldAssetContentType(r.Header.Get("Content-Type"))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxShieldAssetBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("asset exceeds max size of %d bytes", MaxShieldAssetBytes))
				return
			}
			writeError(w, http.StatusBadRequest, "failed to read asset body")
			return
		}
		if len(raw) == 0 {
			writeError(w, http.StatusBadRequest, "asset data must not be empty")
			return
		}
		ct = validCT
		data = raw
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	if updated.Shield == nil {
		updated.Shield = &pb.ShieldConfig{Mode: "enforce"}
	}
	if updated.Shield.Theme == nil {
		updated.Shield.Theme = &pb.ShieldThemeConfig{}
	}
	if updated.Shield.Theme.Assets == nil {
		updated.Shield.Theme.Assets = make(map[string]*pb.ShieldAsset)
	}
	if _, exists := updated.Shield.Theme.Assets[name]; !exists && len(updated.Shield.Theme.Assets) >= maxShieldAssetsPerDomain {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("maximum of %d theme assets per domain reached", maxShieldAssetsPerDomain))
		return
	}

	updated.Shield.Theme.Assets[name] = &pb.ShieldAsset{
		ContentType: ct,
		Data:        data,
	}

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"name":         name,
		"content_type": ct,
		"size":         len(data),
		"url":          shield.EndpointAssetsPrefix + name,
	})
}

func (h *Handler) handleDeleteShieldAsset(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	name := r.PathValue("name")
	if domain == "" || name == "" {
		writeError(w, http.StatusBadRequest, "domain and asset name required")
		return
	}
	if err := validateShieldAssetName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	if d.GetShield().GetTheme().GetAssets() == nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	if _, exists := d.Shield.Theme.Assets[name]; !exists {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}

	updated := proto.Clone(d).(*pb.DomainConfig)
	delete(updated.Shield.Theme.Assets, name)

	if err := h.propose(pb.EntryType_CONFIG_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "name": name})
}

func (h *Handler) handleGetShieldAsset(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	name := r.PathValue("name")
	if domain == "" || name == "" {
		writeError(w, http.StatusBadRequest, "domain and asset name required")
		return
	}
	if err := validateShieldAssetName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	asset, exists := d.GetShield().GetTheme().GetAssets()[name]
	if !exists || asset == nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}

	ct := asset.GetContentType()
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(asset.GetData())
}

type ShieldPreviewRequest struct {
	Kind  string                `json:"kind"` // "challenge" | "429"
	Theme *ShieldThemeUpdateDTO `json:"theme,omitempty"`
}

func (h *Handler) handlePreviewShield(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}
	d, ok := h.store.GetDomain(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req ShieldPreviewRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = "challenge"
	}
	if kind != "challenge" && kind != "429" {
		writeError(w, http.StatusBadRequest, "kind must be 'challenge' or '429'")
		return
	}

	var pbTheme *pb.ShieldThemeConfig
	if req.Theme != nil {
		var err error
		pbTheme, err = buildShieldThemeProto(req.Theme, d.GetShield().GetTheme().GetAssets())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		pbTheme = d.GetShield().GetTheme()
	}

	themeCfg := shieldThemeToRuntime(pbTheme)
	rec := httptest.NewRecorder()
	previewClientCfg := shield.ClientShieldConfig{
		VerifyEndpoint:          shield.EndpointVerifySession,
		MakeChallengeEndpoint:   shield.EndpointMakeChallenge,
		VerifyChallengeEndpoint: shield.EndpointVerifyChallenge,
		LoginURL:                pbTheme.GetLoginUrl(),
	}
	var renderErr error
	if kind == "429" {
		renderErr = previewThemeManager.RenderRateLimit(rec, themeCfg, "preview-trace-0001", "/", 15, previewClientCfg)
	} else {
		renderErr = previewThemeManager.RenderChallenge(rec, http.StatusTeapot, themeCfg, "preview-trace-0001", "/", previewClientCfg)
	}
	if renderErr != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("render preview: %v", renderErr))
		return
	}

	// Rewrite domain-scoped asset paths so uploaded assets load inside the Admin UI preview iframe.
	assetPrefix := "/api/v1/domains/" + url.PathEscape(domain) + "/shield/assets/"
	html := strings.ReplaceAll(rec.Body.String(), shield.EndpointAssetsPrefix, assetPrefix)
	writeJSON(w, http.StatusOK, map[string]string{"html": html})
}

func shieldThemeToRuntime(t *pb.ShieldThemeConfig) *shield.ThemeConfig {
	if t == nil {
		return nil
	}
	out := &shield.ThemeConfig{
		Title:               t.GetTitle(),
		Subtitle:            t.GetSubtitle(),
		ChallengeMessage:    t.GetChallengeMessage(),
		RateLimitTitle:      t.GetRateLimitTitle(),
		RateLimitMessage:    t.GetRateLimitMessage(),
		ContactURL:          t.GetContactUrl(),
		LoginURL:            t.GetLoginUrl(),
		LoginLabel:          t.GetLoginLabel(),
		LogoURL:             t.GetLogoUrl(),
		DoneLogoURL:         t.GetDoneLogoUrl(),
		CustomCSS:           t.GetCustomCss(),
		CustomChallengeHTML: t.GetCustomChallengeHtml(),
		Custom429HTML:       t.GetCustom_429Html(),
		Assets:              make(map[string]shield.AssetData, len(t.GetAssets())),
	}
	for name, a := range t.GetAssets() {
		if a == nil {
			continue
		}
		out.Assets[name] = shield.AssetData{
			ContentType: a.GetContentType(),
			Data:        a.GetData(),
		}
	}
	return out
}

type NodeDrainRequest struct {
	Draining bool `json:"draining"`
}

func (h *Handler) handleNodeDrain(w http.ResponseWriter, r *http.Request) {
	if h.drainFunc == nil {
		writeError(w, http.StatusNotImplemented, "node drain is not configured")
		return
	}

	var req NodeDrainRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	h.drainFunc(req.Draining)
	writeJSON(w, http.StatusOK, map[string]any{"draining": req.Draining})
}

func validateShieldAssetName(name string) error {
	if !shieldAssetNameRe.MatchString(name) || strings.Contains(name, "..") {
		return errors.New("invalid asset name: must be 1-128 chars of [A-Za-z0-9._-] without leading dot or '..'")
	}
	return nil
}

func validateShieldAssetContentType(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("content_type is required")
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return "", fmt.Errorf("invalid content_type %q", raw)
	}
	mediaType = strings.ToLower(mediaType)
	if !allowedShieldAssetContentTypes[mediaType] {
		return "", fmt.Errorf("disallowed asset content_type %q (allowed: image/*, text/css, font/*)", mediaType)
	}
	return mediaType, nil
}

func validateSafeThemeURL(field, raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	for _, ch := range s {
		if ch < 0x20 || ch == 0x7f {
			return fmt.Errorf("%s contains invalid control characters", field)
		}
	}
	if strings.HasPrefix(s, "/") {
		if strings.HasPrefix(s, "//") || strings.HasPrefix(s, `/\`) {
			return fmt.Errorf("%s must not be a protocol-relative URL", field)
		}
		return nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("%s is not a valid URL", field)
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "http", "mailto":
		return nil
	default:
		return fmt.Errorf("%s uses disallowed URI scheme %q (allowed: https, http, mailto, or relative /path)", field, u.Scheme)
	}
}

func validatePathPrefixList(field string, paths []string) error {
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("%s entries must start with /", field)
		}
		if strings.Contains(p, "..") || strings.ContainsRune(p, 0) {
			return fmt.Errorf("%s entries must not contain .. or null bytes", field)
		}
	}
	return nil
}

func trimStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func cloneAssetsMap(src map[string]*pb.ShieldAsset) map[string]*pb.ShieldAsset {
	dst := make(map[string]*pb.ShieldAsset, len(src))
	for k, v := range src {
		if v == nil {
			continue
		}
		cp := make([]byte, len(v.Data))
		copy(cp, v.Data)
		dst[k] = &pb.ShieldAsset{
			ContentType: v.ContentType,
			Data:        cp,
		}
	}
	return dst
}
