package shield

import (
	"context"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Well-known built-in edge endpoints served natively by Shield (zero sidecar).
const (
	EndpointVerifySession   = "/.edge/verify-session"
	EndpointMakeChallenge   = "/.edge/challenge"
	EndpointVerifyChallenge = "/.edge/verify-challenge"
	EndpointAssetsPrefix    = "/.edge/assets/"
	EndpointGateJS          = "/.edge/gate.js"
	EndpointPassiveJS       = "/.edge/passive.js"
	EndpointSPABridgeJS     = "/.edge/spa-bridge.js"
	EndpointClearanceStatus = "/.edge/clearance-status"
	EndpointGateChallenge   = "/.edge/gate-challenge"
	EndpointGateVerify      = "/.edge/gate-verify"
	EndpointSiteVerify      = "/.edge/siteverify"
	EndpointPPIssue         = "/.edge/pp-issue"
	EndpointPPDirectory     = "/.well-known/private-token-issuer-directory"
)

// Shield challenge delivery modes.
const (
	ChallengeModeInterstitial = "interstitial"
	ChallengeModePassive      = "passive"
	ChallengeModeOff          = "off"
)

// Form-Gate widget modes.
const (
	FormGateInvisible   = "invisible"
	FormGateManaged     = "managed"
	FormGateInteractive = "interactive"
)

// Shield operation modes.
const (
	ModeEnforce = "enforce"
	ModeMonitor = "monitor"
)

// Tor exit traffic handling policies.
const (
	TorPolicyAllow     = "allow"
	TorPolicyChallenge = "challenge"
	TorPolicyRateLimit = "rate_limit"
	TorPolicyBlock     = "block"

	// HeaderFlaronTor carries the authoritative Tor provenance stamped by
	// internal/tor ("exit" or "onion").
	HeaderFlaronTor = "X-Flaron-Tor"
)

// Credential placement modes for generic origin auth verification rules.
const (
	PlacementBearerHeader   = "bearer_header"
	PlacementJSONBody       = "json_body"
	PlacementForwardCookies = "forward_cookies"
	PlacementHeader         = "header"
	PlacementCookie         = "cookie"
)

// Default cookie names.
const (
	DefaultAuthCookieName      = "__Host-flaron-auth"
	DefaultClearanceCookieName = "__Host-flaron-clearance"
)

// authContextKeyType is the unexported context key type for AuthState.
type authContextKeyType struct{}

// AuthContextKey is the context key used to attach AuthState to requests.
var AuthContextKey = authContextKeyType{}

// AuthState records the outcome of Shield's verified authentication check
// for the current HTTP request. Downstream stages (rate limiter, edge cache,
// PoW challenge) consult this value via AuthStateFromContext / IsAuthenticated.
type AuthState struct {
	Authenticated bool
	Source        string // "cookie", "origin_cookie", "bearer", "header", "query", "verify_session"
	RuleName      string // name of the AuthVerifierRule that validated the session
	SubjectHash   string // truncated SHA-256 of the verified credential (never raw secret)
}

// WithAuthState returns a child context carrying the given AuthState.
func WithAuthState(ctx context.Context, state AuthState) context.Context {
	return context.WithValue(ctx, AuthContextKey, state)
}

// AuthStateFromContext retrieves the Shield AuthState from ctx, if present.
func AuthStateFromContext(ctx context.Context) (AuthState, bool) {
	if ctx == nil {
		return AuthState{}, false
	}
	s, ok := ctx.Value(AuthContextKey).(AuthState)
	return s, ok
}

// IsAuthenticated reports whether ctx carries a verified authenticated AuthState.
func IsAuthenticated(ctx context.Context) bool {
	s, ok := AuthStateFromContext(ctx)
	return ok && s.Authenticated
}

// AssetData holds an operator-uploaded static asset scoped strictly to one domain.
type AssetData struct {
	ContentType string
	Data        []byte
}

// ThemeConfig holds per-domain customizable presentation settings for challenge and 429 pages.
// All fields are optional; empty values fall back to neutral Flaron defaults.
type ThemeConfig struct {
	Title               string
	Subtitle            string
	ChallengeMessage    string
	RateLimitTitle      string
	RateLimitMessage    string
	ContactURL          string
	LoginURL            string
	LoginLabel          string
	LogoURL             string
	DoneLogoURL         string
	CustomCSS           string
	CustomChallengeHTML string
	Custom429HTML       string
	Assets              map[string]AssetData
}

// LocalStorageExtractor describes a declarative client-side localStorage token extractor
// serialized into window.__FLARON_SHIELD_CONFIG__ for load.mjs and 429.html.
type LocalStorageExtractor struct {
	RuleName  string `json:"ruleName,omitempty"`
	Key       string `json:"key"`
	JSONPath  string `json:"jsonPath"`
	MinLength int    `json:"minLength,omitempty"`
}

// ClientShieldConfig is serialized as window.__FLARON_SHIELD_CONFIG__ into
// challenge and 429 pages so browser JS stays 100% generic and config-driven.
type ClientShieldConfig struct {
	VerifyEndpoint          string                  `json:"verifyEndpoint"`
	MakeChallengeEndpoint   string                  `json:"makeChallengeEndpoint,omitempty"`
	VerifyChallengeEndpoint string                  `json:"verifyChallengeEndpoint,omitempty"`
	LoginURL                string                  `json:"loginUrl,omitempty"`
	LocalStorageExtractors  []LocalStorageExtractor `json:"localStorageExtractors,omitempty"`
}

// AuthVerifierRule defines a single declarative credential extraction and origin
// verification rule. Rules contain zero hardcoded application logic.
type AuthVerifierRule struct {
	Name string

	// Client-side SPA localStorage extraction
	LocalStorageKey      string
	LocalStorageJSONPath string

	// Incoming HTTP request credential extraction
	CookieNames  []string
	HeaderBearer bool
	HeaderName   string
	QueryParam   string

	// Origin verification HTTP request specification
	VerifyMethod        string // "GET" | "POST" | "HEAD" (default "GET")
	VerifyPath          string
	VerifyHost          string // optional Host header override
	CredentialPlacement string // "bearer_header" | "json_body" | "forward_cookies" | "header" | "cookie"
	JSONBodyField       string
	VerifyHeaderName    string
	VerifyCookieName    string
	ValidStatusCodes    []int
	ValidJSONField      string // optional dot-path in JSON response that must be non-null/non-empty
	RequireJWTFormat    bool
	MinTokenLength      int
}

// AuthConfig configures verified logged-in bypass for a domain.
type AuthConfig struct {
	Enabled          bool
	CookieName       string
	SessionTTL       time.Duration
	CacheTTL         time.Duration
	NegativeCacheTTL time.Duration
	InjectSPABridge  bool
	Rules            []AuthVerifierRule
}

// LocalStorageExtractors builds the client-side extractor list from configured auth rules.
func (a *AuthConfig) LocalStorageExtractors() []LocalStorageExtractor {
	if a == nil || !a.Enabled {
		return nil
	}
	var out []LocalStorageExtractor
	for _, r := range a.Rules {
		if r.LocalStorageKey == "" {
			continue
		}
		minLen := r.MinTokenLength
		if minLen <= 0 {
			minLen = 16
		}
		out = append(out, LocalStorageExtractor{
			RuleName:  r.Name,
			Key:       r.LocalStorageKey,
			JSONPath:  r.LocalStorageJSONPath,
			MinLength: minLen,
		})
	}
	return out
}

// RateLimitConfig configures global, tiered, and per-entity unauthenticated rate limiting.
type RateLimitConfig struct {
	Enabled               bool
	GlobalRPS             float64
	GlobalBurst           int
	PerIPRPS              float64
	PerIPBurst            int
	UnverifiedGlobalRPS   float64
	UnverifiedGlobalBurst int
	UnverifiedPerIPRPS    float64
	UnverifiedPerIPBurst  int
	Tiers                 []RateLimitTierConfig
	RetryAfter            time.Duration
	Scope                 string  // "node" (default) | "cluster"
	KeyBy                 string  // "ip" (default) | "subnet" | "asn" | "ja4" | "global"
	StrictFactor          float64 // multiplier applied to flagged headless clients (default 0.25)
}

// RateLimitTierConfig defines a tighter, isolated, or bypassed rate-limit bucket
// matching combinations of path, query, UA, PoW verification, ASN, and exemption signals.
type RateLimitTierConfig struct {
	Name           string
	PathRegex      string
	QueryRegex     string
	UAClasses      []string
	PoWVerified    string // "" | "verified" | "unverified"
	UserAgentRegex string
	ASNs           []string
	ExemptReasons  []string
	Isolated       bool
	Bypass         bool
	GlobalRPS      float64
	GlobalBurst    int
	PerIPRPS       float64
	PerIPBurst     int
	Scope          string // optional override: "node" | "cluster"
	KeyBy          string // optional override: "ip" | "subnet" | "asn" | "ja4" | "global"
}

// DomainPoWConfig configures the JavaScript Proof-of-Work challenge for a domain.
type DomainPoWConfig struct {
	Enabled              bool
	Difficulty           uint8
	MaxDifficulty        uint8
	ClearanceTTL         time.Duration
	ChallengeHTTPCode    int
	ChallengeBeforeCache bool
	BindIPPrefix         bool
	CookieBinding        string // "none" | "ip" | "subnet" | "asn" (empty honors BindIPPrefix)
	HeadlessThreshold    int    // 0-100 score threshold (default 60)
	HeadlessAction       string // "log" | "bump_pow" | "strict_ratelimit" | "drop"
	HeadlessPoWBonus     uint8  // difficulty bump on bump_pow (default 4)
}

// PrivacyPassConfig configures RFC 9576 / RFC 9578 / RFC 9474 Blind RSA (Type 0x0002)
// Privacy Pass token issuance and origin redemption.
type PrivacyPassConfig struct {
	Enabled              bool
	SelfIssuer           bool
	BatchSize            int
	AllowExternalIssuers bool
	TrustedIssuerURLs    []string // optional external HTTPS issuer directory URLs
	IssuerName           string   // optional override; defaults to domain host
	TokenTTL             time.Duration
}

// BehaviouralConfig configures ephemeral, privacy-preserving behavioural and form checks.
type BehaviouralConfig struct {
	Enabled              bool
	TimingEnabled        bool
	MinFormDwellMs       int64 // default 1200ms when timing enabled
	HoneypotEnabled      bool
	RequireInteraction   bool // when true, penalizes absent interaction unless keyboard/autofill/Tor-RFP
	TorSafeMode          bool
	BumpThreshold        int // default 45
	InteractiveThreshold int // default 65
	BlockThreshold       int // default 85
}

// FormGateConfig configures edge POST form gating and the embeddable /.edge/gate.js widget.
type FormGateConfig struct {
	Enabled            bool
	Mode               string // "invisible" | "managed" (default) | "interactive"
	SiteKey            string
	SiteSecret         string // used by /.edge/siteverify
	ProtectedPOSTPaths []string
	TokenTTL           time.Duration // default 5m
	Difficulty         uint8         // optional override; defaults to domain PoW difficulty (or 16 if 0)
}

// DomainShieldConfig is the runtime configuration for a single domain's Shield
// protection, converted from pb.ShieldConfig and stored lock-free via atomic.Pointer.
type DomainShieldConfig struct {
	Domain                    string
	Enabled                   bool
	Mode                      string // "enforce" (default) | "monitor"
	ChallengeMode             string // "" | "interstitial" (default) | "passive" | "off"
	UnderAttack               bool
	UnderAttackPoWBonus       uint8   // extra PoW bits in under_attack mode (default 4)
	UnderAttackRPSFactor      float64 // RPS multiplier in under_attack mode (default 0.25)
	Theme                     *ThemeConfig
	DropAIScrapers            bool
	ExtraDropUserAgents       []string
	AllowCIDRs                []string
	AllowPathPrefixes         []string
	AllowPathRegexes          []string
	AllowUserAgents           []string
	ExemptAPIFromPoW          bool
	ExemptStaticAssets        bool
	ExemptWellKnown           bool
	ExemptMachineMetadata     bool
	ExemptNonGetFromPoW       bool
	ExemptAcceptHeaders       []string
	ExemptAcceptFromRateLimit bool
	ProfileIDs                []string
	Auth                      AuthConfig
	RateLimit                 RateLimitConfig
	PoW                       DomainPoWConfig
	PrivacyPass               PrivacyPassConfig
	Behavioural               BehaviouralConfig
	FormGate                  FormGateConfig
	TorExitPolicy             string // "" | "allow" | "challenge" | "rate_limit" | "block"
	TorRFPTolerance           bool
	TorPoWDifficulty          uint8 // 0 = inherit domain PoW difficulty
	TorRateLimitRPM           int   // 0 = inherit domain rate limit

	compiledAllowCIDRs       []netip.Prefix
	compiledAllowPathRegexes []*regexp.Regexp
}

// RequestMeta supplies optional geo/ASN/JA4 request signals to Shield.
type RequestMeta struct {
	Country string
	ASN     string
	ASNOrg  string
	JA4     string
}

// RequestMetaProvider extracts RequestMeta for an incoming request.
type RequestMetaProvider func(*http.Request) RequestMeta

// EffectiveMode returns "monitor" if configured as monitor, otherwise "enforce".
func (c *DomainShieldConfig) EffectiveMode() string {
	if c != nil && c.Mode == ModeMonitor {
		return ModeMonitor
	}
	return ModeEnforce
}

// EffectiveChallengeMode returns the normalized challenge delivery mode:
// "passive", "off", or "interstitial" (default).
func (c *DomainShieldConfig) EffectiveChallengeMode() string {
	if c == nil {
		return ChallengeModeInterstitial
	}
	switch strings.ToLower(strings.TrimSpace(c.ChallengeMode)) {
	case ChallengeModePassive:
		return ChallengeModePassive
	case ChallengeModeOff:
		return ChallengeModeOff
	default:
		return ChallengeModeInterstitial
	}
}

// ClientConfig builds the browser-side ClientShieldConfig for this domain.
func (c *DomainShieldConfig) ClientConfig() ClientShieldConfig {
	cfg := ClientShieldConfig{
		VerifyEndpoint:          EndpointVerifySession,
		MakeChallengeEndpoint:   EndpointMakeChallenge,
		VerifyChallengeEndpoint: EndpointVerifyChallenge,
	}
	if c == nil {
		return cfg
	}
	if c.Theme != nil {
		cfg.LoginURL = c.Theme.LoginURL
	}
	cfg.LocalStorageExtractors = c.Auth.LocalStorageExtractors()
	return cfg
}

// ChallengeEngine issues and verifies stateless HMAC-signed SHA-256 PoW challenges.
type ChallengeEngine interface {
	MakeChallenge(domain, clientIP, uaFamily string, difficulty uint8) (ChallengePayload, error)
	VerifySolution(domain, clientIP, uaFamily, token, challengeToken string) (bool, error)
	AdaptiveDifficulty(domain string, base, max uint8, highLoadPerMin int) uint8
}

// ThemeProvider renders per-domain themed HTML pages and serves per-domain scoped static assets.
// Implementations MUST enforce strict domain scoping: uploaded assets in theme.Assets are served
// only for the domain owning that ThemeConfig; unknown assets return 404.
type ThemeProvider interface {
	RenderChallenge(w http.ResponseWriter, statusCode int, theme *ThemeConfig, traceID, retryURL string, clientCfg ClientShieldConfig) error
	RenderRateLimit(w http.ResponseWriter, theme *ThemeConfig, traceID, retryURL string, retryAfterSeconds int, clientCfg ClientShieldConfig) error
	ServeAsset(w http.ResponseWriter, r *http.Request, theme *ThemeConfig, assetName string)
}

// Compile-time interface conformance checks against PoWEngine and ThemeManager.
var (
	_ ChallengeEngine = (*PoWEngine)(nil)
	_ ThemeProvider   = (*ThemeManager)(nil)
)
