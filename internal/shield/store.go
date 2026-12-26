package shield

import (
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	defaultSessionTTL        = 24 * time.Hour
	defaultAuthCacheTTL      = 10 * time.Minute
	defaultNegAuthCacheTTL   = 30 * time.Second
	defaultRetryAfter        = 30 * time.Second
	defaultPoWDifficulty     = uint8(20)
	defaultClearanceTTLHours = 168
	defaultChallengeHTTPCode = 418
	defaultMinTokenLength    = 16
)

// StoreChangeFunc is invoked whenever a domain's Shield configuration is updated
// or removed (cfg == nil on delete).
type StoreChangeFunc func(domain string, cfg *DomainShieldConfig)

// Store holds per-domain Shield configs using atomic.Pointer for zero-lock reads
// on the hot path. Writes happen via Sync/SyncConfig/Delete (e.g. from Raft FSM).
type Store struct {
	configs  atomic.Pointer[map[string]*DomainShieldConfig]
	cbMu     sync.RWMutex
	onChange []StoreChangeFunc
}

// NewStore creates an empty lock-free Shield configuration store.
func NewStore() *Store {
	s := &Store{}
	empty := make(map[string]*DomainShieldConfig)
	s.configs.Store(&empty)
	return s
}

// OnChange registers a callback invoked after any domain config update or deletion.
func (s *Store) OnChange(fn StoreChangeFunc) {
	if fn == nil {
		return
	}
	s.cbMu.Lock()
	s.onChange = append(s.onChange, fn)
	s.cbMu.Unlock()
}

// Get returns the DomainShieldConfig for host, checking exact match first and
// falling back to a single-label wildcard (*.parent). Zero-lock read.
func (s *Store) Get(host string) (*DomainShieldConfig, bool) {
	key := strings.ToLower(strings.TrimSpace(host))
	if key == "" {
		return nil, false
	}
	m := *s.configs.Load()
	if cfg, ok := m[key]; ok {
		return cfg, true
	}
	if idx := strings.IndexByte(key, '.'); idx > 0 && idx+1 < len(key) {
		wildcard := "*." + key[idx+1:]
		if cfg, ok := m[wildcard]; ok {
			return cfg, true
		}
	}
	return nil, false
}

// Sync converts a protobuf ShieldConfig and updates or removes the domain entry.
// Passing nil removes the domain entry.
func (s *Store) Sync(domain string, sc *pb.ShieldConfig) {
	s.SyncWithProfiles(domain, sc, nil)
}

// SyncWithProfiles converts a protobuf ShieldConfig merged with referenced
// ShieldProfiles and updates or removes the domain entry.
// Passing nil removes the domain entry.
func (s *Store) SyncWithProfiles(domain string, sc *pb.ShieldConfig, profiles map[string]*pb.ShieldProfile) {
	if sc == nil {
		s.Delete(domain)
		return
	}
	s.SyncConfig(ConfigFromProtoWithProfiles(domain, sc, profiles))
}

// SyncConfig stores a runtime DomainShieldConfig for its domain (or deletes if nil).
func (s *Store) SyncConfig(cfg *DomainShieldConfig) {
	if cfg == nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(cfg.Domain))
	if key == "" {
		return
	}
	cp := *cfg
	cp.Domain = key
	compileDomainShieldConfig(&cp)

	for {
		old := s.configs.Load()
		next := make(map[string]*DomainShieldConfig, len(*old)+1)
		for k, v := range *old {
			next[k] = v
		}
		next[key] = &cp
		if s.configs.CompareAndSwap(old, &next) {
			s.notify(key, &cp)
			return
		}
	}
}

// Delete removes a domain's Shield configuration.
func (s *Store) Delete(domain string) {
	key := strings.ToLower(strings.TrimSpace(domain))
	if key == "" {
		return
	}
	for {
		old := s.configs.Load()
		if _, exists := (*old)[key]; !exists {
			return
		}
		next := make(map[string]*DomainShieldConfig, len(*old))
		for k, v := range *old {
			if k != key {
				next[k] = v
			}
		}
		if s.configs.CompareAndSwap(old, &next) {
			s.notify(key, nil)
			return
		}
	}
}

func (s *Store) notify(domain string, cfg *DomainShieldConfig) {
	s.cbMu.RLock()
	cbs := append([]StoreChangeFunc(nil), s.onChange...)
	s.cbMu.RUnlock()
	for _, fn := range cbs {
		fn(domain, cfg)
	}
}

func compileDomainShieldConfig(cfg *DomainShieldConfig) {
	if cfg == nil {
		return
	}
	if len(cfg.AllowCIDRs) == 0 {
		cfg.compiledAllowCIDRs = nil
	} else {
		prefixes := make([]netip.Prefix, 0, len(cfg.AllowCIDRs))
		for _, raw := range cfg.AllowCIDRs {
			entry := strings.TrimSpace(raw)
			if entry == "" {
				continue
			}
			if p, err := netip.ParsePrefix(entry); err == nil {
				if p.Addr().Is4In6() && p.Bits() >= 96 {
					p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
				}
				prefixes = append(prefixes, p.Masked())
				continue
			}
			if addr, err := netip.ParseAddr(entry); err == nil {
				addr = addr.Unmap()
				prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			}
		}
		cfg.compiledAllowCIDRs = prefixes
	}

	if len(cfg.AllowPathRegexes) == 0 {
		cfg.compiledAllowPathRegexes = nil
	} else {
		regexes := make([]*regexp.Regexp, 0, len(cfg.AllowPathRegexes))
		for _, raw := range cfg.AllowPathRegexes {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			re, err := regexp.Compile(raw)
			if err != nil {
				continue
			}
			regexes = append(regexes, re)
		}
		cfg.compiledAllowPathRegexes = regexes
	}
}

func unionStrings(lists ...[]string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, list := range lists {
		for _, raw := range list {
			item := strings.TrimSpace(raw)
			if item == "" {
				continue
			}
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func unionRegexStrings(lists ...[]string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, list := range lists {
		for _, raw := range list {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			if _, ok := seen[raw]; ok {
				continue
			}
			seen[raw] = struct{}{}
			out = append(out, raw)
		}
	}
	return out
}

func rateLimitTierFromProto(t *pb.RateLimitTier) RateLimitTierConfig {
	return RateLimitTierConfig{
		Name:           t.Name,
		PathRegex:      t.PathRegex,
		QueryRegex:     t.QueryRegex,
		UAClasses:      append([]string(nil), t.UaClasses...),
		PoWVerified:    strings.ToLower(strings.TrimSpace(t.PowVerified)),
		UserAgentRegex: t.UserAgentRegex,
		ASNs:           append([]string(nil), t.Asns...),
		ExemptReasons:  append([]string(nil), t.ExemptReasons...),
		Isolated:       t.Isolated,
		Bypass:         t.Bypass,
		GlobalRPS:      t.GlobalRps,
		GlobalBurst:    int(t.GlobalBurst),
		PerIPRPS:       t.PerIpRps,
		PerIPBurst:     int(t.PerIpBurst),
		Scope:          strings.ToLower(strings.TrimSpace(t.Scope)),
		KeyBy:          strings.ToLower(strings.TrimSpace(t.KeyBy)),
	}
}

// ConfigFromProto converts a protobuf ShieldConfig into a normalized runtime DomainShieldConfig.
func ConfigFromProto(domain string, sc *pb.ShieldConfig) *DomainShieldConfig {
	return ConfigFromProtoWithProfiles(domain, sc, nil)
}

// ConfigFromProtoWithProfiles converts a protobuf ShieldConfig merged with referenced
// ShieldProfiles into a normalized runtime DomainShieldConfig.
// List fields are union-merged (deduped, order-preserving) across profiles and the domain;
// profile RateLimitTiers are appended AFTER domain RateLimit.Tiers so domain tiers win first-match.
func ConfigFromProtoWithProfiles(domain string, sc *pb.ShieldConfig, profiles map[string]*pb.ShieldProfile) *DomainShieldConfig {
	if sc == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(sc.Mode))
	if mode != ModeMonitor {
		mode = ModeEnforce
	}

	var (
		profileIDs     []string
		cidrsLists     [][]string
		allowUALists   [][]string
		prefixLists    [][]string
		regexLists     [][]string
		acceptLists    [][]string
		extraDropLists [][]string
		profileTiers   []RateLimitTierConfig
	)
	seenProfiles := make(map[string]struct{}, len(sc.ProfileIds))
	for _, rawID := range sc.ProfileIds {
		pid := strings.TrimSpace(rawID)
		if pid == "" {
			continue
		}
		if _, dup := seenProfiles[pid]; dup {
			continue
		}
		seenProfiles[pid] = struct{}{}
		profileIDs = append(profileIDs, pid)
		p := profiles[pid]
		if p == nil {
			continue
		}
		cidrsLists = append(cidrsLists, p.AllowCidrs)
		allowUALists = append(allowUALists, p.AllowUserAgents)
		prefixLists = append(prefixLists, p.AllowPathPrefixes)
		regexLists = append(regexLists, p.AllowPathRegexes)
		acceptLists = append(acceptLists, p.ExemptAcceptHeaders)
		extraDropLists = append(extraDropLists, p.ExtraDropUserAgents)
		for _, t := range p.RateLimitTiers {
			if t == nil {
				continue
			}
			profileTiers = append(profileTiers, rateLimitTierFromProto(t))
		}
	}

	cidrsLists = append(cidrsLists, sc.AllowCidrs)
	allowUALists = append(allowUALists, sc.AllowUserAgents)
	prefixLists = append(prefixLists, sc.AllowPathPrefixes)
	regexLists = append(regexLists, sc.AllowPathRegexes)
	acceptLists = append(acceptLists, sc.ExemptAcceptHeaders)
	extraDropLists = append(extraDropLists, sc.ExtraDropUserAgents)

	cfg := &DomainShieldConfig{
		Domain:                    strings.ToLower(strings.TrimSpace(domain)),
		Enabled:                   sc.Enabled,
		Mode:                      mode,
		DropAIScrapers:            sc.DropAiScrapers,
		ExtraDropUserAgents:       unionStrings(extraDropLists...),
		AllowCIDRs:                unionStrings(cidrsLists...),
		AllowPathPrefixes:         unionStrings(prefixLists...),
		AllowPathRegexes:          unionRegexStrings(regexLists...),
		AllowUserAgents:           unionStrings(allowUALists...),
		ExemptAPIFromPoW:          sc.ExemptApiFromPow,
		ExemptStaticAssets:        sc.ExemptStaticAssets,
		ExemptWellKnown:           sc.ExemptWellKnown,
		ExemptMachineMetadata:     sc.ExemptMachineMetadata,
		ExemptNonGetFromPoW:       sc.ExemptNonGetFromPow,
		ExemptAcceptHeaders:       unionStrings(acceptLists...),
		ExemptAcceptFromRateLimit: sc.ExemptAcceptFromRateLimit,
		ProfileIDs:                profileIDs,
		UnderAttack:               sc.UnderAttack,
		UnderAttackPoWBonus:       uint8(max(0, sc.UnderAttackPowBonus)),
		UnderAttackRPSFactor:      sc.UnderAttackRpsFactor,
		ChallengeMode:             strings.ToLower(strings.TrimSpace(sc.ChallengeMode)),
		TorExitPolicy:             strings.ToLower(strings.TrimSpace(sc.TorExitPolicy)),
		TorRFPTolerance:           sc.TorRfpTolerance,
		TorRateLimitRPM:           int(sc.TorRateLimitRpm),
	}
	if sc.TorPowDifficulty > 0 {
		d := sc.TorPowDifficulty
		if d > maxPoWDifficultyCap {
			d = maxPoWDifficultyCap
		}
		cfg.TorPoWDifficulty = uint8(d)
	}

	if sc.Theme != nil {
		tc := &ThemeConfig{
			Title:               sc.Theme.Title,
			Subtitle:            sc.Theme.Subtitle,
			ChallengeMessage:    sc.Theme.ChallengeMessage,
			RateLimitTitle:      sc.Theme.RateLimitTitle,
			RateLimitMessage:    sc.Theme.RateLimitMessage,
			ContactURL:          sc.Theme.ContactUrl,
			LoginURL:            sc.Theme.LoginUrl,
			LoginLabel:          sc.Theme.LoginLabel,
			LogoURL:             sc.Theme.LogoUrl,
			DoneLogoURL:         sc.Theme.DoneLogoUrl,
			CustomCSS:           sc.Theme.CustomCss,
			CustomChallengeHTML: sc.Theme.CustomChallengeHtml,
			Custom429HTML:       sc.Theme.Custom_429Html,
		}
		if len(sc.Theme.Assets) > 0 {
			tc.Assets = make(map[string]AssetData, len(sc.Theme.Assets))
			for name, a := range sc.Theme.Assets {
				if a == nil {
					continue
				}
				dataCopy := make([]byte, len(a.Data))
				copy(dataCopy, a.Data)
				tc.Assets[name] = AssetData{
					ContentType: a.ContentType,
					Data:        dataCopy,
				}
			}
		}
		cfg.Theme = tc
	}

	if sc.Auth != nil {
		cookieName := strings.TrimSpace(sc.Auth.CookieName)
		if cookieName == "" {
			cookieName = DefaultAuthCookieName
		}
		sessionTTL := time.Duration(sc.Auth.SessionTtlSeconds) * time.Second
		if sessionTTL <= 0 {
			sessionTTL = defaultSessionTTL
		}
		cacheTTL := time.Duration(sc.Auth.CacheTtlSeconds) * time.Second
		if cacheTTL <= 0 {
			cacheTTL = defaultAuthCacheTTL
		}
		negTTL := time.Duration(sc.Auth.NegativeCacheTtlSeconds) * time.Second
		if negTTL <= 0 {
			negTTL = defaultNegAuthCacheTTL
		}

		rules := make([]AuthVerifierRule, 0, len(sc.Auth.Rules))
		for _, r := range sc.Auth.Rules {
			if r == nil {
				continue
			}
			method := strings.ToUpper(strings.TrimSpace(r.VerifyMethod))
			if method == "" {
				method = "GET"
			}
			codes := make([]int, 0, len(r.ValidStatusCodes))
			for _, c := range r.ValidStatusCodes {
				if c > 0 {
					codes = append(codes, int(c))
				}
			}
			if len(codes) == 0 {
				codes = []int{200}
			}
			minLen := int(r.MinTokenLength)
			if minLen <= 0 {
				minLen = defaultMinTokenLength
			}
			rules = append(rules, AuthVerifierRule{
				Name:                 r.Name,
				LocalStorageKey:      r.LocalStorageKey,
				LocalStorageJSONPath: r.LocalStorageJsonPath,
				CookieNames:          append([]string(nil), r.CookieNames...),
				HeaderBearer:         r.HeaderBearer,
				HeaderName:           r.HeaderName,
				QueryParam:           r.QueryParam,
				VerifyMethod:         method,
				VerifyPath:           r.VerifyPath,
				VerifyHost:           r.VerifyHost,
				CredentialPlacement:  strings.ToLower(strings.TrimSpace(r.CredentialPlacement)),
				JSONBodyField:        r.JsonBodyField,
				VerifyHeaderName:     r.VerifyHeaderName,
				VerifyCookieName:     r.VerifyCookieName,
				ValidStatusCodes:     codes,
				ValidJSONField:       r.ValidJsonField,
				RequireJWTFormat:     r.RequireJwtFormat,
				MinTokenLength:       minLen,
			})
		}

		cfg.Auth = AuthConfig{
			Enabled:          sc.Auth.Enabled,
			CookieName:       cookieName,
			SessionTTL:       sessionTTL,
			CacheTTL:         cacheTTL,
			NegativeCacheTTL: negTTL,
			InjectSPABridge:  sc.Auth.InjectSpaBridge,
			Rules:            rules,
		}
	}

	if sc.RateLimit != nil {
		retryAfter := time.Duration(sc.RateLimit.RetryAfterSeconds) * time.Second
		if retryAfter <= 0 {
			retryAfter = defaultRetryAfter
		}
		tiers := make([]RateLimitTierConfig, 0, len(sc.RateLimit.Tiers)+len(profileTiers))
		for _, t := range sc.RateLimit.Tiers {
			if t == nil {
				continue
			}
			tiers = append(tiers, rateLimitTierFromProto(t))
		}
		tiers = append(tiers, profileTiers...)
		cfg.RateLimit = RateLimitConfig{
			Enabled:               sc.RateLimit.Enabled,
			GlobalRPS:             sc.RateLimit.GlobalRps,
			GlobalBurst:           int(sc.RateLimit.GlobalBurst),
			PerIPRPS:              sc.RateLimit.PerIpRps,
			PerIPBurst:            int(sc.RateLimit.PerIpBurst),
			UnverifiedGlobalRPS:   sc.RateLimit.UnverifiedGlobalRps,
			UnverifiedGlobalBurst: int(sc.RateLimit.UnverifiedGlobalBurst),
			UnverifiedPerIPRPS:    sc.RateLimit.UnverifiedPerIpRps,
			UnverifiedPerIPBurst:  int(sc.RateLimit.UnverifiedPerIpBurst),
			Tiers:                 tiers,
			RetryAfter:            retryAfter,
			Scope:                 strings.ToLower(strings.TrimSpace(sc.RateLimit.Scope)),
			KeyBy:                 strings.ToLower(strings.TrimSpace(sc.RateLimit.KeyBy)),
			StrictFactor:          sc.RateLimit.StrictFactor,
		}
	}

	if sc.Pow != nil {
		diff := uint8(sc.Pow.Difficulty)
		if sc.Pow.Difficulty <= 0 {
			diff = defaultPoWDifficulty
		}
		maxDiff := uint8(sc.Pow.MaxDifficulty)
		if maxDiff > 0 && maxDiff < diff {
			maxDiff = diff
		}
		ttlHours := int(sc.Pow.ClearanceTtlHours)
		if ttlHours <= 0 {
			ttlHours = defaultClearanceTTLHours
		}
		httpCode := int(sc.Pow.ChallengeHttpCode)
		if httpCode == 0 {
			httpCode = defaultChallengeHTTPCode
		}
		cfg.PoW = DomainPoWConfig{
			Enabled:              sc.Pow.Enabled,
			Difficulty:           diff,
			MaxDifficulty:        maxDiff,
			ClearanceTTL:         time.Duration(ttlHours) * time.Hour,
			ChallengeHTTPCode:    httpCode,
			ChallengeBeforeCache: sc.Pow.ChallengeBeforeCache,
			BindIPPrefix:         sc.Pow.BindIpPrefix,
			CookieBinding:        strings.ToLower(strings.TrimSpace(sc.Pow.CookieBinding)),
			HeadlessThreshold:    int(sc.Pow.HeadlessThreshold),
			HeadlessAction:       strings.ToLower(strings.TrimSpace(sc.Pow.HeadlessAction)),
			HeadlessPoWBonus:     uint8(max(0, sc.Pow.HeadlessPowBonus)),
		}
	}

	if sc.PrivacyPass != nil {
		extURLs := append([]string(nil), sc.PrivacyPass.ExternalIssuerUrls...)
		cfg.PrivacyPass = PrivacyPassConfig{
			Enabled:              sc.PrivacyPass.Enabled,
			SelfIssuer:           sc.PrivacyPass.SelfIssuerEnabled,
			BatchSize:            int(sc.PrivacyPass.BatchSize),
			AllowExternalIssuers: len(extURLs) > 0,
			TrustedIssuerURLs:    extURLs,
		}
	}

	if sc.Behavioural != nil {
		cfg.Behavioural = BehaviouralConfig{
			Enabled:         sc.Behavioural.Enabled,
			HoneypotEnabled: sc.Behavioural.HoneypotEnabled,
			TimingEnabled:   sc.Behavioural.TimingEnabled,
			MinFormDwellMs:  int64(sc.Behavioural.MinFormDwellMs),
			TorSafeMode:     sc.Behavioural.TorSafeMode,
		}
		if sc.Behavioural.EntropyThreshold > 0 {
			cfg.Behavioural.BumpThreshold = int(sc.Behavioural.EntropyThreshold)
		}
	}

	if sc.FormGate != nil {
		ttl := time.Duration(sc.FormGate.TokenTtlSeconds) * time.Second
		if ttl <= 0 {
			ttl = formGateDefaultTTL
		}
		cfg.FormGate = FormGateConfig{
			Enabled:            sc.FormGate.Enabled,
			Mode:               strings.ToLower(strings.TrimSpace(sc.FormGate.DefaultMode)),
			SiteKey:            sc.FormGate.SiteKey,
			SiteSecret:         sc.FormGate.SecretKey,
			ProtectedPOSTPaths: append([]string(nil), sc.FormGate.ProtectedPostPaths...),
			TokenTTL:           ttl,
		}
	}

	compileDomainShieldConfig(cfg)
	return cfg
}
