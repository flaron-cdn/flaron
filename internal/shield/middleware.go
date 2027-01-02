package shield

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/pipeline"
)

const (
	maxPoWVerifyBodyBytes     = 8 * 1024
	defaultAdaptiveLoad       = 120 // challenges/min threshold for adaptive PoW difficulty
	defaultUnderAttackAdd     = 4
	edgeEndpointRPS           = 10.0
	edgeEndpointBurst         = 30
	ppIssueQuotaRPS           = 5.0 / 60.0 // 5 tokens/min per client/domain
	ppIssueQuotaBurst         = 2
	maxPrivacyPassAuthHeaders = 4
)

type classCtxKeyType struct{}
type reqSecurityCtxKeyType struct{}

var (
	classCtxKey       = classCtxKeyType{}
	reqSecurityCtxKey = reqSecurityCtxKeyType{}
)

type reqSecurityState struct {
	meta             RequestMeta
	uaClass          analytics.UAClassification
	mitigation       MitigationRule
	hasMit           bool
	forcePoW         bool
	powBonus         uint8
	strictRL         bool
	clearanceChecked bool
	clearanceValid   bool
	clearanceClaims  ClearanceClaims
	privacyPassValid bool
	passiveInjected  bool
	formGatePassed   bool
}

// Upstream Shield provenance headers stamped authoritatively on forwarded requests.
const (
	HeaderShieldStatus     = "X-Flaron-Shield-Status"
	HeaderShieldDifficulty = "X-Flaron-Shield-Difficulty"
	HeaderHeadlessScore    = "X-Flaron-Headless-Score"
	HeaderHeadlessSignals  = "X-Flaron-Headless-Signals"
)

func stampShieldHeaders(r *http.Request, status string, claims *ClearanceClaims) {
	r.Header.Del(HeaderShieldDifficulty)
	r.Header.Del(HeaderHeadlessScore)
	r.Header.Del(HeaderHeadlessSignals)
	r.Header.Set(HeaderShieldStatus, status)
	if claims != nil {
		if claims.Difficulty > 0 {
			r.Header.Set(HeaderShieldDifficulty, strconv.Itoa(int(claims.Difficulty)))
		}
		r.Header.Set(HeaderHeadlessScore, strconv.Itoa(claims.HeadlessScore))
		if len(claims.HeadlessSignals) > 0 {
			r.Header.Set(HeaderHeadlessSignals, strings.Join(claims.HeadlessSignals, ","))
		}
	}
}

func exemptStatusLabel(reason string) string {
	if reason == "" {
		return "exempt"
	}
	return "exempt=" + reason
}

// DecisionObserver receives telemetry for Shield decisions (e.g. Prometheus counters).
type DecisionObserver func(domain, action, reason string)

// Config configures the unified Shield protection middleware.
type Config struct {
	Store               *Store
	Verifier            *OriginVerifier
	Limiter             *RateLimiter
	ClusterLimiter      *ClusterRateCoordinator
	Mitigations         *MitigationStore
	PoW                 ChallengeEngine
	Themes              ThemeProvider
	PrivacyPass         *PrivacyPassManager
	IsVerifiedClient    func(*http.Request) bool
	ClusterSecret       []byte
	Logger              *slog.Logger
	NowFunc             func() time.Time
	OnDecision          DecisionObserver
	RequestMetaProvider RequestMetaProvider
	AdaptiveLoadPM      int
}

// Shield coordinates bot/scraper drops, dynamic mitigations, verified auth bypass,
// node/cluster-coordinated unauth rate limiting, built-in /.edge/* endpoints,
// Privacy Pass (RFC 9578), behavioural & Form-Gate checks, passive/interstitial PoW,
// and under-attack mode.
type Shield struct {
	store            *Store
	verifier         *OriginVerifier
	limiter          *RateLimiter
	mitigations      atomic.Pointer[MitigationStore]
	metaProvider     atomic.Pointer[RequestMetaProvider]
	isVerifiedClient atomic.Pointer[func(*http.Request) bool]
	replayTracker    *ClearanceReplayTracker
	suspicion        *ClientSuspicionTracker
	edgeLimiter      *ipBucketMap
	ppIssueLimiter   *ipBucketMap
	torRLMu          sync.Mutex
	torRLBuckets     map[string]*torRPMBucket
	pow              ChallengeEngine
	themes           ThemeProvider
	privacyPass      *PrivacyPassManager
	honeypot         *HoneypotSigner
	formGate         *FormGateManager
	signer           *CookieSigner
	logger           *slog.Logger
	now              func() time.Time
	onDecision       DecisionObserver
	adaptiveLoadPM   int
}

// New creates a Shield instance and links Store change notifications to the RateLimiter.
func New(cfg Config) *Shield {
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	store := cfg.Store
	if store == nil {
		store = NewStore()
	}
	limiter := cfg.Limiter
	if limiter == nil {
		limiter = NewRateLimiter(nowFn)
	}
	if cfg.ClusterLimiter != nil {
		limiter.SetClusterCoordinator(cfg.ClusterLimiter)
	}
	store.OnChange(limiter.SyncDomain)

	powEngine := cfg.PoW
	if powEngine == nil {
		var powSecret []byte
		if len(cfg.ClusterSecret) >= 16 {
			powSecret = deriveSubkey(cfg.ClusterSecret, "flaron-shield-pow-v1")
		}
		powEngine = NewPoWEngine(PoWConfig{
			Secret:  powSecret,
			NowFunc: nowFn,
		})
	}
	adaptiveLoad := cfg.AdaptiveLoadPM
	if adaptiveLoad <= 0 {
		adaptiveLoad = defaultAdaptiveLoad
	}

	ppMgr := cfg.PrivacyPass
	if ppMgr == nil {
		ppMgr = NewPrivacyPassManager(nowFn)
	}

	s := &Shield{
		store:          store,
		verifier:       cfg.Verifier,
		limiter:        limiter,
		replayTracker:  NewClearanceReplayTracker(0, 0),
		suspicion:      newClientSuspicionTracker(0),
		edgeLimiter:    newIPBucketMap(edgeEndpointRPS, edgeEndpointBurst, nowFn()),
		ppIssueLimiter: newIPBucketMap(ppIssueQuotaRPS, ppIssueQuotaBurst, nowFn()),
		torRLBuckets:   make(map[string]*torRPMBucket),
		pow:            powEngine,
		themes:         cfg.Themes,
		privacyPass:    ppMgr,
		honeypot:       NewHoneypotSigner(cfg.ClusterSecret),
		formGate:       NewFormGateManager(cfg.ClusterSecret, nowFn),
		signer:         NewCookieSigner(cfg.ClusterSecret),
		logger:         logger,
		now:            nowFn,
		onDecision:     cfg.OnDecision,
		adaptiveLoadPM: adaptiveLoad,
	}
	if cfg.IsVerifiedClient != nil {
		fn := cfg.IsVerifiedClient
		s.isVerifiedClient.Store(&fn)
	}
	if cfg.Mitigations != nil {
		s.mitigations.Store(cfg.Mitigations)
	} else {
		s.mitigations.Store(NewMitigationStore())
	}
	if cfg.RequestMetaProvider != nil {
		p := cfg.RequestMetaProvider
		s.metaProvider.Store(&p)
	}
	return s
}

// Store returns the Shield domain configuration store.
func (s *Shield) Store() *Store { return s.store }

// PrivacyPass returns the Shield Privacy Pass (RFC 9578) manager.
func (s *Shield) PrivacyPass() *PrivacyPassManager { return s.privacyPass }

// SetPrivacyPassKeys atomically updates active and retiring RSA-2048 Privacy Pass issuer keys.
func (s *Shield) SetPrivacyPassKeys(active, retiring *PrivacyPassKeyPair) {
	if s.privacyPass != nil {
		s.privacyPass.SetIssuerKeys(active, retiring)
	}
}

// SyncPrivacyPassIssuerProto loads Privacy Pass issuer keys from Raft-replicated proto state.
func (s *Shield) SyncPrivacyPassIssuerProto(iss *pb.ShieldPrivacyPassIssuer) error {
	if s.privacyPass == nil {
		return nil
	}
	return s.privacyPass.SyncIssuerProto(iss)
}

// SetVerifiedClientChecker registers an optional external verifier (e.g. Halo session checker)
// used to gate self-hosted Privacy Pass token issuance at POST /.edge/pp-issue.
func (s *Shield) SetVerifiedClientChecker(fn func(*http.Request) bool) {
	if fn == nil {
		s.isVerifiedClient.Store(nil)
		return
	}
	s.isVerifiedClient.Store(&fn)
}

// Mitigations returns the active MitigationStore.
func (s *Shield) Mitigations() *MitigationStore { return s.mitigations.Load() }

// SetMitigationStore replaces the active MitigationStore atomically.
func (s *Shield) SetMitigationStore(ms *MitigationStore) {
	if ms == nil {
		ms = NewMitigationStore()
	}
	s.mitigations.Store(ms)
}

// SetClusterLimiter attaches a ClusterRateCoordinator to Shield's RateLimiter.
func (s *Shield) SetClusterLimiter(coord *ClusterRateCoordinator) {
	s.limiter.SetClusterCoordinator(coord)
}

// ClusterLimiter returns the attached ClusterRateCoordinator, if any.
func (s *Shield) ClusterLimiter() *ClusterRateCoordinator {
	return s.limiter.ClusterCoordinator()
}

// SetRequestMetaProvider attaches a provider for GeoIP country/ASN/JA4 lookup.
func (s *Shield) SetRequestMetaProvider(fn RequestMetaProvider) {
	if fn == nil {
		s.metaProvider.Store(nil)
		return
	}
	s.metaProvider.Store(&fn)
}

func (s *Shield) resolveRequestMeta(r *http.Request) RequestMeta {
	var meta RequestMeta
	if ptr := s.metaProvider.Load(); ptr != nil && *ptr != nil {
		meta = (*ptr)(r)
	}
	if meta.JA4 == "" {
		meta.JA4 = analytics.JA4FromRequest(r)
	}
	if meta.Country == "" || meta.ASN == "" {
		c, a, o := analytics.ClientGeoFromRequest(r)
		if meta.Country == "" {
			meta.Country = c
		}
		if meta.ASN == "" {
			meta.ASN = a
		}
		if meta.ASNOrg == "" {
			meta.ASNOrg = o
		}
	}
	if meta.Country == "" {
		meta.Country = strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Geo-Country")))
	}
	if meta.ASN == "" {
		meta.ASN = strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Geo-ASN")))
	}
	return meta
}

// IngressMiddleware is the pre-cache Shield pipeline stage:
//  1. Scrub spoofable ingress headers (X-Flaron-Auth, X-Away-*, X-TLS-Fingerprint-*)
//  2. Handle built-in /.edge/* endpoints (verify-session, challenge, verify-challenge, assets, gate, passive, pp-issue)
//  3. Classify request & drop known AI scrapers / denied UAs / dynamic mitigations / under-attack drops
//  4. Verify logged-in auth (signed cookie fast-path or origin-verified rule) -> context
//  5. Enforce edge POST form gating, Privacy Pass redemption, and unauth rate limits (friendly 429)
//  6. Enforce PoW (interstitial or passive background script injection) when active
func (s *Shield) IngressMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scrubIngressHeaders(r)

		host := strings.ToLower(myhttp.StripPort(r.Host))
		reqPath := cleanPath(r.URL.Path)
		clientIP := extractClientIP(r)
		subnet := IPPrefix(clientIP)
		meta := s.resolveRequestMeta(r)
		uaClass := analytics.ClassifyUA(r.UserAgent(), r.Header, r.Proto, meta.JA4)

		cfg, ok := s.store.Get(host)
		if !ok || !cfg.Enabled {
			if isShieldEdgePath(reqPath) {
				markShieldGenerator(r)
				http.NotFound(w, r)
				return
			}
			// Evaluate global mitigation drop rules even if per-domain Shield is disabled.
			if ms := s.mitigations.Load(); ms != nil {
				if rule, matched := ms.Match(host, MitigationContext{
					ClientIP: clientIP,
					Subnet:   subnet,
					ASN:      meta.ASN,
					JA4:      meta.JA4,
					Country:  meta.Country,
					UAClass:  uaClass.Class,
				}, s.now()); matched && rule.Action == MitigationDrop {
					s.recordDecisionWithAnalytics(r, host, "drop", "mitigation:"+rule.ID, rule.ID)
					markShieldGenerator(r)
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r)
			return
		}

		// Canonical domain key for rate-limit buckets, suspicion tracking, and
		// adaptive PoW load so wildcard subdomains ("*.example.com") share one
		// bounded bucket instead of creating unbounded per-subdomain state.
		cfgDomain := strings.ToLower(strings.TrimSpace(cfg.Domain))
		if cfgDomain == "" {
			cfgDomain = host
		}

		// Evaluate active dynamic mitigations FIRST so MitigationDrop cannot be
		// bypassed via /.edge/* endpoints, static asset extensions, or Accept headers.
		secState := &reqSecurityState{
			meta:    meta,
			uaClass: uaClass,
		}
		if bonus, strict := s.suspicion.Get(suspicionKey(cfgDomain, clientIP), s.now()); bonus > 0 || strict {
			secState.powBonus = bonus
			secState.strictRL = strict
		}
		if ms := s.mitigations.Load(); ms != nil {
			if rule, matched := ms.Match(host, MitigationContext{
				ClientIP: clientIP,
				Subnet:   subnet,
				ASN:      meta.ASN,
				JA4:      meta.JA4,
				Country:  meta.Country,
				UAClass:  uaClass.Class,
			}, s.now()); matched {
				secState.mitigation = rule
				secState.hasMit = true
				switch rule.Action {
				case MitigationBumpPoW:
					b := rule.PoWBonus
					if b == 0 {
						b = defaultHeadlessPoWBonus
					}
					if b > secState.powBonus {
						secState.powBonus = b
					}
				case MitigationChallenge:
					secState.forcePoW = true
				case MitigationRateLimit:
					secState.strictRL = true
				}
			}
		}

		if secState.hasMit && secState.mitigation.Action == MitigationDrop {
			s.recordDecisionWithAnalytics(r, host, "drop", "mitigation:"+secState.mitigation.ID, secState.mitigation.ID)
			if cfg.EffectiveMode() == ModeEnforce {
				markShieldGenerator(r)
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			s.logger.Info("shield monitor: would drop via mitigation rule",
				"domain", host, "ip", clientIP, "rule", secState.mitigation.ID)
		}

		// Built-in zero-sidecar endpoints (throttled per-IP inside handleEdgeEndpoint).
		if s.handleEdgeEndpoint(w, r, host, cfgDomain, clientIP, reqPath, meta, cfg) {
			return
		}

		// Classify request (exemptions & hard drops).
		class := Classify(r, cfg)

		// Apply Tor visitor policies (clearnet Tor exit nodes and .onion hidden services).
		isTor, isTorExit, isOnion := torProvenance(r)
		torPolicy := strings.ToLower(strings.TrimSpace(cfg.TorExitPolicy))
		if isTor {
			switch torPolicy {
			case TorPolicyBlock:
				// Never block .onion visitors when an operator blocks clearnet Tor exits.
				if isTorExit {
					class.Drop = true
					class.DropReason = "tor_exit_block"
				}
			case TorPolicyAllow:
				class.ExemptPoW = true
				if class.ExemptReason == "" {
					if isOnion {
						class.ExemptReason = "tor_onion_allow"
					} else {
						class.ExemptReason = "tor_exit_allow"
					}
				}
				if cfg.TorRateLimitRPM <= 0 {
					class.ExemptRateLimit = true
				}
			case TorPolicyChallenge:
				secState.forcePoW = true
			}
		}

		ctx := context.WithValue(r.Context(), classCtxKey, class)
		ctx = context.WithValue(ctx, reqSecurityCtxKey, secState)
		r = r.WithContext(ctx)

		if class.Drop {
			s.recordDecisionWithAnalytics(r, host, "drop", class.DropReason, "")
			if cfg.EffectiveMode() == ModeEnforce {
				markShieldGenerator(r)
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			s.logger.Info("shield monitor: would drop request",
				"domain", host, "ip", clientIP, "path", reqPath, "reason", class.DropReason)
		}

		// Verified authentication check (authenticated users bypass unauth RL/PoW).
		authState := s.AuthenticateRequest(w, r, host, clientIP, cfg)
		if authState.Authenticated {
			r = r.WithContext(WithAuthState(r.Context(), authState))
			stampShieldHeaders(r, "auth=pass", nil)
			s.recordDecisionWithAnalytics(r, host, "auth_bypass", authState.Source, authState.RuleName)
			if shouldInjectSPABridge(r, cfg, class) {
				serveWithScripts(w, r, next, EndpointSPABridgeJS)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		// Under-Attack mode drops spoofed and ancient browsers on unauth non-exempt requests.
		if cfg.UnderAttack && !class.ExemptPoW && !class.ExemptRateLimit {
			if uaClass.Class == analytics.UAClassSpoofed || uaClass.Class == analytics.UAClassAncientBrowser {
				s.recordDecisionWithAnalytics(r, host, "drop", "under_attack:"+uaClass.Class, "")
				if cfg.EffectiveMode() == ModeEnforce {
					markShieldGenerator(r)
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			}
		}

		// Verify PoW clearance and Privacy Pass BEFORE rate limiting so the rate
		// limiter can isolate unverified traffic from verified clients (and still
		// stamp upstream provenance headers on exempt/monitor-mode requests).
		claims, validClearance := s.verifyClearance(r, host, clientIP, meta.ASN, cfg)
		secState.clearanceChecked = true
		secState.clearanceValid = validClearance
		secState.clearanceClaims = claims

		// Privacy Pass (RFC 9578) token redemption on origin requests (capped per request
		// so unthrottled callers cannot multiply RSA-2048 verifications before rate limiting).
		if cfg.PrivacyPass.Enabled && s.verifyPrivacyPassHeaders(r, host, cfg.PrivacyPass) {
			secState.privacyPassValid = true
			s.recordDecisionWithAnalytics(r, host, "privacypass_pass", "verified", "")
		}

		verifiedHuman := validClearance || secState.privacyPassValid

		// Dedicated Tor RPM cap when configured (tor_rate_limit_rpm > 0).
		// Overrides generic per-IP rate limiting so shared exit IPs and loopback
		// .onion visitors are governed cleanly by the Tor cap instead of stacking.
		skipGenericRL := false
		if isTor && !class.ExemptRateLimit && cfg.TorRateLimitRPM > 0 && (!isTorExit || torPolicy != TorPolicyBlock) {
			skipGenericRL = true
			torKey := clientIP
			rlReason := "tor_exit_rpm"
			if isOnion {
				torKey = "onion"
				rlReason = "tor_onion_rpm"
			}
			if !s.allowTorRPM(cfgDomain, torKey, cfg.TorRateLimitRPM) {
				s.recordDecisionWithAnalytics(r, host, "rate_limit", rlReason, "")
				if cfg.EffectiveMode() == ModeEnforce {
					s.serveRateLimit(w, r, cfg, 60)
					return
				}
				s.logger.Info("shield monitor: would rate limit Tor request",
					"domain", host, "ip", clientIP, "tor_key", torKey, "rpm", cfg.TorRateLimitRPM)
			}
		}

		// Global + tiered + per-entity (node or cluster-coordinated) unauthenticated rate limit.
		if !skipGenericRL && !class.ExemptRateLimit && cfg.RateLimit.Enabled {
			allowed, reason, retryAfter := s.limiter.AllowWithContext(RateLimitRequest{
				Domain:            cfgDomain,
				ClientIP:          clientIP,
				Subnet:            subnet,
				ASN:               meta.ASN,
				JA4:               meta.JA4,
				Path:              reqPath,
				RawQuery:          r.URL.RawQuery,
				UserAgent:         r.UserAgent(),
				UAClass:           uaClass.Class,
				PoWVerified:       verifiedHuman,
				ExemptReason:      class.ExemptReason,
				ExemptPoW:         class.ExemptPoW,
				Strict:            secState.strictRL,
				UnderAttack:       cfg.UnderAttack,
				UnderAttackFactor: cfg.UnderAttackRPSFactor,
			}, &cfg.RateLimit)
			if !allowed {
				ruleID := ""
				if secState.hasMit && secState.mitigation.Action == MitigationRateLimit {
					ruleID = secState.mitigation.ID
				}
				s.recordDecisionWithAnalytics(r, host, "rate_limit", reason, ruleID)
				if cfg.EffectiveMode() == ModeEnforce {
					s.serveRateLimit(w, r, cfg, retryAfter)
					return
				}
				s.logger.Info("shield monitor: would rate limit request",
					"domain", host, "ip", clientIP, "path", reqPath, "reason", reason)
			}
		}

		// Renew PoW clearance cookies transparently when <50% TTL remains (before next.ServeHTTP
		// so Set-Cookie is never captured inside responseCache, and skipped on rate-limited requests).
		if validClearance {
			s.maybeRenewClearance(w, r, cfg, class, secState, claims)
		}

		// Edge-enforced POST form gating for configured protected_post_paths.
		if handled, fgPassed := s.checkProtectedFormPOST(w, r, host, clientIP, reqPath, cfg); handled {
			return
		} else if fgPassed {
			secState.formGatePassed = true
		}

		challengeMode := cfg.EffectiveChallengeMode()
		verifiedHuman = verifiedHuman || secState.formGatePassed

		// Passive background PoW mode: inject /.edge/passive.js (and /.edge/spa-bridge.js
		// when enabled, in a single pass) into HTML responses without an interstitial,
		// escalating to interstitial only under attack or when a dynamic mitigation forces a challenge.
		if cfg.PoW.Enabled && challengeMode == ChallengeModePassive && !cfg.UnderAttack && !secState.forcePoW && !class.ExemptPoW {
			if !verifiedHuman && cfg.EffectiveMode() == ModeEnforce {
				secState.passiveInjected = true
				stampShieldHeaders(r, "passive", nil)
				s.recordDecisionWithAnalytics(r, host, "pow_passive", "inject_script", "")
				scripts := []string{EndpointPassiveJS}
				if shouldInjectSPABridge(r, cfg, class) {
					scripts = append(scripts, EndpointSPABridgeJS)
				}
				serveWithScripts(w, r, next, scripts...)
				return
			}
		}

		// Optional pre-cache PoW enforcement (or dynamic challenge mitigation / passive escalation).
		interstitialActive := challengeMode == ChallengeModeInterstitial ||
			(challengeMode == ChallengeModePassive && (cfg.UnderAttack || secState.forcePoW)) ||
			secState.forcePoW
		preCachePoW := cfg.PoW.Enabled && interstitialActive && (cfg.PoW.ChallengeBeforeCache || secState.forcePoW || (challengeMode == ChallengeModePassive && cfg.UnderAttack))
		if preCachePoW && !class.ExemptPoW {
			if !verifiedHuman {
				ruleID := ""
				reason := "pre_cache"
				if secState.forcePoW && secState.hasMit {
					ruleID = secState.mitigation.ID
					reason = "mitigation:" + secState.mitigation.ID
				} else if challengeMode == ChallengeModePassive && cfg.UnderAttack {
					reason = "passive_escalated_under_attack"
				}
				s.recordDecisionWithAnalytics(r, host, "pow_challenge", reason, ruleID)
				if cfg.EffectiveMode() == ModeEnforce {
					s.serveChallenge(w, r, host, cfg)
					return
				}
				s.logger.Info("shield monitor: would challenge request (pre-cache)",
					"domain", host, "ip", clientIP, "path", reqPath)
			}
		}

		// Stamp authoritative upstream Shield provenance headers before forwarding.
		switch {
		case secState.privacyPassValid:
			stampShieldHeaders(r, "privacypass=pass", nil)
		case secState.formGatePassed:
			stampShieldHeaders(r, "formgate=pass", nil)
		case validClearance:
			stampShieldHeaders(r, "pow=pass", &claims)
		case class.ExemptPoW:
			stampShieldHeaders(r, exemptStatusLabel(class.ExemptReason), nil)
		case !cfg.PoW.Enabled || challengeMode == ChallengeModeOff:
			stampShieldHeaders(r, "none", nil)
		case cfg.EffectiveMode() == ModeMonitor:
			stampShieldHeaders(r, "monitor", nil)
		default:
			stampShieldHeaders(r, "none", nil)
		}

		if shouldInjectSPABridge(r, cfg, class) {
			serveWithScripts(w, r, next, EndpointSPABridgeJS)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ChallengeMiddleware is the post-cache Shield pipeline stage:
// runs after edge cache so cached unauthenticated pages serve at full speed while
// cache misses require a valid PoW clearance cookie (when ChallengeBeforeCache == false).
func (s *Shield) ChallengeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(myhttp.StripPort(r.Host))
		cfg, ok := s.store.Get(host)
		if !ok || !cfg.Enabled || !cfg.PoW.Enabled || cfg.PoW.ChallengeBeforeCache {
			next.ServeHTTP(w, r)
			return
		}

		if IsAuthenticated(r.Context()) {
			if r.Header.Get(HeaderShieldStatus) == "" {
				stampShieldHeaders(r, "auth=pass", nil)
			}
			next.ServeHTTP(w, r)
			return
		}

		class, hasClass := r.Context().Value(classCtxKey).(Classification)
		if !hasClass {
			class = Classify(r, cfg)
		}

		clientIP := extractClientIP(r)
		meta := s.resolveRequestMeta(r)
		var (
			validClearance   bool
			claims           ClearanceClaims
			privacyPassValid bool
			passiveInjected  bool
			formGatePassed   bool
			forcePoW         bool
		)
		if secState, ok := r.Context().Value(reqSecurityCtxKey).(*reqSecurityState); ok && secState != nil {
			meta = secState.meta
			privacyPassValid = secState.privacyPassValid
			passiveInjected = secState.passiveInjected
			formGatePassed = secState.formGatePassed
			forcePoW = secState.forcePoW
			if secState.clearanceChecked {
				validClearance = secState.clearanceValid
				claims = secState.clearanceClaims
			} else {
				claims, validClearance = s.verifyClearance(r, host, clientIP, meta.ASN, cfg)
				secState.clearanceChecked = true
				secState.clearanceValid = validClearance
				secState.clearanceClaims = claims
			}
		} else {
			claims, validClearance = s.verifyClearance(r, host, clientIP, meta.ASN, cfg)
			if cfg.PrivacyPass.Enabled && s.verifyPrivacyPassHeaders(r, host, cfg.PrivacyPass) {
				privacyPassValid = true
			}
		}

		if privacyPassValid {
			stampShieldHeaders(r, "privacypass=pass", nil)
			next.ServeHTTP(w, r)
			return
		}
		if formGatePassed {
			stampShieldHeaders(r, "formgate=pass", nil)
			next.ServeHTTP(w, r)
			return
		}
		if passiveInjected {
			next.ServeHTTP(w, r)
			return
		}

		challengeMode := cfg.EffectiveChallengeMode()
		if challengeMode == ChallengeModeOff && !forcePoW {
			next.ServeHTTP(w, r)
			return
		}

		if class.ExemptPoW {
			if validClearance {
				stampShieldHeaders(r, "pow=pass", &claims)
			} else if r.Header.Get(HeaderShieldStatus) == "" {
				stampShieldHeaders(r, exemptStatusLabel(class.ExemptReason), nil)
			}
			next.ServeHTTP(w, r)
			return
		}

		if validClearance {
			stampShieldHeaders(r, "pow=pass", &claims)
			s.recordDecisionWithAnalytics(r, host, "pow_pass", "clearance_cookie", "")
			next.ServeHTTP(w, r)
			return
		}

		if challengeMode == ChallengeModePassive && !cfg.UnderAttack && !forcePoW {
			if cfg.EffectiveMode() == ModeEnforce {
				stampShieldHeaders(r, "passive", nil)
				s.recordDecisionWithAnalytics(r, host, "pow_passive", "inject_script", "")
				serveWithScripts(w, r, next, EndpointPassiveJS)
				return
			}
			stampShieldHeaders(r, "monitor", nil)
			next.ServeHTTP(w, r)
			return
		}

		s.recordDecisionWithAnalytics(r, host, "pow_challenge", "post_cache", "")
		if cfg.EffectiveMode() == ModeEnforce {
			s.serveChallenge(w, r, host, cfg)
			return
		}
		stampShieldHeaders(r, "monitor", nil)
		s.logger.Info("shield monitor: would challenge request (post-cache)",
			"domain", host, "ip", clientIP, "path", r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

func (s *Shield) handleEdgeEndpoint(w http.ResponseWriter, r *http.Request, host, cfgDomain, clientIP, reqPath string, meta RequestMeta, cfg *DomainShieldConfig) bool {
	// RFC 9578 Privacy Pass Issuer Directory is only intercepted when self-issuer is enabled.
	if reqPath == EndpointPPDirectory {
		if cfg == nil || !cfg.PrivacyPass.Enabled || !cfg.PrivacyPass.SelfIssuer || s.privacyPass == nil {
			return false
		}
		markShieldGenerator(r)
		s.privacyPass.ServeDirectory(w, r)
		return true
	}

	if !isShieldEdgePath(reqPath) {
		return false
	}
	if s.edgeLimiter != nil && !s.edgeLimiter.allow(cfgDomain+"|"+clientIP, s.now()) {
		markShieldGenerator(r)
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Cache-Control", "no-store")
		writeShieldJSON(w, http.StatusTooManyRequests, map[string]string{"error": "edge_rate_limited"})
		return true
	}

	switch {
	case reqPath == EndpointVerifySession:
		markShieldGenerator(r)
		s.handleVerifySession(w, r, host, clientIP, cfg)
		return true

	case reqPath == EndpointMakeChallenge:
		markShieldGenerator(r)
		s.handleMakeChallenge(w, r, host, cfgDomain, clientIP, meta, cfg)
		return true

	case reqPath == EndpointVerifyChallenge:
		markShieldGenerator(r)
		s.handleVerifyChallenge(w, r, host, cfgDomain, clientIP, meta, cfg)
		return true

	case reqPath == EndpointGateJS:
		markShieldGenerator(r)
		ServeBuiltInScript(w, r, "gate.js")
		return true

	case reqPath == EndpointPassiveJS:
		markShieldGenerator(r)
		ServeBuiltInScript(w, r, "passive.js")
		return true

	case reqPath == EndpointSPABridgeJS:
		markShieldGenerator(r)
		ServeBuiltInScript(w, r, "spa-bridge.js")
		return true

	case reqPath == EndpointClearanceStatus:
		markShieldGenerator(r)
		s.handleClearanceStatus(w, r, host, cfgDomain, clientIP, meta, cfg)
		return true

	case reqPath == EndpointGateChallenge:
		markShieldGenerator(r)
		s.handleGateChallenge(w, r, host, cfgDomain, clientIP, meta, cfg)
		return true

	case reqPath == EndpointGateVerify:
		markShieldGenerator(r)
		s.handleGateVerify(w, r, host, cfgDomain, clientIP, meta, cfg)
		return true

	case reqPath == EndpointSiteVerify:
		markShieldGenerator(r)
		s.handleSiteVerify(w, r, host, cfg)
		return true

	case reqPath == EndpointPPIssue:
		markShieldGenerator(r)
		if cfg == nil || !cfg.PrivacyPass.Enabled || !cfg.PrivacyPass.SelfIssuer || s.privacyPass == nil {
			http.NotFound(w, r)
			return true
		}
		if s.ppIssueLimiter != nil && !s.ppIssueLimiter.allow(cfgDomain+"|"+clientIP, s.now()) {
			w.Header().Set("Retry-After", "12")
			w.Header().Set("Cache-Control", "no-store")
			writeShieldJSON(w, http.StatusTooManyRequests, map[string]string{"error": "pp_issue_rate_limited"})
			return true
		}
		verified := s.isClientVerifiedForPrivacyPass(w, r, host, clientIP, meta.ASN, cfg)
		s.privacyPass.ServeIssue(w, r, verified)
		return true

	case strings.HasPrefix(reqPath, EndpointAssetsPrefix):
		markShieldGenerator(r)
		assetName := strings.TrimPrefix(reqPath, EndpointAssetsPrefix)
		if s.themes == nil {
			http.NotFound(w, r)
			return true
		}
		s.themes.ServeAsset(w, r, cfg.Theme, assetName)
		return true

	case reqPath == "/.edge/assets":
		markShieldGenerator(r)
		http.NotFound(w, r)
		return true
	}
	return false
}

func (s *Shield) isClientVerifiedForPrivacyPass(w http.ResponseWriter, r *http.Request, host, clientIP, asn string, cfg *DomainShieldConfig) bool {
	if IsAuthenticated(r.Context()) {
		return true
	}
	if s.AuthenticateRequest(w, r, host, clientIP, cfg).Authenticated {
		return true
	}
	if _, ok := s.verifyClearance(r, host, clientIP, asn, cfg); ok {
		return true
	}
	if ptr := s.isVerifiedClient.Load(); ptr != nil && *ptr != nil && (*ptr)(r) {
		return true
	}
	return false
}

func isShieldEdgePath(reqPath string) bool {
	switch reqPath {
	case EndpointVerifySession,
		EndpointMakeChallenge,
		EndpointVerifyChallenge,
		EndpointGateJS,
		EndpointPassiveJS,
		EndpointSPABridgeJS,
		EndpointClearanceStatus,
		EndpointGateChallenge,
		EndpointGateVerify,
		EndpointSiteVerify,
		EndpointPPIssue:
		return true
	}
	return reqPath == "/.edge/assets" || strings.HasPrefix(reqPath, EndpointAssetsPrefix)
}

func (s *Shield) effectivePoWDifficulty(r *http.Request, host, cfgDomain, clientIP string, meta RequestMeta, cfg *DomainShieldConfig) uint8 {
	diff := cfg.PoW.Difficulty
	if diff == 0 {
		diff = defaultPoWDifficulty
	}
	if isTor, _, _ := torProvenance(r); isTor && cfg.TorPoWDifficulty > 0 {
		diff = cfg.TorPoWDifficulty
	} else if cfg.PoW.MaxDifficulty > diff {
		diff = s.pow.AdaptiveDifficulty(cfgDomain, diff, cfg.PoW.MaxDifficulty, s.adaptiveLoadPM)
	}

	var bonus uint8
	if cfg.UnderAttack {
		uaAdd := cfg.UnderAttackPoWBonus
		if uaAdd == 0 {
			uaAdd = defaultUnderAttackAdd
		}
		bonus += uaAdd
	}
	if suspBonus, _ := s.suspicion.Get(suspicionKey(cfgDomain, clientIP), s.now()); suspBonus > 0 {
		bonus += suspBonus
	}
	if ms := s.mitigations.Load(); ms != nil {
		uaClass := analytics.ClassifyUA(r.UserAgent(), r.Header, r.Proto, meta.JA4)
		if rule, matched := ms.Match(host, MitigationContext{
			ClientIP: clientIP,
			Subnet:   IPPrefix(clientIP),
			ASN:      meta.ASN,
			JA4:      meta.JA4,
			Country:  meta.Country,
			UAClass:  uaClass.Class,
		}, s.now()); matched && rule.Action == MitigationBumpPoW {
			rb := rule.PoWBonus
			if rb == 0 {
				rb = defaultHeadlessPoWBonus
			}
			bonus += rb
		}
	}

	if bonus > 0 {
		sum := int(diff) + int(bonus)
		if sum > maxPoWDifficultyCap {
			sum = maxPoWDifficultyCap
		}
		diff = uint8(sum)
	}
	return diff
}

func (s *Shield) verifySolutionForClient(host, bindKey, uaFamily, token, challengeToken string, defaultDiff uint8) (bool, uint8, time.Time, error) {
	if s.pow == nil {
		return false, 0, time.Time{}, ErrInvalidChallengeToken
	}
	if detailVerifier, hasDetails := s.pow.(interface {
		VerifySolutionDetails(domain, clientIP, uaFamily, token, challengeToken string) (bool, uint8, time.Time, error)
	}); hasDetails {
		return detailVerifier.VerifySolutionDetails(host, bindKey, uaFamily, token, challengeToken)
	}
	if metaVerifier, hasMeta := s.pow.(interface {
		VerifySolutionWithMeta(domain, clientIP, uaFamily, token, challengeToken string) (bool, uint8, error)
	}); hasMeta {
		ok, diff, err := metaVerifier.VerifySolutionWithMeta(host, bindKey, uaFamily, token, challengeToken)
		return ok, diff, time.Time{}, err
	}
	ok, err := s.pow.VerifySolution(host, bindKey, uaFamily, token, challengeToken)
	if defaultDiff == 0 {
		defaultDiff = defaultPoWDifficulty
	}
	return ok, defaultDiff, time.Time{}, err
}

func (s *Shield) makeChallengeForClient(host, cfgDomain, clientIP, bindKey, uaFamily string, diff uint8) (ChallengePayload, error) {
	if loader, ok := s.pow.(interface {
		MakeChallengeWithLoad(domain, loadDomain, clientKey, bindKey, uaFamily string, difficulty uint8) (ChallengePayload, error)
	}); ok {
		return loader.MakeChallengeWithLoad(host, cfgDomain, IPPrefix(clientIP), bindKey, uaFamily, diff)
	}
	return s.pow.MakeChallenge(host, bindKey, uaFamily, diff)
}

func (s *Shield) handleMakeChallenge(w http.ResponseWriter, r *http.Request, host, cfgDomain, clientIP string, meta RequestMeta, cfg *DomainShieldConfig) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeShieldJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if !cfg.PoW.Enabled || s.pow == nil {
		writeShieldJSON(w, http.StatusNotFound, map[string]string{"error": "pow_disabled"})
		return
	}

	class := Classify(r, cfg)
	if class.Drop {
		s.recordDecisionWithAnalytics(r, host, "drop", class.DropReason, "")
		if cfg.EffectiveMode() == ModeEnforce {
			writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
	}
	if class.ExemptReason != "allow_cidr" && class.ExemptReason != "allow_ua" {
		uaClass := analytics.ClassifyUA(r.UserAgent(), r.Header, r.Proto, meta.JA4)
		if uaClass.Class == analytics.UAClassKnownBot || uaClass.Class == analytics.UAClassCLILibrary || uaClass.Class == analytics.UAClassEmpty {
			s.recordDecisionWithAnalytics(r, host, "drop", "pow_reject:"+uaClass.Class, "")
			if cfg.EffectiveMode() == ModeEnforce {
				writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "bot_challenge_rejected"})
				return
			}
		}
	}

	diff := s.effectivePoWDifficulty(r, host, cfgDomain, clientIP, meta, cfg)
	bindMode := ResolveCookieBinding(cfg.PoW.CookieBinding, cfg.PoW.BindIPPrefix)
	bindKey := CookieBindingKey(bindMode, clientIP, meta.ASN)
	uaFamily := ExtractUAFamily(r.UserAgent())

	payload, err := s.makeChallengeForClient(host, cfgDomain, clientIP, bindKey, uaFamily, diff)
	if err != nil {
		s.logger.Error("shield make-challenge failed", "domain", host, "error", err)
		writeShieldJSON(w, http.StatusInternalServerError, map[string]string{"error": "challenge_error"})
		return
	}
	s.recordDecision(host, "pow_issued", strconv.Itoa(int(diff)))
	writeShieldJSON(w, http.StatusOK, payload)
}

type verifyChallengeRequest struct {
	Token          string            `json:"token"`
	ChallengeToken string            `json:"challenge_token"`
	Signals        *ClientPoWSignals `json:"signals,omitempty"`
}

func (s *Shield) handleVerifyChallenge(w http.ResponseWriter, r *http.Request, host, cfgDomain, clientIP string, meta RequestMeta, cfg *DomainShieldConfig) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeShieldJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if !cfg.PoW.Enabled || s.pow == nil {
		writeShieldJSON(w, http.StatusNotFound, map[string]string{"error": "pow_disabled"})
		return
	}

	monitorWouldReject := false
	class := Classify(r, cfg)
	if class.Drop {
		s.recordDecisionWithAnalytics(r, host, "drop", class.DropReason, "")
		if cfg.EffectiveMode() == ModeEnforce {
			writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		monitorWouldReject = true
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPoWVerifyBodyBytes)
	var req verifyChallengeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeShieldJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}

	bindMode := ResolveCookieBinding(cfg.PoW.CookieBinding, cfg.PoW.BindIPPrefix)
	bindKey := CookieBindingKey(bindMode, clientIP, meta.ASN)
	uaFamily := ExtractUAFamily(r.UserAgent())

	ok, solvedDiff, issuedAt, err := s.verifySolutionForClient(host, bindKey, uaFamily, req.Token, req.ChallengeToken, cfg.PoW.Difficulty)
	if err != nil || !ok {
		s.recordDecision(host, "pow_verify", "rejected")
		analytics.RecordShield(r, analytics.ShieldSignal{
			Action: "pow_failed",
			Reason: "invalid_solution",
		})
		writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "invalid_solution"})
		return
	}

	// Compute solve duration server-side from signed issuedAt so clients cannot
	// forge timing telemetry or evade fast-solver detection. Clamp to [0, 300_000]ms.
	const maxPoWSolveMs = int64(300_000)
	var solveMs int64
	serverElapsedMs := int64(-1)
	if !issuedAt.IsZero() {
		elapsed := s.now().Sub(issuedAt).Milliseconds()
		if elapsed < 0 {
			elapsed = 0
		}
		if elapsed > maxPoWSolveMs {
			elapsed = maxPoWSolveMs
		}
		serverElapsedMs = elapsed
		solveMs = elapsed
	} else if req.Signals != nil && req.Signals.SolveMs > 0 {
		solveMs = req.Signals.SolveMs
		if solveMs > maxPoWSolveMs {
			solveMs = maxPoWSolveMs
		}
	}

	isTor, _, _ := torProvenance(r)
	uaClass := analytics.ClassifyUA(r.UserAgent(), r.Header, r.Proto, meta.JA4)
	assessment := EvaluateHeadlessSignalsWithOptions(req.Signals, r.UserAgent(), solvedDiff, serverElapsedMs, isTor && cfg.TorRFPTolerance)

	// Reject known bots, CLI/headless libraries, and empty UAs outright from
	// receiving a clearance cookie even when pow.headless_action is left at
	// default "log" (unless explicitly exempted by allow_cidrs / allow_ua).
	if class.ExemptReason != "allow_cidr" && class.ExemptReason != "allow_ua" {
		if uaClass.Class == analytics.UAClassKnownBot || uaClass.Class == analytics.UAClassCLILibrary || uaClass.Class == analytics.UAClassEmpty {
			reason := "pow_reject:" + uaClass.Class
			s.recordDecision(host, "drop", reason)
			analytics.RecordShield(r, analytics.ShieldSignal{
				Action:          "drop",
				Reason:          reason,
				HeadlessScore:   assessment.Score,
				HeadlessSignals: assessment.Signals,
				PoWSolveMs:      solveMs,
			})
			if cfg.EffectiveMode() == ModeEnforce {
				writeShieldJSON(w, http.StatusForbidden, map[string]any{
					"error":          "bot_challenge_rejected",
					"ua_class":       uaClass.Class,
					"headless_score": assessment.Score,
				})
				return
			}
			monitorWouldReject = true
		} else if uaClass.Class == analytics.UAClassSpoofed && !isTor {
			spoofedWithHeadless := assessment.Score >= 20
			spoofedHeaderContradiction := hasUAMismatchFlag(uaClass.MismatchFlags, analytics.FlagSecCHOnFirefox) ||
				(hasUAMismatchFlag(uaClass.MismatchFlags, analytics.FlagMissingSecCHUA) &&
					hasUAMismatchFlag(uaClass.MismatchFlags, analytics.FlagJA4UAMismatch))
			if spoofedWithHeadless || spoofedHeaderContradiction {
				reason := "pow_reject:spoofed"
				if spoofedWithHeadless {
					reason = "pow_reject:spoofed_headless"
				}
				s.recordDecision(host, "drop", reason)
				analytics.RecordShield(r, analytics.ShieldSignal{
					Action:          "drop",
					Reason:          reason,
					HeadlessScore:   assessment.Score,
					HeadlessSignals: assessment.Signals,
					PoWSolveMs:      solveMs,
				})
				if cfg.EffectiveMode() == ModeEnforce {
					writeShieldJSON(w, http.StatusForbidden, map[string]any{
						"error":          "spoofed_challenge_rejected",
						"reason":         reason,
						"headless_score": assessment.Score,
					})
					return
				}
				monitorWouldReject = true
			}
		}
	}

	threshold := cfg.PoW.HeadlessThreshold
	if threshold <= 0 {
		threshold = defaultHeadlessThreshold
	}
	headlessAction := strings.ToLower(strings.TrimSpace(cfg.PoW.HeadlessAction))
	if headlessAction == "" {
		headlessAction = HeadlessActionLog
	}
	if cfg.UnderAttack && headlessAction == HeadlessActionLog {
		headlessAction = HeadlessActionDrop
	}

	if assessment.Score >= threshold {
		suspKey := suspicionKey(cfgDomain, clientIP)
		switch headlessAction {
		case HeadlessActionDrop:
			s.recordDecision(host, "drop", "headless_pow")
			analytics.RecordShield(r, analytics.ShieldSignal{
				Action:          "drop",
				Reason:          "headless_pow",
				HeadlessScore:   assessment.Score,
				HeadlessSignals: assessment.Signals,
				PoWSolveMs:      solveMs,
			})
			if cfg.EffectiveMode() == ModeEnforce {
				writeShieldJSON(w, http.StatusForbidden, map[string]any{
					"error":          "headless_blocked",
					"headless_score": assessment.Score,
				})
				return
			}

		case HeadlessActionBumpPoW:
			bonus := cfg.PoW.HeadlessPoWBonus
			if bonus == 0 {
				bonus = defaultHeadlessPoWBonus
			}
			s.suspicion.Mark(suspKey, bonus, false, 15*time.Minute, s.now())
			bumpedDiff := s.effectivePoWDifficulty(r, host, cfgDomain, clientIP, meta, cfg)
			if solvedDiff < bumpedDiff {
				retryPayload, mkErr := s.makeChallengeForClient(host, cfgDomain, clientIP, bindKey, uaFamily, bumpedDiff)
				s.recordDecision(host, "pow_challenge", "headless_bump_pow")
				analytics.RecordShield(r, analytics.ShieldSignal{
					Action:          "challenge",
					Reason:          "headless_bump_pow",
					HeadlessScore:   assessment.Score,
					HeadlessSignals: assessment.Signals,
					PoWSolveMs:      solveMs,
				})
				if mkErr == nil && cfg.EffectiveMode() == ModeEnforce {
					writeShieldJSON(w, http.StatusConflict, map[string]any{
						"error":           "higher_difficulty_required",
						"headless_score":  assessment.Score,
						"retry_challenge": retryPayload,
					})
					return
				}
			}

		case HeadlessActionStrictRateLimit:
			s.suspicion.Mark(suspKey, 0, true, 15*time.Minute, s.now())
		}
	}

	// Verify solved difficulty satisfies current effective difficulty (prevents
	// redeeming pre-fetched low-difficulty challenges after UnderAttack or bump).
	requiredDiff := s.effectivePoWDifficulty(r, host, cfgDomain, clientIP, meta, cfg)
	if solvedDiff < requiredDiff && cfg.EffectiveMode() == ModeEnforce {
		retryPayload, mkErr := s.makeChallengeForClient(host, cfgDomain, clientIP, bindKey, uaFamily, requiredDiff)
		if mkErr == nil {
			s.recordDecision(host, "pow_challenge", "difficulty_escalated")
			writeShieldJSON(w, http.StatusConflict, map[string]any{
				"error":           "higher_difficulty_required",
				"headless_score":  assessment.Score,
				"retry_challenge": retryPayload,
			})
			return
		}
	}

	ttl := cfg.PoW.ClearanceTTL
	if ttl <= 0 {
		ttl = time.Duration(defaultClearanceTTLHours) * time.Hour
	}
	signed := s.signer.SignClearanceCookieWithMeta(host, uaFamily, bindKey, solvedDiff, assessment.Score, assessment.Signals, s.now(), ttl)
	SetSignedCookie(w, DefaultClearanceCookieName, signed, int(ttl.Seconds()))

	s.recordDecision(host, "pow_verify", "passed")
	if !monitorWouldReject {
		analytics.RecordShield(r, analytics.ShieldSignal{
			Action:          "pow_passed",
			Reason:          "verified",
			HeadlessScore:   assessment.Score,
			HeadlessSignals: assessment.Signals,
			PoWSolveMs:      solveMs,
		})
	}
	writeShieldJSON(w, http.StatusOK, map[string]any{
		"verified":       true,
		"headless_score": assessment.Score,
	})
}

func hasUAMismatchFlag(flags []string, target string) bool {
	for _, f := range flags {
		if f == target {
			return true
		}
	}
	return false
}

func (s *Shield) verifyPrivacyPassHeaders(r *http.Request, host string, cfg PrivacyPassConfig) bool {
	if s.privacyPass == nil || !HasPrivateTokenHeader(r) {
		return false
	}
	attempts := 0
	for _, authHdr := range r.Header.Values("Authorization") {
		if _, ok := extractPrivateTokenFromHeader(authHdr); !ok {
			continue
		}
		if attempts >= maxPrivacyPassAuthHeaders {
			break
		}
		attempts++
		if _, err := s.privacyPass.VerifyAuthorizationHeader(r.Context(), authHdr, host, cfg); err == nil {
			return true
		}
	}
	return false
}

func (s *Shield) verifyClearance(r *http.Request, host, clientIP, asn string, cfg *DomainShieldConfig) (ClearanceClaims, bool) {
	if s.signer == nil {
		return ClearanceClaims{}, false
	}
	c, err := r.Cookie(DefaultClearanceCookieName)
	if err != nil || c.Value == "" {
		return ClearanceClaims{}, false
	}
	uaFamily := ExtractUAFamily(r.UserAgent())
	bindMode := ResolveCookieBinding(cfg.PoW.CookieBinding, cfg.PoW.BindIPPrefix)
	bindKey := CookieBindingKey(bindMode, clientIP, asn)
	bindRequired := bindMode != CookieBindNone

	claims, err := s.signer.VerifyClearanceCookie(c.Value, host, uaFamily, bindKey, bindRequired, s.now())
	if err != nil {
		return ClearanceClaims{}, false
	}

	cfgDomain := strings.ToLower(strings.TrimSpace(cfg.Domain))
	if cfgDomain == "" {
		cfgDomain = host
	}

	// Enforce current UnderAttack minimum difficulty and HeadlessActionDrop policy
	// so previously issued clearances cannot survive emergency policy escalation.
	if cfg.EffectiveMode() == ModeEnforce {
		if cfg.UnderAttack {
			baseDiff := cfg.PoW.Difficulty
			if baseDiff == 0 {
				baseDiff = defaultPoWDifficulty
			}
			uaAdd := cfg.UnderAttackPoWBonus
			if uaAdd == 0 {
				uaAdd = defaultUnderAttackAdd
			}
			minDiff := int(baseDiff) + int(uaAdd)
			if minDiff > maxPoWDifficultyCap {
				minDiff = maxPoWDifficultyCap
			}
			if int(claims.Difficulty) < minDiff {
				return ClearanceClaims{}, false
			}
		}
		headlessAction := strings.ToLower(strings.TrimSpace(cfg.PoW.HeadlessAction))
		if cfg.UnderAttack && (headlessAction == "" || headlessAction == HeadlessActionLog) {
			headlessAction = HeadlessActionDrop
		}
		threshold := cfg.PoW.HeadlessThreshold
		if threshold <= 0 {
			threshold = defaultHeadlessThreshold
		}
		if headlessAction == HeadlessActionDrop && claims.HeadlessScore >= threshold {
			return ClearanceClaims{}, false
		}
	}

	// Track cross-IP / cross-ASN clearance cookie replay; fail closed in ModeEnforce.
	if s.replayTracker != nil {
		_, _, replayed := s.replayTracker.RecordAndCheck(c.Value, clientIP, asn, s.now())
		if replayed {
			analytics.RecordShield(r, analytics.ShieldSignal{
				Action:          "challenge",
				Reason:          "clearance_cookie_replay",
				HeadlessScore:   85,
				HeadlessSignals: []string{"clearance_cookie_replay"},
			})
			if cfg.EffectiveMode() == ModeEnforce {
				s.suspicion.Mark(suspicionKey(cfgDomain, clientIP), defaultHeadlessPoWBonus, true, 15*time.Minute, s.now())
				return ClearanceClaims{}, false
			}
		}
	}
	return claims, true
}

func (s *Shield) handleClearanceStatus(w http.ResponseWriter, r *http.Request, host, cfgDomain, clientIP string, meta RequestMeta, cfg *DomainShieldConfig) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeShieldJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if cfg == nil || !cfg.PoW.Enabled || s.signer == nil {
		writeShieldJSON(w, http.StatusNotFound, map[string]string{"error": "pow_disabled"})
		return
	}

	class := Classify(r, cfg)
	if class.Drop {
		s.recordDecisionWithAnalytics(r, host, "drop", class.DropReason, "")
		if cfg.EffectiveMode() == ModeEnforce {
			writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
	}

	ttl := cfg.PoW.ClearanceTTL
	if ttl <= 0 {
		ttl = time.Duration(defaultClearanceTTLHours) * time.Hour
	}
	ttlSeconds := int(ttl.Seconds())

	claims, valid := s.verifyClearance(r, host, clientIP, meta.ASN, cfg)
	if !valid {
		writeShieldJSON(w, http.StatusOK, map[string]any{
			"valid":             false,
			"remaining_seconds": 0,
			"ttl_seconds":       ttlSeconds,
			"renewed":           false,
		})
		return
	}

	now := s.now()
	remaining := claims.ExpiresAt.Sub(now)
	if remaining < 0 {
		remaining = 0
	}

	headlessThresh := cfg.PoW.HeadlessThreshold
	if headlessThresh <= 0 {
		headlessThresh = defaultHeadlessThreshold
	}
	var (
		powBonus uint8
		strictRL bool
	)
	if s.suspicion != nil {
		powBonus, strictRL = s.suspicion.Get(suspicionKey(cfgDomain, clientIP), now)
	}
	mitBlocked := false
	if ms := s.mitigations.Load(); ms != nil {
		uaClass := analytics.ClassifyUA(r.UserAgent(), r.Header, r.Proto, meta.JA4)
		if rule, matched := ms.Match(host, MitigationContext{
			ClientIP: clientIP,
			Subnet:   IPPrefix(clientIP),
			ASN:      meta.ASN,
			JA4:      meta.JA4,
			Country:  meta.Country,
			UAClass:  uaClass.Class,
		}, now); matched {
			switch rule.Action {
			case MitigationChallenge, MitigationRateLimit, MitigationBumpPoW:
				mitBlocked = true
			}
		}
	}
	isTor, _, _ := torProvenance(r)
	torChallenge := isTor && strings.EqualFold(strings.TrimSpace(cfg.TorExitPolicy), TorPolicyChallenge)

	eligible := !cfg.UnderAttack &&
		cfg.PoW.Enabled &&
		claims.HeadlessScore < headlessThresh &&
		powBonus == 0 &&
		!strictRL &&
		!mitBlocked &&
		!torChallenge

	renewed := false
	if eligible && remaining > 0 && remaining < ttl/2 {
		refreshed := s.signer.SignClearanceCookieWithMeta(
			claims.Domain,
			claims.UAFamily,
			claims.IPPrefix,
			claims.Difficulty,
			claims.HeadlessScore,
			claims.HeadlessSignals,
			now,
			ttl,
		)
		SetSignedCookie(w, DefaultClearanceCookieName, refreshed, ttlSeconds)
		renewed = true
		remaining = ttl
	}

	writeShieldJSON(w, http.StatusOK, map[string]any{
		"valid":             true,
		"remaining_seconds": int(remaining.Seconds()),
		"ttl_seconds":       ttlSeconds,
		"renewed":           renewed,
	})
}

func (s *Shield) maybeRenewClearance(w http.ResponseWriter, r *http.Request, cfg *DomainShieldConfig, class Classification, secState *reqSecurityState, claims ClearanceClaims) {
	if s.signer == nil || cfg == nil || secState == nil {
		return
	}
	if cfg.UnderAttack || secState.powBonus != 0 || secState.strictRL || secState.forcePoW || !cfg.PoW.Enabled || class.IsStatic {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return
	}
	headlessThresh := cfg.PoW.HeadlessThreshold
	if headlessThresh <= 0 {
		headlessThresh = defaultHeadlessThreshold
	}
	if claims.HeadlessScore >= headlessThresh {
		return
	}
	ttl := cfg.PoW.ClearanceTTL
	if ttl <= 0 {
		ttl = time.Duration(defaultClearanceTTLHours) * time.Hour
	}
	now := s.now()
	remaining := claims.ExpiresAt.Sub(now)
	if remaining <= 0 || remaining >= ttl/2 {
		return
	}
	refreshed := s.signer.SignClearanceCookieWithMeta(
		claims.Domain,
		claims.UAFamily,
		claims.IPPrefix,
		claims.Difficulty,
		claims.HeadlessScore,
		claims.HeadlessSignals,
		now,
		ttl,
	)
	SetSignedCookie(w, DefaultClearanceCookieName, refreshed, int(ttl.Seconds()))
}

func suspicionKey(host, clientIP string) string {
	return host + "|" + IPPrefix(clientIP)
}

func (s *Shield) serveChallenge(w http.ResponseWriter, r *http.Request, host string, cfg *DomainShieldConfig) {
	markShieldGenerator(r)
	if cfg != nil && cfg.PrivacyPass.Enabled && s.privacyPass != nil {
		if wwwAuth := s.privacyPass.WWWAuthenticateHeader(host, cfg.PrivacyPass); wwwAuth != "" {
			w.Header().Set("WWW-Authenticate", wwwAuth)
		}
	}
	statusCode := cfg.PoW.ChallengeHTTPCode
	if statusCode == 0 {
		statusCode = defaultChallengeHTTPCode
	}
	traceID := r.Header.Get("X-Trace-Id")
	if traceID == "" {
		traceID = w.Header().Get("X-Trace-Id")
	}
	if s.themes != nil && wantsHTML(r) {
		if err := s.themes.RenderChallenge(w, statusCode, cfg.Theme, traceID, r.URL.RequestURI(), cfg.ClientConfig()); err == nil {
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Flaron-Shield-Challenge", "1")
	writeShieldJSON(w, statusCode, map[string]string{
		"error":    "verification_required",
		"trace_id": traceID,
	})
}

func (s *Shield) serveRateLimit(w http.ResponseWriter, r *http.Request, cfg *DomainShieldConfig, retryAfter int) {
	markShieldGenerator(r)
	if retryAfter <= 0 {
		retryAfter = int(defaultRetryAfter.Seconds())
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	w.Header().Set("Cache-Control", "no-store")

	traceID := r.Header.Get("X-Trace-Id")
	if traceID == "" {
		traceID = w.Header().Get("X-Trace-Id")
	}

	if s.themes != nil && wantsHTML(r) {
		if err := s.themes.RenderRateLimit(w, cfg.Theme, traceID, r.URL.RequestURI(), retryAfter, cfg.ClientConfig()); err == nil {
			return
		}
	}
	writeShieldJSON(w, http.StatusTooManyRequests, map[string]any{
		"error":       "rate_limit_exceeded",
		"retry_after": retryAfter,
		"trace_id":    traceID,
	})
}

func (s *Shield) recordDecision(domain, action, reason string) {
	if s.onDecision != nil {
		s.onDecision(domain, action, reason)
	}
}

func (s *Shield) recordDecisionWithAnalytics(r *http.Request, domain, action, reason, ruleID string) {
	s.recordDecision(domain, action, reason)
	analytics.RecordShield(r, analytics.ShieldSignal{
		Action: action,
		Reason: reason,
		RuleID: ruleID,
	})
}

func scrubIngressHeaders(r *http.Request) {
	for k := range r.Header {
		lower := strings.ToLower(k)
		if lower == "x-flaron-auth" ||
			strings.HasPrefix(lower, "x-flaron-shield-") ||
			strings.HasPrefix(lower, "x-flaron-headless-") ||
			strings.HasPrefix(lower, "x-away-") ||
			strings.HasPrefix(lower, "x-tls-fingerprint-") {
			r.Header.Del(k)
		}
	}
}

func extractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func isUpgradeRequest(r *http.Request) bool {
	return r != nil && strings.TrimSpace(r.Header.Get("Upgrade")) != ""
}

func shouldInjectSPABridge(r *http.Request, cfg *DomainShieldConfig, class Classification) bool {
	return cfg != nil &&
		cfg.Auth.InjectSPABridge &&
		cfg.EffectiveMode() == ModeEnforce &&
		!class.IsStatic &&
		r.Method == http.MethodGet &&
		wantsHTML(r)
}

func serveWithScripts(w http.ResponseWriter, r *http.Request, next http.Handler, scriptSrcs ...string) {
	if len(scriptSrcs) == 0 || isUpgradeRequest(r) {
		next.ServeHTTP(w, r)
		return
	}
	r2 := *r
	r2.Header = r.Header.Clone()
	prepareAcceptEncodingForInjection(&r2)
	inj := newHTMLScriptInjector(w, scriptSrcs...)
	next.ServeHTTP(inj, &r2)
	inj.finish()
}

func wantsHTML(r *http.Request) bool {
	if isUpgradeRequest(r) {
		return false
	}
	if dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))); dest != "" && dest != "document" && dest != "iframe" {
		return false
	}
	if mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode"))); mode != "" && mode != "navigate" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Requested-With")), "xmlhttprequest") {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if accept == "" {
		return true
	}
	return strings.Contains(accept, "text/html") || strings.Contains(accept, "*/*")
}

func markShieldGenerator(r *http.Request) {
	if state := pipeline.FromContext(r.Context()); state != nil {
		state.MarkCurrent("shield")
	}
}

func torProvenance(r *http.Request) (isTor, isExit, isOnion bool) {
	if r == nil {
		return false, false, false
	}
	switch strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderFlaronTor))) {
	case "exit":
		return true, true, false
	case "onion":
		return true, false, true
	default:
		return false, false, false
	}
}

type torRPMBucket struct {
	count   int
	resetAt time.Time
}

func (s *Shield) allowTorRPM(domain, clientIP string, rpm int) bool {
	if rpm <= 0 {
		return true
	}
	now := s.now()
	key := domain + "|" + clientIP

	s.torRLMu.Lock()
	defer s.torRLMu.Unlock()
	if len(s.torRLBuckets) > 16384 {
		for k, b := range s.torRLBuckets {
			if now.After(b.resetAt) {
				delete(s.torRLBuckets, k)
			}
		}
		if len(s.torRLBuckets) > 16384 {
			for k := range s.torRLBuckets {
				delete(s.torRLBuckets, k)
				break
			}
		}
	}
	b, ok := s.torRLBuckets[key]
	if !ok || now.After(b.resetAt) {
		s.torRLBuckets[key] = &torRPMBucket{count: 1, resetAt: now.Add(time.Minute)}
		return true
	}
	if b.count >= rpm {
		return false
	}
	b.count++
	return true
}
