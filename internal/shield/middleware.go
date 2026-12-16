package shield

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/pipeline"
)

const (
	maxPoWVerifyBodyBytes = 4 * 1024
	defaultAdaptiveLoad   = 120 // challenges/min threshold for adaptive PoW difficulty
)

type classCtxKeyType struct{}

var classCtxKey = classCtxKeyType{}

// DecisionObserver receives telemetry for Shield decisions (e.g. Prometheus counters).
type DecisionObserver func(domain, action, reason string)

// Config configures the unified Shield protection middleware.
type Config struct {
	Store          *Store
	Verifier       *OriginVerifier
	Limiter        *RateLimiter
	PoW            ChallengeEngine
	Themes         ThemeProvider
	ClusterSecret  []byte
	Logger         *slog.Logger
	NowFunc        func() time.Time
	OnDecision     DecisionObserver
	AdaptiveLoadPM int
}

// Shield coordinates bot/scraper drops, verified auth bypass, global/tiered unauth
// rate limiting, built-in /_edge/* endpoints, and configurable JS PoW challenges.
type Shield struct {
	store          *Store
	verifier       *OriginVerifier
	limiter        *RateLimiter
	pow            ChallengeEngine
	themes         ThemeProvider
	signer         *CookieSigner
	logger         *slog.Logger
	now            func() time.Time
	onDecision     DecisionObserver
	adaptiveLoadPM int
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
	store.OnChange(limiter.SyncDomain)

	powEngine := cfg.PoW
	if powEngine == nil {
		powEngine = NewPoWEngine(PoWConfig{
			Secret:  deriveSubkey(cfg.ClusterSecret, "flaron-shield-pow-v1"),
			NowFunc: nowFn,
		})
	}
	adaptiveLoad := cfg.AdaptiveLoadPM
	if adaptiveLoad <= 0 {
		adaptiveLoad = defaultAdaptiveLoad
	}

	return &Shield{
		store:          store,
		verifier:       cfg.Verifier,
		limiter:        limiter,
		pow:            powEngine,
		themes:         cfg.Themes,
		signer:         NewCookieSigner(cfg.ClusterSecret),
		logger:         logger,
		now:            nowFn,
		onDecision:     cfg.OnDecision,
		adaptiveLoadPM: adaptiveLoad,
	}
}

// Store returns the Shield domain configuration store.
func (s *Shield) Store() *Store { return s.store }

// IngressMiddleware is the pre-cache Shield pipeline stage:
//  1. Scrub spoofable ingress headers (X-Flaron-Auth, X-Away-*, X-TLS-Fingerprint-*)
//  2. Handle built-in /_edge/* endpoints (verify-session, make-challenge, verify, assets)
//  3. Classify request & drop known AI scrapers / denied UAs
//  4. Verify logged-in auth (signed cookie fast-path or origin-verified rule) -> context
//  5. Enforce global + tiered + per-IP unauthenticated rate limits (friendly 429)
//  6. Enforce PoW before cache when ChallengeBeforeCache is enabled
func (s *Shield) IngressMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scrubIngressHeaders(r)

		host := strings.ToLower(myhttp.StripPort(r.Host))
		reqPath := cleanPath(r.URL.Path)

		cfg, ok := s.store.Get(host)
		if !ok || !cfg.Enabled {
			if isShieldEdgePath(reqPath) {
				markShieldGenerator(r)
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		clientIP := extractClientIP(r)

		// Built-in zero-sidecar endpoints.
		if s.handleEdgeEndpoint(w, r, host, clientIP, reqPath, cfg) {
			return
		}

		// Classify request (exemptions & hard drops).
		class := Classify(r, cfg)
		ctx := context.WithValue(r.Context(), classCtxKey, class)
		r = r.WithContext(ctx)

		if class.Drop {
			s.recordDecision(host, "drop", class.DropReason)
			if cfg.EffectiveMode() == ModeEnforce {
				markShieldGenerator(r)
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			s.logger.Info("shield monitor: would drop request",
				"domain", host, "ip", clientIP, "path", reqPath, "reason", class.DropReason)
		}

		// Verified authentication check.
		authState := s.AuthenticateRequest(w, r, host, clientIP, cfg)
		if authState.Authenticated {
			r = r.WithContext(WithAuthState(r.Context(), authState))
			s.recordDecision(host, "auth_bypass", authState.Source)
			next.ServeHTTP(w, r)
			return
		}

		// Global + tiered + per-IP unauthenticated rate limit.
		if !class.ExemptRateLimit && cfg.RateLimit.Enabled {
			allowed, reason, retryAfter := s.limiter.Allow(host, clientIP, reqPath, r.URL.RawQuery, &cfg.RateLimit)
			if !allowed {
				s.recordDecision(host, "rate_limit", reason)
				if cfg.EffectiveMode() == ModeEnforce {
					s.serveRateLimit(w, r, cfg, retryAfter)
					return
				}
				s.logger.Info("shield monitor: would rate limit request",
					"domain", host, "ip", clientIP, "path", reqPath, "reason", reason)
			}
		}

		// Optional pre-cache PoW enforcement.
		if cfg.PoW.Enabled && cfg.PoW.ChallengeBeforeCache && !class.ExemptPoW {
			if !s.hasValidClearance(r, host, clientIP, cfg) {
				s.recordDecision(host, "pow_challenge", "pre_cache")
				if cfg.EffectiveMode() == ModeEnforce {
					s.serveChallenge(w, r, cfg)
					return
				}
				s.logger.Info("shield monitor: would challenge request (pre-cache)",
					"domain", host, "ip", clientIP, "path", reqPath)
			}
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
			next.ServeHTTP(w, r)
			return
		}

		class, hasClass := r.Context().Value(classCtxKey).(Classification)
		if !hasClass {
			class = Classify(r, cfg)
		}
		if class.ExemptPoW {
			next.ServeHTTP(w, r)
			return
		}

		clientIP := extractClientIP(r)
		if s.hasValidClearance(r, host, clientIP, cfg) {
			s.recordDecision(host, "pow_pass", "clearance_cookie")
			next.ServeHTTP(w, r)
			return
		}

		s.recordDecision(host, "pow_challenge", "post_cache")
		if cfg.EffectiveMode() == ModeEnforce {
			s.serveChallenge(w, r, cfg)
			return
		}
		s.logger.Info("shield monitor: would challenge request (post-cache)",
			"domain", host, "ip", clientIP, "path", r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

func (s *Shield) handleEdgeEndpoint(w http.ResponseWriter, r *http.Request, host, clientIP, reqPath string, cfg *DomainShieldConfig) bool {
	switch {
	case reqPath == EndpointVerifySession:
		markShieldGenerator(r)
		s.handleVerifySession(w, r, host, clientIP, cfg)
		return true

	case reqPath == EndpointMakeChallenge:
		markShieldGenerator(r)
		s.handleMakeChallenge(w, r, host, clientIP, cfg)
		return true

	case reqPath == EndpointVerifyChallenge:
		markShieldGenerator(r)
		s.handleVerifyChallenge(w, r, host, clientIP, cfg)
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

	case reqPath == "/_edge/shield" || strings.HasPrefix(reqPath, "/_edge/shield/"):
		markShieldGenerator(r)
		http.NotFound(w, r)
		return true
	}
	return false
}

func isShieldEdgePath(reqPath string) bool {
	return reqPath == EndpointVerifySession ||
		reqPath == "/_edge/shield" ||
		strings.HasPrefix(reqPath, "/_edge/shield/")
}

func (s *Shield) handleMakeChallenge(w http.ResponseWriter, r *http.Request, host, clientIP string, cfg *DomainShieldConfig) {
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

	diff := cfg.PoW.Difficulty
	if diff == 0 {
		diff = defaultPoWDifficulty
	}
	if cfg.PoW.MaxDifficulty > diff {
		diff = s.pow.AdaptiveDifficulty(host, diff, cfg.PoW.MaxDifficulty, s.adaptiveLoadPM)
	}

	ipKey := ""
	if cfg.PoW.BindIPPrefix {
		ipKey = IPPrefix(clientIP)
	}
	uaFamily := ExtractUAFamily(r.UserAgent())

	payload, err := s.pow.MakeChallenge(host, ipKey, uaFamily, diff)
	if err != nil {
		s.logger.Error("shield make-challenge failed", "domain", host, "error", err)
		writeShieldJSON(w, http.StatusInternalServerError, map[string]string{"error": "challenge_error"})
		return
	}
	s.recordDecision(host, "pow_issued", strconv.Itoa(int(diff)))
	writeShieldJSON(w, http.StatusOK, payload)
}

type verifyChallengeRequest struct {
	Token          string `json:"token"`
	ChallengeToken string `json:"challenge_token"`
}

func (s *Shield) handleVerifyChallenge(w http.ResponseWriter, r *http.Request, host, clientIP string, cfg *DomainShieldConfig) {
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

	r.Body = http.MaxBytesReader(w, r.Body, maxPoWVerifyBodyBytes)
	var req verifyChallengeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeShieldJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}

	ipKey := ""
	if cfg.PoW.BindIPPrefix {
		ipKey = IPPrefix(clientIP)
	}
	uaFamily := ExtractUAFamily(r.UserAgent())

	ok, err := s.pow.VerifySolution(host, ipKey, uaFamily, req.Token, req.ChallengeToken)
	if err != nil || !ok {
		s.recordDecision(host, "pow_verify", "rejected")
		writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "invalid_solution"})
		return
	}

	ttl := cfg.PoW.ClearanceTTL
	if ttl <= 0 {
		ttl = time.Duration(defaultClearanceTTLHours) * time.Hour
	}
	signed := s.signer.SignClearanceCookie(host, uaFamily, ipKey, s.now(), ttl)
	SetSignedCookie(w, DefaultClearanceCookieName, signed, int(ttl.Seconds()))

	s.recordDecision(host, "pow_verify", "passed")
	writeShieldJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

func (s *Shield) hasValidClearance(r *http.Request, host, clientIP string, cfg *DomainShieldConfig) bool {
	if s.signer == nil {
		return false
	}
	c, err := r.Cookie(DefaultClearanceCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	uaFamily := ExtractUAFamily(r.UserAgent())
	ipKey := ""
	if cfg.PoW.BindIPPrefix {
		ipKey = IPPrefix(clientIP)
	}
	_, err = s.signer.VerifyClearanceCookie(c.Value, host, uaFamily, ipKey, cfg.PoW.BindIPPrefix, s.now())
	return err == nil
}

func (s *Shield) serveChallenge(w http.ResponseWriter, r *http.Request, cfg *DomainShieldConfig) {
	markShieldGenerator(r)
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

func scrubIngressHeaders(r *http.Request) {
	for k := range r.Header {
		lower := strings.ToLower(k)
		if lower == "x-flaron-auth" ||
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

func wantsHTML(r *http.Request) bool {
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
