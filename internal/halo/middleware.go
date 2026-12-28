package halo

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
)

//go:embed assets/pw-meter.js
var pwMeterJS []byte

// markGenerator records halo as the generating middleware for the pipeline
// state attached to r. Safe to call when no pipeline state is present.
func markGenerator(r *http.Request) {
	if state := pipeline.FromContext(r.Context()); state != nil {
		state.MarkCurrent("halo")
	}
}

const (
	haloUserHeader   = "X-Halo-User"
	haloUserIDHeader = "X-Halo-User-ID"
	haloEmailHeader  = "X-Halo-Email"
	haloRolesHeader  = "X-Halo-Roles"
	haloGroupsHeader = "X-Halo-Groups"
	haloRealmHeader  = "X-Halo-Realm"

	defaultTTLDays = 365

	// Canonical flat /.edge/ Halo endpoints (zero /__halo/* legacy aliases).
	EndpointLogin                  = "/.edge/login"
	EndpointLogout                 = "/.edge/logout"
	EndpointRegister               = "/.edge/register"
	EndpointForgot                 = "/.edge/forgot"
	EndpointReset                  = "/.edge/reset"
	EndpointVerify                 = "/.edge/verify"
	EndpointMagic                  = "/.edge/magic"
	EndpointMFA                    = "/.edge/mfa"
	EndpointAccount                = "/.edge/account"
	EndpointAdmin                  = "/.edge/admin"
	EndpointWebAuthnLoginBegin     = "/.edge/webauthn/login/begin"
	EndpointWebAuthnLoginFinish    = "/.edge/webauthn/login/finish"
	EndpointWebAuthnRegisterBegin  = "/.edge/webauthn/register/begin"
	EndpointWebAuthnRegisterFinish = "/.edge/webauthn/register/finish"
	EndpointWebAuthnReAuthBegin    = "/.edge/webauthn-reauth-begin"
	EndpointWebAuthnReAuthFinish   = "/.edge/webauthn-reauth-finish"
	EndpointDevice                 = "/.edge/device"
	EndpointDeviceStatus           = "/.edge/device-status"
	EndpointDeviceClaim            = "/.edge/device-claim"
	EndpointJWKS                   = "/.edge/jwks.json"
	EndpointWellKnownJWKS          = "/.well-known/jwks.json"
	EndpointWellKnownOIDC          = "/.well-known/openid-configuration"
	EndpointOIDCAuthorize          = "/.edge/oidc-authorize"
	EndpointOIDCToken              = "/.edge/oidc-token"
	EndpointOIDCUserInfo           = "/.edge/oidc-userinfo"
	EndpointOIDCRevoke             = "/.edge/oidc-revoke"
	EndpointOIDCLogout             = "/.edge/oidc-logout"
	EndpointPWMeterJS              = "/.edge/pw-meter.js"
	EndpointAssetsPrefix           = "/.edge/halo-assets/"
)

// RouteContext carries resolved domain, realm, and authenticated session context
// to pluggable M3/M4 Halo flow/account/WebAuthn/TOTP handlers.
type RouteContext struct {
	Host          string
	CanonicalPath string
	Config        *pb.HaloConfig
	Realm         *pb.HaloRealm
	User          *pb.HaloUserRecord
	Session       *SessionClaimsV2
	LegacyUser    string
	Middleware    *Middleware
}

// RouteHandler handles a canonical Halo endpoint dispatched by Middleware.
type RouteHandler func(w http.ResponseWriter, r *http.Request, rc *RouteContext)

// AuditEvent captures a structured Halo AAA security/auth audit event.
type AuditEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Event     string    `json:"event"`
	RealmID   string    `json:"realm_id,omitempty"`
	Domain    string    `json:"domain,omitempty"`
	UserID    string    `json:"user_id,omitempty"`
	Username  string    `json:"username,omitempty"`
	Email     string    `json:"email,omitempty"`
	IPAddress string    `json:"ip_address,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail,omitempty"`
}

// AuditRecorderFunc records Halo authentication & account security events.
type AuditRecorderFunc func(ev AuditEvent)

// FormGateVerifierFunc validates a Shield Form-Gate token in-process.
type FormGateVerifierFunc func(domain, clientIP, token string) error

// PrivacyPassCallbackFunc optionally checks whether a request holds valid Privacy Pass clearance.
type PrivacyPassCallbackFunc func(r *http.Request) bool

// Middleware gates or enriches requests with per-domain / realm Halo authentication,
// short-lived JWS identity headers, JWKS publishing, and edge RBAC path rules.
type Middleware struct {
	store      *Store
	timeFn     func() time.Time
	limiter    *rateLimiter
	hibpClient *pwstrength.HIBPClient

	hookMu              sync.RWMutex
	mutator             Mutator
	flowHandler         RouteHandler
	accountHandler      RouteHandler
	adminPortalHandler  RouteHandler
	webAuthnHandler     RouteHandler
	totpHandler         RouteHandler
	templateRenderer    any
	auditRecorder       AuditRecorderFunc
	formGateVerifier    FormGateVerifierFunc
	privacyPassCallback PrivacyPassCallbackFunc
	sovereigntyChecker  func(realm *pb.HaloRealm) (allowed bool, blockedStatus int)
	webhookEmitter      func(realmID, event string, data map[string]any)
}

// Option configures the Halo middleware.
type Option func(*Middleware)

// WithTimeFunc overrides the clock for testing.
func WithTimeFunc(fn func() time.Time) Option {
	return func(m *Middleware) { m.timeFn = fn }
}

// WithRateLimiter overrides the rate limiter for testing.
func WithRateLimiter(rl *rateLimiter) Option {
	return func(m *Middleware) { m.limiter = rl }
}

// WithMutator attaches a Raft/remote Halo Mutator.
func WithMutator(mut Mutator) Option {
	return func(m *Middleware) { m.mutator = mut }
}

// WithHIBPClient overrides the HIBP k-anonymity client (useful in tests).
func WithHIBPClient(c *pwstrength.HIBPClient) Option {
	return func(m *Middleware) {
		if c != nil {
			m.hibpClient = c
		}
	}
}

// NewMiddleware creates a Halo authentication middleware.
func NewMiddleware(store *Store, opts ...Option) *Middleware {
	m := &Middleware{
		store:      store,
		timeFn:     time.Now,
		limiter:    newRateLimiter(),
		hibpClient: pwstrength.NewHIBPClient(),
	}
	for _, o := range opts {
		o(m)
	}
	return m
}

// HIBPClient returns the configured HIBP k-anonymity client.
func (m *Middleware) HIBPClient() *pwstrength.HIBPClient {
	if m == nil {
		return nil
	}
	return m.hibpClient
}

// Store returns the backing Halo store.
func (m *Middleware) Store() *Store { return m.store }

// Now returns the current time using the configured clock.
func (m *Middleware) Now() time.Time { return m.timeFn() }

// SetMutator attaches or replaces the Halo Mutator used for session epoch bumps and writes.
func (m *Middleware) SetMutator(mut Mutator) {
	m.hookMu.Lock()
	m.mutator = mut
	m.hookMu.Unlock()
}

// Mutator returns the configured Halo Mutator, if any.
func (m *Middleware) Mutator() Mutator {
	m.hookMu.RLock()
	defer m.hookMu.RUnlock()
	return m.mutator
}

// SetFlowHandler plugs in the M3 auth-flow handler (register/forgot/reset/verify/magic/realm-login).
func (m *Middleware) SetFlowHandler(h RouteHandler) {
	m.hookMu.Lock()
	m.flowHandler = h
	m.hookMu.Unlock()
}

// SetAccountHandler plugs in the M3 self-service account handler (/.edge/account).
func (m *Middleware) SetAccountHandler(h RouteHandler) {
	m.hookMu.Lock()
	m.accountHandler = h
	m.hookMu.Unlock()
}

// SetAdminPortalHandler plugs in the delegated realm admin portal handler (/.edge/admin).
func (m *Middleware) SetAdminPortalHandler(h RouteHandler) {
	m.hookMu.Lock()
	m.adminPortalHandler = h
	m.hookMu.Unlock()
}

// SetWebAuthnHandler plugs in the M4 WebAuthn/passkey handler (/.edge/webauthn/*).
func (m *Middleware) SetWebAuthnHandler(h RouteHandler) {
	m.hookMu.Lock()
	m.webAuthnHandler = h
	m.hookMu.Unlock()
}

// SetTOTPHandler plugs in the M4 TOTP/MFA handler (/.edge/mfa).
func (m *Middleware) SetTOTPHandler(h RouteHandler) {
	m.hookMu.Lock()
	m.totpHandler = h
	m.hookMu.Unlock()
}

// SetTemplateRenderer attaches the Halo customizable page/email template renderer.
func (m *Middleware) SetTemplateRenderer(r any) {
	m.hookMu.Lock()
	m.templateRenderer = r
	m.hookMu.Unlock()
}

// TemplateRenderer returns the attached template renderer, if any.
func (m *Middleware) TemplateRenderer() any {
	m.hookMu.RLock()
	defer m.hookMu.RUnlock()
	return m.templateRenderer
}

// SetAuditRecorder registers a callback for Halo authentication audit events.
func (m *Middleware) SetAuditRecorder(fn AuditRecorderFunc) {
	m.hookMu.Lock()
	m.auditRecorder = fn
	m.hookMu.Unlock()
}

// RecordAudit emits a Halo audit event if an audit recorder is configured.
func (m *Middleware) RecordAudit(ev AuditEvent) {
	m.hookMu.RLock()
	fn := m.auditRecorder
	m.hookMu.RUnlock()
	if fn != nil {
		if ev.Timestamp.IsZero() {
			ev.Timestamp = m.timeFn().UTC()
		}
		fn(ev)
	}
}

// SetFormGateVerifier registers an in-process Shield Form-Gate token verifier.
func (m *Middleware) SetFormGateVerifier(fn FormGateVerifierFunc) {
	m.hookMu.Lock()
	m.formGateVerifier = fn
	m.hookMu.Unlock()
}

// VerifyFormGate validates a Form-Gate token when a verifier is configured.
func (m *Middleware) VerifyFormGate(domain, clientIP, token string) error {
	m.hookMu.RLock()
	fn := m.formGateVerifier
	m.hookMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(domain, clientIP, token)
}

// SetPrivacyPassCallback registers a callback queried for Privacy Pass interoperability.
func (m *Middleware) SetPrivacyPassCallback(fn PrivacyPassCallbackFunc) {
	m.hookMu.Lock()
	m.privacyPassCallback = fn
	m.hookMu.Unlock()
}

// PrivacyPassCallback returns the registered Privacy Pass callback, if any.
func (m *Middleware) PrivacyPassCallback() PrivacyPassCallbackFunc {
	m.hookMu.RLock()
	defer m.hookMu.RUnlock()
	return m.privacyPassCallback
}

// SetSovereigntyChecker registers a per-realm sovereignty gate checked before
// cookies, sessions, login, or OIDC endpoints execute on a resolved realm.
func (m *Middleware) SetSovereigntyChecker(fn func(realm *pb.HaloRealm) (allowed bool, blockedStatus int)) {
	m.hookMu.Lock()
	m.sovereigntyChecker = fn
	m.hookMu.Unlock()
}

// SetWebhookEmitter registers a callback for emitting Halo lifecycle webhook events.
func (m *Middleware) SetWebhookEmitter(fn func(realmID, event string, data map[string]any)) {
	m.hookMu.Lock()
	m.webhookEmitter = fn
	m.hookMu.Unlock()
}

// EmitWebhook emits a lifecycle webhook event when an emitter is configured.
func (m *Middleware) EmitWebhook(realmID, event string, data map[string]any) {
	m.hookMu.RLock()
	fn := m.webhookEmitter
	m.hookMu.RUnlock()
	if fn != nil {
		fn(realmID, event, data)
	}
}

// IsAuthenticatedRequest reports whether r carries a valid Halo v1 or v2 session
// for its Host. Intended for Shield's self-hosted Privacy Pass issuer gate.
func (m *Middleware) IsAuthenticatedRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	host := myhttp.NormalizeHost(r.Host)
	cfg, ok := m.store.Get(host)
	if !ok || !cfg.Enabled {
		return false
	}
	var realm *pb.HaloRealm
	if cfg.RealmId != "" {
		realm, _ = m.store.GetRealm(cfg.RealmId)
	}
	if realm != nil {
		m.hookMu.RLock()
		sovCheck := m.sovereigntyChecker
		m.hookMu.RUnlock()
		if sovCheck != nil {
			if allowed, _ := sovCheck(realm); !allowed {
				return false
			}
		}
	}
	auth := m.authenticateRequest(r, host, cfg, realm)
	return auth.authenticated
}

type authResult struct {
	authenticated bool
	legacyUser    string
	user          *pb.HaloUserRecord
	session       *SessionClaimsV2
}

// Wrap returns an http.Handler that enforces Halo auth or passthrough enrichment before calling next.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := myhttp.NormalizeHost(r.Host)
		cfg, ok := m.store.Get(host)
		if !ok || !cfg.Enabled {
			next.ServeHTTP(w, r)
			return
		}

		var realm *pb.HaloRealm
		if cfg.RealmId != "" {
			realm, _ = m.store.GetRealm(cfg.RealmId)
		}

		// 0. Per-realm sovereignty gate (fail before reading cookies/sessions/OIDC/login).
		if realm != nil {
			m.hookMu.RLock()
			sovCheck := m.sovereigntyChecker
			m.hookMu.RUnlock()
			if sovCheck != nil {
				if allowed, status := sovCheck(realm); !allowed {
					if status < 400 || status > 499 {
						status = http.StatusUnavailableForLegalReasons
					}
					markGenerator(r)
					w.Header().Set("Cache-Control", "no-store")
					w.Header().Set("X-Flaron-Sovereignty", "blocked")
					writeHaloJSON(w, status, map[string]string{"error": "realm unavailable in this jurisdiction"})
					return
				}
			}
		}

		cleanPath := cleanRequestPath(r.URL.Path)

		// 1. Public JWKS and OIDC discovery endpoints (never gated).
		if realm != nil && (cleanPath == EndpointJWKS || cleanPath == EndpointWellKnownJWKS) {
			markGenerator(r)
			ServeJWKS(w, r, realm, m.timeFn())
			return
		}
		if realm != nil && cleanPath == EndpointWellKnownOIDC {
			markGenerator(r)
			m.serveOIDCDiscovery(w, r, host, cfg, realm)
			return
		}

		// 2. Realm static theme assets under /.edge/halo-assets/<name> and pw-meter.js.
		if cleanPath == EndpointPWMeterJS {
			markGenerator(r)
			servePWMeterJS(w, r)
			return
		}
		if realm != nil && strings.HasPrefix(cleanPath, EndpointAssetsPrefix) {
			markGenerator(r)
			serveRealmAsset(w, r, realm, strings.TrimPrefix(cleanPath, EndpointAssetsPrefix))
			return
		}

		// 3. Authenticate existing session (if any).
		auth := m.authenticateRequest(r, host, cfg, realm)

		// 4. Built-in /.edge/* auth endpoints and optional per-domain root aliases.
		if canon, matched := resolveHaloEndpoint(cleanPath, cfg); matched {
			markGenerator(r)
			m.dispatchHaloEndpoint(w, r, &RouteContext{
				Host:          host,
				CanonicalPath: canon,
				Config:        cfg,
				Realm:         realm,
				User:          auth.user,
				Session:       auth.session,
				LegacyUser:    auth.legacyUser,
				Middleware:    m,
			})
			return
		}

		// Strip any client-supplied Halo identity headers (including custom realm
		// JwtHeaderName) before any next.ServeHTTP call so forged headers never
		// reach origins on passthrough/excluded paths or MintJWT failure.
		scrubHaloIdentityHeaders(r, realm)

		// 5. Excluded prefixes bypass gate enforcement (still stamp identity if logged in).
		if !hasAmbiguousPathEncoding(r) && isExcluded(cleanPath, cfg.ExcludePathPrefixes) && isExcluded(r.URL.Path, cfg.ExcludePathPrefixes) {
			if auth.authenticated {
				m.stampAuthHeaders(r, realm, auth)
			}
			next.ServeHTTP(w, r)
			return
		}

		// 6. Access mode evaluation: "gate" (default) vs "passthrough".
		passthrough := strings.EqualFold(strings.TrimSpace(cfg.Mode), "passthrough")
		matchedRules := matchProtectedRules(cleanPath, r.Method, cfg.ProtectedRules)

		if !auth.authenticated {
			if passthrough && len(matchedRules) == 0 {
				next.ServeHTTP(w, r)
				return
			}
			markGenerator(r)
			m.serveUnauthenticated(w, r, host, cfg, realm)
			return
		}

		// Authenticated: enforce ALL matched RBAC rules (every matching rule's
		// required_roles + require_mfa must be satisfied so broader rules never
		// shadow narrower/stricter rules).
		for _, rule := range matchedRules {
			if reason := checkRuleAuthorization(rule, realm, auth); reason != "" {
				markGenerator(r)
				m.RecordAudit(AuditEvent{
					Event:     "rbac_denied",
					RealmID:   cfg.RealmId,
					Domain:    host,
					UserID:    authUserID(auth),
					Username:  authUsername(auth),
					IPAddress: loginClientIP(r),
					UserAgent: r.UserAgent(),
					Outcome:   "denied",
					Detail:    reason,
				})
				serveForbidden(w, r, reason)
				return
			}
		}

		m.stampAuthHeaders(r, realm, auth)
		next.ServeHTTP(w, r)
	})
}

func (m *Middleware) authenticateRequest(r *http.Request, host string, cfg *pb.HaloConfig, realm *pb.HaloRealm) authResult {
	cname, _, _ := resolveCookieParams(r, cfg, realm, "session")
	cookie, err := r.Cookie(cname)
	if err != nil || cookie.Value == "" {
		return authResult{}
	}

	// Realm-connected mode: validate v2 session cookie.
	if realm != nil {
		signingKey := effectiveSigningKey(cfg, realm)
		claims, err := ValidateCookieV2(cookie.Value, signingKey)
		if err != nil {
			return authResult{}
		}
		if claims.RealmID != realm.Id {
			return authResult{}
		}
		// Enforce exact host binding, or strict cookie_domain scope on both request
		// host and session-issuing host when cross-subdomain SSO is configured.
		if strings.TrimSpace(realm.CookieDomain) == "" {
			if claims.Host != host {
				return authResult{}
			}
		} else {
			if !hostMatchesCookieDomain(host, realm.CookieDomain) || !hostMatchesCookieDomain(claims.Host, realm.CookieDomain) {
				return authResult{}
			}
		}
		ttlDays := int(realm.SessionTtlDays)
		if ttlDays <= 0 {
			ttlDays = int(cfg.SessionTtlDays)
		}
		if ttlDays <= 0 {
			ttlDays = defaultTTLDays
		}
		if m.timeFn().Sub(claims.IssuedAt) > time.Duration(ttlDays)*24*time.Hour {
			return authResult{}
		}
		user, ok := m.store.GetUserByID(realm.Id, claims.UserID)
		if !ok || user == nil || user.Disabled {
			return authResult{}
		}
		if claims.SessionEpoch != user.SessionEpoch {
			return authResult{}
		}
		expectedDeriv := hashDerivative(signingKey, user.PasswordHash)
		if subtle.ConstantTimeCompare([]byte(claims.HashDerivative), []byte(expectedDeriv)) != 1 {
			return authResult{}
		}
		return authResult{
			authenticated: true,
			user:          user,
			session:       &claims,
		}
	}

	// Legacy inline-user mode: validate v1 session cookie.
	domain, username, derivative, issuedAt, err := validateCookie(cookie.Value, cfg.CookieSigningKey)
	if err != nil {
		return authResult{}
	}
	if domain != host {
		return authResult{}
	}
	ttl := int(cfg.SessionTtlDays)
	if ttl <= 0 {
		ttl = defaultTTLDays
	}
	if m.timeFn().Sub(issuedAt) > time.Duration(ttl)*24*time.Hour {
		return authResult{}
	}
	for _, u := range cfg.Users {
		if u.Username == username {
			expected := hashDerivative(cfg.CookieSigningKey, u.PasswordHash)
			if subtle.ConstantTimeCompare([]byte(derivative), []byte(expected)) == 1 {
				return authResult{
					authenticated: true,
					legacyUser:    username,
				}
			}
			break
		}
	}
	return authResult{}
}

func scrubHaloIdentityHeaders(r *http.Request, realm *pb.HaloRealm) {
	if r == nil || r.Header == nil {
		return
	}
	var customJWTHeader string
	if realm != nil {
		customJWTHeader = strings.ToLower(strings.TrimSpace(realm.JwtHeaderName))
	}
	for k := range r.Header {
		lower := strings.ToLower(k)
		if strings.HasPrefix(lower, "x-halo-") || (customJWTHeader != "" && lower == customJWTHeader) {
			delete(r.Header, k)
		}
	}
}

func (m *Middleware) stampAuthHeaders(r *http.Request, realm *pb.HaloRealm, auth authResult) {
	if !auth.authenticated {
		return
	}
	if auth.user == nil {
		r.Header.Set(haloUserHeader, auth.legacyUser)
		return
	}
	u := auth.user
	uname := u.Username
	if uname == "" {
		uname = u.Email
	}
	if uname == "" {
		uname = u.Id
	}
	r.Header.Set(haloUserHeader, uname)
	r.Header.Set(haloUserIDHeader, u.Id)
	if u.Email != "" {
		r.Header.Set(haloEmailHeader, u.Email)
	}
	effRoles, effGroups := ResolveEffectiveRolesAndGroups(realm, u.Roles, u.Groups)
	if len(effRoles) > 0 {
		r.Header.Set(haloRolesHeader, strings.Join(effRoles, ","))
	}
	if len(effGroups) > 0 {
		r.Header.Set(haloGroupsHeader, strings.Join(effGroups, ","))
	}
	if realm != nil {
		r.Header.Set(haloRealmHeader, realm.Id)
		var amr []string
		if auth.session != nil {
			amr = auth.session.AMR
		}
		if len(realm.SigningKeys) > 0 {
			if tok, err := MintJWT(m.store, realm, u, amr, m.timeFn()); err == nil && tok != "" {
				hdr := strings.TrimSpace(realm.JwtHeaderName)
				if hdr == "" {
					hdr = defaultJWTHeader
				}
				r.Header.Set(hdr, tok)
			}
		}
	}
}

func (m *Middleware) dispatchHaloEndpoint(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m.hookMu.RLock()
	flowH := m.flowHandler
	acctH := m.accountHandler
	adminH := m.adminPortalHandler
	waH := m.webAuthnHandler
	totpH := m.totpHandler
	m.hookMu.RUnlock()

	switch rc.CanonicalPath {
	case EndpointLogin:
		if flowH != nil && rc.Realm != nil {
			flowH(w, r, rc)
			return
		}
		if r.Method == http.MethodPost {
			m.handleLogin(w, r, rc.Host, rc.Config, rc.Realm)
			return
		}
		if r.Method == http.MethodGet {
			nextURL := r.URL.Query().Get("next")
			if !isValidNextURL(nextURL) {
				nextURL = "/"
			}
			serveLoginFormForRequest(w, r, rc.Host, rc.Config, nextURL, http.StatusOK)
			return
		}
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)

	case EndpointLogout:
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		m.handleLogout(w, r, rc)

	case EndpointRegister, EndpointForgot, EndpointReset, EndpointVerify, EndpointMagic,
		EndpointDevice, EndpointDeviceStatus, EndpointDeviceClaim:
		if flowH != nil {
			flowH(w, r, rc)
			return
		}
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "endpoint not enabled"})

	case EndpointMFA:
		if totpH != nil {
			totpH(w, r, rc)
			return
		}
		if flowH != nil {
			flowH(w, r, rc)
			return
		}
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "mfa endpoint not enabled"})

	case EndpointAccount:
		if acctH != nil {
			acctH(w, r, rc)
			return
		}
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "account endpoint not enabled"})

	case EndpointAdmin:
		if adminH != nil {
			adminH(w, r, rc)
			return
		}
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "delegated admin portal not enabled"})

	case EndpointWebAuthnLoginBegin, EndpointWebAuthnLoginFinish,
		EndpointWebAuthnRegisterBegin, EndpointWebAuthnRegisterFinish,
		EndpointWebAuthnReAuthBegin, EndpointWebAuthnReAuthFinish:
		if waH != nil {
			waH(w, r, rc)
			return
		}
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "webauthn endpoint not enabled"})

	case EndpointOIDCAuthorize:
		m.handleOIDCAuthorize(w, r, rc)

	case EndpointOIDCToken:
		m.handleOIDCToken(w, r, rc)

	case EndpointOIDCUserInfo:
		m.handleOIDCUserInfo(w, r, rc)

	case EndpointOIDCRevoke:
		m.handleOIDCRevoke(w, r, rc)

	case EndpointOIDCLogout:
		m.handleOIDCLogout(w, r, rc)

	default:
		http.NotFound(w, r)
	}
}

func (m *Middleware) serveUnauthenticated(w http.ResponseWriter, r *http.Request, host string, cfg *pb.HaloConfig, realm *pb.HaloRealm) {
	if wantsHTML(r) {
		m.hookMu.RLock()
		flowH := m.flowHandler
		m.hookMu.RUnlock()
		if flowH != nil && realm != nil {
			loginTarget := resolveLoginActionPath(cfg)
			next := r.URL.RequestURI()
			if !isValidNextURL(next) {
				next = "/"
			}
			http.Redirect(w, r, loginTarget+"?next="+url.QueryEscape(next), http.StatusSeeOther)
			return
		}
		serveLoginFormForRequest(w, r, host, cfg, r.URL.RequestURI(), http.StatusOK)
		return
	}
	writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
}

func resolveHaloEndpoint(cleanPath string, cfg *pb.HaloConfig) (string, bool) {
	switch cleanPath {
	case EndpointLogin, EndpointLogout, EndpointRegister, EndpointForgot,
		EndpointReset, EndpointVerify, EndpointMagic, EndpointMFA, EndpointAccount,
		EndpointAdmin,
		EndpointWebAuthnLoginBegin, EndpointWebAuthnLoginFinish,
		EndpointWebAuthnRegisterBegin, EndpointWebAuthnRegisterFinish,
		EndpointWebAuthnReAuthBegin, EndpointWebAuthnReAuthFinish,
		EndpointDevice, EndpointDeviceStatus, EndpointDeviceClaim,
		EndpointOIDCAuthorize, EndpointOIDCToken, EndpointOIDCUserInfo,
		EndpointOIDCRevoke, EndpointOIDCLogout:
		return cleanPath, true
	}
	if cfg != nil && cfg.ExposeRootRoutes {
		if cleanPath == rootRoutePath(cfg.LoginPath, "/login") {
			return EndpointLogin, true
		}
		if cleanPath == rootRoutePath(cfg.LogoutPath, "/logout") {
			return EndpointLogout, true
		}
		if cleanPath == rootRoutePath(cfg.RegisterPath, "/register") {
			return EndpointRegister, true
		}
		if cleanPath == rootRoutePath(cfg.AccountPath, "/account") {
			return EndpointAccount, true
		}
	}
	return "", false
}

func rootRoutePath(custom, fallback string) string {
	p := strings.TrimSpace(custom)
	if p == "" {
		return fallback
	}
	return cleanRequestPath(p)
}

func resolveLoginActionPath(cfg *pb.HaloConfig) string {
	if cfg != nil && cfg.ExposeRootRoutes {
		return rootRoutePath(cfg.LoginPath, "/login")
	}
	return EndpointLogin
}

func matchProtectedRules(cleanPath, method string, rules []*pb.HaloPathRule) []*pb.HaloPathRule {
	var matched []*pb.HaloPathRule
	for _, rule := range rules {
		if rule == nil || strings.TrimSpace(rule.PathPrefix) == "" {
			continue
		}
		if !isExcluded(cleanPath, []string{rule.PathPrefix}) {
			continue
		}
		if len(rule.Methods) > 0 {
			matchedMethod := false
			for _, m := range rule.Methods {
				if strings.EqualFold(strings.TrimSpace(m), method) {
					matchedMethod = true
					break
				}
			}
			if !matchedMethod {
				continue
			}
		}
		matched = append(matched, rule)
	}
	return matched
}

func checkRuleAuthorization(rule *pb.HaloPathRule, realm *pb.HaloRealm, auth authResult) string {
	if rule == nil {
		return ""
	}
	if len(rule.RequiredRoles) > 0 {
		if auth.user == nil {
			return "required role missing"
		}
		effRoles, _ := ResolveEffectiveRolesAndGroups(realm, auth.user.Roles, auth.user.Groups)
		roleSet := make(map[string]struct{}, len(effRoles))
		for _, r := range effRoles {
			roleSet[strings.ToLower(strings.TrimSpace(r))] = struct{}{}
		}
		hasAny := false
		for _, reqRole := range rule.RequiredRoles {
			if _, ok := roleSet[strings.ToLower(strings.TrimSpace(reqRole))]; ok {
				hasAny = true
				break
			}
		}
		if !hasAny {
			return "insufficient role"
		}
	}
	if rule.RequireMfa {
		if auth.session == nil || !hasMFAInAMR(auth.session.AMR) {
			return "multi-factor authentication required"
		}
	}
	return ""
}

func hasMFAInAMR(amr []string) bool {
	var hasHWK, hasUV bool
	for _, m := range amr {
		switch strings.ToLower(strings.TrimSpace(m)) {
		case "mfa", "totp":
			return true
		case "hwk":
			hasHWK = true
		case "uv":
			hasUV = true
		}
	}
	return hasHWK && hasUV
}

func serveForbidden(w http.ResponseWriter, r *http.Request, reason string) {
	if wantsHTML(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Forbidden</title></head><body><h1>403 Forbidden</h1><p>" + html.EscapeString(reason) + "</p></body></html>"))
		return
	}
	writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": reason})
}

func servePWMeterJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(pwMeterJS)
	}
}

func serveRealmAsset(w http.ResponseWriter, r *http.Request, realm *pb.HaloRealm, name string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") || strings.Contains(name, "\\") {
		http.NotFound(w, r)
		return
	}
	if realm == nil || realm.Theme == nil || realm.Theme.Assets == nil {
		http.NotFound(w, r)
		return
	}
	asset, ok := realm.Theme.Assets[name]
	if !ok || asset == nil || len(asset.Data) == 0 {
		http.NotFound(w, r)
		return
	}
	ct := strings.TrimSpace(asset.ContentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(asset.Data)
	}
}

func effectiveSigningKey(cfg *pb.HaloConfig, realm *pb.HaloRealm) []byte {
	if realm != nil && len(realm.CookieSigningKey) >= 16 {
		return realm.CookieSigningKey
	}
	if cfg != nil {
		return cfg.CookieSigningKey
	}
	return nil
}

func authUserID(auth authResult) string {
	if auth.user != nil {
		return auth.user.Id
	}
	return ""
}

func authUsername(auth authResult) string {
	if auth.user != nil {
		return auth.user.Username
	}
	return auth.legacyUser
}

func writeHaloJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func cleanRequestPath(raw string) string {
	if raw == "" {
		return "/"
	}
	cleaned := path.Clean(raw)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

// hasAmbiguousPathEncoding rejects path-exclusion matches when the request URL
// contains encoded slash/backslash/dot traversal sequences or backslashes that
// could be interpreted differently by downstream routers/origins.
func hasAmbiguousPathEncoding(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return true
	}
	if strings.Contains(r.URL.Path, "\\") || strings.Contains(r.URL.Path, "..") {
		return true
	}
	raw := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") || strings.Contains(raw, "%2e") {
		return true
	}
	return false
}

func isExcluded(reqPath string, prefixes []string) bool {
	for _, prefix := range prefixes {
		cleanPrefix := path.Clean(prefix)
		if reqPath == cleanPrefix {
			return true
		}
		if cleanPrefix == "/" {
			return true
		}
		if strings.HasPrefix(reqPath, cleanPrefix+"/") {
			return true
		}
	}
	return false
}

func wantsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/html")
}
