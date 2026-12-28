package halo

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo/email"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
	"golang.org/x/crypto/bcrypt"
)

const (
	TokenPurposeReset       = "reset"
	TokenPurposeVerify      = "verify"
	TokenPurposeInvite      = "invite"
	TokenPurposeMagicLink   = "magic_link"
	TokenPurposeEmailChange = "email_change"

	defaultResetTokenTTL  = 30 * time.Minute
	defaultMagicTokenTTL  = 15 * time.Minute
	defaultVerifyTokenTTL = 24 * time.Hour
	defaultInviteTokenTTL = 72 * time.Hour

	formGateFieldName  = "_flaron_gate"
	formGateHeaderName = "X-Edge-Gate-Token"
	ulidAlphabet       = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// MFAPendingState is serialized into the signed 5-minute MFA pending cookie
// when first-factor authentication succeeds and second-factor verification is required.
type MFAPendingState struct {
	RealmID    string `json:"realm_id"`
	UserID     string `json:"user_id"`
	Host       string `json:"host"`
	PrimaryAMR string `json:"primary_amr"`
	NextURL    string `json:"next_url"`
	RememberMe bool   `json:"remember_me,omitempty"`
}

// EmailSenderFactory builds an email.Sender from a ProviderConfig. Overridable in tests.
type EmailSenderFactory func(cfg email.ProviderConfig) (email.Sender, error)

// EmailMetricHook records transactional email delivery outcomes.
type EmailMetricHook func(providerType, templateName, outcome string)

// FormGateSpecProvider returns non-secret Form-Gate widget & honeypot metadata for a domain.
type FormGateSpecProvider func(domain string) PageFormGate

// FlowOption configures optional dependencies on FlowHandler.
type FlowOption func(*FlowHandler)

// WithFlowRenderer attaches a custom Halo page/email Renderer.
func WithFlowRenderer(r *Renderer) FlowOption {
	return func(h *FlowHandler) { h.renderer = r }
}

// WithEmailSenderFactory overrides outbound email.Sender creation (useful in tests).
func WithEmailSenderFactory(fn EmailSenderFactory) FlowOption {
	return func(h *FlowHandler) { h.emailSenderFactory = fn }
}

// WithEmailMetricHook registers a callback for email delivery metrics.
func WithEmailMetricHook(fn EmailMetricHook) FlowOption {
	return func(h *FlowHandler) { h.emailMetricHook = fn }
}

// WithFormGateSpecProvider supplies Shield Form-Gate widget metadata to rendered pages.
func WithFormGateSpecProvider(fn FormGateSpecProvider) FlowOption {
	return func(h *FlowHandler) { h.formGateSpec = fn }
}

// FlowHandler implements Halo AAA authentication & onboarding flows
// (realm login, registration, invites, email verification, magic link, forgot/reset).
type FlowHandler struct {
	renderer           *Renderer
	emailSenderFactory EmailSenderFactory
	emailMetricHook    EmailMetricHook
	formGateSpec       FormGateSpecProvider
	limiter            *rateLimiter
}

// NewFlowHandler constructs a FlowHandler ready to plug into Middleware.SetFlowHandler.
func NewFlowHandler(opts ...FlowOption) *FlowHandler {
	h := &FlowHandler{
		renderer: NewRenderer(),
		emailSenderFactory: func(cfg email.ProviderConfig) (email.Sender, error) {
			return email.NewSender(cfg)
		},
		limiter: newRateLimiter(),
	}
	for _, o := range opts {
		if o != nil {
			o(h)
		}
	}
	return h
}

// ServeRoute satisfies RouteHandler and dispatches canonical Halo flow endpoints.
func (h *FlowHandler) ServeRoute(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if rc == nil || rc.Realm == nil || rc.Config == nil || rc.Middleware == nil {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "realm not configured"})
		return
	}

	switch rc.CanonicalPath {
	case EndpointLogin:
		h.handleRealmLoginRoute(w, r, rc)
	case EndpointRegister:
		h.handleRegister(w, r, rc)
	case EndpointMagic:
		h.handleMagic(w, r, rc)
	case EndpointForgot:
		h.handleForgot(w, r, rc)
	case EndpointReset:
		h.handleReset(w, r, rc)
	case EndpointVerify:
		h.handleVerify(w, r, rc)
	case EndpointDevice:
		h.handleDevice(w, r, rc)
	case EndpointDeviceStatus:
		h.handleDeviceStatus(w, r, rc)
	case EndpointDeviceClaim:
		h.handleDeviceClaim(w, r, rc)
	default:
		http.NotFound(w, r)
	}
}

func (h *FlowHandler) handleRealmLoginRoute(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	nextURL := sanitizeRealmRedirectTarget(r.URL.Query().Get("next"), rc.Realm, rc.Middleware.Store(), rc.Host)
	if r.Method == http.MethodGet {
		h.renderPage(w, r, rc, http.StatusOK, "login", PageData{
			NextURL:   nextURL,
			ActionURL: resolveLoginActionPath(rc.Config),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	now := rc.Middleware.Now()
	ip := loginClientIP(r)
	limiterKey := "login|" + ip + "|" + rc.Realm.Id
	if h.limiter.check(limiterKey, now) {
		w.Header().Set("Retry-After", "900")
		h.renderPage(w, r, rc, http.StatusTooManyRequests, "login", PageData{
			NextURL:   nextURL,
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Too many sign-in attempts. Please wait before trying again.",
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.renderPage(w, r, rc, http.StatusBadRequest, "login", PageData{
			NextURL:   nextURL,
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Invalid form submission.",
		})
		return
	}
	if formNext := r.FormValue("next"); formNext != "" {
		nextURL = sanitizeRealmRedirectTarget(formNext, rc.Realm, rc.Middleware.Store(), rc.Host)
	}

	if !verifyFlowCSRF(r, rc.Config) {
		h.renderPage(w, r, rc, http.StatusForbidden, "login", PageData{
			NextURL:   nextURL,
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Session expired. Please try signing in again.",
		})
		return
	}

	if err := h.verifyFormGate(r, rc); err != nil {
		h.renderPage(w, r, rc, http.StatusForbidden, "login", PageData{
			NextURL:   nextURL,
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Security verification failed. Please retry.",
		})
		return
	}

	if !realmAllowsMethod(rc.Realm.AuthPolicy, "password") {
		h.renderPage(w, r, rc, http.StatusForbidden, "login", PageData{
			NextURL:   nextURL,
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Password sign-in is disabled for this realm.",
		})
		return
	}

	identifier := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	acctLimiterKey := "login-acct|" + rc.Realm.Id + "|" + strings.ToLower(identifier)
	if identifier != "" && h.limiter.check(acctLimiterKey, now) {
		w.Header().Set("Retry-After", "900")
		h.renderPage(w, r, rc, http.StatusTooManyRequests, "login", PageData{
			NextURL:   nextURL,
			Username:  identifier,
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Too many sign-in attempts for this account. Please wait before trying again.",
		})
		return
	}

	store := rc.Middleware.Store()
	user, ok := store.GetUserByUsername(rc.Realm.Id, identifier)
	if !ok {
		user, ok = store.GetUserByEmail(rc.Realm.Id, identifier)
	}

	passwordHash := dummyHash
	eligible := ok && user != nil && !user.Disabled && !user.PasswordDisabled &&
		len(user.PasswordHash) > 0 && userAllowsMethod(user, "password")
	if eligible {
		passwordHash = user.PasswordHash
	}

	if err := bcrypt.CompareHashAndPassword(passwordHash, []byte(password)); err != nil || !eligible {
		h.limiter.record(limiterKey, now)
		if identifier != "" {
			h.limiter.record(acctLimiterKey, now)
		}
		rc.Middleware.RecordAudit(AuditEvent{
			Event:     "login_failed",
			RealmID:   rc.Realm.Id,
			Domain:    rc.Host,
			Username:  identifier,
			IPAddress: ip,
			UserAgent: r.UserAgent(),
			Outcome:   "failed",
		})
		h.renderPage(w, r, rc, http.StatusUnauthorized, "login", PageData{
			NextURL:   nextURL,
			Username:  identifier,
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Invalid username or password.",
		})
		return
	}

	if effectiveEmailMode(rc.Realm.AuthPolicy) == "required_verified" && !user.EmailVerified {
		rc.Middleware.RecordAudit(AuditEvent{
			Event:     "login_blocked_unverified",
			RealmID:   rc.Realm.Id,
			Domain:    rc.Host,
			UserID:    user.Id,
			Username:  user.Username,
			Email:     user.Email,
			IPAddress: ip,
			UserAgent: r.UserAgent(),
			Outcome:   "denied",
			Detail:    "email not verified",
		})
		h.renderPage(w, r, rc, http.StatusForbidden, "login", PageData{
			NextURL:   nextURL,
			Username:  identifier,
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Please verify your email address before signing in.",
		})
		return
	}

	h.completeFirstFactorSignIn(w, r, rc, user, "pwd", nextURL, parseRememberMe(r.FormValue("remember_me")))
}

func (h *FlowHandler) completeFirstFactorSignIn(w http.ResponseWriter, r *http.Request, rc *RouteContext, user *pb.HaloUserRecord, primaryAMR, nextURL string, rememberMe bool) {
	now := rc.Middleware.Now()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	nextURL = resolvePostAuthDestination(nextURL, "", rc.Realm, rc.Middleware.Store(), rc.Host, false)

	if userRequiresMFA(rc.Realm.AuthPolicy, user) {
		stateBytes, _ := json.Marshal(MFAPendingState{
			RealmID:    rc.Realm.Id,
			UserID:     user.Id,
			Host:       rc.Host,
			PrimaryAMR: primaryAMR,
			NextURL:    nextURL,
			RememberMe: rememberMe,
		})
		SetMFAPendingCookie(w, r, rc.Config, stateBytes, signingKey, now)
		SetCSRFCookie(w, r, rc.Config, "", -1)

		rc.Middleware.RecordAudit(AuditEvent{
			Event:     "mfa_required",
			RealmID:   rc.Realm.Id,
			Domain:    rc.Host,
			UserID:    user.Id,
			Username:  user.Username,
			Email:     user.Email,
			IPAddress: loginClientIP(r),
			UserAgent: r.UserAgent(),
			Outcome:   "pending",
			Detail:    "primary_amr=" + primaryAMR,
		})
		http.Redirect(w, r, EndpointMFA, http.StatusSeeOther)
		return
	}

	cvalue := SignCookieV2(SessionClaimsV2{
		RealmID:      rc.Realm.Id,
		Host:         rc.Host,
		UserID:       user.Id,
		SessionEpoch: user.SessionEpoch,
		AMR:          []string{primaryAMR},
		IssuedAt:     now,
	}, user.PasswordHash, signingKey)

	SetSessionCookieAt(w, r, rc.Config, rc.Realm, cvalue, sessionCookieMaxAge(rc.Config, rc.Realm, rememberMe), now)
	SetCSRFCookie(w, r, rc.Config, "", -1)

	if mut := rc.Middleware.Mutator(); mut != nil {
		_ = mut.UpdateLastLogin(r.Context(), rc.Realm.Id, user.Id, now.Unix())
	}

	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "login_success",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    user.Id,
		Username:  user.Username,
		Email:     user.Email,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    "amr=" + primaryAMR,
	})

	http.Redirect(w, r, nextURL, http.StatusSeeOther)
}

func (h *FlowHandler) effectiveRenderer(rc *RouteContext) *Renderer {
	if rc != nil && rc.Middleware != nil {
		if r, ok := rc.Middleware.TemplateRenderer().(*Renderer); ok && r != nil {
			return r
		}
	}
	if h.renderer != nil {
		return h.renderer
	}
	return NewRenderer()
}

func (h *FlowHandler) renderPage(w http.ResponseWriter, r *http.Request, rc *RouteContext, status int, pageName string, data PageData) {
	nonce := generateHexToken(16)
	csrfTok, err := ReadCSRFCookie(r, rc.Config)
	if err != nil || csrfTok == "" {
		csrfTok = generateHexToken(32)
		SetCSRFCookie(w, r, rc.Config, csrfTok, 3600)
	}

	data.CSPNonce = nonce
	data.CSRFToken = csrfTok
	if data.Domain == "" {
		data.Domain = rc.Host
	}
	data.IsOnion = isOnionHTTPRequest(r, rc.Config)
	data.Links = buildPageLinks(rc.Config, rc.Realm)
	data.AllowedMethods = buildAllowedMethods(rc.Realm.AuthPolicy)
	data.DeviceApprovalEnabled = deviceApprovalEnabled(rc.Realm)
	if rc.User != nil && !rc.User.Disabled {
		data.ReAuthFresh = acctHasFreshReAuth(r, rc, rc.Middleware.Now())
	}
	pwPolicy := pwstrength.PolicyFromProto(rc.Realm.AuthPolicy)
	data.PasswordPolicySummary = pwstrength.PolicySummary(pwPolicy)
	data.PasswordPolicyJSON = pwstrength.PolicyJSON(pwPolicy)

	if rc.Realm.AuthPolicy != nil && rc.Realm.AuthPolicy.RequireFormGate {
		if h.formGateSpec != nil {
			data.FormGate = h.formGateSpec(rc.Host)
		} else {
			data.FormGate.Enabled = true
			data.FormGate.Mode = "managed"
			data.FormGate.LoadedAtMS = rc.Middleware.Now().UnixMilli()
		}
	}

	rendered, renderErr := h.effectiveRenderer(rc).RenderPage(pageName, rc.Realm.Theme, data)
	if renderErr != nil {
		http.Error(w, "failed to render page", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(status)
	_, _ = w.Write(rendered)
}

func buildPageLinks(cfg *pb.HaloConfig, realm *pb.HaloRealm) PageLinks {
	links := PageLinks{
		LoginURL:        resolveLoginActionPath(cfg),
		ForgotURL:       EndpointForgot,
		MagicURL:        EndpointMagic,
		LogoutURL:       EndpointLogout,
		AccountURL:      EndpointAccount,
		DeviceURL:       EndpointDevice,
		DeviceReAuthURL: EndpointDevice + "?mode=reauth",
	}
	if cfg != nil && cfg.ExposeRootRoutes {
		links.LogoutURL = rootRoutePath(cfg.LogoutPath, "/logout")
		links.AccountURL = rootRoutePath(cfg.AccountPath, "/account")
	}
	if realm != nil && realm.AuthPolicy != nil && strings.EqualFold(realm.AuthPolicy.RegistrationMode, "open") {
		if cfg != nil && cfg.ExposeRootRoutes {
			links.RegisterURL = rootRoutePath(cfg.RegisterPath, "/register")
		} else {
			links.RegisterURL = EndpointRegister
		}
	}
	return links
}

func buildAllowedMethods(policy *pb.HaloAuthPolicy) PageAllowedMethods {
	if policy == nil || len(policy.AllowedLoginMethods) == 0 {
		return PageAllowedMethods{Password: true, Passkey: true, TOTP: true}
	}
	var m PageAllowedMethods
	for _, raw := range policy.AllowedLoginMethods {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "password":
			m.Password = true
		case "passkey":
			m.Passkey = true
		case "magic_link":
			m.MagicLink = true
		case "totp":
			m.TOTP = true
		}
	}
	return m
}

func realmAllowsMethod(policy *pb.HaloAuthPolicy, method string) bool {
	if policy == nil || len(policy.AllowedLoginMethods) == 0 {
		switch strings.ToLower(strings.TrimSpace(method)) {
		case "password", "passkey", "totp":
			return true
		default:
			return false
		}
	}
	for _, m := range policy.AllowedLoginMethods {
		if strings.EqualFold(strings.TrimSpace(m), method) {
			return true
		}
	}
	return false
}

func userAllowsMethod(user *pb.HaloUserRecord, method string) bool {
	if user == nil || len(user.EnabledLoginMethods) == 0 {
		return true
	}
	for _, m := range user.EnabledLoginMethods {
		if strings.EqualFold(strings.TrimSpace(m), method) {
			return true
		}
	}
	return false
}

func userRequiresMFA(policy *pb.HaloAuthPolicy, user *pb.HaloUserRecord) bool {
	if user != nil && user.Totp != nil && user.Totp.Enabled {
		return true
	}
	return policy != nil && strings.EqualFold(strings.TrimSpace(policy.MfaPolicy), "required")
}

func verifyFlowCSRF(r *http.Request, cfg *pb.HaloConfig) bool {
	cookieVal, err := ReadCSRFCookie(r, cfg)
	if err != nil || cookieVal == "" {
		return false
	}
	submitted := r.FormValue(csrfFormField)
	if submitted == "" {
		submitted = r.FormValue("csrf_token")
	}
	if submitted == "" {
		submitted = r.Header.Get(csrfHeaderName)
	}
	if submitted == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookieVal), []byte(submitted)) == 1
}

func (h *FlowHandler) verifyFormGate(r *http.Request, rc *RouteContext) error {
	if rc.Realm == nil || rc.Realm.AuthPolicy == nil || !rc.Realm.AuthPolicy.RequireFormGate {
		return nil
	}
	// Check honeypot decoy field when configured by spec provider.
	if h.formGateSpec != nil {
		spec := h.formGateSpec(rc.Host)
		if spec.HoneypotField != "" && strings.TrimSpace(r.FormValue(spec.HoneypotField)) != "" {
			return errors.New("honeypot triggered")
		}
	}
	token := strings.TrimSpace(r.FormValue(formGateFieldName))
	if token == "" {
		token = strings.TrimSpace(r.Header.Get(formGateHeaderName))
	}
	return rc.Middleware.VerifyFormGate(rc.Host, loginClientIP(r), token)
}

// GenerateOpaqueToken generates a 32-byte cryptographically random token and
// returns the raw base64url token along with its lowercase SHA-256 hex digest.
func GenerateOpaqueToken() (rawToken, tokenHash string, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", fmt.Errorf("halo: generate token: %w", err)
	}
	raw := base64.RawURLEncoding.EncodeToString(b[:])
	return raw, HashOpaqueToken(raw), nil
}

// HashOpaqueToken computes the lowercase SHA-256 hex hash stored in HaloTokenRecord.
func HashOpaqueToken(rawToken string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawToken)))
	return hex.EncodeToString(sum[:])
}

func issueToken(
	ctx context.Context,
	mut Mutator,
	realmID, purpose, userID, emailAddr string,
	roles, groups []string,
	ttl time.Duration,
	now time.Time,
) (string, error) {
	if mut == nil {
		return "", errors.New("halo: mutator not configured")
	}
	raw, hash, err := GenerateOpaqueToken()
	if err != nil {
		return "", err
	}
	rec := &pb.HaloTokenRecord{
		RealmId:       realmID,
		TokenHash:     hash,
		Purpose:       purpose,
		UserId:        userID,
		Email:         strings.ToLower(strings.TrimSpace(emailAddr)),
		Roles:         append([]string(nil), roles...),
		Groups:        append([]string(nil), groups...),
		ExpiresAtUnix: now.Add(ttl).Unix(),
		CreatedAtUnix: now.Unix(),
	}
	if err := mut.UpsertToken(ctx, rec); err != nil {
		return "", err
	}
	return raw, nil
}

func lookupValidToken(store *Store, realmID, purpose, rawToken string, now time.Time) (*pb.HaloTokenRecord, bool) {
	if store == nil || realmID == "" || strings.TrimSpace(rawToken) == "" {
		return nil, false
	}
	hash := HashOpaqueToken(rawToken)
	rec, ok := store.GetToken(realmID, hash)
	if !ok || rec == nil {
		return nil, false
	}
	if subtle.ConstantTimeCompare([]byte(rec.TokenHash), []byte(hash)) != 1 {
		return nil, false
	}
	if purpose != "" && rec.Purpose != purpose {
		return nil, false
	}
	if rec.ExpiresAtUnix > 0 && now.Unix() > rec.ExpiresAtUnix {
		return nil, false
	}
	return rec, true
}

func consumeValidToken(ctx context.Context, _ *Store, mut Mutator, realmID, purpose, rawToken string, now time.Time) (*pb.HaloTokenRecord, bool) {
	if mut == nil || realmID == "" || strings.TrimSpace(rawToken) == "" {
		return nil, false
	}
	hash := HashOpaqueToken(rawToken)
	rec, err := mut.ConsumeToken(ctx, realmID, purpose, hash, now.Unix())
	if err != nil || rec == nil {
		return nil, false
	}
	return rec, true
}

func (h *FlowHandler) sendRealmEmail(ctx context.Context, rc *RouteContext, templateName, toEmail string, data EmailData) error {
	if rc == nil || rc.Realm == nil || rc.Middleware == nil {
		return errors.New("halo: realm context required")
	}
	providerID := strings.TrimSpace(rc.Realm.EmailProviderId)
	if providerID == "" {
		return errors.New("halo: realm has no email_provider_id configured")
	}
	pbProv, ok := rc.Middleware.Store().GetEmailProvider(providerID)
	if !ok || pbProv == nil {
		return fmt.Errorf("halo: email provider %q not found", providerID)
	}

	cfg := protoToEmailProviderConfig(pbProv)
	sender, err := h.emailSenderFactory(cfg)
	if err != nil {
		h.recordEmailOutcome(rc, cfg.Type, templateName, toEmail, "error", err.Error())
		return err
	}

	if data.Domain == "" {
		data.Domain = rc.Host
	}
	subj, htmlBody, textBody, err := h.effectiveRenderer(rc).RenderEmail(templateName, rc.Realm.Theme, data)
	if err != nil {
		h.recordEmailOutcome(rc, cfg.Type, templateName, toEmail, "error", err.Error())
		return err
	}

	_, err = sender.Send(ctx, email.Message{
		To:       toEmail,
		Subject:  subj,
		HTMLBody: htmlBody,
		TextBody: textBody,
		Tags: map[string]string{
			"realm":    rc.Realm.Id,
			"template": templateName,
		},
	})
	if err != nil {
		h.recordEmailOutcome(rc, cfg.Type, templateName, toEmail, "error", err.Error())
		return err
	}
	h.recordEmailOutcome(rc, cfg.Type, templateName, toEmail, "sent", "")
	return nil
}

func (h *FlowHandler) recordEmailOutcome(rc *RouteContext, providerType, templateName, toEmail, outcome, detail string) {
	if h.emailMetricHook != nil {
		h.emailMetricHook(providerType, templateName, outcome)
	}
	rc.Middleware.RecordAudit(AuditEvent{
		Event:   "email_" + templateName,
		RealmID: rc.Realm.Id,
		Domain:  rc.Host,
		Email:   toEmail,
		Outcome: outcome,
		Detail:  detail,
	})
}

func protoToEmailProviderConfig(p *pb.HaloEmailProvider) email.ProviderConfig {
	headers := make(map[string]string, len(p.CustomHeaders))
	for k, v := range p.CustomHeaders {
		headers[k] = v
	}
	return email.ProviderConfig{
		ID:                 p.Id,
		Name:               p.Name,
		Type:               p.ProviderType,
		FromAddress:        p.FromAddress,
		FromName:           p.FromName,
		ReplyTo:            p.ReplyTo,
		APIKey:             p.ApiKey,
		AWSAccessKeyID:     p.AwsAccessKeyId,
		AWSSecretAccessKey: p.AwsSecretAccessKey,
		AWSRegion:          p.AwsRegion,
		MailgunDomain:      p.MailgunDomain,
		MailgunBaseURL:     p.MailgunBaseUrl,
		CustomURL:          p.CustomUrl,
		CustomHeaders:      headers,
		CustomBodyTemplate: p.CustomBodyTemplate,
	}
}

func buildExternalURL(r *http.Request, cfg *pb.HaloConfig, host, pathAndQuery string) string {
	scheme := "https"
	if isOnionHTTPRequest(r, cfg) {
		scheme = "http"
	}
	if !strings.HasPrefix(pathAndQuery, "/") {
		pathAndQuery = "/" + pathAndQuery
	}
	return scheme + "://" + host + pathAndQuery
}

func sanitizeFlowNextURL(next string) string {
	if isValidNextURL(next) {
		return next
	}
	return "/"
}

// sanitizeRealmRedirectTarget accepts safe same-origin relative paths or
// validated absolute URLs (default_return_url, enabled OIDC origins, realm
// domains, or current host), falling back to "/".
func sanitizeRealmRedirectTarget(raw string, realm *pb.HaloRealm, store *Store, host string) string {
	if isValidNextURL(raw) {
		return raw
	}
	if rt := ValidateAccountReturnTo(raw, realm, store, host); rt != "" {
		return rt
	}
	return "/"
}

// resolvePostAuthDestination computes the final post-auth redirect target:
// explicit non-"/" next -> validated invite return_to -> realm default_return_url
// -> /.edge/account?setup=1 (for invites) -> "/".
func resolvePostAuthDestination(nextURL, inviteReturnTo string, realm *pb.HaloRealm, store *Store, host string, isInvite bool) string {
	if sanitized := sanitizeRealmRedirectTarget(nextURL, realm, store, host); sanitized != "/" {
		return sanitized
	}
	if rt := ValidateAccountReturnTo(inviteReturnTo, realm, store, host); rt != "" {
		return rt
	}
	if realm != nil {
		if rt := ValidateAccountReturnTo(realm.DefaultReturnUrl, realm, store, host); rt != "" {
			return rt
		}
	}
	if isInvite {
		return EndpointAccount + "?setup=1"
	}
	return "/"
}

func generateHexToken(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// generateULID generates a 26-character Crockford Base32 ULID using a 48-bit
// millisecond timestamp and 80 bits of cryptographic randomness.
func generateULID(now time.Time) string {
	ms := uint64(now.UTC().UnixMilli())
	var rnd [10]byte
	_, _ = rand.Read(rnd[:])

	var out [26]byte
	// 10 timestamp characters (48 bits).
	out[0] = ulidAlphabet[(ms>>45)&0x1f]
	out[1] = ulidAlphabet[(ms>>40)&0x1f]
	out[2] = ulidAlphabet[(ms>>35)&0x1f]
	out[3] = ulidAlphabet[(ms>>30)&0x1f]
	out[4] = ulidAlphabet[(ms>>25)&0x1f]
	out[5] = ulidAlphabet[(ms>>20)&0x1f]
	out[6] = ulidAlphabet[(ms>>15)&0x1f]
	out[7] = ulidAlphabet[(ms>>10)&0x1f]
	out[8] = ulidAlphabet[(ms>>5)&0x1f]
	out[9] = ulidAlphabet[ms&0x1f]

	// 16 random characters (80 bits).
	out[10] = ulidAlphabet[(rnd[0]>>3)&0x1f]
	out[11] = ulidAlphabet[((rnd[0]<<2)|(rnd[1]>>6))&0x1f]
	out[12] = ulidAlphabet[(rnd[1]>>1)&0x1f]
	out[13] = ulidAlphabet[((rnd[1]<<4)|(rnd[2]>>4))&0x1f]
	out[14] = ulidAlphabet[((rnd[2]<<1)|(rnd[3]>>7))&0x1f]
	out[15] = ulidAlphabet[(rnd[3]>>2)&0x1f]
	out[16] = ulidAlphabet[((rnd[3]<<3)|(rnd[4]>>5))&0x1f]
	out[17] = ulidAlphabet[rnd[4]&0x1f]
	out[18] = ulidAlphabet[(rnd[5]>>3)&0x1f]
	out[19] = ulidAlphabet[((rnd[5]<<2)|(rnd[6]>>6))&0x1f]
	out[20] = ulidAlphabet[(rnd[6]>>1)&0x1f]
	out[21] = ulidAlphabet[((rnd[6]<<4)|(rnd[7]>>4))&0x1f]
	out[22] = ulidAlphabet[((rnd[7]<<1)|(rnd[8]>>7))&0x1f]
	out[23] = ulidAlphabet[(rnd[8]>>2)&0x1f]
	out[24] = ulidAlphabet[((rnd[8]<<3)|(rnd[9]>>5))&0x1f]
	out[25] = ulidAlphabet[rnd[9]&0x1f]
	return string(out[:])
}

func formatDurationHuman(d time.Duration) string {
	if d >= 24*time.Hour && d%(24*time.Hour) == 0 {
		days := int(d / (24 * time.Hour))
		if days == 1 {
			return "24 hours"
		}
		return fmt.Sprintf("%d days", days)
	}
	if d >= time.Hour && d%time.Hour == 0 {
		hours := int(d / time.Hour)
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	}
	mins := int(d / time.Minute)
	if mins <= 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", mins)
}

func registerActionURL(cfg *pb.HaloConfig, inviteToken string) string {
	base := EndpointRegister
	if cfg != nil && cfg.ExposeRootRoutes {
		base = rootRoutePath(cfg.RegisterPath, "/register")
	}
	if inviteToken != "" {
		return base + "?invite=" + url.QueryEscape(inviteToken)
	}
	return base
}
