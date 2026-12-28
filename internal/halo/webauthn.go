package halo

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"google.golang.org/protobuf/proto"
)

const (
	waMaxBodyBytes        = 64 * 1024
	waDefaultPasskeyName  = "Passkey"
	waMaxPasskeysPerUser  = 32
	TokenPurposeWebAuthn  = "webauthn_challenge"
	headerCurrentPassword = "X-Halo-Current-Password"
)

// WriteMFAPendingCookie marshals state into a signed 5-minute MFA pending cookie.
func WriteMFAPendingCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, state MFAPendingState, now time.Time) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	SetMFAPendingCookie(w, r, cfg, raw, effectiveSigningKey(cfg, realm), now)
	return nil
}

type waPendingState struct {
	Kind           string               `json:"kind"` // "login" | "mfa" | "register"
	RealmID        string               `json:"realm_id"`
	Host           string               `json:"host"`
	UserID         string               `json:"user_id,omitempty"`
	ChallengeHash  string               `json:"challenge_hash"`
	NextURL        string               `json:"next,omitempty"`
	PasskeyName    string               `json:"name,omitempty"`
	BaseAMR        []string             `json:"base_amr,omitempty"`
	RememberMe     bool                 `json:"remember_me,omitempty"`
	ReAuthVerified bool                 `json:"reauth_verified,omitempty"`
	Session        webauthn.SessionData `json:"session"`
}

// haloWAUser adapts *pb.HaloUserRecord to go-webauthn's webauthn.User interface.
type haloWAUser struct {
	rec *pb.HaloUserRecord
}

func (u haloWAUser) WebAuthnID() []byte {
	return []byte(u.rec.Id)
}

func (u haloWAUser) WebAuthnName() string {
	if u.rec.Username != "" {
		return u.rec.Username
	}
	if u.rec.Email != "" {
		return u.rec.Email
	}
	return u.rec.Id
}

func (u haloWAUser) WebAuthnDisplayName() string {
	if u.rec.DisplayName != "" {
		return u.rec.DisplayName
	}
	return u.WebAuthnName()
}

func (u haloWAUser) WebAuthnCredentials() []webauthn.Credential {
	creds := make([]webauthn.Credential, 0, len(u.rec.Passkeys))
	for _, pk := range u.rec.Passkeys {
		if pk == nil || len(pk.RawId) == 0 || len(pk.PublicKey) == 0 {
			continue
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(pk.Transports))
		for _, t := range pk.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		creds = append(creds, webauthn.Credential{
			ID:              append([]byte(nil), pk.RawId...),
			PublicKey:       append([]byte(nil), pk.PublicKey...),
			AttestationType: pk.AttestationType,
			Transport:       transports,
			Flags: webauthn.CredentialFlags{
				UserPresent:    true,
				BackupEligible: pk.BackupEligible,
				BackupState:    pk.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    append([]byte(nil), pk.Aaguid...),
				SignCount: pk.SignCount,
			},
		})
	}
	return creds
}

// WebAuthnService implements Halo WebAuthn passkey registration/login and
// /.edge/mfa step-up verification (TOTP, recovery codes, and passkeys).
type WebAuthnService struct {
	renderer *Renderer
	metrics  *Metrics
}

// NewWebAuthnService creates a WebAuthnService with an optional Renderer and Metrics.
func NewWebAuthnService(renderer *Renderer, metrics *Metrics) *WebAuthnService {
	if renderer == nil {
		renderer = NewRenderer()
	}
	if metrics == nil {
		metrics = DefaultMetrics()
	}
	return &WebAuthnService{
		renderer: renderer,
		metrics:  metrics,
	}
}

// HandleWebAuthn is a RouteHandler suitable for Middleware.SetWebAuthnHandler.
func (s *WebAuthnService) HandleWebAuthn(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if rc == nil || rc.Realm == nil || rc.Middleware == nil {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "realm not configured"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	switch rc.CanonicalPath {
	case EndpointWebAuthnLoginBegin:
		s.handleLoginBegin(w, r, rc)
	case EndpointWebAuthnLoginFinish:
		s.handleLoginFinish(w, r, rc)
	case EndpointWebAuthnRegisterBegin:
		s.handleRegisterBegin(w, r, rc)
	case EndpointWebAuthnRegisterFinish:
		s.handleRegisterFinish(w, r, rc)
	case EndpointWebAuthnReAuthBegin:
		s.handleReAuthBegin(w, r, rc)
	case EndpointWebAuthnReAuthFinish:
		s.handleReAuthFinish(w, r, rc)
	default:
		http.NotFound(w, r)
	}
}

// HandleMFA is a RouteHandler suitable for Middleware.SetTOTPHandler (/.edge/mfa).
func (s *WebAuthnService) HandleMFA(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if rc == nil || rc.Realm == nil || rc.Middleware == nil {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "realm not configured"})
		return
	}

	m := rc.Middleware
	now := m.Now()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)

	// Require a valid signed MFAPendingCookie (never allow an already-authenticated
	// session to refresh IssuedAt/MFA without going through a pending MFA ceremony).
	var pending MFAPendingState
	var user *pb.HaloUserRecord

	if raw, err := ReadMFAPendingCookie(r, rc.Config, signingKey, now); err == nil {
		if err := json.Unmarshal(raw, &pending); err == nil && pending.RealmID == rc.Realm.Id && pending.UserID != "" {
			hostOK := rc.Realm.CookieDomain != "" || strings.EqualFold(pending.Host, rc.Host)
			if hostOK {
				if u, ok := m.Store().GetUserByID(rc.Realm.Id, pending.UserID); ok && u != nil && !u.Disabled {
					user = u
				}
			}
		}
	}

	if user == nil {
		if wantsHTML(r) {
			http.Redirect(w, r, resolveLoginActionPath(rc.Config), http.StatusSeeOther)
			return
		}
		writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "mfa session required"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		nextURL := pending.NextURL
		if qn := r.URL.Query().Get("next"); qn != "" {
			if s := sanitizeRealmRedirectTarget(qn, rc.Realm, m.Store(), rc.Host); s != "/" {
				nextURL = s
			}
		}
		nextURL = sanitizeRealmRedirectTarget(nextURL, rc.Realm, m.Store(), rc.Host)
		s.renderMFAPage(w, r, rc, http.StatusOK, nextURL, "")

	case http.MethodPost:
		s.handleMFAPost(w, r, rc, user, pending)

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (s *WebAuthnService) handleMFAPost(w http.ResponseWriter, r *http.Request, rc *RouteContext, user *pb.HaloUserRecord, pending MFAPendingState) {
	m := rc.Middleware
	now := m.Now()
	ip := loginClientIP(r)
	ipLimiterKey := "mfa_ip|" + ip + "|" + rc.Realm.Id
	acctLimiterKey := "mfa_acct|" + rc.Realm.Id + "|" + user.Id

	if m.limiter.check(ipLimiterKey, now) || m.limiter.check(acctLimiterKey, now) {
		w.Header().Set("Retry-After", "900")
		if wantsHTML(r) {
			s.renderMFAPage(w, r, rc, http.StatusTooManyRequests, pending.NextURL, "Too many verification attempts. Try again later.")
			return
		}
		writeHaloJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many mfa attempts"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.mfaError(w, r, rc, http.StatusBadRequest, pending.NextURL, "Invalid request.")
		return
	}

	nextURL := sanitizeRealmRedirectTarget(r.FormValue("next"), rc.Realm, m.Store(), rc.Host)
	if nextURL == "/" {
		nextURL = pending.NextURL
	}
	nextURL = resolvePostAuthDestination(nextURL, "", rc.Realm, m.Store(), rc.Host, false)

	if !waVerifyCSRF(r, rc.Config) {
		s.mfaError(w, r, rc, http.StatusForbidden, nextURL, "Invalid or expired form token. Please try again.")
		return
	}

	mut := m.Mutator()
	if mut == nil {
		s.mfaError(w, r, rc, http.StatusServiceUnavailable, nextURL, "Verification temporarily unavailable.")
		return
	}

	code := strings.TrimSpace(r.FormValue("code"))
	if code == "" || user.Totp == nil || !user.Totp.Enabled {
		m.limiter.record(ipLimiterKey, now)
		m.limiter.record(acctLimiterKey, now)
		s.recordAuthMetric(rc.Realm.Id, "totp", "failed")
		EmitAudit(m, r, waRouteCtxWithUser(rc, user), AuditEventMFAVerify, "failed", "missing_code_or_totp_disabled")
		s.mfaError(w, r, rc, http.StatusUnauthorized, nextURL, "Invalid verification code.")
		return
	}

	var verifiedMethod string

	// 1. Try 6-digit RFC 6238 TOTP code first.
	if matchedStep, ok := VerifyTOTP(user.Totp.Secret, code, now, user.Totp.LastUsedStep); ok {
		if err := mut.UpdateTOTPUsedStep(r.Context(), rc.Realm.Id, user.Id, matchedStep); err != nil {
			m.limiter.record(ipLimiterKey, now)
			m.limiter.record(acctLimiterKey, now)
			s.recordAuthMetric(rc.Realm.Id, "totp", "replay")
			EmitAudit(m, r, waRouteCtxWithUser(rc, user), AuditEventMFAVerify, "denied", "totp_replay")
			s.mfaError(w, r, rc, http.StatusUnauthorized, nextURL, "That code was already used. Wait for the next code.")
			return
		}
		verifiedMethod = "totp"
	} else if remaining, ok := ConsumeRecoveryCode(user.Totp.RecoveryCodeHashes, code); ok {
		// 2. Fallback: single-use recovery code.
		updated := proto.Clone(user).(*pb.HaloUserRecord)
		updated.Totp.RecoveryCodeHashes = remaining
		updated.UpdatedAtUnix = now.Unix()
		if err := mut.UpsertUser(r.Context(), updated); err != nil {
			s.mfaError(w, r, rc, http.StatusInternalServerError, nextURL, "Could not update recovery codes.")
			return
		}
		user = updated
		verifiedMethod = "recovery"
	} else {
		m.limiter.record(ipLimiterKey, now)
		m.limiter.record(acctLimiterKey, now)
		s.recordAuthMetric(rc.Realm.Id, "totp", "failed")
		EmitAudit(m, r, waRouteCtxWithUser(rc, user), AuditEventMFAVerify, "failed", "invalid_code")
		s.mfaError(w, r, rc, http.StatusUnauthorized, nextURL, "Invalid verification or recovery code.")
		return
	}

	// Complete session with elevated MFA AMR.
	var amr []string
	if strings.TrimSpace(pending.PrimaryAMR) != "" {
		amr = append(amr, pending.PrimaryAMR)
	}
	amr = append(amr, verifiedMethod, "mfa")
	waIssueV2Session(w, r, rc, user, amr, pending.RememberMe, now)
	ClearMFAPendingCookie(w, r, rc.Config)
	SetCSRFCookie(w, r, rc.Config, "", -1)

	_ = mut.UpdateLastLogin(r.Context(), rc.Realm.Id, user.Id, now.Unix())

	s.recordAuthMetric(rc.Realm.Id, verifiedMethod, "success")
	EmitAudit(m, r, waRouteCtxWithUser(rc, user), AuditEventMFAVerify, "success", "method="+verifiedMethod)

	if wantsHTML(r) {
		http.Redirect(w, r, nextURL, http.StatusSeeOther)
		return
	}
	writeHaloJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"redirect":      nextURL,
		"amr":           sanitizeAMR(amr),
	})
}

func (s *WebAuthnService) renderMFAPage(w http.ResponseWriter, r *http.Request, rc *RouteContext, status int, nextURL, errMsg string) {
	csrf := ensureCSRFCookie(w, r, rc.Config)
	nonce := GenerateCSPNonce()

	data := waBuildBasePageData(rc, r, nonce, csrf)
	data.ActionURL = EndpointMFA
	data.NextURL = nextURL
	data.Error = errMsg

	renderer := waResolveRenderer(rc.Middleware, s.renderer)
	body, err := renderer.RenderPage("mfa", rc.Realm.Theme, data)
	if err != nil {
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	waWriteHTMLPage(w, status, nonce, body)
}

func (s *WebAuthnService) mfaError(w http.ResponseWriter, r *http.Request, rc *RouteContext, status int, nextURL, msg string) {
	if wantsHTML(r) {
		s.renderMFAPage(w, r, rc, status, nextURL, msg)
		return
	}
	writeHaloJSON(w, status, map[string]string{"error": msg})
}

// --- WebAuthn Login Begin / Finish ---

type waLoginBeginRequest struct {
	Username   string `json:"username"`
	Next       string `json:"next"`
	RememberMe bool   `json:"remember_me"`
}

func (s *WebAuthnService) handleLoginBegin(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeHaloJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !waMethodAllowedByPolicy(rc.Realm, "passkey") {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "passkey login disabled"})
		return
	}

	wa, err := buildWebAuthn(r, rc)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "webauthn configuration error"})
		return
	}

	var req waLoginBeginRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, waMaxBodyBytes)
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	m := rc.Middleware
	mut := m.Mutator()
	if mut == nil {
		writeHaloJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mutator unavailable"})
		return
	}
	now := m.Now()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)

	// Check if this is an MFA step-up ceremony (pending MFA cookie present).
	var mfaPending MFAPendingState
	isMFAStepUp := false
	if raw, err := ReadMFAPendingCookie(r, rc.Config, signingKey, now); err == nil {
		if err := json.Unmarshal(raw, &mfaPending); err == nil && mfaPending.RealmID == rc.Realm.Id && mfaPending.UserID != "" {
			if rc.Realm.CookieDomain != "" || strings.EqualFold(mfaPending.Host, rc.Host) {
				isMFAStepUp = true
			}
		}
	}

	var (
		assertion *protocol.CredentialAssertion
		session   *webauthn.SessionData
		state     = waPendingState{
			Kind:       "login",
			RealmID:    rc.Realm.Id,
			Host:       rc.Host,
			NextURL:    req.Next,
			RememberMe: req.RememberMe,
		}
	)

	if isMFAStepUp {
		// Prevent same-factor double-tap bypass (UV=0 passkey cannot satisfy its own MFA step-up).
		if strings.EqualFold(strings.TrimSpace(mfaPending.PrimaryAMR), "hwk") {
			writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "different second factor required"})
			return
		}
		user, ok := m.Store().GetUserByID(rc.Realm.Id, mfaPending.UserID)
		if !ok || user == nil || user.Disabled || len(user.Passkeys) == 0 {
			writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "no passkeys registered for mfa"})
			return
		}
		assertion, session, err = wa.BeginLogin(haloWAUser{rec: user},
			webauthn.WithUserVerification(protocol.VerificationPreferred))
		if err != nil {
			writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to start passkey mfa"})
			return
		}
		state.Kind = "mfa"
		state.UserID = user.Id
		state.RememberMe = mfaPending.RememberMe
		if strings.TrimSpace(mfaPending.PrimaryAMR) != "" {
			state.BaseAMR = []string{mfaPending.PrimaryAMR}
		}
		if state.NextURL == "" {
			state.NextURL = mfaPending.NextURL
		}
	} else if identifier := strings.TrimSpace(req.Username); identifier != "" {
		user, ok := m.Store().GetUserByUsername(rc.Realm.Id, identifier)
		if !ok {
			user, ok = m.Store().GetUserByEmail(rc.Realm.Id, identifier)
		}
		if ok && user != nil && !user.Disabled && len(user.Passkeys) > 0 && waMethodAllowedForUser(user, "passkey") {
			assertion, session, err = wa.BeginLogin(haloWAUser{rec: user},
				webauthn.WithUserVerification(protocol.VerificationPreferred))
			if err != nil {
				writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to start passkey login"})
				return
			}
			state.UserID = user.Id
		} else {
			// Fall back to discoverable login so user enumeration is avoided.
			assertion, session, err = wa.BeginDiscoverableLogin(
				webauthn.WithUserVerification(protocol.VerificationPreferred))
			if err != nil {
				writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to start passkey login"})
				return
			}
		}
	} else {
		assertion, session, err = wa.BeginDiscoverableLogin(
			webauthn.WithUserVerification(protocol.VerificationPreferred))
		if err != nil {
			writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to start passkey login"})
			return
		}
	}

	// Persist single-use server-side challenge token to block replay on synced sign_count=0 passkeys.
	_, challengeHash, err := acctGenerateToken()
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate challenge id"})
		return
	}
	if err := mut.UpsertToken(r.Context(), &pb.HaloTokenRecord{
		RealmId:       rc.Realm.Id,
		TokenHash:     challengeHash,
		Purpose:       TokenPurposeWebAuthn,
		UserId:        state.UserID,
		ExpiresAtUnix: now.Add(pendingCookieTTL).Unix(),
		CreatedAtUnix: now.Unix(),
	}); err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store challenge"})
		return
	}

	state.ChallengeHash = challengeHash
	state.Session = *session
	rawState, err := json.Marshal(state)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "marshal challenge"})
		return
	}
	SetWebAuthnChallengeCookie(w, r, rc.Config, rawState, signingKey, now)
	writeHaloJSON(w, http.StatusOK, assertion)
}

func (s *WebAuthnService) handleLoginFinish(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeHaloJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !waMethodAllowedByPolicy(rc.Realm, "passkey") {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "passkey login disabled"})
		return
	}

	m := rc.Middleware
	mut := m.Mutator()
	if mut == nil {
		writeHaloJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mutator unavailable"})
		return
	}
	now := m.Now()
	ip := loginClientIP(r)
	limiterKey := "wa_ip|" + ip + "|" + rc.Realm.Id
	if m.limiter.check(limiterKey, now) {
		w.Header().Set("Retry-After", "900")
		writeHaloJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many passkey attempts"})
		return
	}

	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	rawState, err := ReadWebAuthnChallengeCookie(r, rc.Config, signingKey, now)
	ClearWebAuthnChallengeCookie(w, r, rc.Config)
	if err != nil {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "missing or expired webauthn challenge"})
		return
	}

	var state waPendingState
	if err := json.Unmarshal(rawState, &state); err != nil || state.RealmID != rc.Realm.Id || (state.Kind != "login" && state.Kind != "mfa") || state.ChallengeHash == "" {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid webauthn challenge state"})
		return
	}
	if rc.Realm.CookieDomain == "" && !strings.EqualFold(state.Host, rc.Host) {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "webauthn challenge host mismatch"})
		return
	}

	// Atomically consume server-side single-use challenge token (blocks synced passkey replay).
	if _, err := mut.ConsumeToken(r.Context(), rc.Realm.Id, TokenPurposeWebAuthn, state.ChallengeHash, now.Unix()); err != nil {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "webauthn challenge already used or expired"})
		return
	}

	wa, err := buildWebAuthn(r, rc)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "webauthn configuration error"})
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, waMaxBodyBytes+1))
	if err != nil || len(bodyBytes) > waMaxBodyBytes {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(bodyBytes))
	if err != nil {
		m.limiter.record(limiterKey, now)
		s.recordAuthMetric(rc.Realm.Id, "passkey", "failed")
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed passkey assertion"})
		return
	}

	var (
		user *pb.HaloUserRecord
		cred *webauthn.Credential
	)

	if state.UserID != "" {
		u, ok := m.Store().GetUserByID(rc.Realm.Id, state.UserID)
		if !ok || u == nil || u.Disabled {
			m.limiter.record(limiterKey, now)
			s.recordAuthMetric(rc.Realm.Id, "passkey", "failed")
			writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication failed"})
			return
		}
		cred, err = wa.ValidateLogin(haloWAUser{rec: u}, state.Session, parsed)
		if err != nil {
			m.limiter.record(limiterKey, now)
			s.recordAuthMetric(rc.Realm.Id, "passkey", "failed")
			EmitAudit(m, r, waRouteCtxWithUser(rc, u), AuditEventPasskeyLogin, "failed", "assertion_invalid")
			writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "passkey verification failed"})
			return
		}
		user = u
	} else {
		handler := func(rawID, userHandle []byte) (webauthn.User, error) {
			var found *pb.HaloUserRecord
			if len(userHandle) > 0 {
				if u, ok := m.Store().GetUserByID(rc.Realm.Id, string(userHandle)); ok && u != nil {
					found = u
				}
			}
			if found == nil && len(rawID) > 0 {
				credID := base64.RawURLEncoding.EncodeToString(rawID)
				if u, ok := m.Store().GetUserByPasskeyID(rc.Realm.Id, credID); ok && u != nil {
					found = u
				}
			}
			if found == nil || found.Disabled {
				return nil, errors.New("unknown passkey user")
			}
			return haloWAUser{rec: found}, nil
		}
		var waUser webauthn.User
		waUser, cred, err = wa.ValidatePasskeyLogin(handler, state.Session, parsed)
		if err != nil {
			m.limiter.record(limiterKey, now)
			s.recordAuthMetric(rc.Realm.Id, "passkey", "failed")
			EmitAudit(m, r, rc, AuditEventPasskeyLogin, "failed", "discoverable_assertion_invalid")
			writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "passkey verification failed"})
			return
		}
		if hu, ok := waUser.(haloWAUser); ok {
			user = hu.rec
		}
	}

	if user == nil || user.Disabled || !waMethodAllowedForUser(user, "passkey") {
		s.recordAuthMetric(rc.Realm.Id, "passkey", "denied")
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "passkey login not enabled for account"})
		return
	}

	// Enforce monotonic sign_count and clone detection.
	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	oldSignCount := waStoredSignCount(user, credIDB64, cred.ID)
	newSignCount := cred.Authenticator.SignCount
	cloneDetected := cred.Authenticator.CloneWarning || (oldSignCount > 0 && newSignCount <= oldSignCount)
	if cloneDetected {
		s.recordAuthMetric(rc.Realm.Id, "passkey", "clone_warning")
		EmitAudit(m, r, waRouteCtxWithUser(rc, user), AuditEventPasskeyClone, "blocked",
			fmt.Sprintf("cred=%s old=%d new=%d", credIDB64, oldSignCount, newSignCount))
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "authenticator clone detected"})
		return
	}

	if err := mut.UpdatePasskeySignCount(r.Context(), rc.Realm.Id, user.Id, credIDB64, newSignCount, now.Unix()); err != nil {
		if errors.Is(err, ErrMutatorConflict) {
			s.recordAuthMetric(rc.Realm.Id, "passkey", "clone_warning")
			EmitAudit(m, r, waRouteCtxWithUser(rc, user), AuditEventPasskeyClone, "blocked", "mutator_sign_count_conflict")
			writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "authenticator clone detected"})
			return
		}
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update passkey counter"})
		return
	}

	// Determine exact ceremony UV (user verification) flag from AuthenticatorData.
	uvPerformed := parsed.Response.AuthenticatorData.Flags.HasUserVerified()

	nextURL := state.NextURL
	if qn := r.URL.Query().Get("next"); qn != "" {
		if s := sanitizeRealmRedirectTarget(qn, rc.Realm, m.Store(), rc.Host); s != "/" {
			nextURL = s
		}
	}
	nextURL = resolvePostAuthDestination(nextURL, "", rc.Realm, m.Store(), rc.Host, false)

	var amr []string
	if state.Kind == "mfa" {
		if slices.Contains(state.BaseAMR, "hwk") {
			writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "different second factor required"})
			return
		}
		amr = append(amr, state.BaseAMR...)
		amr = append(amr, "hwk")
		if uvPerformed {
			amr = append(amr, "uv")
		}
		amr = append(amr, "mfa")
		ClearMFAPendingCookie(w, r, rc.Config)
	} else if uvPerformed {
		// Biometric/PIN user-verified passkey satisfies MFA in a single step!
		amr = []string{"hwk", "uv"}
	} else {
		amr = []string{"hwk"}
		// Non-UV (possession-only) passkey MUST satisfy MFA whenever realm requires MFA
		// or the user has TOTP enabled; fail closed if TOTP is not enrolled.
		if userRequiresMFA(rc.Realm.AuthPolicy, user) {
			if user.Totp != nil && user.Totp.Enabled {
				_ = WriteMFAPendingCookie(w, r, rc.Config, rc.Realm, MFAPendingState{
					RealmID:    rc.Realm.Id,
					UserID:     user.Id,
					Host:       rc.Host,
					PrimaryAMR: "hwk",
					NextURL:    nextURL,
					RememberMe: state.RememberMe,
				}, now)
				SetCSRFCookie(w, r, rc.Config, "", -1)
				writeHaloJSON(w, http.StatusOK, map[string]any{
					"authenticated": false,
					"mfa_required":  true,
					"redirect":      EndpointMFA,
				})
				return
			}
			s.recordAuthMetric(rc.Realm.Id, "passkey", "uv_required")
			EmitAudit(m, r, waRouteCtxWithUser(rc, user), AuditEventPasskeyLogin, "denied", "uv_or_totp_required")
			writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "user verification or TOTP MFA required"})
			return
		}
	}

	waIssueV2Session(w, r, rc, user, amr, state.RememberMe, now)
	SetCSRFCookie(w, r, rc.Config, "", -1)
	_ = mut.UpdateLastLogin(r.Context(), rc.Realm.Id, user.Id, now.Unix())

	s.recordAuthMetric(rc.Realm.Id, "passkey", "success")
	EmitAudit(m, r, waRouteCtxWithUser(rc, user), AuditEventPasskeyLogin, "success", fmt.Sprintf("uv=%v", uvPerformed))

	writeHaloJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"redirect":      nextURL,
		"amr":           sanitizeAMR(amr),
	})
}

// --- WebAuthn Registration Begin / Finish ---

type waRegisterBeginRequest struct {
	Name            string `json:"name"`
	CurrentPassword string `json:"current_password"`
}

func (s *WebAuthnService) handleRegisterBegin(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeHaloJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if rc.User == nil || rc.User.Disabled {
		writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if !waVerifyCSRF(r, rc.Config) {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "invalid csrf token"})
		return
	}
	if !waMethodAllowedByPolicy(rc.Realm, "passkey") {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "passkeys disabled by realm policy"})
		return
	}

	m := rc.Middleware
	mut := m.Mutator()
	if mut == nil {
		writeHaloJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mutator unavailable"})
		return
	}

	var req waRegisterBeginRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, waMaxBodyBytes)
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	curPW := req.CurrentPassword
	if curPW == "" {
		curPW = r.Header.Get(headerCurrentPassword)
	}
	now := m.Now()
	if status, msg := acctVerifyReAuthWithPassword(r, rc, now, curPW); status != 0 {
		writeHaloJSON(w, status, map[string]string{"error": msg})
		return
	}

	if len(rc.User.Passkeys) >= waMaxPasskeysPerUser {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "maximum passkey limit reached"})
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = waDefaultPasskeyName
	}
	if len(name) > 64 {
		name = name[:64]
	}

	wa, err := buildWebAuthn(r, rc)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "webauthn configuration error"})
		return
	}

	waUser := haloWAUser{rec: rc.User}
	excludeList := make([]protocol.CredentialDescriptor, 0, len(rc.User.Passkeys))
	for _, pk := range rc.User.Passkeys {
		if pk != nil && len(pk.RawId) > 0 {
			excludeList = append(excludeList, protocol.CredentialDescriptor{
				Type:         protocol.PublicKeyCredentialType,
				CredentialID: pk.RawId,
			})
		}
	}

	creation, session, err := wa.BeginRegistration(
		waUser,
		webauthn.WithExclusions(excludeList),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationPreferred,
		}),
	)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to start passkey registration"})
		return
	}

	_, challengeHash, err := acctGenerateToken()
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate challenge id"})
		return
	}
	if err := mut.UpsertToken(r.Context(), &pb.HaloTokenRecord{
		RealmId:       rc.Realm.Id,
		TokenHash:     challengeHash,
		Purpose:       TokenPurposeWebAuthn,
		UserId:        rc.User.Id,
		ExpiresAtUnix: now.Add(pendingCookieTTL).Unix(),
		CreatedAtUnix: now.Unix(),
	}); err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store challenge"})
		return
	}

	state := waPendingState{
		Kind:           "register",
		RealmID:        rc.Realm.Id,
		Host:           rc.Host,
		UserID:         rc.User.Id,
		ChallengeHash:  challengeHash,
		PasskeyName:    name,
		ReAuthVerified: true,
		Session:        *session,
	}
	rawState, err := json.Marshal(state)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "marshal challenge"})
		return
	}
	SetWebAuthnChallengeCookie(w, r, rc.Config, rawState, effectiveSigningKey(rc.Config, rc.Realm), now)
	writeHaloJSON(w, http.StatusOK, creation)
}

func (s *WebAuthnService) handleRegisterFinish(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeHaloJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if rc.User == nil || rc.User.Disabled {
		writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if !waVerifyCSRF(r, rc.Config) {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "invalid csrf token"})
		return
	}

	m := rc.Middleware
	mut := m.Mutator()
	if mut == nil {
		writeHaloJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mutator unavailable"})
		return
	}
	now := m.Now()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	rawState, err := ReadWebAuthnChallengeCookie(r, rc.Config, signingKey, now)
	ClearWebAuthnChallengeCookie(w, r, rc.Config)
	if err != nil {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "missing or expired registration challenge"})
		return
	}

	var state waPendingState
	if err := json.Unmarshal(rawState, &state); err != nil || state.Kind != "register" || state.RealmID != rc.Realm.Id || state.UserID != rc.User.Id || state.ChallengeHash == "" {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid registration challenge state"})
		return
	}
	if rc.Realm.CookieDomain == "" && !strings.EqualFold(state.Host, rc.Host) {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "registration challenge host mismatch"})
		return
	}

	if !state.ReAuthVerified {
		if status, msg := acctVerifyReAuthWithPassword(r, rc, now, r.Header.Get(headerCurrentPassword)); status != 0 {
			writeHaloJSON(w, status, map[string]string{"error": msg})
			return
		}
	}

	if _, err := mut.ConsumeToken(r.Context(), rc.Realm.Id, TokenPurposeWebAuthn, state.ChallengeHash, now.Unix()); err != nil {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "registration challenge already used or expired"})
		return
	}

	wa, err := buildWebAuthn(r, rc)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "webauthn configuration error"})
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, waMaxBodyBytes+1))
	if err != nil || len(bodyBytes) > waMaxBodyBytes {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(bodyBytes))
	if err != nil {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed passkey attestation"})
		return
	}

	cred, err := wa.CreateCredential(haloWAUser{rec: rc.User}, state.Session, parsed)
	if err != nil {
		s.recordAuthMetric(rc.Realm.Id, "passkey_register", "failed")
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey registration verification failed"})
		return
	}

	credID := base64.RawURLEncoding.EncodeToString(cred.ID)
	// Reject duplicate credential IDs realm-wide so one user cannot overwrite another user's passkey index.
	if owner, exists := m.Store().GetUserByPasskeyID(rc.Realm.Id, credID); exists && owner != nil {
		writeHaloJSON(w, http.StatusConflict, map[string]string{"error": "passkey already registered"})
		return
	}

	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	newPK := &pb.HaloPasskeyCredential{
		Id:              credID,
		Name:            state.PasskeyName,
		RawId:           append([]byte(nil), cred.ID...),
		PublicKey:       append([]byte(nil), cred.PublicKey...),
		AttestationType: cred.AttestationType,
		Aaguid:          append([]byte(nil), cred.Authenticator.AAGUID...),
		SignCount:       cred.Authenticator.SignCount,
		BackupEligible:  cred.Flags.BackupEligible,
		BackupState:     cred.Flags.BackupState,
		Transports:      transports,
		CreatedAtUnix:   now.Unix(),
	}

	latest, ok := m.Store().GetUserByID(rc.Realm.Id, rc.User.Id)
	if !ok || latest == nil {
		latest = rc.User
	}
	updated := proto.Clone(latest).(*pb.HaloUserRecord)
	if len(updated.Passkeys) >= waMaxPasskeysPerUser {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "maximum passkey limit reached"})
		return
	}
	for _, existing := range updated.Passkeys {
		if existing != nil && existing.Id == credID {
			writeHaloJSON(w, http.StatusConflict, map[string]string{"error": "passkey already registered"})
			return
		}
	}
	updated.Passkeys = append(updated.Passkeys, newPK)
	updated.UpdatedAtUnix = now.Unix()
	if err := mut.UpsertUser(r.Context(), updated); err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store passkey"})
		return
	}

	s.recordAuthMetric(rc.Realm.Id, "passkey_register", "success")
	EmitAudit(m, r, rc, AuditEventPasskeyRegister, "success", "cred="+credID)

	writeHaloJSON(w, http.StatusOK, map[string]any{
		"registered": true,
		"passkey": map[string]any{
			"id":         newPK.Id,
			"name":       newPK.Name,
			"created_at": time.Unix(newPK.CreatedAtUnix, 0).UTC().Format(time.RFC3339),
		},
	})
}

// --- WebAuthn Step-Up Re-Auth Begin / Finish ---

func (s *WebAuthnService) handleReAuthBegin(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeHaloJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if rc.User == nil || rc.User.Disabled {
		writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if !waVerifyCSRF(r, rc.Config) {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "invalid csrf token"})
		return
	}
	if !waMethodAllowedByPolicy(rc.Realm, "passkey") || !waMethodAllowedForUser(rc.User, "passkey") {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "passkeys disabled for account"})
		return
	}
	if len(rc.User.Passkeys) == 0 {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "no passkeys registered"})
		return
	}

	m := rc.Middleware
	mut := m.Mutator()
	if mut == nil {
		writeHaloJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mutator unavailable"})
		return
	}
	now := m.Now()
	ip := loginClientIP(r)
	if m.limiter.check("wa_reauth_ip|"+ip+"|"+rc.Realm.Id, now) ||
		m.limiter.check("wa_reauth_u|"+rc.Realm.Id+"|"+rc.User.Id, now) ||
		!m.limiter.allowWithMax("wa_reauth_begin_ip|"+ip+"|"+rc.Realm.Id, now, 30) ||
		!m.limiter.allowWithMax("wa_reauth_begin_u|"+rc.Realm.Id+"|"+rc.User.Id, now, 30) {
		w.Header().Set("Retry-After", "900")
		writeHaloJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many verification attempts"})
		return
	}

	wa, err := buildWebAuthn(r, rc)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "webauthn configuration error"})
		return
	}

	assertion, session, err := wa.BeginLogin(
		haloWAUser{rec: rc.User},
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to start passkey verification"})
		return
	}

	_, challengeHash, err := acctGenerateToken()
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate challenge id"})
		return
	}
	if err := mut.UpsertToken(r.Context(), &pb.HaloTokenRecord{
		RealmId:       rc.Realm.Id,
		TokenHash:     challengeHash,
		Purpose:       TokenPurposeWebAuthn,
		UserId:        rc.User.Id,
		ExpiresAtUnix: now.Add(pendingCookieTTL).Unix(),
		CreatedAtUnix: now.Unix(),
	}); err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to store challenge"})
		return
	}

	state := waPendingState{
		Kind:          "reauth",
		RealmID:       rc.Realm.Id,
		Host:          rc.Host,
		UserID:        rc.User.Id,
		ChallengeHash: challengeHash,
		Session:       *session,
	}
	rawState, err := json.Marshal(state)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "marshal challenge"})
		return
	}
	SetWebAuthnChallengeCookie(w, r, rc.Config, rawState, effectiveSigningKey(rc.Config, rc.Realm), now)
	writeHaloJSON(w, http.StatusOK, assertion)
}

func (s *WebAuthnService) handleReAuthFinish(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeHaloJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if rc.User == nil || rc.User.Disabled {
		writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if !waVerifyCSRF(r, rc.Config) {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "invalid csrf token"})
		return
	}

	m := rc.Middleware
	mut := m.Mutator()
	if mut == nil {
		writeHaloJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mutator unavailable"})
		return
	}
	now := m.Now()
	ip := loginClientIP(r)
	ipKey := "wa_reauth_ip|" + ip + "|" + rc.Realm.Id
	uKey := "wa_reauth_u|" + rc.Realm.Id + "|" + rc.User.Id
	if m.limiter.check(ipKey, now) || m.limiter.check(uKey, now) {
		w.Header().Set("Retry-After", "900")
		writeHaloJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many verification attempts"})
		return
	}

	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	rawState, err := ReadWebAuthnChallengeCookie(r, rc.Config, signingKey, now)
	ClearWebAuthnChallengeCookie(w, r, rc.Config)
	if err != nil {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "missing or expired verification challenge"})
		return
	}
	var state waPendingState
	if err := json.Unmarshal(rawState, &state); err != nil || state.Kind != "reauth" || state.RealmID != rc.Realm.Id || state.UserID != rc.User.Id || state.ChallengeHash == "" {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid verification challenge state"})
		return
	}
	if rc.Realm.CookieDomain == "" && !strings.EqualFold(state.Host, rc.Host) {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "verification challenge host mismatch"})
		return
	}
	if _, err := mut.ConsumeToken(r.Context(), rc.Realm.Id, TokenPurposeWebAuthn, state.ChallengeHash, now.Unix()); err != nil {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "verification challenge already used or expired"})
		return
	}

	wa, err := buildWebAuthn(r, rc)
	if err != nil {
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "webauthn configuration error"})
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, waMaxBodyBytes+1))
	if err != nil || len(bodyBytes) > waMaxBodyBytes {
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(bodyBytes))
	if err != nil {
		m.limiter.record(ipKey, now)
		m.limiter.record(uKey, now)
		writeHaloJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed passkey assertion"})
		return
	}

	cred, err := wa.ValidateLogin(haloWAUser{rec: rc.User}, state.Session, parsed)
	if err != nil {
		m.limiter.record(ipKey, now)
		m.limiter.record(uKey, now)
		EmitAudit(m, r, rc, AuditEventWebAuthnReAuth, "failed", "assertion_invalid")
		writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "passkey verification failed"})
		return
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		m.limiter.record(ipKey, now)
		m.limiter.record(uKey, now)
		EmitAudit(m, r, rc, AuditEventWebAuthnReAuth, "denied", "uv_required")
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "user verification is required"})
		return
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(cred.ID)
	oldSignCount := waStoredSignCount(rc.User, credIDB64, cred.ID)
	newSignCount := cred.Authenticator.SignCount
	if cred.Authenticator.CloneWarning || (oldSignCount > 0 && newSignCount <= oldSignCount) {
		EmitAudit(m, r, rc, AuditEventPasskeyClone, "blocked",
			fmt.Sprintf("reauth cred=%s old=%d new=%d", credIDB64, oldSignCount, newSignCount))
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "authenticator clone detected"})
		return
	}
	if err := mut.UpdatePasskeySignCount(r.Context(), rc.Realm.Id, rc.User.Id, credIDB64, newSignCount, now.Unix()); err != nil {
		if errors.Is(err, ErrMutatorConflict) {
			writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "authenticator clone detected"})
			return
		}
		writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update passkey counter"})
		return
	}

	SetReAuthCookie(w, r, rc.Config, rc.Realm, ReAuthState{
		RealmID:      rc.Realm.Id,
		Host:         rc.Host,
		UserID:       rc.User.Id,
		SessionEpoch: rc.User.SessionEpoch,
		AMR:          "hwk",
		IssuedAtUnix: now.Unix(),
	}, signingKey, now)
	EmitAudit(m, r, rc, AuditEventWebAuthnReAuth, "success", "cred="+credIDB64)
	writeHaloJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Shared WebAuthn / MFA Helpers ---

func buildWebAuthn(r *http.Request, rc *RouteContext) (*webauthn.WebAuthn, error) {
	rpID := strings.TrimSpace(rc.Realm.RpId)
	if rpID == "" {
		rpID = rc.Host
	}
	rpName := strings.TrimSpace(rc.Realm.RpName)
	if rpName == "" {
		rpName = strings.TrimSpace(rc.Realm.DisplayName)
	}
	if rpName == "" {
		rpName = rc.Host
	}

	origins := make([]string, 0, 3)
	addOrigin := func(o string) {
		if o != "" && !slices.Contains(origins, o) {
			origins = append(origins, o)
		}
	}

	addOrigin("https://" + rc.Host)
	if isOnionHTTPRequest(r, rc.Config) {
		addOrigin("http://" + rc.Host)
	}
	// Allow port-qualified Origin ONLY when its host:port strictly matches r.Host (RFC 6454).
	if rawOrigin := strings.TrimSpace(r.Header.Get("Origin")); rawOrigin != "" && strings.Contains(r.Host, ":") {
		if u, err := url.Parse(rawOrigin); err == nil && strings.EqualFold(u.Host, r.Host) {
			if strings.EqualFold(u.Scheme, "https") || (strings.EqualFold(u.Scheme, "http") && isOnionHTTPRequest(r, rc.Config)) {
				addOrigin(u.Scheme + "://" + u.Host)
			}
		}
	}

	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: rpName,
		RPOrigins:     origins,
	})
}

func waStoredSignCount(user *pb.HaloUserRecord, credIDB64 string, rawID []byte) uint32 {
	if user == nil {
		return 0
	}
	for _, pk := range user.Passkeys {
		if pk == nil {
			continue
		}
		if pk.Id == credIDB64 || (len(rawID) > 0 && bytes.Equal(pk.RawId, rawID)) {
			return pk.SignCount
		}
	}
	return 0
}

func waMethodAllowedByPolicy(realm *pb.HaloRealm, method string) bool {
	if realm == nil || realm.AuthPolicy == nil || len(realm.AuthPolicy.AllowedLoginMethods) == 0 {
		return true
	}
	for _, m := range realm.AuthPolicy.AllowedLoginMethods {
		if strings.EqualFold(strings.TrimSpace(m), method) {
			return true
		}
	}
	return false
}

func waMethodAllowedForUser(user *pb.HaloUserRecord, method string) bool {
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

func waIsMFARequired(realm *pb.HaloRealm) bool {
	return realm != nil && realm.AuthPolicy != nil && strings.EqualFold(strings.TrimSpace(realm.AuthPolicy.MfaPolicy), "required")
}

func waIssueV2Session(w http.ResponseWriter, r *http.Request, rc *RouteContext, user *pb.HaloUserRecord, amr []string, rememberMe bool, now time.Time) {
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	val := SignCookieV2(SessionClaimsV2{
		RealmID:      rc.Realm.Id,
		Host:         rc.Host,
		UserID:       user.Id,
		SessionEpoch: user.SessionEpoch,
		AMR:          sanitizeAMR(amr),
		IssuedAt:     now,
	}, user.PasswordHash, signingKey)
	SetSessionCookieAt(w, r, rc.Config, rc.Realm, val, sessionCookieMaxAge(rc.Config, rc.Realm, rememberMe), now)
}

func waVerifyCSRF(r *http.Request, cfg *pb.HaloConfig) bool {
	cookieVal, err := ReadCSRFCookie(r, cfg)
	if err != nil || cookieVal == "" {
		return false
	}
	token := strings.TrimSpace(r.Header.Get(csrfHeaderName))
	if token == "" {
		token = strings.TrimSpace(r.FormValue("csrf_token"))
	}
	if token == "" {
		token = strings.TrimSpace(r.FormValue(csrfFormField))
	}
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookieVal), []byte(token)) == 1
}

func waResolveRenderer(m *Middleware, fallback *Renderer) *Renderer {
	if m != nil {
		if r, ok := m.TemplateRenderer().(*Renderer); ok && r != nil {
			return r
		}
	}
	if fallback != nil {
		return fallback
	}
	return NewRenderer()
}

func waBuildBasePageData(rc *RouteContext, r *http.Request, nonce, csrf string) PageData {
	brand := rc.Host
	if rc.Realm != nil {
		if rc.Realm.Theme != nil && strings.TrimSpace(rc.Realm.Theme.BrandName) != "" {
			brand = rc.Realm.Theme.BrandName
		} else if strings.TrimSpace(rc.Realm.DisplayName) != "" {
			brand = rc.Realm.DisplayName
		}
	}
	return PageData{
		BrandName: brand,
		Domain:    rc.Host,
		CSPNonce:  nonce,
		CSRFToken: csrf,
		Links: PageLinks{
			LoginURL:    resolveLoginActionPath(rc.Config),
			LogoutURL:   waResolveRoutePath(rc.Config, EndpointLogout, "/logout", func(c *pb.HaloConfig) string { return c.LogoutPath }),
			RegisterURL: waResolveRoutePath(rc.Config, EndpointRegister, "/register", func(c *pb.HaloConfig) string { return c.RegisterPath }),
			AccountURL:  waResolveRoutePath(rc.Config, EndpointAccount, "/account", func(c *pb.HaloConfig) string { return c.AccountPath }),
			ForgotURL:   EndpointForgot,
			MagicURL:    EndpointMagic,
		},
		AllowedMethods: PageAllowedMethods{
			Password:  waMethodAllowedByPolicy(rc.Realm, "password"),
			Passkey:   waMethodAllowedByPolicy(rc.Realm, "passkey"),
			MagicLink: waMethodAllowedByPolicy(rc.Realm, "magic_link"),
			TOTP:      waMethodAllowedByPolicy(rc.Realm, "totp"),
		},
		IsOnion: isOnionHTTPRequest(r, rc.Config),
	}
}

func waResolveRoutePath(cfg *pb.HaloConfig, canonical, defaultRoot string, getter func(*pb.HaloConfig) string) string {
	if cfg != nil && cfg.ExposeRootRoutes {
		return rootRoutePath(getter(cfg), defaultRoot)
	}
	return canonical
}

func waWriteHTMLPage(w http.ResponseWriter, status int, nonce string, body []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", BuildHaloCSP(nonce))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func waRouteCtxWithUser(rc *RouteContext, u *pb.HaloUserRecord) *RouteContext {
	cp := *rc
	cp.User = u
	return &cp
}

func (s *WebAuthnService) recordAuthMetric(realm, method, outcome string) {
	if s != nil && s.metrics != nil && s.metrics.AuthTotal != nil {
		s.metrics.AuthTotal.WithLabelValues(
			sanitizeMetricLabel(realm),
			sanitizeMetricLabel(method),
			sanitizeMetricLabel(outcome),
		).Inc()
		return
	}
	RecordAuthMetric(realm, method, outcome)
}
