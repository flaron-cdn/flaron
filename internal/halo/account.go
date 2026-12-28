package halo

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	htmltmpl "html/template"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo/email"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

const (
	acctMaxFormBodyBytes    = 64 * 1024
	acctMaxPasswordBytes    = 72 // bcrypt hard input limit
	acctRecentAuthWindow    = 30 * time.Minute
	acctTOTPCookieName      = "__Host-halo-totp-enroll"
	acctOnionTOTPCookieName = "halo_totp_enroll"
	acctDefaultVerifyHours  = 24
)

type acctPendingTOTPState struct {
	RealmID        string `json:"realm_id"`
	UserID         string `json:"user_id"`
	Host           string `json:"host"`
	Secret         []byte `json:"secret"`
	ReAuthVerified bool   `json:"reauth_verified,omitempty"`
}

// AccountEmailSenderFactory creates an HTTP transactional email.Sender from ProviderConfig.
// Defaults to email.NewSender; overridable in tests.
type AccountEmailSenderFactory func(cfg email.ProviderConfig) (email.Sender, error)

// AccountService implements the self-service /.edge/account handler (profile,
// email change, password/passwordless, personal login modes, passkeys, TOTP &
// recovery codes, and sign-out-everywhere).
type AccountService struct {
	renderer           *Renderer
	metrics            *Metrics
	emailSenderFactory AccountEmailSenderFactory
}

// NewAccountService creates an AccountService.
func NewAccountService(renderer *Renderer, metrics *Metrics) *AccountService {
	if renderer == nil {
		renderer = NewRenderer()
	}
	if metrics == nil {
		metrics = DefaultMetrics()
	}
	return &AccountService{
		renderer: renderer,
		metrics:  metrics,
		emailSenderFactory: func(cfg email.ProviderConfig) (email.Sender, error) {
			return email.NewSender(cfg)
		},
	}
}

// SetEmailSenderFactory overrides the email sender factory (used in tests).
func (a *AccountService) SetEmailSenderFactory(fn AccountEmailSenderFactory) {
	if fn != nil {
		a.emailSenderFactory = fn
	}
}

// HandleAccount is a RouteHandler suitable for Middleware.SetAccountHandler.
func (a *AccountService) HandleAccount(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if rc == nil || rc.Realm == nil || rc.Middleware == nil {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "realm not configured"})
		return
	}
	if rc.User == nil || rc.User.Disabled {
		if wantsHTML(r) {
			loginTarget := resolveLoginActionPath(rc.Config)
			acctPath := waResolveRoutePath(rc.Config, EndpointAccount, "/account", func(c *pb.HaloConfig) string { return c.AccountPath })
			nextTarget := acctPath
			if rt := explicitNonDefaultReturnTo(ValidateAccountReturnTo(r.URL.Query().Get("return_to"), rc.Realm, rc.Middleware.Store(), rc.Host), rc.Realm); rt != "" {
				nextTarget = acctPath + "?return_to=" + url.QueryEscape(rt)
			}
			http.Redirect(w, r, loginTarget+"?next="+url.QueryEscape(nextTarget), http.StatusSeeOther)
			return
		}
		writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		if !wantsHTML(r) && strings.Contains(r.Header.Get("Accept"), "application/json") {
			writeHaloJSON(w, http.StatusOK, acctBuildJSONProfile(rc.Realm, rc.User))
			return
		}
		a.renderAccountPage(w, r, rc, rc.User, http.StatusOK, acctRenderExtras{})

	case http.MethodPost:
		a.handlePost(w, r, rc)

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

type acctRenderExtras struct {
	errMsg        string
	successMsg    string
	noticeMsg     string
	qrSVG         htmltmpl.HTML
	totpSecret    string
	recoveryCodes []string
	reAuthFresh   bool
}

func (a *AccountService) handlePost(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	r.Body = http.MaxBytesReader(w, r.Body, acctMaxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Invalid form submission.")
		return
	}
	if !waVerifyCSRF(r, rc.Config) {
		a.respondError(w, r, rc, rc.User, http.StatusForbidden, "Invalid or expired form token. Please reload and try again.")
		return
	}
	if rc.Middleware.Mutator() == nil {
		a.respondError(w, r, rc, rc.User, http.StatusServiceUnavailable, "Account updates are temporarily unavailable.")
		return
	}

	action := strings.ToLower(strings.TrimSpace(r.FormValue("action")))
	switch action {
	case "reauth_password":
		a.handleReAuthPassword(w, r, rc)
	case "update_profile":
		a.handleUpdateProfile(w, r, rc)
	case "change_email":
		a.handleChangeEmail(w, r, rc)
	case "change_password":
		a.handleChangePassword(w, r, rc)
	case "disable_password":
		a.handleDisablePassword(w, r, rc)
	case "update_login_methods":
		a.handleUpdateLoginMethods(w, r, rc)
	case "rename_passkey":
		a.handleRenamePasskey(w, r, rc)
	case "delete_passkey":
		a.handleDeletePasskey(w, r, rc)
	case "start_totp":
		a.handleStartTOTP(w, r, rc)
	case "confirm_totp":
		a.handleConfirmTOTP(w, r, rc)
	case "regenerate_recovery":
		a.handleRegenerateRecovery(w, r, rc)
	case "disable_totp":
		a.handleDisableTOTP(w, r, rc)
	case "revoke_sessions":
		a.handleRevokeSessions(w, r, rc)
	default:
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Unsupported account action.")
	}
}

// --- 1. Profile Update ---

func (a *AccountService) handleUpdateProfile(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()
	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)

	if err := ApplyAndValidateProfileForm(r, rc.Realm.AuthPolicy, updated, true); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, err.Error())
		return
	}
	updated.UpdatedAtUnix = now.Unix()
	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to save profile.")
		return
	}
	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventProfileUpdate, "success", "")
	m.EmitWebhook(rc.Realm.Id, WebhookEventUserUpdated, map[string]any{
		"user_id":  updated.Id,
		"username": updated.Username,
		"email":    updated.Email,
		"source":   "self_service",
	})
	a.respondSuccess(w, r, rc, updated, "Profile updated.", acctRenderExtras{successMsg: "Profile updated."})
}

// --- 2. Email Change (Re-auth + Verification + Security Alert) ---

func (a *AccountService) handleChangeEmail(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()

	emailLimKey := "email_change|" + rc.Realm.Id + "|" + rc.User.Id
	if m.limiter.check(emailLimKey, now) {
		w.Header().Set("Retry-After", "900")
		a.respondError(w, r, rc, rc.User, http.StatusTooManyRequests, "Too many email change requests. Try again later.")
		return
	}

	if status, msg := acctVerifyReAuth(r, rc, now); status != 0 {
		a.respondError(w, r, rc, rc.User, status, msg)
		return
	}
	m.limiter.record(emailLimKey, now)

	newEmail := strings.ToLower(strings.TrimSpace(r.FormValue("new_email")))
	if newEmail == "" {
		newEmail = strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	}
	if !acctIsValidEmail(newEmail) {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Please enter a valid email address.")
		return
	}
	if strings.EqualFold(newEmail, rc.User.Email) {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "That is already your current email address.")
		return
	}
	if existing, ok := m.Store().GetUserByEmail(rc.Realm.Id, newEmail); ok && existing != nil && existing.Id != rc.User.Id {
		a.respondError(w, r, rc, rc.User, http.StatusConflict, "That email address is already in use.")
		return
	}

	oldEmail := rc.User.Email
	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)
	updated.UpdatedAtUnix = now.Unix()

	provider := a.lookupEmailProvider(m.Store(), rc.Realm)
	needsVerify := provider != nil || acctEmailModeRequiresVerification(rc.Realm)

	if needsVerify {
		rawTok, hashHex, err := acctGenerateToken()
		if err != nil {
			a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to generate verification token.")
			return
		}
		ttlHours := acctDefaultVerifyHours
		if rc.Realm.AuthPolicy != nil && rc.Realm.AuthPolicy.VerifyTokenTtlHours > 0 {
			ttlHours = int(rc.Realm.AuthPolicy.VerifyTokenTtlHours)
		}
		tokRec := &pb.HaloTokenRecord{
			RealmId:       rc.Realm.Id,
			TokenHash:     hashHex,
			Purpose:       "email_change",
			UserId:        updated.Id,
			Email:         newEmail,
			ExpiresAtUnix: now.Add(time.Duration(ttlHours) * time.Hour).Unix(),
			CreatedAtUnix: now.Unix(),
		}
		if err := m.Mutator().UpsertToken(r.Context(), tokRec); err != nil {
			a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to store verification token.")
			return
		}
		updated.PendingEmail = newEmail
		if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
			a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to update pending email.")
			return
		}

		scheme := "https"
		if isOnionHTTPRequest(r, rc.Config) {
			scheme = "http"
		}
		verifyURL := fmt.Sprintf("%s://%s%s?token=%s", scheme, rc.Host, EndpointVerify, url.QueryEscape(rawTok))
		if provider != nil {
			_ = a.sendEmail(r.Context(), provider, rc, updated, "email_change_verify", newEmail, verifyURL, fmt.Sprintf("%d hours", ttlHours), r)
			if oldEmail != "" {
				_ = a.sendEmail(r.Context(), provider, rc, updated, "security_alert", oldEmail, "", "", r)
			}
		}

		EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventEmailChange, "pending_verification", "pending="+newEmail)
		msg := "Verification link sent to your new email address."
		a.respondSuccess(w, r, rc, updated, msg, acctRenderExtras{noticeMsg: msg})
		return
	}

	updated.Email = newEmail
	updated.PendingEmail = ""
	updated.EmailVerified = false
	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to update email.")
		return
	}
	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventEmailChange, "success", "")
	a.respondSuccess(w, r, rc, updated, "Email address updated.", acctRenderExtras{successMsg: "Email address updated."})
}

// --- 3. Change Password / Disable Password (Passwordless) ---

func (a *AccountService) handleChangePassword(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()

	if !waMethodAllowedByPolicy(rc.Realm, "password") {
		a.respondError(w, r, rc, rc.User, http.StatusForbidden, "Password authentication is disabled for this realm.")
		return
	}
	if status, msg := acctVerifyReAuth(r, rc, now); status != 0 {
		a.respondError(w, r, rc, rc.User, status, msg)
		return
	}

	newPassword := r.FormValue("new_password")
	if newPassword == "" {
		newPassword = r.FormValue("password")
	}
	confirm := r.FormValue("password_confirm")
	if confirm != "" && confirm != newPassword {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Passwords do not match.")
		return
	}
	pwPolicy := pwstrength.PolicyFromProto(rc.Realm.AuthPolicy)
	userInputs := []string{rc.User.Username, rc.User.Email, rc.User.DisplayName, rc.Realm.DisplayName, rc.Host}
	if _, err := pwstrength.CheckPassword(r.Context(), newPassword, pwPolicy, userInputs, m.HIBPClient()); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, err.Error())
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcryptMinCost)
	if err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to hash password.")
		return
	}

	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)
	updated.PasswordHash = hash
	updated.PasswordDisabled = false
	updated.SessionEpoch++
	updated.UpdatedAtUnix = now.Unix()

	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to save new password.")
		return
	}

	// Refresh caller's own v2 cookie for the new epoch/hash while invalidating all other devices.
	var amr []string
	if rc.Session != nil {
		amr = rc.Session.AMR
	}
	waIssueV2Session(w, r, rc, updated, amr, false, now)

	if provider := a.lookupEmailProvider(m.Store(), rc.Realm); provider != nil && updated.Email != "" {
		_ = a.sendEmail(r.Context(), provider, rc, updated, "security_alert", updated.Email, "", "", r)
	}

	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventPasswordChange, "success", "updated")
	m.EmitWebhook(rc.Realm.Id, WebhookEventUserSessionRevoked, map[string]any{
		"user_id":       updated.Id,
		"username":      updated.Username,
		"session_epoch": updated.SessionEpoch,
		"reason":        "password_change",
	})
	a.respondSuccess(w, r, rc, updated, "Password updated. Other sessions have been signed out.", acctRenderExtras{successMsg: "Password updated. Other sessions have been signed out."})
}

func (a *AccountService) handleDisablePassword(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()

	if status, msg := acctVerifyReAuth(r, rc, now); status != 0 {
		a.respondError(w, r, rc, rc.User, status, msg)
		return
	}
	if !acctHasNonPasswordFactor(rc.Realm, rc.User) {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Register at least one passkey or enable email sign-in links before disabling your password.")
		return
	}

	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)
	updated.PasswordDisabled = true
	updated.PasswordHash = nil
	updated.SessionEpoch++
	updated.UpdatedAtUnix = now.Unix()

	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to disable password.")
		return
	}

	var amr []string
	if rc.Session != nil {
		amr = rc.Session.AMR
	}
	waIssueV2Session(w, r, rc, updated, amr, false, now)
	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventPasswordChange, "success", "password_disabled")
	a.respondSuccess(w, r, rc, updated, "Password sign-in disabled.", acctRenderExtras{successMsg: "Password sign-in disabled."})
}

// --- 4. Personal Login Methods ---

func (a *AccountService) handleUpdateLoginMethods(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()

	if status, msg := acctVerifyReAuth(r, rc, now); status != 0 {
		a.respondError(w, r, rc, rc.User, status, msg)
		return
	}

	requested := r.Form["methods"]
	if len(requested) == 0 {
		if csv := strings.TrimSpace(r.FormValue("methods")); csv != "" {
			requested = strings.Split(csv, ",")
		}
	}

	var filtered []string
	for _, raw := range requested {
		meth := strings.ToLower(strings.TrimSpace(raw))
		switch meth {
		case "password", "passkey", "magic_link", "totp":
			if waMethodAllowedByPolicy(rc.Realm, meth) && !slices.Contains(filtered, meth) {
				filtered = append(filtered, meth)
			}
		}
	}

	// Ensure user retains at least one usable primary sign-in method.
	hasUsable := false
	for _, meth := range filtered {
		switch meth {
		case "password":
			if !rc.User.PasswordDisabled && len(rc.User.PasswordHash) > 0 {
				hasUsable = true
			}
		case "passkey":
			if len(rc.User.Passkeys) > 0 {
				hasUsable = true
			}
		case "magic_link":
			if acctMagicLinkUsable(rc.Realm, rc.User) {
				hasUsable = true
			}
		}
	}
	if !hasUsable {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "You must keep at least one active sign-in method enabled.")
		return
	}

	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)
	updated.EnabledLoginMethods = filtered
	updated.UpdatedAtUnix = now.Unix()
	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to update sign-in methods.")
		return
	}
	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventLoginMethods, "success", strings.Join(filtered, ","))
	a.respondSuccess(w, r, rc, updated, "Sign-in methods updated.", acctRenderExtras{successMsg: "Sign-in methods updated."})
}

// --- 5. Passkey Management (Rename / Remove) ---

func (a *AccountService) handleRenamePasskey(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()

	pkID := strings.TrimSpace(r.FormValue("passkey_id"))
	newName := strings.TrimSpace(r.FormValue("name"))
	if pkID == "" || newName == "" {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Passkey ID and name are required.")
		return
	}
	if len(newName) > 64 {
		newName = newName[:64]
	}

	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)
	found := false
	for _, pk := range updated.Passkeys {
		if pk != nil && pk.Id == pkID {
			pk.Name = newName
			found = true
			break
		}
	}
	if !found {
		a.respondError(w, r, rc, rc.User, http.StatusNotFound, "Passkey not found.")
		return
	}
	updated.UpdatedAtUnix = now.Unix()
	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to rename passkey.")
		return
	}
	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventPasskeyRename, "success", "cred="+pkID)
	a.respondSuccess(w, r, rc, updated, "Passkey renamed.", acctRenderExtras{successMsg: "Passkey renamed."})
}

func (a *AccountService) handleDeletePasskey(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()

	if status, msg := acctVerifyReAuth(r, rc, now); status != 0 {
		a.respondError(w, r, rc, rc.User, status, msg)
		return
	}

	pkID := strings.TrimSpace(r.FormValue("passkey_id"))
	if pkID == "" {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Passkey ID is required.")
		return
	}

	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)
	kept := make([]*pb.HaloPasskeyCredential, 0, len(updated.Passkeys))
	removed := false
	for _, pk := range updated.Passkeys {
		if pk != nil && pk.Id == pkID {
			removed = true
			continue
		}
		kept = append(kept, pk)
	}
	if !removed {
		a.respondError(w, r, rc, rc.User, http.StatusNotFound, "Passkey not found.")
		return
	}

	// MFA policy guard: cannot delete last passkey when MFA is required and TOTP is not enabled.
	totpActive := updated.Totp != nil && updated.Totp.Enabled
	if len(kept) == 0 && waIsMFARequired(rc.Realm) && !totpActive {
		a.respondError(w, r, rc, rc.User, http.StatusForbidden, "Two-factor authentication is required by this realm; enable an authenticator app before removing your last passkey.")
		return
	}

	// Lockout protection: cannot delete last passkey if no other enabled primary login factor remains.
	passwordUsable := !updated.PasswordDisabled && len(updated.PasswordHash) > 0 &&
		waMethodAllowedByPolicy(rc.Realm, "password") && waMethodAllowedForUser(updated, "password")
	magicUsable := acctMagicLinkUsable(rc.Realm, updated)
	if len(kept) == 0 && !passwordUsable && !magicUsable {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Cannot remove your only remaining sign-in method.")
		return
	}

	updated.Passkeys = kept
	updated.UpdatedAtUnix = now.Unix()
	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to remove passkey.")
		return
	}
	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventPasskeyRemove, "success", "cred="+pkID)
	a.respondSuccess(w, r, rc, updated, "Passkey removed.", acctRenderExtras{successMsg: "Passkey removed."})
}

// --- 6. TOTP Enrollment, Recovery Codes & Disable ---

func (a *AccountService) handleStartTOTP(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	now := rc.Middleware.Now()
	if !waMethodAllowedByPolicy(rc.Realm, "totp") {
		a.respondError(w, r, rc, rc.User, http.StatusForbidden, "Authenticator app MFA is disabled for this realm.")
		return
	}
	if rc.User.Totp != nil && rc.User.Totp.Enabled {
		a.respondError(w, r, rc, rc.User, http.StatusConflict, "Authenticator app is already enabled. Disable it first before enrolling a new key.")
		return
	}
	if status, msg := acctVerifyReAuth(r, rc, now); status != 0 {
		a.respondError(w, r, rc, rc.User, status, msg)
		return
	}

	secret, err := GenerateTOTPSecret()
	if err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to generate authenticator key.")
		return
	}
	issuer := rc.Host
	if strings.TrimSpace(rc.Realm.DisplayName) != "" {
		issuer = rc.Realm.DisplayName
	}
	accountName := rc.User.Email
	if accountName == "" {
		accountName = rc.User.Username
	}
	uri := BuildOTPAuthURI(issuer, accountName, secret)
	qrSVG, err := GenerateQRSVG(uri)
	if err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to generate QR code.")
		return
	}

	acctSetPendingTOTPCookie(w, r, rc, secret, true, now)

	formattedSecret := FormatTOTPSecret(secret)
	if !wantsHTML(r) && strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeHaloJSON(w, http.StatusOK, map[string]any{
			"secret":      formattedSecret,
			"otpauth_uri": uri,
			"qr_svg":      qrSVG,
		})
		return
	}
	a.renderAccountPage(w, r, rc, rc.User, http.StatusOK, acctRenderExtras{
		qrSVG:      htmltmpl.HTML(qrSVG),
		totpSecret: formattedSecret,
	})
}

func (a *AccountService) handleConfirmTOTP(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()

	if rc.User.Totp != nil && rc.User.Totp.Enabled {
		a.respondError(w, r, rc, rc.User, http.StatusConflict, "Authenticator app is already enabled.")
		return
	}

	confirmLimKey := "totp_confirm|" + rc.Realm.Id + "|" + rc.User.Id
	if m.limiter.check(confirmLimKey, now) {
		w.Header().Set("Retry-After", "900")
		a.respondError(w, r, rc, rc.User, http.StatusTooManyRequests, "Too many verification attempts. Try again later.")
		return
	}

	st, err := acctReadPendingTOTPCookie(r, rc, now)
	if err != nil || st == nil || len(st.Secret) == 0 {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Authenticator setup expired. Please start again.")
		return
	}
	if !st.ReAuthVerified {
		if status, msg := acctVerifyReAuth(r, rc, now); status != 0 {
			a.respondError(w, r, rc, rc.User, status, msg)
			return
		}
	}
	secret := st.Secret

	code := strings.TrimSpace(r.FormValue("code"))
	matchedStep, ok := VerifyTOTP(secret, code, now, 0)
	if !ok {
		m.limiter.record(confirmLimKey, now)
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Invalid 6-digit code. Please check your authenticator app and try again.")
		return
	}

	codes, err := GenerateRecoveryCodes(DefaultRecoveryCodeCount)
	if err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to generate recovery codes.")
		return
	}
	hashes := make([][]byte, 0, len(codes))
	for _, c := range codes {
		h, err := HashRecoveryCode(c)
		if err != nil {
			a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to hash recovery codes.")
			return
		}
		hashes = append(hashes, h)
	}

	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)
	updated.Totp = &pb.HaloTOTPConfig{
		Secret:             secret,
		Enabled:            true,
		LastUsedStep:       matchedStep,
		RecoveryCodeHashes: hashes,
	}
	updated.UpdatedAtUnix = now.Unix()
	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to enable authenticator app.")
		return
	}

	acctClearPendingTOTPCookie(w, r, rc.Config)
	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventTOTPEnroll, "success", "")

	if !wantsHTML(r) && strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeHaloJSON(w, http.StatusOK, map[string]any{
			"totp_enabled":   true,
			"recovery_codes": codes,
		})
		return
	}
	a.renderAccountPage(w, r, rc, updated, http.StatusOK, acctRenderExtras{
		successMsg:    "Authenticator app enabled. Save your recovery codes now — they will not be shown again.",
		recoveryCodes: codes,
	})
}

func (a *AccountService) handleRegenerateRecovery(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()
	if rc.User.Totp == nil || !rc.User.Totp.Enabled {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Authenticator app is not enabled.")
		return
	}
	if status, msg := acctVerifyReAuth(r, rc, now); status != 0 {
		a.respondError(w, r, rc, rc.User, status, msg)
		return
	}

	codes, err := GenerateRecoveryCodes(DefaultRecoveryCodeCount)
	if err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to generate recovery codes.")
		return
	}
	hashes := make([][]byte, 0, len(codes))
	for _, c := range codes {
		h, err := HashRecoveryCode(c)
		if err != nil {
			a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to hash recovery codes.")
			return
		}
		hashes = append(hashes, h)
	}

	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)
	updated.Totp.RecoveryCodeHashes = hashes
	updated.UpdatedAtUnix = now.Unix()
	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to save recovery codes.")
		return
	}
	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventRecoveryRegen, "success", "")

	if !wantsHTML(r) && strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeHaloJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
		return
	}
	a.renderAccountPage(w, r, rc, updated, http.StatusOK, acctRenderExtras{
		successMsg:    "New recovery codes generated. Previous codes are now invalid.",
		recoveryCodes: codes,
	})
}

func (a *AccountService) handleDisableTOTP(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	now := m.Now()

	if waIsMFARequired(rc.Realm) && len(rc.User.Passkeys) == 0 {
		a.respondError(w, r, rc, rc.User, http.StatusForbidden, "Two-factor authentication is required by this realm.")
		return
	}
	if status, msg := acctVerifyReAuth(r, rc, now); status != 0 {
		a.respondError(w, r, rc, rc.User, status, msg)
		return
	}

	updated := proto.Clone(rc.User).(*pb.HaloUserRecord)
	updated.Totp = nil
	updated.UpdatedAtUnix = now.Unix()
	if err := m.Mutator().UpsertUser(r.Context(), updated); err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to disable authenticator app.")
		return
	}
	EmitAudit(m, r, waRouteCtxWithUser(rc, updated), AuditEventTOTPDisable, "success", "")
	a.respondSuccess(w, r, rc, updated, "Authenticator app disabled.", acctRenderExtras{successMsg: "Authenticator app disabled."})
}

// --- 7. Sign Out Everywhere ---

func (a *AccountService) handleRevokeSessions(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	m := rc.Middleware
	newEpoch, err := m.Mutator().BumpSessionEpoch(r.Context(), rc.Realm.Id, rc.User.Id)
	if err != nil {
		a.respondError(w, r, rc, rc.User, http.StatusInternalServerError, "Failed to revoke active sessions.")
		return
	}
	ClearSessionCookie(w, r, rc.Config, rc.Realm)
	SetCSRFCookie(w, r, rc.Config, "", -1)
	ClearMFAPendingCookie(w, r, rc.Config)
	ClearWebAuthnChallengeCookie(w, r, rc.Config)
	ClearReAuthCookie(w, r, rc.Config, rc.Realm)
	ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
	ClearAdminPendingActionCookie(w, r, rc.Config, rc.Realm)

	EmitAudit(m, r, rc, AuditEventRevokeSessions, "success", fmt.Sprintf("epoch=%d", newEpoch))
	m.EmitWebhook(rc.Realm.Id, WebhookEventUserSessionRevoked, map[string]any{
		"user_id":       rc.User.Id,
		"username":      rc.User.Username,
		"session_epoch": newEpoch,
		"reason":        "sign_out_everywhere",
	})
	if wantsHTML(r) {
		http.Redirect(w, r, resolveLoginActionPath(rc.Config), http.StatusSeeOther)
		return
	}
	writeHaloJSON(w, http.StatusOK, map[string]any{
		"revoked":       true,
		"session_epoch": newEpoch,
	})
}

// --- Rendering & Internal Helpers ---

func (a *AccountService) renderAccountPage(w http.ResponseWriter, r *http.Request, rc *RouteContext, user *pb.HaloUserRecord, status int, ex acctRenderExtras) {
	csrf := ensureCSRFCookie(w, r, rc.Config)
	nonce := GenerateCSPNonce()

	returnTo := resolveAccountReturnTo(r, rc)
	returnToHost := ""
	if returnTo != "" {
		if u, err := url.Parse(returnTo); err == nil {
			returnToHost = u.Host
		}
	}

	acctPath := waResolveRoutePath(rc.Config, EndpointAccount, "/account", func(c *pb.HaloConfig) string { return c.AccountPath })
	data := waBuildBasePageData(rc, r, nonce, csrf)
	data.ActionURL = acctPath
	data.Error = ex.errMsg
	data.Success = ex.successMsg
	data.Notice = ex.noticeMsg
	data.QRSVG = ex.qrSVG
	data.TOTPSecret = ex.totpSecret
	data.RecoveryCodes = ex.recoveryCodes
	data.ProfileFields = BuildProfileFieldDescriptors(rc.Realm.AuthPolicy, user, true)
	data.Passkeys = acctBuildPasskeyViews(user)
	data.UserProfile = acctBuildUserProfileView(rc.Realm, user)
	returnToParam := explicitNonDefaultReturnTo(returnTo, rc.Realm)
	data.ReturnTo = returnTo
	data.ReturnToParam = returnToParam
	data.ReturnToHost = returnToHost
	data.SetupMode = r.URL.Query().Get("setup") == "1"
	data.ReAuthFresh = ex.reAuthFresh || acctHasFreshReAuth(r, rc, rc.Middleware.Now())
	data.DeviceApprovalEnabled = deviceApprovalEnabled(rc.Realm)
	data.Links.DeviceURL = EndpointDevice
	data.Links.DeviceReAuthURL = EndpointDevice + "?mode=reauth"
	pwPolicy := pwstrength.PolicyFromProto(rc.Realm.AuthPolicy)
	data.PasswordPolicySummary = pwstrength.PolicySummary(pwPolicy)
	data.PasswordPolicyJSON = pwstrength.PolicyJSON(pwPolicy)
	if EffectiveRealmRole(rc.Realm, user) != RealmRoleMember {
		adminURL := EndpointAdmin
		if returnToParam != "" {
			adminURL += "?return_to=" + url.QueryEscape(returnToParam)
		}
		data.Links.AdminURL = adminURL
	}

	renderer := waResolveRenderer(rc.Middleware, a.renderer)
	body, err := renderer.RenderPage("account", rc.Realm.Theme, data)
	if err != nil {
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	waWriteHTMLPage(w, status, nonce, body)
}

func (a *AccountService) respondError(w http.ResponseWriter, r *http.Request, rc *RouteContext, user *pb.HaloUserRecord, status int, msg string) {
	if wantsHTML(r) {
		a.renderAccountPage(w, r, rc, user, status, acctRenderExtras{errMsg: msg})
		return
	}
	writeHaloJSON(w, status, map[string]string{"error": msg})
}

func (a *AccountService) respondSuccess(w http.ResponseWriter, r *http.Request, rc *RouteContext, user *pb.HaloUserRecord, msg string, ex acctRenderExtras) {
	if wantsHTML(r) {
		a.renderAccountPage(w, r, rc, user, http.StatusOK, ex)
		return
	}
	writeHaloJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": msg,
		"profile": acctBuildJSONProfile(rc.Realm, user),
	})
}

func acctVerifyReAuth(r *http.Request, rc *RouteContext, now time.Time) (int, string) {
	curPW := r.FormValue("current_password")
	if curPW == "" {
		curPW = r.Header.Get(headerCurrentPassword)
	}
	return acctVerifyReAuthWithPassword(r, rc, now, curPW)
}

// acctHasFreshReAuth reports whether the caller has a fresh authenticated session
// or valid signed 10-minute reauth cookie bound to realm, host, user, and epoch.
func acctHasFreshReAuth(r *http.Request, rc *RouteContext, now time.Time) bool {
	if rc == nil || rc.User == nil || rc.Realm == nil {
		return false
	}
	if rc.Session != nil && !rc.Session.IssuedAt.IsZero() {
		age := now.Sub(rc.Session.IssuedAt)
		if age >= 0 && age <= acctRecentAuthWindow {
			return true
		}
	}
	if r != nil {
		if _, ok := ReadReAuthCookie(r, rc.Config, rc.Realm, rc.Host, rc.User.Id, rc.User.SessionEpoch, effectiveSigningKey(rc.Config, rc.Realm), now); ok {
			return true
		}
	}
	return false
}

func (a *AccountService) handleReAuthPassword(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	now := rc.Middleware.Now()
	ip := loginClientIP(r)
	acctKey := "reauth_acct|" + rc.Realm.Id + "|" + rc.User.Id
	ipKey := "reauth_ip|" + ip + "|" + rc.Realm.Id
	if rc.Middleware.limiter.check(acctKey, now) || rc.Middleware.limiter.check(ipKey, now) {
		w.Header().Set("Retry-After", "900")
		a.respondError(w, r, rc, rc.User, http.StatusTooManyRequests, "Too many re-authentication attempts. Try again later.")
		return
	}
	passwordEnabled := !rc.User.PasswordDisabled && len(rc.User.PasswordHash) > 0
	if !passwordEnabled {
		a.respondError(w, r, rc, rc.User, http.StatusBadRequest, "Password sign-in is not enabled on this account.")
		return
	}
	curPW := r.FormValue("current_password")
	if curPW == "" {
		curPW = r.Header.Get(headerCurrentPassword)
	}
	if curPW == "" || len(curPW) > acctMaxPasswordBytes || bcrypt.CompareHashAndPassword(rc.User.PasswordHash, []byte(curPW)) != nil {
		rc.Middleware.limiter.record(acctKey, now)
		rc.Middleware.limiter.record(ipKey, now)
		EmitAudit(rc.Middleware, r, rc, AuditEventPasswordReAuth, "failed", "invalid_password")
		a.respondError(w, r, rc, rc.User, http.StatusForbidden, "Current password is incorrect.")
		return
	}
	SetReAuthCookie(w, r, rc.Config, rc.Realm, ReAuthState{
		RealmID:      rc.Realm.Id,
		Host:         rc.Host,
		UserID:       rc.User.Id,
		SessionEpoch: rc.User.SessionEpoch,
		AMR:          "pwd",
		IssuedAtUnix: now.Unix(),
	}, effectiveSigningKey(rc.Config, rc.Realm), now)
	EmitAudit(rc.Middleware, r, rc, AuditEventPasswordReAuth, "success", "")
	msg := "Identity verified for 30 minutes."
	a.respondSuccess(w, r, rc, rc.User, msg, acctRenderExtras{successMsg: msg, reAuthFresh: true})
}

// acctVerifyReAuthWithPassword enforces strong re-authentication before sensitive
// account mutations. Either a fresh session / signed reauth cookie (within
// acctRecentAuthWindow) or a valid current_password (rate-limited) satisfies it.
func acctVerifyReAuthWithPassword(r *http.Request, rc *RouteContext, now time.Time, curPW string) (int, string) {
	if rc == nil || rc.User == nil || rc.Realm == nil || rc.Middleware == nil {
		return http.StatusForbidden, "Re-authentication required."
	}
	ip := loginClientIP(r)
	acctKey := "reauth_acct|" + rc.Realm.Id + "|" + rc.User.Id
	ipKey := "reauth_ip|" + ip + "|" + rc.Realm.Id
	if rc.Middleware.limiter.check(acctKey, now) || rc.Middleware.limiter.check(ipKey, now) {
		return http.StatusTooManyRequests, "Too many re-authentication attempts. Try again later."
	}

	if acctHasFreshReAuth(r, rc, now) {
		return 0, ""
	}

	passwordEnabled := !rc.User.PasswordDisabled && len(rc.User.PasswordHash) > 0
	if passwordEnabled && curPW != "" {
		if len(curPW) > acctMaxPasswordBytes || bcrypt.CompareHashAndPassword(rc.User.PasswordHash, []byte(curPW)) != nil {
			rc.Middleware.limiter.record(acctKey, now)
			rc.Middleware.limiter.record(ipKey, now)
			return http.StatusForbidden, "Current password is incorrect."
		}
		return 0, ""
	}

	return http.StatusForbidden, "Recent verification is required. Confirm with a passkey, another device, or your current password."
}

func acctHasNonPasswordFactor(realm *pb.HaloRealm, user *pb.HaloUserRecord) bool {
	if user == nil {
		return false
	}
	if len(user.Passkeys) > 0 && waMethodAllowedByPolicy(realm, "passkey") && waMethodAllowedForUser(user, "passkey") {
		return true
	}
	return acctMagicLinkUsable(realm, user)
}

func acctMagicLinkUsable(realm *pb.HaloRealm, user *pb.HaloUserRecord) bool {
	if user == nil || strings.TrimSpace(user.Email) == "" {
		return false
	}
	if !waMethodAllowedByPolicy(realm, "magic_link") || !waMethodAllowedForUser(user, "magic_link") {
		return false
	}
	if acctEmailModeRequiresVerification(realm) && !user.EmailVerified {
		return false
	}
	return true
}

func acctEmailModeRequiresVerification(realm *pb.HaloRealm) bool {
	if realm == nil || realm.AuthPolicy == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(realm.AuthPolicy.EmailMode), "required_verified")
}

func acctIsValidEmail(addr string) bool {
	if addr == "" || len(addr) > 254 || strings.ContainsAny(addr, "\r\n ") {
		return false
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil || !strings.EqualFold(parsed.Address, addr) {
		return false
	}
	at := strings.LastIndexByte(addr, '@')
	return at > 0 && at < len(addr)-2 && strings.Contains(addr[at+1:], ".")
}

func acctGenerateToken() (rawToken, hashHex string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	rawToken = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(rawToken))
	return rawToken, hex.EncodeToString(sum[:]), nil
}

func (a *AccountService) lookupEmailProvider(store *Store, realm *pb.HaloRealm) *pb.HaloEmailProvider {
	if store == nil || realm == nil || strings.TrimSpace(realm.EmailProviderId) == "" {
		return nil
	}
	p, ok := store.GetEmailProvider(realm.EmailProviderId)
	if !ok {
		return nil
	}
	return p
}

func (a *AccountService) sendEmail(ctx context.Context, provider *pb.HaloEmailProvider, rc *RouteContext, user *pb.HaloUserRecord, tmplName, toAddr, actionURL, expiresIn string, r *http.Request) error {
	if provider == nil || toAddr == "" {
		return nil
	}
	renderer := waResolveRenderer(rc.Middleware, a.renderer)
	brand := rc.Host
	if rc.Realm.Theme != nil && rc.Realm.Theme.BrandName != "" {
		brand = rc.Realm.Theme.BrandName
	} else if rc.Realm.DisplayName != "" {
		brand = rc.Realm.DisplayName
	}
	ed := EmailData{
		BrandName:  brand,
		Domain:     rc.Host,
		ActionURL:  actionURL,
		Username:   user.Username,
		Email:      toAddr,
		ExpiresIn:  expiresIn,
		IPAddress:  loginClientIP(r),
		UserAgent:  r.UserAgent(),
		OccurredAt: rc.Middleware.Now().UTC().Format(time.RFC3339),
	}
	subj, htmlBody, textBody, err := renderer.RenderEmail(tmplName, rc.Realm.Theme, ed)
	if err != nil {
		a.recordEmailMetric(provider.ProviderType, tmplName, "render_error")
		return err
	}

	cfg := email.ProviderConfig{
		ID:                 provider.Id,
		Name:               provider.Name,
		Type:               provider.ProviderType,
		FromAddress:        provider.FromAddress,
		FromName:           provider.FromName,
		ReplyTo:            provider.ReplyTo,
		AWSRegion:          provider.AwsRegion,
		AWSAccessKeyID:     provider.AwsAccessKeyId,
		AWSSecretAccessKey: provider.AwsSecretAccessKey,
		MailgunDomain:      provider.MailgunDomain,
		MailgunBaseURL:     provider.MailgunBaseUrl,
		APIKey:             provider.ApiKey,
		CustomURL:          provider.CustomUrl,
		CustomHeaders:      provider.CustomHeaders,
		CustomBodyTemplate: provider.CustomBodyTemplate,
	}
	sender, err := a.emailSenderFactory(cfg)
	if err != nil {
		a.recordEmailMetric(provider.ProviderType, tmplName, "config_error")
		return err
	}
	_, err = sender.Send(ctx, email.Message{
		To:       toAddr,
		Subject:  subj,
		HTMLBody: htmlBody,
		TextBody: textBody,
	})
	if err != nil {
		a.recordEmailMetric(provider.ProviderType, tmplName, "failed")
		return err
	}
	a.recordEmailMetric(provider.ProviderType, tmplName, "sent")
	return nil
}

func (a *AccountService) recordEmailMetric(providerType, tmplName, outcome string) {
	if a != nil && a.metrics != nil && a.metrics.EmailTotal != nil {
		a.metrics.EmailTotal.WithLabelValues(
			sanitizeMetricLabel(providerType),
			sanitizeMetricLabel(tmplName),
			sanitizeMetricLabel(outcome),
		).Inc()
		return
	}
	RecordEmailMetric(providerType, tmplName, outcome)
}

func acctBuildPasskeyViews(u *pb.HaloUserRecord) []PagePasskeyView {
	if u == nil || len(u.Passkeys) == 0 {
		return nil
	}
	out := make([]PagePasskeyView, 0, len(u.Passkeys))
	for _, pk := range u.Passkeys {
		if pk == nil {
			continue
		}
		v := PagePasskeyView{
			ID:   pk.Id,
			Name: pk.Name,
		}
		if pk.CreatedAtUnix > 0 {
			v.CreatedAt = time.Unix(pk.CreatedAtUnix, 0).UTC().Format(time.RFC3339)
		}
		if pk.LastUsedAtUnix > 0 {
			v.LastUsedAt = time.Unix(pk.LastUsedAtUnix, 0).UTC().Format(time.RFC3339)
		}
		out = append(out, v)
	}
	return out
}

// ValidateDefaultReturnURL validates a realm's default_return_url config value.
// Empty string is permitted; otherwise it must be a strict https:// URL (or
// http:// on a Tor .onion host) with no userinfo, control chars, or backslashes.
func ValidateDefaultReturnURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 2048 {
		return "", fmt.Errorf("default_return_url must be at most 2048 characters")
	}
	if strings.Contains(s, "\\") {
		return "", fmt.Errorf("default_return_url must not contain backslashes")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", fmt.Errorf("default_return_url must not contain control characters")
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("default_return_url must be a valid absolute url")
	}
	if u.User != nil {
		return "", fmt.Errorf("default_return_url must not contain userinfo")
	}
	scheme := strings.ToLower(u.Scheme)
	hostname := strings.ToLower(u.Hostname())
	if scheme == "https" {
		return s, nil
	}
	if scheme == "http" && strings.HasSuffix(hostname, ".onion") {
		return s, nil
	}
	return "", fmt.Errorf("default_return_url must use https (or http on a .onion host)")
}

// resolveAccountReturnTo returns the validated return_to from query/form,
// falling back to the realm's validated default_return_url when configured.
func resolveAccountReturnTo(r *http.Request, rc *RouteContext) string {
	if rc == nil || rc.Realm == nil || rc.Middleware == nil {
		return ""
	}
	store := rc.Middleware.Store()
	if r != nil {
		raw := r.URL.Query().Get("return_to")
		if raw == "" && r.Method == http.MethodPost {
			raw = r.PostFormValue("return_to")
		}
		if rt := ValidateAccountReturnTo(raw, rc.Realm, store, rc.Host); rt != "" {
			return rt
		}
	}
	return ValidateAccountReturnTo(rc.Realm.DefaultReturnUrl, rc.Realm, store, rc.Host)
}

func sameReturnURL(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Host, ub.Host) &&
		ua.Path == ub.Path &&
		ua.RawQuery == ub.RawQuery &&
		ua.Fragment == ub.Fragment
}

// explicitNonDefaultReturnTo returns "" when returnTo matches the realm's
// configured DefaultReturnUrl so internal links and forms stay clean while
// still displaying the visible "Back to <host>" link. Non-default destinations
// (such as .onion origins or other apps) are preserved verbatim.
func explicitNonDefaultReturnTo(returnTo string, realm *pb.HaloRealm) string {
	returnTo = strings.TrimSpace(returnTo)
	if returnTo == "" || realm == nil {
		return returnTo
	}
	if def, err := ValidateDefaultReturnURL(realm.DefaultReturnUrl); err == nil && def != "" && sameReturnURL(returnTo, def) {
		return ""
	}
	return returnTo
}

// ValidateAccountReturnTo validates an optional return_to URL for /.edge/account
// and /.edge/admin strictly against realm.DefaultReturnUrl, enabled OIDC client
// origins in realm, domains bound to realm in store, or currentHost. Returns ""
// when invalid or disallowed.
func ValidateAccountReturnTo(raw string, realm *pb.HaloRealm, store *Store, currentHost string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 2048 || realm == nil || strings.Contains(s, "\\") {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return ""
	}
	host := strings.ToLower(u.Host)
	origin := scheme + "://" + host

	hostname := strings.ToLower(u.Hostname())
	isOnion := strings.HasSuffix(hostname, ".onion")

	// Allow URLs matching realm.DefaultReturnUrl scheme+host when valid.
	if defURL, derr := ValidateDefaultReturnURL(realm.DefaultReturnUrl); derr == nil && defURL != "" {
		if du, perr := url.Parse(defURL); perr == nil && du.Host != "" {
			ds := strings.ToLower(du.Scheme)
			dh := strings.ToLower(du.Host)
			if ds == scheme && (dh == host || (du.Port() == "" && hostMatchesAllowlist(scheme, host, du.Hostname()))) {
				return s
			}
		}
	}

	// Check enabled OIDC client origins first (loopback HTTP is permitted only here).
	oidcAllowed := false
	if store != nil {
		for _, client := range store.ListOIDCClients(realm.Id) {
			if client == nil || !client.Enabled {
				continue
			}
			for _, candidate := range append(append([]string(nil), client.RedirectUris...), client.PostLogoutRedirectUris...) {
				cu, cerr := url.Parse(candidate)
				if cerr != nil || cu.Host == "" {
					continue
				}
				cs := strings.ToLower(cu.Scheme)
				if cs != "https" && cs != "http" {
					continue
				}
				if cs+"://"+strings.ToLower(cu.Host) == origin {
					oidcAllowed = true
					break
				}
			}
			if oidcAllowed {
				break
			}
		}
	}
	if oidcAllowed {
		return s
	}

	// Non-OIDC http:// is permitted only on .onion services.
	if scheme == "http" && !isOnion {
		return ""
	}

	// Match exact host (only allowing default :443 on https or :80 on http .onion when allowlist omits port).
	if hostMatchesAllowlist(scheme, host, currentHost) {
		return s
	}
	if store != nil {
		for _, d := range store.ListDomainsForRealm(realm.Id) {
			if hostMatchesAllowlist(scheme, host, d) {
				return s
			}
		}
	}
	return ""
}

func hostMatchesAllowlist(urlScheme, urlHost, allowHost string) bool {
	urlHost = strings.ToLower(strings.TrimSpace(urlHost))
	allowHost = strings.ToLower(strings.TrimSpace(allowHost))
	if urlHost == "" || allowHost == "" {
		return false
	}
	if urlHost == allowHost {
		return true
	}
	if h, p, err := net.SplitHostPort(urlHost); err == nil {
		if urlScheme == "https" && p == "443" && h == allowHost {
			return true
		}
		if urlScheme == "http" && p == "80" && strings.HasSuffix(h, ".onion") && h == allowHost {
			return true
		}
	}
	return false
}

func acctBuildUserProfileView(realm *pb.HaloRealm, u *pb.HaloUserRecord) *PageUserProfile {
	if u == nil {
		return nil
	}
	custom := make(map[string]string, len(u.CustomFields))
	for k, v := range u.CustomFields {
		custom[k] = v
	}
	effRoles, effGroups := ResolveEffectiveRolesAndGroups(realm, u.Roles, u.Groups)
	return &PageUserProfile{
		ID:                 u.Id,
		Username:           u.Username,
		Email:              u.Email,
		EmailVerified:      u.EmailVerified,
		PendingEmail:       u.PendingEmail,
		DisplayName:        u.DisplayName,
		GivenName:          u.GivenName,
		FamilyName:         u.FamilyName,
		PhoneNumber:        u.PhoneNumber,
		Locale:             u.Locale,
		Timezone:           u.Timezone,
		TOTPEnabled:        u.Totp != nil && u.Totp.Enabled,
		HasPassword:        len(u.PasswordHash) > 0,
		PasswordDisabled:   u.PasswordDisabled,
		Roles:              append([]string(nil), u.Roles...),
		Groups:             append([]string(nil), u.Groups...),
		EffectiveRoles:     effRoles,
		EffectiveGroups:    effGroups,
		InheritedRoles:     diffInherited(u.Roles, effRoles),
		InheritedGroups:    diffInherited(u.Groups, effGroups),
		RealmRole:          u.RealmRole,
		EffectiveRealmRole: EffectiveRealmRole(realm, u),
		CustomFields:       custom,
	}
}

func acctBuildJSONProfile(realm *pb.HaloRealm, u *pb.HaloUserRecord) map[string]any {
	effRoles, effGroups := ResolveEffectiveRolesAndGroups(realm, u.Roles, u.Groups)
	return map[string]any{
		"id":                   u.Id,
		"username":             u.Username,
		"email":                u.Email,
		"email_verified":       u.EmailVerified,
		"pending_email":        u.PendingEmail,
		"display_name":         u.DisplayName,
		"given_name":           u.GivenName,
		"family_name":          u.FamilyName,
		"phone_number":         u.PhoneNumber,
		"locale":               u.Locale,
		"timezone":             u.Timezone,
		"totp_enabled":         u.Totp != nil && u.Totp.Enabled,
		"password_disabled":    u.PasswordDisabled,
		"roles":                append([]string(nil), u.Roles...),
		"groups":               append([]string(nil), u.Groups...),
		"effective_roles":      effRoles,
		"effective_groups":     effGroups,
		"realm_role":           u.RealmRole,
		"effective_realm_role": EffectiveRealmRole(realm, u),
		"passkeys":             acctBuildPasskeyViews(u),
		"custom_fields":        u.CustomFields,
	}
}

func acctTOTPCookieParams(r *http.Request, cfg *pb.HaloConfig) (string, bool) {
	if isOnionHTTPRequest(r, cfg) {
		return acctOnionTOTPCookieName, false
	}
	return acctTOTPCookieName, true
}

func acctSetPendingTOTPCookie(w http.ResponseWriter, r *http.Request, rc *RouteContext, secret []byte, reAuthVerified bool, now time.Time) {
	name, secure := acctTOTPCookieParams(r, rc.Config)
	raw, err := json.Marshal(acctPendingTOTPState{
		RealmID:        rc.Realm.Id,
		UserID:         rc.User.Id,
		Host:           rc.Host,
		Secret:         secret,
		ReAuthVerified: reAuthVerified,
	})
	if err != nil {
		return
	}
	val := SignPendingCookie("totp_enroll", raw, effectiveSigningKey(rc.Config, rc.Realm), now, pendingCookieTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    val,
		Path:     "/",
		MaxAge:   int(pendingCookieTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func acctReadPendingTOTPCookie(r *http.Request, rc *RouteContext, now time.Time) (*acctPendingTOTPState, error) {
	name, _ := acctTOTPCookieParams(r, rc.Config)
	c, err := r.Cookie(name)
	if err != nil {
		return nil, err
	}
	raw, err := ValidatePendingCookie("totp_enroll", c.Value, effectiveSigningKey(rc.Config, rc.Realm), now)
	if err != nil {
		return nil, err
	}
	var st acctPendingTOTPState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.RealmID != rc.Realm.Id || st.UserID != rc.User.Id || len(st.Secret) == 0 {
		return nil, fmt.Errorf("totp enrollment state mismatch")
	}
	if rc.Realm.CookieDomain == "" && !strings.EqualFold(st.Host, rc.Host) {
		return nil, fmt.Errorf("totp enrollment host mismatch")
	}
	return &st, nil
}

func acctClearPendingTOTPCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig) {
	name, secure := acctTOTPCookieParams(r, cfg)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}
