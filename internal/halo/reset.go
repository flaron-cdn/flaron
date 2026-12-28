package halo

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

const forgotGenericNotice = "If an account matches that email, we sent a password reset link."

func (h *FlowHandler) handleForgot(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if r.Method == http.MethodGet {
		h.renderPage(w, r, rc, http.StatusOK, "forgot", PageData{
			ActionURL: EndpointForgot,
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	now := rc.Middleware.Now()
	ip := loginClientIP(r)
	limiterKey := "forgot|" + ip + "|" + rc.Realm.Id
	if h.limiter.check(limiterKey, now) {
		w.Header().Set("Retry-After", "900")
		h.renderPage(w, r, rc, http.StatusTooManyRequests, "forgot", PageData{
			ActionURL: EndpointForgot,
			Error:     "Too many password reset requests. Please try again later.",
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.renderPage(w, r, rc, http.StatusBadRequest, "forgot", PageData{
			ActionURL: EndpointForgot,
			Error:     "Invalid form submission.",
		})
		return
	}

	if !verifyFlowCSRF(r, rc.Config) {
		h.renderPage(w, r, rc, http.StatusForbidden, "forgot", PageData{
			ActionURL: EndpointForgot,
			Error:     "Session expired. Please reload and try again.",
		})
		return
	}
	if err := h.verifyFormGate(r, rc); err != nil {
		h.renderPage(w, r, rc, http.StatusForbidden, "forgot", PageData{
			ActionURL: EndpointForgot,
			Error:     "Security verification failed. Please retry.",
		})
		return
	}

	h.limiter.record(limiterKey, now)
	emailAddr := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	acctLimiterKey := "forgot-acct|" + rc.Realm.Id + "|" + emailAddr
	if emailAddr != "" && validateEmailAddress(emailAddr) == nil && !h.limiter.check(acctLimiterKey, now) {
		h.limiter.record(acctLimiterKey, now)
		store := rc.Middleware.Store()
		if user, ok := store.GetUserByEmail(rc.Realm.Id, emailAddr); ok && user != nil && !user.Disabled && !user.PasswordDisabled {
			ttl := defaultResetTokenTTL
			if rc.Realm.AuthPolicy != nil && rc.Realm.AuthPolicy.ResetTokenTtlMinutes > 0 {
				ttl = time.Duration(rc.Realm.AuthPolicy.ResetTokenTtlMinutes) * time.Minute
			}
			if rawTok, err := issueToken(r.Context(), rc.Middleware.Mutator(), rc.Realm.Id, TokenPurposeReset, user.Id, user.Email, nil, nil, ttl, now); err == nil {
				resetURL := buildExternalURL(r, rc.Config, rc.Host, EndpointReset+"?token="+url.QueryEscape(rawTok))
				_ = h.sendRealmEmail(r.Context(), rc, "reset", user.Email, EmailData{
					Domain:    rc.Host,
					ActionURL: resetURL,
					Username:  user.Username,
					Email:     user.Email,
					ExpiresIn: formatDurationHuman(ttl),
				})
			}
		}
	}

	// Strictly non-enumerating response regardless of whether an account exists.
	h.renderPage(w, r, rc, http.StatusOK, "forgot", PageData{
		ActionURL: EndpointForgot,
		Notice:    forgotGenericNotice,
	})
}

func (h *FlowHandler) handleReset(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	now := rc.Middleware.Now()
	queryToken := strings.TrimSpace(r.URL.Query().Get("token"))

	if r.Method == http.MethodGet {
		if _, ok := lookupValidToken(rc.Middleware.Store(), rc.Realm.Id, TokenPurposeReset, queryToken, now); !ok {
			h.renderPage(w, r, rc, http.StatusBadRequest, "forgot", PageData{
				ActionURL: EndpointForgot,
				Error:     "This password reset link is invalid or has expired.",
			})
			return
		}
		h.renderPage(w, r, rc, http.StatusOK, "reset", PageData{
			ActionURL: EndpointReset + "?token=" + url.QueryEscape(queryToken),
		})
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.renderPage(w, r, rc, http.StatusBadRequest, "reset", PageData{
			ActionURL: EndpointReset + "?token=" + url.QueryEscape(queryToken),
			Error:     "Invalid form submission.",
		})
		return
	}

	tok := queryToken
	if tok == "" {
		tok = strings.TrimSpace(r.FormValue("token"))
	}
	actionURL := EndpointReset + "?token=" + url.QueryEscape(tok)

	if !verifyFlowCSRF(r, rc.Config) {
		h.renderPage(w, r, rc, http.StatusForbidden, "reset", PageData{
			ActionURL: actionURL,
			Error:     "Session expired. Please reload and try again.",
		})
		return
	}

	password := r.FormValue("password")
	confirm := r.FormValue("password_confirm")
	if confirm != "" && password != confirm {
		h.renderPage(w, r, rc, http.StatusBadRequest, "reset", PageData{
			ActionURL: actionURL,
			Error:     "Passwords do not match.",
		})
		return
	}
	var resetCtxInputs []string
	if rc.Realm != nil {
		resetCtxInputs = append(resetCtxInputs, rc.Realm.DisplayName, rc.Host)
	}
	if preRec, ok := lookupValidToken(rc.Middleware.Store(), rc.Realm.Id, TokenPurposeReset, tok, now); ok && preRec != nil {
		resetCtxInputs = append(resetCtxInputs, preRec.Email, preRec.Username, preRec.DisplayName)
		if u, found := rc.Middleware.Store().GetUserByID(rc.Realm.Id, preRec.UserId); found && u != nil {
			resetCtxInputs = append(resetCtxInputs, u.Username, u.Email, u.DisplayName)
		}
	}
	if err := validateNewPasswordWithContext(r.Context(), password, rc.Realm.AuthPolicy, resetCtxInputs, rc.Middleware.HIBPClient()); err != nil {
		h.renderPage(w, r, rc, http.StatusBadRequest, "reset", PageData{
			ActionURL: actionURL,
			Error:     err.Error(),
		})
		return
	}

	// Hash password BEFORE consuming the single-use reset token so a hashing error never burns it.
	pwHash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptMinCost)
	if err != nil {
		h.renderPage(w, r, rc, http.StatusInternalServerError, "reset", PageData{
			ActionURL: actionURL,
			Error:     "Unable to update password right now.",
		})
		return
	}

	store := rc.Middleware.Store()
	mut := rc.Middleware.Mutator()
	rec, ok := consumeValidToken(r.Context(), store, mut, rc.Realm.Id, TokenPurposeReset, tok, now)
	if !ok || rec == nil {
		h.renderPage(w, r, rc, http.StatusBadRequest, "forgot", PageData{
			ActionURL: EndpointForgot,
			Error:     "This password reset link is invalid or has already been used.",
		})
		return
	}

	existing, found := store.GetUserByID(rc.Realm.Id, rec.UserId)
	if !found || existing == nil || existing.Disabled {
		h.renderPage(w, r, rc, http.StatusBadRequest, "forgot", PageData{
			ActionURL: EndpointForgot,
			Error:     "Unable to reset password for this account.",
		})
		return
	}

	updated := proto.Clone(existing).(*pb.HaloUserRecord)
	updated.PasswordHash = pwHash
	updated.PasswordDisabled = false
	// Bump session_epoch so all existing sessions across all edges are revoked immediately.
	updated.SessionEpoch++
	updated.UpdatedAtUnix = now.Unix()

	if err := mut.UpsertUser(r.Context(), updated); err != nil {
		h.renderPage(w, r, rc, http.StatusInternalServerError, "reset", PageData{
			ActionURL: actionURL,
			Error:     "Failed to save updated password.",
		})
		return
	}

	ip := loginClientIP(r)
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "password_reset",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    updated.Id,
		Username:  updated.Username,
		Email:     updated.Email,
		IPAddress: ip,
		UserAgent: r.UserAgent(),
		Outcome:   "success",
	})
	rc.Middleware.EmitWebhook(rc.Realm.Id, WebhookEventUserSessionRevoked, map[string]any{
		"user_id":       updated.Id,
		"username":      updated.Username,
		"session_epoch": updated.SessionEpoch,
		"reason":        "password_reset",
	})

	if updated.Email != "" {
		_ = h.sendRealmEmail(r.Context(), rc, "security_alert", updated.Email, EmailData{
			Domain:     rc.Host,
			Username:   updated.Username,
			Email:      updated.Email,
			IPAddress:  ip,
			UserAgent:  r.UserAgent(),
			OccurredAt: now.UTC().Format(time.RFC3339),
		})
	}

	h.renderPage(w, r, rc, http.StatusOK, "login", PageData{
		ActionURL: resolveLoginActionPath(rc.Config),
		Username:  updated.Username,
		Success:   "Your password has been updated and all previous sessions were signed out. Please sign in.",
	})
}

func (h *FlowHandler) handleVerify(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	now := rc.Middleware.Now()
	store := rc.Middleware.Store()

	// GET /.edge/verify?token=... is strictly read-only (scanner-safe) and renders
	// a CSRF-protected confirmation form so email prefetchers never burn or mutate state.
	if r.Method == http.MethodGet {
		tok := strings.TrimSpace(r.URL.Query().Get("token"))
		if tok == "" {
			h.renderPage(w, r, rc, http.StatusBadRequest, "login", PageData{
				ActionURL: resolveLoginActionPath(rc.Config),
				Error:     "Missing verification token.",
			})
			return
		}
		rec, ok := lookupValidToken(store, rc.Realm.Id, "", tok, now)
		if !ok || rec == nil || (rec.Purpose != TokenPurposeVerify && rec.Purpose != TokenPurposeEmailChange) {
			h.renderPage(w, r, rc, http.StatusBadRequest, "login", PageData{
				ActionURL: resolveLoginActionPath(rc.Config),
				Error:     "This verification link is invalid or has expired.",
			})
			return
		}
		h.renderVerifyConfirmPage(w, r, rc, tok, rec.Purpose)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	_ = r.ParseForm()
	if !verifyFlowCSRF(r, rc.Config) {
		h.renderPage(w, r, rc, http.StatusForbidden, "login", PageData{
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Invalid verification request.",
		})
		return
	}
	tok := strings.TrimSpace(r.FormValue("token"))
	if tok == "" {
		tok = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if tok == "" {
		h.renderPage(w, r, rc, http.StatusBadRequest, "login", PageData{
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Missing verification token.",
		})
		return
	}

	mut := rc.Middleware.Mutator()

	// Accept either initial email verification or pending email-change confirmation.
	rec, ok := lookupValidToken(store, rc.Realm.Id, "", tok, now)
	if !ok || rec == nil || (rec.Purpose != TokenPurposeVerify && rec.Purpose != TokenPurposeEmailChange) {
		h.renderPage(w, r, rc, http.StatusBadRequest, "login", PageData{
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "This verification link is invalid or has expired.",
		})
		return
	}

	consumedRec, consumed := consumeValidToken(r.Context(), store, mut, rc.Realm.Id, rec.Purpose, tok, now)
	if !consumed || consumedRec == nil {
		h.renderPage(w, r, rc, http.StatusBadRequest, "login", PageData{
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "This verification link has already been used.",
		})
		return
	}
	rec = consumedRec

	existing, found := store.GetUserByID(rc.Realm.Id, rec.UserId)
	if !found || existing == nil || existing.Disabled {
		h.renderPage(w, r, rc, http.StatusBadRequest, "login", PageData{
			ActionURL: resolveLoginActionPath(rc.Config),
			Error:     "Unable to verify email for this account.",
		})
		return
	}

	updated := proto.Clone(existing).(*pb.HaloUserRecord)
	ip := loginClientIP(r)

	switch rec.Purpose {
	case TokenPurposeVerify:
		updated.EmailVerified = true
		updated.UpdatedAtUnix = now.Unix()
		if err := mut.UpsertUser(r.Context(), updated); err != nil {
			h.renderPage(w, r, rc, http.StatusInternalServerError, "login", PageData{
				ActionURL: resolveLoginActionPath(rc.Config),
				Error:     "Failed to verify email address.",
			})
			return
		}
		rc.Middleware.RecordAudit(AuditEvent{
			Event:     "email_verified",
			RealmID:   rc.Realm.Id,
			Domain:    rc.Host,
			UserID:    updated.Id,
			Username:  updated.Username,
			Email:     updated.Email,
			IPAddress: ip,
			UserAgent: r.UserAgent(),
			Outcome:   "success",
		})
		h.renderPage(w, r, rc, http.StatusOK, "login", PageData{
			ActionURL: resolveLoginActionPath(rc.Config),
			Username:  updated.Username,
			Success:   "Your email address has been verified. You can now sign in.",
		})

	case TokenPurposeEmailChange:
		newEmail := strings.ToLower(strings.TrimSpace(rec.Email))
		pendingEmail := strings.ToLower(strings.TrimSpace(updated.PendingEmail))
		// Strictly require the token's email to match the currently active PendingEmail
		// so older superseded email-change tokens cannot overwrite a newer request.
		if newEmail == "" || pendingEmail == "" || !strings.EqualFold(pendingEmail, newEmail) {
			h.renderPage(w, r, rc, http.StatusBadRequest, "login", PageData{
				ActionURL: resolveLoginActionPath(rc.Config),
				Error:     "This email change request has been superseded or is no longer pending.",
			})
			return
		}
		if other, exists := store.GetUserByEmail(rc.Realm.Id, newEmail); exists && other != nil && other.Id != updated.Id {
			h.renderPage(w, r, rc, http.StatusConflict, "login", PageData{
				ActionURL: resolveLoginActionPath(rc.Config),
				Error:     "That email address is already in use.",
			})
			return
		}

		oldEmail := updated.Email
		updated.Email = newEmail
		updated.PendingEmail = ""
		updated.EmailVerified = true
		// Bump session_epoch so sessions issued under the old email address are revoked.
		updated.SessionEpoch++
		updated.UpdatedAtUnix = now.Unix()
		if err := mut.UpsertUser(r.Context(), updated); err != nil {
			h.renderPage(w, r, rc, http.StatusInternalServerError, "login", PageData{
				ActionURL: resolveLoginActionPath(rc.Config),
				Error:     "Failed to update email address.",
			})
			return
		}
		rc.Middleware.RecordAudit(AuditEvent{
			Event:     "email_changed",
			RealmID:   rc.Realm.Id,
			Domain:    rc.Host,
			UserID:    updated.Id,
			Username:  updated.Username,
			Email:     updated.Email,
			IPAddress: ip,
			UserAgent: r.UserAgent(),
			Outcome:   "success",
		})
		// Notify old email address of the change when available.
		alertTarget := oldEmail
		if alertTarget == "" {
			alertTarget = updated.Email
		}
		if alertTarget != "" {
			_ = h.sendRealmEmail(r.Context(), rc, "security_alert", alertTarget, EmailData{
				Domain:     rc.Host,
				Username:   updated.Username,
				Email:      updated.Email,
				IPAddress:  ip,
				UserAgent:  r.UserAgent(),
				OccurredAt: now.UTC().Format(time.RFC3339),
			})
		}
		h.renderPage(w, r, rc, http.StatusOK, "login", PageData{
			ActionURL: resolveLoginActionPath(rc.Config),
			Username:  updated.Username,
			Success:   "Your email address has been updated and verified. Please sign in again.",
		})
	}
}

func (h *FlowHandler) renderVerifyConfirmPage(w http.ResponseWriter, r *http.Request, rc *RouteContext, rawToken, purpose string) {
	nonce := generateHexToken(16)
	csrfTok, err := ReadCSRFCookie(r, rc.Config)
	if err != nil || csrfTok == "" {
		csrfTok = generateHexToken(32)
		SetCSRFCookie(w, r, rc.Config, csrfTok, 3600)
	}

	brand := rc.Host
	accent := defaultAccentColor
	colorMode := defaultColorMode
	if rc.Realm.Theme != nil {
		if strings.TrimSpace(rc.Realm.Theme.BrandName) != "" {
			brand = strings.TrimSpace(rc.Realm.Theme.BrandName)
		}
		if isValidHexColor(rc.Realm.Theme.AccentColor) {
			accent = strings.TrimSpace(rc.Realm.Theme.AccentColor)
		}
		if cm := strings.ToLower(strings.TrimSpace(rc.Realm.Theme.ColorMode)); cm == "light" || cm == "dark" || cm == "auto" {
			colorMode = cm
		}
	}

	heading := "Verify your email address"
	btnLabel := "Confirm email address"
	if purpose == TokenPurposeEmailChange {
		heading = "Confirm your new email address"
		btnLabel = "Confirm email change"
	}

	body := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en" data-color-mode="%s">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — %s</title>
<style>
:root { --accent: %s; --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; --text: #0f172a; --muted: #475569; }
[data-color-mode="dark"] { --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #f8fafc; --muted: #94a3b8; }
body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1.5rem; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }
.card { width: 100%%; max-width: 420px; background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 2rem; }
h1 { margin: 0 0 0.5rem; font-size: 1.3rem; }
p { margin: 0 0 1.25rem; color: var(--muted); font-size: 0.92rem; }
.btn { width: 100%%; padding: 0.7rem 1rem; border: none; border-radius: 8px; background: var(--accent); color: #ffffff; font-size: 0.95rem; font-weight: 500; cursor: pointer; }
</style>
</head>
<body>
<main class="card">
  <h1>%s</h1>
  <p>Confirm this action for your account on <strong>%s</strong>.</p>
  <form method="post" action="%s">
    <input type="hidden" name="csrf_token" value="%s">
    <input type="hidden" name="token" value="%s">
    <button class="btn" type="submit">%s</button>
  </form>
</main>
</body>
</html>`,
		html.EscapeString(colorMode),
		html.EscapeString(brand),
		html.EscapeString(heading),
		html.EscapeString(accent),
		html.EscapeString(heading),
		html.EscapeString(rc.Host),
		html.EscapeString(EndpointVerify),
		html.EscapeString(csrfTok),
		html.EscapeString(rawToken),
		html.EscapeString(btnLabel),
	)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}
