package halo

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const magicGenericNotice = "If an account matches that email, we sent a one-time sign-in link."

func (h *FlowHandler) handleMagic(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if !realmAllowsMethod(rc.Realm.AuthPolicy, "magic_link") {
		h.renderPage(w, r, rc, http.StatusForbidden, "magic", PageData{
			ActionURL: EndpointMagic,
			Error:     "Email sign-in links are not enabled for this realm.",
		})
		return
	}

	now := rc.Middleware.Now()
	nextURL := sanitizeRealmRedirectTarget(r.URL.Query().Get("next"), rc.Realm, rc.Middleware.Store(), rc.Host)
	queryToken := strings.TrimSpace(r.URL.Query().Get("token"))

	if r.Method == http.MethodGet {
		if queryToken != "" {
			// Scanner-safe landing confirmation: verify token exists without burning it
			// on GET so email link prefetchers cannot invalidate single-use magic links.
			if _, ok := lookupValidToken(rc.Middleware.Store(), rc.Realm.Id, TokenPurposeMagicLink, queryToken, now); !ok {
				h.renderPage(w, r, rc, http.StatusBadRequest, "magic", PageData{
					NextURL:   nextURL,
					ActionURL: EndpointMagic,
					Error:     "This sign-in link is invalid or has expired.",
				})
				return
			}
			h.renderMagicConfirmPage(w, r, rc, queryToken, nextURL)
			return
		}

		h.renderPage(w, r, rc, http.StatusOK, "magic", PageData{
			NextURL:   nextURL,
			ActionURL: EndpointMagic,
		})
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.renderPage(w, r, rc, http.StatusBadRequest, "magic", PageData{
			ActionURL: EndpointMagic,
			Error:     "Invalid form submission.",
		})
		return
	}
	if formNext := r.FormValue("next"); formNext != "" {
		nextURL = sanitizeRealmRedirectTarget(formNext, rc.Realm, rc.Middleware.Store(), rc.Host)
	}

	if !verifyFlowCSRF(r, rc.Config) {
		h.renderPage(w, r, rc, http.StatusForbidden, "magic", PageData{
			NextURL:   nextURL,
			ActionURL: EndpointMagic,
			Error:     "Session expired. Please try again.",
		})
		return
	}

	// Branch 1: Redeeming a confirmed single-use magic token via POST.
	if submitToken := strings.TrimSpace(r.FormValue("token")); submitToken != "" {
		h.redeemMagicToken(w, r, rc, submitToken, nextURL, now)
		return
	}

	// Branch 2: Requesting a magic link (strictly non-enumerating).
	ip := loginClientIP(r)
	limiterKey := "magic|" + ip + "|" + rc.Realm.Id
	if h.limiter.check(limiterKey, now) {
		w.Header().Set("Retry-After", "900")
		h.renderPage(w, r, rc, http.StatusTooManyRequests, "magic", PageData{
			NextURL:   nextURL,
			ActionURL: EndpointMagic,
			Error:     "Too many requests. Please wait before requesting another link.",
		})
		return
	}

	if err := h.verifyFormGate(r, rc); err != nil {
		h.renderPage(w, r, rc, http.StatusForbidden, "magic", PageData{
			NextURL:   nextURL,
			ActionURL: EndpointMagic,
			Error:     "Security verification failed. Please retry.",
		})
		return
	}

	h.limiter.record(limiterKey, now)
	emailAddr := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	acctLimiterKey := "magic-acct|" + rc.Realm.Id + "|" + emailAddr
	if emailAddr != "" && validateEmailAddress(emailAddr) == nil && !h.limiter.check(acctLimiterKey, now) {
		h.limiter.record(acctLimiterKey, now)
		store := rc.Middleware.Store()
		if user, ok := store.GetUserByEmail(rc.Realm.Id, emailAddr); ok && user != nil && !user.Disabled && userAllowsMethod(user, "magic_link") {
			verifiedOK := effectiveEmailMode(rc.Realm.AuthPolicy) != "required_verified" || user.EmailVerified
			if verifiedOK {
				ttl := defaultMagicTokenTTL
				if rc.Realm.AuthPolicy != nil && rc.Realm.AuthPolicy.MagicTokenTtlMinutes > 0 {
					ttl = time.Duration(rc.Realm.AuthPolicy.MagicTokenTtlMinutes) * time.Minute
				}
				if rawTok, err := issueToken(r.Context(), rc.Middleware.Mutator(), rc.Realm.Id, TokenPurposeMagicLink, user.Id, user.Email, nil, nil, ttl, now); err == nil {
					q := "token=" + url.QueryEscape(rawTok)
					if nextURL != "/" {
						q += "&next=" + url.QueryEscape(nextURL)
					}
					magicURL := buildExternalURL(r, rc.Config, rc.Host, EndpointMagic+"?"+q)
					_ = h.sendRealmEmail(r.Context(), rc, "magic_link", user.Email, EmailData{
						Domain:    rc.Host,
						ActionURL: magicURL,
						Username:  user.Username,
						Email:     user.Email,
						ExpiresIn: formatDurationHuman(ttl),
					})
				}
			}
		}
	}

	h.renderPage(w, r, rc, http.StatusOK, "magic", PageData{
		NextURL:   nextURL,
		ActionURL: EndpointMagic,
		Notice:    magicGenericNotice,
	})
}

func (h *FlowHandler) redeemMagicToken(w http.ResponseWriter, r *http.Request, rc *RouteContext, rawToken, nextURL string, now time.Time) {
	store := rc.Middleware.Store()
	mut := rc.Middleware.Mutator()

	rec, ok := consumeValidToken(r.Context(), store, mut, rc.Realm.Id, TokenPurposeMagicLink, rawToken, now)
	if !ok || rec == nil {
		h.renderPage(w, r, rc, http.StatusBadRequest, "magic", PageData{
			NextURL:   nextURL,
			ActionURL: EndpointMagic,
			Error:     "This sign-in link is invalid or has already been used.",
		})
		return
	}

	user, found := store.GetUserByID(rc.Realm.Id, rec.UserId)
	if !found || user == nil || user.Disabled || !userAllowsMethod(user, "magic_link") {
		h.renderPage(w, r, rc, http.StatusForbidden, "magic", PageData{
			NextURL:   nextURL,
			ActionURL: EndpointMagic,
			Error:     "This account cannot sign in with an email link.",
		})
		return
	}

	// Magic link counts as 1 factor ("eml"). If MFA is required on realm or user,
	// completeFirstFactorSignIn issues a signed MFA pending cookie and redirects to /.edge/mfa.
	h.completeFirstFactorSignIn(w, r, rc, user, "eml", nextURL, parseRememberMe(r.FormValue("remember_me")))
}

func (h *FlowHandler) renderMagicConfirmPage(w http.ResponseWriter, r *http.Request, rc *RouteContext, rawToken, nextURL string) {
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

	cookieNote := `<p class="cookie-note">Signing in uses a cookie.</p>`
	if rc.Realm.Theme != nil && isSafeTemplateURL(rc.Realm.Theme.PrivacyUrl) {
		cookieNote = fmt.Sprintf(`<p class="cookie-note">Signing in uses a cookie (See <a href="%s" rel="noopener noreferrer">Privacy Notice</a>)</p>`,
			html.EscapeString(strings.TrimSpace(rc.Realm.Theme.PrivacyUrl)))
	}

	body := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en" data-color-mode="%s">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — Confirm sign in</title>
<style>
:root { --accent: %s; --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; --text: #0f172a; --muted: #475569; }
[data-color-mode="dark"] { --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #f8fafc; --muted: #94a3b8; }
body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1.5rem; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }
.card { width: 100%%; max-width: 420px; background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 2rem; }
h1 { margin: 0 0 0.5rem; font-size: 1.3rem; }
p { margin: 0 0 1.25rem; color: var(--muted); font-size: 0.92rem; }
.check-row { display: flex; align-items: center; gap: 0.5rem; margin-bottom: 1rem; font-size: 0.875rem; font-weight: 400; cursor: pointer; }
.check-row input[type="checkbox"] { width: 1rem; height: 1rem; margin: 0; accent-color: var(--accent); cursor: pointer; }
.btn { width: 100%%; padding: 0.7rem 1rem; border: none; border-radius: 8px; background: var(--accent); color: #ffffff; font-size: 0.95rem; font-weight: 500; cursor: pointer; }
.cookie-note { margin: 0.85rem 0 0; font-size: 0.8rem; color: var(--muted); text-align: center; }
.cookie-note a { color: var(--accent); text-decoration: none; }
.cookie-note a:hover { text-decoration: underline; }
</style>
</head>
<body>
<main class="card">
  <h1>Complete sign in</h1>
  <p>Confirm that you want to sign in to <strong>%s</strong>.</p>
  <form method="post" action="%s">
    <input type="hidden" name="csrf_token" value="%s">
    <input type="hidden" name="token" value="%s">
    <input type="hidden" name="next" value="%s">
    <label class="check-row" for="remember_me">
      <input id="remember_me" name="remember_me" type="checkbox" value="1">
      <span>Remember me</span>
    </label>
    <button class="btn" type="submit">Continue to sign in</button>
  </form>
  %s
</main>
</body>
</html>`,
		html.EscapeString(colorMode),
		html.EscapeString(brand),
		html.EscapeString(accent),
		html.EscapeString(rc.Host),
		html.EscapeString(EndpointMagic),
		html.EscapeString(csrfTok),
		html.EscapeString(rawToken),
		html.EscapeString(nextURL),
		cookieNote,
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
