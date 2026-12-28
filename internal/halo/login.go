package halo

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
)

const (
	csrfCookieName      = "__Host-halo-csrf"
	csrfFormField       = "_csrf"
	csrfHeaderName      = "X-Halo-CSRF"
	rateLimitWindow     = 15 * time.Minute
	rateLimitMax        = 5
	maxRateLimitEntries = 10000
	maxLoginBodyBytes   = 16 * 1024
	bcryptMinCost       = 12
)

// dummyHash is a pre-computed bcrypt hash used for timing-safe comparison
// when the requested user doesn't exist.
var dummyHash []byte

func init() {
	h, _ := bcrypt.GenerateFromPassword([]byte("halo-dummy-timing-safe"), bcryptMinCost)
	dummyHash = h
}

type rateLimitEntry struct {
	count    int
	windowAt time.Time
}

type rateLimiter struct {
	mu        sync.Mutex
	entries   map[string]*rateLimitEntry
	lastSweep time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{
		entries: make(map[string]*rateLimitEntry),
	}
}

// check returns true if the request should be rate-limited.
func (rl *rateLimiter) check(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if now.Sub(rl.lastSweep) > rateLimitWindow {
		for k, e := range rl.entries {
			if now.Sub(e.windowAt) > rateLimitWindow {
				delete(rl.entries, k)
			}
		}
		rl.lastSweep = now
	}

	e, ok := rl.entries[key]
	if !ok || now.Sub(e.windowAt) > rateLimitWindow {
		return false
	}
	return e.count >= rateLimitMax
}

// record increments the failure count for a key.
func (rl *rateLimiter) record(key string, now time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.entries) >= maxRateLimitEntries {
		for k, e := range rl.entries {
			if now.Sub(e.windowAt) > rateLimitWindow {
				delete(rl.entries, k)
			}
		}
		if len(rl.entries) >= maxRateLimitEntries {
			var oldestKey string
			var oldestAt time.Time
			for k, e := range rl.entries {
				if oldestKey == "" || e.windowAt.Before(oldestAt) {
					oldestKey = k
					oldestAt = e.windowAt
				}
			}
			if oldestKey != "" {
				delete(rl.entries, oldestKey)
			}
		}
	}

	e, ok := rl.entries[key]
	if !ok || now.Sub(e.windowAt) > rateLimitWindow {
		rl.entries[key] = &rateLimitEntry{count: 1, windowAt: now}
		return
	}
	e.count++
}

// allowWithMax atomically checks and records a request against a custom max
// threshold within rateLimitWindow (used for legitimate-traffic endpoints like
// device_start that should not share the strict 5-failure password limit).
func (rl *rateLimiter) allowWithMax(key string, now time.Time, maxCount int) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	e, ok := rl.entries[key]
	if !ok || now.Sub(e.windowAt) > rateLimitWindow {
		if len(rl.entries) >= maxRateLimitEntries {
			for k, ent := range rl.entries {
				if now.Sub(ent.windowAt) > rateLimitWindow {
					delete(rl.entries, k)
				}
			}
			if len(rl.entries) >= maxRateLimitEntries {
				var oldestKey string
				var oldestAt time.Time
				for k, ent := range rl.entries {
					if oldestKey == "" || ent.windowAt.Before(oldestAt) {
						oldestKey = k
						oldestAt = ent.windowAt
					}
				}
				if oldestKey != "" {
					delete(rl.entries, oldestKey)
				}
			}
		}
		rl.entries[key] = &rateLimitEntry{count: 1, windowAt: now}
		return true
	}
	if e.count >= maxCount {
		return false
	}
	e.count++
	return true
}

func (m *Middleware) handleLogin(w http.ResponseWriter, r *http.Request, domain string, cfg *pb.HaloConfig, realm *pb.HaloRealm) {
	markGenerator(r)
	now := m.timeFn()
	ip := loginClientIP(r)
	limiterKey := ip + "|" + domain

	if m.limiter.check(limiterKey, now) {
		w.Header().Set("Retry-After", "900")
		http.Error(w, "Too many login attempts. Try again later.", http.StatusTooManyRequests)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		loginErrorForRequest(w, r, domain, cfg, "", http.StatusBadRequest)
		return
	}

	nextURL := r.FormValue("next")

	csrfCookieVal, err := ReadCSRFCookie(r, cfg)
	if err != nil {
		loginErrorForRequest(w, r, domain, cfg, nextURL, http.StatusForbidden)
		return
	}
	csrfForm := r.FormValue(csrfFormField)
	if csrfForm == "" {
		csrfForm = r.Header.Get(csrfHeaderName)
	}
	if subtle.ConstantTimeCompare([]byte(csrfCookieVal), []byte(csrfForm)) != 1 {
		loginErrorForRequest(w, r, domain, cfg, nextURL, http.StatusForbidden)
		return
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	rememberMe := parseRememberMe(r.FormValue("remember_me"))

	if realm != nil {
		m.handleRealmPasswordLogin(w, r, domain, cfg, realm, username, password, nextURL, limiterKey, rememberMe, now)
		return
	}

	var targetUser *pb.HaloUser
	for _, u := range cfg.Users {
		if u.Username == username {
			targetUser = u
			break
		}
	}

	var passwordHash []byte
	if targetUser != nil {
		passwordHash = targetUser.PasswordHash
	} else {
		passwordHash = dummyHash
	}

	if err := bcrypt.CompareHashAndPassword(passwordHash, []byte(password)); err != nil || targetUser == nil {
		m.limiter.record(limiterKey, now)
		m.RecordAudit(AuditEvent{
			Event:     "login_failed",
			Domain:    domain,
			Username:  username,
			IPAddress: ip,
			UserAgent: r.UserAgent(),
			Outcome:   "failed",
		})
		loginErrorForRequest(w, r, domain, cfg, nextURL, http.StatusUnauthorized)
		return
	}

	cvalue := signCookie(domain, username, targetUser.PasswordHash, cfg.CookieSigningKey, now)
	SetSessionCookieAt(w, r, cfg, nil, cvalue, sessionCookieMaxAge(cfg, nil, rememberMe), now)

	// Clear CSRF cookie after successful login
	SetCSRFCookie(w, r, cfg, "", -1)

	m.RecordAudit(AuditEvent{
		Event:     "login_success",
		Domain:    domain,
		Username:  username,
		IPAddress: ip,
		UserAgent: r.UserAgent(),
		Outcome:   "success",
	})

	if !isValidNextURL(nextURL) {
		nextURL = "/"
	}

	http.Redirect(w, r, nextURL, http.StatusSeeOther)
}

func (m *Middleware) handleRealmPasswordLogin(w http.ResponseWriter, r *http.Request, domain string, cfg *pb.HaloConfig, realm *pb.HaloRealm, identifier, password, nextURL, limiterKey string, rememberMe bool, now time.Time) {
	// Fail closed when the full Halo AAA FlowHandler is not attached so realm
	// MFA/email-verification/policy enforcement can never be bypassed.
	m.hookMu.RLock()
	hasFlow := m.flowHandler != nil
	m.hookMu.RUnlock()
	if !hasFlow {
		writeHaloJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "realm authentication unavailable"})
		return
	}

	user, ok := m.store.GetUserByUsername(realm.Id, identifier)
	if !ok {
		user, ok = m.store.GetUserByEmail(realm.Id, identifier)
	}

	passwordHash := dummyHash
	eligible := ok && user != nil && !user.Disabled && !user.PasswordDisabled && len(user.PasswordHash) > 0
	if eligible {
		passwordHash = user.PasswordHash
	}

	if err := bcrypt.CompareHashAndPassword(passwordHash, []byte(password)); err != nil || !eligible {
		m.limiter.record(limiterKey, now)
		m.RecordAudit(AuditEvent{
			Event:     "login_failed",
			RealmID:   realm.Id,
			Domain:    domain,
			Username:  identifier,
			IPAddress: loginClientIP(r),
			UserAgent: r.UserAgent(),
			Outcome:   "failed",
		})
		loginErrorForRequest(w, r, domain, cfg, nextURL, http.StatusUnauthorized)
		return
	}

	signingKey := effectiveSigningKey(cfg, realm)
	cvalue := SignCookieV2(SessionClaimsV2{
		RealmID:      realm.Id,
		Host:         domain,
		UserID:       user.Id,
		SessionEpoch: user.SessionEpoch,
		AMR:          []string{"pwd"},
		IssuedAt:     now,
	}, user.PasswordHash, signingKey)

	SetSessionCookieAt(w, r, cfg, realm, cvalue, sessionCookieMaxAge(cfg, realm, rememberMe), now)
	SetCSRFCookie(w, r, cfg, "", -1)

	if mut := m.Mutator(); mut != nil {
		_ = mut.UpdateLastLogin(r.Context(), realm.Id, user.Id, now.Unix())
	}

	m.RecordAudit(AuditEvent{
		Event:     "login_success",
		RealmID:   realm.Id,
		Domain:    domain,
		UserID:    user.Id,
		Username:  user.Username,
		Email:     user.Email,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
	})

	if !isValidNextURL(nextURL) {
		nextURL = "/"
	}
	http.Redirect(w, r, nextURL, http.StatusSeeOther)
}

func (m *Middleware) handleLogout(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	_ = r.ParseForm()

	csrfCookieVal, err := ReadCSRFCookie(r, rc.Config)
	csrfToken := r.FormValue(csrfFormField)
	if csrfToken == "" {
		csrfToken = r.FormValue("csrf_token")
	}
	if csrfToken == "" {
		csrfToken = r.Header.Get(csrfHeaderName)
	}
	if err != nil || csrfToken == "" || subtle.ConstantTimeCompare([]byte(csrfCookieVal), []byte(csrfToken)) != 1 {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "invalid csrf token"})
		return
	}

	allDevices := r.URL.Query().Get("all") == "1" || r.FormValue("all") == "1"
	if allDevices && rc.Realm != nil && rc.User != nil {
		if mut := m.Mutator(); mut != nil {
			newEpoch, err := mut.BumpSessionEpoch(r.Context(), rc.Realm.Id, rc.User.Id)
			if err != nil {
				writeHaloJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to revoke all sessions"})
				return
			}
			m.EmitWebhook(rc.Realm.Id, WebhookEventUserSessionRevoked, map[string]any{
				"user_id":       rc.User.Id,
				"username":      rc.User.Username,
				"session_epoch": newEpoch,
				"reason":        "logout_all_devices",
			})
		}
	}

	ClearSessionCookie(w, r, rc.Config, rc.Realm)
	SetCSRFCookie(w, r, rc.Config, "", -1)
	ClearMFAPendingCookie(w, r, rc.Config)
	ClearWebAuthnChallengeCookie(w, r, rc.Config)
	ClearReAuthCookie(w, r, rc.Config, rc.Realm)
	ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
	ClearAdminPendingActionCookie(w, r, rc.Config, rc.Realm)
	acctClearPendingTOTPCookie(w, r, rc.Config)

	m.RecordAudit(AuditEvent{
		Event:     "logout",
		RealmID:   rc.Config.RealmId,
		Domain:    rc.Host,
		UserID:    authUserID(authResult{user: rc.User}),
		Username:  authUsername(authResult{user: rc.User, legacyUser: rc.LegacyUser}),
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("all=%v", allDevices),
	})

	nextURL := r.FormValue("next")
	if nextURL == "" {
		nextURL = r.URL.Query().Get("next")
	}
	if wantsHTML(r) || nextURL != "" {
		if !isValidNextURL(nextURL) {
			nextURL = "/"
		}
		http.Redirect(w, r, nextURL, http.StatusSeeOther)
		return
	}
	writeHaloJSON(w, http.StatusOK, map[string]any{
		"status":      "logged_out",
		"all_devices": allDevices,
	})
}

func loginErrorForRequest(w http.ResponseWriter, r *http.Request, domain string, cfg *pb.HaloConfig, nextURL string, status int) {
	if status == http.StatusForbidden {
		http.Error(w, "Forbidden", status)
		return
	}
	serveLoginFormForRequest(w, r, domain, cfg, nextURL, status, "Invalid username or password")
}

func isValidNextURL(next string) bool {
	if next == "" {
		return false
	}
	for i := 0; i < len(next); i++ {
		if next[i] < 0x20 || next[i] == 0x7f {
			return false
		}
	}
	if strings.Contains(next, "\\") {
		return false
	}
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return false
	}
	u, err := url.Parse(next)
	if err != nil {
		return false
	}
	if u.Scheme != "" || u.Host != "" {
		return false
	}
	if !strings.HasPrefix(u.Path, "/") {
		return false
	}
	return true
}

func loginClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// GenerateCSRFToken returns a fresh 128-bit hex CSRF token.
func GenerateCSRFToken() string {
	return generateRandomHex(16)
}

// GenerateCSPNonce returns a fresh 128-bit hex CSP script nonce.
func GenerateCSPNonce() string {
	return generateRandomHex(16)
}

func generateRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// BuildHaloCSP returns the strict Content-Security-Policy header using a per-response script nonce.
func BuildHaloCSP(nonce string) string {
	return fmt.Sprintf("default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-%s'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'", nonce)
}

func serveLoginForm(w http.ResponseWriter, domain, nextURL string, status int, errs ...string) {
	serveLoginFormForRequest(w, nil, domain, nil, nextURL, status, errs...)
}

func serveLoginFormForRequest(w http.ResponseWriter, r *http.Request, domain string, cfg *pb.HaloConfig, nextURL string, status int, errs ...string) {
	csrf := ensureCSRFCookie(w, r, cfg)
	nonce := GenerateCSPNonce()

	var errorHTML string
	if len(errs) > 0 && errs[0] != "" {
		errorHTML = fmt.Sprintf(`<div class="halo-login__error">%s</div>`, html.EscapeString(errs[0]))
	}
	actionPath := resolveLoginActionPath(cfg)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", BuildHaloCSP(nonce))
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, loginFormTemplate,
		html.EscapeString(domain),
		csrf,
		errorHTML,
		html.EscapeString(nextURL),
		html.EscapeString(actionPath),
		nonce,
	)
}

var loginFormTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in — %[1]s</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{font-size:16px;-webkit-font-smoothing:antialiased}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen,Ubuntu,Cantarell,sans-serif;font-size:.875rem;line-height:1.5;color:#e8e8ee;background:#1a1a2e;min-height:100vh}
.halo-login{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:1rem}
.halo-login__card{width:100%%;max-width:380px;background:#16213e;border:1px solid rgba(255,255,255,.08);border-radius:12px;padding:2rem;box-shadow:0 8px 24px rgba(0,0,0,.4)}
.halo-login__brand{text-align:center;margin-bottom:2rem}
.halo-login__domain{font-family:"SF Mono",SFMono-Regular,ui-monospace,"DejaVu Sans Mono",Menlo,Consolas,monospace;font-size:1.25rem;font-weight:600;color:#e8e8ee;word-break:break-all}
.halo-login__subtitle{font-size:.8125rem;color:#5a6478;margin-top:.25rem}
.halo-login__error{background:rgba(239,68,68,.15);color:#ef4444;border:1px solid rgba(239,68,68,.3);border-radius:6px;padding:.75rem 1rem;font-size:.8125rem;margin-bottom:1rem}
.halo-login__field{margin-bottom:1rem}
.halo-login__label{display:block;font-size:.8125rem;font-weight:500;color:#8892a4;margin-bottom:.25rem}
.halo-login__input{display:block;width:100%%;padding:.5rem .75rem;background:#0f0f1a;border:1px solid rgba(255,255,255,.08);border-radius:6px;color:#e8e8ee;font-family:inherit;font-size:inherit;transition:border-color 100ms ease}
.halo-login__input:focus{outline:none;border-color:#3b82f6;box-shadow:0 0 0 2px rgba(59,130,246,.25)}
.halo-login__input::placeholder{color:#5a6478}
.halo-login__password-wrap{position:relative}
.halo-login__input--password{padding-right:2.5rem}
.halo-login__password-toggle{position:absolute;right:.5rem;top:50%%;transform:translateY(-50%%);padding:.25rem;color:#5a6478;background:none;border:none;cursor:pointer;display:flex;align-items:center;transition:color 100ms ease}
.halo-login__password-toggle:hover{color:#8892a4}
.halo-login__password-toggle svg{width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round}
.halo-login__submit{display:flex;align-items:center;justify-content:center;width:100%%;padding:.5rem 1rem;background:#3b82f6;color:#fff;font-family:inherit;font-size:inherit;font-weight:600;border:none;border-radius:6px;cursor:pointer;margin-top:1rem;transition:background 100ms ease}
.halo-login__submit:hover{background:#2563eb}
.halo-login__submit:active{background:#1d4ed8}
.halo-login__submit:focus-visible{outline:2px solid #3b82f6;outline-offset:2px}
.halo-login__submit:disabled{opacity:.5;cursor:not-allowed}
.halo-login__check{display:flex;align-items:center;gap:.5rem;margin-top:.25rem;font-size:.8125rem;color:#8892a4;cursor:pointer}
.halo-login__check input[type="checkbox"]{width:.95rem;height:.95rem;margin:0;accent-color:#3b82f6;cursor:pointer}
.halo-login__cookie-note{text-align:center;font-size:.75rem;color:#5a6478;margin-top:.85rem}
.halo-login__footer{text-align:center;font-size:.75rem;color:#5a6478;margin-top:1.25rem;padding-top:1rem;border-top:1px solid rgba(255,255,255,.08)}
.halo-login__footer-brand{font-family:"SF Mono",SFMono-Regular,ui-monospace,"DejaVu Sans Mono",Menlo,Consolas,monospace;font-weight:700;letter-spacing:.08em}
</style>
</head>
<body>
<div class="halo-login">
<div class="halo-login__card">
<div class="halo-login__brand">
<div class="halo-login__domain">%[1]s</div>
<div class="halo-login__subtitle">This site requires authentication</div>
</div>
%[3]s
<form method="POST" action="%[5]s" autocomplete="on">
<input type="hidden" name="_csrf" value="%[2]s">
<input type="hidden" name="next" value="%[4]s">
<div class="halo-login__field">
<label class="halo-login__label" for="username">Username</label>
<input class="halo-login__input" type="text" id="username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
</div>
<div class="halo-login__field">
<label class="halo-login__label" for="password">Password</label>
<div class="halo-login__password-wrap">
<input class="halo-login__input halo-login__input--password" id="password" name="password" type="password" autocomplete="current-password" required>
<button class="halo-login__password-toggle" type="button" aria-label="Show password">
<svg viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
<svg viewBox="0 0 24 24" style="display:none"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>
</button>
</div>
</div>
<label class="halo-login__check" for="remember_me">
<input id="remember_me" name="remember_me" type="checkbox" value="1">
<span>Remember me</span>
</label>
<button class="halo-login__submit" type="submit">Sign in</button>
</form>
<p class="halo-login__cookie-note">Signing in uses a cookie.</p>
<div class="halo-login__footer"><span class="halo-login__footer-brand">Protected by FLARON</span></div>
</div>
</div>
<script nonce="%[6]s">
(function(){var btn=document.querySelector('.halo-login__password-toggle');if(btn){btn.addEventListener('click',function(){var i=btn.parentElement.querySelector('input');var p=i.type==='password';i.type=p?'text':'password';btn.setAttribute('aria-label',p?'Hide password':'Show password');var s=btn.querySelectorAll('svg');s[0].style.display=p?'none':'block';s[1].style.display=p?'block':'none'})}var f=document.querySelector('form');if(f){f.addEventListener('submit',function(){var b=f.querySelector('.halo-login__submit');if(b){b.disabled=true;b.textContent='Signing in\u2026'}})}})();
</script>
</body>
</html>`
