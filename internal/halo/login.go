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

func (m *Middleware) handleLogin(w http.ResponseWriter, r *http.Request, domain string, cfg *pb.HaloConfig) {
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
		loginError(w, domain, "", http.StatusBadRequest)
		return
	}

	nextURL := r.FormValue("next")

	csrfCookie, err := r.Cookie(csrfCookieName)
	if err != nil {
		loginError(w, domain, nextURL, http.StatusForbidden)
		return
	}
	csrfForm := r.FormValue(csrfFormField)
	if subtle.ConstantTimeCompare([]byte(csrfCookie.Value), []byte(csrfForm)) != 1 {
		loginError(w, domain, nextURL, http.StatusForbidden)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")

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
		loginError(w, domain, nextURL, http.StatusUnauthorized)
		return
	}

	ttl := int(cfg.SessionTtlDays)
	if ttl <= 0 {
		ttl = defaultTTLDays
	}
	maxAge := ttl * 86400

	cvalue := signCookie(domain, username, targetUser.PasswordHash, cfg.CookieSigningKey, now)
	setHaloCookie(w, cookieName(cfg.CookieName), cvalue, maxAge)

	// Clear CSRF cookie after successful login
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})

	if !isValidNextURL(nextURL) {
		nextURL = "/"
	}

	http.Redirect(w, r, nextURL, http.StatusSeeOther)
}

func loginError(w http.ResponseWriter, domain, nextURL string, status int) {
	if status == http.StatusForbidden {
		http.Error(w, "Forbidden", status)
		return
	}
	serveLoginForm(w, domain, nextURL, status, "Invalid username or password")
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

func generateCSRFToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func serveLoginForm(w http.ResponseWriter, domain, nextURL string, status int, errs ...string) {
	csrf := generateCSRFToken()
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    csrf,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})

	var errorHTML string
	if len(errs) > 0 && errs[0] != "" {
		errorHTML = fmt.Sprintf(`<div class="halo-login__error">%s</div>`, errs[0])
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, loginFormTemplate, html.EscapeString(domain), csrf, errorHTML, html.EscapeString(nextURL))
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
.halo-login__submit{display:flex;align-items:center;justify-content:center;width:100%%;padding:.5rem 1rem;background:#3b82f6;color:#fff;font-family:inherit;font-size:inherit;font-weight:600;border:none;border-radius:6px;cursor:pointer;margin-top:1.5rem;transition:background 100ms ease}
.halo-login__submit:hover{background:#2563eb}
.halo-login__submit:active{background:#1d4ed8}
.halo-login__submit:focus-visible{outline:2px solid #3b82f6;outline-offset:2px}
.halo-login__submit:disabled{opacity:.5;cursor:not-allowed}
.halo-login__footer{text-align:center;font-size:.75rem;color:#5a6478;margin-top:1.5rem;padding-top:1rem;border-top:1px solid rgba(255,255,255,.08)}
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
<form method="POST" action="/__halo/login" autocomplete="on">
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
<button class="halo-login__password-toggle" type="button" aria-label="Show password" onclick="togglePass(this)">
<svg viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
<svg viewBox="0 0 24 24" style="display:none"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>
</button>
</div>
</div>
<button class="halo-login__submit" type="submit">Sign in</button>
</form>
<div class="halo-login__footer"><span class="halo-login__footer-brand">Protected by FLARON</span></div>
</div>
</div>
<script>
function togglePass(btn){var i=btn.parentElement.querySelector('input');var p=i.type==='password';i.type=p?'text':'password';btn.setAttribute('aria-label',p?'Hide password':'Show password');var s=btn.querySelectorAll('svg');s[0].style.display=p?'none':'block';s[1].style.display=p?'block':'none'}
document.querySelector('form').addEventListener('submit',function(){var b=this.querySelector('.halo-login__submit');b.disabled=true;b.textContent='Signing in\u2026'})
</script>
</body>
</html>`
