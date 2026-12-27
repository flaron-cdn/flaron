package halo

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

const (
	defaultCookieName = "__Host-halo"
	onionSessionName  = "halo_session"
	onionCSRFName     = "halo_csrf"
	mfaCookieName     = "__Host-halo-mfa"
	onionMFACookie    = "halo_mfa"
	waCookieName      = "__Host-halo-wa"
	onionWACookie     = "halo_wa"
	oidcReauthReqName = "__Host-halo-oidc-rr"
	onionOIDCReauthR  = "halo_oidc_rr"
	oidcReauthOKName  = "__Host-halo-oidc-ro"
	onionOIDCReauthOK = "halo_oidc_ro"

	payloadParts   = 4 // v1: domain|username|hash_derivative|issued_at
	payloadV2Parts = 8 // v2: v2|realm_id|host|user_id|session_epoch|amr_csv|issued_at|hash_deriv
	signedParts    = 2 // payload.signature

	pendingCookieTTL = 5 * time.Minute
	oidcReauthOKTTL  = 2 * time.Minute
)

// SessionClaimsV2 holds the verified fields extracted from a Halo AAA v2 session cookie.
type SessionClaimsV2 struct {
	RealmID        string
	Host           string
	UserID         string
	SessionEpoch   uint64
	AMR            []string
	IssuedAt       time.Time
	HashDerivative string
}

func cookieName(name string) string {
	if name == "" {
		return defaultCookieName
	}
	return name
}

// parseRememberMe reports whether a form value opts into a persistent session cookie.
func parseRememberMe(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "on", "yes":
		return true
	default:
		return false
	}
}

// sessionCookieMaxAge returns 0 (browser-session cookie) when rememberMe is false,
// or the resolved TTL in seconds (realm -> domain config -> defaultTTLDays) when true.
func sessionCookieMaxAge(cfg *pb.HaloConfig, realm *pb.HaloRealm, rememberMe bool) int {
	if !rememberMe {
		return 0
	}
	var ttlDays int
	if realm != nil && realm.SessionTtlDays > 0 {
		ttlDays = int(realm.SessionTtlDays)
	}
	if ttlDays <= 0 && cfg != nil && cfg.SessionTtlDays > 0 {
		ttlDays = int(cfg.SessionTtlDays)
	}
	if ttlDays <= 0 {
		ttlDays = defaultTTLDays
	}
	return ttlDays * 86400
}

// isOnionHTTPRequest reports whether the request entered via Flaron's loopback
// Tor v3 .onion listener where TLS is terminated by the Tor rendezvous circuit
// rather than HTTPS, requiring __Host- relaxation and Secure: false.
func isOnionHTTPRequest(r *http.Request, cfg *pb.HaloConfig) bool {
	if r == nil || r.TLS != nil {
		return false
	}
	if !strings.EqualFold(r.Header.Get("X-Flaron-Tor"), "onion") {
		return false
	}
	return cfg == nil || cfg.AllowOnionHttp
}

// hostMatchesCookieDomain reports whether host falls within the configured
// cookieDomain scope (exact match or strict subdomain, rejecting empty labels).
func hostMatchesCookieDomain(host, cookieDomain string) bool {
	cdRaw := strings.TrimSpace(cookieDomain)
	if cdRaw == "" || strings.Contains(cdRaw, "..") {
		return false
	}
	cd := myhttp.NormalizeHost(strings.TrimPrefix(cdRaw, "."))
	h := myhttp.NormalizeHost(host)
	if h == "" || cd == "" {
		return false
	}
	return h == cd || strings.HasSuffix(h, "."+cd)
}

// resolveCookieParams computes the effective cookie name, domain attribute, and
// Secure flag for session/csrf/mfa/webauthn cookies across HTTPS, subdomain SSO,
// and Tor .onion HTTP requests.
func resolveCookieParams(r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, kind string) (name, domain string, secure bool) {
	onion := isOnionHTTPRequest(r, cfg)

	switch kind {
	case "csrf":
		if onion {
			return onionCSRFName, "", false
		}
		return csrfCookieName, "", true
	case "mfa":
		if onion {
			return onionMFACookie, "", false
		}
		return mfaCookieName, "", true
	case "webauthn":
		if onion {
			return onionWACookie, "", false
		}
		return waCookieName, "", true
	case "oidc_reauth_req":
		if onion {
			return onionOIDCReauthR, "", false
		}
		return oidcReauthReqName, "", true
	case "oidc_reauth_ok":
		if onion {
			return onionOIDCReauthOK, "", false
		}
		return oidcReauthOKName, "", true
	default: // "session"
		base := ""
		if realm != nil && realm.CookieName != "" {
			base = realm.CookieName
		} else if cfg != nil && cfg.CookieName != "" {
			base = cfg.CookieName
		}
		if base == "" {
			base = defaultCookieName
		}

		if onion {
			if strings.HasPrefix(base, "__Host-") {
				if base == defaultCookieName {
					return onionSessionName, "", false
				}
				return strings.TrimPrefix(base, "__Host-"), "", false
			}
			return base, "", false
		}

		var cookieDomain string
		if realm != nil && strings.TrimSpace(realm.CookieDomain) != "" {
			cookieDomain = strings.TrimSpace(realm.CookieDomain)
		}
		// RFC 6265bis forbids the Domain attribute on __Host- cookies; strip prefix
		// when explicit cross-subdomain SSO cookie_domain is configured.
		if cookieDomain != "" && strings.HasPrefix(base, "__Host-") {
			if base == defaultCookieName {
				base = onionSessionName
			} else {
				base = strings.TrimPrefix(base, "__Host-")
			}
		}
		return base, cookieDomain, true
	}
}

// hashDerivative computes HMAC-SHA256(signingKey, passwordHash) so the raw
// bcrypt hash is never exposed in the cookie payload.
func hashDerivative(signingKey, passwordHash []byte) string {
	mac := hmac.New(sha256.New, signingKey)
	mac.Write(passwordHash)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// signCookie creates a legacy v1 signed cookie value: base64(payload).base64(hmac).
func signCookie(domain, username string, passwordHash, signingKey []byte, issuedAt time.Time) string {
	derivative := hashDerivative(signingKey, passwordHash)
	payload := fmt.Sprintf("%s|%s|%s|%d", domain, username, derivative, issuedAt.Unix())
	sig := computeMAC(signingKey, []byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
}

// validateCookie verifies a legacy v1 cookie signature and extracts its payload fields.
func validateCookie(value string, signingKey []byte) (domain, username, derivative string, issuedAt time.Time, err error) {
	payloadBytes, err := verifySignedPayload(value, signingKey)
	if err != nil {
		return
	}
	fields := strings.SplitN(string(payloadBytes), "|", payloadParts)
	if len(fields) != payloadParts || fields[0] == "v2" {
		err = fmt.Errorf("malformed v1 payload: expected %d fields", payloadParts)
		return
	}

	ts, parseErr := strconv.ParseInt(fields[3], 10, 64)
	if parseErr != nil {
		err = fmt.Errorf("parse issued_at: %w", parseErr)
		return
	}

	domain = fields[0]
	username = fields[1]
	derivative = fields[2]
	issuedAt = time.Unix(ts, 0)
	return
}

// SignCookieV2 creates a Halo AAA v2 signed session cookie:
// base64url("v2|realm_id|host|user_id|session_epoch|amr_csv|issued_at|hash_deriv").base64url(hmac).
func SignCookieV2(claims SessionClaimsV2, passwordHash, signingKey []byte) string {
	deriv := claims.HashDerivative
	if deriv == "" {
		deriv = hashDerivative(signingKey, passwordHash)
	}
	amrCSV := strings.Join(sanitizeAMR(claims.AMR), ",")
	payload := fmt.Sprintf("v2|%s|%s|%s|%d|%s|%d|%s",
		claims.RealmID,
		claims.Host,
		claims.UserID,
		claims.SessionEpoch,
		amrCSV,
		claims.IssuedAt.Unix(),
		deriv,
	)
	sig := computeMAC(signingKey, []byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
}

// ValidateCookieV2 verifies a Halo AAA v2 session cookie and returns its claims.
func ValidateCookieV2(value string, signingKey []byte) (SessionClaimsV2, error) {
	payloadBytes, err := verifySignedPayload(value, signingKey)
	if err != nil {
		return SessionClaimsV2{}, err
	}
	fields := strings.Split(string(payloadBytes), "|")
	if len(fields) != payloadV2Parts || fields[0] != "v2" {
		return SessionClaimsV2{}, fmt.Errorf("malformed v2 cookie payload")
	}
	epoch, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil {
		return SessionClaimsV2{}, fmt.Errorf("parse session_epoch: %w", err)
	}
	ts, err := strconv.ParseInt(fields[6], 10, 64)
	if err != nil {
		return SessionClaimsV2{}, fmt.Errorf("parse issued_at: %w", err)
	}
	var amr []string
	if fields[5] != "" {
		for _, part := range strings.Split(fields[5], ",") {
			if p := strings.TrimSpace(part); p != "" {
				amr = append(amr, p)
			}
		}
	}
	return SessionClaimsV2{
		RealmID:        fields[1],
		Host:           fields[2],
		UserID:         fields[3],
		SessionEpoch:   epoch,
		AMR:            amr,
		IssuedAt:       time.Unix(ts, 0),
		HashDerivative: fields[7],
	}, nil
}

func sanitizeAMR(amr []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(amr))
	for _, m := range amr {
		v := strings.ToLower(strings.TrimSpace(m))
		if v == "" || strings.ContainsAny(v, "|,") {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func verifySignedPayload(value string, signingKey []byte) ([]byte, error) {
	if len(signingKey) < 16 {
		return nil, fmt.Errorf("invalid signing key length")
	}
	parts := strings.SplitN(value, ".", signedParts)
	if len(parts) != signedParts {
		return nil, fmt.Errorf("malformed cookie: expected %d parts", signedParts)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	expected := computeMAC(signingKey, payloadBytes)
	if !hmac.Equal(sigBytes, expected) {
		return nil, fmt.Errorf("invalid signature")
	}
	return payloadBytes, nil
}

// SignPendingCookie signs a short-lived opaque state payload (used for stateless
// cross-edge MFA pending sessions and WebAuthn challenges).
func SignPendingCookie(purpose string, data, signingKey []byte, issuedAt time.Time, ttl time.Duration) string {
	if ttl <= 0 {
		ttl = pendingCookieTTL
	}
	exp := issuedAt.Add(ttl).Unix()
	payload := fmt.Sprintf("p1|%s|%d|%s", purpose, exp, base64.RawURLEncoding.EncodeToString(data))
	sig := computeMAC(signingKey, []byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
}

// ValidatePendingCookie verifies signature, purpose, and expiry of a pending state cookie.
func ValidatePendingCookie(expectedPurpose, value string, signingKey []byte, now time.Time) ([]byte, error) {
	payloadBytes, err := verifySignedPayload(value, signingKey)
	if err != nil {
		return nil, err
	}
	fields := strings.SplitN(string(payloadBytes), "|", 4)
	if len(fields) != 4 || fields[0] != "p1" {
		return nil, fmt.Errorf("malformed pending cookie")
	}
	if fields[1] != expectedPurpose {
		return nil, fmt.Errorf("pending cookie purpose mismatch")
	}
	exp, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse pending cookie expiry: %w", err)
	}
	if now.Unix() > exp {
		return nil, fmt.Errorf("pending cookie expired")
	}
	raw, err := base64.RawURLEncoding.DecodeString(fields[3])
	if err != nil {
		return nil, fmt.Errorf("decode pending cookie data: %w", err)
	}
	return raw, nil
}

func computeMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// SetSessionCookie writes the Halo session cookie honoring HTTPS __Host-, cross-subdomain
// cookie_domain SSO, and automatic .onion HTTP relaxation.
func SetSessionCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, value string, maxAge int) {
	SetSessionCookieAt(w, r, cfg, realm, value, maxAge, time.Now())
}

// SetSessionCookieAt writes the Halo session cookie using an explicit timestamp for
// OIDC prompt=login re-authentication tracking (honoring injected test clocks).
func SetSessionCookieAt(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, value string, maxAge int, now time.Time) {
	name, domain, secure := resolveCookieParams(r, cfg, realm, "session")
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Domain:   domain,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	if value != "" && r != nil {
		if key := effectiveSigningKey(cfg, realm); len(key) >= 16 && hasValidOIDCReauthReqCookie(r, cfg, realm, key, now) {
			clearOIDCReauthReqCookie(w, r, cfg)
			setOIDCReauthOKCookie(w, r, cfg, value, key, now)
		}
	}
}

func sessionValueDigest(val string) string {
	sum := sha256.Sum256([]byte(val))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func setOIDCReauthReqCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, signingKey []byte, now time.Time) {
	name, _, secure := resolveCookieParams(r, cfg, nil, "oidc_reauth_req")
	val := SignPendingCookie("oidc_reauth_req", []byte("1"), signingKey, now, pendingCookieTTL)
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

func hasValidOIDCReauthReqCookie(r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, signingKey []byte, now time.Time) bool {
	if r == nil {
		return false
	}
	name, _, _ := resolveCookieParams(r, cfg, realm, "oidc_reauth_req")
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return false
	}
	_, err = ValidatePendingCookie("oidc_reauth_req", c.Value, signingKey, now)
	return err == nil
}

func clearOIDCReauthReqCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig) {
	name, _, secure := resolveCookieParams(r, cfg, nil, "oidc_reauth_req")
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

func setOIDCReauthOKCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, sessionValue string, signingKey []byte, now time.Time) {
	name, _, secure := resolveCookieParams(r, cfg, nil, "oidc_reauth_ok")
	val := SignPendingCookie("oidc_reauth_ok", []byte(sessionValueDigest(sessionValue)), signingKey, now, oidcReauthOKTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    val,
		Path:     "/",
		MaxAge:   int(oidcReauthOKTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearOIDCReauthOKCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig) {
	okName, _, secure := resolveCookieParams(r, cfg, nil, "oidc_reauth_ok")
	http.SetCookie(w, &http.Cookie{
		Name:     okName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func consumeOIDCReauthOKCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, signingKey []byte, now time.Time) bool {
	if r == nil {
		return false
	}
	okName, _, _ := resolveCookieParams(r, cfg, realm, "oidc_reauth_ok")
	okCookie, err := r.Cookie(okName)
	if err != nil || okCookie.Value == "" {
		return false
	}
	// Always clear after inspection so the marker is strictly single-use.
	clearOIDCReauthOKCookie(w, r, cfg)
	payload, err := ValidatePendingCookie("oidc_reauth_ok", okCookie.Value, signingKey, now)
	if err != nil {
		return false
	}
	sessName, _, _ := resolveCookieParams(r, cfg, realm, "session")
	sessCookie, err := r.Cookie(sessName)
	if err != nil || sessCookie.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sessionValueDigest(sessCookie.Value)), payload) == 1
}

// ClearSessionCookie expires the active Halo session cookie.
func ClearSessionCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm) {
	SetSessionCookie(w, r, cfg, realm, "", -1)
}

// SetCSRFCookie writes the double-submit CSRF cookie honoring .onion HTTP relaxation.
func SetCSRFCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, value string, maxAge int) {
	name, _, secure := resolveCookieParams(r, cfg, nil, "csrf")
	sameSite := http.SameSiteStrictMode
	if !secure {
		sameSite = http.SameSiteLaxMode
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: sameSite,
	})
}

// ReadCSRFCookie reads the active CSRF cookie for the request.
func ReadCSRFCookie(r *http.Request, cfg *pb.HaloConfig) (string, error) {
	name, _, _ := resolveCookieParams(r, cfg, nil, "csrf")
	c, err := r.Cookie(name)
	if err != nil {
		return "", err
	}
	return c.Value, nil
}

// SetMFAPendingCookie writes a signed 5-minute MFA pending cookie.
func SetMFAPendingCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, data, signingKey []byte, now time.Time) {
	name, _, secure := resolveCookieParams(r, cfg, nil, "mfa")
	val := SignPendingCookie("mfa", data, signingKey, now, pendingCookieTTL)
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

// ReadMFAPendingCookie reads and validates the signed MFA pending cookie.
func ReadMFAPendingCookie(r *http.Request, cfg *pb.HaloConfig, signingKey []byte, now time.Time) ([]byte, error) {
	name, _, _ := resolveCookieParams(r, cfg, nil, "mfa")
	c, err := r.Cookie(name)
	if err != nil {
		return nil, err
	}
	return ValidatePendingCookie("mfa", c.Value, signingKey, now)
}

// ClearMFAPendingCookie expires the MFA pending cookie.
func ClearMFAPendingCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig) {
	name, _, secure := resolveCookieParams(r, cfg, nil, "mfa")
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

// SetWebAuthnChallengeCookie writes a signed 5-minute WebAuthn challenge cookie.
func SetWebAuthnChallengeCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, data, signingKey []byte, now time.Time) {
	name, _, secure := resolveCookieParams(r, cfg, nil, "webauthn")
	val := SignPendingCookie("webauthn", data, signingKey, now, pendingCookieTTL)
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

// ReadWebAuthnChallengeCookie reads and validates the signed WebAuthn challenge cookie.
func ReadWebAuthnChallengeCookie(r *http.Request, cfg *pb.HaloConfig, signingKey []byte, now time.Time) ([]byte, error) {
	name, _, _ := resolveCookieParams(r, cfg, nil, "webauthn")
	c, err := r.Cookie(name)
	if err != nil {
		return nil, err
	}
	return ValidatePendingCookie("webauthn", c.Value, signingKey, now)
}

// ClearWebAuthnChallengeCookie expires the WebAuthn challenge cookie.
func ClearWebAuthnChallengeCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig) {
	name, _, secure := resolveCookieParams(r, cfg, nil, "webauthn")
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
