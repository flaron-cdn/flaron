package halo

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

const (
	defaultCookieName      = "__Host-halo"
	onionSessionName       = "halo_session"
	onionCSRFName          = "halo_csrf"
	mfaCookieName          = "__Host-halo-mfa"
	onionMFACookie         = "halo_mfa"
	waCookieName           = "__Host-halo-wa"
	onionWACookie          = "halo_wa"
	oidcReauthReqName      = "__Host-halo-oidc-rr"
	onionOIDCReauthR       = "halo_oidc_rr"
	oidcReauthOKName       = "__Host-halo-oidc-ro"
	onionOIDCReauthOK      = "halo_oidc_ro"
	reauthCookieName       = "__Host-halo-reauth"
	onionReauthCookie      = "halo_reauth"
	deviceCookieName       = "__Host-halo-dev"
	onionDeviceCookie      = "halo_dev"
	adminPendingCookieName = "__Host-halo-adm-pend"
	onionAdminPendingName  = "halo_adm_pend"

	payloadParts   = 4 // v1: domain|username|hash_derivative|issued_at
	payloadV2Parts = 8 // v2: v2|realm_id|host|user_id|session_epoch|amr_csv|issued_at|hash_deriv
	signedParts    = 2 // payload.signature

	pendingCookieTTL     = 5 * time.Minute
	oidcReauthOKTTL      = 2 * time.Minute
	deviceCookieTTL      = 240 * time.Second
	adminPendingTTL      = 5 * time.Minute
	adminPendingMaxBytes = 3072
	csrfCookieMaxAge     = 14400 // 4 hours so multi-tab forms never expire mid-edit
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
	case "reauth":
		if onion {
			return onionReauthCookie, "", false
		}
		return reauthCookieName, "", true
	case "device":
		if onion {
			return onionDeviceCookie, "", false
		}
		return deviceCookieName, "", true
	case "admin_pending":
		if onion {
			return onionAdminPendingName, "", false
		}
		return adminPendingCookieName, "", true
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

// ReAuthState captures a short-lived step-up identity verification grant bound
// to a specific realm, host, user, and session epoch.
type ReAuthState struct {
	RealmID      string `json:"realm_id"`
	Host         string `json:"host"`
	UserID       string `json:"user_id"`
	SessionEpoch uint64 `json:"session_epoch"`
	AMR          string `json:"amr,omitempty"`
	IssuedAtUnix int64  `json:"issued_at_unix"`
}

// SetReAuthCookie writes a signed 10-minute re-authentication cookie.
func SetReAuthCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, state ReAuthState, signingKey []byte, now time.Time) {
	if state.IssuedAtUnix == 0 {
		state.IssuedAtUnix = now.Unix()
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	name, _, secure := resolveCookieParams(r, cfg, realm, "reauth")
	val := SignPendingCookie("reauth", raw, signingKey, now, acctRecentAuthWindow)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    val,
		Path:     "/",
		MaxAge:   int(acctRecentAuthWindow.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ReadReAuthCookie verifies the signed re-authentication cookie against realm,
// host, user, session_epoch, and a non-negative age within acctRecentAuthWindow.
func ReadReAuthCookie(r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, host, userID string, sessionEpoch uint64, signingKey []byte, now time.Time) (ReAuthState, bool) {
	if r == nil || realm == nil || userID == "" {
		return ReAuthState{}, false
	}
	name, _, _ := resolveCookieParams(r, cfg, realm, "reauth")
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return ReAuthState{}, false
	}
	raw, err := ValidatePendingCookie("reauth", c.Value, signingKey, now)
	if err != nil {
		return ReAuthState{}, false
	}
	var st ReAuthState
	if err := json.Unmarshal(raw, &st); err != nil {
		return ReAuthState{}, false
	}
	if st.RealmID != realm.Id || st.UserID != userID || st.SessionEpoch != sessionEpoch {
		return ReAuthState{}, false
	}
	hostOK := strings.EqualFold(st.Host, host)
	if !hostOK && realm.CookieDomain != "" {
		hostOK = hostMatchesCookieDomain(host, realm.CookieDomain) && hostMatchesCookieDomain(st.Host, realm.CookieDomain)
	}
	if !hostOK {
		return ReAuthState{}, false
	}
	age := now.Sub(time.Unix(st.IssuedAtUnix, 0))
	if age < 0 || age > acctRecentAuthWindow {
		return ReAuthState{}, false
	}
	return st, true
}

// ClearReAuthCookie expires the signed re-authentication cookie.
func ClearReAuthCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm) {
	name, _, secure := resolveCookieParams(r, cfg, realm, "reauth")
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

// DevicePendingState binds a requesting browser session to its in-flight
// cross-device approval request.
type DevicePendingState struct {
	RealmID         string `json:"realm_id"`
	Host            string `json:"host"`
	ApprovalToken   string `json:"approval_token"`
	RequesterSecret string `json:"requester_secret"`
	Mode            string `json:"mode"` // "login" | "reauth"
	NextURL         string `json:"next_url,omitempty"`
	RememberMe      bool   `json:"remember_me,omitempty"`
	ExpiresAtUnix   int64  `json:"expires_at_unix"`
}

// SetDevicePendingCookie writes a signed 4-minute cross-device pending cookie.
func SetDevicePendingCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, state DevicePendingState, signingKey []byte, now time.Time) {
	if state.ExpiresAtUnix == 0 {
		state.ExpiresAtUnix = now.Add(deviceCookieTTL).Unix()
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	name, _, secure := resolveCookieParams(r, cfg, realm, "device")
	val := SignPendingCookie("device", raw, signingKey, now, deviceCookieTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    val,
		Path:     "/",
		MaxAge:   int(deviceCookieTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ReadDevicePendingCookie verifies the signed cross-device pending cookie.
func ReadDevicePendingCookie(r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, host string, signingKey []byte, now time.Time) (DevicePendingState, error) {
	if r == nil || realm == nil {
		return DevicePendingState{}, fmt.Errorf("missing request or realm")
	}
	name, _, _ := resolveCookieParams(r, cfg, realm, "device")
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return DevicePendingState{}, fmt.Errorf("missing device pending cookie")
	}
	raw, err := ValidatePendingCookie("device", c.Value, signingKey, now)
	if err != nil {
		return DevicePendingState{}, err
	}
	var st DevicePendingState
	if err := json.Unmarshal(raw, &st); err != nil {
		return DevicePendingState{}, fmt.Errorf("malformed device pending state")
	}
	if st.RealmID != realm.Id || st.ApprovalToken == "" || st.RequesterSecret == "" {
		return DevicePendingState{}, fmt.Errorf("device pending state mismatch")
	}
	if !strings.EqualFold(st.Host, host) {
		return DevicePendingState{}, fmt.Errorf("device pending host mismatch")
	}
	if st.ExpiresAtUnix > 0 && now.Unix() > st.ExpiresAtUnix {
		return DevicePendingState{}, fmt.Errorf("device pending cookie expired")
	}
	return st, nil
}

// ensureCSRFCookie reuses an existing valid CSRF cookie (refreshing its 4-hour
// MaxAge so multiple open tabs stay valid) or generates and sets a fresh one.
func isValidCSRFToken(tok string) bool {
	if len(tok) < 32 || len(tok) > 128 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func ensureCSRFCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig) string {
	var tok string
	if r != nil {
		if existing, err := ReadCSRFCookie(r, cfg); err == nil && isValidCSRFToken(existing) {
			tok = existing
		}
	}
	if tok == "" {
		tok = GenerateCSRFToken()
	}
	SetCSRFCookie(w, r, cfg, tok, csrfCookieMaxAge)
	return tok
}

// ClearDevicePendingCookie expires the cross-device pending cookie.
func ClearDevicePendingCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm) {
	name, _, secure := resolveCookieParams(r, cfg, realm, "device")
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

// AdminPendingAction stores a submitted sensitive /.edge/admin form inside a
// signed 5-minute HttpOnly cookie so step-up verification never discards user input.
type AdminPendingAction struct {
	RealmID      string              `json:"realm_id"`
	Host         string              `json:"host"`
	UserID       string              `json:"user_id"`
	SessionEpoch uint64              `json:"session_epoch"`
	Action       string              `json:"action"`
	Summary      string              `json:"summary"`
	View         string              `json:"view"`
	ReturnTo     string              `json:"return_to,omitempty"`
	Values       map[string][]string `json:"values"`
}

// SetAdminPendingActionCookie marshals and signs a 5-minute pending admin action
// cookie (strictly capped at adminPendingMaxBytes).
func SetAdminPendingActionCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, pa AdminPendingAction, signingKey []byte, now time.Time) error {
	raw, err := json.Marshal(pa)
	if err != nil {
		return err
	}
	if len(raw) > adminPendingMaxBytes {
		return fmt.Errorf("pending action exceeds maximum cookie size")
	}
	name, _, secure := resolveCookieParams(r, cfg, realm, "admin_pending")
	val := SignPendingCookie("admin_pending", raw, signingKey, now, adminPendingTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    val,
		Path:     "/",
		MaxAge:   int(adminPendingTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// ReadAdminPendingActionCookie verifies the signed pending admin action cookie
// against realm, host, user, and session_epoch.
func ReadAdminPendingActionCookie(r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm, host, userID string, sessionEpoch uint64, signingKey []byte, now time.Time) (AdminPendingAction, error) {
	if r == nil || realm == nil || userID == "" {
		return AdminPendingAction{}, fmt.Errorf("missing request or realm")
	}
	name, _, _ := resolveCookieParams(r, cfg, realm, "admin_pending")
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return AdminPendingAction{}, fmt.Errorf("missing pending admin action cookie")
	}
	raw, err := ValidatePendingCookie("admin_pending", c.Value, signingKey, now)
	if err != nil {
		return AdminPendingAction{}, err
	}
	if len(raw) > adminPendingMaxBytes {
		return AdminPendingAction{}, fmt.Errorf("pending admin action oversized")
	}
	var pa AdminPendingAction
	if err := json.Unmarshal(raw, &pa); err != nil {
		return AdminPendingAction{}, fmt.Errorf("malformed pending admin action")
	}
	if pa.RealmID != realm.Id || pa.UserID != userID || pa.SessionEpoch != sessionEpoch || pa.Action == "" {
		return AdminPendingAction{}, fmt.Errorf("pending admin action binding mismatch")
	}
	if !strings.EqualFold(pa.Host, host) {
		return AdminPendingAction{}, fmt.Errorf("pending admin action host mismatch")
	}
	return pa, nil
}

// ClearAdminPendingActionCookie expires the pending admin action cookie.
func ClearAdminPendingActionCookie(w http.ResponseWriter, r *http.Request, cfg *pb.HaloConfig, realm *pb.HaloRealm) {
	name, _, secure := resolveCookieParams(r, cfg, realm, "admin_pending")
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
