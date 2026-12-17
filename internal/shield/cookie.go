package shield

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	cookieVersion = "v1"
)

var (
	ErrInvalidCookie  = errors.New("shield: invalid signed cookie")
	ErrExpiredCookie  = errors.New("shield: expired signed cookie")
	ErrCookieMismatch = errors.New("shield: signed cookie context mismatch")
)

// CookieSigner signs and verifies stateless HMAC-SHA256 auth and PoW clearance cookies.
// Keys are domain-separated from the shared cluster secret so cookies validate identically
// across every edge node in the cluster with zero network calls.
type CookieSigner struct {
	authKey      []byte
	clearanceKey []byte
}

// NewCookieSigner derives domain-separated signing keys from masterSecret.
// If masterSecret is shorter than 16 bytes, an ephemeral 32-byte random secret
// is generated so cookies can never be signed with publicly computable keys.
func NewCookieSigner(masterSecret []byte) *CookieSigner {
	secret := masterSecret
	if len(secret) < 16 {
		slog.Warn("shield: cluster secret shorter than 16 bytes; generating ephemeral cookie signing key")
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	return &CookieSigner{
		authKey:      deriveSubkey(secret, "flaron-shield-auth-v1"),
		clearanceKey: deriveSubkey(secret, "flaron-shield-clearance-v1"),
	}
}

func deriveSubkey(secret []byte, purpose string) []byte {
	h := sha256.New()
	h.Write([]byte(purpose))
	h.Write([]byte{0})
	h.Write(secret)
	return h.Sum(nil)
}

// AuthCookieClaims holds verified fields decoded from a signed auth cookie.
type AuthCookieClaims struct {
	Domain      string
	SubjectHash string
	RuleName    string
	IssuedAt    time.Time
	ExpiresAt   time.Time
}

// SignAuthCookie creates an HMAC-SHA256 signed auth cookie value bound to domain.
func (s *CookieSigner) SignAuthCookie(domain, subjectHash, ruleName string, now time.Time, ttl time.Duration) string {
	exp := now.Add(ttl)
	payload := fmt.Sprintf("%s|%s|%s|%s|%d|%d",
		cookieVersion,
		strings.ToLower(domain),
		sanitizeCookieField(subjectHash),
		sanitizeCookieField(ruleName),
		now.Unix(),
		exp.Unix(),
	)
	return signPayload(s.authKey, payload)
}

// VerifyAuthCookie validates signature, domain binding, and expiration of a signed auth cookie.
func (s *CookieSigner) VerifyAuthCookie(value, expectedDomain string, now time.Time) (AuthCookieClaims, error) {
	payload, err := verifyPayload(s.authKey, value)
	if err != nil {
		return AuthCookieClaims{}, err
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 6 || parts[0] != cookieVersion {
		return AuthCookieClaims{}, ErrInvalidCookie
	}
	if !strings.EqualFold(parts[1], expectedDomain) {
		return AuthCookieClaims{}, ErrCookieMismatch
	}
	iat, err1 := strconv.ParseInt(parts[4], 10, 64)
	exp, err2 := strconv.ParseInt(parts[5], 10, 64)
	if err1 != nil || err2 != nil {
		return AuthCookieClaims{}, ErrInvalidCookie
	}
	expTime := time.Unix(exp, 0)
	if now.After(expTime) {
		return AuthCookieClaims{}, ErrExpiredCookie
	}
	return AuthCookieClaims{
		Domain:      parts[1],
		SubjectHash: parts[2],
		RuleName:    parts[3],
		IssuedAt:    time.Unix(iat, 0),
		ExpiresAt:   expTime,
	}, nil
}

// ClearanceClaims holds verified fields decoded from a signed PoW clearance cookie.
type ClearanceClaims struct {
	Domain          string
	UAFamily        string
	IPPrefix        string
	IssuedAt        time.Time
	ExpiresAt       time.Time
	Difficulty      uint8
	HeadlessScore   int
	HeadlessSignals []string
}

// SignClearanceCookie creates an HMAC-SHA256 signed PoW clearance cookie bound to
// domain, UA family, and optional IP prefix (never Accept-Encoding).
func (s *CookieSigner) SignClearanceCookie(domain, uaFamily, ipPrefix string, now time.Time, ttl time.Duration) string {
	return s.SignClearanceCookieWithMeta(domain, uaFamily, ipPrefix, 0, 0, nil, now, ttl)
}

// SignClearanceCookieWithMeta creates a signed PoW clearance cookie carrying
// optional solve metadata (difficulty bits, headless score, compact signals).
func (s *CookieSigner) SignClearanceCookieWithMeta(
	domain, uaFamily, ipPrefix string,
	difficulty uint8,
	headlessScore int,
	headlessSignals []string,
	now time.Time,
	ttl time.Duration,
) string {
	exp := now.Add(ttl)
	if difficulty == 0 && headlessScore == 0 && len(headlessSignals) == 0 {
		payload := fmt.Sprintf("%s|%s|%s|%s|%d|%d",
			cookieVersion,
			strings.ToLower(domain),
			sanitizeCookieField(uaFamily),
			sanitizeCookieField(ipPrefix),
			now.Unix(),
			exp.Unix(),
		)
		return signPayload(s.clearanceKey, payload)
	}
	if headlessScore < 0 {
		headlessScore = 0
	}
	if headlessScore > 100 {
		headlessScore = 100
	}
	sigCompact := compactHeadlessSignals(headlessSignals)
	payload := fmt.Sprintf("%s|%s|%s|%s|%d|%d|%d|%d|%s",
		cookieVersion,
		strings.ToLower(domain),
		sanitizeCookieField(uaFamily),
		sanitizeCookieField(ipPrefix),
		now.Unix(),
		exp.Unix(),
		difficulty,
		headlessScore,
		sigCompact,
	)
	return signPayload(s.clearanceKey, payload)
}

func compactHeadlessSignals(signals []string) string {
	if len(signals) == 0 {
		return ""
	}
	const maxSignals = 8
	const maxTotalLen = 128
	out := make([]string, 0, len(signals))
	total := 0
	for _, sig := range signals {
		clean := strings.ReplaceAll(sanitizeCookieField(sig), ",", "_")
		if clean == "" {
			continue
		}
		addLen := len(clean)
		if len(out) > 0 {
			addLen++ // comma
		}
		if len(out) >= maxSignals || total+addLen > maxTotalLen {
			break
		}
		out = append(out, clean)
		total += addLen
	}
	return strings.Join(out, ",")
}

// VerifyClearanceCookie validates signature, domain, UA family, optional IP prefix, and expiry.
// Accepts both legacy 6-field cookies and extended 9-field cookies carrying PoW provenance metadata.
func (s *CookieSigner) VerifyClearanceCookie(value, expectedDomain, expectedUAFamily, expectedIPPrefix string, bindIP bool, now time.Time) (ClearanceClaims, error) {
	payload, err := verifyPayload(s.clearanceKey, value)
	if err != nil {
		return ClearanceClaims{}, err
	}
	parts := strings.Split(payload, "|")
	if (len(parts) != 6 && len(parts) != 9) || parts[0] != cookieVersion {
		return ClearanceClaims{}, ErrInvalidCookie
	}
	if !strings.EqualFold(parts[1], expectedDomain) {
		return ClearanceClaims{}, ErrCookieMismatch
	}
	if parts[2] != sanitizeCookieField(expectedUAFamily) {
		return ClearanceClaims{}, ErrCookieMismatch
	}
	if bindIP && parts[3] != sanitizeCookieField(expectedIPPrefix) {
		return ClearanceClaims{}, ErrCookieMismatch
	}
	iat, err1 := strconv.ParseInt(parts[4], 10, 64)
	exp, err2 := strconv.ParseInt(parts[5], 10, 64)
	if err1 != nil || err2 != nil {
		return ClearanceClaims{}, ErrInvalidCookie
	}
	expTime := time.Unix(exp, 0)
	if now.After(expTime) {
		return ClearanceClaims{}, ErrExpiredCookie
	}
	claims := ClearanceClaims{
		Domain:    parts[1],
		UAFamily:  parts[2],
		IPPrefix:  parts[3],
		IssuedAt:  time.Unix(iat, 0),
		ExpiresAt: expTime,
	}
	if len(parts) == 9 {
		if d, err := strconv.ParseUint(parts[6], 10, 8); err == nil {
			claims.Difficulty = uint8(d)
		}
		if hs, err := strconv.Atoi(parts[7]); err == nil && hs >= 0 {
			claims.HeadlessScore = hs
		}
		if parts[8] != "" {
			for _, tok := range strings.Split(parts[8], ",") {
				tok = strings.TrimSpace(tok)
				if tok != "" {
					claims.HeadlessSignals = append(claims.HeadlessSignals, tok)
				}
			}
		}
	}
	return claims, nil
}

// SetSignedCookie writes a secure HttpOnly SameSite=Lax cookie.
func SetSignedCookie(w http.ResponseWriter, name, value string, maxAgeSeconds int) {
	if name == "" {
		name = DefaultAuthCookieName
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAgeSeconds,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearSignedCookie expires a signed cookie immediately.
func ClearSignedCookie(w http.ResponseWriter, name string) {
	if name == "" {
		name = DefaultAuthCookieName
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// SubjectHash computes a short non-reversible SHA-256 fingerprint of a credential
// for binding cookies and logs without ever exposing the raw secret.
func SubjectHash(domain, credential string) string {
	h := sha256.New()
	h.Write([]byte(strings.ToLower(domain)))
	h.Write([]byte{0})
	h.Write([]byte(credential))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:12])
}

// ExtractUAFamily derives a stable, coarse browser family string from User-Agent
// so minor browser updates do not invalidate clearance cookies, while switching
// browser engines / HTTP clients does.
func ExtractUAFamily(ua string) string {
	lower := strings.ToLower(ua)
	switch {
	case strings.Contains(lower, "firefox/"):
		return "firefox"
	case strings.Contains(lower, "edg/") || strings.Contains(lower, "edga/") || strings.Contains(lower, "edgios/"):
		return "edge"
	case strings.Contains(lower, "opr/") || strings.Contains(lower, "opera"):
		return "opera"
	case strings.Contains(lower, "chrome/") || strings.Contains(lower, "crios/"):
		return "chrome"
	case strings.Contains(lower, "safari/") && strings.Contains(lower, "applewebkit/"):
		return "safari"
	case lower == "":
		return "empty"
	default:
		sum := sha256.Sum256([]byte(lower))
		return "other-" + hex.EncodeToString(sum[:4])
	}
}

// IPPrefix normalizes an IP address to a /24 (IPv4) or /48 (IPv6) subnet prefix
// so mobile carrier IP churn within a prefix does not break clearance cookies.
func IPPrefix(rawIP string) string {
	host := rawIP
	if h, _, err := net.SplitHostPort(rawIP); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return "unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		masked := v4.Mask(net.CIDRMask(24, 32))
		return masked.String() + "/24"
	}
	masked := ip.Mask(net.CIDRMask(48, 128))
	return masked.String() + "/48"
}

func signPayload(key []byte, payload string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
}

func verifyPayload(key []byte, value string) (string, error) {
	parts := strings.SplitN(value, ".", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", ErrInvalidCookie
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", ErrInvalidCookie
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ErrInvalidCookie
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payloadBytes)
	if !hmac.Equal(sigBytes, mac.Sum(nil)) {
		return "", ErrInvalidCookie
	}
	return string(payloadBytes), nil
}

func sanitizeCookieField(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "|", "_")
}
