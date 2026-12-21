package halo

import (
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func testSigningKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	return key
}

func TestSignAndValidateCookie(t *testing.T) {
	key := testSigningKey(t)
	passwordHash := []byte("$2b$12$fakebcrypthashvalue1234567890")
	issuedAt := time.Date(2026, 4, 7, 12, 0, 0, 0, time.UTC)

	value := signCookie("example.com", "admin", passwordHash, key, issuedAt)
	domain, username, derivative, gotIssuedAt, err := validateCookie(value, key)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}

	if domain != "example.com" {
		t.Errorf("domain = %q, want example.com", domain)
	}
	if username != "admin" {
		t.Errorf("username = %q, want admin", username)
	}
	if derivative == "" {
		t.Error("expected non-empty derivative")
	}
	if !gotIssuedAt.Equal(issuedAt) {
		t.Errorf("issuedAt = %v, want %v", gotIssuedAt, issuedAt)
	}

	expectedDerivative := hashDerivative(key, passwordHash)
	if derivative != expectedDerivative {
		t.Errorf("derivative mismatch")
	}
}

func TestValidateCookie_WrongKey(t *testing.T) {
	key1 := testSigningKey(t)
	key2 := testSigningKey(t)
	passwordHash := []byte("$2b$12$somehash")

	value := signCookie("example.com", "admin", passwordHash, key1, time.Now())
	_, _, _, _, err := validateCookie(value, key2)
	if err == nil {
		t.Error("expected error with wrong key")
	}
}

func TestValidateCookie_Tampered(t *testing.T) {
	key := testSigningKey(t)
	value := signCookie("example.com", "admin", []byte("hash"), key, time.Now())

	tampered := value[:len(value)-2] + "xx"
	_, _, _, _, err := validateCookie(tampered, key)
	if err == nil {
		t.Error("expected error for tampered cookie")
	}
}

func TestValidateCookie_Malformed(t *testing.T) {
	key := testSigningKey(t)

	tests := []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"no separator", "nodot"},
		{"invalid base64 payload", "!!!.valid"},
		{"invalid base64 sig", "dGVzdA.!!!"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, _, err := validateCookie(tc.value, key)
			if err == nil {
				t.Error("expected error")
			}
		})
	}
}

func TestHashDerivative_DifferentPasswords(t *testing.T) {
	key := testSigningKey(t)
	d1 := hashDerivative(key, []byte("password1"))
	d2 := hashDerivative(key, []byte("password2"))
	if d1 == d2 {
		t.Error("different passwords should produce different derivatives")
	}
}

func TestHashDerivative_DifferentKeys(t *testing.T) {
	key1 := testSigningKey(t)
	key2 := testSigningKey(t)
	pw := []byte("password")
	d1 := hashDerivative(key1, pw)
	d2 := hashDerivative(key2, pw)
	if d1 == d2 {
		t.Error("different keys should produce different derivatives")
	}
}

func TestCookieName_Default(t *testing.T) {
	if got := cookieName(""); got != defaultCookieName {
		t.Errorf("cookieName(\"\") = %q, want %q", got, defaultCookieName)
	}
}

func TestCookieName_Custom(t *testing.T) {
	if got := cookieName("custom"); got != "custom" {
		t.Errorf("cookieName(\"custom\") = %q, want custom", got)
	}
}

func TestSignAndValidateCookieV2(t *testing.T) {
	key := testSigningKey(t)
	pwHash := []byte("$2a$12$examplehash")
	issuedAt := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	val := SignCookieV2(SessionClaimsV2{
		RealmID:      "realm-main",
		Host:         "app.example.com",
		UserID:       "01JTESTUSER",
		SessionEpoch: 3,
		AMR:          []string{"pwd", "totp", "pwd"},
		IssuedAt:     issuedAt,
	}, pwHash, key)

	got, err := ValidateCookieV2(val, key)
	if err != nil {
		t.Fatalf("ValidateCookieV2: %v", err)
	}
	if got.RealmID != "realm-main" || got.Host != "app.example.com" || got.UserID != "01JTESTUSER" || got.SessionEpoch != 3 {
		t.Fatalf("unexpected v2 claims: %+v", got)
	}
	if len(got.AMR) != 2 || got.AMR[0] != "pwd" || got.AMR[1] != "totp" {
		t.Fatalf("unexpected deduplicated AMR: %v", got.AMR)
	}
	if !got.IssuedAt.Equal(issuedAt) {
		t.Fatalf("IssuedAt = %v, want %v", got.IssuedAt, issuedAt)
	}
	if _, err := ValidateCookieV2(val, testSigningKey(t)); err == nil {
		t.Fatal("expected error with wrong signing key")
	}
	if _, _, _, _, err := validateCookie(val, key); err == nil {
		t.Fatal("v1 validateCookie must reject v2 payloads")
	}
}

func TestCookieRelaxation_OnionHTTP_And_SSODomain(t *testing.T) {
	cfg := &pb.HaloConfig{Enabled: true, AllowOnionHttp: true}
	realm := &pb.HaloRealm{Id: "r1", CookieDomain: ".example.com"}

	// Normal HTTPS with SSO cookie_domain strips __Host- and sets Domain + Secure: true
	reqHTTPS := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	reqHTTPS.TLS = &tls.ConnectionState{}
	name, dom, sec := resolveCookieParams(reqHTTPS, cfg, realm, "session")
	if name != onionSessionName || dom != ".example.com" || !sec {
		t.Fatalf("HTTPS SSO params = (%q, %q, %v), want (%q, .example.com, true)", name, dom, sec, onionSessionName)
	}

	// Normal HTTPS without cookie_domain enforces __Host-halo and Secure: true
	name, dom, sec = resolveCookieParams(reqHTTPS, cfg, &pb.HaloRealm{Id: "r1"}, "session")
	if name != "__Host-halo" || dom != "" || !sec {
		t.Fatalf("HTTPS host-only params = (%q, %q, %v), want (__Host-halo, '', true)", name, dom, sec)
	}

	// Tor .onion loopback HTTP relaxes __Host- -> halo_session / halo_csrf and Secure: false
	reqOnion := httptest.NewRequest(http.MethodGet, "http://examplev3.onion/", nil)
	reqOnion.Header.Set("X-Flaron-Tor", "onion")
	name, dom, sec = resolveCookieParams(reqOnion, cfg, realm, "session")
	if name != "halo_session" || dom != "" || sec {
		t.Fatalf("onion session params = (%q, %q, %v), want (halo_session, '', false)", name, dom, sec)
	}
	csrfName, _, csrfSec := resolveCookieParams(reqOnion, cfg, realm, "csrf")
	if csrfName != "halo_csrf" || csrfSec {
		t.Fatalf("onion csrf params = (%q, %v), want (halo_csrf, false)", csrfName, csrfSec)
	}

	// Regression [P1-4]: HTTPS request (r.TLS != nil) MUST NEVER relax Secure/__Host-,
	// even if X-Flaron-Tor: onion and AllowOnionHttp: true are both present.
	reqHTTPSOnionHdr := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	reqHTTPSOnionHdr.TLS = &tls.ConnectionState{}
	reqHTTPSOnionHdr.Header.Set("X-Flaron-Tor", "onion")
	if isOnionHTTPRequest(reqHTTPSOnionHdr, cfg) {
		t.Fatal("isOnionHTTPRequest must return false when r.TLS != nil")
	}
	name, dom, sec = resolveCookieParams(reqHTTPSOnionHdr, cfg, &pb.HaloRealm{Id: "r1"}, "session")
	if name != "__Host-halo" || dom != "" || !sec {
		t.Fatalf("HTTPS with X-Flaron-Tor header relaxed cookie: (%q, %q, %v)", name, dom, sec)
	}

	// Regression [P1-4]: AllowOnionHttp == false must disable onion HTTP relaxation.
	cfgNoOnion := &pb.HaloConfig{Enabled: true, AllowOnionHttp: false}
	if isOnionHTTPRequest(reqOnion, cfgNoOnion) {
		t.Fatal("isOnionHTTPRequest must return false when cfg.AllowOnionHttp is false")
	}
}

func TestHostMatchesCookieDomain(t *testing.T) {
	cases := []struct {
		host, domain string
		want         bool
	}{
		{"example.com", ".example.com", true},
		{"app.example.com", ".example.com", true},
		{"a.b.example.com", "example.com", true},
		{"evil-example.com", ".example.com", false},
		{"other.org", ".example.com", false},
		{"app.example.com", "..example.com", false},
		{"", ".example.com", false},
		{"app.example.com", "", false},
	}
	for _, tc := range cases {
		if got := hostMatchesCookieDomain(tc.host, tc.domain); got != tc.want {
			t.Errorf("hostMatchesCookieDomain(%q, %q) = %v, want %v", tc.host, tc.domain, got, tc.want)
		}
	}
}

func TestPendingCookies_MFAAndWebAuthn(t *testing.T) {
	key := testSigningKey(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	val := SignPendingCookie("mfa", []byte(`{"uid":"u1"}`), key, now, 5*time.Minute)
	got, err := ValidatePendingCookie("mfa", val, key, now.Add(2*time.Minute))
	if err != nil || string(got) != `{"uid":"u1"}` {
		t.Fatalf("ValidatePendingCookie: got=%q err=%v", got, err)
	}
	if _, err := ValidatePendingCookie("webauthn", val, key, now.Add(time.Minute)); err == nil {
		t.Fatal("expected error on purpose mismatch")
	}
	if _, err := ValidatePendingCookie("mfa", val, key, now.Add(6*time.Minute)); err == nil {
		t.Fatal("expected error on expired pending cookie")
	}
}

func TestParseRememberMeAndSessionCookieMaxAge(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"", false},
		{"0", false},
		{"false", false},
		{"off", false},
		{"no", false},
		{"1", true},
		{"true", true},
		{"TRUE", true},
		{" on ", true},
		{"yes", true},
	} {
		if got := parseRememberMe(tc.in); got != tc.want {
			t.Errorf("parseRememberMe(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	cfg := &pb.HaloConfig{SessionTtlDays: 14}
	realm := &pb.HaloRealm{SessionTtlDays: 7}

	if got := sessionCookieMaxAge(cfg, realm, false); got != 0 {
		t.Errorf("rememberMe=false MaxAge = %d, want 0", got)
	}
	if got := sessionCookieMaxAge(cfg, realm, true); got != 7*86400 {
		t.Errorf("realm TTL MaxAge = %d, want %d", got, 7*86400)
	}
	if got := sessionCookieMaxAge(cfg, &pb.HaloRealm{}, true); got != 14*86400 {
		t.Errorf("config fallback TTL MaxAge = %d, want %d", got, 14*86400)
	}
	if got := sessionCookieMaxAge(&pb.HaloConfig{}, &pb.HaloRealm{}, true); got != defaultTTLDays*86400 {
		t.Errorf("default TTL MaxAge = %d, want %d", got, defaultTTLDays*86400)
	}
}
