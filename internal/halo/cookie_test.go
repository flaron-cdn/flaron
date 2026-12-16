package halo

import (
	"crypto/rand"
	"testing"
	"time"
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
