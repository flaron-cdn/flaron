package halo

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultCookieName = "__Host-halo"
	payloadParts      = 4 // domain|username|hash_derivative|issued_at
	signedParts       = 2 // payload|signature
)

func cookieName(name string) string {
	if name == "" {
		return defaultCookieName
	}
	return name
}

// hashDerivative computes HMAC-SHA256(signingKey, passwordHash) so the raw
// bcrypt hash is never exposed in the cookie payload.
func hashDerivative(signingKey, passwordHash []byte) string {
	mac := hmac.New(sha256.New, signingKey)
	mac.Write(passwordHash)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// signCookie creates a signed cookie value: base64(payload)|base64(hmac).
func signCookie(domain, username string, passwordHash, signingKey []byte, issuedAt time.Time) string {
	derivative := hashDerivative(signingKey, passwordHash)
	payload := fmt.Sprintf("%s|%s|%s|%d", domain, username, derivative, issuedAt.Unix())
	sig := computeMAC(signingKey, []byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
}

// validateCookie verifies the cookie signature and extracts the payload fields.
// Returns domain, username, hash_derivative, issued_at or an error.
func validateCookie(value string, signingKey []byte) (domain, username, derivative string, issuedAt time.Time, err error) {
	if len(signingKey) < 16 {
		err = fmt.Errorf("invalid signing key length")
		return
	}
	parts := strings.SplitN(value, ".", signedParts)
	if len(parts) != signedParts {
		err = fmt.Errorf("malformed cookie: expected %d parts", signedParts)
		return
	}

	payloadBytes, decErr := base64.RawURLEncoding.DecodeString(parts[0])
	if decErr != nil {
		err = fmt.Errorf("decode payload: %w", decErr)
		return
	}

	sigBytes, decErr := base64.RawURLEncoding.DecodeString(parts[1])
	if decErr != nil {
		err = fmt.Errorf("decode signature: %w", decErr)
		return
	}

	expected := computeMAC(signingKey, payloadBytes)
	if !hmac.Equal(sigBytes, expected) {
		err = fmt.Errorf("invalid signature")
		return
	}

	fields := strings.SplitN(string(payloadBytes), "|", payloadParts)
	if len(fields) != payloadParts {
		err = fmt.Errorf("malformed payload: expected %d fields", payloadParts)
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

func computeMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func setHaloCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}
