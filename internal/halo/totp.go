package halo

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// TOTPSecretBytes is the 160-bit HMAC-SHA1 secret length per RFC 6238 §4.
	TOTPSecretBytes = 20
	// TOTPPeriodSeconds is the standard 30-second TOTP time-step.
	TOTPPeriodSeconds = 30
	// TOTPDigits is the standard 6-digit TOTP code length.
	TOTPDigits = 6

	// DefaultRecoveryCodeCount is the default number of single-use recovery codes.
	DefaultRecoveryCodeCount = 8

	recoverySaltBytes     = 16
	recoveryHashBytes     = sha256.Size
	recoveryBlobBytes     = recoverySaltBytes + recoveryHashBytes
	recoveryCodeAlphabet  = "abcdefghijklmnopqrstuvwxyz234567" // 32 chars (5 bits/char, zero modulo bias)
	recoveryDomainSep     = "flaron-halo-recovery-v1\x00"
	recoveryCodeCharCount = 12 // formatted as xxxx-xxxx-xxxx (60 bits of entropy)
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a fresh 20-byte (160-bit) cryptographic TOTP secret.
func GenerateTOTPSecret() ([]byte, error) {
	b := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("halo: generate totp secret: %w", err)
	}
	return b, nil
}

// EncodeTOTPSecretBase32 encodes secret as unpadded uppercase Base32 suitable
// for otpauth:// URIs.
func EncodeTOTPSecretBase32(secret []byte) string {
	return base32NoPad.EncodeToString(secret)
}

// DecodeTOTPSecretBase32 decodes a Base32 TOTP secret, tolerating spaces,
// hyphens, lowercase letters, and optional padding.
func DecodeTOTPSecretBase32(encoded string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(encoded))
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.TrimRight(cleaned, "=")
	if cleaned == "" {
		return nil, errors.New("halo: empty totp secret")
	}
	return base32NoPad.DecodeString(cleaned)
}

// FormatTOTPSecret encodes secret as unpadded uppercase Base32 grouped into
// 4-character blocks separated by spaces for human entry in authenticator apps.
func FormatTOTPSecret(secret []byte) string {
	raw := EncodeTOTPSecretBase32(secret)
	if len(raw) <= 4 {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw) + len(raw)/4)
	for i := 0; i < len(raw); i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

// BuildOTPAuthURI builds a standard otpauth://totp/ URI compatible with
// RFC 6238 authenticator apps.
func BuildOTPAuthURI(issuer, account string, secret []byte) string {
	issuer = strings.TrimSpace(issuer)
	account = strings.TrimSpace(account)

	label := account
	if issuer != "" {
		if account != "" {
			label = issuer + ":" + account
		} else {
			label = issuer
		}
	}

	params := url.Values{}
	params.Set("secret", EncodeTOTPSecretBase32(secret))
	if issuer != "" {
		params.Set("issuer", issuer)
	}
	params.Set("algorithm", "SHA1")
	params.Set("digits", "6")
	params.Set("period", "30")

	// Deterministic parameter ordering for cleaner QR codes and tests.
	var q strings.Builder
	q.WriteString("secret=")
	q.WriteString(url.QueryEscape(params.Get("secret")))
	if issuer != "" {
		q.WriteString("&issuer=")
		q.WriteString(url.QueryEscape(issuer))
	}
	q.WriteString("&algorithm=SHA1&digits=6&period=30")

	return "otpauth://totp/" + url.PathEscape(label) + "?" + q.String()
}

// ComputeTOTP computes the 6-digit RFC 6238 TOTP code (HMAC-SHA1, 30s period)
// for secret at time t.
func ComputeTOTP(secret []byte, t time.Time) string {
	unix := t.Unix()
	if unix < 0 {
		unix = 0
	}
	step := uint64(unix / TOTPPeriodSeconds)
	return computeHOTP(secret, step)
}

func computeHOTP(secret []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	return fmt.Sprintf("%06d", binCode%1000000)
}

// VerifyTOTP checks code against secret at now with a ±1 step (30s) clock skew
// window using constant-time comparisons. Any step <= lastUsedStep is strictly
// rejected to prevent TOTP replay within or across time windows.
func VerifyTOTP(secret []byte, code string, now time.Time, lastUsedStep int64) (matchedStep int64, ok bool) {
	if len(secret) == 0 {
		return 0, false
	}
	norm := normalizeTOTPCode(code)
	if len(norm) != TOTPDigits {
		return 0, false
	}
	normBytes := []byte(norm)

	curStep := now.Unix() / TOTPPeriodSeconds
	var foundStep int64
	found := false

	for _, delta := range []int64{-1, 0, 1} {
		step := curStep + delta
		if step < 0 {
			continue
		}
		if lastUsedStep > 0 && step <= lastUsedStep {
			continue
		}
		expected := computeHOTP(secret, uint64(step))
		if subtle.ConstantTimeCompare([]byte(expected), normBytes) == 1 && !found {
			found = true
			foundStep = step
		}
	}
	return foundStep, found
}

func normalizeTOTPCode(raw string) string {
	var b strings.Builder
	b.Grow(TOTPDigits)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '-' || c == '\t' {
			continue
		}
		if c < '0' || c > '9' {
			return ""
		}
		b.WriteByte(c)
	}
	return b.String()
}

// GenerateRecoveryCodes generates count human-friendly xxxx-xxxx-xxxx single-use
// recovery codes with 60 bits of cryptographic entropy each.
func GenerateRecoveryCodes(count int) ([]string, error) {
	if count <= 0 {
		count = DefaultRecoveryCodeCount
	}
	codes := make([]string, count)
	var rnd [recoveryCodeCharCount]byte
	for i := 0; i < count; i++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, fmt.Errorf("halo: generate recovery codes: %w", err)
		}
		var b strings.Builder
		b.Grow(recoveryCodeCharCount + 2)
		for j := 0; j < recoveryCodeCharCount; j++ {
			if j > 0 && j%4 == 0 {
				b.WriteByte('-')
			}
			b.WriteByte(recoveryCodeAlphabet[rnd[j]&0x1f])
		}
		codes[i] = b.String()
	}
	return codes, nil
}

func normalizeRecoveryCode(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	for i := 0; i < len(code); i++ {
		c := code[i]
		if c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func computeRecoveryDigest(salt []byte, normalized string) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(recoveryDomainSep))
	_, _ = h.Write(salt)
	_, _ = h.Write([]byte(normalized))
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// HashRecoveryCode hashes a recovery code with a random 16-byte salt using
// domain-separated SHA-256, returning a 48-byte blob (salt || digest).
func HashRecoveryCode(code string) ([]byte, error) {
	norm := normalizeRecoveryCode(code)
	if len(norm) < 6 {
		return nil, errors.New("halo: recovery code too short")
	}
	salt := make([]byte, recoverySaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("halo: generate recovery salt: %w", err)
	}
	digest := computeRecoveryDigest(salt, norm)
	blob := make([]byte, recoveryBlobBytes)
	copy(blob[:recoverySaltBytes], salt)
	copy(blob[recoverySaltBytes:], digest[:])
	return blob, nil
}

// ConsumeRecoveryCode scans all stored salted recovery-code hashes in constant
// time without early exit. When input matches an entry, it returns a new slice
// with that entry removed and ok=true.
func ConsumeRecoveryCode(hashes [][]byte, input string) (remaining [][]byte, ok bool) {
	norm := normalizeRecoveryCode(input)
	if len(norm) < 6 || len(hashes) == 0 {
		return hashes, false
	}

	matchIdx := -1
	for i, blob := range hashes {
		if len(blob) != recoveryBlobBytes {
			continue
		}
		expected := computeRecoveryDigest(blob[:recoverySaltBytes], norm)
		if subtle.ConstantTimeCompare(blob[recoverySaltBytes:], expected[:]) == 1 && matchIdx == -1 {
			matchIdx = i
		}
	}
	if matchIdx == -1 {
		return hashes, false
	}

	out := make([][]byte, 0, len(hashes)-1)
	for i, blob := range hashes {
		if i == matchIdx {
			continue
		}
		cp := make([]byte, len(blob))
		copy(cp, blob)
		out = append(out, cp)
	}
	return out, true
}
