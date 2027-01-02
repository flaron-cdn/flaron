package admin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// PasswordFingerprint computes a compact non-reversible fingerprint of a user's
// bcrypt password hash so changing a password immediately revokes existing sessions.
func PasswordFingerprint(passwordHash []byte) string {
	if len(passwordHash) == 0 {
		return ""
	}
	sum := sha256.Sum256(passwordHash)
	return hex.EncodeToString(sum[:8])
}

const (
	// SessionCookieName is the name of the primary authenticated session cookie.
	SessionCookieName = "__Host-session"
	// MFAPendingCookieName is the 5-minute signed cookie holding pending MFA state.
	MFAPendingCookieName = "__Host-mfa-pending"
	// WAChallengeCookieName is the 5-minute signed cookie holding WebAuthn / TOTP ceremony state.
	WAChallengeCookieName = "__Host-wa-challenge"
	// MFAPendingTTL is the lifetime of pending MFA and WebAuthn ceremony cookies.
	MFAPendingTTL = 5 * time.Minute

	mfaPendingPurposeVerify = "mfa_verify"
	mfaPendingPurposeEnroll = "mfa_enroll"
	mfaPendingKeyLabel      = "flaron-admin-mfa-pending-v1"
	waChallengeKeyLabel     = "flaron-admin-wa-challenge-v1"
	maxChallengeReplayItems = 4096
)

// MFAPendingPayload represents the signed state inside __Host-mfa-pending.
type MFAPendingPayload struct {
	Username            string `json:"u"`
	Purpose             string `json:"p"` // "mfa_verify" | "mfa_enroll"
	SessionEpoch        uint64 `json:"ep,omitempty"`
	PasswordFingerprint string `json:"pf,omitempty"`
	Nonce               string `json:"n"`
	ExpiresAt           int64  `json:"exp"`
}

type challengeReplayCache struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]time.Time
}

func newChallengeReplayCache() *challengeReplayCache {
	return &challengeReplayCache{
		entries: make(map[[sha256.Size]byte]time.Time),
	}
}

// Consume records challenge once within TTL. Returns false on replay.
func (c *challengeReplayCache) Consume(challenge string, now time.Time, ttl time.Duration) bool {
	if challenge == "" {
		return false
	}
	key := sha256.Sum256([]byte(challenge))
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, exp := range c.entries {
		if now.After(exp) {
			delete(c.entries, k)
		}
	}
	if _, seen := c.entries[key]; seen {
		return false
	}
	if len(c.entries) >= maxChallengeReplayItems {
		var oldestKey [sha256.Size]byte
		var oldestExp time.Time
		first := true
		for k, exp := range c.entries {
			if first || exp.Before(oldestExp) {
				first = false
				oldestKey = k
				oldestExp = exp
			}
		}
		if !first {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = now.Add(ttl)
	return true
}

// SessionManager handles HMAC-SHA256 signed session and MFA ceremony cookies.
type SessionManager struct {
	mu         sync.RWMutex
	signingKey []byte
	ttl        time.Duration
	replay     *challengeReplayCache
}

type sessionPayload struct {
	Username            string      `json:"u"`
	Role                pb.UserRole `json:"r"`
	AllowedDomains      []string    `json:"d,omitempty"`
	PasswordFingerprint string      `json:"pf,omitempty"`
	SessionEpoch        uint64      `json:"ep,omitempty"`
	AMR                 []string    `json:"amr,omitempty"`
	IssuedAt            int64       `json:"iat"`
	ExpiresAt           int64       `json:"exp"`
}

func NewSessionManager(signingKey []byte, ttl time.Duration) *SessionManager {
	keyCopy := append([]byte(nil), signingKey...)
	return &SessionManager{
		signingKey: keyCopy,
		ttl:        ttl,
		replay:     newChallengeReplayCache(),
	}
}

// ConsumeChallenge ensures a WebAuthn/TOTP/recovery challenge string can only be used once within MFAPendingTTL.
func (sm *SessionManager) ConsumeChallenge(challenge string) bool {
	if sm == nil {
		return false
	}
	sm.mu.Lock()
	if sm.replay == nil {
		sm.replay = newChallengeReplayCache()
	}
	replay := sm.replay
	sm.mu.Unlock()
	return replay.Consume(challenge, time.Now(), MFAPendingTTL)
}

// UpdateKeyAndTTL hot-reloads the session signing key (if non-empty) and/or
// session TTL (if > 0) without restarting the server.
func (sm *SessionManager) UpdateKeyAndTTL(signingKey []byte, ttl time.Duration) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if len(signingKey) > 0 {
		sm.signingKey = append([]byte(nil), signingKey...)
	}
	if ttl > 0 {
		sm.ttl = ttl
	}
}

// SetTTL hot-reloads the session cookie TTL.
func (sm *SessionManager) SetTTL(ttl time.Duration) {
	sm.UpdateKeyAndTTL(nil, ttl)
}

// SetSigningKey hot-reloads the session HMAC signing key.
func (sm *SessionManager) SetSigningKey(key []byte) {
	sm.UpdateKeyAndTTL(key, 0)
}

// Create generates a signed session cookie for the given auth info.
func (sm *SessionManager) Create(info AuthInfo) (*http.Cookie, error) {
	sm.mu.RLock()
	ttl := sm.ttl
	key := sm.signingKey
	sm.mu.RUnlock()

	now := time.Now()
	payload := sessionPayload{
		Username:            info.Username,
		Role:                info.Role,
		AllowedDomains:      info.AllowedDomains,
		PasswordFingerprint: info.PasswordFingerprint,
		SessionEpoch:        info.SessionEpoch,
		AMR:                 append([]string(nil), info.AMR...),
		IssuedAt:            now.UnixMilli(),
		ExpiresAt:           now.Add(ttl).UnixMilli(),
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal session payload: %w", err)
	}

	encoded := base64.RawURLEncoding.EncodeToString(data)
	sig := signHMAC(key, []byte(encoded))
	sigEncoded := base64.RawURLEncoding.EncodeToString(sig)

	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    encoded + "." + sigEncoded,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(ttl.Seconds()),
	}, nil
}

// Verify validates a session cookie value and returns the auth info.
func (sm *SessionManager) Verify(value string) (AuthInfo, error) {
	parts := strings.SplitN(value, ".", 2)
	if len(parts) != 2 {
		return AuthInfo{}, fmt.Errorf("invalid session format")
	}

	payloadEncoded := parts[0]
	sigEncoded := parts[1]

	sig, err := base64.RawURLEncoding.DecodeString(sigEncoded)
	if err != nil {
		return AuthInfo{}, fmt.Errorf("decode signature: %w", err)
	}

	sm.mu.RLock()
	key := sm.signingKey
	sm.mu.RUnlock()

	expected := signHMAC(key, []byte(payloadEncoded))
	if !hmac.Equal(sig, expected) {
		return AuthInfo{}, fmt.Errorf("invalid signature")
	}

	data, err := base64.RawURLEncoding.DecodeString(payloadEncoded)
	if err != nil {
		return AuthInfo{}, fmt.Errorf("decode payload: %w", err)
	}

	var payload sessionPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return AuthInfo{}, fmt.Errorf("unmarshal session payload: %w", err)
	}

	if time.Now().UnixMilli() > payload.ExpiresAt {
		return AuthInfo{}, fmt.Errorf("session expired")
	}

	var issuedAt time.Time
	if payload.IssuedAt > 0 {
		issuedAt = time.UnixMilli(payload.IssuedAt)
	}
	return AuthInfo{
		Username:            payload.Username,
		Role:                payload.Role,
		AllowedDomains:      payload.AllowedDomains,
		PasswordFingerprint: payload.PasswordFingerprint,
		SessionEpoch:        payload.SessionEpoch,
		AMR:                 append([]string(nil), payload.AMR...),
		IssuedAt:            issuedAt,
	}, nil
}

func (sm *SessionManager) signWithLabel(label string, raw []byte) string {
	sm.mu.RLock()
	key := sm.signingKey
	sm.mu.RUnlock()

	subkey := deriveHMACSubkey(key, label)
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	sig := signHMAC(subkey, []byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (sm *SessionManager) verifyWithLabel(label, value string) ([]byte, error) {
	parts := strings.SplitN(value, ".", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid signed cookie format")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}

	sm.mu.RLock()
	key := sm.signingKey
	sm.mu.RUnlock()

	subkey := deriveHMACSubkey(key, label)
	expected := signHMAC(subkey, []byte(parts[0]))
	if !hmac.Equal(sig, expected) {
		return nil, fmt.Errorf("invalid signature")
	}
	return base64.RawURLEncoding.DecodeString(parts[0])
}

// CreateMFAPending creates a signed 5-minute __Host-mfa-pending cookie bound
// to the user's current SessionEpoch and PasswordFingerprint.
func (sm *SessionManager) CreateMFAPending(u *pb.User, purpose string) (*http.Cookie, error) {
	if u == nil || u.Username == "" {
		return nil, fmt.Errorf("user is required for mfa pending cookie")
	}
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return nil, fmt.Errorf("generate mfa nonce: %w", err)
	}
	p := MFAPendingPayload{
		Username:            u.Username,
		Purpose:             purpose,
		SessionEpoch:        u.SessionEpoch,
		PasswordFingerprint: PasswordFingerprint(u.PasswordHash),
		Nonce:               hex.EncodeToString(nonceBytes[:]),
		ExpiresAt:           time.Now().Add(MFAPendingTTL).UnixMilli(),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal mfa pending payload: %w", err)
	}
	return &http.Cookie{
		Name:     MFAPendingCookieName,
		Value:    sm.signWithLabel(mfaPendingKeyLabel, raw),
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(MFAPendingTTL.Seconds()),
	}, nil
}

// VerifyMFAPending validates a __Host-mfa-pending cookie value.
func (sm *SessionManager) VerifyMFAPending(value string) (MFAPendingPayload, error) {
	raw, err := sm.verifyWithLabel(mfaPendingKeyLabel, value)
	if err != nil {
		return MFAPendingPayload{}, err
	}
	var p MFAPendingPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return MFAPendingPayload{}, fmt.Errorf("unmarshal mfa pending payload: %w", err)
	}
	if time.Now().UnixMilli() > p.ExpiresAt {
		return MFAPendingPayload{}, fmt.Errorf("mfa pending session expired")
	}
	if p.Username == "" || (p.Purpose != mfaPendingPurposeVerify && p.Purpose != mfaPendingPurposeEnroll) {
		return MFAPendingPayload{}, fmt.Errorf("invalid mfa pending payload")
	}
	return p, nil
}

type waCookieEnvelope struct {
	Data      []byte `json:"d"`
	ExpiresAt int64  `json:"exp"`
}

// CreateWAChallengeCookie creates a signed 5-minute __Host-wa-challenge cookie.
func (sm *SessionManager) CreateWAChallengeCookie(data []byte) (*http.Cookie, error) {
	env := waCookieEnvelope{
		Data:      data,
		ExpiresAt: time.Now().Add(MFAPendingTTL).UnixMilli(),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("marshal webauthn cookie: %w", err)
	}
	return &http.Cookie{
		Name:     WAChallengeCookieName,
		Value:    sm.signWithLabel(waChallengeKeyLabel, raw),
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(MFAPendingTTL.Seconds()),
	}, nil
}

// VerifyWAChallengeCookie verifies and unwraps a __Host-wa-challenge cookie value.
func (sm *SessionManager) VerifyWAChallengeCookie(value string) ([]byte, error) {
	raw, err := sm.verifyWithLabel(waChallengeKeyLabel, value)
	if err != nil {
		return nil, err
	}
	var env waCookieEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("unmarshal webauthn cookie: %w", err)
	}
	if time.Now().UnixMilli() > env.ExpiresAt {
		return nil, fmt.Errorf("webauthn ceremony expired")
	}
	return env.Data, nil
}

// ClearMFAPendingCookie returns an expired __Host-mfa-pending cookie.
func ClearMFAPendingCookie() *http.Cookie {
	return &http.Cookie{
		Name:     MFAPendingCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	}
}

// ClearWAChallengeCookie returns an expired __Host-wa-challenge cookie.
func ClearWAChallengeCookie() *http.Cookie {
	return &http.Cookie{
		Name:     WAChallengeCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	}
}

func deriveHMACSubkey(master []byte, label string) []byte {
	return signHMAC(master, []byte(label))
}

func signHMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}
