package admin

import (
	"crypto/hmac"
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

// SessionCookieName is the name of the session cookie.
const SessionCookieName = "__Host-session"

// SessionManager handles HMAC-SHA256 signed session cookies.
type SessionManager struct {
	mu         sync.RWMutex
	signingKey []byte
	ttl        time.Duration
}

type sessionPayload struct {
	Username            string      `json:"u"`
	Role                pb.UserRole `json:"r"`
	AllowedDomains      []string    `json:"d,omitempty"`
	PasswordFingerprint string      `json:"pf,omitempty"`
	IssuedAt            int64       `json:"iat"`
	ExpiresAt           int64       `json:"exp"`
}

func NewSessionManager(signingKey []byte, ttl time.Duration) *SessionManager {
	keyCopy := append([]byte(nil), signingKey...)
	return &SessionManager{
		signingKey: keyCopy,
		ttl:        ttl,
	}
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

	return AuthInfo{
		Username:            payload.Username,
		Role:                payload.Role,
		AllowedDomains:      payload.AllowedDomains,
		PasswordFingerprint: payload.PasswordFingerprint,
	}, nil
}

func signHMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}
