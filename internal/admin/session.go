package admin

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// SessionCookieName is the name of the session cookie.
const SessionCookieName = "__Host-session"

// SessionManager handles HMAC-SHA256 signed session cookies.
type SessionManager struct {
	signingKey []byte
	ttl        time.Duration
}

type sessionPayload struct {
	Username       string      `json:"u"`
	Role           pb.UserRole `json:"r"`
	AllowedDomains []string    `json:"d,omitempty"`
	IssuedAt       int64       `json:"iat"`
	ExpiresAt      int64       `json:"exp"`
}

func NewSessionManager(signingKey []byte, ttl time.Duration) *SessionManager {
	return &SessionManager{
		signingKey: signingKey,
		ttl:        ttl,
	}
}

// Create generates a signed session cookie for the given auth info.
func (sm *SessionManager) Create(info AuthInfo) (*http.Cookie, error) {
	now := time.Now()
	payload := sessionPayload{
		Username:       info.Username,
		Role:           info.Role,
		AllowedDomains: info.AllowedDomains,
		IssuedAt:       now.UnixMilli(),
		ExpiresAt:      now.Add(sm.ttl).UnixMilli(),
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal session payload: %w", err)
	}

	encoded := base64.RawURLEncoding.EncodeToString(data)
	sig := sm.sign([]byte(encoded))
	sigEncoded := base64.RawURLEncoding.EncodeToString(sig)

	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    encoded + "." + sigEncoded,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sm.ttl.Seconds()),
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

	expected := sm.sign([]byte(payloadEncoded))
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
		Username:       payload.Username,
		Role:           payload.Role,
		AllowedDomains: payload.AllowedDomains,
	}, nil
}

func (sm *SessionManager) sign(data []byte) []byte {
	mac := hmac.New(sha256.New, sm.signingKey)
	mac.Write(data)
	return mac.Sum(nil)
}
