package admin

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	minPasswordLength = 12
	errInvalidCreds   = "invalid credentials"
)

// ServiceConfig holds auth service configuration.
type ServiceConfig struct {
	LockoutThreshold int
	LockoutDuration  time.Duration
}

// Service handles authentication: login, API key verification, and lockout.
type Service struct {
	users    UserReader
	apiKeys  APIKeyReader
	config   ServiceConfig
	auditLog *AuditLog

	mu       sync.Mutex
	lockouts map[string]*lockoutState
}

type lockoutState struct {
	failures    int
	lockedUntil time.Time
}

func NewService(users UserReader, apiKeys APIKeyReader, cfg ServiceConfig) *Service {
	return &Service{
		users:    users,
		apiKeys:  apiKeys,
		config:   cfg,
		lockouts: make(map[string]*lockoutState),
	}
}

// SetAuditLog attaches an audit log to the service.
func (s *Service) SetAuditLog(log *AuditLog) {
	s.auditLog = log
}

// Login verifies username and password, returning auth info on success.
// Implements lockout after consecutive failures.
func (s *Service) Login(username, password string) (AuthInfo, error) {
	s.mu.Lock()
	state, exists := s.lockouts[username]
	if exists && !state.lockedUntil.IsZero() && time.Now().Before(state.lockedUntil) {
		s.mu.Unlock()
		s.recordLoginAudit(username, "failed")
		return AuthInfo{}, fmt.Errorf(errInvalidCreds)
	}
	s.mu.Unlock()

	if len(password) < minPasswordLength {
		s.recordFailure(username)
		s.recordLoginAudit(username, "failed")
		return AuthInfo{}, fmt.Errorf(errInvalidCreds)
	}

	user, ok := s.users.GetUser(username)
	if !ok {
		// Prevent timing-based user enumeration: run bcrypt on a dummy hash
		_ = bcrypt.CompareHashAndPassword(
			[]byte("$2a$12$000000000000000000000uGWDOkK2Fn9A0gFEjR4rZ0YHT0Fexamu"),
			[]byte(password),
		)
		s.recordFailure(username)
		s.recordLoginAudit(username, "failed")
		return AuthInfo{}, fmt.Errorf(errInvalidCreds)
	}

	if err := bcrypt.CompareHashAndPassword(user.PasswordHash, []byte(password)); err != nil {
		s.recordFailure(username)
		s.recordLoginAudit(username, "failed")
		return AuthInfo{}, fmt.Errorf(errInvalidCreds)
	}

	s.mu.Lock()
	delete(s.lockouts, username)
	s.mu.Unlock()

	s.recordLoginAudit(username, "success")

	return AuthInfo{
		Username:       user.Username,
		Role:           user.Role,
		AllowedDomains: user.AllowedDomains,
	}, nil
}

// VerifyAPIKey validates an API key in the format "key_id.secret".
// Returns auth info with the owning user's domain permissions.
func (s *Service) VerifyAPIKey(key string) (AuthInfo, error) {
	parts := strings.SplitN(key, ".", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return AuthInfo{}, fmt.Errorf("invalid api key format")
	}

	keyID := parts[0]
	secret := parts[1]

	apiKey, ok := s.apiKeys.GetAPIKey(keyID)
	if !ok {
		// Timing-safe: burn bcrypt time even for unknown keys
		_ = bcrypt.CompareHashAndPassword(
			[]byte("$2a$12$000000000000000000000uGWDOkK2Fn9A0gFEjR4rZ0YHT0Fexamu"),
			[]byte(secret),
		)
		return AuthInfo{}, fmt.Errorf("invalid api key")
	}

	if err := bcrypt.CompareHashAndPassword(apiKey.KeyHash, []byte(secret)); err != nil {
		return AuthInfo{}, fmt.Errorf("invalid api key")
	}

	owner, ok := s.users.GetUser(apiKey.Owner)
	if !ok {
		return AuthInfo{}, fmt.Errorf("api key owner not found")
	}

	return AuthInfo{
		Username:       owner.Username,
		Role:           owner.Role,
		AllowedDomains: owner.AllowedDomains,
		KeyID:          keyID,
	}, nil
}

func (s *Service) recordFailure(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepExpiredLocked()

	state, exists := s.lockouts[username]
	if !exists {
		state = &lockoutState{}
		s.lockouts[username] = state
	}

	state.failures++
	if state.failures >= s.config.LockoutThreshold {
		state.lockedUntil = time.Now().Add(s.config.LockoutDuration)
	}
}

// sweepExpiredLocked removes lockout entries whose lockout has expired
// and whose failure count no longer matters. Must be called with s.mu held.
func (s *Service) sweepExpiredLocked() {
	now := time.Now()
	for user, state := range s.lockouts {
		if !state.lockedUntil.IsZero() && now.After(state.lockedUntil) {
			delete(s.lockouts, user)
		}
	}
}

func (s *Service) recordLoginAudit(username, result string) {
	if s.auditLog == nil {
		return
	}
	s.auditLog.Record(AuditEntry{
		User:   username,
		Action: "login",
		Result: result,
	})
}
