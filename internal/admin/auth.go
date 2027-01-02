package admin

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	minPasswordLength   = 12
	errInvalidCreds     = "invalid credentials"
	lastUsedThrottleTTL = 10 * time.Minute
	maxLockoutEntries   = 4096
)

// ServiceConfig holds auth service configuration.
type ServiceConfig struct {
	LockoutThreshold int
	LockoutDuration  time.Duration
}

// LockoutInfo summarizes a user's current login lockout state.
type LockoutInfo struct {
	Username       string `json:"username"`
	Locked         bool   `json:"locked"`
	FailedAttempts int    `json:"failed_attempts"`
	LockedUntil    string `json:"locked_until,omitempty"`
}

// Service handles authentication: login, API key verification, and lockout.
type Service struct {
	users   UserReader
	apiKeys APIKeyReader

	mu            sync.Mutex
	config        ServiceConfig
	auditStore    AuditStore
	lockouts      map[string]*lockoutState
	lastLoginHook func(username string, at time.Time)
	lastUsedHook  func(keyID string, at time.Time)
	lastUsedSent  map[string]time.Time
}

type lockoutState struct {
	failures    int
	lastFailure time.Time
	lockedUntil time.Time
}

func NewService(users UserReader, apiKeys APIKeyReader, cfg ServiceConfig) *Service {
	return &Service{
		users:        users,
		apiKeys:      apiKeys,
		config:       cfg,
		lockouts:     make(map[string]*lockoutState),
		lastUsedSent: make(map[string]time.Time),
	}
}

// UpdateConfig hot-reloads auth lockout settings without restarting.
func (s *Service) UpdateConfig(cfg ServiceConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.LockoutThreshold > 0 {
		s.config.LockoutThreshold = cfg.LockoutThreshold
	}
	if cfg.LockoutDuration > 0 {
		s.config.LockoutDuration = cfg.LockoutDuration
	}
}

// SetLockoutConfig hot-reloads auth lockout threshold and duration.
func (s *Service) SetLockoutConfig(threshold int, duration time.Duration) {
	s.UpdateConfig(ServiceConfig{
		LockoutThreshold: threshold,
		LockoutDuration:  duration,
	})
}

// SetAuditLog attaches an in-memory *AuditLog to the service (backwards compatible).
func (s *Service) SetAuditLog(log *AuditLog) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if log == nil {
		s.auditStore = nil
		return
	}
	s.auditStore = log
}

// SetAuditStore attaches any AuditStore (e.g., persistent bbolt) to the service.
func (s *Service) SetAuditStore(store AuditStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditStore = store
}

// SetLastLoginHook registers a callback invoked asynchronously on successful login.
func (s *Service) SetLastLoginHook(fn func(username string, at time.Time)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastLoginHook = fn
}

// SetLastUsedHook registers a throttled callback (max once per 10m per key)
// invoked on successful API key verification.
func (s *Service) SetLastUsedHook(fn func(keyID string, at time.Time)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsedHook = fn
}

// LockoutStatus returns the current lockout state for a username.
func (s *Service) LockoutStatus(username string) LockoutInfo {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepExpiredLocked(time.Now())
	info := LockoutInfo{Username: username}
	state, ok := s.lockouts[username]
	if !ok {
		return info
	}
	info.FailedAttempts = state.failures
	if !state.lockedUntil.IsZero() && time.Now().Before(state.lockedUntil) {
		info.Locked = true
		info.LockedUntil = state.lockedUntil.UTC().Format(time.RFC3339)
	}
	return info
}

// UnlockUser clears any active lockout and failure counter for a username.
func (s *Service) UnlockUser(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.lockouts, username)
}

// Login verifies username and password, returning auth info on success.
// Implements lockout after consecutive failures.
func (s *Service) Login(username, password string) (AuthInfo, error) {
	s.mu.Lock()
	state, exists := s.lockouts[username]
	if exists && !state.lockedUntil.IsZero() && time.Now().Before(state.lockedUntil) {
		s.mu.Unlock()
		s.recordLoginAudit(username, "failed")
		return AuthInfo{}, errors.New(errInvalidCreds)
	}
	s.mu.Unlock()

	user, ok := s.users.GetUser(username)
	if !ok {
		// Prevent timing-based user enumeration: run bcrypt on a dummy hash,
		// but do NOT track arbitrary non-existent usernames in s.lockouts (HIGH-04).
		_ = bcrypt.CompareHashAndPassword(
			[]byte("$2a$12$000000000000000000000uGWDOkK2Fn9A0gFEjR4rZ0YHT0Fexamu"),
			[]byte(password),
		)
		s.recordLoginAudit(username, "failed")
		return AuthInfo{}, errors.New(errInvalidCreds)
	}

	if len(password) < minPasswordLength {
		s.recordFailure(username)
		s.recordLoginAudit(username, "failed")
		return AuthInfo{}, errors.New(errInvalidCreds)
	}

	if err := bcrypt.CompareHashAndPassword(user.PasswordHash, []byte(password)); err != nil {
		s.recordFailure(username)
		s.recordLoginAudit(username, "failed")
		return AuthInfo{}, errors.New(errInvalidCreds)
	}

	s.mu.Lock()
	delete(s.lockouts, username)
	hook := s.lastLoginHook
	s.mu.Unlock()

	s.recordLoginAudit(username, "success")
	if hook != nil {
		hook(user.Username, time.Now().UTC())
	}

	return AuthInfo{
		Username:            user.Username,
		Role:                user.Role,
		AllowedDomains:      user.AllowedDomains,
		PasswordFingerprint: PasswordFingerprint(user.PasswordHash),
		SessionEpoch:        user.SessionEpoch,
		AMR:                 []string{"pwd"},
	}, nil
}

// ValidateSession re-checks a verified session cookie against the live user store
// so deleted users, role demotions, domain revocations, password changes, and
// session epoch bumps take effect immediately (HIGH-03).
func (s *Service) ValidateSession(info AuthInfo) (AuthInfo, error) {
	if s == nil || s.users == nil {
		return info, nil
	}
	user, ok := s.users.GetUser(info.Username)
	if !ok {
		return AuthInfo{}, fmt.Errorf("user not found")
	}
	curFP := PasswordFingerprint(user.PasswordHash)
	if info.PasswordFingerprint != "" && curFP != "" && info.PasswordFingerprint != curFP {
		return AuthInfo{}, fmt.Errorf("session invalidated by password change")
	}
	if user.SessionEpoch > 0 && info.SessionEpoch != user.SessionEpoch {
		return AuthInfo{}, fmt.Errorf("session invalidated by epoch revocation")
	}
	info.Role = user.Role
	info.AllowedDomains = user.AllowedDomains
	info.PasswordFingerprint = curFP
	info.SessionEpoch = user.SessionEpoch
	return info, nil
}

// VerifyAPIKey validates an API key in the format "key_id.secret".
// Returns auth info with the owning user's domain permissions and explicit key scopes.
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

	// Throttled last_used update (at most once per 10m per key).
	now := time.Now().UTC()
	var hook func(string, time.Time)
	s.mu.Lock()
	if s.lastUsedHook != nil {
		if prev, seen := s.lastUsedSent[keyID]; !seen || now.Sub(prev) >= lastUsedThrottleTTL {
			s.lastUsedSent[keyID] = now
			hook = s.lastUsedHook
		}
	}
	s.mu.Unlock()
	if hook != nil {
		hook(keyID, now)
	}

	return AuthInfo{
		Username:          owner.Username,
		Role:              owner.Role,
		AllowedDomains:    owner.AllowedDomains,
		KeyID:             keyID,
		Scopes:            apiKey.Scopes,
		AllowedSites:      apiKey.AllowedSites,
		AllowedHaloRealms: apiKey.AllowedHaloRealms,
		SessionEpoch:      owner.SessionEpoch,
	}, nil
}

func (s *Service) recordFailure(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	s.sweepExpiredLocked(now)

	state, exists := s.lockouts[username]
	if !exists {
		if len(s.lockouts) >= maxLockoutEntries {
			// Evict oldest failure entry to keep memory strictly bounded.
			var oldestUser string
			var oldestTime time.Time
			for u, st := range s.lockouts {
				if oldestUser == "" || st.lastFailure.Before(oldestTime) {
					oldestUser = u
					oldestTime = st.lastFailure
				}
			}
			if oldestUser != "" {
				delete(s.lockouts, oldestUser)
			}
		}
		state = &lockoutState{}
		s.lockouts[username] = state
	}

	state.failures++
	state.lastFailure = now
	if s.config.LockoutThreshold > 0 && state.failures >= s.config.LockoutThreshold {
		state.lockedUntil = now.Add(s.config.LockoutDuration)
	}
}

// sweepExpiredLocked removes expired lockouts and stale unlocked failure records.
// Must be called with s.mu held.
func (s *Service) sweepExpiredLocked(now time.Time) {
	ttl := s.config.LockoutDuration
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	for user, state := range s.lockouts {
		if !state.lockedUntil.IsZero() && now.After(state.lockedUntil) {
			delete(s.lockouts, user)
			continue
		}
		if state.lockedUntil.IsZero() && !state.lastFailure.IsZero() && now.Sub(state.lastFailure) > ttl {
			delete(s.lockouts, user)
		}
	}
}

func (s *Service) recordLoginAudit(username, result string) {
	s.mu.Lock()
	store := s.auditStore
	s.mu.Unlock()
	if store == nil {
		return
	}
	store.Record(AuditEntry{
		User:     username,
		Action:   "login",
		Resource: "user:" + username,
		Result:   result,
	})
}
