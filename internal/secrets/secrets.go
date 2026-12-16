package secrets

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/nacl/secretbox"
)

const (
	keySize   = 32
	nonceSize = 24
)

var (
	ErrInvalidKey    = errors.New("secrets: invalid encryption key")
	ErrDecryptFailed = errors.New("secrets: decryption failed")
	ErrNotFound      = errors.New("secrets: not found")
)

// Reader provides read-only access to domain secrets.
// Both Aurora and Corona consume this interface.
type Reader interface {
	GetSecret(domain, key string) (string, bool)
	ListSecretKeys(domain string) []string
}

// Store manages per-domain encrypted secrets with NaCl secretbox.
// Plaintext values are held in memory; encryption is used when
// serializing for Raft snapshots and log entries.
type Store struct {
	mu      sync.RWMutex
	domains map[string]map[string]string // domain → key → plaintext value
	key     [keySize]byte
}

// NewStore creates a secrets store with the given encryption key.
// The key must be exactly 32 bytes.
func NewStore(encryptionKey []byte) (*Store, error) {
	if len(encryptionKey) != keySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidKey, keySize, len(encryptionKey))
	}
	s := &Store{
		domains: make(map[string]map[string]string),
	}
	copy(s.key[:], encryptionKey)
	return s, nil
}

// GetSecret returns a secret value for a domain+key pair.
func (s *Store) GetSecret(domain, key string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	dm, ok := s.domains[domain]
	if !ok {
		return "", false
	}
	v, ok := dm[key]
	return v, ok
}

// ListSecretKeys returns all key names for a domain (no values).
func (s *Store) ListSecretKeys(domain string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	dm, ok := s.domains[domain]
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(dm))
	for k := range dm {
		keys = append(keys, k)
	}
	return keys
}

// Set stores a secret. Called only from FSM Apply.
func (s *Store) Set(domain, key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dm, ok := s.domains[domain]
	if !ok {
		dm = make(map[string]string)
		s.domains[domain] = dm
	}
	dm[key] = value
}

// Delete removes a secret. Called only from FSM Apply.
func (s *Store) Delete(domain, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dm, ok := s.domains[domain]
	if !ok {
		return
	}
	delete(dm, key)
	if len(dm) == 0 {
		delete(s.domains, domain)
	}
}

// DeleteAllForDomain removes all secrets for a domain.
func (s *Store) DeleteAllForDomain(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.domains, domain)
}

// Snapshot returns all secrets as domain → key → encrypted_value.
// Used for Raft snapshots.
func (s *Store) Snapshot() (map[string]map[string][]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make(map[string]map[string][]byte, len(s.domains))
	for domain, dm := range s.domains {
		enc := make(map[string][]byte, len(dm))
		for k, v := range dm {
			sealed, err := s.encrypt([]byte(v))
			if err != nil {
				return nil, fmt.Errorf("encrypt secret %s/%s: %w", domain, k, err)
			}
			enc[k] = sealed
		}
		result[domain] = enc
	}
	return result, nil
}

// Restore replaces all state from encrypted snapshot data.
func (s *Store) Restore(data map[string]map[string][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.domains = make(map[string]map[string]string, len(data))
	for domain, enc := range data {
		dm := make(map[string]string, len(enc))
		for k, sealed := range enc {
			plaintext, err := s.decrypt(sealed)
			if err != nil {
				return fmt.Errorf("decrypt secret %s/%s: %w", domain, k, err)
			}
			dm[k] = string(plaintext)
		}
		s.domains[domain] = dm
	}
	return nil
}

// Encrypt encrypts a plaintext value for storage in Raft log entries.
func (s *Store) Encrypt(plaintext []byte) ([]byte, error) {
	return s.encrypt(plaintext)
}

// Decrypt decrypts a value from a Raft log entry.
func (s *Store) Decrypt(ciphertext []byte) ([]byte, error) {
	return s.decrypt(ciphertext)
}

func (s *Store) encrypt(plaintext []byte) ([]byte, error) {
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	sealed := secretbox.Seal(nonce[:], plaintext, &nonce, &s.key)
	return sealed, nil
}

func (s *Store) decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < nonceSize {
		return nil, ErrDecryptFailed
	}
	var nonce [nonceSize]byte
	copy(nonce[:], ciphertext[:nonceSize])

	plaintext, ok := secretbox.Open(nil, ciphertext[nonceSize:], &nonce, &s.key)
	if !ok {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}
