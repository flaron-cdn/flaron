package certstore

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/nacl/secretbox"
)

const (
	keySize   = 32
	nonceSize = 24
)

var (
	ErrNotFound       = errors.New("certificate not found")
	ErrInvalidKey     = errors.New("invalid encryption key")
	ErrDecryptFailed  = errors.New("decryption failed")
	ErrFingerprintErr = errors.New("fingerprint mismatch")
)

// CertBundle holds a PEM-encoded certificate chain and private key.
type CertBundle struct {
	CertPEM []byte
	KeyPEM  []byte
}

// Fingerprint returns the SHA-256 fingerprint of the cert PEM.
func (b *CertBundle) Fingerprint() []byte {
	h := sha256.Sum256(b.CertPEM)
	return h[:]
}

// TLSCertificate parses the bundle into a tls.Certificate.
func (b *CertBundle) TLSCertificate() (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair(b.CertPEM, b.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse cert bundle: %w", err)
	}
	return &cert, nil
}

// Store manages encrypted certificate storage on disk.
// Each cert is stored as a NaCl secretbox-encrypted file.
type Store struct {
	mu    sync.RWMutex
	dir   string
	key   [keySize]byte
	certs map[string]*CertBundle // in-memory cache, keyed by domain
}

// NewStore creates a cert store with the given directory and encryption key.
// The key must be exactly 32 bytes (256-bit).
func NewStore(dir string, encryptionKey []byte) (*Store, error) {
	if len(encryptionKey) != keySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidKey, keySize, len(encryptionKey))
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create cert dir: %w", err)
	}

	s := &Store{
		dir:   dir,
		certs: make(map[string]*CertBundle),
	}
	copy(s.key[:], encryptionKey)

	return s, nil
}

// Put stores a cert bundle, encrypting it to disk and caching in memory.
// Returns the SHA-256 fingerprint.
func (s *Store) Put(domain string, bundle *CertBundle) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Encrypt cert PEM
	encCert, err := s.encrypt(bundle.CertPEM)
	if err != nil {
		return nil, fmt.Errorf("encrypt cert: %w", err)
	}

	// Encrypt key PEM
	encKey, err := s.encrypt(bundle.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("encrypt key: %w", err)
	}

	safeName := safeDomainName(domain)
	certPath := filepath.Join(s.dir, safeName+".cert.enc")
	keyPath := filepath.Join(s.dir, safeName+".key.enc")

	if err := os.WriteFile(certPath, encCert, 0o600); err != nil {
		return nil, fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(keyPath, encKey, 0o600); err != nil {
		return nil, fmt.Errorf("write key: %w", err)
	}

	s.certs[domain] = bundle
	return bundle.Fingerprint(), nil
}

// Get returns a cert bundle from the in-memory cache.
// Exact matches are preferred; if no exact match exists, falls back to a
// single-label RFC 6125 wildcard match (e.g. "foo.example.com" -> "*.example.com").
func (s *Store) Get(domain string) (*CertBundle, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if b, ok := s.certs[domain]; ok {
		return b, nil
	}

	norm := strings.TrimSuffix(strings.ToLower(domain), ".")
	if norm != domain {
		if b, ok := s.certs[norm]; ok {
			return b, nil
		}
	}

	if wc, ok := wildcardCandidate(norm); ok {
		if b, found := s.certs[wc]; found {
			return b, nil
		}
	}

	return nil, ErrNotFound
}

// wildcardCandidate computes the single-label RFC 6125 wildcard key for a
// normalized hostname. For "foo.example.com" it returns ("*.example.com", true).
// Bare two-label domains ("example.com") return ("", false) so "*.com" is
// never matched, and multi-level names only replace the leftmost label so
// "a.b.example.com" checks "*.b.example.com" (never "*.example.com").
func wildcardCandidate(host string) (string, bool) {
	if host == "" || strings.HasPrefix(host, "*.") {
		return "", false
	}
	idx := strings.IndexByte(host, '.')
	if idx <= 0 {
		return "", false
	}
	parent := host[idx+1:]
	if !strings.Contains(parent, ".") {
		return "", false
	}
	return "*." + parent, true
}

// GetTLSCertificate returns a tls.Certificate for use in tls.Config.GetCertificate.
func (s *Store) GetTLSCertificate(domain string) (*tls.Certificate, error) {
	bundle, err := s.Get(domain)
	if err != nil {
		return nil, err
	}
	return bundle.TLSCertificate()
}

// LoadFromDisk reads all encrypted cert files from disk into memory.
// Called at startup to warm the cache.
func (s *Store) LoadFromDisk() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("read cert dir: %w", err)
	}

	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".cert.enc") {
			continue
		}

		safeName := strings.TrimSuffix(entry.Name(), ".cert.enc")
		domain := unsafeDomainName(safeName)

		certPath := filepath.Join(s.dir, safeName+".cert.enc")
		keyPath := filepath.Join(s.dir, safeName+".key.enc")

		encCert, err := os.ReadFile(certPath)
		if err != nil {
			return fmt.Errorf("read cert %s: %w", domain, err)
		}
		encKey, err := os.ReadFile(keyPath)
		if err != nil {
			return fmt.Errorf("read key %s: %w", domain, err)
		}

		certPEM, err := s.decrypt(encCert)
		if err != nil {
			return fmt.Errorf("decrypt cert %s: %w", domain, err)
		}
		keyPEM, err := s.decrypt(encKey)
		if err != nil {
			return fmt.Errorf("decrypt key %s: %w", domain, err)
		}

		s.certs[domain] = &CertBundle{CertPEM: certPEM, KeyPEM: keyPEM}
	}

	return nil
}

// Delete removes a cert from both memory and disk.
func (s *Store) Delete(domain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.certs, domain)

	safeName := safeDomainName(domain)
	_ = os.Remove(filepath.Join(s.dir, safeName+".cert.enc"))
	_ = os.Remove(filepath.Join(s.dir, safeName+".key.enc"))
	return nil
}

// ListDomains returns all domains with stored certs.
func (s *Store) ListDomains() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	domains := make([]string, 0, len(s.certs))
	for d := range s.certs {
		domains = append(domains, d)
	}
	return domains
}

// VerifyFingerprint checks that a stored cert matches the expected fingerprint.
func (s *Store) VerifyFingerprint(domain string, expected []byte) error {
	bundle, err := s.Get(domain)
	if err != nil {
		return err
	}
	actual := bundle.Fingerprint()
	if !fingerprintEqual(actual, expected) {
		return fmt.Errorf("%w: domain %s", ErrFingerprintErr, domain)
	}
	return nil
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

// safeDomainName converts a domain to a safe filename (replace dots and wildcards).
func safeDomainName(domain string) string {
	s := strings.ReplaceAll(domain, "*", "_wildcard_")
	return strings.ReplaceAll(s, ".", "_")
}

func unsafeDomainName(safe string) string {
	s := strings.ReplaceAll(safe, "_wildcard_", "*")
	return strings.ReplaceAll(s, "_", ".")
}

func fingerprintEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
