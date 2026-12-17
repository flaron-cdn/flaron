package certstore

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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

// Put stores a cert bundle, encrypting it to disk atomically and caching in memory.
// Validates domain syntax (RFC 1035 hostname or single-label *. wildcard) and,
// when the bundle contains a valid X.509 key pair, verifies leaf SAN/hostname match.
// Returns the SHA-256 fingerprint.
func (s *Store) Put(domain string, bundle *CertBundle) ([]byte, error) {
	if bundle == nil {
		return nil, fmt.Errorf("certstore: nil bundle")
	}
	normDomain, err := ValidateDomain(domain)
	if err != nil {
		return nil, err
	}
	if err := VerifyBundleForDomain(normDomain, bundle); err != nil {
		return nil, err
	}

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

	safeName := safeDomainName(normDomain)
	certPath := filepath.Join(s.dir, safeName+".cert.enc")
	keyPath := filepath.Join(s.dir, safeName+".key.enc")

	if err := writeFileAtomic(certPath, encCert, 0o600); err != nil {
		return nil, fmt.Errorf("write cert: %w", err)
	}
	if err := writeFileAtomic(keyPath, encKey, 0o600); err != nil {
		return nil, fmt.Errorf("write key: %w", err)
	}

	s.certs[normDomain] = cloneBundle(bundle)
	return bundle.Fingerprint(), nil
}

func cloneBundle(b *CertBundle) *CertBundle {
	if b == nil {
		return nil
	}
	return &CertBundle{
		CertPEM: append([]byte(nil), b.CertPEM...),
		KeyPEM:  append([]byte(nil), b.KeyPEM...),
	}
}

// Get returns a cert bundle from the in-memory cache.
// Exact matches are preferred; if no exact match exists, falls back to a
// single-label RFC 6125 wildcard match (e.g. "foo.example.com" -> "*.example.com").
func (s *Store) Get(domain string) (*CertBundle, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if b, ok := s.certs[domain]; ok {
		return cloneBundle(b), nil
	}

	norm := strings.TrimSuffix(strings.ToLower(domain), ".")
	if norm != domain {
		if b, ok := s.certs[norm]; ok {
			return cloneBundle(b), nil
		}
	}

	if wc, ok := wildcardCandidate(norm); ok {
		if b, found := s.certs[wc]; found {
			return cloneBundle(b), nil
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
	normDomain, err := ValidateDomain(domain)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.certs, normDomain)
	delete(s.certs, domain)

	safeName := safeDomainName(normDomain)
	_ = os.Remove(filepath.Join(s.dir, safeName+".cert.enc"))
	_ = os.Remove(filepath.Join(s.dir, safeName+".key.enc"))
	return nil
}

// PurgeAndScrub removes a domain's certificate and private key from memory and disk,
// zeroing the in-memory private key buffer and performing a best-effort zero-overwrite
// on the encrypted key file before unlinking. Returns true if any material existed.
func (s *Store) PurgeAndScrub(domain string) (bool, error) {
	normDomain, err := ValidateDomain(domain)
	if err != nil {
		return false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var existed bool
	for _, k := range []string{normDomain, domain} {
		if b, ok := s.certs[k]; ok {
			existed = true
			if b != nil {
				for i := range b.KeyPEM {
					b.KeyPEM[i] = 0
				}
			}
			delete(s.certs, k)
		}
	}

	safeName := safeDomainName(normDomain)
	certPath := filepath.Join(s.dir, safeName+".cert.enc")
	keyPath := filepath.Join(s.dir, safeName+".key.enc")

	if scrubbed := scrubAndRemoveFile(keyPath); scrubbed {
		existed = true
	}
	if err := os.Remove(certPath); err == nil {
		existed = true
	}
	return existed, nil
}

func scrubAndRemoveFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	if size := info.Size(); size > 0 {
		if f, openErr := os.OpenFile(path, os.O_WRONLY, 0o600); openErr == nil {
			zeros := make([]byte, min(size, 64*1024))
			var remaining = size
			for remaining > 0 {
				chunk := zeros
				if remaining < int64(len(chunk)) {
					chunk = zeros[:remaining]
				}
				n, wErr := f.Write(chunk)
				if wErr != nil || n == 0 {
					break
				}
				remaining -= int64(n)
			}
			_ = f.Sync()
			_ = f.Close()
		}
	}
	_ = os.Remove(path)
	return true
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

// ValidateDomain validates and normalizes an RFC 1035/1123 domain name or
// single-label leading wildcard ("*.example.com"), rejecting path separators,
// underscores (which would collide with safeDomainName's "." -> "_" encoding),
// control characters, and malformed labels.
func ValidateDomain(domain string) (string, error) {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if norm == "" || len(norm) > 253 {
		return "", fmt.Errorf("certstore: invalid domain %q", domain)
	}
	if strings.ContainsAny(norm, "/\\_\x00 \t\r\n") || strings.Contains(norm, "..") {
		return "", fmt.Errorf("certstore: invalid domain characters %q", domain)
	}
	check := norm
	isWildcard := false
	if strings.HasPrefix(check, "*.") {
		isWildcard = true
		check = check[2:]
		if !strings.Contains(check, ".") {
			return "", fmt.Errorf("certstore: wildcard domain %q must have at least two base labels", domain)
		}
	}
	if strings.ContainsRune(check, '*') {
		return "", fmt.Errorf("certstore: invalid wildcard placement in %q", domain)
	}
	labels := strings.Split(check, ".")
	if !isWildcard && len(labels) < 1 {
		return "", fmt.Errorf("certstore: invalid domain %q", domain)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("certstore: invalid label in domain %q", domain)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("certstore: label cannot start or end with hyphen in %q", domain)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("certstore: invalid character %q in domain %q", c, domain)
			}
		}
	}
	return norm, nil
}

// VerifyBundleForDomain parses bundle's X.509 key pair and verifies that the
// leaf certificate covers domain (exact or single-label wildcard).
func VerifyBundleForDomain(domain string, bundle *CertBundle) error {
	if bundle == nil || len(bundle.CertPEM) == 0 || len(bundle.KeyPEM) == 0 {
		return fmt.Errorf("certstore: empty certificate or key PEM")
	}
	tlsCert, err := bundle.TLSCertificate()
	if err != nil {
		return fmt.Errorf("certstore: invalid certificate/key pair: %w", err)
	}
	leaf := tlsCert.Leaf
	if leaf == nil && len(tlsCert.Certificate) > 0 {
		leaf, err = x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			return fmt.Errorf("certstore: parse leaf certificate: %w", err)
		}
	}
	if leaf == nil {
		return fmt.Errorf("certstore: missing leaf certificate")
	}
	verifyHost := domain
	if strings.HasPrefix(domain, "*.") {
		verifyHost = "wildcard-check." + strings.TrimPrefix(domain, "*.")
	}
	if err := leaf.VerifyHostname(verifyHost); err != nil {
		return fmt.Errorf("certstore: certificate does not match domain %q: %w", domain, err)
	}
	return nil
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".certtmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// safeDomainName converts a validated domain to a safe filename (replace dots and wildcards).
// Because ValidateDomain rejects underscores, slashes, and backslashes, this mapping is
// collision-free and safe against path traversal while remaining backward-compatible with
// existing on-disk encrypted certificates.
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
