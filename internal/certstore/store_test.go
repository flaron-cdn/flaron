package certstore_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/certstore"
)

func testKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func generateSelfSignedCert(t *testing.T, domain string) *certstore.CertBundle {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return &certstore.CertBundle{CertPEM: certPEM, KeyPEM: keyPEM}
}

func TestNewStore_ValidKey(t *testing.T) {
	dir := t.TempDir()
	s, err := certstore.NewStore(dir, testKey())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s == nil {
		t.Fatal("expected non-nil store")
	}
}

func TestNewStore_InvalidKeyLength(t *testing.T) {
	dir := t.TempDir()
	_, err := certstore.NewStore(dir, []byte("short"))
	if err == nil {
		t.Fatal("expected error for short key")
	}
}

func TestStore_PutAndGet(t *testing.T) {
	dir := t.TempDir()
	s, err := certstore.NewStore(dir, testKey())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	bundle := generateSelfSignedCert(t, "example.com")
	fp, err := s.Put("example.com", bundle)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if len(fp) != sha256.Size {
		t.Fatalf("expected %d byte fingerprint, got %d", sha256.Size, len(fp))
	}

	got, err := s.Get("example.com")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !bytes.Equal(got.CertPEM, bundle.CertPEM) {
		t.Fatal("cert PEM mismatch")
	}
	if !bytes.Equal(got.KeyPEM, bundle.KeyPEM) {
		t.Fatal("key PEM mismatch")
	}
}

func TestStore_Get_NotFound(t *testing.T) {
	dir := t.TempDir()
	s, _ := certstore.NewStore(dir, testKey())

	_, err := s.Get("nonexistent.com")
	if err != certstore.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestStore_GetTLSCertificate(t *testing.T) {
	dir := t.TempDir()
	s, _ := certstore.NewStore(dir, testKey())

	bundle := generateSelfSignedCert(t, "test.com")
	_, _ = s.Put("test.com", bundle)

	cert, err := s.GetTLSCertificate("test.com")
	if err != nil {
		t.Fatalf("get tls cert: %v", err)
	}
	if cert == nil {
		t.Fatal("expected non-nil certificate")
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("expected at least one cert in chain")
	}
}

func TestStore_Delete(t *testing.T) {
	dir := t.TempDir()
	s, _ := certstore.NewStore(dir, testKey())

	bundle := generateSelfSignedCert(t, "delete-me.com")
	_, _ = s.Put("delete-me.com", bundle)

	if err := s.Delete("delete-me.com"); err != nil {
		t.Fatalf("delete: %v", err)
	}

	_, err := s.Get("delete-me.com")
	if err != certstore.ErrNotFound {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestStore_ListDomains(t *testing.T) {
	dir := t.TempDir()
	s, _ := certstore.NewStore(dir, testKey())

	_, _ = s.Put("a.com", generateSelfSignedCert(t, "a.com"))
	_, _ = s.Put("b.com", generateSelfSignedCert(t, "b.com"))
	_, _ = s.Put("c.com", generateSelfSignedCert(t, "c.com"))

	domains := s.ListDomains()
	if len(domains) != 3 {
		t.Fatalf("expected 3 domains, got %d", len(domains))
	}
}

func TestStore_Fingerprint(t *testing.T) {
	bundle := generateSelfSignedCert(t, "fp-test.com")
	fp := bundle.Fingerprint()

	expected := sha256.Sum256(bundle.CertPEM)
	if !bytes.Equal(fp, expected[:]) {
		t.Fatal("fingerprint mismatch")
	}
}

func TestStore_VerifyFingerprint_Match(t *testing.T) {
	dir := t.TempDir()
	s, _ := certstore.NewStore(dir, testKey())

	bundle := generateSelfSignedCert(t, "verify.com")
	fp, _ := s.Put("verify.com", bundle)

	if err := s.VerifyFingerprint("verify.com", fp); err != nil {
		t.Fatalf("verify should pass: %v", err)
	}
}

func TestStore_VerifyFingerprint_Mismatch(t *testing.T) {
	dir := t.TempDir()
	s, _ := certstore.NewStore(dir, testKey())

	_, _ = s.Put("verify.com", generateSelfSignedCert(t, "verify.com"))

	badFP := make([]byte, sha256.Size)
	err := s.VerifyFingerprint("verify.com", badFP)
	if err == nil {
		t.Fatal("expected fingerprint mismatch error")
	}
}

func TestStore_LoadFromDisk(t *testing.T) {
	dir := t.TempDir()
	key := testKey()

	// Store 1: write certs to disk
	s1, _ := certstore.NewStore(dir, key)
	bundle1 := generateSelfSignedCert(t, "disk1.com")
	bundle2 := generateSelfSignedCert(t, "disk2.com")
	_, _ = s1.Put("disk1.com", bundle1)
	_, _ = s1.Put("disk2.com", bundle2)

	// Store 2: fresh store, same dir and key — load from disk
	s2, _ := certstore.NewStore(dir, key)
	if err := s2.LoadFromDisk(); err != nil {
		t.Fatalf("load from disk: %v", err)
	}

	got1, err := s2.Get("disk1.com")
	if err != nil {
		t.Fatalf("get disk1.com after load: %v", err)
	}
	if !bytes.Equal(got1.CertPEM, bundle1.CertPEM) {
		t.Fatal("disk1.com cert PEM mismatch after disk load")
	}

	got2, err := s2.Get("disk2.com")
	if err != nil {
		t.Fatalf("get disk2.com after load: %v", err)
	}
	if !bytes.Equal(got2.KeyPEM, bundle2.KeyPEM) {
		t.Fatal("disk2.com key PEM mismatch after disk load")
	}
}

func TestStore_LoadFromDisk_WrongKey(t *testing.T) {
	dir := t.TempDir()

	// Write with one key
	s1, _ := certstore.NewStore(dir, testKey())
	_, _ = s1.Put("wrongkey.com", generateSelfSignedCert(t, "wrongkey.com"))

	// Try to load with a different key
	wrongKey := make([]byte, 32)
	for i := range wrongKey {
		wrongKey[i] = byte(i + 100)
	}
	s2, _ := certstore.NewStore(dir, wrongKey)
	err := s2.LoadFromDisk()
	if err == nil {
		t.Fatal("expected decryption error with wrong key")
	}
}

func TestStore_WildcardDomain(t *testing.T) {
	dir := t.TempDir()
	s, _ := certstore.NewStore(dir, testKey())

	bundle := generateSelfSignedCert(t, "*.example.com")
	_, err := s.Put("*.example.com", bundle)
	if err != nil {
		t.Fatalf("put wildcard: %v", err)
	}

	got, err := s.Get("*.example.com")
	if err != nil {
		t.Fatalf("get wildcard: %v", err)
	}
	if !bytes.Equal(got.CertPEM, bundle.CertPEM) {
		t.Fatal("wildcard cert PEM mismatch")
	}
}

func TestStore_Overwrite(t *testing.T) {
	dir := t.TempDir()
	s, _ := certstore.NewStore(dir, testKey())

	bundle1 := generateSelfSignedCert(t, "overwrite.com")
	bundle2 := generateSelfSignedCert(t, "overwrite.com")

	_, _ = s.Put("overwrite.com", bundle1)
	_, _ = s.Put("overwrite.com", bundle2)

	got, _ := s.Get("overwrite.com")
	if !bytes.Equal(got.CertPEM, bundle2.CertPEM) {
		t.Fatal("expected second cert after overwrite")
	}
}

func TestStore_ConcurrentAccess(t *testing.T) {
	dir := t.TempDir()
	s, _ := certstore.NewStore(dir, testKey())

	bundle := generateSelfSignedCert(t, "concurrent.com")
	_, _ = s.Put("concurrent.com", bundle)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = s.Get("concurrent.com")
		}()
		go func() {
			defer wg.Done()
			_, _ = s.Put("concurrent.com", bundle)
		}()
	}
	wg.Wait()
}

func TestCertBundle_TLSCertificate_InvalidPEM(t *testing.T) {
	bundle := &certstore.CertBundle{
		CertPEM: []byte("not-a-cert"),
		KeyPEM:  []byte("not-a-key"),
	}
	_, err := bundle.TLSCertificate()
	if err == nil {
		t.Fatal("expected error for invalid PEM")
	}
}
