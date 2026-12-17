package certstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateTestBundleForScrub(t *testing.T, domain string) *CertBundle {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return &CertBundle{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

func TestStore_PurgeAndScrub(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	s, err := NewStore(dir, key)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	bundle := generateTestBundleForScrub(t, "restricted.example.org")
	if _, err := s.Put("restricted.example.org", bundle); err != nil {
		t.Fatalf("Put: %v", err)
	}

	safe := safeDomainName("restricted.example.org")
	keyFile := filepath.Join(dir, safe+".key.enc")
	certFile := filepath.Join(dir, safe+".cert.enc")
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatalf("expected key file on disk: %v", err)
	}

	existed, err := s.PurgeAndScrub("restricted.example.org")
	if err != nil || !existed {
		t.Fatalf("PurgeAndScrub: existed=%v err=%v", existed, err)
	}
	if _, err := s.Get("restricted.example.org"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after PurgeAndScrub, got %v", err)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("expected key file removed, err=%v", err)
	}
	if _, err := os.Stat(certFile); !os.IsNotExist(err) {
		t.Fatalf("expected cert file removed, err=%v", err)
	}

	// Second purge is idempotent and reports existed=false.
	existed, err = s.PurgeAndScrub("restricted.example.org")
	if err != nil || existed {
		t.Fatalf("second PurgeAndScrub: expected (false, nil), got (%v, %v)", existed, err)
	}
}
