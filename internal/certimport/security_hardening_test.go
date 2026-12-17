package certimport

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/flaron-cdn/flaron/internal/certstore"
)

type noopStore struct{}

func (noopStore) Get(string) (*certstore.CertBundle, error)         { return nil, certstore.ErrNotFound }
func (noopStore) Put(string, *certstore.CertBundle) ([]byte, error) { return nil, nil }

func TestSecurity_ImportRejectsSymlinksAndOversizedFiles(t *testing.T) {
	dir := t.TempDir()

	// 1. Symlinked cert.pem inside domain directory must be rejected.
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secretFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	domDir := filepath.Join(dir, "sym.example.com")
	if err := os.MkdirAll(domDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, filepath.Join(domDir, "cert.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(domDir, "key.pem"), []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Oversized PEM file (> 256 KiB) must be rejected.
	bigDir := filepath.Join(dir, "big.example.com")
	if err := os.MkdirAll(bigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bigDir, "cert.pem"), bytes.Repeat([]byte("A"), maxPEMFileBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bigDir, "key.pem"), []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Import(Config{Dir: dir, Store: noopStore{}})
	if err != nil {
		t.Fatalf("Import error: %v", err)
	}
	if res.Imported != 0 || res.Failed != 2 {
		t.Fatalf("expected 0 imported and 2 failed (symlink + oversized), got %+v", res)
	}
}
