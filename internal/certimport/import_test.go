package certimport_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/certimport"
	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func generateTestCert(t *testing.T, domain string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain, Organization: []string{"Test CA"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{domain},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func writeCertDir(t *testing.T, dir, domain string, certPEM, keyPEM []byte) {
	t.Helper()
	domainDir := filepath.Join(dir, domain)
	if err := os.MkdirAll(domainDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", domainDir, err)
	}
	if err := os.WriteFile(filepath.Join(domainDir, "cert.pem"), certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(domainDir, "key.pem"), keyPEM, 0o644); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

type mockRaftProposer struct {
	entries []*pb.RaftLogEntry
	err     error
}

func (m *mockRaftProposer) Apply(entry *pb.RaftLogEntry, timeout time.Duration) error {
	if m.err != nil {
		return m.err
	}
	m.entries = append(m.entries, entry)
	return nil
}

type mockMetadataLister struct {
	domains []string
}

func (m *mockMetadataLister) ListCertMetaDomains() []string {
	return m.domains
}

func TestImport_BasicCerts(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	raft := &mockRaftProposer{}

	cert1, key1 := generateTestCert(t, "example.com")
	cert2, key2 := generateTestCert(t, "blog.example.com")
	writeCertDir(t, srcDir, "example.com", cert1, key1)
	writeCertDir(t, srcDir, "blog.example.com", cert2, key2)

	result, err := certimport.Import(certimport.Config{
		Dir:   srcDir,
		Store: cs,
		Raft:  raft,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 2 {
		t.Errorf("imported = %d, want 2", result.Imported)
	}
	if result.Skipped != 0 {
		t.Errorf("skipped = %d, want 0", result.Skipped)
	}
	if result.Failed != 0 {
		t.Errorf("failed = %d, want 0", result.Failed)
	}

	// Verify certs are in the store.
	for _, domain := range []string{"example.com", "blog.example.com"} {
		if _, err := cs.Get(domain); err != nil {
			t.Errorf("cert not in store: %s: %v", domain, err)
		}
	}

	// Verify Raft entries were proposed.
	if len(raft.entries) != 2 {
		t.Fatalf("expected 2 raft entries, got %d", len(raft.entries))
	}
	for _, entry := range raft.entries {
		if entry.Type != pb.EntryType_CERT_METADATA {
			t.Errorf("entry type = %v, want CERT_METADATA", entry.Type)
		}
		var meta pb.CertMetadata
		if err := proto.Unmarshal(entry.Payload, &meta); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if meta.Domain == "" {
			t.Error("domain empty in cert metadata")
		}
		if meta.Issuer == "" {
			t.Error("issuer empty in cert metadata")
		}
		if len(meta.Sha256Fingerprint) == 0 {
			t.Error("fingerprint empty in cert metadata")
		}
	}
}

func TestImport_SkipsExistingCASignedCerts(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	cert1, key1 := generateCASignedCert(t, "existing.com")
	writeCertDir(t, srcDir, "existing.com", cert1, key1)

	// Pre-populate the store with the same CA-signed cert.
	if _, err := cs.Put("existing.com", &certstore.CertBundle{CertPEM: cert1, KeyPEM: key1}); err != nil {
		t.Fatalf("pre-put: %v", err)
	}

	raft := &mockRaftProposer{}
	result, err := certimport.Import(certimport.Config{
		Dir:   srcDir,
		Store: cs,
		Raft:  raft,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 0 {
		t.Errorf("imported = %d, want 0", result.Imported)
	}
	if result.Skipped != 1 {
		t.Errorf("skipped = %d, want 1", result.Skipped)
	}
	if len(raft.entries) != 0 {
		t.Errorf("expected 0 raft entries for skipped cert, got %d", len(raft.entries))
	}
}

func TestImport_InvalidPEM_ReportsError(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	// Write invalid PEM.
	domainDir := filepath.Join(srcDir, "bad.com")
	if err := os.MkdirAll(domainDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(domainDir, "cert.pem"), []byte("not a cert"), 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(domainDir, "key.pem"), []byte("not a key"), 0o644); err != nil {
		t.Fatalf("write key: %v", err)
	}

	// Also write a valid cert to ensure it still imports.
	cert1, key1 := generateTestCert(t, "good.com")
	writeCertDir(t, srcDir, "good.com", cert1, key1)

	raft := &mockRaftProposer{}
	result, err := certimport.Import(certimport.Config{
		Dir:   srcDir,
		Store: cs,
		Raft:  raft,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 1 {
		t.Errorf("imported = %d, want 1", result.Imported)
	}
	if result.Failed != 1 {
		t.Errorf("failed = %d, want 1", result.Failed)
	}
	if len(result.Errors) != 1 {
		t.Fatalf("expected 1 error, got %d", len(result.Errors))
	}
}

func generateSelfSignedCert(t *testing.T, domain string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		Issuer:       pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{domain},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func generateCASignedCert(t *testing.T, domain string) (certPEM, keyPEM []byte) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Test CA", Organization: []string{"Test CA Org"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(200),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{domain},
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestImport_ReplacesSelfSignedCert(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	selfCert, selfKey := generateSelfSignedCert(t, "migrate.com")
	if _, err := cs.Put("migrate.com", &certstore.CertBundle{CertPEM: selfCert, KeyPEM: selfKey}); err != nil {
		t.Fatalf("pre-put self-signed: %v", err)
	}

	realCert, realKey := generateCASignedCert(t, "migrate.com")
	writeCertDir(t, srcDir, "migrate.com", realCert, realKey)

	raft := &mockRaftProposer{}
	result, err := certimport.Import(certimport.Config{
		Dir:   srcDir,
		Store: cs,
		Raft:  raft,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 1 {
		t.Errorf("imported = %d, want 1 (should replace self-signed)", result.Imported)
	}
	if result.Skipped != 0 {
		t.Errorf("skipped = %d, want 0", result.Skipped)
	}

	bundle, err := cs.Get("migrate.com")
	if err != nil {
		t.Fatalf("get after import: %v", err)
	}
	if string(bundle.CertPEM) != string(realCert) {
		t.Error("stored cert should be the CA-signed cert, not the self-signed one")
	}
}

func TestImport_SkipsCASignedCert(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	existingCert, existingKey := generateCASignedCert(t, "existing-ca.com")
	if _, err := cs.Put("existing-ca.com", &certstore.CertBundle{CertPEM: existingCert, KeyPEM: existingKey}); err != nil {
		t.Fatalf("pre-put CA-signed: %v", err)
	}

	newCert, newKey := generateCASignedCert(t, "existing-ca.com")
	writeCertDir(t, srcDir, "existing-ca.com", newCert, newKey)

	raft := &mockRaftProposer{}
	result, err := certimport.Import(certimport.Config{
		Dir:   srcDir,
		Store: cs,
		Raft:  raft,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 0 {
		t.Errorf("imported = %d, want 0 (should skip CA-signed)", result.Imported)
	}
	if result.Skipped != 1 {
		t.Errorf("skipped = %d, want 1", result.Skipped)
	}
}

func TestImport_ForceReplacesCASignedCert(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	existingCert, existingKey := generateCASignedCert(t, "force.com")
	if _, err := cs.Put("force.com", &certstore.CertBundle{CertPEM: existingCert, KeyPEM: existingKey}); err != nil {
		t.Fatalf("pre-put: %v", err)
	}

	newCert, newKey := generateCASignedCert(t, "force.com")
	writeCertDir(t, srcDir, "force.com", newCert, newKey)

	raft := &mockRaftProposer{}
	result, err := certimport.Import(certimport.Config{
		Dir:   srcDir,
		Store: cs,
		Raft:  raft,
		Force: true,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 1 {
		t.Errorf("imported = %d, want 1 (force should replace)", result.Imported)
	}
	if result.Skipped != 0 {
		t.Errorf("skipped = %d, want 0", result.Skipped)
	}

	bundle, err := cs.Get("force.com")
	if err != nil {
		t.Fatalf("get after force import: %v", err)
	}
	if string(bundle.CertPEM) != string(newCert) {
		t.Error("stored cert should be the new cert after force import")
	}
}

func TestImport_CleansOrphanedMetadata(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	cert1, key1 := generateTestCert(t, "alive.com")
	writeCertDir(t, srcDir, "alive.com", cert1, key1)

	// Simulate: orphan.com has metadata but no cert in the store.
	metaLister := &mockMetadataLister{
		domains: []string{"alive.com", "orphan.com"},
	}

	raft := &mockRaftProposer{}
	result, err := certimport.Import(certimport.Config{
		Dir:      srcDir,
		Store:    cs,
		Raft:     raft,
		Metadata: metaLister,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 1 {
		t.Errorf("imported = %d, want 1", result.Imported)
	}
	if result.Cleaned != 1 {
		t.Errorf("cleaned = %d, want 1", result.Cleaned)
	}

	// Find the delete entry: CERT_METADATA with empty fingerprint.
	var deleteEntries []*pb.CertMetadata
	for _, entry := range raft.entries {
		if entry.Type != pb.EntryType_CERT_METADATA {
			continue
		}
		var meta pb.CertMetadata
		if err := proto.Unmarshal(entry.Payload, &meta); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(meta.Sha256Fingerprint) == 0 {
			deleteEntries = append(deleteEntries, &meta)
		}
	}

	if len(deleteEntries) != 1 {
		t.Fatalf("expected 1 delete entry, got %d", len(deleteEntries))
	}
	if deleteEntries[0].Domain != "orphan.com" {
		t.Errorf("delete domain = %s, want orphan.com", deleteEntries[0].Domain)
	}
}

func TestImport_KeepsValidMetadata(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	cert1, key1 := generateTestCert(t, "valid.com")
	writeCertDir(t, srcDir, "valid.com", cert1, key1)

	// Metadata lists only valid.com — it will have a cert after import.
	metaLister := &mockMetadataLister{
		domains: []string{"valid.com"},
	}

	raft := &mockRaftProposer{}
	result, err := certimport.Import(certimport.Config{
		Dir:      srcDir,
		Store:    cs,
		Raft:     raft,
		Metadata: metaLister,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 1 {
		t.Errorf("imported = %d, want 1", result.Imported)
	}
	if result.Cleaned != 0 {
		t.Errorf("cleaned = %d, want 0 (valid metadata should be kept)", result.Cleaned)
	}
}

func TestImport_NoMetadataLister_SkipsCleanup(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	cert1, key1 := generateTestCert(t, "example.com")
	writeCertDir(t, srcDir, "example.com", cert1, key1)

	raft := &mockRaftProposer{}
	result, err := certimport.Import(certimport.Config{
		Dir:   srcDir,
		Store: cs,
		Raft:  raft,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 1 {
		t.Errorf("imported = %d, want 1", result.Imported)
	}
	if result.Cleaned != 0 {
		t.Errorf("cleaned = %d, want 0 (no metadata lister = no cleanup)", result.Cleaned)
	}
}

type pushRecord struct {
	peer   string
	domain string
	bundle *certstore.CertBundle
}

type mockCertPusher struct {
	pushes []pushRecord
	err    error
}

func (m *mockCertPusher) PushCert(ctx context.Context, peerAddr, domain string, bundle *certstore.CertBundle) error {
	if m.err != nil {
		return m.err
	}
	m.pushes = append(m.pushes, pushRecord{peer: peerAddr, domain: domain, bundle: bundle})
	return nil
}

type mockPeerLister struct {
	peers []string
}

func (m *mockPeerLister) PeerAddresses() []string {
	return m.peers
}

func TestImport_PushesToPeers(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	cert1, key1 := generateTestCert(t, "push1.com")
	cert2, key2 := generateTestCert(t, "push2.com")
	writeCertDir(t, srcDir, "push1.com", cert1, key1)
	writeCertDir(t, srcDir, "push2.com", cert2, key2)

	raft := &mockRaftProposer{}
	pusher := &mockCertPusher{}
	peers := &mockPeerLister{peers: []string{"10.0.0.2:4648", "10.0.0.3:4648"}}

	result, err := certimport.Import(certimport.Config{
		Dir:         srcDir,
		Store:       cs,
		Raft:        raft,
		Distributor: pusher,
		Peers:       peers,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 2 {
		t.Fatalf("imported = %d, want 2", result.Imported)
	}

	// 2 certs × 2 peers = 4 pushes
	if len(pusher.pushes) != 4 {
		t.Fatalf("expected 4 pushes, got %d", len(pusher.pushes))
	}

	domains := make(map[string]int)
	peersSeen := make(map[string]int)
	for _, p := range pusher.pushes {
		domains[p.domain]++
		peersSeen[p.peer]++
		if len(p.bundle.CertPEM) == 0 {
			t.Errorf("push to %s for %s has empty CertPEM", p.peer, p.domain)
		}
		if len(p.bundle.KeyPEM) == 0 {
			t.Errorf("push to %s for %s has empty KeyPEM", p.peer, p.domain)
		}
	}
	if domains["push1.com"] != 2 {
		t.Errorf("push1.com pushed %d times, want 2", domains["push1.com"])
	}
	if domains["push2.com"] != 2 {
		t.Errorf("push2.com pushed %d times, want 2", domains["push2.com"])
	}
	if peersSeen["10.0.0.2:4648"] != 2 {
		t.Errorf("peer 10.0.0.2:4648 received %d pushes, want 2", peersSeen["10.0.0.2:4648"])
	}
}

func TestImport_NoPeers_SkipsPush(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	cert1, key1 := generateTestCert(t, "single.com")
	writeCertDir(t, srcDir, "single.com", cert1, key1)

	raft := &mockRaftProposer{}
	pusher := &mockCertPusher{}
	peers := &mockPeerLister{peers: nil}

	result, err := certimport.Import(certimport.Config{
		Dir:         srcDir,
		Store:       cs,
		Raft:        raft,
		Distributor: pusher,
		Peers:       peers,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 1 {
		t.Fatalf("imported = %d, want 1", result.Imported)
	}
	if len(pusher.pushes) != 0 {
		t.Errorf("expected 0 pushes (no peers), got %d", len(pusher.pushes))
	}
}

func TestImport_NoDistributor_WorksFine(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	cert1, key1 := generateTestCert(t, "nodist.com")
	writeCertDir(t, srcDir, "nodist.com", cert1, key1)

	raft := &mockRaftProposer{}

	result, err := certimport.Import(certimport.Config{
		Dir:   srcDir,
		Store: cs,
		Raft:  raft,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 1 {
		t.Fatalf("imported = %d, want 1", result.Imported)
	}
}

func TestImport_PushFailure_NonFatal(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	cert1, key1 := generateTestCert(t, "pushfail.com")
	writeCertDir(t, srcDir, "pushfail.com", cert1, key1)

	raft := &mockRaftProposer{}
	pusher := &mockCertPusher{err: fmt.Errorf("connection refused")}
	peers := &mockPeerLister{peers: []string{"10.0.0.2:4648"}}

	result, err := certimport.Import(certimport.Config{
		Dir:         srcDir,
		Store:       cs,
		Raft:        raft,
		Distributor: pusher,
		Peers:       peers,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	// Import still succeeds — push failure is logged but not fatal
	if result.Imported != 1 {
		t.Fatalf("imported = %d, want 1", result.Imported)
	}
	if result.PushErrors != 1 {
		t.Errorf("push_errors = %d, want 1", result.PushErrors)
	}
}

func TestImport_MissingKeyPEM_SkipsWithWarning(t *testing.T) {
	srcDir := t.TempDir()
	storeDir := t.TempDir()
	encKey := sha256.Sum256([]byte("test-secret-key"))

	cs, err := certstore.NewStore(storeDir, encKey[:])
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	// Write cert.pem without key.pem.
	domainDir := filepath.Join(srcDir, "nokey.com")
	if err := os.MkdirAll(domainDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	cert, _ := generateTestCert(t, "nokey.com")
	if err := os.WriteFile(filepath.Join(domainDir, "cert.pem"), cert, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	raft := &mockRaftProposer{}
	result, err := certimport.Import(certimport.Config{
		Dir:   srcDir,
		Store: cs,
		Raft:  raft,
	})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	if result.Imported != 0 {
		t.Errorf("imported = %d, want 0", result.Imported)
	}
	if result.Failed != 1 {
		t.Errorf("failed = %d, want 1 (missing key)", result.Failed)
	}
}
