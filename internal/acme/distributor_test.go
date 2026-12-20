package acme_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/certstore"
)

func TestHTTPDistributor_PushAndPull(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	store, err := certstore.NewStore(dir, key)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	handler := acme.NewCertHandler(store)
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	client := server.Client()
	dist := acme.NewHTTPDistributor(client)

	bundle, err := acme.NewSelfSignedIssuer(24*time.Hour).Issue(context.Background(), "push-test.com", nil)
	if err != nil {
		t.Fatalf("issue test bundle: %v", err)
	}

	ctx := context.Background()

	// Push
	err = dist.PushCert(ctx, server.URL, "push-test.com", bundle)
	if err != nil {
		t.Fatalf("push: %v", err)
	}

	// Verify stored
	got, err := store.Get("push-test.com")
	if err != nil {
		t.Fatalf("get after push: %v", err)
	}
	if !bytes.Equal(got.CertPEM, bundle.CertPEM) {
		t.Fatal("cert PEM mismatch")
	}

	// Pull
	pulled, err := dist.PullCert(ctx, server.URL, "push-test.com")
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if !bytes.Equal(pulled.CertPEM, bundle.CertPEM) {
		t.Fatal("pulled cert PEM mismatch")
	}
	if !bytes.Equal(pulled.KeyPEM, bundle.KeyPEM) {
		t.Fatal("pulled key PEM mismatch")
	}
}

func TestHTTPDistributor_PullNotFound(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	store, _ := certstore.NewStore(dir, key)
	handler := acme.NewCertHandler(store)
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	dist := acme.NewHTTPDistributor(server.Client())

	_, err := dist.PullCert(context.Background(), server.URL, "missing.com")
	if err == nil {
		t.Fatal("expected error for missing cert")
	}
}

func TestHTTPDistributor_PushOverwrite(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	store, _ := certstore.NewStore(dir, key)
	handler := acme.NewCertHandler(store)
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	dist := acme.NewHTTPDistributor(server.Client())
	ctx := context.Background()

	bundle1, err := acme.NewSelfSignedIssuer(24*time.Hour).Issue(ctx, "overwrite.com", nil)
	if err != nil {
		t.Fatalf("issue bundle1: %v", err)
	}
	bundle2, err := acme.NewSelfSignedIssuer(48*time.Hour).Issue(ctx, "overwrite.com", nil)
	if err != nil {
		t.Fatalf("issue bundle2: %v", err)
	}

	if err := dist.PushCert(ctx, server.URL, "overwrite.com", bundle1); err != nil {
		t.Fatalf("push bundle1: %v", err)
	}
	if err := dist.PushCert(ctx, server.URL, "overwrite.com", bundle2); err != nil {
		t.Fatalf("push bundle2: %v", err)
	}

	got, err := store.Get("overwrite.com")
	if err != nil {
		t.Fatalf("get overwrite.com: %v", err)
	}
	if !bytes.Equal(got.CertPEM, bundle2.CertPEM) {
		t.Fatal("expected second cert after overwrite")
	}
}

func TestCertHandler_FingerprintEndpoint(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	store, _ := certstore.NewStore(dir, key)

	bundle, err := acme.NewSelfSignedIssuer(24*time.Hour).Issue(context.Background(), "fp.com", nil)
	if err != nil {
		t.Fatalf("issue fp.com: %v", err)
	}
	if _, err := store.Put("fp.com", bundle); err != nil {
		t.Fatalf("put fp.com: %v", err)
	}

	handler := acme.NewCertHandler(store)
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	resp, err := server.Client().Get(server.URL + "/certs/fp.com/fingerprint")
	if err != nil {
		t.Fatalf("get fingerprint: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: %d", resp.StatusCode)
	}

	var result struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}

	expected := sha256.Sum256(bundle.CertPEM)
	if result.Fingerprint != fmt.Sprintf("%x", expected[:]) {
		t.Fatalf("fingerprint mismatch: got %s", result.Fingerprint)
	}
}

func TestHTTPDistributor_ContextCancellation(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	store, _ := certstore.NewStore(dir, key)
	handler := acme.NewCertHandler(store)
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	dist := acme.NewHTTPDistributor(server.Client())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := dist.PushCert(ctx, server.URL, "cancelled.com", &certstore.CertBundle{
		CertPEM: []byte("cert"),
		KeyPEM:  []byte("key"),
	})
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestHTTPDistributor_ImplementsPeerTransport(t *testing.T) {
	pool := x509.NewCertPool()
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: pool,
			},
		},
	}
	var _ acme.PeerTransport = acme.NewHTTPDistributor(client)
}

func TestHTTPDistributor_BareHostPort(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	store, err := certstore.NewStore(dir, key)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	handler := acme.NewCertHandler(store)
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	dist := acme.NewHTTPDistributor(server.Client())

	bundle, err := acme.NewSelfSignedIssuer(24*time.Hour).Issue(context.Background(), "bare.com", nil)
	if err != nil {
		t.Fatalf("issue bare.com: %v", err)
	}

	// Extract bare host:port from server URL — this is what raftPeerLister returns.
	// peerURL() prepends https:// for bare addresses.
	bare := server.Listener.Addr().String()

	ctx := context.Background()

	if err := dist.PushCert(ctx, bare, "bare.com", bundle); err != nil {
		t.Fatalf("push with bare host:port failed: %v", err)
	}

	pulled, err := dist.PullCert(ctx, bare, "bare.com")
	if err != nil {
		t.Fatalf("pull with bare host:port failed: %v", err)
	}
	if !bytes.Equal(pulled.CertPEM, bundle.CertPEM) {
		t.Fatal("cert PEM mismatch")
	}
}

// generateTestCA creates a self-signed CA certificate and key for testing.
func generateTestCA(t *testing.T) (certPEM, keyPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, _ = x509.ParseCertificate(der)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, cert, key
}

// generateTestCert creates a certificate signed by the given CA for testing.
func generateTestCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate cert key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost", cn},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("parse x509 key pair: %v", err)
	}
	return tlsCert, certPEM
}

func TestHTTPDistributor_mTLS(t *testing.T) {
	caPEM, _, caCert, caKey := generateTestCA(t)

	serverCert, _ := generateTestCert(t, caCert, caKey, "server")
	clientCert, _ := generateTestCert(t, caCert, caKey, "client")

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	store, err := certstore.NewStore(dir, key)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	handler := acme.NewCertHandler(store)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	defer server.Close()

	clientTLS := &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      caPool,
		MinVersion:   tls.VersionTLS13,
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}
	dist := acme.NewHTTPDistributor(client)

	bundle, err := acme.NewSelfSignedIssuer(24*time.Hour).Issue(context.Background(), "mtls.example.com", nil)
	if err != nil {
		t.Fatalf("issue mtls.example.com: %v", err)
	}

	ctx := context.Background()

	if err := dist.PushCert(ctx, server.URL, "mtls.example.com", bundle); err != nil {
		t.Fatalf("mTLS push failed: %v", err)
	}

	pulled, err := dist.PullCert(ctx, server.URL, "mtls.example.com")
	if err != nil {
		t.Fatalf("mTLS pull failed: %v", err)
	}
	if !bytes.Equal(pulled.CertPEM, bundle.CertPEM) {
		t.Fatal("cert PEM mismatch after mTLS round-trip")
	}
}

func TestHTTPDistributor_mTLS_RejectsNoClientCert(t *testing.T) {
	caPEM, _, caCert, caKey := generateTestCA(t)

	serverCert, _ := generateTestCert(t, caCert, caKey, "server")

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	dir := t.TempDir()
	key := make([]byte, 32)
	store, _ := certstore.NewStore(dir, key)

	handler := acme.NewCertHandler(store)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	defer server.Close()

	noClientCertTLS := &tls.Config{
		RootCAs:    caPool,
		MinVersion: tls.VersionTLS13,
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: noClientCertTLS},
	}
	dist := acme.NewHTTPDistributor(client)

	bundle := &certstore.CertBundle{CertPEM: []byte("cert"), KeyPEM: []byte("key")}
	err := dist.PushCert(context.Background(), server.URL, "rejected.com", bundle)
	if err == nil {
		t.Fatal("expected mTLS rejection when no client cert provided")
	}
}

func TestCertHandler_RejectsInvalidAndMismatchedBundles(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	store, _ := certstore.NewStore(dir, key)
	handler := acme.NewCertHandler(store)
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	dist := acme.NewHTTPDistributor(server.Client())
	ctx := context.Background()

	// Garbage PEM rejected.
	if err := dist.PushCert(ctx, server.URL, "bad.example.com", &certstore.CertBundle{
		CertPEM: []byte("not-a-cert"),
		KeyPEM:  []byte("not-a-key"),
	}); err == nil {
		t.Fatal("expected invalid PEM push to fail")
	}

	// Mismatched domain SAN rejected.
	wrongDomainBundle, err := acme.NewSelfSignedIssuer(24*time.Hour).Issue(ctx, "other.example.com", nil)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if err := dist.PushCert(ctx, server.URL, "target.example.com", wrongDomainBundle); err == nil {
		t.Fatal("expected mismatched-domain cert push to fail")
	}
}
