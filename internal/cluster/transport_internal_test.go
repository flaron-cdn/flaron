package cluster

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type internalTestPKI struct {
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
	caPEM  []byte
	caFile string
}

func newInternalTestPKI(t *testing.T) *internalTestPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}

	cert, _ := x509.ParseCertificate(der)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caFile := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(caFile, pemData, 0o600)

	return &internalTestPKI{caKey: caKey, caCert: cert, caPEM: pemData, caFile: caFile}
}

func (p *internalTestPKI) issue(t *testing.T, cn string) (certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost", cn},
	}

	der, _ := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certFile = filepath.Join(dir, cn+".pem")
	keyFile = filepath.Join(dir, cn+"-key.pem")
	_ = os.WriteFile(certFile, certPEM, 0o600)
	_ = os.WriteFile(keyFile, keyPEM, 0o600)
	return
}

func TestLoadTLSConfig_RejectsUntrustedClient(t *testing.T) {
	pki := newInternalTestPKI(t)
	serverCert, serverKey := pki.issue(t, "server")

	cfg, err := LoadTLSConfig(TLSConfig{
		CertFile: serverCert,
		KeyFile:  serverKey,
		CAFile:   pki.caFile,
	})
	if err != nil {
		t.Fatalf("LoadTLSConfig: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()

	// Client with no cert — should be rejected
	noCertClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	_, err = noCertClient.Get(srv.URL)
	if err == nil {
		t.Fatal("expected request without client cert to fail")
	}

	// Client with cert from different CA — should be rejected
	rogueCA := newInternalTestPKI(t)
	rogueCert, rogueKey := rogueCA.issue(t, "rogue")
	roguePair, _ := tls.LoadX509KeyPair(rogueCert, rogueKey)
	rogueClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates:       []tls.Certificate{roguePair},
				InsecureSkipVerify: true,
			},
		},
	}
	_, err = rogueClient.Get(srv.URL)
	if err == nil {
		t.Fatal("expected request with untrusted client cert to fail")
	}
}

func TestLoadTLSConfig_AcceptsTrustedClient(t *testing.T) {
	pki := newInternalTestPKI(t)
	serverCert, serverKey := pki.issue(t, "server")
	clientCert, clientKey := pki.issue(t, "client")

	serverCfg, err := LoadTLSConfig(TLSConfig{
		CertFile: serverCert,
		KeyFile:  serverKey,
		CAFile:   pki.caFile,
	})
	if err != nil {
		t.Fatalf("LoadTLSConfig server: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = serverCfg
	srv.StartTLS()
	defer srv.Close()

	clientCfg, err := LoadTLSConfig(TLSConfig{
		CertFile: clientCert,
		KeyFile:  clientKey,
		CAFile:   pki.caFile,
	})
	if err != nil {
		t.Fatalf("LoadTLSConfig client: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: clientCfg},
	}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request with trusted cert failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}
