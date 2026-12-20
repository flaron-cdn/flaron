package cluster_test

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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/cluster"
)

type testPKI struct {
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
	caPEM  []byte
	caFile string
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-cluster-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}

	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}

	return &testPKI{
		caKey:  caKey,
		caCert: caCert,
		caPEM:  caPEM,
		caFile: caFile,
	}
}

func (pki *testPKI) issueNodeCert(t *testing.T, cn string) (certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()

	nodeKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate node key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost", cn},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, pki.caCert, &nodeKey.PublicKey, pki.caKey)
	if err != nil {
		t.Fatalf("create node cert: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(nodeKey)
	if err != nil {
		t.Fatalf("marshal node key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certFile = filepath.Join(dir, cn+".pem")
	keyFile = filepath.Join(dir, cn+"-key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certFile, keyFile
}

func TestTLSTransport_RejectsPlainTCP(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	pki := newTestPKI(t)
	certFile, keyFile := pki.issueNodeCert(t, "node-tls-0")

	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:    "node-tls-0",
		BindAddr:  "127.0.0.1:0",
		DataDir:   t.TempDir(),
		Bootstrap: true,
		TLS: &cluster.TLSConfig{
			CertFile: certFile,
			KeyFile:  keyFile,
			CAFile:   pki.caFile,
		},
	})
	if err != nil {
		t.Fatalf("start TLS node: %v", err)
	}
	defer func() { _ = node.Shutdown() }()

	addr := string(node.LocalAddr())

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	buf := make([]byte, 256)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := conn.Read(buf)

	if n > 0 && buf[0] != 0x15 {
		t.Fatalf("expected TLS alert or no data from plain TCP, got %d bytes: %x", n, buf[:n])
	}
}

func TestTLSTransport_RejectsUntrustedCert(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	pki := newTestPKI(t)
	certFile, keyFile := pki.issueNodeCert(t, "node-tls-1")

	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:    "node-tls-1",
		BindAddr:  "127.0.0.1:0",
		DataDir:   t.TempDir(),
		Bootstrap: true,
		TLS: &cluster.TLSConfig{
			CertFile: certFile,
			KeyFile:  keyFile,
			CAFile:   pki.caFile,
		},
	})
	if err != nil {
		t.Fatalf("start TLS node: %v", err)
	}
	defer func() { _ = node.Shutdown() }()

	rogueCA := newTestPKI(t)
	rogueCert, rogueKey := rogueCA.issueNodeCert(t, "rogue")

	rogueTLS, err := tls.LoadX509KeyPair(rogueCert, rogueKey)
	if err != nil {
		t.Fatalf("load rogue cert: %v", err)
	}

	addr := string(node.LocalAddr())
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, dialErr := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		Certificates:       []tls.Certificate{rogueTLS},
		InsecureSkipVerify: true,
	})

	if dialErr != nil {
		return // handshake rejected at dial — pass
	}
	defer func() { _ = conn.Close() }()

	// TLS 1.3 defers client cert verification. The server rejects after
	// the handshake completes from the client's view. Writing data and
	// reading the response surfaces the server's alert.
	_, _ = conn.Write([]byte("test"))
	buf := make([]byte, 256)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, readErr := conn.Read(buf)
	if readErr == nil {
		t.Fatal("expected connection to be rejected for untrusted cert, but read succeeded")
	}
}

func TestTLSTransport_MutualTLSConnects(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	pki := newTestPKI(t)
	cert0, key0 := pki.issueNodeCert(t, "node-mtls-0")
	cert1, key1 := pki.issueNodeCert(t, "node-mtls-1")

	node0, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:    "node-mtls-0",
		BindAddr:  "127.0.0.1:0",
		DataDir:   t.TempDir(),
		Bootstrap: true,
		TLS: &cluster.TLSConfig{
			CertFile: cert0,
			KeyFile:  key0,
			CAFile:   pki.caFile,
		},
	})
	if err != nil {
		t.Fatalf("start node-0: %v", err)
	}
	defer func() { _ = node0.Shutdown() }()

	waitForLeader(t, node0, 10*time.Second)

	node1, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:   "node-mtls-1",
		BindAddr: "127.0.0.1:0",
		DataDir:  t.TempDir(),
		TLS: &cluster.TLSConfig{
			CertFile: cert1,
			KeyFile:  key1,
			CAFile:   pki.caFile,
		},
	})
	if err != nil {
		t.Fatalf("start node-1: %v", err)
	}
	defer func() { _ = node1.Shutdown() }()

	err = node0.AddVoter("node-mtls-1", node1.LocalAddr())
	if err != nil {
		t.Fatalf("add voter: %v", err)
	}

	time.Sleep(2 * time.Second)

	if node0.VoterCount() != 2 {
		t.Fatalf("expected 2 voters, got %d", node0.VoterCount())
	}
}
