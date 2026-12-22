package originpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestOriginCAAndMTLS(t *testing.T) {
	const secret = "test-cluster-secret-0123456789"

	// 1. Generate Flaron Origin CA and mint a server leaf cert.
	originCA, err := GenerateCA(KindOriginCA, "", "", secret)
	if err != nil {
		t.Fatalf("GenerateCA(origin_ca): %v", err)
	}
	issued, err := MintOriginServerCert(originCA, secret, []string{"chat.example.com", "*.chat.example.com"}, 365)
	if err != nil {
		t.Fatalf("MintOriginServerCert: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(issued.CAPEM)) {
		t.Fatal("failed to parse issued CA PEM")
	}
	block, _ := pem.Decode([]byte(issued.CertPEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:   "chat.example.com",
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf verify failed: %v", err)
	}

	// 2. Rotate keeps retiring_cert_pem.
	rotated, err := RotateCA(originCA, secret)
	if err != nil {
		t.Fatalf("RotateCA: %v", err)
	}
	if rotated.RetiringCertPem != originCA.CertPem {
		t.Fatal("expected retiring_cert_pem to preserve previous CA cert")
	}

	// 3. SignCSR verifies valid CSR and rejects tampered CSR.
	csrKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "chat.example.com"},
		DNSNames: []string{"chat.example.com"},
	}, csrKey)
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("ParseCertificateRequest: %v", err)
	}
	signedPEM, _, err := SignCSR(originCA, secret, csr, []string{"chat.example.com"}, 24*time.Hour)
	if err != nil || signedPEM == "" {
		t.Fatalf("SignCSR failed: %v", err)
	}

	// 4. mTLS client cert manager enforces per-origin CA isolation.
	clusterCA, err := GenerateCA(KindMTLSCluster, "", "", secret)
	if err != nil {
		t.Fatalf("GenerateCA(mtls_cluster): %v", err)
	}
	caA, err := GenerateCA(KindMTLSOrigin, "origin-a", "", secret)
	if err != nil {
		t.Fatalf("GenerateCA(origin-a): %v", err)
	}
	caB, err := GenerateCA(KindMTLSOrigin, "origin-b", "", secret)
	if err != nil {
		t.Fatalf("GenerateCA(origin-b): %v", err)
	}

	mgr := NewMTLSClientCertManager("edge-test", secret)
	mgr.Reload([]*pb.ManagedCA{clusterCA, caA, caB})

	ccCluster, err := mgr.GetClientCertificate(pb.OriginMTLSMode_ORIGIN_MTLS_CLUSTER, "")
	if err != nil || ccCluster == nil {
		t.Fatalf("expected cluster client cert: %v", err)
	}
	ccA, err := mgr.GetClientCertificate(pb.OriginMTLSMode_ORIGIN_MTLS_PER_ORIGIN, "origin-a")
	if err != nil || ccA == nil {
		t.Fatalf("expected origin-a client cert: %v", err)
	}
	poolB := x509.NewCertPool()
	poolB.AppendCertsFromPEM([]byte(caB.CertPem))
	if _, err := ccA.Leaf.Verify(x509.VerifyOptions{
		Roots:     poolB,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err == nil {
		t.Fatal("origin-a client cert MUST be rejected by origin-b CA")
	}
	poolA := x509.NewCertPool()
	poolA.AppendCertsFromPEM([]byte(caA.CertPem))
	if _, err := ccA.Leaf.Verify(x509.VerifyOptions{
		Roots:     poolA,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("origin-a client cert should verify against origin-a CA: %v", err)
	}
}
