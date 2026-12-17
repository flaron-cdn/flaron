package proxy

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
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func generateTestCAAndLeaf(t *testing.T, dnsName string) (caPEM string, leafCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Private Origin CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert = tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
	return caPEM, leafCert
}

func TestOriginCATrustStore_StrictReject_PermissiveCapture_AndTrustReload(t *testing.T) {
	caPEM, leafCert := generateTestCAAndLeaf(t, "origin.example.test")

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("private-ca-ok"))
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	origin.StartTLS()
	defer origin.Close()

	trust := NewOriginCATrustStore("edge-test-1")
	originHost := origin.Listener.Addr().String()

	// 1. Strict mode (insecureSkipVerify=false) rejects untrusted private CA and records mode="rejected".
	clientStrict := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: trust.TLSConfig(originHost, "origin.example.test", false),
		},
	}
	if resp, err := clientStrict.Get(origin.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected strict TLS dial to reject untrusted private CA")
	}
	rejected := trust.ListRejected()
	if len(rejected) != 1 || rejected[0].Mode != OriginCAModeRejected || !rejected[0].IsCA || rejected[0].HitCount != 1 {
		t.Fatalf("expected 1 rejected CA entry, got %+v", rejected)
	}

	// 2. Permissive mode (insecureSkipVerify=true) succeeds AND passively records mode="permissive_warning" on fresh store.
	trustPerm := NewOriginCATrustStore("edge-test-1")
	clientPerm := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: trustPerm.TLSConfig(originHost, "origin.example.test", true),
		},
	}
	respPerm, err := clientPerm.Get(origin.URL)
	if err != nil {
		t.Fatalf("expected permissive dial to succeed, got: %v", err)
	}
	_ = respPerm.Body.Close()
	permRejected := trustPerm.ListRejected()
	if len(permRejected) != 1 || permRejected[0].Mode != OriginCAModePermissiveWarning || !permRejected[0].IsCA {
		t.Fatalf("expected 1 permissive_warning CA entry, got %+v", permRejected)
	}

	// 3. Reloading the private CA into trust clears rejected entry AND allows strict TLS!
	reloaded := false
	trust.SetOnChange(func() { reloaded = true })
	trust.Reload([]*pb.TrustedOriginCA{{Id: "ca-1", Name: "Test Private CA", Pem: caPEM}})
	if !reloaded {
		t.Fatal("expected onChange callback fired on Reload")
	}
	if len(trust.ListRejected()) != 0 {
		t.Fatalf("expected newly trusted CA pruned from rejected cache, got %+v", trust.ListRejected())
	}

	clientStrictAfter := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: trust.TLSConfig(originHost, "origin.example.test", false),
		},
	}
	respOK, err := clientStrictAfter.Get(origin.URL)
	if err != nil {
		t.Fatalf("expected strict TLS dial to succeed after trusting private CA, got: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", respOK.StatusCode)
	}
}
