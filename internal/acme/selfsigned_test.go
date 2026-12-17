package acme_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/acme"
)

func TestSelfSignedIssuer_Issue(t *testing.T) {
	issuer := acme.NewSelfSignedIssuer(90 * 24 * time.Hour)

	bundle, err := issuer.Issue(context.Background(), "example.com", []string{"www.example.com"})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	if len(bundle.CertPEM) == 0 {
		t.Fatal("empty cert PEM")
	}
	if len(bundle.KeyPEM) == 0 {
		t.Fatal("empty key PEM")
	}

	block, _ := pem.Decode(bundle.CertPEM)
	if block == nil {
		t.Fatal("failed to decode cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	if cert.Subject.CommonName != "example.com" {
		t.Fatalf("expected CN=example.com, got %s", cert.Subject.CommonName)
	}

	if len(cert.DNSNames) != 2 {
		t.Fatalf("expected 2 SANs, got %d", len(cert.DNSNames))
	}
	if cert.DNSNames[0] != "example.com" {
		t.Fatalf("expected first SAN=example.com, got %s", cert.DNSNames[0])
	}
	if cert.DNSNames[1] != "www.example.com" {
		t.Fatalf("expected second SAN=www.example.com, got %s", cert.DNSNames[1])
	}

	if cert.NotAfter.Before(time.Now().Add(89 * 24 * time.Hour)) {
		t.Fatal("cert expires too soon")
	}

	if cert.IsCA {
		t.Fatal("self-signed fallback leaf cert must have IsCA=false")
	}
}

func TestSelfSignedIssuer_Issue_NoSANs(t *testing.T) {
	issuer := acme.NewSelfSignedIssuer(30 * 24 * time.Hour)

	bundle, err := issuer.Issue(context.Background(), "bare.com", nil)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	block, _ := pem.Decode(bundle.CertPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "bare.com" {
		t.Fatalf("expected SAN=[bare.com], got %v", cert.DNSNames)
	}
}

func TestSelfSignedIssuer_Issue_TLSParseable(t *testing.T) {
	issuer := acme.NewSelfSignedIssuer(90 * 24 * time.Hour)

	bundle, err := issuer.Issue(context.Background(), "tls-test.com", nil)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	tlsCert, err := bundle.TLSCertificate()
	if err != nil {
		t.Fatalf("tls parse: %v", err)
	}
	if len(tlsCert.Certificate) == 0 {
		t.Fatal("no certs in chain")
	}
}

func TestSelfSignedIssuer_Issue_CancelledContext(t *testing.T) {
	issuer := acme.NewSelfSignedIssuer(90 * 24 * time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := issuer.Issue(ctx, "cancelled.com", nil)
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestSelfSignedIssuer_ImplementsIssuer(t *testing.T) {
	var _ acme.Issuer = acme.NewSelfSignedIssuer(time.Hour)
}
