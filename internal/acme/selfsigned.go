package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"

	"github.com/flaron-cdn/flaron/internal/certstore"
)

// SelfSignedIssuer generates self-signed certificates.
// Used as a fallback when ACME is unavailable.
type SelfSignedIssuer struct {
	validity time.Duration
}

func NewSelfSignedIssuer(validity time.Duration) *SelfSignedIssuer {
	return &SelfSignedIssuer{validity: validity}
}

func (s *SelfSignedIssuer) Issue(ctx context.Context, domain string, sans []string) (*certstore.CertBundle, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("issue self-signed cert: %w", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	allSANs := make([]string, 0, 1+len(sans))
	allSANs = append(allSANs, domain)
	for _, san := range sans {
		if san != domain {
			allSANs = append(allSANs, san)
		}
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              allSANs,
		NotBefore:             now,
		NotAfter:              now.Add(s.validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return &certstore.CertBundle{CertPEM: certPEM, KeyPEM: keyPEM}, nil
}
