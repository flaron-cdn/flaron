package originacme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/originpki"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

type testACMEUser struct {
	email string
	reg   *registration.Resource
	key   crypto.PrivateKey
}

func (u *testACMEUser) GetEmail() string                        { return u.email }
func (u *testACMEUser) GetRegistration() *registration.Resource { return u.reg }
func (u *testACMEUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

func TestOriginACME_EndToEndWithLego(t *testing.T) {
	const secret = "acme-test-cluster-secret-123456"
	store := config.NewStore()
	originCA, err := originpki.GenerateCA(originpki.KindOriginCA, "", "", secret)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	store.SetManagedCA(originCA)

	hmacRaw := make([]byte, 32)
	_, _ = rand.Read(hmacRaw)
	hmacB64 := base64.RawURLEncoding.EncodeToString(hmacRaw)
	encHMAC, err := originpki.EncryptSecret(secret, []byte(hmacB64))
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	store.SetOriginACMEEAB(&pb.OriginACMEEAB{
		Kid:              "feab_test1",
		OriginName:       "chat",
		EncryptedHmacKey: encHMAC,
		AllowedDomains:   []string{"chat.example.com", "*.app.example.com"},
		ExpiresAt:        time.Now().UTC().Add(time.Hour).Unix(),
	})

	acmeSrv := NewServer(store, secret, nil)
	ts := httptest.NewTLSServer(acmeSrv.Handler())
	defer ts.Close()

	acctKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	user := &testACMEUser{email: "ops@example.com", key: acctKey}
	cfg := lego.NewConfig(user)
	cfg.CADirURL = ts.URL + BasePath + "/directory"
	cfg.Certificate.KeyType = certcrypto.EC256
	cfg.HTTPClient = ts.Client()

	client, err := lego.NewClient(cfg)
	if err != nil {
		t.Fatalf("lego.NewClient: %v", err)
	}
	reg, err := client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
		TermsOfServiceAgreed: true,
		Kid:                  "feab_test1",
		HmacEncoded:          hmacB64,
	})
	if err != nil {
		t.Fatalf("RegisterWithExternalAccountBinding: %v", err)
	}
	user.reg = reg

	// 1. Authorized exact + wildcard domain succeeds.
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{"chat.example.com", "sub.app.example.com"},
		Bundle:  true,
	})
	if err != nil {
		t.Fatalf("Certificate.Obtain failed: %v", err)
	}
	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM([]byte(originCA.CertPem))
	block, _ := pem.Decode(res.Certificate)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse issued leaf: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:   "chat.example.com",
		Roots:     rootPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("verify issued cert failed: %v", err)
	}

	// 2. Unauthorized domain MUST be rejected.
	if _, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{"evil.example.org"},
		Bundle:  true,
	}); err == nil {
		t.Fatal("expected unauthorized domain to be rejected")
	}

	// 3. Revoking EAB blocks new orders.
	store.DeleteOriginACMEEAB("feab_test1")
	if _, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{"chat.example.com"},
		Bundle:  true,
	}); err == nil {
		t.Fatal("expected revoked EAB to block order")
	}

	// 4. Nonce replay MUST be rejected.
	n := acmeSrv.issueNonce()
	if !acmeSrv.consumeNonce(n) {
		t.Fatal("expected freshly issued nonce to be accepted")
	}
	if acmeSrv.consumeNonce(n) {
		t.Fatal("expected replayed nonce to be rejected")
	}
}
