package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/flaron-cdn/flaron/internal/certstore"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

// LegoIssuerConfig configures a LegoIssuer.
type LegoIssuerConfig struct {
	Email   string
	Staging bool

	// AccountKeyPath is the filesystem path where the ACME account ECDSA
	// private key (PEM) is persisted across restarts. If empty, falls back
	// to FLARON_ACME_ACCOUNT_KEY_PATH; if still empty, an ephemeral key is
	// generated in memory.
	AccountKeyPath string

	// AccountKey is an optional pre-loaded/shared ECDSA P-256 account key.
	// When set, LegoIssuer reuses it directly instead of reading/creating
	// AccountKeyPath, preventing key-creation races across issuers sharing the
	// same ACME account.
	AccountKey *ecdsa.PrivateKey

	// DirectoryOverride overrides the ACME directory URL (for testing).
	DirectoryOverride string
}

// DirectoryURL returns the ACME directory endpoint.
func (c LegoIssuerConfig) DirectoryURL() string {
	if c.DirectoryOverride != "" {
		return c.DirectoryOverride
	}
	if c.Staging {
		return lego.LEDirectoryStaging
	}
	return lego.LEDirectoryProduction
}

func (c LegoIssuerConfig) resolvedAccountKeyPath() string {
	if c.AccountKeyPath != "" {
		return c.AccountKeyPath
	}
	return os.Getenv("FLARON_ACME_ACCOUNT_KEY_PATH")
}

// legoUser implements registration.User for lego.
type legoUser struct {
	email        string
	key          crypto.PrivateKey
	registration *registration.Resource
}

func (u *legoUser) GetEmail() string                        { return u.email }
func (u *legoUser) GetRegistration() *registration.Resource { return u.registration }
func (u *legoUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// LegoIssuer issues certificates via ACME DNS-01 or HTTP-01 using the lego library.
// Client creation and ACME registration are deferred to the first Issue call
// so the app can start even if the ACME server is temporarily unreachable.
// Initialization is retried on failure — a transient ACME outage does not
// permanently disable certificate issuance.
type LegoIssuer struct {
	cfg          LegoIssuerConfig
	provider     *LegoDNSProvider
	httpProvider *LegoHTTP01Provider

	mu          sync.Mutex
	initialized bool
	client      *lego.Client
	accountKey  *ecdsa.PrivateKey
}

// NewLegoIssuer validates config and returns a DNS-01 LegoIssuer. No network calls
// happen until Issue is called — ACME client creation and account registration
// are deferred for production resilience.
func NewLegoIssuer(cfg LegoIssuerConfig, provider *LegoDNSProvider) (*LegoIssuer, error) {
	if provider == nil {
		return nil, errors.New("dns provider must not be nil")
	}
	if cfg.Email == "" {
		return nil, errors.New("email must not be empty")
	}

	return &LegoIssuer{cfg: cfg, provider: provider}, nil
}

// NewLegoHTTP01Issuer validates config and returns an HTTP-01 LegoIssuer.
// Network calls are deferred until the first Issue call.
func NewLegoHTTP01Issuer(cfg LegoIssuerConfig, provider *LegoHTTP01Provider) (*LegoIssuer, error) {
	if provider == nil {
		return nil, errors.New("http01 provider must not be nil")
	}
	if cfg.Email == "" {
		return nil, errors.New("email must not be empty")
	}

	return &LegoIssuer{cfg: cfg, httpProvider: provider}, nil
}

// LoadOrCreateAccountKey loads a PEM-encoded ECDSA private key from path, or
// generates a fresh P-256 key and persists it atomically (mode 0600) if the
// file does not exist. The boolean return indicates whether an existing key
// was loaded from disk.
func LoadOrCreateAccountKey(path string) (*ecdsa.PrivateKey, bool, error) {
	if path == "" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, false, fmt.Errorf("generate acme account key: %w", err)
		}
		return key, false, nil
	}

	data, err := os.ReadFile(path)
	if err == nil {
		key, parseErr := parseECPrivateKeyPEM(data)
		if parseErr != nil {
			return nil, false, fmt.Errorf("parse acme account key %s: %w", path, parseErr)
		}
		return key, true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("read acme account key %s: %w", path, err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, false, fmt.Errorf("generate acme account key: %w", err)
	}

	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, false, fmt.Errorf("marshal acme account key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("create acme key dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".acme-account-key-*")
	if err != nil {
		return nil, false, fmt.Errorf("create temp acme key file: %w", err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, false, fmt.Errorf("chmod temp acme key file: %w", err)
	}
	if _, err := tmp.Write(pemBytes); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, false, fmt.Errorf("write temp acme key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, false, fmt.Errorf("close temp acme key file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return nil, false, fmt.Errorf("persist acme account key %s: %w", path, err)
	}

	return key, false, nil
}

func parseECPrivateKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("key is not ECDSA")
	}
	return ecKey, nil
}

func (l *LegoIssuer) init() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.initialized {
		return nil
	}

	var (
		key    *ecdsa.PrivateKey
		reused bool
		err    error
	)
	if l.accountKey != nil {
		key = l.accountKey
		reused = true
	} else if l.cfg.AccountKey != nil {
		key = l.cfg.AccountKey
		l.accountKey = key
		reused = true
	} else {
		key, reused, err = LoadOrCreateAccountKey(l.cfg.resolvedAccountKeyPath())
		if err != nil {
			return err
		}
		l.accountKey = key
	}

	user := &legoUser{email: l.cfg.Email, key: key}

	config := lego.NewConfig(user)
	config.CADirURL = l.cfg.DirectoryURL()
	config.Certificate.KeyType = certcrypto.EC256

	client, err := lego.NewClient(config)
	if err != nil {
		return fmt.Errorf("create lego client: %w", err)
	}

	if l.httpProvider != nil {
		if err := client.Challenge.SetHTTP01Provider(l.httpProvider); err != nil {
			return fmt.Errorf("set http01 provider: %w", err)
		}
	} else {
		// We ARE the authoritative DNS server — skip NS propagation checks.
		if err := client.Challenge.SetDNS01Provider(l.provider,
			dns01.DisableAuthoritativeNssPropagationRequirement()); err != nil {
			return fmt.Errorf("set dns01 provider: %w", err)
		}
	}

	var reg *registration.Resource
	if reused {
		reg, err = client.Registration.ResolveAccountByKey()
		if err != nil {
			reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		}
	} else {
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	}
	if err != nil {
		return fmt.Errorf("register acme account: %w", err)
	}
	user.registration = reg

	l.client = client
	l.initialized = true
	return nil
}

// Issue obtains a certificate for the domain via ACME DNS-01.
func (l *LegoIssuer) Issue(ctx context.Context, domain string, sans []string) (*certstore.CertBundle, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("issue cert: %w", err)
	}

	if err := l.init(); err != nil {
		return nil, fmt.Errorf("init acme client: %w", err)
	}

	domains := make([]string, 0, 1+len(sans))
	domains = append(domains, domain)
	for _, san := range sans {
		if san != domain {
			domains = append(domains, san)
		}
	}

	req := certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	}

	certs, err := l.client.Certificate.Obtain(req)
	if err != nil {
		return nil, fmt.Errorf("obtain certificate for %s: %w", domain, err)
	}

	return &certstore.CertBundle{
		CertPEM: certs.Certificate,
		KeyPEM:  certs.PrivateKey,
	}, nil
}
