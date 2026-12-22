package originpki

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// Well-known ManagedCA IDs and kinds stored in Raft.
const (
	OriginCAID     = "origin_ca"
	MTLSClusterID  = "mtls_cluster"
	MTLSOriginPref = "mtls_origin:"

	KindOriginCA    = "origin_ca"
	KindMTLSCluster = "mtls_cluster"
	KindMTLSOrigin  = "mtls_origin"

	defaultCATTLYears = 10
	clientCertTTL     = 24 * time.Hour
	clientRenewBefore = 12 * time.Hour
)

// MTLSOriginCAID returns the canonical ManagedCA map key for a per-origin mTLS CA.
func MTLSOriginCAID(originName string) string {
	return MTLSOriginPref + strings.TrimSpace(originName)
}

// DeriveKey derives a 32-byte AES-256 key from the cluster secret.
func DeriveKey(secret string) [32]byte {
	return sha256.Sum256([]byte("flaron-origin-pki-v1:" + secret))
}

// EncryptSecret encrypts plaintext bytes with AES-256-GCM using DeriveKey(secret).
func EncryptSecret(secret string, plaintext []byte) ([]byte, error) {
	if secret == "" {
		return nil, errors.New("cluster secret is required for encryption")
	}
	key := DeriveKey(secret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// DecryptSecret decrypts ciphertext produced by EncryptSecret.
func DecryptSecret(secret string, ciphertext []byte) ([]byte, error) {
	if secret == "" {
		return nil, errors.New("cluster secret is required for decryption")
	}
	key := DeriveKey(secret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("ciphertext too short")
	}
	plaintext, err := gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt secret: %w", err)
	}
	return plaintext, nil
}

// GenerateCA creates a new ECDSA P-256 root CA with its private key encrypted at rest.
func GenerateCA(kind, originName, commonName, secret string) (*pb.ManagedCA, error) {
	var id string
	switch kind {
	case KindOriginCA:
		id = OriginCAID
		originName = ""
		if commonName == "" {
			commonName = "Flaron Origin Root CA"
		}
	case KindMTLSCluster:
		id = MTLSClusterID
		originName = ""
		if commonName == "" {
			commonName = "Flaron Edge Client mTLS CA"
		}
	case KindMTLSOrigin:
		originName = strings.TrimSpace(originName)
		if originName == "" {
			return nil, errors.New("origin_name is required for per-origin mtls ca")
		}
		id = MTLSOriginCAID(originName)
		if commonName == "" {
			commonName = "Flaron Origin mTLS CA (" + originName + ")"
		}
	default:
		return nil, fmt.Errorf("unknown managed ca kind: %q", kind)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notAfter := now.AddDate(defaultCATTLYears, 0, 0)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Flaron CDN"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create ca certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal ca key: %w", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	encKey, err := EncryptSecret(secret, keyPEM)
	if err != nil {
		return nil, err
	}
	return &pb.ManagedCA{
		Id:              id,
		Kind:            kind,
		OriginName:      originName,
		CertPem:         certPEM,
		EncryptedKeyPem: encKey,
		CreatedAt:       now.Unix(),
		RotatedAt:       now.Unix(),
		NotAfter:        notAfter.Unix(),
	}, nil
}

// RotateCA generates a replacement CA while keeping the previous cert_pem in retiring_cert_pem.
func RotateCA(prev *pb.ManagedCA, secret string) (*pb.ManagedCA, error) {
	if prev == nil {
		return nil, errors.New("previous ca is nil")
	}
	next, err := GenerateCA(prev.Kind, prev.OriginName, "", secret)
	if err != nil {
		return nil, err
	}
	next.RetiringCertPem = prev.CertPem
	if prev.CreatedAt > 0 {
		next.CreatedAt = prev.CreatedAt
	}
	return next, nil
}

// ParseCA decrypts and parses a ManagedCA into its x509 certificate and ECDSA private key.
func ParseCA(ca *pb.ManagedCA, secret string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if ca == nil {
		return nil, nil, errors.New("managed ca is nil")
	}
	certBlock, _ := pem.Decode([]byte(ca.CertPem))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, errors.New("invalid ca cert pem")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse ca cert: %w", err)
	}
	keyPEM, err := DecryptSecret(secret, ca.EncryptedKeyPem)
	if err != nil {
		return nil, nil, err
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, errors.New("invalid ca key pem")
	}
	priv, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse ca ec key: %w", err)
	}
	return cert, priv, nil
}

// IssuedOriginCert holds a freshly minted origin server leaf certificate and key.
type IssuedOriginCert struct {
	CertPEM           string   `json:"cert_pem"`
	KeyPEM            string   `json:"key_pem"`
	CAPEM             string   `json:"ca_pem"`
	ChainPEM          string   `json:"chain_pem"`
	Serial            string   `json:"serial"`
	SHA256Fingerprint string   `json:"sha256_fingerprint"`
	SANs              []string `json:"sans"`
	NotBefore         string   `json:"not_before"`
	NotAfter          string   `json:"not_after"`
}

// MintOriginServerCert signs a new ECDSA P-256 server leaf cert using the Flaron Origin CA.
func MintOriginServerCert(ca *pb.ManagedCA, secret string, sans []string, ttlDays int) (*IssuedOriginCert, error) {
	if ttlDays <= 0 {
		ttlDays = 365
	}
	if ttlDays > 3650 {
		return nil, errors.New("ttl_days must be between 1 and 3650")
	}
	dnsNames, ipAddrs, normSANs, err := parseSANs(sans)
	if err != nil {
		return nil, err
	}
	if len(dnsNames) == 0 && len(ipAddrs) == 0 {
		return nil, errors.New("at least one valid hostname or ip san is required")
	}
	caCert, caKey, err := ParseCA(ca, secret)
	if err != nil {
		return nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.AddDate(0, 0, ttlDays)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	cn := normSANs[0]
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Flaron Origin Certificate"},
		},
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: ipAddrs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("sign origin leaf cert: %w", err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	sum := sha256.Sum256(der)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}))
	return &IssuedOriginCert{
		CertPEM:           certPEM,
		KeyPEM:            keyPEM,
		CAPEM:             ca.CertPem,
		ChainPEM:          certPEM + ca.CertPem,
		Serial:            serial.Text(16),
		SHA256Fingerprint: hex.EncodeToString(sum[:]),
		SANs:              normSANs,
		NotBefore:         notBefore.Format(time.RFC3339),
		NotAfter:          notAfter.Format(time.RFC3339),
	}, nil
}

// SignCSR signs an RFC 8555 Certificate Signing Request using the Flaron Origin CA
// for the explicitly authorized DNS SANs and TTL.
func SignCSR(ca *pb.ManagedCA, secret string, csr *x509.CertificateRequest, allowedSANs []string, ttl time.Duration) (leafPEM string, chainPEM string, err error) {
	if csr == nil {
		return "", "", errors.New("csr is nil")
	}
	if err := csr.CheckSignature(); err != nil {
		return "", "", fmt.Errorf("invalid csr signature: %w", err)
	}
	if err := validateCSRPublicKey(csr.PublicKey); err != nil {
		return "", "", err
	}
	if ttl <= 0 {
		ttl = 90 * 24 * time.Hour
	}
	dnsNames, ipAddrs, normSANs, err := parseSANs(allowedSANs)
	if err != nil {
		return "", "", err
	}
	if len(dnsNames) == 0 && len(ipAddrs) == 0 {
		return "", "", errors.New("at least one san is required")
	}
	caCert, caKey, err := ParseCA(ca, secret)
	if err != nil {
		return "", "", err
	}
	serial, err := randomSerial()
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	notAfter := now.Add(ttl)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   normSANs[0],
			Organization: []string{"Flaron Origin Certificate"},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: ipAddrs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return "", "", fmt.Errorf("sign csr: %w", err)
	}
	leafPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return leafPEM, leafPEM + ca.CertPem, nil
}

func validateCSRPublicKey(pub any) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N == nil || k.N.BitLen() < 2048 {
			return errors.New("csr rsa public key must be at least 2048 bits")
		}
		return nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() && k.Curve != elliptic.P521() {
			return errors.New("unsupported csr ecdsa curve")
		}
		return nil
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return errors.New("invalid csr ed25519 public key")
		}
		return nil
	default:
		return errors.New("unsupported csr public key type")
	}
}

func parseSANs(raw []string) ([]string, []net.IP, []string, error) {
	seen := make(map[string]struct{}, len(raw))
	var dnsNames []string
	var ipAddrs []net.IP
	var norm []string
	for _, s := range raw {
		s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			ipAddrs = append(ipAddrs, ip)
			seen[s] = struct{}{}
			norm = append(norm, ip.String())
			continue
		}
		if err := validateDNSName(s); err != nil {
			return nil, nil, nil, fmt.Errorf("invalid san %q: %w", s, err)
		}
		dnsNames = append(dnsNames, s)
		seen[s] = struct{}{}
		norm = append(norm, s)
	}
	return dnsNames, ipAddrs, norm, nil
}

func validateDNSName(name string) error {
	if len(name) == 0 || len(name) > 253 {
		return errors.New("hostname length out of bounds")
	}
	check := name
	if strings.HasPrefix(check, "*.") {
		check = check[2:]
		if !strings.Contains(check, ".") {
			return errors.New("wildcard must cover at least a two-label domain")
		}
	}
	if strings.Contains(check, "*") {
		return errors.New("wildcard only allowed as leftmost label")
	}
	for _, label := range strings.Split(check, ".") {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("invalid label length")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return errors.New("invalid character in hostname")
			}
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return errors.New("label cannot start or end with hyphen")
		}
	}
	return nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

// ReencryptManagedCA migrates a ManagedCA's encrypted private key from oldSecret
// to newSecret without altering the CA certificate or key material. Returns
// (nil, false, nil) if the key is already decryptable with newSecret.
func ReencryptManagedCA(ca *pb.ManagedCA, oldSecret, newSecret string) (*pb.ManagedCA, bool, error) {
	if ca == nil || len(ca.EncryptedKeyPem) == 0 {
		return nil, false, nil
	}
	if _, _, err := ParseCA(ca, newSecret); err == nil {
		return nil, false, nil
	}
	if oldSecret == "" || oldSecret == newSecret {
		return nil, false, errors.New("cannot decrypt managed ca with new secret and no distinct old secret")
	}
	plainKeyPEM, err := DecryptSecret(oldSecret, ca.EncryptedKeyPem)
	if err != nil {
		return nil, false, err
	}
	reenc, err := EncryptSecret(newSecret, plainKeyPEM)
	if err != nil {
		return nil, false, err
	}
	cp := proto.Clone(ca).(*pb.ManagedCA)
	cp.EncryptedKeyPem = reenc
	return cp, true, nil
}

// ReencryptACMEEAB migrates an OriginACMEEAB's encrypted HMAC key from oldSecret
// to newSecret. Returns (nil, false, nil) if already decryptable with newSecret.
func ReencryptACMEEAB(eab *pb.OriginACMEEAB, oldSecret, newSecret string) (*pb.OriginACMEEAB, bool, error) {
	if eab == nil || len(eab.EncryptedHmacKey) == 0 {
		return nil, false, nil
	}
	if _, err := DecryptSecret(newSecret, eab.EncryptedHmacKey); err == nil {
		return nil, false, nil
	}
	if oldSecret == "" || oldSecret == newSecret {
		return nil, false, errors.New("cannot decrypt acme eab with new secret and no distinct old secret")
	}
	plainHMAC, err := DecryptSecret(oldSecret, eab.EncryptedHmacKey)
	if err != nil {
		return nil, false, err
	}
	reenc, err := EncryptSecret(newSecret, plainHMAC)
	if err != nil {
		return nil, false, err
	}
	cp := proto.Clone(eab).(*pb.OriginACMEEAB)
	cp.EncryptedHmacKey = reenc
	return cp, true, nil
}

// MTLSClientCertManager caches short-lived edge-to-origin mTLS client certs
// minted from Raft-replicated cluster or per-origin mTLS CAs.
type MTLSClientCertManager struct {
	nodeID string
	secret string
	logger *slog.Logger

	mu     sync.RWMutex
	cas    map[string]*parsedCA
	leaves map[string]*cachedLeaf
}

type parsedCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	fp   string
}

type cachedLeaf struct {
	cert     *tls.Certificate
	renewAt  time.Time
	parentFP string
}

// NewMTLSClientCertManager creates a new MTLSClientCertManager for the given edge node.
func NewMTLSClientCertManager(nodeID, secret string) *MTLSClientCertManager {
	return &MTLSClientCertManager{
		nodeID: nodeID,
		secret: secret,
		cas:    make(map[string]*parsedCA),
		leaves: make(map[string]*cachedLeaf),
	}
}

// SetLogger attaches a structured logger so decrypt errors and reloads are visible.
func (m *MTLSClientCertManager) SetLogger(l *slog.Logger) {
	m.mu.Lock()
	m.logger = l
	m.mu.Unlock()
}

// Reload updates cached mTLS CA keys from Raft ManagedCA records and clears
// stale leaf certs whenever a parent CA changes or is removed.
func (m *MTLSClientCertManager) Reload(cas []*pb.ManagedCA) {
	m.mu.RLock()
	logger := m.logger
	m.mu.RUnlock()

	next := make(map[string]*parsedCA)
	loadedIDs := make([]string, 0)
	for _, ca := range cas {
		if ca == nil || (ca.Kind != KindMTLSCluster && ca.Kind != KindMTLSOrigin) {
			continue
		}
		cert, key, err := ParseCA(ca, m.secret)
		if err != nil {
			if logger != nil {
				logger.Warn("failed to decrypt managed mTLS CA; check cluster secret alignment", "id", ca.Id, "origin", ca.OriginName, "error", err)
			}
			continue
		}
		sum := sha256.Sum256(cert.Raw)
		next[ca.Id] = &parsedCA{
			cert: cert,
			key:  key,
			fp:   hex.EncodeToString(sum[:]),
		}
		loadedIDs = append(loadedIDs, ca.Id)
	}
	sort.Strings(loadedIDs)

	m.mu.Lock()
	m.cas = next
	for id, leaf := range m.leaves {
		ca, ok := next[id]
		if !ok || ca.fp != leaf.parentFP {
			delete(m.leaves, id)
		}
	}
	m.mu.Unlock()

	if logger != nil {
		logger.Info("reloaded edge-to-origin mTLS CAs", "count", len(loadedIDs), "ids", loadedIDs)
	}
}

// GetClientCertificate returns a valid client certificate for the requested
// mTLS mode and origin name. Returns (nil, nil) if mode is off/unspecified or
// the corresponding CA is not yet initialized.
func (m *MTLSClientCertManager) GetClientCertificate(mode pb.OriginMTLSMode, originName string) (*tls.Certificate, error) {
	var id, cn string
	switch mode {
	case pb.OriginMTLSMode_ORIGIN_MTLS_CLUSTER:
		id = MTLSClusterID
		cn = "flaron-edge." + m.nodeID
	case pb.OriginMTLSMode_ORIGIN_MTLS_PER_ORIGIN:
		originName = strings.TrimSpace(originName)
		if originName == "" {
			return nil, errors.New("origin name required for per_origin mtls")
		}
		id = MTLSOriginCAID(originName)
		cn = "flaron-origin." + originName + "." + m.nodeID
	default:
		return nil, nil
	}

	now := time.Now().UTC()
	m.mu.RLock()
	ca, ok := m.cas[id]
	leaf := m.leaves[id]
	m.mu.RUnlock()
	if !ok {
		return nil, nil
	}
	if leaf != nil && leaf.parentFP == ca.fp && now.Before(leaf.renewAt) {
		return leaf.cert, nil
	}

	tlsCert, err := mintClientLeaf(ca.cert, ca.key, cn)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if cur, ok := m.cas[id]; ok && cur.fp == ca.fp {
		m.leaves[id] = &cachedLeaf{
			cert:     tlsCert,
			renewAt:  now.Add(clientCertTTL - clientRenewBefore),
			parentFP: ca.fp,
		}
	}
	m.mu.Unlock()
	return tlsCert, nil
}

func mintClientLeaf(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate client leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notAfter := now.Add(clientCertTTL)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Flaron Edge Client"},
		},
		NotBefore:   now.Add(-2 * time.Minute),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("sign client leaf cert: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse client leaf cert: %w", err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        parsed,
	}, nil
}
