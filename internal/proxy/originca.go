package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	// MaxRejectedOriginCAs bounds the per-node in-memory LRU cache of observed
	// untrusted/rejected origin certificates so edge RAM stays strictly capped.
	MaxRejectedOriginCAs = 100

	OriginCAModeRejected          = "rejected"
	OriginCAModePermissiveWarning = "permissive_warning"
)

// RejectedOriginCA records an untrusted origin CA or self-signed certificate
// observed during an upstream TLS handshake.
type RejectedOriginCA struct {
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	IsCA              bool      `json:"is_ca"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	PEM               string    `json:"pem"`
	OriginHost        string    `json:"origin_host"`
	SNI               string    `json:"sni"`
	ErrorReason       string    `json:"error_reason"`
	Mode              string    `json:"mode"`
	FirstSeen         time.Time `json:"first_seen"`
	LastSeen          time.Time `json:"last_seen"`
	HitCount          int64     `json:"hit_count"`
	NodeID            string    `json:"node_id,omitempty"`
}

// MTLSClientCertProvider supplies edge-to-origin mTLS client certificates.
type MTLSClientCertProvider interface {
	GetClientCertificate(mode pb.OriginMTLSMode, originName string) (*tls.Certificate, error)
}

// OriginTLSOptions configures per-origin TLS verification and CA trust scoping.
type OriginTLSOptions struct {
	OriginName    string
	OriginHost    string
	ServerName    string
	VerifyMode    pb.OriginTLSVerifyMode
	CATrustPolicy pb.OriginCATrustPolicy
	TrustedCAIDs  []string
	MTLSMode      pb.OriginMTLSMode
}

// OriginCATrustStore manages the combined system + cluster-trusted private
// origin CA pool, Flaron Origin CA pool, per-origin pinned CA pools, edge->origin
// mTLS client certificate provider, and a bounded LRU of observed
// untrusted/rejected origin certs.
type OriginCATrustStore struct {
	nodeID string

	mu                sync.RWMutex
	systemPool        *x509.CertPool
	pool              *x509.CertPool
	flaronCAPool      *x509.CertPool
	flaronCertPEM     string
	flaronRetiringPEM string
	lastCAs           []*pb.TrustedOriginCA
	certsByID         map[string][]*x509.Certificate
	pinnedPools       map[string]*x509.CertPool
	trustedFPs        map[string]struct{}
	rejected          map[string]*RejectedOriginCA
	mtlsProvider      MTLSClientCertProvider
	onChanges         []func()
}

// NewOriginCATrustStore constructs an OriginCATrustStore initialized with the
// host's system root CAs.
func NewOriginCATrustStore(nodeID string) *OriginCATrustStore {
	sysPool, err := x509.SystemCertPool()
	if err != nil || sysPool == nil {
		sysPool = x509.NewCertPool()
	}
	pool := sysPool.Clone()
	return &OriginCATrustStore{
		nodeID:       nodeID,
		systemPool:   sysPool,
		pool:         pool,
		flaronCAPool: x509.NewCertPool(),
		certsByID:    make(map[string][]*x509.Certificate),
		pinnedPools:  make(map[string]*x509.CertPool),
		trustedFPs:   make(map[string]struct{}),
		rejected:     make(map[string]*RejectedOriginCA),
	}
}

// SetMTLSClientCertProvider attaches the manager that supplies edge->origin mTLS client certs.
func (s *OriginCATrustStore) SetMTLSClientCertProvider(p MTLSClientCertProvider) {
	s.mu.Lock()
	s.mtlsProvider = p
	cbs := make([]func(), len(s.onChanges))
	copy(cbs, s.onChanges)
	s.mu.Unlock()
	for _, cb := range cbs {
		if cb != nil {
			cb()
		}
	}
}

// SetFlaronOriginCA updates the Flaron-managed Origin CA (active + optional
// retiring cert PEM), adding it to both the dedicated flaron_ca_only pool and
// the default system_and_cluster pool.
func (s *OriginCATrustStore) SetFlaronOriginCA(certPEM, retiringCertPEM string) {
	s.mu.Lock()
	s.flaronCertPEM = strings.TrimSpace(certPEM)
	s.flaronRetiringPEM = strings.TrimSpace(retiringCertPEM)
	cbs := s.rebuildLocked()
	s.mu.Unlock()
	for _, cb := range cbs {
		if cb != nil {
			cb()
		}
	}
}

// SetOnChange registers a callback invoked whenever Reload updates the CA pool
// (replacing any previously registered callbacks).
func (s *OriginCATrustStore) SetOnChange(fn func()) {
	s.mu.Lock()
	if fn == nil {
		s.onChanges = nil
	} else {
		s.onChanges = []func(){fn}
	}
	s.mu.Unlock()
}

// AddOnChange appends a callback invoked whenever Reload updates the CA pool
// (e.g. to flush cached upstream HTTP transports in both proxy and Shield verifier).
func (s *OriginCATrustStore) AddOnChange(fn func()) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.onChanges = append(s.onChanges, fn)
	s.mu.Unlock()
}

// Reload rebuilds the active root CA pool from SystemCertPool + global Raft
// TrustedOriginCAs (strictly excluding origin-scoped CAs from the global pool)
// + Flaron Origin CA, rebuilds the per-ID certificate index for pinned origin
// pools, prunes any newly trusted fingerprints from the rejected cache, and
// triggers onChange callbacks.
func (s *OriginCATrustStore) Reload(cas []*pb.TrustedOriginCA) {
	s.mu.Lock()
	s.lastCAs = append([]*pb.TrustedOriginCA(nil), cas...)
	cbs := s.rebuildLocked()
	s.mu.Unlock()

	for _, cb := range cbs {
		if cb != nil {
			cb()
		}
	}
}

func (s *OriginCATrustStore) rebuildLocked() []func() {
	sysPool, err := x509.SystemCertPool()
	if err != nil || sysPool == nil {
		sysPool = x509.NewCertPool()
	}
	pool := sysPool.Clone()
	flaronPool := x509.NewCertPool()
	certsByID := make(map[string][]*x509.Certificate, len(s.lastCAs))
	fps := make(map[string]struct{}, len(s.lastCAs))

	addPEMToPool := func(raw string, target ...*x509.CertPool) {
		rest := []byte(raw)
		for len(rest) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			for _, p := range target {
				p.AddCert(cert)
			}
			fps[certSHA256Hex(cert)] = struct{}{}
		}
	}
	if s.flaronCertPEM != "" {
		addPEMToPool(s.flaronCertPEM, pool, flaronPool)
	}
	if s.flaronRetiringPEM != "" {
		addPEMToPool(s.flaronRetiringPEM, pool, flaronPool)
	}

	for _, ca := range s.lastCAs {
		if ca == nil || strings.TrimSpace(ca.Pem) == "" {
			continue
		}
		isScoped := strings.TrimSpace(ca.GetScopedOrigin()) != ""
		var parsed []*x509.Certificate
		rest := []byte(ca.Pem)
		for len(rest) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			// Security invariant: origin-scoped CAs are NEVER added to the
			// global cluster CA pool; they can only be trusted by pinning.
			if !isScoped {
				pool.AddCert(cert)
				fps[certSHA256Hex(cert)] = struct{}{}
			}
			parsed = append(parsed, cert)
		}
		if id := strings.TrimSpace(ca.Id); id != "" && len(parsed) > 0 {
			certsByID[id] = parsed
		}
		if !isScoped {
			if fp := strings.ToLower(strings.TrimSpace(ca.Sha256Fingerprint)); fp != "" {
				fps[fp] = struct{}{}
			}
		}
	}

	s.systemPool = sysPool
	s.pool = pool
	s.flaronCAPool = flaronPool
	s.certsByID = certsByID
	s.pinnedPools = make(map[string]*x509.CertPool)
	s.trustedFPs = fps
	for fp := range fps {
		delete(s.rejected, fp)
	}
	cbs := make([]func(), len(s.onChanges))
	copy(cbs, s.onChanges)
	return cbs
}

// RootCAs returns the current immutable *x509.CertPool snapshot (system + all cluster CAs).
func (s *OriginCATrustStore) RootCAs() *x509.CertPool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pool
}

// RootCAsForPolicy returns the *x509.CertPool matching the requested per-origin
// CA trust policy and optional pinned CA IDs.
func (s *OriginCATrustStore) RootCAsForPolicy(policy pb.OriginCATrustPolicy, trustedCAIDs []string) *x509.CertPool {
	switch policy {
	case pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_ONLY:
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.systemPool
	case pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_FLARON_CA_ONLY:
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.flaronCAPool != nil {
			return s.flaronCAPool
		}
		return x509.NewCertPool()
	case pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY:
		key, sortedIDs := canonicalCAIDsKey(trustedCAIDs)
		s.mu.RLock()
		if cached, ok := s.pinnedPools[key]; ok {
			s.mu.RUnlock()
			return cached
		}
		s.mu.RUnlock()

		s.mu.Lock()
		defer s.mu.Unlock()
		if cached, ok := s.pinnedPools[key]; ok {
			return cached
		}
		pinned := x509.NewCertPool()
		for _, id := range sortedIDs {
			for _, cert := range s.certsByID[id] {
				pinned.AddCert(cert)
			}
		}
		s.pinnedPools[key] = pinned
		return pinned
	default:
		return s.RootCAs()
	}
}

func canonicalCAIDsKey(ids []string) (string, []string) {
	if len(ids) == 0 {
		return "", nil
	}
	seen := make(map[string]struct{}, len(ids))
	clean := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	sort.Strings(clean)
	return strings.Join(clean, ","), clean
}

// ListRejected returns a snapshot of observed untrusted/rejected origin certs
// sorted by LastSeen descending, then fingerprint ascending.
func (s *OriginCATrustStore) ListRejected() []RejectedOriginCA {
	s.mu.RLock()
	out := make([]RejectedOriginCA, 0, len(s.rejected))
	for _, rec := range s.rejected {
		out = append(out, *rec)
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].SHA256Fingerprint < out[j].SHA256Fingerprint
	})
	return out
}

// ClearRejected removes a fingerprint from the local observed rejected cache.
func (s *OriginCATrustStore) ClearRejected(fingerprint string) {
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if fp == "" {
		return
	}
	s.mu.Lock()
	delete(s.rejected, fp)
	s.mu.Unlock()
}

// TLSConfig builds a *tls.Config for dialing an HTTPS origin. When
// insecureSkipVerify is false, full X.509 chain + hostname verification is
// enforced against SystemCertPool + Raft TrustedOriginCAs; failures are
// recorded with mode="rejected" and abort the handshake. When
// insecureSkipVerify is true, untrusted certificates are passively recorded
// with mode="permissive_warning" while allowing the handshake to succeed so
// operators can trust observed private CAs before enforcing strict TLS.
func (s *OriginCATrustStore) TLSConfig(originHost, serverName string, insecureSkipVerify bool) *tls.Config {
	mode := pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT
	if insecureSkipVerify {
		mode = pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN
	}
	return s.TLSConfigForOrigin(OriginTLSOptions{
		OriginHost:    originHost,
		ServerName:    serverName,
		VerifyMode:    mode,
		CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_AND_CLUSTER,
	})
}

// TLSConfigForOrigin builds a *tls.Config enforcing per-origin TLS verification
// mode (STRICT, PERMISSIVE_WARN, INSECURE), CA trust scope (SYSTEM_AND_CLUSTER,
// PINNED_ONLY, SYSTEM_ONLY, FLARON_CA_ONLY), and optional edge->origin mTLS.
func (s *OriginCATrustStore) TLSConfigForOrigin(opts OriginTLSOptions) *tls.Config {
	var getClientCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	if opts.MTLSMode == pb.OriginMTLSMode_ORIGIN_MTLS_CLUSTER || opts.MTLSMode == pb.OriginMTLSMode_ORIGIN_MTLS_PER_ORIGIN {
		s.mu.RLock()
		provider := s.mtlsProvider
		s.mu.RUnlock()
		if provider != nil {
			mode := opts.MTLSMode
			originName := opts.OriginName
			getClientCert = func(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				cc, err := provider.GetClientCertificate(mode, originName)
				if err != nil {
					return nil, err
				}
				if cc == nil {
					return &tls.Certificate{}, nil
				}
				return cc, nil
			}
		}
	}
	if opts.VerifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_INSECURE {
		return &tls.Config{
			ServerName:           opts.ServerName,
			MinVersion:           tls.VersionTLS12,
			InsecureSkipVerify:   true, //nolint:gosec // explicitly configured per-origin INSECURE mode
			GetClientCertificate: getClientCert,
		}
	}
	return &tls.Config{
		ServerName:           opts.ServerName,
		MinVersion:           tls.VersionTLS12,
		InsecureSkipVerify:   true, //nolint:gosec // strict X.509 verification is enforced in VerifyConnection
		VerifyConnection:     s.VerifyConnectionWithOptions(opts),
		GetClientCertificate: getClientCert,
	}
}

// VerifyConnection returns a tls.Config.VerifyConnection callback that verifies
// peer certificates against SystemCertPool + TrustedOriginCAs and captures
// untrusted issuers/certs into the bounded LRU cache.
func (s *OriginCATrustStore) VerifyConnection(originHost, sni string, insecureSkipVerify bool) func(tls.ConnectionState) error {
	mode := pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT
	if insecureSkipVerify {
		mode = pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN
	}
	return s.VerifyConnectionWithOptions(OriginTLSOptions{
		OriginHost:    originHost,
		ServerName:    sni,
		VerifyMode:    mode,
		CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_AND_CLUSTER,
	})
}

// VerifyConnectionWithOptions returns a tls.Config.VerifyConnection callback
// using the origin's configured CA trust policy, pinned CA IDs, and verify mode.
func (s *OriginCATrustStore) VerifyConnectionWithOptions(cfg OriginTLSOptions) func(tls.ConnectionState) error {
	permissive := cfg.VerifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			if permissive {
				return nil
			}
			return errors.New("proxy: origin presented no TLS certificates")
		}

		leaf := cs.PeerCertificates[0]
		intermediates := x509.NewCertPool()
		for _, ic := range cs.PeerCertificates[1:] {
			intermediates.AddCert(ic)
		}

		verifyName := strings.TrimSpace(cfg.ServerName)
		if verifyName == "" {
			verifyName = strings.TrimSpace(cs.ServerName)
		}
		if verifyName == "" && cfg.OriginHost != "" {
			if h, _, err := net.SplitHostPort(cfg.OriginHost); err == nil {
				verifyName = h
			} else {
				verifyName = cfg.OriginHost
			}
		}

		roots := s.RootCAsForPolicy(cfg.CATrustPolicy, cfg.TrustedCAIDs)
		opts := x509.VerifyOptions{
			DNSName:       verifyName,
			Intermediates: intermediates,
			Roots:         roots,
			CurrentTime:   time.Now(),
		}

		_, verifyErr := leaf.Verify(opts)
		if verifyErr == nil {
			return nil
		}

		// Capture the highest CA in the presented chain (or the topmost/self-signed
		// cert if no intermediate/root CA was sent) so the operator can trust it.
		candidate := selectUntrustedCandidate(cs.PeerCertificates)
		mode := OriginCAModeRejected
		if permissive {
			mode = OriginCAModePermissiveWarning
		}
		s.recordRejected(candidate, cfg.OriginHost, verifyName, verifyErr.Error(), mode)

		if permissive {
			return nil
		}
		return verifyErr
	}
}

func selectUntrustedCandidate(chain []*x509.Certificate) *x509.Certificate {
	// Prefer the highest-in-chain CA certificate (root or intermediate CA).
	for i := len(chain) - 1; i >= 0; i-- {
		if chain[i].IsCA {
			return chain[i]
		}
	}
	// Otherwise capture the topmost presented cert (typically self-signed leaf).
	return chain[len(chain)-1]
}

func (s *OriginCATrustStore) recordRejected(cert *x509.Certificate, originHost, sni, reason, mode string) {
	if cert == nil {
		return
	}
	fp := certSHA256Hex(cert)
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	// Even if fp is already a trusted CA in permissive warning mode (e.g., hostname
	// mismatch or expiry rather than untrusted CA), still record the rejection so
	// operators see why verification failed.

	if existing, ok := s.rejected[fp]; ok {
		existing.LastSeen = now
		existing.HitCount++
		if originHost != "" {
			existing.OriginHost = originHost
		}
		if sni != "" {
			existing.SNI = sni
		}
		if reason != "" {
			existing.ErrorReason = reason
		}
		if mode == OriginCAModeRejected || existing.Mode == "" {
			existing.Mode = mode
		}
		return
	}

	// Evict least-recently-seen entry when at capacity.
	if len(s.rejected) >= MaxRejectedOriginCAs {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range s.rejected {
			if oldestKey == "" || v.LastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.LastSeen
			}
		}
		if oldestKey != "" {
			delete(s.rejected, oldestKey)
		}
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	s.rejected[fp] = &RejectedOriginCA{
		SHA256Fingerprint: fp,
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		IsCA:              cert.IsCA,
		NotBefore:         cert.NotBefore.UTC(),
		NotAfter:          cert.NotAfter.UTC(),
		PEM:               string(pemBytes),
		OriginHost:        originHost,
		SNI:               sni,
		ErrorReason:       reason,
		Mode:              mode,
		FirstSeen:         now,
		LastSeen:          now,
		HitCount:          1,
		NodeID:            s.nodeID,
	}
}

func certSHA256Hex(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
