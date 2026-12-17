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

// OriginCATrustStore manages the combined system + cluster-trusted private
// origin CA pool and a bounded LRU of observed untrusted/rejected origin certs.
type OriginCATrustStore struct {
	nodeID string

	mu         sync.RWMutex
	pool       *x509.CertPool
	trustedFPs map[string]struct{}
	rejected   map[string]*RejectedOriginCA
	onChanges  []func()
}

// NewOriginCATrustStore constructs an OriginCATrustStore initialized with the
// host's system root CAs.
func NewOriginCATrustStore(nodeID string) *OriginCATrustStore {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	return &OriginCATrustStore{
		nodeID:     nodeID,
		pool:       pool,
		trustedFPs: make(map[string]struct{}),
		rejected:   make(map[string]*RejectedOriginCA),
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

// Reload rebuilds the active root CA pool from SystemCertPool + Raft TrustedOriginCAs,
// prunes any newly trusted fingerprints from the rejected cache, and triggers onChange.
func (s *OriginCATrustStore) Reload(cas []*pb.TrustedOriginCA) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	fps := make(map[string]struct{}, len(cas))
	for _, ca := range cas {
		if ca == nil || strings.TrimSpace(ca.Pem) == "" {
			continue
		}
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
			pool.AddCert(cert)
			fp := certSHA256Hex(cert)
			fps[fp] = struct{}{}
		}
		if fp := strings.ToLower(strings.TrimSpace(ca.Sha256Fingerprint)); fp != "" {
			fps[fp] = struct{}{}
		}
	}

	s.mu.Lock()
	s.pool = pool
	s.trustedFPs = fps
	for fp := range fps {
		delete(s.rejected, fp)
	}
	cbs := make([]func(), len(s.onChanges))
	copy(cbs, s.onChanges)
	s.mu.Unlock()

	for _, cb := range cbs {
		if cb != nil {
			cb()
		}
	}
}

// RootCAs returns the current immutable *x509.CertPool snapshot.
func (s *OriginCATrustStore) RootCAs() *x509.CertPool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pool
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
	return &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // strict X.509 verification is enforced in VerifyConnection when !insecureSkipVerify
		VerifyConnection:   s.VerifyConnection(originHost, serverName, insecureSkipVerify),
	}
}

// VerifyConnection returns a tls.Config.VerifyConnection callback that verifies
// peer certificates against SystemCertPool + TrustedOriginCAs and captures
// untrusted issuers/certs into the bounded LRU cache.
func (s *OriginCATrustStore) VerifyConnection(originHost, sni string, insecureSkipVerify bool) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			if insecureSkipVerify {
				return nil
			}
			return errors.New("proxy: origin presented no TLS certificates")
		}

		leaf := cs.PeerCertificates[0]
		intermediates := x509.NewCertPool()
		for _, ic := range cs.PeerCertificates[1:] {
			intermediates.AddCert(ic)
		}

		verifyName := strings.TrimSpace(sni)
		if verifyName == "" {
			verifyName = strings.TrimSpace(cs.ServerName)
		}
		if verifyName == "" && originHost != "" {
			if h, _, err := net.SplitHostPort(originHost); err == nil {
				verifyName = h
			} else {
				verifyName = originHost
			}
		}

		roots := s.RootCAs()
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
		if insecureSkipVerify {
			mode = OriginCAModePermissiveWarning
		}
		s.recordRejected(candidate, originHost, verifyName, verifyErr.Error(), mode)

		if insecureSkipVerify {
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

	if _, trusted := s.trustedFPs[fp]; trusted && mode == OriginCAModePermissiveWarning {
		// Already trusted as a CA; error is likely hostname mismatch or expiry rather than untrusted CA.
		// Still record so operator sees why verification failed, unless we want to keep it visible.
	}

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
