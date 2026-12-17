package acme

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const raftTimeout = 10 * time.Second

// ManagerConfig holds dependencies for the ACME manager.
type ManagerConfig struct {
	NodeID            string
	Raft              RaftProposer
	CertMeta          CertMetaReader
	RenewalLocks      RenewalLockReader
	CertStore         *certstore.Store
	Issuer            Issuer
	Fallback          Issuer
	Domains           DomainLister
	PeerTransport     PeerTransport
	PeerLister        PeerLister
	NamedPeers        NamedPeerLister
	Sovereignty       SovereigntyPolicyChecker
	Delegator         DelegatedIssuerClient
	Logger            *slog.Logger
	PullRetryInterval time.Duration // 0 uses default (30s)
}

// Manager coordinates certificate issuance, renewal, and distribution.
type Manager struct {
	nodeID            string
	raft              RaftProposer
	certMeta          CertMetaReader
	renewalLocks      RenewalLockReader
	certStore         *certstore.Store
	issuerMu          sync.RWMutex
	issuer            Issuer
	fallback          Issuer
	domains           DomainLister
	transport         PeerTransport
	peers             PeerLister
	namedPeers        NamedPeerLister
	sovereignty       SovereigntyPolicyChecker
	delegator         DelegatedIssuerClient
	logger            *slog.Logger
	trigger           chan struct{}
	pullRetryInterval time.Duration
}

func NewManager(cfg ManagerConfig) *Manager {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	retryInterval := cfg.PullRetryInterval
	if retryInterval == 0 {
		retryInterval = pullRetryInterval
	}
	delegator := cfg.Delegator
	if delegator == nil {
		if d, ok := cfg.PeerTransport.(DelegatedIssuerClient); ok {
			delegator = d
		}
	}
	namedPeers := cfg.NamedPeers
	if namedPeers == nil {
		if np, ok := cfg.PeerLister.(NamedPeerLister); ok {
			namedPeers = np
		}
	}
	return &Manager{
		nodeID:            cfg.NodeID,
		raft:              cfg.Raft,
		certMeta:          cfg.CertMeta,
		renewalLocks:      cfg.RenewalLocks,
		certStore:         cfg.CertStore,
		issuer:            cfg.Issuer,
		fallback:          cfg.Fallback,
		domains:           cfg.Domains,
		transport:         cfg.PeerTransport,
		peers:             cfg.PeerLister,
		namedPeers:        namedPeers,
		sovereignty:       cfg.Sovereignty,
		delegator:         delegator,
		logger:            logger,
		trigger:           make(chan struct{}, 1),
		pullRetryInterval: retryInterval,
	}
}

// NeedsRenewal returns true if a certificate expiring at the given time
// should be renewed (within the 30-day threshold).
func NeedsRenewal(expiry time.Time) bool {
	return time.Until(expiry) <= RenewalThreshold
}

// SetIssuer swaps the active ACME issuer atomically (e.g. when acme_staging
// toggles in GlobalSettings).
func (m *Manager) SetIssuer(iss Issuer) {
	if iss == nil {
		return
	}
	m.issuerMu.Lock()
	m.issuer = iss
	m.issuerMu.Unlock()
}

func (m *Manager) currentIssuer() Issuer {
	m.issuerMu.RLock()
	defer m.issuerMu.RUnlock()
	return m.issuer
}

// RenewDomain acquires a Raft lock, issues a cert, stores it,
// publishes metadata, distributes to peers, and releases the lock.
func (m *Manager) RenewDomain(ctx context.Context, domain string, sans []string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("renew %s: %w", domain, err)
	}

	if !m.raft.IsLeader() {
		return ErrNotLeader
	}

	if m.isLocked(domain) {
		return ErrLocked
	}

	if err := m.acquireLock(ctx, domain); err != nil {
		return fmt.Errorf("acquire lock for %s: %w", domain, err)
	}

	// Always release the lock, even on failure
	defer func() {
		if err := m.releaseLock(ctx, domain); err != nil {
			m.logger.Error("failed to release renewal lock", "domain", domain, "error", err)
		}
	}()

	return m.issueWithIssuer(ctx, domain, sans, m.currentIssuer())
}

func (m *Manager) issueWithIssuer(ctx context.Context, domain string, sans []string, iss Issuer) error {
	// If strict cert residency excludes this Raft leader, NEVER generate or store the
	// private key locally — delegate issuance to a compliant peer over mTLS :4648.
	if m.sovereignty != nil && m.sovereignty.StrictCertResidency(domain) &&
		!m.sovereignty.AllowsCertNode(domain, m.nodeID) {
		useFallback := m.fallback != nil && iss == m.fallback
		return m.delegateIssueToCompliantPeer(ctx, domain, sans, useFallback)
	}

	bundle, err := iss.Issue(ctx, domain, sans)
	if err != nil {
		return fmt.Errorf("issue cert for %s: %w", domain, err)
	}

	fingerprint, err := m.certStore.Put(domain, bundle)
	if err != nil {
		return fmt.Errorf("store cert for %s: %w", domain, err)
	}

	if err := m.publishCertMetadata(ctx, domain, sans, bundle, fingerprint); err != nil {
		return fmt.Errorf("publish metadata for %s: %w", domain, err)
	}

	m.distributeToPeers(ctx, domain, bundle)

	return nil
}

// issueDomain acquires a lock and issues a cert using the given issuer.
func (m *Manager) issueDomain(ctx context.Context, domain string, sans []string, iss Issuer) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("issue %s: %w", domain, err)
	}

	if err := m.acquireLock(ctx, domain); err != nil {
		return fmt.Errorf("acquire lock for %s: %w", domain, err)
	}

	defer func() {
		if err := m.releaseLock(ctx, domain); err != nil {
			m.logger.Error("failed to release lock", "domain", domain, "error", err)
		}
	}()

	return m.issueWithIssuer(ctx, domain, sans, iss)
}

// CheckAndRenew issues certs for uncertified domains and renews expiring
// ones. Only runs on the leader.
//
// Phase 1: iterate all configured domains from DomainLister. Any domain
// without cert metadata gets an immediate self-signed cert via the
// Fallback issuer so HTTPS works right away.
//
// Phase 2: scan existing cert metadata. Renew anything within 30 days of
// expiry using the primary Issuer (ACME when configured).
func (m *Manager) CheckAndRenew(ctx context.Context) {
	isLeader := m.raft.IsLeader()
	if !isLeader {
		m.logger.Debug("check skipped, not leader")
		return
	}

	// Phase 1: initial issuance for uncertified domains.
	if m.domains != nil && m.fallback != nil {
		allDomains := m.domains.ListConfiguredDomains()
		metas := m.certMeta.ListCertMeta()
		known := make(map[string]struct{}, len(metas))
		for _, meta := range metas {
			known[meta.Domain] = struct{}{}
		}

		uncertified := 0
		for _, domain := range allDomains {
			if _, exists := known[domain]; exists {
				continue
			}
			uncertified++
			if m.isLocked(domain) {
				m.logger.Debug("skipping locked uncertified domain", "domain", domain)
				continue
			}
			m.logger.Info("issuing initial cert", "domain", domain)
			if err := m.issueDomain(ctx, domain, nil, m.fallback); err != nil {
				m.logger.Error("initial cert issuance failed", "domain", domain, "error", err)
			}
		}
		m.logger.Info("cert check complete",
			"configured_domains", len(allDomains),
			"existing_certs", len(known),
			"newly_issued", uncertified,
		)
	}

	// Phase 2: renew expiring certs and auto-upgrade self-signed fallback certs
	// when a real primary issuer (e.g. ACME) is configured.
	canUpgrade := m.canUpgradeSelfSigned()
	metas := m.certMeta.ListCertMeta()
	for _, meta := range metas {
		if strings.HasPrefix(meta.Domain, "_lock:") {
			continue
		}

		if meta.NotAfter == nil {
			continue
		}

		expiring := NeedsRenewal(meta.NotAfter.AsTime())
		upgradeSelfSigned := canUpgrade && m.isSelfSignedCert(meta)
		if !expiring && !upgradeSelfSigned {
			continue
		}

		if m.isLocked(meta.Domain) {
			m.logger.Info("skipping locked domain", "domain", meta.Domain)
			continue
		}

		if upgradeSelfSigned && !expiring {
			m.logger.Info("upgrading self-signed certificate via primary issuer", "domain", meta.Domain)
		}
		if err := m.RenewDomain(ctx, meta.Domain, meta.Sans); err != nil {
			m.logger.Error("renewal failed", "domain", meta.Domain, "error", err)
		}
	}
}

func (m *Manager) canUpgradeSelfSigned() bool {
	iss := m.currentIssuer()
	if iss == nil {
		return false
	}
	if _, isSelfSigned := iss.(*SelfSignedIssuer); isSelfSigned {
		return false
	}
	return true
}

func (m *Manager) isSelfSignedCert(meta *pb.CertMetadata) bool {
	if meta == nil {
		return false
	}
	if meta.Issuer != "" {
		if strings.EqualFold(meta.Issuer, meta.Domain) ||
			strings.Contains(strings.ToLower(meta.Issuer), "self-signed") {
			return true
		}
	}
	if m.certStore != nil {
		if bundle, err := m.certStore.Get(meta.Domain); err == nil {
			if block, _ := pem.Decode(bundle.CertPEM); block != nil {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
					if len(cert.RawIssuer) > 0 && bytes.Equal(cert.RawIssuer, cert.RawSubject) {
						return true
					}
				}
			}
		}
	}
	return false
}

// TriggerCheck signals the manager to run CheckAndRenew immediately
// instead of waiting for the next tick. Non-blocking; extra signals are
// coalesced.
func (m *Manager) TriggerCheck() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}

// Start waits for this node to become leader, then runs CheckAndRenew
// immediately and on every CheckInterval tick thereafter.
func (m *Manager) Start(ctx context.Context) error {
	// Wait for leadership before first check. On a single-node cluster this
	// typically takes <1s after Raft bootstraps.
	if !m.raft.IsLeader() {
		m.logger.Info("waiting for raft leadership before cert management")
		poll := time.NewTicker(LeaderPollInterval)
		defer poll.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-poll.C:
				if m.raft.IsLeader() {
					m.logger.Info("acquired raft leadership, starting cert management")
					goto leaderReady
				}
			}
		}
	}
leaderReady:

	// Push all local certs to peers so new followers get PEM files.
	m.pushAllCertsToPeers(ctx)

	m.CheckAndRenew(ctx)

	ticker := time.NewTicker(CheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			m.CheckAndRenew(ctx)
		case <-m.trigger:
			m.CheckAndRenew(ctx)
		}
	}
}

// PullMissingCerts fetches certs from peers for any domain in
// Raft metadata that we don't have locally.
func (m *Manager) PullMissingCerts(ctx context.Context) error {
	metas := m.certMeta.ListCertMeta()
	peers := m.peers.PeerAddresses()
	if len(peers) == 0 {
		return nil
	}

	for _, meta := range metas {
		if strings.HasPrefix(meta.Domain, "_lock:") {
			continue
		}

		if m.sovereignty != nil && m.sovereignty.StrictCertResidency(meta.Domain) &&
			!m.sovereignty.AllowsCertNode(meta.Domain, m.nodeID) {
			continue
		}

		if _, err := m.certStore.Get(meta.Domain); err == nil {
			continue
		}

		domainPeers := m.peerAddressesForDomain(meta.Domain)
		if len(domainPeers) == 0 {
			continue
		}

		if err := m.pullFromPeer(ctx, meta, domainPeers); err != nil {
			m.logger.Error("failed to pull cert", "domain", meta.Domain, "error", err)
		}
	}

	return nil
}

// hasMissingCerts returns true if any domain in Raft metadata has no
// local cert file, or if metadata is empty but peers exist (Raft FSM
// hasn't caught up yet — keep retrying).
func (m *Manager) hasMissingCerts() bool {
	metas := m.certMeta.ListCertMeta()
	var certDomains int
	for _, meta := range metas {
		if strings.HasPrefix(meta.Domain, "_lock:") {
			continue
		}
		if m.sovereignty != nil && m.sovereignty.StrictCertResidency(meta.Domain) &&
			!m.sovereignty.AllowsCertNode(meta.Domain, m.nodeID) {
			continue
		}
		certDomains++
		if _, err := m.certStore.Get(meta.Domain); err != nil {
			return true
		}
	}
	if certDomains == 0 && len(m.peers.PeerAddresses()) > 0 {
		return true
	}
	return false
}

const (
	pullRetryInterval = 30 * time.Second
	pullMaxRetries    = 10
)

// PullMissingCertsRetry retries PullMissingCerts until all metadata certs
// are local, peers become available, or the retry limit is reached. Designed
// to run as a background goroutine on every node.
func (m *Manager) PullMissingCertsRetry(ctx context.Context) {
	for attempt := range pullMaxRetries {
		if ctx.Err() != nil {
			return
		}

		if !m.hasMissingCerts() {
			if attempt > 0 {
				m.logger.Info("all certs now local, stopping pull retry")
			}
			return
		}

		peers := m.peers.PeerAddresses()
		if len(peers) > 0 {
			if err := m.PullMissingCerts(ctx); err != nil {
				m.logger.Warn("pull missing certs failed", "attempt", attempt+1, "error", err)
			}
			if !m.hasMissingCerts() {
				m.logger.Info("all certs pulled successfully", "attempt", attempt+1)
				return
			}
		} else if attempt == 0 {
			m.logger.Debug("no peers available yet, will retry pull")
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(m.pullRetryInterval):
		}
	}

	m.logger.Warn("pull missing certs: max retries reached, some certs may be missing",
		"max_retries", pullMaxRetries)
}

// pushAllCertsToPeers pushes every locally stored cert to all peers.
// Called when this node becomes leader so that followers (especially
// newly joined ones) receive PEM files they may be missing.
func (m *Manager) pushAllCertsToPeers(ctx context.Context) {
	if m.transport == nil {
		return
	}
	peers := m.peers.PeerAddresses()
	if len(peers) == 0 {
		return
	}

	domains := m.certStore.ListDomains()
	if len(domains) == 0 {
		return
	}

	m.logger.Info("pushing local certs to peers", "domains", len(domains), "peers", len(peers))

	var pushErrors int
	for _, domain := range domains {
		if m.sovereignty != nil && m.sovereignty.StrictCertResidency(domain) &&
			!m.sovereignty.AllowsCertNode(domain, m.nodeID) {
			continue
		}
		bundle, err := m.certStore.Get(domain)
		if err != nil {
			continue
		}
		targetPeers := m.peerAddressesForDomain(domain)
		for _, peer := range targetPeers {
			if err := m.transport.PushCert(ctx, peer, domain, bundle); err != nil {
				m.logger.Warn("failed to push cert to peer", "domain", domain, "peer", peer, "error", err)
				pushErrors++
			}
		}
	}

	if pushErrors > 0 {
		m.logger.Warn("cert push completed with errors", "errors", pushErrors)
	}
}

func (m *Manager) isLocked(domain string) bool {
	lock, ok := m.renewalLocks.GetRenewalLock(domain)
	if !ok {
		return false
	}
	if lock.ExpiresAt != nil && lock.ExpiresAt.AsTime().Before(time.Now()) {
		return false
	}
	return true
}

func (m *Manager) acquireLock(ctx context.Context, domain string) error {
	now := time.Now()
	lock := &pb.CertRenewalLock{
		Domain:       domain,
		LockedByNode: m.nodeID,
		LockedAt:     timestamppb.New(now),
		ExpiresAt:    timestamppb.New(now.Add(LockTTL)),
	}
	payload, err := proto.Marshal(lock)
	if err != nil {
		return fmt.Errorf("marshal lock: %w", err)
	}

	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_CERT_RENEWAL_LOCK,
		Payload: payload,
	}

	if err := m.raft.Apply(entry, raftTimeout); err != nil {
		return fmt.Errorf("apply lock: %w", err)
	}
	return nil
}

func (m *Manager) releaseLock(ctx context.Context, domain string) error {
	lock := &pb.CertRenewalLock{
		Domain:       domain,
		LockedByNode: m.nodeID,
	}
	payload, err := proto.Marshal(lock)
	if err != nil {
		return fmt.Errorf("marshal release: %w", err)
	}

	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_CERT_RENEWAL_RELEASE,
		Payload: payload,
	}

	if err := m.raft.Apply(entry, raftTimeout); err != nil {
		return fmt.Errorf("apply release: %w", err)
	}
	return nil
}

func (m *Manager) publishCertMetadata(ctx context.Context, domain string, sans []string, bundle *certstore.CertBundle, fingerprint []byte) error {
	meta := BuildCertMetadata(domain, sans, bundle, fingerprint)
	return m.publishCertMetadataProto(meta)
}

func (m *Manager) distributeToPeers(ctx context.Context, domain string, bundle *certstore.CertBundle) {
	peers := m.peerAddressesForDomain(domain)
	for _, peer := range peers {
		if err := m.transport.PushCert(ctx, peer, domain, bundle); err != nil {
			m.logger.Error("failed to push cert to peer", "peer", peer, "domain", domain, "error", err)
		}
	}
}

func (m *Manager) pullFromPeer(ctx context.Context, meta *pb.CertMetadata, peers []string) error {
	for _, peer := range peers {
		bundle, err := m.transport.PullCert(ctx, peer, meta.Domain)
		if err != nil {
			m.logger.Warn("pull from peer failed, trying next", "peer", peer, "domain", meta.Domain, "error", err)
			continue
		}

		// Verify fingerprint against Raft metadata
		actual := bundle.Fingerprint()
		if len(meta.Sha256Fingerprint) > 0 {
			if err := verifyFingerprint(actual, meta.Sha256Fingerprint); err != nil {
				m.logger.Error("fingerprint mismatch from peer", "peer", peer, "domain", meta.Domain)
				continue
			}
		}

		if _, err := m.certStore.Put(meta.Domain, bundle); err != nil {
			return fmt.Errorf("store pulled cert: %w", err)
		}

		m.logger.Info("pulled cert from peer", "peer", peer, "domain", meta.Domain)
		return nil
	}

	return fmt.Errorf("pull cert %s: %w", meta.Domain, ErrNoPeers)
}

func verifyFingerprint(actual, expected []byte) error {
	if len(actual) != len(expected) {
		return ErrFingerprintMismatch
	}
	var diff byte
	for i := range actual {
		diff |= actual[i] ^ expected[i]
	}
	if diff != 0 {
		return ErrFingerprintMismatch
	}
	return nil
}
