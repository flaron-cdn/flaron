package acme_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// --- Mocks ---

type mockRaftProposer struct {
	mu      sync.Mutex
	entries []*pb.RaftLogEntry
	leader  bool
	err     error
}

func (m *mockRaftProposer) Apply(entry *pb.RaftLogEntry, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.entries = append(m.entries, entry)
	return nil
}

func (m *mockRaftProposer) IsLeader() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.leader
}

func (m *mockRaftProposer) setLeader(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.leader = v
}

func (m *mockRaftProposer) appliedEntries() []*pb.RaftLogEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]*pb.RaftLogEntry, len(m.entries))
	copy(cp, m.entries)
	return cp
}

func (m *mockRaftProposer) entriesOfType(t pb.EntryType) []*pb.RaftLogEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	var result []*pb.RaftLogEntry
	for _, e := range m.entries {
		if e.Type == t {
			result = append(result, e)
		}
	}
	return result
}

type mockCertMetaReader struct {
	mu    sync.RWMutex
	metas map[string]*pb.CertMetadata
}

func newMockCertMetaReader() *mockCertMetaReader {
	return &mockCertMetaReader{metas: make(map[string]*pb.CertMetadata)}
}

func (m *mockCertMetaReader) GetCertMeta(domain string) (*pb.CertMetadata, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.metas[domain]
	return c, ok
}

func (m *mockCertMetaReader) ListCertMeta() []*pb.CertMetadata {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]*pb.CertMetadata, 0, len(m.metas))
	for _, c := range m.metas {
		result = append(result, c)
	}
	return result
}

func (m *mockCertMetaReader) set(domain string, meta *pb.CertMetadata) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.metas[domain] = meta
}

type mockRenewalLockReader struct {
	mu    sync.RWMutex
	locks map[string]*pb.CertRenewalLock
}

func newMockRenewalLockReader() *mockRenewalLockReader {
	return &mockRenewalLockReader{locks: make(map[string]*pb.CertRenewalLock)}
}

func (m *mockRenewalLockReader) GetRenewalLock(domain string) (*pb.CertRenewalLock, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	l, ok := m.locks[domain]
	return l, ok
}

func (m *mockRenewalLockReader) set(domain string, lock *pb.CertRenewalLock) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.locks[domain] = lock
}

type mockIssuer struct {
	mu      sync.Mutex
	issued  []string
	err     error
	bundles map[string]*certstore.CertBundle
}

func newMockIssuer() *mockIssuer {
	return &mockIssuer{bundles: make(map[string]*certstore.CertBundle)}
}

func (m *mockIssuer) Issue(ctx context.Context, domain string, _ []string) (*certstore.CertBundle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	m.issued = append(m.issued, domain)
	if b, ok := m.bundles[domain]; ok {
		return b, nil
	}
	return &certstore.CertBundle{
		CertPEM: []byte("-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"),
		KeyPEM:  []byte("-----BEGIN EC PRIVATE KEY-----\nfake\n-----END EC PRIVATE KEY-----\n"),
	}, nil
}

func (m *mockIssuer) issuedDomains() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]string, len(m.issued))
	copy(cp, m.issued)
	return cp
}

type pushCall struct {
	peer   string
	domain string
}

type mockPeerTransport struct {
	mu        sync.Mutex
	pushed    map[string]*certstore.CertBundle
	pushCalls []pushCall
	err       error
}

func newMockPeerTransport() *mockPeerTransport {
	return &mockPeerTransport{pushed: make(map[string]*certstore.CertBundle)}
}

func (m *mockPeerTransport) PushCert(_ context.Context, peer string, domain string, bundle *certstore.CertBundle) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.pushed[domain] = bundle
	m.pushCalls = append(m.pushCalls, pushCall{peer: peer, domain: domain})
	return nil
}

func (m *mockPeerTransport) PullCert(_ context.Context, _ string, domain string) (*certstore.CertBundle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	b, ok := m.pushed[domain]
	if !ok {
		return nil, certstore.ErrNotFound
	}
	return b, nil
}

type mockPeerLister struct {
	mu    sync.RWMutex
	peers []string
}

func (m *mockPeerLister) PeerAddresses() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]string, len(m.peers))
	copy(cp, m.peers)
	return cp
}

func (m *mockPeerLister) setPeers(peers []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers = peers
}

type mockDomainLister struct {
	domains []string
}

func (m *mockDomainLister) ListConfiguredDomains() []string {
	return m.domains
}

type testManagerDeps struct {
	mgr       *acme.Manager
	raft      *mockRaftProposer
	meta      *mockCertMetaReader
	locks     *mockRenewalLockReader
	issuer    *mockIssuer
	fallback  *mockIssuer
	domains   *mockDomainLister
	transport *mockPeerTransport
	cs        *certstore.Store
}

func newTestManager(t *testing.T) testManagerDeps {
	t.Helper()

	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	cs, err := certstore.NewStore(dir, key)
	if err != nil {
		t.Fatalf("new certstore: %v", err)
	}

	raft := &mockRaftProposer{leader: true}
	meta := newMockCertMetaReader()
	locks := newMockRenewalLockReader()
	issuer := newMockIssuer()
	fallback := newMockIssuer()
	domains := &mockDomainLister{}
	transport := newMockPeerTransport()
	peers := &mockPeerLister{peers: []string{"peer1:4647", "peer2:4647"}}

	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:        "test-node",
		Raft:          raft,
		CertMeta:      meta,
		RenewalLocks:  locks,
		CertStore:     cs,
		Issuer:        issuer,
		Fallback:      fallback,
		Domains:       domains,
		PeerTransport: transport,
		PeerLister:    peers,
	})

	return testManagerDeps{mgr, raft, meta, locks, issuer, fallback, domains, transport, cs}
}

// --- Tests ---

func TestManager_RenewCert_FullFlow(t *testing.T) {
	d := newTestManager(t)
	mgr, raft, issuer, transport, cs := d.mgr, d.raft, d.issuer, d.transport, d.cs

	ctx := context.Background()
	err := mgr.RenewDomain(ctx, "example.com", []string{"www.example.com"})
	if err != nil {
		t.Fatalf("renew: %v", err)
	}

	// Issuer should have been called
	domains := issuer.issuedDomains()
	if len(domains) != 1 || domains[0] != "example.com" {
		t.Fatalf("expected [example.com], got %v", domains)
	}

	// Cert should be in local store
	_, err = cs.Get("example.com")
	if err != nil {
		t.Fatalf("cert not in store: %v", err)
	}

	// Raft entries: lock, cert metadata, release (at minimum)
	entries := raft.appliedEntries()
	var hasLock, hasMeta, hasRelease bool
	for _, e := range entries {
		switch e.Type {
		case pb.EntryType_CERT_RENEWAL_LOCK:
			hasLock = true
			var lock pb.CertRenewalLock
			if err := proto.Unmarshal(e.Payload, &lock); err != nil {
				t.Fatalf("unmarshal lock: %v", err)
			}
			if lock.Domain != "example.com" {
				t.Fatalf("lock domain: got %s, want example.com", lock.Domain)
			}
			if lock.LockedByNode != "test-node" {
				t.Fatalf("lock node: got %s, want test-node", lock.LockedByNode)
			}
		case pb.EntryType_CERT_METADATA:
			hasMeta = true
			var meta pb.CertMetadata
			if err := proto.Unmarshal(e.Payload, &meta); err != nil {
				t.Fatalf("unmarshal meta: %v", err)
			}
			if meta.Domain != "example.com" {
				t.Fatalf("meta domain: got %s, want example.com", meta.Domain)
			}
			if len(meta.Sha256Fingerprint) == 0 {
				t.Fatal("meta missing fingerprint")
			}
		case pb.EntryType_CERT_RENEWAL_RELEASE:
			hasRelease = true
		}
	}

	if !hasLock {
		t.Fatal("missing CertRenewalLock entry")
	}
	if !hasMeta {
		t.Fatal("missing CertMetadata entry")
	}
	if !hasRelease {
		t.Fatal("missing CertRenewalRelease entry")
	}

	// Cert should have been pushed to peers
	if _, ok := transport.pushed["example.com"]; !ok {
		t.Fatal("cert not pushed to peers")
	}
}

func TestManager_RenewCert_NotLeader(t *testing.T) {
	d := newTestManager(t)
	mgr, raft := d.mgr, d.raft
	raft.setLeader(false)

	err := mgr.RenewDomain(context.Background(), "example.com", nil)
	if err != acme.ErrNotLeader {
		t.Fatalf("expected ErrNotLeader, got %v", err)
	}
}

func TestManager_RenewCert_AlreadyLocked(t *testing.T) {
	d := newTestManager(t)

	d.locks.set("locked.com", &pb.CertRenewalLock{
		Domain:       "locked.com",
		LockedByNode: "other-node",
		ExpiresAt:    timestamppb.New(time.Now().Add(5 * time.Minute)),
	})

	err := d.mgr.RenewDomain(context.Background(), "locked.com", nil)
	if err != acme.ErrLocked {
		t.Fatalf("expected ErrLocked, got %v", err)
	}
}

func TestManager_RenewCert_ExpiredLockAllowed(t *testing.T) {
	d := newTestManager(t)

	d.locks.set("expired.com", &pb.CertRenewalLock{
		Domain:       "expired.com",
		LockedByNode: "other-node",
		ExpiresAt:    timestamppb.New(time.Now().Add(-1 * time.Minute)),
	})

	err := d.mgr.RenewDomain(context.Background(), "expired.com", nil)
	if err != nil {
		t.Fatalf("expected success for expired lock, got %v", err)
	}
}

func TestManager_NeedsRenewal(t *testing.T) {
	tests := []struct {
		name   string
		expiry time.Time
		want   bool
	}{
		{
			name:   "expires in 60 days",
			expiry: time.Now().Add(60 * 24 * time.Hour),
			want:   false,
		},
		{
			name:   "expires in 29 days",
			expiry: time.Now().Add(29 * 24 * time.Hour),
			want:   true,
		},
		{
			name:   "already expired",
			expiry: time.Now().Add(-1 * time.Hour),
			want:   true,
		},
		{
			name:   "expires in exactly 30 days",
			expiry: time.Now().Add(30 * 24 * time.Hour),
			want:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := acme.NeedsRenewal(tc.expiry)
			if got != tc.want {
				t.Fatalf("NeedsRenewal(%v) = %v, want %v", tc.expiry, got, tc.want)
			}
		})
	}
}

func TestManager_RenewLoop_OnlyRenewsExpiring(t *testing.T) {
	d := newTestManager(t)
	mgr, meta, issuer := d.mgr, d.meta, d.issuer

	meta.set("fresh.com", &pb.CertMetadata{
		Domain:   "fresh.com",
		NotAfter: timestamppb.New(time.Now().Add(60 * 24 * time.Hour)),
	})
	meta.set("expiring.com", &pb.CertMetadata{
		Domain:   "expiring.com",
		NotAfter: timestamppb.New(time.Now().Add(10 * 24 * time.Hour)),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mgr.CheckAndRenew(ctx)

	domains := issuer.issuedDomains()
	if len(domains) != 1 {
		t.Fatalf("expected 1 renewal, got %d: %v", len(domains), domains)
	}
	if domains[0] != "expiring.com" {
		t.Fatalf("expected expiring.com, got %s", domains[0])
	}
}

func TestManager_RenewLoop_SkipsLockedDomains(t *testing.T) {
	d := newTestManager(t)
	mgr, meta, issuer := d.mgr, d.meta, d.issuer

	meta.set("expiring.com", &pb.CertMetadata{
		Domain:   "expiring.com",
		NotAfter: timestamppb.New(time.Now().Add(10 * 24 * time.Hour)),
	})
	d.locks.set("expiring.com", &pb.CertRenewalLock{
		Domain:       "expiring.com",
		LockedByNode: "other-node",
		ExpiresAt:    timestamppb.New(time.Now().Add(5 * time.Minute)),
	})

	mgr.CheckAndRenew(context.Background())

	domains := issuer.issuedDomains()
	if len(domains) != 0 {
		t.Fatalf("expected 0 renewals (locked), got %d: %v", len(domains), domains)
	}
}

func TestManager_CancelledContext(t *testing.T) {
	d := newTestManager(t)
	mgr := d.mgr

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := mgr.RenewDomain(ctx, "example.com", nil)
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestManager_CheckAndRenew_IssuesForUncertifiedDomains(t *testing.T) {
	d := newTestManager(t)

	// Configure domains but leave cert metadata empty — fresh deployment.
	d.domains.domains = []string{"app.example.com", "api.example.com", "admin.example.com"}

	d.mgr.CheckAndRenew(context.Background())

	// Fallback issuer should have been called for all 3 domains.
	got := d.fallback.issuedDomains()
	if len(got) != 3 {
		t.Fatalf("expected 3 initial issuances via fallback, got %d: %v", len(got), got)
	}

	// Primary issuer should NOT have been called (initial issuance uses fallback).
	if len(d.issuer.issuedDomains()) != 0 {
		t.Fatalf("primary issuer should not be called for initial issuance, got %v", d.issuer.issuedDomains())
	}

	// Cert metadata should now exist via Raft entries.
	entries := d.raft.entriesOfType(pb.EntryType_CERT_METADATA)
	if len(entries) != 3 {
		t.Fatalf("expected 3 CERT_METADATA entries, got %d", len(entries))
	}
}

func TestManager_CheckAndRenew_SkipsDomainWithExistingCert(t *testing.T) {
	d := newTestManager(t)

	d.domains.domains = []string{"fresh.com", "existing.com"}

	// existing.com already has cert metadata (not expiring).
	d.meta.set("existing.com", &pb.CertMetadata{
		Domain:   "existing.com",
		NotAfter: timestamppb.New(time.Now().Add(60 * 24 * time.Hour)),
	})

	d.mgr.CheckAndRenew(context.Background())

	// Only fresh.com should get a cert via fallback.
	got := d.fallback.issuedDomains()
	if len(got) != 1 || got[0] != "fresh.com" {
		t.Fatalf("expected [fresh.com] via fallback, got %v", got)
	}
}

func TestManager_CheckAndRenew_RenewsExpiringAndIssuesNew(t *testing.T) {
	d := newTestManager(t)

	d.domains.domains = []string{"new.com", "expiring.com", "healthy.com"}

	d.meta.set("expiring.com", &pb.CertMetadata{
		Domain:   "expiring.com",
		NotAfter: timestamppb.New(time.Now().Add(10 * 24 * time.Hour)),
	})
	d.meta.set("healthy.com", &pb.CertMetadata{
		Domain:   "healthy.com",
		NotAfter: timestamppb.New(time.Now().Add(60 * 24 * time.Hour)),
	})

	d.mgr.CheckAndRenew(context.Background())

	// new.com: initial issuance via fallback
	fallbackDomains := d.fallback.issuedDomains()
	if len(fallbackDomains) != 1 || fallbackDomains[0] != "new.com" {
		t.Fatalf("expected [new.com] via fallback, got %v", fallbackDomains)
	}

	// expiring.com: renewal via primary issuer
	primaryDomains := d.issuer.issuedDomains()
	if len(primaryDomains) != 1 || primaryDomains[0] != "expiring.com" {
		t.Fatalf("expected [expiring.com] via primary, got %v", primaryDomains)
	}
}

func TestManager_CheckAndRenew_NotLeaderSkipsAll(t *testing.T) {
	d := newTestManager(t)
	d.raft.setLeader(false)

	d.domains.domains = []string{"new.com"}
	d.meta.set("expiring.com", &pb.CertMetadata{
		Domain:   "expiring.com",
		NotAfter: timestamppb.New(time.Now().Add(10 * 24 * time.Hour)),
	})

	d.mgr.CheckAndRenew(context.Background())

	if len(d.fallback.issuedDomains()) != 0 {
		t.Fatal("fallback should not issue when not leader")
	}
	if len(d.issuer.issuedDomains()) != 0 {
		t.Fatal("primary should not issue when not leader")
	}
}

func TestManager_CheckAndRenew_NilDomainListerStillRenews(t *testing.T) {
	// Backwards compatibility: if Domains is nil, CheckAndRenew still
	// handles renewals from cert metadata (original behavior).
	d := newTestManager(t)

	// Override to nil — simulates old config without DomainLister.
	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:        "test-node",
		Raft:          d.raft,
		CertMeta:      d.meta,
		RenewalLocks:  d.locks,
		CertStore:     d.cs,
		Issuer:        d.issuer,
		PeerTransport: d.transport,
		PeerLister:    &mockPeerLister{peers: []string{"peer1:4647"}},
	})

	d.meta.set("expiring.com", &pb.CertMetadata{
		Domain:   "expiring.com",
		NotAfter: timestamppb.New(time.Now().Add(10 * 24 * time.Hour)),
	})

	mgr.CheckAndRenew(context.Background())

	got := d.issuer.issuedDomains()
	if len(got) != 1 || got[0] != "expiring.com" {
		t.Fatalf("expected [expiring.com], got %v", got)
	}
}

func TestManager_Start_WaitsForLeaderThenIssues(t *testing.T) {
	d := newTestManager(t)

	// Start as non-leader.
	d.raft.setLeader(false)
	d.domains.domains = []string{"app.example.com", "api.example.com"}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- d.mgr.Start(ctx)
	}()

	// No certs should exist yet — not leader.
	time.Sleep(200 * time.Millisecond)
	if len(d.fallback.issuedDomains()) != 0 {
		t.Fatal("should not issue before becoming leader")
	}

	// Become leader — Start should detect and issue.
	d.raft.setLeader(true)

	// Wait for certs to appear (Start polls at LeaderPollInterval).
	deadline := time.After(3 * time.Second)
	for {
		if len(d.fallback.issuedDomains()) >= 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for initial certs, got %d: %v",
				len(d.fallback.issuedDomains()), d.fallback.issuedDomains())
		case <-time.After(50 * time.Millisecond):
		}
	}

	cancel()
	<-done
}

func TestManager_Start_LeaderAtStartup_IssuesImmediately(t *testing.T) {
	d := newTestManager(t)

	// Already leader at startup.
	d.domains.domains = []string{"fast.example.com"}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- d.mgr.Start(ctx)
	}()

	deadline := time.After(2 * time.Second)
	for {
		if len(d.fallback.issuedDomains()) >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for immediate cert issuance")
		case <-time.After(50 * time.Millisecond):
		}
	}

	cancel()
	<-done
}

func TestManager_TriggerCheck_IssuesCertImmediately(t *testing.T) {
	d := newTestManager(t)

	d.domains.domains = []string{"trigger.example.com"}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- d.mgr.Start(ctx)
	}()

	// Wait for initial CheckAndRenew to finish.
	deadline := time.After(2 * time.Second)
	for {
		if len(d.fallback.issuedDomains()) >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for initial cert")
		case <-time.After(50 * time.Millisecond):
		}
	}

	// Add a new domain and trigger an immediate check.
	d.domains.domains = append(d.domains.domains, "new.example.com")
	d.mgr.TriggerCheck()

	deadline = time.After(2 * time.Second)
	for {
		issued := d.fallback.issuedDomains()
		found := false
		for _, dom := range issued {
			if dom == "new.example.com" {
				found = true
				break
			}
		}
		if found {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for triggered cert, issued: %v", d.fallback.issuedDomains())
		case <-time.After(50 * time.Millisecond):
		}
	}

	cancel()
	<-done
}

func TestPullMissingCerts_FollowerPullsFromPeer(t *testing.T) {
	d := newTestManager(t)

	bundle := &certstore.CertBundle{
		CertPEM: []byte("peer-cert-pem"),
		KeyPEM:  []byte("peer-key-pem"),
	}
	d.transport.mu.Lock()
	d.transport.pushed["example.com"] = bundle
	d.transport.mu.Unlock()

	d.meta.set("example.com", &pb.CertMetadata{
		Domain: "example.com",
		Issuer: "test-ca",
	})

	d.raft.setLeader(false)

	err := d.mgr.PullMissingCerts(context.Background())
	if err != nil {
		t.Fatalf("PullMissingCerts: %v", err)
	}

	got, err := d.cs.Get("example.com")
	if err != nil {
		t.Fatalf("cert not in store after pull: %v", err)
	}
	if string(got.CertPEM) != "peer-cert-pem" {
		t.Errorf("cert PEM = %q, want %q", got.CertPEM, "peer-cert-pem")
	}
}

func TestPullMissingCerts_SkipsCertsAlreadyLocal(t *testing.T) {
	d := newTestManager(t)

	localBundle := &certstore.CertBundle{
		CertPEM: []byte("local-cert"),
		KeyPEM:  []byte("local-key"),
	}
	if _, err := d.cs.Put("already.com", localBundle); err != nil {
		t.Fatalf("put local cert: %v", err)
	}

	d.meta.set("already.com", &pb.CertMetadata{
		Domain: "already.com",
		Issuer: "test-ca",
	})

	d.transport.mu.Lock()
	d.transport.pushed["already.com"] = &certstore.CertBundle{
		CertPEM: []byte("peer-cert"),
		KeyPEM:  []byte("peer-key"),
	}
	d.transport.mu.Unlock()

	err := d.mgr.PullMissingCerts(context.Background())
	if err != nil {
		t.Fatalf("PullMissingCerts: %v", err)
	}

	got, _ := d.cs.Get("already.com")
	if string(got.CertPEM) != "local-cert" {
		t.Errorf("local cert was overwritten: got %q", got.CertPEM)
	}
}

func TestPullMissingCerts_NoPeers_ReturnsImmediately(t *testing.T) {
	d := newTestManager(t)

	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:        "test-node",
		Raft:          d.raft,
		CertMeta:      d.meta,
		RenewalLocks:  d.locks,
		CertStore:     d.cs,
		Issuer:        d.issuer,
		Fallback:      d.fallback,
		Domains:       d.domains,
		PeerTransport: d.transport,
		PeerLister:    &mockPeerLister{peers: nil},
	})

	d.meta.set("orphan.com", &pb.CertMetadata{Domain: "orphan.com"})

	err := mgr.PullMissingCerts(context.Background())
	if err != nil {
		t.Fatalf("PullMissingCerts: %v", err)
	}

	if _, err := d.cs.Get("orphan.com"); err == nil {
		t.Fatal("cert should not exist — no peers to pull from")
	}
}

func TestStart_LeaderPushesAllCertsToPeers(t *testing.T) {
	d := newTestManager(t)

	b1 := &certstore.CertBundle{
		CertPEM: []byte("-----BEGIN CERTIFICATE-----\ncert1\n-----END CERTIFICATE-----\n"),
		KeyPEM:  []byte("-----BEGIN EC PRIVATE KEY-----\nkey1\n-----END EC PRIVATE KEY-----\n"),
	}
	b2 := &certstore.CertBundle{
		CertPEM: []byte("-----BEGIN CERTIFICATE-----\ncert2\n-----END CERTIFICATE-----\n"),
		KeyPEM:  []byte("-----BEGIN EC PRIVATE KEY-----\nkey2\n-----END EC PRIVATE KEY-----\n"),
	}
	if _, err := d.cs.Put("alpha.com", b1); err != nil {
		t.Fatalf("put alpha: %v", err)
	}
	if _, err := d.cs.Put("beta.com", b2); err != nil {
		t.Fatalf("put beta: %v", err)
	}

	d.raft.setLeader(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.mgr.Start(ctx) }()

	// Wait for pushes to happen (leader pushes before CheckAndRenew).
	deadline := time.After(5 * time.Second)
	for {
		d.transport.mu.Lock()
		n := len(d.transport.pushCalls)
		d.transport.mu.Unlock()
		// 2 domains × 2 peers = 4 push calls
		if n >= 4 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for pushes, got %d calls", n)
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	cancel()
	<-done

	d.transport.mu.Lock()
	calls := make([]pushCall, len(d.transport.pushCalls))
	copy(calls, d.transport.pushCalls)
	d.transport.mu.Unlock()

	peerDomains := make(map[string]map[string]bool)
	for _, c := range calls {
		if peerDomains[c.peer] == nil {
			peerDomains[c.peer] = make(map[string]bool)
		}
		peerDomains[c.peer][c.domain] = true
	}

	for _, peer := range []string{"peer1:4647", "peer2:4647"} {
		for _, domain := range []string{"alpha.com", "beta.com"} {
			if !peerDomains[peer][domain] {
				t.Errorf("peer %s missing push for %s", peer, domain)
			}
		}
	}
}

func TestPullMissingCertsRetry_PullsImmediately(t *testing.T) {
	d := newTestManager(t)

	d.transport.mu.Lock()
	d.transport.pushed["pull-now.com"] = &certstore.CertBundle{
		CertPEM: []byte("peer-cert"),
		KeyPEM:  []byte("peer-key"),
	}
	d.transport.mu.Unlock()

	d.meta.set("pull-now.com", &pb.CertMetadata{
		Domain: "pull-now.com",
		Issuer: "test-ca",
	})

	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:            "test-node",
		Raft:              d.raft,
		CertMeta:          d.meta,
		RenewalLocks:      d.locks,
		CertStore:         d.cs,
		Issuer:            d.issuer,
		Fallback:          d.fallback,
		Domains:           d.domains,
		PeerTransport:     d.transport,
		PeerLister:        &mockPeerLister{peers: []string{"peer1:4647"}},
		PullRetryInterval: 50 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mgr.PullMissingCertsRetry(ctx)

	got, err := d.cs.Get("pull-now.com")
	if err != nil {
		t.Fatalf("cert not pulled: %v", err)
	}
	if string(got.CertPEM) != "peer-cert" {
		t.Errorf("cert PEM = %q, want %q", got.CertPEM, "peer-cert")
	}
}

func TestPullMissingCertsRetry_RetriesWhenPeersEmpty(t *testing.T) {
	d := newTestManager(t)

	d.transport.mu.Lock()
	d.transport.pushed["delayed.com"] = &certstore.CertBundle{
		CertPEM: []byte("delayed-cert"),
		KeyPEM:  []byte("delayed-key"),
	}
	d.transport.mu.Unlock()

	d.meta.set("delayed.com", &pb.CertMetadata{
		Domain: "delayed.com",
		Issuer: "test-ca",
	})

	peers := &mockPeerLister{peers: nil}

	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:            "test-node",
		Raft:              d.raft,
		CertMeta:          d.meta,
		RenewalLocks:      d.locks,
		CertStore:         d.cs,
		Issuer:            d.issuer,
		Fallback:          d.fallback,
		Domains:           d.domains,
		PeerTransport:     d.transport,
		PeerLister:        peers,
		PullRetryInterval: 50 * time.Millisecond,
	})

	// Add peers after a short delay to simulate cluster reconnection.
	go func() {
		time.Sleep(120 * time.Millisecond)
		peers.setPeers([]string{"peer1:4647"})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mgr.PullMissingCertsRetry(ctx)

	got, err := d.cs.Get("delayed.com")
	if err != nil {
		t.Fatalf("cert not pulled after retry: %v", err)
	}
	if string(got.CertPEM) != "delayed-cert" {
		t.Errorf("cert PEM = %q, want %q", got.CertPEM, "delayed-cert")
	}
}

func TestPullMissingCertsRetry_NoCertsNeeded_NoPeers(t *testing.T) {
	d := newTestManager(t)

	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:            "test-node",
		Raft:              d.raft,
		CertMeta:          d.meta,
		RenewalLocks:      d.locks,
		CertStore:         d.cs,
		Issuer:            d.issuer,
		Fallback:          d.fallback,
		Domains:           d.domains,
		PeerTransport:     d.transport,
		PeerLister:        &mockPeerLister{peers: nil},
		PullRetryInterval: 50 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	start := time.Now()
	mgr.PullMissingCertsRetry(ctx)
	elapsed := time.Since(start)

	if elapsed > 500*time.Millisecond {
		t.Errorf("should return immediately when no certs needed and no peers, took %v", elapsed)
	}
}

func TestPullMissingCertsRetry_AllCertsLocal(t *testing.T) {
	d := newTestManager(t)

	bundle := &certstore.CertBundle{
		CertPEM: []byte("local-cert"),
		KeyPEM:  []byte("local-key"),
	}
	if _, err := d.cs.Put("local.com", bundle); err != nil {
		t.Fatalf("put: %v", err)
	}
	d.meta.set("local.com", &pb.CertMetadata{Domain: "local.com"})

	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:            "test-node",
		Raft:              d.raft,
		CertMeta:          d.meta,
		RenewalLocks:      d.locks,
		CertStore:         d.cs,
		Issuer:            d.issuer,
		Fallback:          d.fallback,
		Domains:           d.domains,
		PeerTransport:     d.transport,
		PeerLister:        &mockPeerLister{peers: []string{"peer1:4647"}},
		PullRetryInterval: 50 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	start := time.Now()
	mgr.PullMissingCertsRetry(ctx)
	elapsed := time.Since(start)

	if elapsed > 500*time.Millisecond {
		t.Errorf("should return immediately when all certs local, took %v", elapsed)
	}
}

func TestPullMissingCertsRetry_EmptyMetadataWithPeers_KeepsRetrying(t *testing.T) {
	d := newTestManager(t)

	d.transport.mu.Lock()
	d.transport.pushed["late.com"] = &certstore.CertBundle{
		CertPEM: []byte("late-cert"),
		KeyPEM:  []byte("late-key"),
	}
	d.transport.mu.Unlock()

	peers := &mockPeerLister{peers: []string{"peer1:4647"}}

	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:            "test-node",
		Raft:              d.raft,
		CertMeta:          d.meta,
		RenewalLocks:      d.locks,
		CertStore:         d.cs,
		Issuer:            d.issuer,
		Fallback:          d.fallback,
		Domains:           d.domains,
		PeerTransport:     d.transport,
		PeerLister:        peers,
		PullRetryInterval: 50 * time.Millisecond,
	})

	// Metadata arrives after Raft FSM catches up (simulated delay).
	go func() {
		time.Sleep(120 * time.Millisecond)
		d.meta.set("late.com", &pb.CertMetadata{
			Domain: "late.com",
			Issuer: "test-ca",
		})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mgr.PullMissingCertsRetry(ctx)

	got, err := d.cs.Get("late.com")
	if err != nil {
		t.Fatalf("cert not pulled after metadata arrived: %v", err)
	}
	if string(got.CertPEM) != "late-cert" {
		t.Errorf("cert PEM = %q, want %q", got.CertPEM, "late-cert")
	}
}
