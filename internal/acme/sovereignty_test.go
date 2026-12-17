package acme_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

type testSovereigntyChecker struct {
	strict  map[string]bool
	allowed map[string]map[string]bool // domain -> nodeID -> allowed
}

func (c *testSovereigntyChecker) StrictCertResidency(domain string) bool {
	return c.strict[domain]
}

func (c *testSovereigntyChecker) AllowsCertNode(domain, nodeID string) bool {
	if !c.strict[domain] {
		return true
	}
	return c.allowed[domain][nodeID]
}

type testNamedPeerLister struct {
	endpoints []acme.PeerEndpoint
}

func (l *testNamedPeerLister) PeerAddresses() []string {
	out := make([]string, 0, len(l.endpoints))
	for _, ep := range l.endpoints {
		out = append(out, ep.Address)
	}
	return out
}

func (l *testNamedPeerLister) PeerEndpoints() []acme.PeerEndpoint {
	return l.endpoints
}

type recordingRaft struct {
	mu       sync.Mutex
	leader   bool
	entries  []*pb.RaftLogEntry
	certMeta map[string]*pb.CertMetadata
}

func newRecordingRaft(leader bool) *recordingRaft {
	return &recordingRaft{
		leader:   leader,
		certMeta: make(map[string]*pb.CertMetadata),
	}
}

func (r *recordingRaft) Apply(entry *pb.RaftLogEntry, _ time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, entry)
	if entry.Type == pb.EntryType_CERT_METADATA {
		var meta pb.CertMetadata
		if err := proto.Unmarshal(entry.Payload, &meta); err == nil {
			r.certMeta[meta.Domain] = &meta
		}
	}
	return nil
}

func (r *recordingRaft) IsLeader() bool { return r.leader }

func (r *recordingRaft) GetCertMeta(domain string) (*pb.CertMetadata, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.certMeta[domain]
	return m, ok
}

func (r *recordingRaft) ListCertMeta() []*pb.CertMetadata {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*pb.CertMetadata, 0, len(r.certMeta))
	for _, m := range r.certMeta {
		out = append(out, m)
	}
	return out
}

func (r *recordingRaft) GetRenewalLock(string) (*pb.CertRenewalLock, bool) { return nil, false }

func TestCertHandler_SovereigntyPushAndPullEnforcement(t *testing.T) {
	dir := t.TempDir()
	cs, err := certstore.NewStore(dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	iss := acme.NewSelfSignedIssuer(24 * time.Hour)
	bundle, err := iss.Issue(context.Background(), "eu-only.example.org", nil)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := cs.Put("eu-only.example.org", bundle); err != nil {
		t.Fatalf("Put: %v", err)
	}

	checker := &testSovereigntyChecker{
		strict: map[string]bool{"eu-only.example.org": true},
		allowed: map[string]map[string]bool{
			"eu-only.example.org": {"edge-de-1": true, "edge-nl-1": true},
		},
	}

	// 1. Compliant holder ("edge-de-1") enforces caller mTLS CN on GET /certs/{domain}.
	holderHandler := acme.NewCertHandler(cs, acme.WithCertSovereignty("edge-de-1", checker))

	// Excluded peer ("edge-us-1.flaron.internal") MUST get 403 Forbidden.
	reqExcluded := httptest.NewRequest(http.MethodGet, "/certs/eu-only.example.org", nil)
	reqExcluded.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "edge-us-1.flaron.internal"}}},
	}
	recExcluded := httptest.NewRecorder()
	holderHandler.ServeHTTP(recExcluded, reqExcluded)
	if recExcluded.Code != http.StatusForbidden {
		t.Fatalf("GET /certs by excluded peer: expected 403, got %d", recExcluded.Code)
	}

	// Compliant peer ("edge-nl-1.flaron.internal") MUST get 200 OK.
	reqCompliant := httptest.NewRequest(http.MethodGet, "/certs/eu-only.example.org", nil)
	reqCompliant.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "edge-nl-1.flaron.internal"}}},
	}
	recCompliant := httptest.NewRecorder()
	holderHandler.ServeHTTP(recCompliant, reqCompliant)
	if recCompliant.Code != http.StatusOK {
		t.Fatalf("GET /certs by compliant peer: expected 200, got %d", recCompliant.Code)
	}

	// 2. Excluded receiver ("edge-us-1") MUST reject PUT /certs/{domain} with 403 Forbidden.
	excludedStore, err := certstore.NewStore(t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatalf("NewStore excluded: %v", err)
	}
	excludedHandler := acme.NewCertHandler(excludedStore, acme.WithCertSovereignty("edge-us-1", checker))
	body, _ := json.Marshal(map[string]string{
		"domain":   "eu-only.example.org",
		"cert_pem": string(bundle.CertPEM),
		"key_pem":  string(bundle.KeyPEM),
	})
	recPush := httptest.NewRecorder()
	excludedHandler.ServeHTTP(recPush, httptest.NewRequest(http.MethodPut, "/certs/eu-only.example.org", bytes.NewReader(body)))
	if recPush.Code != http.StatusForbidden {
		t.Fatalf("PUT /certs to excluded node: expected 403, got %d", recPush.Code)
	}
	if _, err := excludedStore.Get("eu-only.example.org"); err != certstore.ErrNotFound {
		t.Fatalf("excluded node must not store cert after 403 push")
	}
}

func TestManager_DelegatedIssuanceWhenLeaderExcluded(t *testing.T) {
	checker := &testSovereigntyChecker{
		strict: map[string]bool{"eu-only.example.org": true},
		allowed: map[string]map[string]bool{
			"eu-only.example.org": {"edge-de-1": true, "edge-nl-1": true},
		},
	}

	// Set up compliant peer 2 ("edge-nl-1") receiving pushed certs.
	nlStore, _ := certstore.NewStore(t.TempDir(), make([]byte, 32))
	nlCertHandler := acme.NewCertHandler(nlStore, acme.WithCertSovereignty("edge-nl-1", checker))
	nlSrv := httptest.NewServer(nlCertHandler)
	defer nlSrv.Close()

	// Set up excluded peer ("edge-us-2") that MUST NOT receive any push.
	us2Store, _ := certstore.NewStore(t.TempDir(), make([]byte, 32))
	us2Pushed := false
	us2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		us2Pushed = true
		w.WriteHeader(http.StatusForbidden)
	}))
	defer us2Srv.Close()

	// Set up compliant peer 1 ("edge-de-1") hosting POST /internal/certs/{domain}/issue.
	deStore, _ := certstore.NewStore(t.TempDir(), make([]byte, 32))
	deRaft := newRecordingRaft(false)
	deMgr := acme.NewManager(acme.ManagerConfig{
		NodeID:        "edge-de-1",
		Raft:          deRaft,
		CertMeta:      deRaft,
		RenewalLocks:  deRaft,
		CertStore:     deStore,
		Issuer:        acme.NewSelfSignedIssuer(48 * time.Hour),
		Fallback:      acme.NewSelfSignedIssuer(24 * time.Hour),
		PeerTransport: acme.NewHTTPDistributor(nlSrv.Client()),
		PeerLister: &testNamedPeerLister{endpoints: []acme.PeerEndpoint{
			{NodeID: "edge-nl-1", Address: nlSrv.URL},
			{NodeID: "edge-us-2", Address: us2Srv.URL},
		}},
		Sovereignty: checker,
	})
	deMux := http.NewServeMux()
	deMux.Handle("POST "+acme.InternalDelegatedIssuePath, deMgr.NewDelegatedIssueHandler())
	deSrv := httptest.NewServer(deMux)
	defer deSrv.Close()

	// Set up EXCLUDED Raft leader ("edge-us-1").
	leaderStore, _ := certstore.NewStore(t.TempDir(), make([]byte, 32))
	leaderRaft := newRecordingRaft(true)
	leaderMgr := acme.NewManager(acme.ManagerConfig{
		NodeID:        "edge-us-1",
		Raft:          leaderRaft,
		CertMeta:      leaderRaft,
		RenewalLocks:  leaderRaft,
		CertStore:     leaderStore,
		Issuer:        acme.NewSelfSignedIssuer(48 * time.Hour),
		Fallback:      acme.NewSelfSignedIssuer(24 * time.Hour),
		PeerTransport: acme.NewHTTPDistributor(deSrv.Client()),
		PeerLister: &testNamedPeerLister{endpoints: []acme.PeerEndpoint{
			{NodeID: "edge-de-1", Address: deSrv.URL},
			{NodeID: "edge-nl-1", Address: nlSrv.URL},
			{NodeID: "edge-us-2", Address: us2Srv.URL},
		}},
		Sovereignty: checker,
	})

	if err := leaderMgr.RenewDomain(context.Background(), "eu-only.example.org", []string{"eu-only.example.org"}); err != nil {
		t.Fatalf("RenewDomain on excluded leader: %v", err)
	}

	// 1. Leader published public CertMetadata to Raft.
	meta, ok := leaderRaft.GetCertMeta("eu-only.example.org")
	if !ok || len(meta.Sha256Fingerprint) == 0 {
		t.Fatalf("expected public CertMetadata committed to Raft, got ok=%v meta=%+v", ok, meta)
	}
	// 2. Excluded leader NEVER touched or stored the private key!
	if _, err := leaderStore.Get("eu-only.example.org"); err != certstore.ErrNotFound {
		t.Fatalf("excluded leader must NEVER store private key locally")
	}
	// 3. Compliant delegator ("edge-de-1") AND compliant peer ("edge-nl-1") both hold the cert!
	if _, err := deStore.Get("eu-only.example.org"); err != nil {
		t.Fatalf("compliant issuer edge-de-1 missing cert: %v", err)
	}
	if _, err := nlStore.Get("eu-only.example.org"); err != nil {
		t.Fatalf("compliant peer edge-nl-1 missing pushed cert: %v", err)
	}
	// 4. Excluded peer ("edge-us-2") was NEVER contacted!
	if us2Pushed {
		t.Fatalf("excluded peer edge-us-2 should never receive cert push")
	}
	if _, err := us2Store.Get("eu-only.example.org"); err != certstore.ErrNotFound {
		t.Fatalf("excluded peer edge-us-2 must not hold cert")
	}

	// 5. Excluded leader's PullMissingCerts skips restricted domain cleanly.
	if err := leaderMgr.PullMissingCerts(context.Background()); err != nil {
		t.Fatalf("PullMissingCerts on excluded leader: %v", err)
	}
	if _, err := leaderStore.Get("eu-only.example.org"); err != certstore.ErrNotFound {
		t.Fatalf("excluded leader must not pull restricted cert")
	}
}

func TestDNSChallengeRelay_FollowerToLeader(t *testing.T) {
	leaderRaft := newRecordingRaft(true)
	leaderCP := acme.NewRaftChallengeProvider(leaderRaft)
	leaderSrv := httptest.NewServer(acme.NewDNSChallengeRelayHandler(leaderCP, leaderRaft))
	defer leaderSrv.Close()

	followerRaft := newRecordingRaft(false)
	followerCP := acme.NewRaftChallengeProvider(followerRaft)
	relay := acme.NewRelayingChallengeProvider(
		followerCP,
		followerRaft,
		func() string { return leaderSrv.URL },
		leaderSrv.Client(),
	)

	if err := relay.SetChallenge(context.Background(), "eu-only.example.org", "tok", "txt-val-123"); err != nil {
		t.Fatalf("SetChallenge relay: %v", err)
	}
	if err := relay.CleanupChallenge(context.Background(), "eu-only.example.org", "tok", "txt-val-123"); err != nil {
		t.Fatalf("CleanupChallenge relay: %v", err)
	}

	leaderRaft.mu.Lock()
	defer leaderRaft.mu.Unlock()
	if len(leaderRaft.entries) != 2 {
		t.Fatalf("expected 2 Raft DNS entries on leader (present + cleanup), got %d", len(leaderRaft.entries))
	}
	if leaderRaft.entries[0].Type != pb.EntryType_DNS_RECORD_CHANGE ||
		leaderRaft.entries[1].Type != pb.EntryType_DNS_RECORD_DELETE_EXACT {
		t.Fatalf("unexpected entry types: %v, %v", leaderRaft.entries[0].Type, leaderRaft.entries[1].Type)
	}
}
