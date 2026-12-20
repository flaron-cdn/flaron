package admin_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/audit"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/secrets"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// --- Helpers & Mocks ---

type mockCertStoreManager struct {
	mu       sync.Mutex
	imported map[string][]byte
	deleted  []string
}

func (m *mockCertStoreManager) ImportPEM(_ context.Context, domain string, certPEM, _ []byte) (*pb.CertMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.imported == nil {
		m.imported = map[string][]byte{}
	}
	m.imported[domain] = certPEM
	return &pb.CertMetadata{
		Domain:            domain,
		Sans:              []string{domain},
		Issuer:            "test-ca",
		NotBefore:         timestamppb.New(time.Now().Add(-time.Hour)),
		NotAfter:          timestamppb.New(time.Now().Add(24 * time.Hour)),
		Sha256Fingerprint: []byte{0xde, 0xad, 0xbe, 0xef},
	}, nil
}

func (m *mockCertStoreManager) DeleteCert(_ context.Context, domain string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleted = append(m.deleted, domain)
	return nil
}

type overhaulMockCertRenewer struct {
	mu     sync.Mutex
	calls  map[string][]string
	failOn string
}

func (m *overhaulMockCertRenewer) RenewDomain(_ context.Context, domain string, sans []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failOn == domain {
		return context.DeadlineExceeded
	}
	if m.calls == nil {
		m.calls = map[string][]string{}
	}
	m.calls[domain] = sans
	return nil
}

type mockNodeDrainController struct {
	mu       sync.Mutex
	draining map[string]bool
}

func (m *mockNodeDrainController) GetNodeDrain(_ context.Context, nodeID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.draining[nodeID], nil
}

func (m *mockNodeDrainController) SetNodeDrain(_ context.Context, nodeID string, draining bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.draining == nil {
		m.draining = map[string]bool{}
	}
	m.draining[nodeID] = draining
	return nil
}

type mockCachePurgeFanout struct {
	mu      sync.Mutex
	domains []string
}

func (m *mockCachePurgeFanout) PurgeDomainCluster(_ context.Context, domain string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.domains = append(m.domains, domain)
	return map[string]string{"syd": "ok", "yyz": "ok"}, nil
}

func generateTestSelfSignedPEM(t *testing.T, dnsName string) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBytes), string(keyBytes)
}

// --- Auth / Me / Users / Lockout / API Key Scopes / Rotate Session Key ---

func TestMe_AndChangeOwnPassword(t *testing.T) {
	store := config.NewStore()
	store.SetUser(&pb.User{
		Username:       "alice",
		PasswordHash:   hashPassword(t, "old-password-123"),
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com"},
		LastLogin:      timestamppb.New(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)),
	})
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	auth := &admin.AuthInfo{
		Username:       "alice",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com"},
	}

	// GET /api/v1/me
	w := doRequest(t, routes, "GET", "/api/v1/me", "", auth)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me: status=%d body=%s", w.Code, w.Body.String())
	}
	var me admin.MeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
		t.Fatalf("unmarshal me: %v", err)
	}
	if me.Username != "alice" || me.IsAdmin || me.LastLogin == "" {
		t.Errorf("unexpected me response: %+v", me)
	}

	// PUT /api/v1/me/password wrong current password -> 403
	wWrong := doRequest(t, routes, "PUT", "/api/v1/me/password",
		`{"current_password":"wrong","new_password":"new-password-456"}`, auth)
	if wWrong.Code != http.StatusForbidden {
		t.Errorf("wrong password: status=%d, want 403", wWrong.Code)
	}

	// PUT /api/v1/me/password valid -> 200 & USER_UPSERT proposed
	wOK := doRequest(t, routes, "PUT", "/api/v1/me/password",
		`{"current_password":"old-password-123","new_password":"new-password-456"}`, auth)
	if wOK.Code != http.StatusOK {
		t.Fatalf("change password: status=%d body=%s", wOK.Code, wOK.Body.String())
	}
	entries := proposer.appliedEntries()
	if len(entries) != 1 || entries[0].Type != pb.EntryType_USER_UPDATE {
		t.Fatalf("expected 1 USER_UPDATE entry, got %d", len(entries))
	}
}

func TestUsers_GetAndLockoutUnlock(t *testing.T) {
	store := config.NewStore()
	store.SetUser(&pb.User{
		Username:       "bob",
		PasswordHash:   hashPassword(t, "correct-password-12"),
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com"},
	})
	authSvc := admin.NewService(store, store, admin.ServiceConfig{
		LockoutThreshold: 2,
		LockoutDuration:  10 * time.Minute,
	})
	// Trigger lockout
	_, _ = authSvc.Login("bob", "wrong1")
	_, _ = authSvc.Login("bob", "wrong2")

	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer, admin.WithAuthService(authSvc))
	routes := h.Routes()

	// GET /api/v1/users/bob
	w := doRequest(t, routes, "GET", "/api/v1/users/bob", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("GET user: status=%d body=%s", w.Code, w.Body.String())
	}
	var userResp admin.UserResponse
	_ = json.Unmarshal(w.Body.Bytes(), &userResp)
	if !userResp.Locked || userResp.FailedAttempts < 2 {
		t.Errorf("expected locked user with >=2 failed attempts, got %+v", userResp)
	}

	// GET /api/v1/users/bob/lockout
	wLock := doRequest(t, routes, "GET", "/api/v1/users/bob/lockout", "", adminAuth())
	if wLock.Code != http.StatusOK {
		t.Fatalf("GET lockout: status=%d body=%s", wLock.Code, wLock.Body.String())
	}
	var lockResp admin.LockoutInfo
	_ = json.Unmarshal(wLock.Body.Bytes(), &lockResp)
	if !lockResp.Locked {
		t.Errorf("expected locked=true, got %+v", lockResp)
	}

	// DELETE /api/v1/users/bob/lockout
	wUnlock := doRequest(t, routes, "DELETE", "/api/v1/users/bob/lockout", "", adminAuth())
	if wUnlock.Code != http.StatusOK {
		t.Fatalf("DELETE lockout: status=%d body=%s", wUnlock.Code, wUnlock.Body.String())
	}
	// Login should succeed now
	if _, err := authSvc.Login("bob", "correct-password-12"); err != nil {
		t.Errorf("expected login to succeed after unlock, got: %v", err)
	}
}

func TestAPIKeyScopes_StrictEnforcementAndDeploySites(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	// Create a deploy_sites key with allowed_sites
	wCreate := doRequest(t, routes, "POST", "/api/v1/keys",
		`{"name":"ci-deploy","scopes":["deploy_sites"],"allowed_sites":["example.com"]}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/keys: status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}

	// Read-only key: GET /api/v1/domains succeeds, POST /api/v1/domains returns 403
	readOnlyAuth := &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
		KeyID:          "k-read",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ},
	}
	if w := doRequest(t, routes, "GET", "/api/v1/domains", "", readOnlyAuth); w.Code != http.StatusOK {
		t.Errorf("read-only GET domains: status=%d, want 200", w.Code)
	}
	if w := doRequest(t, routes, "POST", "/api/v1/domains", `{"domain":"new.example.com","origin":"10.0.0.2"}`, readOnlyAuth); w.Code != http.StatusForbidden {
		t.Errorf("read-only POST domains: status=%d, want 403", w.Code)
	}

	// Write (non-admin) key: blocked on requireAdmin route (/api/v1/users)
	writeOnlyAuth := &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
		KeyID:          "k-write",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE},
	}
	if w := doRequest(t, routes, "GET", "/api/v1/users", "", writeOnlyAuth); w.Code != http.StatusForbidden {
		t.Errorf("write-only GET users (requireAdmin): status=%d, want 403", w.Code)
	}

	// deploy_sites-only key: blocked on general /api/v1/domains GET
	deployOnlyAuth := &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
		KeyID:          "k-deploy",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
		AllowedSites:   []string{"example.com"},
	}
	if w := doRequest(t, routes, "GET", "/api/v1/domains", "", deployOnlyAuth); w.Code != http.StatusForbidden {
		t.Errorf("deploy_sites-only GET domains: status=%d, want 403", w.Code)
	}
}

func TestRotateSessionKey(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	sm := admin.NewSessionManager(testSigningKey(), 4*time.Hour)
	oldCookie, err := sm.Create(*adminAuth())
	if err != nil {
		t.Fatalf("create cookie: %v", err)
	}

	h := admin.NewHandler(store, proposer, admin.WithSessionManager(sm))
	w := doRequest(t, h.Routes(), "POST", "/api/v1/settings/rotate-session-key", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("rotate session key: status=%d body=%s", w.Code, w.Body.String())
	}
	// Existing cookie must now fail verification
	if _, err := sm.Verify(oldCookie.Value); err == nil {
		t.Error("expected old session cookie to be invalidated after key rotation")
	}
	entries := proposer.appliedEntries()
	if len(entries) != 1 || entries[0].Type != pb.EntryType_GLOBAL_SETTINGS_UPDATE {
		t.Fatalf("expected 1 GLOBAL_SETTINGS_UPDATE entry, got %d", len(entries))
	}
}

// --- Domains Bulk & Bucket Bindings ---

func TestDomains_BucketBindingsAndBulkUpdate(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()

	// Create domain with bucket_bindings and extra_ports.origin_port
	createBody := `{
		"domain": "media.example.com",
		"origin": "10.0.0.1",
		"allowed_edges": ["syd", "yyz"],
		"extra_ports": [{"listen_port": 8448, "origin_port": 8008}],
		"bucket_bindings": [{"bucket_id": "uploads", "path_prefix": "/assets/", "strip_prefix": true, "public_read": true}]
	}`
	w := doRequest(t, routes, "POST", "/api/v1/domains", createBody, adminAuth())
	if w.Code != http.StatusCreated {
		t.Fatalf("POST domain: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp admin.DomainResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if len(resp.BucketBindings) != 1 || resp.BucketBindings[0].BucketID != "uploads" {
		t.Errorf("bucket_bindings not echoed: %+v", resp.BucketBindings)
	}
	if len(resp.ExtraPorts) != 1 || resp.ExtraPorts[0].OriginPort != 8008 {
		t.Errorf("extra_ports.origin_port not echoed: %+v", resp.ExtraPorts)
	}

	// Bulk update two domains
	store.SetDomain(&pb.DomainConfig{Domain: "a.example.com", Origin: "10.0.0.1"})
	store.SetDomain(&pb.DomainConfig{Domain: "b.example.com", Origin: "10.0.0.2"})
	proposer.mu.Lock()
	proposer.entries = nil
	proposer.mu.Unlock()

	bulkBody := `{"domains":["a.example.com","b.example.com","missing.example.com"],"waf_enabled":true,"cache_enabled":true}`
	wBulk := doRequest(t, routes, "POST", "/api/v1/domains/bulk", bulkBody, adminAuth())
	if wBulk.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/domains/bulk: status=%d body=%s", wBulk.Code, wBulk.Body.String())
	}
	var bulkResp struct {
		Updated []string          `json:"updated"`
		Errors  map[string]string `json:"errors"`
	}
	_ = json.Unmarshal(wBulk.Body.Bytes(), &bulkResp)
	if len(bulkResp.Updated) != 2 || bulkResp.Errors["missing.example.com"] == "" {
		t.Errorf("unexpected bulk response: %+v", bulkResp)
	}
}

// --- DNS: GET Zone, Patch SOA Timers, Multi-Record Safe PUT/DELETE, DYNA CRUD ---

func TestDNS_GetZone_SOATimers_MultiRecordAndDYNA(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()

	store.SetDNSZone(&pb.ZoneConfig{
		Zone:            "example.com",
		PrimaryNs:       "ns1.example.com.",
		NameserverGroup: "default",
		Serial:          2026010101,
		Refresh:         3600,
		Retry:           600,
		Expire:          604800,
		MinTtl:          300,
	})
	rec1 := &pb.DNSRecord{Zone: "example.com", Name: "www", Type: pb.DNSRecordType_A, Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "198.51.100.10"}}
	rec2 := &pb.DNSRecord{Zone: "example.com", Name: "www", Type: pb.DNSRecordType_A, Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "198.51.100.20"}}
	store.SetDNSRecord(rec1)
	store.SetDNSRecord(rec2)

	// GET /api/v1/dns/zones/example.com
	wZone := doRequest(t, routes, "GET", "/api/v1/dns/zones/example.com", "", adminAuth())
	if wZone.Code != http.StatusOK {
		t.Fatalf("GET zone: status=%d body=%s", wZone.Code, wZone.Body.String())
	}
	var zResp admin.ZoneResponse
	_ = json.Unmarshal(wZone.Body.Bytes(), &zResp)
	if zResp.NameserverGroup != "default" || zResp.Refresh != 3600 {
		t.Errorf("unexpected zone response: %+v", zResp)
	}

	// PATCH SOA timers
	wPatch := doRequest(t, routes, "PATCH", "/api/v1/dns/zones/example.com",
		`{"refresh":7200,"retry":900,"expire":1209600,"min_ttl":120}`, adminAuth())
	if wPatch.Code != http.StatusOK {
		t.Fatalf("PATCH zone: status=%d body=%s", wPatch.Code, wPatch.Body.String())
	}

	// Multi-record safe PUT targeting rec1 by match_id
	id1 := config.DNSRecordRdataKey(rec1)
	wPut := doRequest(t, routes, "PUT", "/api/v1/dns/zones/example.com/records/www/A",
		`{"match_id":"`+id1+`","ttl":600,"value":"198.51.100.11"}`, adminAuth())
	if wPut.Code != http.StatusOK {
		t.Fatalf("multi-record PUT: status=%d body=%s", wPut.Code, wPut.Body.String())
	}
	entries := proposer.appliedEntries()
	last := entries[len(entries)-1]
	if last.Type != pb.EntryType_DNS_RECORD_UPDATE_EXACT {
		t.Fatalf("expected DNS_RECORD_UPDATE_EXACT, got %v", last.Type)
	}
	var upd pb.DNSRecordUpdate
	if err := proto.Unmarshal(last.Payload, &upd); err != nil {
		t.Fatalf("unmarshal DNSRecordUpdate: %v", err)
	}
	if upd.OldRecord.GetValue() != "198.51.100.10" || upd.NewRecord.GetValue() != "198.51.100.11" {
		t.Errorf("wrong exact update payload: old=%q new=%q", upd.OldRecord.GetValue(), upd.NewRecord.GetValue())
	}

	// Multi-record safe DELETE targeting rec2 by ?id=
	id2 := config.DNSRecordRdataKey(rec2)
	wDel := doRequest(t, routes, "DELETE", "/api/v1/dns/zones/example.com/records/www/A?id="+id2, "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("multi-record DELETE: status=%d body=%s", wDel.Code, wDel.Body.String())
	}
	entries = proposer.appliedEntries()
	if entries[len(entries)-1].Type != pb.EntryType_DNS_RECORD_DELETE_EXACT {
		t.Fatalf("expected DNS_RECORD_DELETE_EXACT, got %v", entries[len(entries)-1].Type)
	}

	// Create DYNA record
	wDyna := doRequest(t, routes, "POST", "/api/v1/dns/zones/example.com/records",
		`{"name":"geo","type":"DYNA","ttl":60,"dyna":{"targets":[{"datacenter":"syd","ips":["198.51.100.1"],"continent":"OC"}]}}`,
		adminAuth())
	if wDyna.Code != http.StatusCreated {
		t.Fatalf("POST DYNA: status=%d body=%s", wDyna.Code, wDyna.Body.String())
	}
	var dynaResp admin.RecordResponse
	_ = json.Unmarshal(wDyna.Body.Bytes(), &dynaResp)
	if dynaResp.Type != "DYNA" || dynaResp.DYNA == nil || len(dynaResp.DYNA.Targets) != 1 {
		t.Errorf("unexpected DYNA response: %+v", dynaResp)
	}
}

// --- Certs: Upload PEM, Get, Delete, Locks, Renew with SANs, Bulk Renew ---

func TestCerts_UploadDeleteLocksAndBulkRenew(t *testing.T) {
	store := config.NewStore()
	store.SetCertMeta(&pb.CertMetadata{
		Domain: "existing.example.com",
		Sans:   []string{"existing.example.com"},
		Issuer: "test-ca",
	})
	store.SetRenewalLock(&pb.CertRenewalLock{
		Domain:       "existing.example.com",
		LockedByNode: "syd",
		LockedAt:     timestamppb.Now(),
		ExpiresAt:    timestamppb.New(time.Now().Add(5 * time.Minute)),
	})

	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	certMgr := &mockCertStoreManager{}
	renewer := &overhaulMockCertRenewer{failOn: "fail.example.com"}

	h := admin.NewHandler(store, proposer,
		admin.WithCertManager(certMgr),
		admin.WithCertRenewer(renewer),
	)
	routes := h.Routes()

	// GET /api/v1/certs/{domain} shows lock state
	wGet := doRequest(t, routes, "GET", "/api/v1/certs/existing.example.com", "", adminAuth())
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET cert: status=%d body=%s", wGet.Code, wGet.Body.String())
	}
	var certResp admin.CertResponse
	_ = json.Unmarshal(wGet.Body.Bytes(), &certResp)
	if !certResp.Locked || certResp.LockedByNode != "syd" {
		t.Errorf("expected locked cert metadata, got %+v", certResp)
	}

	// GET /api/v1/certs/locks
	wLocks := doRequest(t, routes, "GET", "/api/v1/certs/locks", "", adminAuth())
	if wLocks.Code != http.StatusOK {
		t.Fatalf("GET cert locks: status=%d body=%s", wLocks.Code, wLocks.Body.String())
	}
	var locks []admin.CertLockResponse
	_ = json.Unmarshal(wLocks.Body.Bytes(), &locks)
	if len(locks) != 1 || locks[0].Domain != "existing.example.com" {
		t.Errorf("unexpected locks: %+v", locks)
	}

	// DELETE /api/v1/certs/{domain}/lock
	wUnlock := doRequest(t, routes, "DELETE", "/api/v1/certs/existing.example.com/lock", "", adminAuth())
	if wUnlock.Code != http.StatusOK {
		t.Fatalf("DELETE cert lock: status=%d body=%s", wUnlock.Code, wUnlock.Body.String())
	}

	// POST /api/v1/certs (upload PEM)
	certPEM, keyPEM := generateTestSelfSignedPEM(t, "uploaded.example.com")
	uploadPayload, _ := json.Marshal(admin.CertUploadRequest{
		Domain:  "uploaded.example.com",
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	})
	wUp := doRequest(t, routes, "POST", "/api/v1/certs", string(uploadPayload), adminAuth())
	if wUp.Code != http.StatusCreated {
		t.Fatalf("POST cert upload: status=%d body=%s", wUp.Code, wUp.Body.String())
	}

	// DELETE /api/v1/certs/{domain}
	wDel := doRequest(t, routes, "DELETE", "/api/v1/certs/existing.example.com", "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE cert: status=%d body=%s", wDel.Code, wDel.Body.String())
	}

	// POST /api/v1/certs/{domain}/renew with SANs
	wRenew := doRequest(t, routes, "POST", "/api/v1/certs/example.com/renew",
		`{"sans":["example.com","*.example.com"]}`, adminAuth())
	if wRenew.Code != http.StatusOK {
		t.Fatalf("POST renew: status=%d body=%s", wRenew.Code, wRenew.Body.String())
	}
	if len(renewer.calls["example.com"]) != 2 {
		t.Errorf("expected 2 SANs passed to renewer, got %v", renewer.calls["example.com"])
	}

	// POST /api/v1/certs/bulk-renew
	wBulk := doRequest(t, routes, "POST", "/api/v1/certs/bulk-renew",
		`{"domains":["a.example.com","fail.example.com"]}`, adminAuth())
	if wBulk.Code != http.StatusOK {
		t.Fatalf("POST bulk-renew: status=%d body=%s", wBulk.Code, wBulk.Body.String())
	}
	var bulkResp admin.BulkCertRenewResponse
	_ = json.Unmarshal(wBulk.Body.Bytes(), &bulkResp)
	if len(bulkResp.Initiated) != 1 || bulkResp.Initiated[0] != "a.example.com" || bulkResp.Errors["fail.example.com"] == "" {
		t.Errorf("unexpected bulk-renew response: %+v", bulkResp)
	}
}

// --- Shield Asset GET + Preview ---

func TestShield_AssetGetAndPreview(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Shield: &pb.ShieldConfig{
			Enabled: true,
			Theme: &pb.ShieldThemeConfig{
				Title:   "Verification",
				LogoUrl: "/_edge/shield/assets/brand.svg",
				Assets: map[string]*pb.ShieldAsset{
					"brand.svg": {
						ContentType: "image/svg+xml",
						Data:        []byte("<svg></svg>"),
					},
				},
			},
		},
	})
	routes := h.Routes()

	// GET /api/v1/domains/{domain}/shield/assets/{name}
	wAsset := doRequest(t, routes, "GET", "/api/v1/domains/example.com/shield/assets/brand.svg", "", adminAuth())
	if wAsset.Code != http.StatusOK {
		t.Fatalf("GET shield asset: status=%d body=%s", wAsset.Code, wAsset.Body.String())
	}
	if ct := wAsset.Header().Get("Content-Type"); !strings.Contains(ct, "image/svg+xml") {
		t.Errorf("asset Content-Type = %q, want image/svg+xml", ct)
	}
	if wAsset.Body.String() != "<svg></svg>" {
		t.Errorf("asset body = %q", wAsset.Body.String())
	}

	// POST /api/v1/domains/{domain}/shield/preview (challenge + asset URL rewrite)
	wPrev := doRequest(t, routes, "POST", "/api/v1/domains/example.com/shield/preview",
		`{"kind":"challenge","theme":{"title":"Preview Title","logo_url":"/_edge/shield/assets/brand.svg"}}`, adminAuth())
	if wPrev.Code != http.StatusOK {
		t.Fatalf("POST shield preview challenge: status=%d body=%s", wPrev.Code, wPrev.Body.String())
	}
	body := wPrev.Body.String()
	if !strings.Contains(body, "Preview Title") {
		t.Error("preview HTML missing custom title")
	}
	if !strings.Contains(body, "/api/v1/domains/example.com/shield/assets/brand.svg") {
		t.Error("preview HTML did not rewrite /_edge/shield/assets/ URL to admin API asset URL")
	}

	// POST /api/v1/domains/{domain}/shield/preview (429 rate-limit page)
	w429 := doRequest(t, routes, "POST", "/api/v1/domains/example.com/shield/preview",
		`{"kind":"429","theme":{"rate_limit_title":"Slow Down"}}`, adminAuth())
	if w429.Code != http.StatusOK {
		t.Fatalf("POST shield preview 429: status=%d body=%s", w429.Code, w429.Body.String())
	}
	if !strings.Contains(w429.Body.String(), "Slow Down") {
		t.Error("429 preview HTML missing rate_limit_title")
	}
}

// --- Edges, Node Drain Fan-out, Cache Purge Fan-out ---

func TestEdges_NodeDrainAndCachePurgeFanout(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "syd", Location: "Sydney", PublicIp: "198.51.100.1"})

	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	drainCtrl := &mockNodeDrainController{draining: map[string]bool{}}
	purgeFanout := &mockCachePurgeFanout{}

	h := admin.NewHandler(store, proposer,
		admin.WithNodeDrainController(drainCtrl),
		admin.WithCachePurgeFanout(purgeFanout),
	)
	routes := h.Routes()

	// POST /api/v1/nodes/syd/drain
	wSet := doRequest(t, routes, "POST", "/api/v1/nodes/syd/drain", `{"draining":true}`, adminAuth())
	if wSet.Code != http.StatusOK {
		t.Fatalf("POST drain: status=%d body=%s", wSet.Code, wSet.Body.String())
	}

	// GET /api/v1/nodes/syd/drain
	wGetDrain := doRequest(t, routes, "GET", "/api/v1/nodes/syd/drain", "", adminAuth())
	if wGetDrain.Code != http.StatusOK {
		t.Fatalf("GET drain: status=%d body=%s", wGetDrain.Code, wGetDrain.Body.String())
	}
	if !strings.Contains(wGetDrain.Body.String(), `"draining":true`) {
		t.Errorf("expected draining:true, got %s", wGetDrain.Body.String())
	}

	// GET /api/v1/edges/syd reflects draining=true
	wEdge := doRequest(t, routes, "GET", "/api/v1/edges/syd", "", adminAuth())
	if wEdge.Code != http.StatusOK {
		t.Fatalf("GET edge: status=%d body=%s", wEdge.Code, wEdge.Body.String())
	}
	var edge admin.EdgeResponse
	_ = json.Unmarshal(wEdge.Body.Bytes(), &edge)
	if !edge.Draining {
		t.Error("expected edge.Draining=true")
	}

	// PUT /api/v1/edges/syd updates region metadata while preserving network fields
	store.SetEdgeNode(&pb.EdgeNode{
		Id:          "syd",
		Location:    "OldCity",
		PublicIp:    "198.51.100.1",
		PublicIpv6:  "2001:db8::1",
		RaftAddress: "198.51.100.1:4647",
		Continent:   "OC",
		Country:     "AU",
		JoinedAt:    timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
	})
	wUpd := doRequest(t, routes, "PUT", "/api/v1/edges/syd",
		`{"location":"Sydney","continent":"oc","country":"au"}`, adminAuth())
	if wUpd.Code != http.StatusOK {
		t.Fatalf("PUT edge: status=%d body=%s", wUpd.Code, wUpd.Body.String())
	}
	var updEdge admin.EdgeResponse
	_ = json.Unmarshal(wUpd.Body.Bytes(), &updEdge)
	if updEdge.Location != "Sydney" || updEdge.Continent != "OC" || updEdge.Country != "AU" {
		t.Errorf("updated region mismatch: %+v", updEdge)
	}
	if updEdge.PublicIP != "198.51.100.1" || updEdge.PublicIPv6 != "2001:db8::1" || updEdge.RaftAddress != "198.51.100.1:4647" || updEdge.JoinedAt == "" {
		t.Errorf("network identity not preserved: %+v", updEdge)
	}
	entries := proposer.appliedEntries()
	if len(entries) != 2 || entries[0].Type != pb.EntryType_NODE_JOIN || entries[1].Type != pb.EntryType_NODE_JOIN {
		t.Fatalf("expected 2 NODE_JOIN entries (drain + update), got %+v", entries)
	}

	// Validation & RBAC on PUT /api/v1/edges/{id}
	if w := doRequest(t, routes, "PUT", "/api/v1/edges/syd", `{"continent":"XX"}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Errorf("invalid continent: want 400, got %d", w.Code)
	}
	if w := doRequest(t, routes, "PUT", "/api/v1/edges/syd", `{"country":"AUS"}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Errorf("invalid country: want 400, got %d", w.Code)
	}
	if w := doRequest(t, routes, "PUT", "/api/v1/edges/missing", `{"location":"London"}`, adminAuth()); w.Code != http.StatusNotFound {
		t.Errorf("missing edge: want 404, got %d", w.Code)
	}
	if w := doRequest(t, routes, "PUT", "/api/v1/edges/syd", `{"location":"Hack"}`, operatorAuth("example.com")); w.Code != http.StatusForbidden {
		t.Errorf("operator PUT edge: want 403, got %d", w.Code)
	}

	// DELETE /api/v1/edges/syd proposes NODE_LEAVE
	wDelEdge := doRequest(t, routes, "DELETE", "/api/v1/edges/syd", "", adminAuth())
	if wDelEdge.Code != http.StatusOK {
		t.Fatalf("DELETE edge: status=%d body=%s", wDelEdge.Code, wDelEdge.Body.String())
	}
	entries = proposer.appliedEntries()
	if len(entries) != 3 || entries[2].Type != pb.EntryType_NODE_LEAVE {
		t.Fatalf("expected NODE_LEAVE as 3rd entry, got %+v", entries)
	}

	// POST /api/v1/domains/example.com/cache/purge fans out
	wPurge := doRequest(t, routes, "POST", "/api/v1/domains/example.com/cache/purge", "", adminAuth())
	if wPurge.Code != http.StatusOK {
		t.Fatalf("POST cache purge: status=%d body=%s", wPurge.Code, wPurge.Body.String())
	}
	if len(purgeFanout.domains) != 1 || purgeFanout.domains[0] != "example.com" {
		t.Errorf("expected cluster purge fanout for example.com, got %v", purgeFanout.domains)
	}
}

// --- Aurora Maps CRUD & Secrets PUT ---

func TestAuroraMaps_FullCRUD_AndSecretsUpdate(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	secStore, err := secrets.NewStore([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("secrets.NewStore: %v", err)
	}

	h := admin.NewHandler(store, proposer, admin.WithSecretStore(secStore))
	routes := h.Routes()

	// Create aurora map
	wCreate := doRequest(t, routes, "POST", "/api/v1/domains/example.com/aurora-maps",
		`{"name":"redirects","entries":{"/old":"/new"}}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST aurora-maps: status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}
	store.SetAuroraMap(&pb.AuroraMapEntry{
		Id:      "example.com/redirects",
		Domain:  "example.com",
		Name:    "redirects",
		Entries: map[string]string{"/old": "/new"},
	})

	// List & Get
	if w := doRequest(t, routes, "GET", "/api/v1/domains/example.com/aurora-maps", "", adminAuth()); w.Code != http.StatusOK {
		t.Fatalf("GET aurora-maps: status=%d", w.Code)
	}
	if w := doRequest(t, routes, "GET", "/api/v1/domains/example.com/aurora-maps/redirects", "", adminAuth()); w.Code != http.StatusOK {
		t.Fatalf("GET aurora-map: status=%d", w.Code)
	}

	// Update
	wUpd := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/aurora-maps/redirects",
		`{"entries":{"/old":"/v2","/a":"/b"}}`, adminAuth())
	if wUpd.Code != http.StatusOK {
		t.Fatalf("PUT aurora-map: status=%d body=%s", wUpd.Code, wUpd.Body.String())
	}

	// Delete
	wDel := doRequest(t, routes, "DELETE", "/api/v1/domains/example.com/aurora-maps/redirects", "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE aurora-map: status=%d body=%s", wDel.Code, wDel.Body.String())
	}

	// Secrets PUT rotate/update
	wSecCreate := doRequest(t, routes, "POST", "/api/v1/domains/example.com/secrets",
		`{"key":"API_TOKEN","value":"secret-v1"}`, adminAuth())
	if wSecCreate.Code != http.StatusCreated {
		t.Fatalf("POST secret: status=%d body=%s", wSecCreate.Code, wSecCreate.Body.String())
	}
	wSecPut := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/secrets/API_TOKEN",
		`{"value":"secret-v2"}`, adminAuth())
	if wSecPut.Code != http.StatusOK {
		t.Fatalf("PUT secret: status=%d body=%s", wSecPut.Code, wSecPut.Body.String())
	}
}

// --- Nebula New Endpoints (Sites List, Config Enabled Toggle, Retention, GC, Delete Deployment) ---

func TestNebula_SitesListRetentionGCAndDeleteDeployment(t *testing.T) {
	h, store, proposer, ns, _ := newNebulaTestHandler(t, true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "test-site.example.com",
		Origin: "10.0.0.1",
		Nebula: &pb.NebulaConfig{
			Enabled:            true,
			OverlayMode:        true,
			BypassPathPrefixes: []string{"/api/"},
			CurrentManifest:    "manifest-1",
		},
	})
	store.SetNebulaDeployment(&pb.NebulaDeployment{
		SiteId:       "test-site.example.com",
		ManifestHash: "manifest-1",
		FileCount:    1,
		TotalBytes:   12,
		Files: []*pb.NebulaFile{
			{RequestPath: "/index.html", ContentHash: "deadbeef", Size: 12, ContentType: "text/html"},
		},
	})
	store.SetNebulaSiteRetention(&pb.NebulaSiteRetention{
		SiteId: "test-site.example.com",
		Entries: map[string]*pb.NebulaRetentionEntry{
			"deadbeef": {ContentHash: "deadbeef", Size: 12, State: pb.RetentionState_ACTIVE},
			"oldblob":  {ContentHash: "oldblob", Size: 50, State: pb.RetentionState_DEPRECATED},
		},
	})
	_ = ns // store initialized by helper
	routes := h.Routes()

	// GET /api/v1/nebula/sites
	wSites := doRequest(t, routes, "GET", "/api/v1/nebula/sites", "", adminAuth())
	if wSites.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nebula/sites: status=%d body=%s", wSites.Code, wSites.Body.String())
	}
	if !strings.Contains(wSites.Body.String(), "test-site.example.com") {
		t.Errorf("expected test-site.example.com in sites list: %s", wSites.Body.String())
	}

	// PUT /api/v1/sites/{site_id}/nebula/config with enabled=false & bypass_path_prefixes
	wCfg := doRequest(t, routes, "PUT", "/api/v1/sites/test-site.example.com/nebula/config",
		`{"enabled":false,"overlay_mode":true,"bypass_path_prefixes":["/api/","/ws/"]}`, adminAuth())
	if wCfg.Code != http.StatusOK {
		t.Fatalf("PUT nebula config: status=%d body=%s", wCfg.Code, wCfg.Body.String())
	}

	// GET /api/v1/sites/{site_id}/nebula/retention
	wRet := doRequest(t, routes, "GET", "/api/v1/sites/test-site.example.com/nebula/retention", "", adminAuth())
	if wRet.Code != http.StatusOK {
		t.Fatalf("GET retention: status=%d body=%s", wRet.Code, wRet.Body.String())
	}
	if !strings.Contains(wRet.Body.String(), "oldblob") {
		t.Errorf("expected deprecated entry oldblob in retention response: %s", wRet.Body.String())
	}

	// POST /api/v1/sites/{site_id}/nebula/retention/gc
	wGC := doRequest(t, routes, "POST", "/api/v1/sites/test-site.example.com/nebula/retention/gc", "", adminAuth())
	if wGC.Code != http.StatusOK {
		t.Fatalf("POST retention gc: status=%d body=%s", wGC.Code, wGC.Body.String())
	}

	// DELETE /api/v1/sites/{site_id}/nebula/deployment
	wDel := doRequest(t, routes, "DELETE", "/api/v1/sites/test-site.example.com/nebula/deployment", "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE nebula deployment: status=%d body=%s", wDel.Code, wDel.Body.String())
	}
	foundGC, foundDeployClear := false, false
	for _, e := range proposer.appliedEntries() {
		if e.Type == pb.EntryType_NEBULA_RETENTION_GC {
			foundGC = true
		}
		if e.Type == pb.EntryType_NEBULA_DEPLOY {
			foundDeployClear = true
		}
	}
	if !foundGC || !foundDeployClear {
		t.Errorf("expected NEBULA_RETENTION_GC (%v) and NEBULA_DEPLOY clear (%v)", foundGC, foundDeployClear)
	}
}

// --- Audit Middleware + Persistent Audit Store Adapter + GET /api/v1/audit ---

func TestAudit_MutationMiddlewareAndPersistentStore(t *testing.T) {
	persStore, err := audit.Open("", 100)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer func() { _ = persStore.Close() }()

	adapter := admin.NewPersistentAuditStore(persStore)

	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer, admin.WithAuditStore(adapter))
	routes := h.Routes()

	// Perform a mutation (POST /api/v1/domains)
	r := httptest.NewRequest("POST", "/api/v1/domains", strings.NewReader(`{"domain":"audited.example.com","origin":"10.0.0.1"}`))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(admin.SetAuthInfo(r.Context(), *adminAuth()))
	w := httptest.NewRecorder()
	routes.ServeHTTP(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("POST domain: status=%d body=%s", w.Code, w.Body.String())
	}

	// Query GET /api/v1/audit filtered by actor=admin
	wAudit := doRequest(t, routes, "GET", "/api/v1/audit?actor=admin&limit=10", "", adminAuth())
	if wAudit.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/audit: status=%d body=%s", wAudit.Code, wAudit.Body.String())
	}
	var res admin.AuditQueryResult
	if err := json.Unmarshal(wAudit.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal audit query result: %v", err)
	}
	if res.Total < 1 || len(res.Entries) < 1 {
		t.Fatalf("expected >=1 audit entry, got %+v", res)
	}
	if res.Entries[0].User != "admin" || !strings.Contains(res.Entries[0].Action, "POST") || res.Entries[0].Result != "success" {
		t.Errorf("unexpected audit entry: %+v", res.Entries[0])
	}
}

func TestDomains_AutoCreateDYNA_SkipsStaticRecords(t *testing.T) {
	store := config.NewStore()
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:       "example.com",
		PrimaryNs:  "ns1.example.com",
		AdminEmail: "hostmaster@example.com",
		Serial:     1,
	})
	store.SetEdgeNode(&pb.EdgeNode{
		Id:        "edge-us",
		PublicIp:  "198.51.100.1",
		Continent: "NA",
		Country:   "US",
	})
	// Pre-existing static A record on pinned.example.com
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "pinned", Type: pb.DNSRecordType_A, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "203.0.113.50"},
	})
	// Pre-existing static CNAME on alias.example.com
	store.SetDNSRecord(&pb.DNSRecord{
		Zone: "example.com", Name: "alias", Type: pb.DNSRecordType_CNAME, Ttl: 300,
		Rdata: &pb.DNSRecord_Value{Value: "target.example.net."},
	})

	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	// 1. Creating domain for pinned.example.com must NOT propose a DYNA record.
	w1 := doRequest(t, routes, "POST", "/api/v1/domains", `{"domain":"pinned.example.com","origin":"10.0.0.1"}`, adminAuth())
	if w1.Code != http.StatusCreated {
		t.Fatalf("POST pinned domain: status=%d body=%s", w1.Code, w1.Body.String())
	}
	for _, entry := range proposer.appliedEntries() {
		if entry.Type == pb.EntryType_DNS_RECORD_CHANGE {
			t.Fatal("expected autoCreateDYNA to skip when static A record already exists")
		}
	}

	// 2. Creating domain for alias.example.com must NOT propose a DYNA record.
	w2 := doRequest(t, routes, "POST", "/api/v1/domains", `{"domain":"alias.example.com","origin":"10.0.0.1"}`, adminAuth())
	if w2.Code != http.StatusCreated {
		t.Fatalf("POST alias domain: status=%d body=%s", w2.Code, w2.Body.String())
	}
	for _, entry := range proposer.appliedEntries() {
		if entry.Type == pb.EntryType_DNS_RECORD_CHANGE {
			t.Fatal("expected autoCreateDYNA to skip when static CNAME record already exists")
		}
	}

	// 3. Creating domain for fresh.example.com (no static A/AAAA/CNAME) MUST propose DYNA with geo metadata.
	w3 := doRequest(t, routes, "POST", "/api/v1/domains", `{"domain":"fresh.example.com","origin":"10.0.0.1"}`, adminAuth())
	if w3.Code != http.StatusCreated {
		t.Fatalf("POST fresh domain: status=%d body=%s", w3.Code, w3.Body.String())
	}
	foundDYNA := false
	for _, entry := range proposer.appliedEntries() {
		if entry.Type == pb.EntryType_DNS_RECORD_CHANGE {
			var rec pb.DNSRecord
			if err := proto.Unmarshal(entry.Payload, &rec); err != nil {
				t.Fatalf("unmarshal DNSRecord: %v", err)
			}
			if rec.Zone == "example.com" && rec.Name == "fresh" && rec.Type == pb.DNSRecordType_DYNA {
				if dyna := rec.GetDyna(); dyna == nil || len(dyna.Targets) != 1 || len(dyna.Targets[0].Countries) != 1 || dyna.Targets[0].Countries[0] != "US" {
					t.Fatalf("expected DYNA target with edge country metadata, got %+v", dyna)
				}
				foundDYNA = true
			}
		}
	}
	if !foundDYNA {
		t.Fatal("expected autoCreateDYNA to create DYNA record for fresh.example.com")
	}
}
