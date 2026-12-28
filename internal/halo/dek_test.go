package halo

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

type fakeDEKSovStore struct {
	mu      sync.RWMutex
	realms  map[string]*pb.HaloRealm
	allowed map[string]map[string]bool // realmID -> nodeID -> allowed
}

func newFakeDEKSovStore() *fakeDEKSovStore {
	return &fakeDEKSovStore{
		realms:  make(map[string]*pb.HaloRealm),
		allowed: make(map[string]map[string]bool),
	}
}

func (f *fakeDEKSovStore) setRealm(r *pb.HaloRealm, allowedNodes ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.realms[r.Id] = proto.Clone(r).(*pb.HaloRealm)
	m := make(map[string]bool, len(allowedNodes))
	for _, n := range allowedNodes {
		m[n] = true
	}
	f.allowed[r.Id] = m
}

func (f *fakeDEKSovStore) GetHaloRealm(id string) (*pb.HaloRealm, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	r, ok := f.realms[id]
	if !ok {
		return nil, false
	}
	return proto.Clone(r).(*pb.HaloRealm), true
}

func (f *fakeDEKSovStore) ListHaloRealms() []*pb.HaloRealm {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]*pb.HaloRealm, 0, len(f.realms))
	for _, r := range f.realms {
		out = append(out, proto.Clone(r).(*pb.HaloRealm))
	}
	return out
}

func (f *fakeDEKSovStore) IsNodeIDCompliantForHaloRealm(realm *pb.HaloRealm, nodeID string) (bool, config.EffectiveSovereignty) {
	if realm == nil {
		return false, config.EffectiveSovereignty{}
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	m, ok := f.allowed[realm.Id]
	if !ok {
		return true, config.EffectiveSovereignty{}
	}
	return m[nodeID], config.EffectiveSovereignty{Source: config.SovereigntySourceHaloRealm}
}

func makeSelfSignedPeerCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

type fakeRawUserStore struct {
	mu     sync.RWMutex
	users  map[string]*pb.HaloUserRecord
	tokens map[string]*pb.HaloTokenRecord
}

func newFakeRawUserStore() *fakeRawUserStore {
	return &fakeRawUserStore{
		users:  make(map[string]*pb.HaloUserRecord),
		tokens: make(map[string]*pb.HaloTokenRecord),
	}
}

func (f *fakeRawUserStore) setUser(u *pb.HaloUserRecord) {
	f.mu.Lock()
	f.users[u.RealmId+"/"+u.Id] = proto.Clone(u).(*pb.HaloUserRecord)
	f.mu.Unlock()
}

func (f *fakeRawUserStore) GetHaloUserRecord(realmID, userID string) (*pb.HaloUserRecord, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	u, ok := f.users[realmID+"/"+userID]
	if !ok {
		return nil, false
	}
	return proto.Clone(u).(*pb.HaloUserRecord), true
}

func (f *fakeRawUserStore) GetHaloToken(realmID, tokenHash string) (*pb.HaloTokenRecord, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	tok, ok := f.tokens[realmID+"/"+tokenHash]
	if !ok {
		return nil, false
	}
	return proto.Clone(tok).(*pb.HaloTokenRecord), true
}

type recordingProposer struct {
	mu      sync.Mutex
	rawUser *fakeRawUserStore
}

func (p *recordingProposer) Propose(entryType pb.EntryType, msg proto.Message) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rawUser != nil {
		switch entryType {
		case pb.EntryType_HALO_USER_UPSERT:
			if u, ok := msg.(*pb.HaloUserRecord); ok {
				p.rawUser.setUser(u)
			}
		case pb.EntryType_HALO_TOKEN_UPSERT:
			if tok, ok := msg.(*pb.HaloTokenRecord); ok {
				p.rawUser.mu.Lock()
				p.rawUser.tokens[tok.RealmId+"/"+tok.TokenHash] = proto.Clone(tok).(*pb.HaloTokenRecord)
				p.rawUser.mu.Unlock()
			}
		}
	}
	return nil
}

func TestDEK_EnvelopeCrypto_UserTokenAndWebhookSecret(t *testing.T) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		t.Fatalf("rand: %v", err)
	}
	user := &pb.HaloUserRecord{
		Id:           "u-1",
		RealmId:      "realm-eu",
		Username:     "alice",
		Email:        "alice@example.com",
		DisplayName:  "Alice Example",
		PasswordHash: []byte("bcrypt-secret"),
		Roles:        []string{"admin"},
		Groups:       []string{"secops"},
		RealmRole:    "owner",
		SessionEpoch: 2,
		Totp:         &pb.HaloTOTPConfig{Secret: []byte("totp-sec"), Enabled: true, LastUsedStep: 10},
		Passkeys:     []*pb.HaloPasskeyCredential{{Id: "pk-1", SignCount: 4}},
	}

	sealed, err := SealUserRecord(user, dek, 1)
	if err != nil {
		t.Fatalf("SealUserRecord: %v", err)
	}
	if sealed.Username != "" || sealed.Email != "" || sealed.RealmRole != "" || len(sealed.PasswordHash) != 0 || len(sealed.Roles) != 0 || sealed.Totp != nil || len(sealed.Passkeys) != 0 {
		t.Fatalf("sealed user leaked PII/credentials: %+v", sealed)
	}
	if len(sealed.EncryptedPayload) == 0 || sealed.DekVersion != 1 || sealed.SessionEpoch != 2 {
		t.Fatalf("unexpected sealed envelope: %+v", sealed)
	}

	// Cleartext envelope mutations (e.g. excluded leader bumping session_epoch) win on open.
	sealed.SessionEpoch = 5
	sealed.Disabled = true
	sealed.LastLoginAtUnix = 1700000999

	opened, err := OpenUserRecord(sealed, func(realmID string, ver uint32) ([]byte, bool) {
		if realmID == "realm-eu" && ver == 1 {
			return dek, true
		}
		return nil, false
	})
	if err != nil {
		t.Fatalf("OpenUserRecord: %v", err)
	}
	if opened.Username != "alice" || opened.Email != "alice@example.com" || opened.RealmRole != "owner" || !bytes.Equal(opened.PasswordHash, []byte("bcrypt-secret")) {
		t.Fatalf("decrypted PII mismatch: %+v", opened)
	}
	if opened.SessionEpoch != 5 || !opened.Disabled || opened.LastLoginAtUnix != 1700000999 {
		t.Fatalf("cleartext envelope fields were not authoritative: %+v", opened)
	}
	if len(opened.EncryptedPayload) != 0 {
		t.Fatal("opened record retained EncryptedPayload")
	}

	// AAD mismatch (different user ID) must fail decryption.
	tampered := proto.Clone(sealed).(*pb.HaloUserRecord)
	tampered.Id = "u-2"
	if _, err := OpenUserRecord(tampered, func(string, uint32) ([]byte, bool) { return dek, true }); err == nil {
		t.Fatal("expected AAD mismatch error on tampered user id")
	}

	// Token sealing & opening.
	tok := &pb.HaloTokenRecord{
		RealmId:       "realm-eu",
		TokenHash:     "tok-hash-1",
		Purpose:       "invite",
		Username:      "bob",
		DisplayName:   "Bob Example",
		RealmRole:     "admin",
		CreatedBy:     "alice",
		LockUsername:  true,
		Email:         "bob@example.com",
		Roles:         []string{"editor"},
		Groups:        []string{"docs"},
		MetadataJson:  `{"mode":"login","ip":"203.0.113.10","verify_code":"42"}`,
		ExpiresAtUnix: 1700001000,
	}
	sealedTok, err := SealTokenRecord(tok, dek, 1)
	if err != nil {
		t.Fatalf("SealTokenRecord: %v", err)
	}
	if sealedTok.Email != "" || sealedTok.Username != "" || sealedTok.DisplayName != "" || sealedTok.RealmRole != "" || sealedTok.CreatedBy != "" || sealedTok.LockUsername || sealedTok.MetadataJson != "" || len(sealedTok.Roles) != 0 || len(sealedTok.Groups) != 0 || len(sealedTok.EncryptedPayload) == 0 {
		t.Fatalf("sealed token leaked fields: %+v", sealedTok)
	}
	openedTok, err := OpenTokenRecord(sealedTok, func(string, uint32) ([]byte, bool) { return dek, true })
	if err != nil || openedTok.Email != "bob@example.com" || openedTok.Username != "bob" || openedTok.DisplayName != "Bob Example" || openedTok.RealmRole != "admin" || openedTok.CreatedBy != "alice" || !openedTok.LockUsername || openedTok.MetadataJson != tok.MetadataJson || len(openedTok.Roles) != 1 || openedTok.Roles[0] != "editor" {
		t.Fatalf("OpenTokenRecord mismatch: %+v err=%v", openedTok, err)
	}

	// Webhook secret v0 (clusterSecret) & v1 (realm DEK).
	dm, err := NewDEKManager(DEKManagerConfig{DataDir: t.TempDir(), NodeID: "edge-eu-1"})
	if err != nil {
		t.Fatalf("NewDEKManager: %v", err)
	}
	if err := dm.mergeAndPersist("realm-eu", map[uint32][]byte{1: dek}); err != nil {
		t.Fatalf("mergeAndPersist: %v", err)
	}
	clusterSec := []byte("cluster-secret-bytes-0123456789")

	encRealm := &pb.HaloRealm{Id: "realm-eu", EncryptUsersAtRest: true, DekVersion: 1}
	v1CT, err := EncryptWebhookSecret("whsec_abc", encRealm, dm, clusterSec)
	if err != nil || v1CT[0] != webhookSecretV1DEK {
		t.Fatalf("EncryptWebhookSecret v1 = (%v, %v)", v1CT, err)
	}
	got, err := DecryptWebhookSecret(v1CT, encRealm, dm, clusterSec)
	if err != nil || got != "whsec_abc" {
		t.Fatalf("DecryptWebhookSecret v1 = (%q, %v)", got, err)
	}
	if _, err := DecryptWebhookSecret(v1CT, &pb.HaloRealm{Id: "other-realm"}, dm, clusterSec); err == nil {
		t.Fatal("expected AAD mismatch on wrong realm webhook secret")
	}

	plainRealm := &pb.HaloRealm{Id: "realm-plain", EncryptUsersAtRest: false}
	v0CT, err := EncryptWebhookSecret("whsec_xyz", plainRealm, dm, clusterSec)
	if err != nil || v0CT[0] != webhookSecretV0Plain {
		t.Fatalf("EncryptWebhookSecret v0 = (%v, %v)", v0CT, err)
	}
	got, err = DecryptWebhookSecret(v0CT, plainRealm, dm, clusterSec)
	if err != nil || got != "whsec_xyz" {
		t.Fatalf("DecryptWebhookSecret v0 = (%q, %v)", got, err)
	}
}

func TestDEK_Manager_Distribution_Delegation_Purge_And_Reconcile(t *testing.T) {
	sov := newFakeDEKSovStore()
	realm := &pb.HaloRealm{Id: "realm-eu", EncryptUsersAtRest: true, DekVersion: 1}
	sov.setRealm(realm, "eu-1", "eu-2")

	var dmEU1, dmEU2, dmUS *DEKManager
	var srvEU1, srvEU2, srvUS *httptest.Server

	injectCN := func(cn string, next http.HandlerFunc) http.Handler {
		cert := makeSelfSignedPeerCert(t, cn)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
			next(w, r)
		})
	}

	var err error
	dirEU1 := t.TempDir()
	dirEU2 := t.TempDir()
	dirUS := t.TempDir()

	peers := func() []DEKPeer {
		return []DEKPeer{
			{ID: "eu-1", InternalAddr: srvEU1.URL},
			{ID: "eu-2", InternalAddr: srvEU2.URL},
			{ID: "us-1", InternalAddr: srvUS.URL},
		}
	}

	dmEU1, err = NewDEKManager(DEKManagerConfig{DataDir: dirEU1, NodeID: "eu-1", Store: sov, PeersFn: peers})
	if err != nil {
		t.Fatalf("dmEU1: %v", err)
	}
	dmEU2, err = NewDEKManager(DEKManagerConfig{DataDir: dirEU2, NodeID: "eu-2", Store: sov, PeersFn: peers})
	if err != nil {
		t.Fatalf("dmEU2: %v", err)
	}
	dmUS, err = NewDEKManager(DEKManagerConfig{DataDir: dirUS, NodeID: "us-1", Store: sov, PeersFn: peers})
	if err != nil {
		t.Fatalf("dmUS: %v", err)
	}

	srvEU1 = httptest.NewServer(injectCN("eu-2", dmEU1.ServeInternalKey))
	defer srvEU1.Close()
	srvEU2 = httptest.NewServer(injectCN("eu-1", dmEU2.ServeInternalKey))
	defer srvEU2.Close()
	srvUS = httptest.NewServer(injectCN("eu-1", dmUS.ServeInternalKey))
	defer srvUS.Close()

	// Pre-seed a stale key file on excluded us-1 to verify purge.
	stale := make([]byte, 32)
	_ = dmUS.mergeAndPersist("realm-eu", map[uint32][]byte{1: stale})

	// Excluded node (us-1) delegates generation to compliant eu-1 and NEVER receives raw key bytes.
	if err := dmUS.GenerateAndDistribute(context.Background(), realm, 2); err != nil {
		t.Fatalf("delegated GenerateAndDistribute: %v", err)
	}
	k1, ok1 := dmEU1.GetDEK("realm-eu", 2)
	k2, ok2 := dmEU2.GetDEK("realm-eu", 2)
	if !ok1 || !ok2 || !bytes.Equal(k1, k2) {
		t.Fatalf("expected matching v2 DEK on eu-1 (%v) and eu-2 (%v)", ok1, ok2)
	}
	if _, _, okUS := dmUS.ActiveDEK("realm-eu"); okUS {
		t.Fatal("excluded node us-1 must NOT hold any DEK for realm-eu")
	}
	if _, statErr := os.Stat(filepath.Join(dirUS, "halo-keys", "realm-eu.json")); !os.IsNotExist(statErr) {
		t.Fatal("excluded node us-1 key file was not removed")
	}

	// Verify 0600 file permissions and reload on restart.
	fi, err := os.Stat(filepath.Join(dirEU1, "halo-keys", "realm-eu.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key file mode, got %v err=%v", fi.Mode().Perm(), err)
	}
	dmEU1Reload, err := NewDEKManager(DEKManagerConfig{DataDir: dirEU1, NodeID: "eu-1", Store: sov})
	if err != nil {
		t.Fatalf("reload dmEU1: %v", err)
	}
	if kR, ok := dmEU1Reload.GetDEK("realm-eu", 2); !ok || !bytes.Equal(kR, k1) {
		t.Fatal("reloaded DEKManager failed to restore v2 key")
	}

	// GET from excluded peer CN returns 403.
	usCert := makeSelfSignedPeerCert(t, "us-1")
	req := httptest.NewRequest(http.MethodGet, InternalKeysPrefix+"realm-eu", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{usCert}}
	rec := httptest.NewRecorder()
	dmEU1.ServeInternalKey(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for excluded peer CN, got %d", rec.Code)
	}

	// GET without peer cert returns 403.
	reqNoCert := httptest.NewRequest(http.MethodGet, InternalKeysPrefix+"realm-eu", nil)
	recNoCert := httptest.NewRecorder()
	dmEU1.ServeInternalKey(recNoCert, reqNoCert)
	if recNoCert.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing peer CN, got %d", recNoCert.Code)
	}

	// POST /generate response must not leak raw key bytes.
	genReq := httptest.NewRequest(http.MethodPost, InternalKeysPrefix+"realm-eu/generate", strings.NewReader(`{"version":3}`))
	genRec := httptest.NewRecorder()
	dmEU1.ServeInternalKey(genRec, genReq)
	if genRec.Code != http.StatusOK {
		t.Fatalf("POST /generate status = %d body=%s", genRec.Code, genRec.Body.String())
	}
	var genResp map[string]any
	_ = json.Unmarshal(genRec.Body.Bytes(), &genResp)
	if _, leaked := genResp["versions"]; leaked || genResp["dek_version"] != float64(3) {
		t.Fatalf("unexpected /generate response: %+v", genResp)
	}

	// Reconcile pulls missing keys for a newly provisioned compliant node.
	dirEU3 := t.TempDir()
	sov.setRealm(&pb.HaloRealm{Id: "realm-eu", EncryptUsersAtRest: true, DekVersion: 3}, "eu-1", "eu-2", "eu-3")
	dmEU3, _ := NewDEKManager(DEKManagerConfig{DataDir: dirEU3, NodeID: "eu-3", Store: sov, PeersFn: peers})
	dmEU3.Reconcile(context.Background())
	if k3, ok := dmEU3.GetDEK("realm-eu", 3); !ok || len(k3) != 32 {
		t.Fatal("Reconcile failed to pull v3 DEK on compliant node eu-3")
	}

	// Path traversal realm ID rejected.
	travReq := httptest.NewRequest(http.MethodGet, InternalKeysPrefix+"../secret", nil)
	travRec := httptest.NewRecorder()
	dmEU1.ServeInternalKey(travRec, travReq)
	if travRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for path traversal realm id, got %d", travRec.Code)
	}
}

func TestDEK_ExcludedLeaderMutator_And_SovereigntyMiddleware(t *testing.T) {
	sov := newFakeDEKSovStore()
	realm := &pb.HaloRealm{Id: "realm-eu", EncryptUsersAtRest: true, DekVersion: 1}
	sov.setRealm(realm, "eu-1")

	dmEU, err := NewDEKManager(DEKManagerConfig{DataDir: t.TempDir(), NodeID: "eu-1", Store: sov})
	if err != nil {
		t.Fatalf("dmEU: %v", err)
	}
	if err := dmEU.GenerateAndDistribute(context.Background(), realm, 1); err != nil {
		t.Fatalf("GenerateAndDistribute: %v", err)
	}

	rawStore := newFakeRawUserStore()
	proposer := &recordingProposer{rawUser: rawStore}

	// Excluded Raft leader holds NO DEK and NO decrypted PII in its halo.Store.
	leaderStore := NewStore()
	leaderStore.SyncRealm(realm)
	localMut := NewLocalMutator(leaderStore, proposer, func() bool { return true })
	localMut.SetRawStore(rawStore)
	leaderSrv := httptest.NewServer(NewInternalMutateHandler(localMut))
	defer leaderSrv.Close()

	// Compliant follower edge holds DEK and decrypted halo.Store.
	edgeStore := NewStore()
	edgeStore.SetDEKProvider(dmEU.GetDEK)
	edgeStore.SyncRealm(realm)

	remote := NewRemoteMutator(leaderSrv.Client(), func() (string, error) { return leaderSrv.URL, nil })
	remote.SetDEKManager(dmEU)
	remote.SetLocalStore(edgeStore)

	ctx := context.Background()
	user := &pb.HaloUserRecord{
		Id:           "u-1",
		RealmId:      "realm-eu",
		Username:     "alice",
		Email:        "alice@example.com",
		PasswordHash: []byte("pw-hash"),
		Totp:         &pb.HaloTOTPConfig{Secret: []byte("sec"), Enabled: true, LastUsedStep: 1},
		Passkeys:     []*pb.HaloPasskeyCredential{{Id: "cred-1", SignCount: 2}},
		SessionEpoch: 1,
	}
	if err := remote.UpsertUser(ctx, user); err != nil {
		t.Fatalf("remote.UpsertUser: %v", err)
	}

	// Raw Raft store on excluded leader contains ONLY ciphertext!
	storedRaw, ok := rawStore.GetHaloUserRecord("realm-eu", "u-1")
	if !ok || storedRaw.Username != "" || storedRaw.Email != "" || len(storedRaw.EncryptedPayload) == 0 {
		t.Fatalf("raw store leaked plaintext user: %+v", storedRaw)
	}
	if _, leaked := leaderStore.GetUserByID("realm-eu", "u-1"); leaked {
		t.Fatal("excluded leader halo.Store must not hold decrypted PII")
	}

	// Compliant edge decrypts and indexes user.
	edgeStore.SyncUser(storedRaw)
	if u, ok := edgeStore.GetUserByUsername("realm-eu", "alice"); !ok || u.Email != "alice@example.com" {
		t.Fatalf("compliant edge failed to decrypt user: %+v ok=%v", u, ok)
	}

	// Excluded leader can still BumpSessionEpoch & UpdateLastLogin preserving EncryptedPayload!
	newEpoch, err := remote.BumpSessionEpoch(ctx, "realm-eu", "u-1")
	if err != nil || newEpoch != 2 {
		t.Fatalf("BumpSessionEpoch = (%d, %v), want (2, nil)", newEpoch, err)
	}
	if err := remote.UpdateLastLogin(ctx, "realm-eu", "u-1", 1700001234); err != nil {
		t.Fatalf("UpdateLastLogin: %v", err)
	}
	afterMeta, _ := rawStore.GetHaloUserRecord("realm-eu", "u-1")
	if afterMeta.SessionEpoch != 2 || afterMeta.LastLoginAtUnix != 1700001234 || !bytes.Equal(afterMeta.EncryptedPayload, storedRaw.EncryptedPayload) {
		t.Fatalf("excluded leader metadata update corrupted ciphertext: %+v", afterMeta)
	}
	edgeStore.SyncUser(afterMeta)

	// Passkey sign_count & TOTP step updates fall back seamlessly when excluded leader returns dek_unavailable.
	if err := remote.UpdatePasskeySignCount(ctx, "realm-eu", "u-1", "cred-1", 5, 1700001235); err != nil {
		t.Fatalf("UpdatePasskeySignCount via compliant follower: %v", err)
	}
	if err := remote.UpdateTOTPUsedStep(ctx, "realm-eu", "u-1", 9); err != nil {
		t.Fatalf("UpdateTOTPUsedStep via compliant follower: %v", err)
	}
	afterCredRaw, _ := rawStore.GetHaloUserRecord("realm-eu", "u-1")
	edgeStore.SyncUser(afterCredRaw)
	finalUser, _ := edgeStore.GetUserByID("realm-eu", "u-1")
	if finalUser.Passkeys[0].SignCount != 5 || finalUser.Totp.LastUsedStep != 9 || finalUser.SessionEpoch != 2 {
		t.Fatalf("unexpected final user after fallback updates: %+v", finalUser)
	}

	// Verify Middleware sovereignty check returns 451 + X-Flaron-Sovereignty: blocked before endpoints.
	mwStore := NewStore()
	mwStore.Sync("auth.example.com", &pb.HaloConfig{Enabled: true, RealmId: "realm-eu"})
	mwStore.SyncRealm(realm)
	mw := NewMiddleware(mwStore)
	mw.SetSovereigntyChecker(func(r *pb.HaloRealm) (bool, int) {
		if r.Id == "realm-eu" {
			return false, 0 // verify default 451
		}
		return true, 0
	})
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("origin should never be reached on blocked realm")
	}))
	req := httptest.NewRequest(http.MethodGet, "https://auth.example.com"+EndpointWellKnownOIDC, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnavailableForLegalReasons || rec.Header().Get("X-Flaron-Sovereignty") != "blocked" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("sovereignty gate = %d headers=%v", rec.Code, rec.Header())
	}

	// Verify ErrDEKUnavailable error sentinel mapping on direct call to excluded leader.
	if err := localMut.UpdateTOTPUsedStep(ctx, "realm-eu", "u-1", 10); !errors.Is(err, ErrDEKUnavailable) {
		t.Fatalf("expected ErrDEKUnavailable on excluded leader, got %v", err)
	}

	// Verify ConsumeToken on excluded leader returns sealed envelope over HTTP wire
	// (zero plaintext PII leakage) and RemoteMutator decrypts it locally.
	tok := &pb.HaloTokenRecord{
		RealmId:       "realm-eu",
		TokenHash:     "hash-sealed-1",
		Purpose:       "invite",
		Email:         "secret-invite@example.com",
		Roles:         []string{"editor"},
		Groups:        []string{"eu-team"},
		ExpiresAtUnix: time.Now().Add(time.Hour).Unix(),
	}
	if err := remote.UpsertToken(ctx, tok); err != nil {
		t.Fatalf("remote.UpsertToken: %v", err)
	}
	// Hit raw HTTP handler directly to assert wire payload contains NO plaintext Email/Roles/Groups.
	wireReqBody, _ := json.Marshal(MutateRequest{
		Op:            MutateOpConsumeToken,
		RealmID:       "realm-eu",
		Purpose:       "invite",
		TokenHash:     "hash-sealed-1",
		TimestampUnix: time.Now().Unix(),
	})
	wireResp, err := http.Post(leaderSrv.URL+InternalMutatePath, "application/json", bytes.NewReader(wireReqBody))
	if err != nil {
		t.Fatalf("wire consume post: %v", err)
	}
	defer func() { _ = wireResp.Body.Close() }()
	var mr MutateResponse
	if err := json.NewDecoder(wireResp.Body).Decode(&mr); err != nil || !mr.OK {
		t.Fatalf("wire consume resp: ok=%v status=%d err=%v", mr.OK, wireResp.StatusCode, err)
	}
	var wireTok pb.HaloTokenRecord
	if err := proto.Unmarshal(mr.Payload, &wireTok); err != nil {
		t.Fatalf("unmarshal wire token: %v", err)
	}
	if len(wireTok.EncryptedPayload) == 0 || wireTok.Email != "" || len(wireTok.Roles) != 0 || len(wireTok.Groups) != 0 {
		t.Fatalf("wire ConsumeToken leaked plaintext PII: %+v", &wireTok)
	}

	// Re-insert and verify RemoteMutator.ConsumeToken decrypts locally on compliant follower.
	tok.TokenHash = "hash-sealed-2"
	if err := remote.UpsertToken(ctx, tok); err != nil {
		t.Fatalf("remote.UpsertToken 2: %v", err)
	}
	consumed, err := remote.ConsumeToken(ctx, "realm-eu", "invite", "hash-sealed-2", time.Now().Unix())
	if err != nil || consumed.Email != "secret-invite@example.com" || len(consumed.Roles) != 1 || consumed.Roles[0] != "editor" {
		t.Fatalf("RemoteMutator.ConsumeToken decrypt failed: %+v err=%v", consumed, err)
	}

	// Verify UpsertWebhook round-trip through RemoteMutator -> LocalMutator.
	wh := &pb.HaloWebhook{Id: "wh-1", RealmId: "realm-eu", Name: "Sync", Url: "https://hooks.example.com/h", Enabled: true}
	if err := remote.UpsertWebhook(ctx, wh); err != nil {
		t.Fatalf("remote.UpsertWebhook: %v", err)
	}
	if got := leaderStore.ListWebhooks("realm-eu"); len(got) != 1 || got[0].Id != "wh-1" {
		t.Fatalf("expected synced webhook wh-1, got %+v", got)
	}

	// Verify IsAuthenticatedRequest honors sovereignty checker.
	userForAuth := &pb.HaloUserRecord{
		Id:           "u-auth",
		RealmId:      "realm-eu",
		Username:     "authuser",
		PasswordHash: []byte("pw-hash"),
		SessionEpoch: 1,
	}
	mwStore.SyncUser(userForAuth)
	mwStore.Sync("auth.example.com", &pb.HaloConfig{Enabled: true, RealmId: "realm-eu", CookieSigningKey: []byte("0123456789abcdef0123456789abcdef")})
	mwRealm := &pb.HaloRealm{Id: "realm-eu", CookieSigningKey: []byte("0123456789abcdef0123456789abcdef")}
	mwStore.SyncRealm(mwRealm)
	authReq := httptest.NewRequest(http.MethodGet, "https://auth.example.com/resource", nil)
	authReq.AddCookie(&http.Cookie{
		Name: defaultCookieName,
		Value: SignCookieV2(SessionClaimsV2{
			RealmID:      "realm-eu",
			Host:         "auth.example.com",
			UserID:       "u-auth",
			SessionEpoch: 1,
			IssuedAt:     time.Now(),
		}, userForAuth.PasswordHash, mwRealm.CookieSigningKey),
	})
	if mw.IsAuthenticatedRequest(authReq) {
		t.Fatal("IsAuthenticatedRequest must return false when sovereignty blocks realm")
	}
}

func TestDEK_PutCompliance_Conflict_OrphanPurge_And_GenerateRetry(t *testing.T) {
	sov := newFakeDEKSovStore()
	realm := &pb.HaloRealm{Id: "realm-eu", EncryptUsersAtRest: true, DekVersion: 1}
	sov.setRealm(realm, "eu-1", "eu-2")

	dir1 := t.TempDir()
	dm, err := NewDEKManager(DEKManagerConfig{DataDir: dir1, NodeID: "eu-1", Store: sov})
	if err != nil {
		t.Fatalf("NewDEKManager: %v", err)
	}
	v1 := bytes.Repeat([]byte{0x11}, 32)
	v1Diff := bytes.Repeat([]byte{0x22}, 32)
	if err := dm.mergeAndPersist("realm-eu", map[uint32][]byte{1: v1}); err != nil {
		t.Fatalf("seed v1: %v", err)
	}

	makePut := func(peerCN string, key []byte) *httptest.ResponseRecorder {
		body, _ := json.Marshal(dekFilePayload{
			RealmID:  "realm-eu",
			Versions: encodeDEKVersions(map[uint32][]byte{1: key}),
		})
		req := httptest.NewRequest(http.MethodPut, InternalKeysPrefix+"realm-eu", bytes.NewReader(body))
		if peerCN != "" {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{makeSelfSignedPeerCert(t, peerCN)}}
		}
		rec := httptest.NewRecorder()
		dm.ServeInternalKey(rec, req)
		return rec
	}

	// PUT from missing/excluded peer CN -> 403.
	if rec := makePut("", v1); rec.Code != http.StatusForbidden {
		t.Fatalf("PUT without peer CN = %d, want 403", rec.Code)
	}
	if rec := makePut("us-1", v1); rec.Code != http.StatusForbidden {
		t.Fatalf("PUT from excluded peer CN = %d, want 403", rec.Code)
	}
	// Idempotent PUT with identical bytes -> 200.
	if rec := makePut("eu-2", v1); rec.Code != http.StatusOK {
		t.Fatalf("idempotent PUT = %d, want 200", rec.Code)
	}
	// Conflicting PUT with different bytes for existing version -> 409.
	if rec := makePut("eu-2", v1Diff); rec.Code != http.StatusConflict {
		t.Fatalf("conflicting PUT = %d, want 409", rec.Code)
	}
	// Duplicate POST /generate for existing version -> 409.
	genReq := httptest.NewRequest(http.MethodPost, InternalKeysPrefix+"realm-eu/generate", strings.NewReader(`{"version":1}`))
	genRec := httptest.NewRecorder()
	dm.ServeInternalKey(genRec, genReq)
	if genRec.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /generate = %d, want 409", genRec.Code)
	}

	// Reconcile purges orphan local DEKs for deleted realms (RAM + disk).
	_ = dm.mergeAndPersist("realm-orphan", map[uint32][]byte{1: v1})
	dm.Reconcile(context.Background())
	if _, _, ok := dm.ActiveDEK("realm-orphan"); ok {
		t.Fatal("Reconcile did not purge orphan realm key from RAM")
	}
	if _, err := os.Stat(filepath.Join(dir1, "halo-keys", "realm-orphan.json")); !os.IsNotExist(err) {
		t.Fatal("Reconcile did not remove orphan realm key file from disk")
	}

	// GenerateAndDistribute retries 404 from compliant peer (replication race).
	var calls int
	retrySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"realm_id":"realm-eu","dek_version":2}`))
	}))
	defer retrySrv.Close()
	excludedDM, err := NewDEKManager(DEKManagerConfig{
		DataDir: t.TempDir(),
		NodeID:  "us-1",
		Store:   sov,
		PeersFn: func() []DEKPeer { return []DEKPeer{{ID: "eu-1", InternalAddr: retrySrv.URL}} },
	})
	if err != nil {
		t.Fatalf("excludedDM: %v", err)
	}
	if err := excludedDM.GenerateAndDistribute(context.Background(), realm, 2); err != nil {
		t.Fatalf("GenerateAndDistribute retry failed: %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected 3 attempts (2x 404 + 200), got %d", calls)
	}
}
