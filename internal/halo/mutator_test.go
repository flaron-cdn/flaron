package halo

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

type fakeProposer struct {
	mu      sync.Mutex
	entries []pb.EntryType
	err     error
}

func (f *fakeProposer) Propose(entryType pb.EntryType, _ proto.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.entries = append(f.entries, entryType)
	return nil
}

func TestMutator_LocalAndRemoteRoundTrip(t *testing.T) {
	store := NewStore()
	proposer := &fakeProposer{}
	local := NewLocalMutator(store, proposer, func() bool { return true })

	srv := httptest.NewServer(NewInternalMutateHandler(local))
	defer srv.Close()

	remote := NewRemoteMutator(srv.Client(), func() (string, error) { return srv.URL, nil })
	ctx := context.Background()

	// 1. ApplyRealm + UpsertUser + UpsertToken over HTTP mTLS handler
	if err := remote.ApplyRealm(ctx, &pb.HaloRealm{Id: "r1", DisplayName: "Remote Realm"}); err != nil {
		t.Fatalf("ApplyRealm: %v", err)
	}
	if err := remote.UpsertUser(ctx, &pb.HaloUserRecord{
		Id:       "u1",
		RealmId:  "r1",
		Username: "alice",
		Totp:     &pb.HaloTOTPConfig{Secret: []byte("sec"), Enabled: true, LastUsedStep: 100},
		Passkeys: []*pb.HaloPasskeyCredential{{Id: "cred-1", SignCount: 5}},
	}); err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	if err := remote.UpsertToken(ctx, &pb.HaloTokenRecord{
		RealmId:   "r1",
		TokenHash: "hash1",
		Purpose:   "verify",
		UserId:    "u1",
	}); err != nil {
		t.Fatalf("UpsertToken: %v", err)
	}

	// 2. Atomic read-modify-write user transitions & replay/cloning conflict guards
	epoch, err := remote.BumpSessionEpoch(ctx, "r1", "u1")
	if err != nil || epoch != 1 {
		t.Fatalf("BumpSessionEpoch = (%d, %v), want (1, nil)", epoch, err)
	}

	if err := remote.UpdatePasskeySignCount(ctx, "r1", "u1", "cred-1", 6, 1700000100); err != nil {
		t.Fatalf("UpdatePasskeySignCount valid: %v", err)
	}
	if err := remote.UpdatePasskeySignCount(ctx, "r1", "u1", "cred-1", 6, 1700000101); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("UpdatePasskeySignCount replay: want ErrMutatorConflict, got %v", err)
	}

	if err := remote.UpdateTOTPUsedStep(ctx, "r1", "u1", 101); err != nil {
		t.Fatalf("UpdateTOTPUsedStep valid: %v", err)
	}
	if err := remote.UpdateTOTPUsedStep(ctx, "r1", "u1", 101); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("UpdateTOTPUsedStep replay: want ErrMutatorConflict, got %v", err)
	}

	if err := remote.UpdateLastLogin(ctx, "r1", "u1", 1700000200); err != nil {
		t.Fatalf("UpdateLastLogin: %v", err)
	}

	u, ok := store.GetUserByID("r1", "u1")
	if !ok || u.SessionEpoch != 1 || u.Passkeys[0].SignCount != 6 || u.Totp.LastUsedStep != 101 || u.LastLoginAtUnix != 1700000200 {
		t.Fatalf("unexpected user after atomic mutations: %+v", u)
	}

	// 3. DeleteToken + DeleteUser
	if err := remote.DeleteToken(ctx, "r1", "hash1"); err != nil {
		t.Fatalf("DeleteToken: %v", err)
	}
	if err := remote.DeleteUser(ctx, "r1", "u1"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, err := remote.BumpSessionEpoch(ctx, "r1", "u1"); !errors.Is(err, ErrMutatorNotFound) {
		t.Fatalf("BumpSessionEpoch deleted user: want ErrMutatorNotFound, got %v", err)
	}

	// 4. Not-leader returns 503 -> ErrMutatorNotLeader
	followerLocal := NewLocalMutator(store, proposer, func() bool { return false })
	followerSrv := httptest.NewServer(NewInternalMutateHandler(followerLocal))
	defer followerSrv.Close()
	followerRemote := NewRemoteMutator(followerSrv.Client(), func() (string, error) { return followerSrv.URL, nil })
	if err := followerRemote.DeleteUser(ctx, "r1", "u1"); !errors.Is(err, ErrMutatorNotLeader) {
		t.Fatalf("follower mutate: want ErrMutatorNotLeader, got %v", err)
	}

	// 5. RoutingMutator picks local on leader and remote on follower
	isLeader := false
	router := NewRoutingMutator(func() bool { return isLeader }, followerLocal, remote)
	if err := router.ApplyRealm(ctx, &pb.HaloRealm{Id: "r2", DisplayName: "Routed"}); err != nil {
		t.Fatalf("RoutingMutator follower->remote failed: %v", err)
	}
	if _, ok := store.GetRealm("r2"); !ok {
		t.Fatal("expected routed realm r2 stored on leader")
	}

	// 6. Non-POST rejected with 405
	recMethod := httptest.NewRecorder()
	NewInternalMutateHandler(local).ServeHTTP(recMethod, httptest.NewRequest(http.MethodGet, InternalMutatePath, nil))
	if recMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET internal mutate: want 405, got %d", recMethod.Code)
	}
}

func TestMutator_ConsumeToken_Atomic_And_UpsertUser_Guards(t *testing.T) {
	store := NewStore()
	proposer := &fakeProposer{}
	local := NewLocalMutator(store, proposer, func() bool { return true })
	srv := httptest.NewServer(NewInternalMutateHandler(local))
	defer srv.Close()
	remote := NewRemoteMutator(srv.Client(), func() (string, error) { return srv.URL, nil })
	ctx := context.Background()

	// 1. Seed a single-use token and verify wrong purpose / expired / atomic consume
	const nowUnix = 1700000500
	if err := remote.UpsertToken(ctx, &pb.HaloTokenRecord{
		RealmId:       "r1",
		TokenHash:     "tok-1",
		Purpose:       "reset",
		UserId:        "u1",
		ExpiresAtUnix: nowUnix + 600,
	}); err != nil {
		t.Fatalf("UpsertToken: %v", err)
	}

	// Wrong purpose -> ErrMutatorConflict and token must remain unconsumed.
	if _, err := remote.ConsumeToken(ctx, "r1", "magic_link", "tok-1", nowUnix); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("ConsumeToken wrong purpose: want ErrMutatorConflict, got %v", err)
	}
	// Expired -> ErrMutatorConflict.
	if _, err := remote.ConsumeToken(ctx, "r1", "reset", "tok-1", nowUnix+601); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("ConsumeToken expired: want ErrMutatorConflict, got %v", err)
	}

	// Concurrent atomic consume: exactly 1 of 12 goroutines wins; rest get ErrMutatorNotFound.
	const workers = 12
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	notFound := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := local.ConsumeToken(ctx, "r1", "reset", "tok-1", nowUnix)
			mu.Lock()
			defer mu.Unlock()
			if err == nil && tok != nil && tok.UserId == "u1" {
				wins++
			} else if errors.Is(err, ErrMutatorNotFound) {
				notFound++
			} else {
				t.Errorf("unexpected ConsumeToken outcome: tok=%+v err=%v", tok, err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || notFound != workers-1 {
		t.Fatalf("concurrent ConsumeToken: wins=%d notFound=%d, want 1 and %d", wins, notFound, workers-1)
	}

	// Remote consume round-trip returns consumed record and second call returns ErrMutatorNotFound.
	if err := remote.UpsertToken(ctx, &pb.HaloTokenRecord{
		RealmId:       "r1",
		TokenHash:     "tok-2",
		Purpose:       "invite",
		Email:         "bob@example.com",
		ExpiresAtUnix: nowUnix + 3600,
	}); err != nil {
		t.Fatalf("UpsertToken tok-2: %v", err)
	}
	consumed, err := remote.ConsumeToken(ctx, "r1", "invite", "tok-2", nowUnix)
	if err != nil || consumed == nil || consumed.Email != "bob@example.com" {
		t.Fatalf("remote ConsumeToken = (%+v, %v), want bob@example.com", consumed, err)
	}
	if _, err := remote.ConsumeToken(ctx, "r1", "invite", "tok-2", nowUnix); !errors.Is(err, ErrMutatorNotFound) {
		t.Fatalf("remote ConsumeToken replay: want ErrMutatorNotFound, got %v", err)
	}

	// 2. UpsertUser uniqueness + monotonic security counter guards.
	baseUser := &pb.HaloUserRecord{
		Id:           "u1",
		RealmId:      "r1",
		Username:     "Alice",
		Email:        "Alice@Example.com",
		SessionEpoch: 3,
		Totp:         &pb.HaloTOTPConfig{Secret: []byte("totp-secret-1"), Enabled: true, LastUsedStep: 200},
		Passkeys:     []*pb.HaloPasskeyCredential{{Id: "pk-1", SignCount: 10}},
	}
	if err := local.UpsertUser(ctx, baseUser); err != nil {
		t.Fatalf("UpsertUser base: %v", err)
	}
	// Duplicate username/email for different user ID rejected (case-insensitive).
	if err := local.UpsertUser(ctx, &pb.HaloUserRecord{Id: "u2", RealmId: "r1", Username: "alice", Email: "other@example.com"}); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("duplicate username: want ErrMutatorConflict, got %v", err)
	}
	if err := local.UpsertUser(ctx, &pb.HaloUserRecord{Id: "u2", RealmId: "r1", Username: "bob", Email: "alice@example.com"}); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("duplicate email: want ErrMutatorConflict, got %v", err)
	}
	// SessionEpoch rollback rejected.
	staleEpoch := proto.Clone(baseUser).(*pb.HaloUserRecord)
	staleEpoch.SessionEpoch = 2
	if err := local.UpsertUser(ctx, staleEpoch); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("session_epoch rollback: want ErrMutatorConflict, got %v", err)
	}
	// TOTP LastUsedStep rollback rejected when secret unchanged.
	staleTOTP := proto.Clone(baseUser).(*pb.HaloUserRecord)
	staleTOTP.Totp.LastUsedStep = 199
	if err := local.UpsertUser(ctx, staleTOTP); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("totp last_used_step rollback: want ErrMutatorConflict, got %v", err)
	}
	// Passkey SignCount rollback rejected.
	stalePK := proto.Clone(baseUser).(*pb.HaloUserRecord)
	stalePK.Passkeys[0].SignCount = 9
	if err := local.UpsertUser(ctx, stalePK); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("passkey sign_count rollback: want ErrMutatorConflict, got %v", err)
	}
	// Non-decreasing update for same user succeeds.
	okUpdate := proto.Clone(baseUser).(*pb.HaloUserRecord)
	okUpdate.DisplayName = "Alice Updated"
	if err := local.UpsertUser(ctx, okUpdate); err != nil {
		t.Fatalf("valid same-user UpsertUser failed: %v", err)
	}
}
