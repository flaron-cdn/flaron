package cluster_test

import (
	"bytes"
	"io"
	"log/slog"
	"testing"

	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
)

type memSnapshotSink struct {
	bytes.Buffer
}

func (m *memSnapshotSink) ID() string    { return "mem-snap" }
func (m *memSnapshotSink) Cancel() error { return nil }
func (m *memSnapshotSink) Close() error  { return nil }

func applyTestEntry(t *testing.T, fsm *cluster.FSM, idx uint64, typ pb.EntryType, msg proto.Message) error {
	t.Helper()
	payload, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	data, err := proto.Marshal(&pb.RaftLogEntry{Type: typ, Payload: payload})
	if err != nil {
		t.Fatalf("marshal log entry: %v", err)
	}
	res := fsm.Apply(&raft.Log{Index: idx, Data: data})
	if res == nil {
		return nil
	}
	if err, ok := res.(error); ok {
		return err
	}
	t.Fatalf("unexpected Apply return type %T", res)
	return nil
}

func TestFSM_HaloAAAAndShieldPPIssuer_ApplyCallbacksAndSnapshot(t *testing.T) {
	store := config.NewStore()
	fsm := cluster.NewFSM(store, slog.New(slog.NewTextHandler(io.Discard, nil)))

	var realmCalls, userCalls, tokenCalls, provCalls, ppCalls int
	fsm.SetHaloRealmChangeFunc(func() { realmCalls++ })
	fsm.SetHaloUserChangeFunc(func() { userCalls++ })
	fsm.SetHaloTokenChangeFunc(func() { tokenCalls++ })
	fsm.SetHaloEmailProviderChangeFunc(func() { provCalls++ })
	fsm.SetShieldPPIssuerChangeFunc(func() { ppCalls++ })

	// 1. Upsert all 5 buckets
	if err := applyTestEntry(t, fsm, 1, pb.EntryType_HALO_EMAIL_PROVIDER_UPSERT, &pb.HaloEmailProvider{
		Id:           "prov-ses",
		Name:         "SES Primary",
		ProviderType: "ses",
		FromAddress:  "noreply@example.com",
		AwsRegion:    "ap-southeast-2",
	}); err != nil {
		t.Fatalf("HALO_EMAIL_PROVIDER_UPSERT: %v", err)
	}
	if err := applyTestEntry(t, fsm, 2, pb.EntryType_HALO_REALM_UPSERT, &pb.HaloRealm{
		Id:              "main",
		DisplayName:     "Main Realm",
		EmailProviderId: "prov-ses",
	}); err != nil {
		t.Fatalf("HALO_REALM_UPSERT: %v", err)
	}
	if err := applyTestEntry(t, fsm, 3, pb.EntryType_HALO_USER_UPSERT, &pb.HaloUserRecord{
		Id:       "u1",
		RealmId:  "main",
		Username: "alice",
		Email:    "alice@example.com",
	}); err != nil {
		t.Fatalf("HALO_USER_UPSERT: %v", err)
	}
	if err := applyTestEntry(t, fsm, 4, pb.EntryType_HALO_TOKEN_UPSERT, &pb.HaloTokenRecord{
		RealmId:       "main",
		TokenHash:     "th1",
		Purpose:       "verify",
		UserId:        "u1",
		ExpiresAtUnix: 1900000000,
	}); err != nil {
		t.Fatalf("HALO_TOKEN_UPSERT: %v", err)
	}
	if err := applyTestEntry(t, fsm, 5, pb.EntryType_SHIELD_PP_ISSUER_UPSERT, &pb.ShieldPrivacyPassIssuer{
		KeyId:            "pp-k1",
		RsaPrivateKeyDer: []byte{1, 2},
		RsaPublicKeyDer:  []byte{3, 4},
		TokenKeyId:       []byte{5, 6},
		Primary:          true,
	}); err != nil {
		t.Fatalf("SHIELD_PP_ISSUER_UPSERT: %v", err)
	}

	if provCalls != 1 || realmCalls != 1 || userCalls != 1 || tokenCalls != 1 || ppCalls != 1 {
		t.Fatalf("callback counts after upserts = prov:%d realm:%d user:%d token:%d pp:%d, want all 1",
			provCalls, realmCalls, userCalls, tokenCalls, ppCalls)
	}

	// Verify CreatedAtUnix preserved on subsequent update
	origRealm, ok := store.GetHaloRealm("main")
	if !ok || origRealm.CreatedAtUnix == 0 {
		t.Fatalf("expected non-zero CreatedAtUnix on realm: %+v", origRealm)
	}
	if err := applyTestEntry(t, fsm, 6, pb.EntryType_HALO_REALM_UPSERT, &pb.HaloRealm{
		Id:          "main",
		DisplayName: "Main Realm v2",
	}); err != nil {
		t.Fatalf("HALO_REALM_UPSERT v2: %v", err)
	}
	updRealm, _ := store.GetHaloRealm("main")
	if updRealm.CreatedAtUnix != origRealm.CreatedAtUnix || updRealm.DisplayName != "Main Realm v2" {
		t.Fatalf("expected CreatedAtUnix preserved (%d vs %d), display_name=%q",
			updRealm.CreatedAtUnix, origRealm.CreatedAtUnix, updRealm.DisplayName)
	}

	// 2. Snapshot -> Restore into fresh FSM & verify callbacks fire
	snapObj, err := fsm.Snapshot()
	if err != nil {
		t.Fatalf("FSM Snapshot: %v", err)
	}
	sink := &memSnapshotSink{}
	if err := snapObj.Persist(sink); err != nil {
		t.Fatalf("Snapshot Persist: %v", err)
	}

	store2 := config.NewStore()
	fsm2 := cluster.NewFSM(store2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var rRealm, rUser, rToken, rProv, rPP int
	fsm2.SetHaloRealmChangeFunc(func() { rRealm++ })
	fsm2.SetHaloUserChangeFunc(func() { rUser++ })
	fsm2.SetHaloTokenChangeFunc(func() { rToken++ })
	fsm2.SetHaloEmailProviderChangeFunc(func() { rProv++ })
	fsm2.SetShieldPPIssuerChangeFunc(func() { rPP++ })

	if err := fsm2.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatalf("FSM Restore: %v", err)
	}
	if rRealm != 1 || rUser != 1 || rToken != 1 || rProv != 1 || rPP != 1 {
		t.Fatalf("restore callback counts = realm:%d user:%d token:%d prov:%d pp:%d, want all 1",
			rRealm, rUser, rToken, rProv, rPP)
	}
	if _, ok := store2.GetHaloRealm("main"); !ok {
		t.Fatal("restored FSM missing realm main")
	}
	if _, ok := store2.GetHaloUserRecord("main", "u1"); !ok {
		t.Fatal("restored FSM missing user main/u1")
	}
	if _, ok := store2.GetHaloToken("main", "th1"); !ok {
		t.Fatal("restored FSM missing token main/th1")
	}
	if _, ok := store2.GetHaloEmailProvider("prov-ses"); !ok {
		t.Fatal("restored FSM missing email provider prov-ses")
	}
	if iss := store2.GetShieldPPIssuer(); iss == nil || iss.KeyId != "pp-k1" {
		t.Fatalf("restored FSM missing Shield PP issuer: %+v", iss)
	}

	// 3. Deletes on restored FSM
	if err := applyTestEntry(t, fsm2, 7, pb.EntryType_HALO_TOKEN_DELETE, &pb.HaloTokenRecord{RealmId: "main", TokenHash: "th1"}); err != nil {
		t.Fatalf("HALO_TOKEN_DELETE: %v", err)
	}
	if err := applyTestEntry(t, fsm2, 8, pb.EntryType_HALO_USER_DELETE, &pb.HaloUserRecord{RealmId: "main", Id: "u1"}); err != nil {
		t.Fatalf("HALO_USER_DELETE: %v", err)
	}
	if err := applyTestEntry(t, fsm2, 9, pb.EntryType_HALO_REALM_DELETE, &pb.HaloRealm{Id: "main"}); err != nil {
		t.Fatalf("HALO_REALM_DELETE: %v", err)
	}
	if err := applyTestEntry(t, fsm2, 10, pb.EntryType_HALO_EMAIL_PROVIDER_DELETE, &pb.HaloEmailProvider{Id: "prov-ses"}); err != nil {
		t.Fatalf("HALO_EMAIL_PROVIDER_DELETE: %v", err)
	}
	if _, ok := store2.GetHaloToken("main", "th1"); ok {
		t.Fatal("token should be deleted")
	}
	if _, ok := store2.GetHaloUserRecord("main", "u1"); ok {
		t.Fatal("user should be deleted")
	}
	if _, ok := store2.GetHaloRealm("main"); ok {
		t.Fatal("realm should be deleted")
	}
	if _, ok := store2.GetHaloEmailProvider("prov-ses"); ok {
		t.Fatal("email provider should be deleted")
	}

	// 4. Validation errors on missing keys
	if err := applyTestEntry(t, fsm2, 11, pb.EntryType_HALO_REALM_UPSERT, &pb.HaloRealm{}); err == nil {
		t.Fatal("expected error for halo realm missing id")
	}
	if err := applyTestEntry(t, fsm2, 12, pb.EntryType_HALO_USER_UPSERT, &pb.HaloUserRecord{Id: "u2"}); err == nil {
		t.Fatal("expected error for halo user missing realm_id")
	}
	if err := applyTestEntry(t, fsm2, 13, pb.EntryType_HALO_TOKEN_UPSERT, &pb.HaloTokenRecord{RealmId: "main"}); err == nil {
		t.Fatal("expected error for halo token missing token_hash")
	}
	if err := applyTestEntry(t, fsm2, 14, pb.EntryType_SHIELD_PP_ISSUER_UPSERT, &pb.ShieldPrivacyPassIssuer{}); err == nil {
		t.Fatal("expected error for shield pp issuer missing key_id")
	}
}
