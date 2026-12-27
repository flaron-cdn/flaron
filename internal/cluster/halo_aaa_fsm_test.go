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

func TestFSM_HaloOIDCClient_ApplyCallbacksSnapshotDeleteAndRealmCascade(t *testing.T) {
	store := config.NewStore()
	fsm := cluster.NewFSM(store, slog.New(slog.NewTextHandler(io.Discard, nil)))

	var oidcCalls int
	fsm.SetHaloOIDCClientChangeFunc(func() { oidcCalls++ })

	// Upsert realms and OIDC clients across two realms
	if err := applyTestEntry(t, fsm, 1, pb.EntryType_HALO_REALM_UPSERT, &pb.HaloRealm{Id: "main", DisplayName: "Main"}); err != nil {
		t.Fatalf("HALO_REALM_UPSERT main: %v", err)
	}
	if err := applyTestEntry(t, fsm, 2, pb.EntryType_HALO_REALM_UPSERT, &pb.HaloRealm{Id: "other", DisplayName: "Other"}); err != nil {
		t.Fatalf("HALO_REALM_UPSERT other: %v", err)
	}
	if err := applyTestEntry(t, fsm, 3, pb.EntryType_HALO_OIDC_CLIENT_UPSERT, &pb.HaloOIDCClient{
		ClientId:               "web-app",
		RealmId:                "main",
		Name:                   "Web App",
		Enabled:                true,
		Public:                 true,
		RedirectUris:           []string{"https://app.example.com/callback"},
		PostLogoutRedirectUris: []string{"https://app.example.com/"},
		AllowedScopes:          []string{"openid", "profile", "email"},
		RequirePkce:            true,
		IdTokenAlg:             "RS256",
		AccessTokenTtlSeconds:  900,
		RefreshTokenTtlDays:    30,
	}); err != nil {
		t.Fatalf("HALO_OIDC_CLIENT_UPSERT web-app: %v", err)
	}
	if err := applyTestEntry(t, fsm, 4, pb.EntryType_HALO_OIDC_CLIENT_UPSERT, &pb.HaloOIDCClient{
		ClientId:     "cli-app",
		RealmId:      "main",
		Name:         "CLI App",
		Enabled:      true,
		RedirectUris: []string{"http://127.0.0.1:8080/cb"},
	}); err != nil {
		t.Fatalf("HALO_OIDC_CLIENT_UPSERT cli-app: %v", err)
	}
	if err := applyTestEntry(t, fsm, 5, pb.EntryType_HALO_OIDC_CLIENT_UPSERT, &pb.HaloOIDCClient{
		ClientId:     "other-app",
		RealmId:      "other",
		Name:         "Other App",
		Enabled:      true,
		RedirectUris: []string{"https://other.example.com/cb"},
	}); err != nil {
		t.Fatalf("HALO_OIDC_CLIENT_UPSERT other-app: %v", err)
	}
	if oidcCalls != 3 {
		t.Fatalf("oidcCalls after 3 upserts = %d, want 3", oidcCalls)
	}

	// Verify ListHaloOIDCClients sorting and realm filtering
	all := store.ListHaloOIDCClients("")
	if len(all) != 3 {
		t.Fatalf("ListHaloOIDCClients(\"\") len = %d, want 3", len(all))
	}
	if all[0].RealmId != "main" || all[0].ClientId != "cli-app" ||
		all[1].RealmId != "main" || all[1].ClientId != "web-app" ||
		all[2].RealmId != "other" || all[2].ClientId != "other-app" {
		t.Fatalf("unexpected sort order: %+v", all)
	}
	mainOnly := store.ListHaloOIDCClients("main")
	if len(mainOnly) != 2 {
		t.Fatalf("ListHaloOIDCClients(\"main\") len = %d, want 2", len(mainOnly))
	}

	// Verify CreatedAtUnix preserved on subsequent update even if payload sets a different value
	origClient, ok := store.GetHaloOIDCClient("main", "web-app")
	if !ok || origClient.CreatedAtUnix == 0 || origClient.UpdatedAtUnix == 0 {
		t.Fatalf("expected non-zero timestamps on client: %+v", origClient)
	}
	if err := applyTestEntry(t, fsm, 6, pb.EntryType_HALO_OIDC_CLIENT_UPSERT, &pb.HaloOIDCClient{
		ClientId:      "web-app",
		RealmId:       "main",
		Name:          "Web App v2",
		Enabled:       true,
		CreatedAtUnix: origClient.CreatedAtUnix + 100,
	}); err != nil {
		t.Fatalf("HALO_OIDC_CLIENT_UPSERT v2: %v", err)
	}
	updClient, ok := store.GetHaloOIDCClient("main", "web-app")
	if !ok {
		t.Fatal("missing updated client")
	}
	if updClient.CreatedAtUnix != origClient.CreatedAtUnix || updClient.Name != "Web App v2" {
		t.Fatalf("expected CreatedAtUnix preserved (%d vs %d), name=%q",
			updClient.CreatedAtUnix, origClient.CreatedAtUnix, updClient.Name)
	}
	if updClient.UpdatedAtUnix < origClient.UpdatedAtUnix {
		t.Fatalf("expected UpdatedAtUnix >= %d, got %d", origClient.UpdatedAtUnix, updClient.UpdatedAtUnix)
	}

	// Snapshot -> Restore into fresh FSM & verify callback fires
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
	var restoredCalls int
	fsm2.SetHaloOIDCClientChangeFunc(func() { restoredCalls++ })

	if err := fsm2.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatalf("FSM Restore: %v", err)
	}
	if restoredCalls != 1 {
		t.Fatalf("restore oidc callback count = %d, want 1", restoredCalls)
	}
	if got, ok := store2.GetHaloOIDCClient("main", "web-app"); !ok || got.Name != "Web App v2" {
		t.Fatalf("restored FSM missing/mismatch web-app: ok=%v got=%+v", ok, got)
	}
	if len(store2.ListHaloOIDCClients("")) != 3 {
		t.Fatalf("restored FSM client count = %d, want 3", len(store2.ListHaloOIDCClients("")))
	}

	// Explicit client delete
	if err := applyTestEntry(t, fsm2, 7, pb.EntryType_HALO_OIDC_CLIENT_DELETE, &pb.HaloOIDCClient{
		RealmId:  "main",
		ClientId: "cli-app",
	}); err != nil {
		t.Fatalf("HALO_OIDC_CLIENT_DELETE: %v", err)
	}
	if restoredCalls != 2 {
		t.Fatalf("oidc callback count after delete = %d, want 2", restoredCalls)
	}
	if _, ok := store2.GetHaloOIDCClient("main", "cli-app"); ok {
		t.Fatal("cli-app should be deleted")
	}

	// Realm delete cascades to its remaining OIDC clients and fires callback
	if err := applyTestEntry(t, fsm2, 8, pb.EntryType_HALO_REALM_DELETE, &pb.HaloRealm{Id: "main"}); err != nil {
		t.Fatalf("HALO_REALM_DELETE main: %v", err)
	}
	if restoredCalls != 3 {
		t.Fatalf("oidc callback count after realm delete = %d, want 3", restoredCalls)
	}
	if _, ok := store2.GetHaloOIDCClient("main", "web-app"); ok {
		t.Fatal("web-app should be cascade-deleted with realm main")
	}
	if len(store2.ListHaloOIDCClients("main")) != 0 {
		t.Fatalf("expected 0 clients in deleted realm main, got %d", len(store2.ListHaloOIDCClients("main")))
	}
	if _, ok := store2.GetHaloOIDCClient("other", "other-app"); !ok {
		t.Fatal("other/other-app should remain intact after deleting realm main")
	}

	// Validation errors on missing keys
	if err := applyTestEntry(t, fsm2, 9, pb.EntryType_HALO_OIDC_CLIENT_UPSERT, &pb.HaloOIDCClient{ClientId: "x"}); err == nil {
		t.Fatal("expected error for oidc client upsert missing realm_id")
	}
	if err := applyTestEntry(t, fsm2, 10, pb.EntryType_HALO_OIDC_CLIENT_UPSERT, &pb.HaloOIDCClient{RealmId: "other"}); err == nil {
		t.Fatal("expected error for oidc client upsert missing client_id")
	}
	if err := applyTestEntry(t, fsm2, 11, pb.EntryType_HALO_OIDC_CLIENT_DELETE, &pb.HaloOIDCClient{ClientId: "x"}); err == nil {
		t.Fatal("expected error for oidc client delete missing realm_id")
	}
	if err := applyTestEntry(t, fsm2, 12, pb.EntryType_HALO_OIDC_CLIENT_DELETE, &pb.HaloOIDCClient{RealmId: "other"}); err == nil {
		t.Fatal("expected error for oidc client delete missing client_id")
	}
}

func TestFSM_HaloWebhook_ApplyCallbacksSnapshotDeleteAndRealmCascade(t *testing.T) {
	store := config.NewStore()
	fsm := cluster.NewFSM(store, slog.New(slog.NewTextHandler(io.Discard, nil)))

	var whCalls int
	fsm.SetHaloWebhookChangeFunc(func() { whCalls++ })

	if err := applyTestEntry(t, fsm, 1, pb.EntryType_HALO_REALM_UPSERT, &pb.HaloRealm{Id: "main", DisplayName: "Main"}); err != nil {
		t.Fatalf("HALO_REALM_UPSERT main: %v", err)
	}
	if err := applyTestEntry(t, fsm, 2, pb.EntryType_HALO_REALM_UPSERT, &pb.HaloRealm{Id: "other", DisplayName: "Other"}); err != nil {
		t.Fatalf("HALO_REALM_UPSERT other: %v", err)
	}
	if err := applyTestEntry(t, fsm, 3, pb.EntryType_HALO_WEBHOOK_UPSERT, &pb.HaloWebhook{
		Id:              "wh-1",
		RealmId:         "main",
		Name:            "Primary Hook",
		Url:             "https://hooks.example.com/events",
		SecretEncrypted: []byte("enc-secret"),
		Events:          []string{"user.created", "user.disabled"},
		Enabled:         true,
	}); err != nil {
		t.Fatalf("HALO_WEBHOOK_UPSERT wh-1: %v", err)
	}
	if err := applyTestEntry(t, fsm, 4, pb.EntryType_HALO_WEBHOOK_UPSERT, &pb.HaloWebhook{
		Id:      "wh-2",
		RealmId: "main",
		Name:    "Audit Hook",
		Url:     "https://hooks.example.com/audit",
		Enabled: true,
	}); err != nil {
		t.Fatalf("HALO_WEBHOOK_UPSERT wh-2: %v", err)
	}
	if err := applyTestEntry(t, fsm, 5, pb.EntryType_HALO_WEBHOOK_UPSERT, &pb.HaloWebhook{
		Id:      "wh-other",
		RealmId: "other",
		Name:    "Other Hook",
		Url:     "https://hooks.example.org/events",
		Enabled: true,
	}); err != nil {
		t.Fatalf("HALO_WEBHOOK_UPSERT wh-other: %v", err)
	}
	if whCalls != 3 {
		t.Fatalf("whCalls after 3 upserts = %d, want 3", whCalls)
	}

	// Preserve created_at_unix when existing > 0 and incoming == 0
	origWH, ok := store.GetHaloWebhook("main", "wh-1")
	if !ok || origWH.CreatedAtUnix == 0 || origWH.UpdatedAtUnix == 0 {
		t.Fatalf("expected non-zero timestamps on webhook: %+v", origWH)
	}
	if err := applyTestEntry(t, fsm, 6, pb.EntryType_HALO_WEBHOOK_UPSERT, &pb.HaloWebhook{
		Id:      "wh-1",
		RealmId: "main",
		Name:    "Primary Hook v2",
		Url:     "https://hooks.example.com/v2",
		Enabled: false,
	}); err != nil {
		t.Fatalf("HALO_WEBHOOK_UPSERT v2: %v", err)
	}
	updWH, ok := store.GetHaloWebhook("main", "wh-1")
	if !ok {
		t.Fatal("missing updated webhook")
	}
	if updWH.CreatedAtUnix != origWH.CreatedAtUnix || updWH.Name != "Primary Hook v2" {
		t.Fatalf("expected CreatedAtUnix preserved (%d vs %d), name=%q",
			updWH.CreatedAtUnix, origWH.CreatedAtUnix, updWH.Name)
	}

	// Snapshot -> Restore into fresh FSM & verify callback fires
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
	var restoredCalls int
	fsm2.SetHaloWebhookChangeFunc(func() { restoredCalls++ })

	if err := fsm2.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatalf("FSM Restore: %v", err)
	}
	if restoredCalls != 1 {
		t.Fatalf("restore webhook callback count = %d, want 1", restoredCalls)
	}
	if len(store2.ListHaloWebhooks("")) != 3 {
		t.Fatalf("restored FSM webhook count = %d, want 3", len(store2.ListHaloWebhooks("")))
	}

	// Explicit webhook delete
	if err := applyTestEntry(t, fsm2, 7, pb.EntryType_HALO_WEBHOOK_DELETE, &pb.HaloWebhook{
		RealmId: "main",
		Id:      "wh-2",
	}); err != nil {
		t.Fatalf("HALO_WEBHOOK_DELETE: %v", err)
	}
	if restoredCalls != 2 {
		t.Fatalf("webhook callback count after delete = %d, want 2", restoredCalls)
	}
	if _, ok := store2.GetHaloWebhook("main", "wh-2"); ok {
		t.Fatal("wh-2 should be deleted")
	}

	// Realm delete cascades to remaining webhooks in main and fires callback
	if err := applyTestEntry(t, fsm2, 8, pb.EntryType_HALO_REALM_DELETE, &pb.HaloRealm{Id: "main"}); err != nil {
		t.Fatalf("HALO_REALM_DELETE main: %v", err)
	}
	if restoredCalls != 3 {
		t.Fatalf("webhook callback count after realm delete = %d, want 3", restoredCalls)
	}
	if _, ok := store2.GetHaloWebhook("main", "wh-1"); ok {
		t.Fatal("wh-1 should be cascade-deleted with realm main")
	}
	if _, ok := store2.GetHaloWebhook("other", "wh-other"); !ok {
		t.Fatal("other/wh-other should remain intact after deleting realm main")
	}

	// Validation errors on missing keys
	if err := applyTestEntry(t, fsm2, 9, pb.EntryType_HALO_WEBHOOK_UPSERT, &pb.HaloWebhook{Id: "x"}); err == nil {
		t.Fatal("expected error for webhook upsert missing realm_id")
	}
	if err := applyTestEntry(t, fsm2, 10, pb.EntryType_HALO_WEBHOOK_UPSERT, &pb.HaloWebhook{RealmId: "other"}); err == nil {
		t.Fatal("expected error for webhook upsert missing id")
	}
	if err := applyTestEntry(t, fsm2, 11, pb.EntryType_HALO_WEBHOOK_DELETE, &pb.HaloWebhook{Id: "x"}); err == nil {
		t.Fatal("expected error for webhook delete missing realm_id")
	}
	if err := applyTestEntry(t, fsm2, 12, pb.EntryType_HALO_WEBHOOK_DELETE, &pb.HaloWebhook{RealmId: "other"}); err == nil {
		t.Fatal("expected error for webhook delete missing id")
	}
}
