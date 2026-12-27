package admin_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo"
	"google.golang.org/protobuf/proto"
)

func TestHaloPhase2_ScopedAPIKeys_ReadWrite_CrossRealm_And_Escalation(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	store.SetHaloRealm(&pb.HaloRealm{Id: "realm-a", DisplayName: "Realm A", JwtAlgorithm: "ES256"})
	store.SetHaloRealm(&pb.HaloRealm{Id: "realm-b", DisplayName: "Realm B", JwtAlgorithm: "ES256"})
	store.SetHaloUserRecord(&pb.HaloUserRecord{
		Id: "u_a", RealmId: "realm-a", Username: "alice", Email: "alice@example.com", SessionEpoch: 1,
	})
	store.SetHaloUserRecord(&pb.HaloUserRecord{
		Id: "u_b", RealmId: "realm-b", Username: "bob", Email: "bob@example.com", SessionEpoch: 1,
	})

	// Missing allowed_halo_realms rejected for halo_read/halo_write without admin/manage.
	wMissing := doRequest(t, routes, "POST", "/api/v1/keys", `{"description":"bad","scopes":["halo_read"]}`, adminAuth())
	if wMissing.Code != http.StatusBadRequest {
		t.Fatalf("halo_read without allowed_halo_realms: want 400, got %d (%s)", wMissing.Code, wMissing.Body.String())
	}

	// Unknown realm rejected.
	wUnknown := doRequest(t, routes, "POST", "/api/v1/keys", `{"description":"bad","scopes":["halo_read"],"allowed_halo_realms":["missing"]}`, adminAuth())
	if wUnknown.Code != http.StatusBadRequest {
		t.Fatalf("halo_read unknown realm: want 400, got %d (%s)", wUnknown.Code, wUnknown.Body.String())
	}

	// Operator session cannot mint halo_read keys or grant wildcard realms.
	wOp := doRequest(t, routes, "POST", "/api/v1/keys", `{"description":"op","scopes":["halo_read"],"allowed_halo_realms":["realm-a"]}`, operatorAuth("*"))
	if wOp.Code != http.StatusForbidden {
		t.Fatalf("operator mint halo_read: want 403, got %d (%s)", wOp.Code, wOp.Body.String())
	}
	wOpWild := doRequest(t, routes, "POST", "/api/v1/keys", `{"description":"op","scopes":["halo_read"],"allowed_halo_realms":["*"]}`, operatorAuth("*"))
	if wOpWild.Code != http.StatusForbidden {
		t.Fatalf("operator mint wildcard halo realm: want 403, got %d (%s)", wOpWild.Code, wOpWild.Body.String())
	}

	// Admin creates a valid halo_read key scoped to realm-a.
	wCreateRead := doRequest(t, routes, "POST", "/api/v1/keys", `{"description":"reader","scopes":["halo_read"],"allowed_halo_realms":["realm-a"]}`, adminAuth())
	if wCreateRead.Code != http.StatusCreated {
		t.Fatalf("create halo_read key: want 201, got %d (%s)", wCreateRead.Code, wCreateRead.Body.String())
	}
	var createdRead admin.CreateAPIKeyResponse
	_ = json.Unmarshal(wCreateRead.Body.Bytes(), &createdRead)
	if len(createdRead.AllowedHaloRealms) != 1 || createdRead.AllowedHaloRealms[0] != "realm-a" {
		t.Fatalf("unexpected allowed_halo_realms: %+v", createdRead.AllowedHaloRealms)
	}

	readKeyAuth := &admin.AuthInfo{
		Username:          "admin",
		Role:              pb.UserRole_ADMIN,
		KeyID:             createdRead.KeyID,
		Scopes:            []pb.APIKeyScope{pb.APIKeyScope_SCOPE_HALO_READ},
		AllowedHaloRealms: []string{"realm-a"},
	}

	// GET /api/v1/halo/realms filters strictly to realm-a.
	wRealms := doRequest(t, routes, "GET", "/api/v1/halo/realms", "", readKeyAuth)
	if wRealms.Code != http.StatusOK {
		t.Fatalf("halo_read GET realms: want 200, got %d (%s)", wRealms.Code, wRealms.Body.String())
	}
	var realms []admin.HaloRealmDTO
	_ = json.Unmarshal(wRealms.Body.Bytes(), &realms)
	if len(realms) != 1 || realms[0].ID != "realm-a" {
		t.Fatalf("expected only realm-a, got %+v", realms)
	}

	// Cross-realm read denied; realm-a read allowed; realm-a write denied.
	if w := doRequest(t, routes, "GET", "/api/v1/halo/realms/realm-b/users", "", readKeyAuth); w.Code != http.StatusForbidden {
		t.Fatalf("cross-realm GET users: want 403, got %d", w.Code)
	}
	if w := doRequest(t, routes, "GET", "/api/v1/halo/realms/realm-a/users", "", readKeyAuth); w.Code != http.StatusOK {
		t.Fatalf("realm-a GET users: want 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/realm-a/users", `{"username":"charlie","email":"charlie@example.com"}`, readKeyAuth); w.Code != http.StatusForbidden {
		t.Fatalf("halo_read POST user: want 403, got %d", w.Code)
	}

	// Escalation: halo_read key scoped to realm-a cannot mint halo_write or widen to realm-b.
	if w := doRequest(t, routes, "POST", "/api/v1/keys", `{"description":"esc","scopes":["halo_write"],"allowed_halo_realms":["realm-a"]}`, readKeyAuth); w.Code != http.StatusForbidden {
		t.Fatalf("halo_read mint halo_write: want 403, got %d", w.Code)
	}
	if w := doRequest(t, routes, "POST", "/api/v1/keys", `{"description":"esc","scopes":["halo_read"],"allowed_halo_realms":["realm-b"]}`, readKeyAuth); w.Code != http.StatusForbidden {
		t.Fatalf("halo_read widen to realm-b: want 403, got %d", w.Code)
	}

	// halo_read key cannot read non-Halo admin endpoints.
	if w := doRequest(t, routes, "GET", "/api/v1/domains", "", readKeyAuth); w.Code != http.StatusForbidden {
		t.Fatalf("halo_read GET domains: want 403, got %d", w.Code)
	}

	// Admin cannot grant wildcard "*" in allowed_halo_realms either.
	wAdminWild := doRequest(t, routes, "POST", "/api/v1/keys", `{"description":"bad","scopes":["halo_read"],"allowed_halo_realms":["*"]}`, adminAuth())
	if wAdminWild.Code != http.StatusBadRequest {
		t.Fatalf("admin wildcard allowed_halo_realms: want 400, got %d (%s)", wAdminWild.Code, wAdminWild.Body.String())
	}

	// Demoted operator retains zero halo_read/halo_write API key access.
	demotedAuth := &admin.AuthInfo{
		Username:          "former-admin",
		Role:              pb.UserRole_OPERATOR,
		KeyID:             "k_demoted",
		Scopes:            []pb.APIKeyScope{pb.APIKeyScope_SCOPE_HALO_READ, pb.APIKeyScope_SCOPE_HALO_WRITE},
		AllowedHaloRealms: []string{"realm-a"},
	}
	if w := doRequest(t, routes, "GET", "/api/v1/halo/realms", "", demotedAuth); w.Code != http.StatusForbidden {
		t.Fatalf("demoted operator GET realms: want 403, got %d", w.Code)
	}
	if w := doRequest(t, routes, "GET", "/api/v1/halo/realms/realm-a/users", "", demotedAuth); w.Code != http.StatusForbidden {
		t.Fatalf("demoted operator GET users: want 403, got %d", w.Code)
	}
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/realm-a/users", `{"username":"z","email":"z@example.com"}`, demotedAuth); w.Code != http.StatusForbidden {
		t.Fatalf("demoted operator POST user: want 403, got %d", w.Code)
	}

	// halo_write key scoped to realm-a can mutate users in realm-a, not realm-b, and cannot mutate realm itself.
	writeKeyAuth := &admin.AuthInfo{
		Username:          "admin",
		Role:              pb.UserRole_ADMIN,
		KeyID:             "k_write",
		Scopes:            []pb.APIKeyScope{pb.APIKeyScope_SCOPE_HALO_WRITE},
		AllowedHaloRealms: []string{"realm-a"},
	}
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/realm-a/users", `{"username":"charlie","email":"charlie@example.com"}`, writeKeyAuth); w.Code != http.StatusCreated {
		t.Fatalf("halo_write POST realm-a user: want 201, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/realm-b/users", `{"username":"dan","email":"dan@example.com"}`, writeKeyAuth); w.Code != http.StatusForbidden {
		t.Fatalf("halo_write POST realm-b user: want 403, got %d", w.Code)
	}
	if w := doRequest(t, routes, "PUT", "/api/v1/halo/realms/realm-a", `{"display_name":"Hijack"}`, writeKeyAuth); w.Code != http.StatusForbidden {
		t.Fatalf("halo_write PUT realm: want 403, got %d", w.Code)
	}
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/realm-a/webhooks", `{"name":"W","url":"https://hooks.example.com/h","events":["user.created"]}`, writeKeyAuth); w.Code != http.StatusForbidden {
		t.Fatalf("halo_write POST webhook: want 403, got %d", w.Code)
	}
}

func TestHaloPhase2_Sovereignty_DEKRotate_EncryptedUsers_And_ExcludedNode451(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	hStore := halo.NewStore()
	dekMgr, err := halo.NewDEKManager(halo.DEKManagerConfig{
		DataDir: t.TempDir(),
		NodeID:  "eu-1",
		Store:   store,
	})
	if err != nil {
		t.Fatalf("NewDEKManager: %v", err)
	}
	hStore.SetDEKProvider(dekMgr.GetDEK)

	store.SetEdgeNode(&pb.EdgeNode{Id: "eu-1", Country: "DE", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "us-1", Country: "US", Continent: "NA"})
	store.SetSovereigntyGroup(&pb.SovereigntyPolicyGroup{
		Id:   "eu-only",
		Name: "EU Only",
		Policy: &pb.EdgeSovereigntyPolicy{
			Mode:       pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Continents: []string{"EU"},
		},
	})

	h := admin.NewHandler(store, proposer,
		admin.WithNodeID("eu-1"),
		admin.WithHaloDEKManager(dekMgr),
		admin.WithHaloStore(hStore),
	)
	routes := h.Routes()

	// Create encrypted realm bound to eu-only.
	wCreate := doRequest(t, routes, "POST", "/api/v1/halo/realms", `{
		"id": "eu-realm",
		"display_name": "EU Realm",
		"sovereignty_group_id": "eu-only",
		"encrypt_users_at_rest": true
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST encrypted realm: want 201, got %d (%s)", wCreate.Code, wCreate.Body.String())
	}
	var realmDTO admin.HaloRealmDTO
	_ = json.Unmarshal(wCreate.Body.Bytes(), &realmDTO)
	if !realmDTO.EncryptUsersAtRest || realmDTO.DEKVersion != 1 || realmDTO.EffectiveSovereignty == nil {
		t.Fatalf("unexpected realm DTO: %+v", realmDTO)
	}
	if realmDTO.EffectiveSovereignty.CompliantCount != 1 || realmDTO.EffectiveSovereignty.ExcludedCount != 1 {
		t.Fatalf("unexpected effective sovereignty: %+v", realmDTO.EffectiveSovereignty)
	}
	var pbRealm pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbRealm)
	store.SetHaloRealm(&pbRealm)
	hStore.ReplaceRealms(store.ListHaloRealms())

	// Create user -> stored sealed in config.Store, decrypted in GET.
	wUser := doRequest(t, routes, "POST", "/api/v1/halo/realms/eu-realm/users", `{
		"username": "alice",
		"email": "alice@example.com",
		"password": "very-strong-password-123"
	}`, adminAuth())
	if wUser.Code != http.StatusCreated {
		t.Fatalf("POST encrypted user: want 201, got %d (%s)", wUser.Code, wUser.Body.String())
	}
	var pbUser pb.HaloUserRecord
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &pbUser)
	if len(pbUser.EncryptedPayload) == 0 || pbUser.Email != "" || pbUser.Username != "" || pbUser.DekVersion != 1 {
		t.Fatalf("expected sealed user record without plaintext PII, got %+v", &pbUser)
	}
	store.SetHaloUserRecord(&pbUser)
	hStore.ReplaceUsers(store.ListHaloUserRecords(""))

	// Duplicate email check catches ciphertext-stored user.
	wDup := doRequest(t, routes, "POST", "/api/v1/halo/realms/eu-realm/users", `{
		"username": "alice2",
		"email": "alice@example.com"
	}`, adminAuth())
	if wDup.Code != http.StatusConflict {
		t.Fatalf("duplicate encrypted email: want 409, got %d (%s)", wDup.Code, wDup.Body.String())
	}

	// GET users returns decrypted record.
	wList := doRequest(t, routes, "GET", "/api/v1/halo/realms/eu-realm/users", "", adminAuth())
	if wList.Code != http.StatusOK || !strings.Contains(wList.Body.String(), "alice@example.com") {
		t.Fatalf("GET decrypted users: status=%d body=%s", wList.Code, wList.Body.String())
	}

	// Rotate DEK -> bumps dek_version to 2 and re-encrypts user under v2.
	wRot := doRequest(t, routes, "POST", "/api/v1/halo/realms/eu-realm/dek/rotate", "", adminAuth())
	if wRot.Code != http.StatusOK {
		t.Fatalf("POST dek rotate: want 200, got %d (%s)", wRot.Code, wRot.Body.String())
	}
	var rotDTO admin.HaloRealmDTO
	_ = json.Unmarshal(wRot.Body.Bytes(), &rotDTO)
	if rotDTO.DEKVersion != 2 {
		t.Fatalf("expected DEK v2, got %d", rotDTO.DEKVersion)
	}
	var pbUserV2 pb.HaloUserRecord
	_ = proto.Unmarshal(proposer.appliedEntries()[3].Payload, &pbUserV2)
	if pbUserV2.DekVersion != 2 || len(pbUserV2.EncryptedPayload) == 0 {
		t.Fatalf("expected re-encrypted user v2, got dek_version=%d payload_len=%d", pbUserV2.DekVersion, len(pbUserV2.EncryptedPayload))
	}

	// Cannot disable encrypt_users_at_rest once enabled.
	wDis := doRequest(t, routes, "PUT", "/api/v1/halo/realms/eu-realm", `{"encrypt_users_at_rest":false}`, adminAuth())
	if wDis.Code != http.StatusBadRequest {
		t.Fatalf("disable encrypt_users_at_rest: want 400, got %d", wDis.Code)
	}

	// Excluded node (us-1) returns 451 on user/token/DEK rotate operations.
	hUS := admin.NewHandler(store, proposer,
		admin.WithNodeID("us-1"),
		admin.WithHaloDEKManager(dekMgr),
	)
	if w := doRequest(t, hUS.Routes(), "GET", "/api/v1/halo/realms/eu-realm/users", "", adminAuth()); w.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("excluded node GET users: want 451, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, hUS.Routes(), "POST", "/api/v1/halo/realms/eu-realm/users", `{"username":"x","email":"x@example.com"}`, adminAuth()); w.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("excluded node POST user: want 451, got %d", w.Code)
	}
	if w := doRequest(t, hUS.Routes(), "POST", "/api/v1/halo/realms/eu-realm/dek/rotate", "", adminAuth()); w.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("excluded node POST dek rotate: want 451, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestHaloPhase2_WebhookReencryptOnEnableAndDEKRotate(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	clusterSecret := []byte("test-cluster-secret-32-bytes-len")
	store.SetEdgeNode(&pb.EdgeNode{Id: "eu-1", Country: "DE", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "us-1", Country: "US", Continent: "NA"})

	dekMgr, err := halo.NewDEKManager(halo.DEKManagerConfig{
		DataDir: t.TempDir(),
		NodeID:  "eu-1",
		Store:   store,
	})
	if err != nil {
		t.Fatalf("NewDEKManager: %v", err)
	}
	h := admin.NewHandler(store, proposer,
		admin.WithNodeID("eu-1"),
		admin.WithHaloDEKManager(dekMgr),
		admin.WithHaloClusterSecret(clusterSecret),
	)
	routes := h.Routes()

	plainRealm := &pb.HaloRealm{
		Id:          "mig-realm",
		DisplayName: "Mig",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:       pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Continents: []string{"EU"},
		},
	}
	store.SetHaloRealm(plainRealm)

	// Create webhook while realm is unencrypted (v0 clusterSecret envelope).
	wWH := doRequest(t, routes, "POST", "/api/v1/halo/realms/mig-realm/webhooks", `{
		"name": "Sync",
		"url": "https://hooks.example.com/mig",
		"events": ["user.created"]
	}`, adminAuth())
	if wWH.Code != http.StatusCreated {
		t.Fatalf("POST webhook: want 201, got %d (%s)", wWH.Code, wWH.Body.String())
	}
	var whResp admin.HaloWebhookSecretResponse
	_ = json.Unmarshal(wWH.Body.Bytes(), &whResp)
	var whV0 pb.HaloWebhook
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &whV0)
	if len(whV0.SecretEncrypted) == 0 || whV0.SecretEncrypted[0] != 0 {
		t.Fatalf("expected v0 clusterSecret prefix 0, got %v", whV0.SecretEncrypted[:1])
	}
	store.SetHaloWebhook(&whV0)

	// Excluded node cannot enable encrypt_users_at_rest while records exist (451).
	hUS := admin.NewHandler(store, proposer, admin.WithNodeID("us-1"), admin.WithHaloDEKManager(dekMgr), admin.WithHaloClusterSecret(clusterSecret))
	if w := doRequest(t, hUS.Routes(), "PUT", "/api/v1/halo/realms/mig-realm", `{"encrypt_users_at_rest":true}`, adminAuth()); w.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("excluded node enable encryption with existing webhook: want 451, got %d (%s)", w.Code, w.Body.String())
	}

	// Compliant node enables encrypt_users_at_rest -> re-encrypts webhook under DEK v1.
	before := len(proposer.appliedEntries())
	wEnc := doRequest(t, routes, "PUT", "/api/v1/halo/realms/mig-realm", `{"encrypt_users_at_rest":true}`, adminAuth())
	if wEnc.Code != http.StatusOK {
		t.Fatalf("enable encryption: want 200, got %d (%s)", wEnc.Code, wEnc.Body.String())
	}
	var encRealm pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[before].Payload, &encRealm)
	var whV1 pb.HaloWebhook
	_ = proto.Unmarshal(proposer.appliedEntries()[before+1].Payload, &whV1)
	if len(whV1.SecretEncrypted) < 5 || whV1.SecretEncrypted[0] != 1 || binary.BigEndian.Uint32(whV1.SecretEncrypted[1:5]) != 1 {
		t.Fatalf("expected webhook secret re-encrypted under DEK v1, got header=%v", whV1.SecretEncrypted[:min(5, len(whV1.SecretEncrypted))])
	}
	if bytes.Equal(whV1.SecretEncrypted, whV0.SecretEncrypted) {
		t.Fatal("webhook secret ciphertext did not change after enabling encryption")
	}
	if got, err := halo.DecryptWebhookSecret(whV1.SecretEncrypted, &encRealm, dekMgr, clusterSecret); err != nil || got != whResp.Secret {
		t.Fatalf("decrypt v1 webhook secret failed: got=%q err=%v", got, err)
	}
	store.SetHaloRealm(&encRealm)
	store.SetHaloWebhook(&whV1)

	// Rotate DEK -> re-encrypts webhook under DEK v2.
	before = len(proposer.appliedEntries())
	wRot := doRequest(t, routes, "POST", "/api/v1/halo/realms/mig-realm/dek/rotate", "", adminAuth())
	if wRot.Code != http.StatusOK {
		t.Fatalf("DEK rotate: want 200, got %d (%s)", wRot.Code, wRot.Body.String())
	}
	var rotRealm pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[before].Payload, &rotRealm)
	var whV2 pb.HaloWebhook
	_ = proto.Unmarshal(proposer.appliedEntries()[before+1].Payload, &whV2)
	if len(whV2.SecretEncrypted) < 5 || whV2.SecretEncrypted[0] != 1 || binary.BigEndian.Uint32(whV2.SecretEncrypted[1:5]) != 2 {
		t.Fatalf("expected webhook secret re-encrypted under DEK v2, got header=%v", whV2.SecretEncrypted[:min(5, len(whV2.SecretEncrypted))])
	}
	if got, err := halo.DecryptWebhookSecret(whV2.SecretEncrypted, &rotRealm, dekMgr, clusterSecret); err != nil || got != whResp.Secret {
		t.Fatalf("decrypt v2 webhook secret failed: got=%q err=%v", got, err)
	}
}

func TestHaloPhase2_Webhooks_CRUD_SecretRedaction_And_SignedTestDelivery(t *testing.T) {
	var gotEvent, gotSig, gotTS, gotBody string
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotEvent = r.Header.Get("X-Halo-Event")
		gotSig = r.Header.Get("X-Halo-Signature")
		gotTS = r.Header.Get("X-Halo-Timestamp")
		gotBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	hStore := halo.NewStore()
	clusterSecret := []byte("test-cluster-secret-32-bytes-len")
	store.SetHaloRealm(&pb.HaloRealm{Id: "main", DisplayName: "Main", JwtAlgorithm: "ES256"})
	hStore.ReplaceRealms(store.ListHaloRealms())

	dispatcher := halo.NewWebhookDispatcher(hStore, nil, clusterSecret, nil, halo.WithAllowLoopbackWebhooksForTest())
	defer dispatcher.Close()

	h := admin.NewHandler(store, proposer,
		admin.WithHaloStore(hStore),
		admin.WithHaloWebhookDispatcher(dispatcher),
		admin.WithHaloClusterSecret(clusterSecret),
	)
	routes := h.Routes()

	// Reject HTTP URLs and invalid events.
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/webhooks", `{"name":"bad","url":"http://hooks.example.com/h","events":["user.created"]}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Fatalf("http webhook url: want 400, got %d", w.Code)
	}
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/webhooks", `{"name":"bad","url":"https://hooks.example.com/h","events":["webhook.test"]}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Fatalf("webhook.test subscription: want 400, got %d", w.Code)
	}

	// Create webhook -> returns whsec_ secret once.
	wCreate := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/webhooks", `{
		"name": "Sync",
		"url": "https://hooks.example.com/halo",
		"events": ["user.created", "user.updated"]
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST webhook: want 201, got %d (%s)", wCreate.Code, wCreate.Body.String())
	}
	var created admin.HaloWebhookSecretResponse
	_ = json.Unmarshal(wCreate.Body.Bytes(), &created)
	if !strings.HasPrefix(created.Secret, "whsec_") || !created.HasSecret {
		t.Fatalf("unexpected webhook secret response: %+v", created)
	}
	var pbWH pb.HaloWebhook
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbWH)
	store.SetHaloWebhook(&pbWH)
	hStore.ReplaceWebhooks(store.ListHaloWebhooks(""))

	// GET and LIST never leak secret.
	wGet := doRequest(t, routes, "GET", "/api/v1/halo/realms/main/webhooks/"+created.ID, "", adminAuth())
	if wGet.Code != http.StatusOK || strings.Contains(wGet.Body.String(), created.Secret) || strings.Contains(wGet.Body.String(), `"secret"`) {
		t.Fatalf("GET webhook leaked secret: status=%d body=%s", wGet.Code, wGet.Body.String())
	}

	// Rotate secret returns new secret once.
	wRot := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/webhooks/"+created.ID+"/rotate-secret", "", adminAuth())
	if wRot.Code != http.StatusOK {
		t.Fatalf("rotate webhook secret: want 200, got %d (%s)", wRot.Code, wRot.Body.String())
	}
	var rotated admin.HaloWebhookSecretResponse
	_ = json.Unmarshal(wRot.Body.Bytes(), &rotated)
	if !strings.HasPrefix(rotated.Secret, "whsec_") || rotated.Secret == created.Secret {
		t.Fatalf("expected rotated whsec_ secret, got %+v", rotated)
	}
	var pbWHRot pb.HaloWebhook
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &pbWHRot)
	store.SetHaloWebhook(&pbWHRot)
	hStore.ReplaceWebhooks(store.ListHaloWebhooks(""))

	// Point stored webhook at loopback test TLS server and exercise POST .../test.
	pbWHRot.Url = hookSrv.URL
	store.SetHaloWebhook(&pbWHRot)
	hStore.ReplaceWebhooks(store.ListHaloWebhooks(""))

	wTest := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/webhooks/"+created.ID+"/test", "", adminAuth())
	if wTest.Code != http.StatusOK {
		t.Fatalf("POST webhook test: want 200, got %d (%s)", wTest.Code, wTest.Body.String())
	}
	var del halo.WebhookDelivery
	_ = json.Unmarshal(wTest.Body.Bytes(), &del)
	if !del.OK || del.Event != halo.WebhookEventTest || del.StatusCode != http.StatusOK {
		t.Fatalf("unexpected test delivery: %+v", del)
	}
	if gotEvent != halo.WebhookEventTest {
		t.Fatalf("expected X-Halo-Event=%q, got %q", halo.WebhookEventTest, gotEvent)
	}
	mac := hmac.New(sha256.New, []byte(rotated.Secret))
	mac.Write([]byte(gotTS + "." + gotBody))
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("HMAC signature mismatch: got %q want %q", gotSig, wantSig)
	}

	// GET webhook includes recent_deliveries without leaking secret.
	wGet2 := doRequest(t, routes, "GET", "/api/v1/halo/realms/main/webhooks/"+created.ID, "", adminAuth())
	if wGet2.Code != http.StatusOK || !strings.Contains(wGet2.Body.String(), `"recent_deliveries"`) || strings.Contains(wGet2.Body.String(), rotated.Secret) {
		t.Fatalf("GET webhook after test: status=%d body=%s", wGet2.Code, wGet2.Body.String())
	}

	// Delete webhook.
	wDel := doRequest(t, routes, "DELETE", "/api/v1/halo/realms/main/webhooks/"+created.ID, "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE webhook: want 200, got %d (%s)", wDel.Code, wDel.Body.String())
	}

	// Excluded node returns 451 for encrypted-realm webhook create/rotate/test.
	store.SetEdgeNode(&pb.EdgeNode{Id: "eu-1", Country: "DE", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "us-1", Country: "US", Continent: "NA"})
	store.SetHaloRealm(&pb.HaloRealm{
		Id:                 "eu-only-wh",
		DisplayName:        "EU",
		EncryptUsersAtRest: true,
		DekVersion:         1,
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:       pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Continents: []string{"EU"},
		},
	})
	store.SetHaloWebhook(&pb.HaloWebhook{Id: "wh_eu", RealmId: "eu-only-wh", Name: "EU", Url: "https://hooks.example.com/eu", Events: []string{"user.created"}, Enabled: true})
	hEx := admin.NewHandler(store, proposer, admin.WithNodeID("us-1"), admin.WithHaloWebhookDispatcher(dispatcher))
	for _, ep := range []struct{ path, body string }{
		{"/api/v1/halo/realms/eu-only-wh/webhooks", `{"name":"W","url":"https://hooks.example.com/h","events":["user.created"]}`},
		{"/api/v1/halo/realms/eu-only-wh/webhooks/wh_eu/rotate-secret", ""},
		{"/api/v1/halo/realms/eu-only-wh/webhooks/wh_eu/test", ""},
	} {
		w := doRequest(t, hEx.Routes(), "POST", ep.path, ep.body, adminAuth())
		if w.Code != http.StatusUnavailableForLegalReasons {
			t.Errorf("excluded node POST %s: want 451, got %d (%s)", ep.path, w.Code, w.Body.String())
		}
	}
}
