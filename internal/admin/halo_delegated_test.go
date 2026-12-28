package admin_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo"
	"google.golang.org/protobuf/proto"
)

func haloReadKeyAuth(realmID string) *admin.AuthInfo {
	return &admin.AuthInfo{
		Username:          "admin",
		Role:              pb.UserRole_ADMIN,
		KeyID:             "k_halo_r",
		Scopes:            []pb.APIKeyScope{pb.APIKeyScope_SCOPE_HALO_READ},
		AllowedHaloRealms: []string{realmID},
	}
}

func haloWriteKeyAuth(realmID string) *admin.AuthInfo {
	return &admin.AuthInfo{
		Username:          "admin",
		Role:              pb.UserRole_ADMIN,
		KeyID:             "k_halo_w",
		Scopes:            []pb.APIKeyScope{pb.APIKeyScope_SCOPE_HALO_WRITE},
		AllowedHaloRealms: []string{realmID},
	}
}

func TestHaloPhase3_Invites_EmailOptional_Encrypted_And_RBAC(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	auditLog := admin.NewAuditLog(100)
	hStore := halo.NewStore()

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
	hStore.SetDEKProvider(dekMgr.GetDEK)

	realm := &pb.HaloRealm{
		Id:                 "eu-realm",
		DisplayName:        "EU Realm",
		JwtAlgorithm:       "ES256",
		EncryptUsersAtRest: true,
		DekVersion:         1,
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:       pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Continents: []string{"EU"},
		},
	}
	store.SetHaloRealm(realm)
	hStore.ReplaceRealms(store.ListHaloRealms())
	if err := dekMgr.GenerateAndDistribute(t.Context(), realm, 1); err != nil {
		t.Fatalf("GenerateAndDistribute: %v", err)
	}

	h := admin.NewHandler(store, proposer,
		admin.WithNodeID("eu-1"),
		admin.WithAuditStore(auditLog),
		admin.WithHaloDEKManager(dekMgr),
		admin.WithHaloStore(hStore),
	)
	routes := h.Routes()

	// Invalid ttl_hours / realm_role rejected.
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/eu-realm/invites", `{"username":"alice","ttl_hours":200}`, haloWriteKeyAuth("eu-realm")); w.Code != http.StatusBadRequest {
		t.Fatalf("ttl_hours > 168: want 400, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/eu-realm/invites", `{"username":"alice","realm_role":"superadmin"}`, haloWriteKeyAuth("eu-realm")); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid realm_role: want 400, got %d (%s)", w.Code, w.Body.String())
	}

	// halo_read key cannot create invite.
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/eu-realm/invites", `{"username":"alice"}`, haloReadKeyAuth("eu-realm")); w.Code != http.StatusForbidden {
		t.Fatalf("halo_read create invite: want 403, got %d", w.Code)
	}

	// Create email-optional invite with locked username + ad-hoc role/group using halo_write key.
	wCreate := doRequest(t, routes, "POST", "/api/v1/halo/realms/eu-realm/invites", `{
		"username": "alice",
		"lock_username": true,
		"display_name": "Alice Example",
		"realm_role": "admin",
		"roles": ["editor"],
		"groups": ["staff"],
		"ttl_hours": 48
	}`, haloWriteKeyAuth("eu-realm"))
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST invite: want 201, got %d (%s)", wCreate.Code, wCreate.Body.String())
	}
	var created admin.HaloInviteCreateResponse
	if err := json.Unmarshal(wCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal invite: %v", err)
	}
	if !strings.Contains(created.InviteURL, halo.EndpointRegister+"?invite=") || created.EmailSent {
		t.Fatalf("unexpected invite response: %+v", created)
	}
	if created.Username != "alice" || !created.LockUsername || created.RealmRole != "admin" {
		t.Fatalf("unexpected invite metadata: %+v", created)
	}

	// First applied entry is ad-hoc realm update; second is sealed token record.
	var updRealm pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &updRealm)
	if len(updRealm.RoleDefinitions) != 1 || updRealm.RoleDefinitions[0].Name != "editor" || len(updRealm.GroupDefinitions) != 1 || updRealm.GroupDefinitions[0].Name != "staff" {
		t.Fatalf("expected ad-hoc role/group defs auto-registered: roles=%+v groups=%+v", updRealm.RoleDefinitions, updRealm.GroupDefinitions)
	}
	store.SetHaloRealm(&updRealm)

	var sealedTok pb.HaloTokenRecord
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &sealedTok)
	if len(sealedTok.EncryptedPayload) == 0 || sealedTok.Username != "" || sealedTok.DisplayName != "" || sealedTok.RealmRole != "" || sealedTok.CreatedBy != "" {
		t.Fatalf("expected sealed invite token without cleartext PII, got %+v", &sealedTok)
	}
	store.SetHaloToken(&sealedTok)
	hStore.ReplaceTokens(store.ListHaloTokens(""))

	// GET invites decrypts metadata and never leaks plaintext invite token.
	wList := doRequest(t, routes, "GET", "/api/v1/halo/realms/eu-realm/invites", "", haloReadKeyAuth("eu-realm"))
	if wList.Code != http.StatusOK {
		t.Fatalf("GET invites: want 200, got %d (%s)", wList.Code, wList.Body.String())
	}
	if strings.Contains(wList.Body.String(), "invite_url") || !strings.Contains(wList.Body.String(), "alice") {
		t.Fatalf("unexpected GET invites body: %s", wList.Body.String())
	}

	// Legacy POST /users with invite:true also accepts email-optional username invite.
	wLegacy := doRequest(t, routes, "POST", "/api/v1/halo/realms/eu-realm/users", `{
		"invite": true,
		"username": "bob",
		"lock_username": true,
		"realm_role": "owner"
	}`, haloWriteKeyAuth("eu-realm"))
	if wLegacy.Code != http.StatusCreated || !strings.Contains(wLegacy.Body.String(), `"username":"bob"`) {
		t.Fatalf("legacy email-optional invite: status=%d body=%s", wLegacy.Code, wLegacy.Body.String())
	}

	// Excluded node (us-1) gets 451 on GET/POST/DELETE invites.
	hUS := admin.NewHandler(store, proposer, admin.WithNodeID("us-1"), admin.WithHaloDEKManager(dekMgr))
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/api/v1/halo/realms/eu-realm/invites", ""},
		{"POST", "/api/v1/halo/realms/eu-realm/invites", `{"username":"carol"}`},
		{"DELETE", "/api/v1/halo/realms/eu-realm/invites/" + created.TokenHash, ""},
	} {
		w := doRequest(t, hUS.Routes(), tc.method, tc.path, tc.body, adminAuth())
		if w.Code != http.StatusUnavailableForLegalReasons {
			t.Errorf("excluded %s %s: want 451, got %d (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// Revoke invite succeeds; second delete returns 404.
	wDel := doRequest(t, routes, "DELETE", "/api/v1/halo/realms/eu-realm/invites/"+created.TokenHash, "", haloWriteKeyAuth("eu-realm"))
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE invite: want 200, got %d (%s)", wDel.Code, wDel.Body.String())
	}
	store.DeleteHaloToken("eu-realm", created.TokenHash)
	hStore.ReplaceTokens(store.ListHaloTokens(""))
	wDel404 := doRequest(t, routes, "DELETE", "/api/v1/halo/realms/eu-realm/invites/"+created.TokenHash, "", haloWriteKeyAuth("eu-realm"))
	if wDel404.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing invite: want 404, got %d", wDel404.Code)
	}
}

func TestHaloPhase3_ResetLink_EmailLess_ClearMFA_And_Disabled409(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	auditLog := admin.NewAuditLog(100)
	h := admin.NewHandler(store, proposer, admin.WithAuditStore(auditLog))
	routes := h.Routes()

	store.SetHaloRealm(&pb.HaloRealm{Id: "main", DisplayName: "Main", JwtAlgorithm: "ES256"})
	store.SetHaloUserRecord(&pb.HaloUserRecord{
		Id:           "u_active",
		RealmId:      "main",
		Username:     "alice",
		SessionEpoch: 2,
		Totp:         &pb.HaloTOTPConfig{Enabled: true},
		Passkeys:     []*pb.HaloPasskeyCredential{{Id: "pk1"}},
	})
	store.SetHaloUserRecord(&pb.HaloUserRecord{
		Id:       "u_disabled",
		RealmId:  "main",
		Username: "bob",
		Disabled: true,
	})

	// Disabled user returns 409.
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/users/u_disabled/reset-link", `{}`, haloWriteKeyAuth("main")); w.Code != http.StatusConflict {
		t.Fatalf("disabled user reset-link: want 409, got %d (%s)", w.Code, w.Body.String())
	}
	// Invalid TTL bounds.
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/users/u_active/reset-link", `{"ttl_minutes":2}`, haloWriteKeyAuth("main")); w.Code != http.StatusBadRequest {
		t.Fatalf("ttl_minutes < 5: want 400, got %d", w.Code)
	}
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/users/u_active/reset-link", `{"ttl_minutes":2000}`, haloWriteKeyAuth("main")); w.Code != http.StatusBadRequest {
		t.Fatalf("ttl_minutes > 1440: want 400, got %d", w.Code)
	}

	// Mint reset link with clear_mfa: true for email-less user via halo_write key.
	w := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/users/u_active/reset-link", `{"ttl_minutes":45,"clear_mfa":true}`, haloWriteKeyAuth("main"))
	if w.Code != http.StatusCreated {
		t.Fatalf("POST reset-link: want 201, got %d (%s)", w.Code, w.Body.String())
	}
	var resp admin.HaloResetLinkResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if !resp.MFACleared || !strings.Contains(resp.ResetURL, halo.EndpointReset+"?token=") || resp.TokenHash == "" {
		t.Fatalf("unexpected reset-link response: %+v", resp)
	}
	var updatedUser pb.HaloUserRecord
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &updatedUser)
	if updatedUser.Totp != nil || len(updatedUser.Passkeys) != 0 || updatedUser.SessionEpoch != 3 {
		t.Fatalf("expected MFA cleared and epoch bumped, got %+v", &updatedUser)
	}
	var tok pb.HaloTokenRecord
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &tok)
	if tok.Purpose != halo.TokenPurposeReset || tok.UserId != "u_active" {
		t.Fatalf("unexpected reset token record: %+v", &tok)
	}
	auditRes := auditLog.Query(admin.AuditFilter{Action: "halo.reset_link_minted", Limit: 10})
	if auditRes.Total != 1 {
		t.Fatalf("expected halo.reset_link_minted audit entry, got %d", auditRes.Total)
	}
}

func TestHaloPhase3_RolesGroupsCRUD_Cycles_Inheritance_And_WebhookFanout(t *testing.T) {
	var hookHits atomic.Int32
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Halo-Event") == halo.WebhookEventUserRolesChanged {
			hookHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	hStore := halo.NewStore()
	clusterSecret := []byte("test-cluster-secret-32-bytes-len")
	realm := &pb.HaloRealm{Id: "main", DisplayName: "Main", JwtAlgorithm: "ES256"}
	store.SetHaloRealm(realm)

	encSec, err := halo.EncryptWebhookSecret("whsec_fanout_test", realm, nil, clusterSecret)
	if err != nil {
		t.Fatalf("EncryptWebhookSecret: %v", err)
	}
	store.SetHaloWebhook(&pb.HaloWebhook{
		Id:              "wh1",
		RealmId:         "main",
		Name:            "Fanout",
		Url:             hookSrv.URL,
		SecretEncrypted: encSec,
		Events:          []string{halo.WebhookEventUserRolesChanged},
		Enabled:         true,
	})
	hStore.ReplaceRealms(store.ListHaloRealms())
	hStore.ReplaceWebhooks(store.ListHaloWebhooks(""))

	dispatcher := halo.NewWebhookDispatcher(hStore, nil, clusterSecret, nil, halo.WithAllowLoopbackWebhooksForTest())
	defer dispatcher.Close()

	h := admin.NewHandler(store, proposer,
		admin.WithHaloStore(hStore),
		admin.WithHaloWebhookDispatcher(dispatcher),
		admin.WithHaloClusterSecret(clusterSecret),
	)
	routes := h.Routes()

	// Upsert role editor + viewer.
	for _, r := range []struct{ slug, body string }{
		{"editor", `{"label":"Editor","description":"Edit content"}`},
		{"viewer", `{"label":"Viewer","description":"Read content"}`},
	} {
		w := doRequest(t, routes, "PUT", "/api/v1/halo/realms/main/roles/"+r.slug, r.body, haloWriteKeyAuth("main"))
		if w.Code != http.StatusOK {
			t.Fatalf("PUT role %s: want 200, got %d (%s)", r.slug, w.Code, w.Body.String())
		}
		var updated pb.HaloRealm
		_ = proto.Unmarshal(proposer.appliedEntries()[len(proposer.appliedEntries())-1].Payload, &updated)
		store.SetHaloRealm(&updated)
		hStore.ReplaceRealms(store.ListHaloRealms())
	}

	// Upsert group readers (viewer) and staff (editor, includes readers).
	wG1 := doRequest(t, routes, "PUT", "/api/v1/halo/realms/main/groups/readers", `{"label":"Readers","roles":["viewer"]}`, haloWriteKeyAuth("main"))
	if wG1.Code != http.StatusOK {
		t.Fatalf("PUT group readers: want 200, got %d (%s)", wG1.Code, wG1.Body.String())
	}
	var rAfterG1 pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[len(proposer.appliedEntries())-1].Payload, &rAfterG1)
	store.SetHaloRealm(&rAfterG1)

	wG2 := doRequest(t, routes, "PUT", "/api/v1/halo/realms/main/groups/staff", `{"label":"Staff","roles":["editor"],"included_groups":["readers"]}`, haloWriteKeyAuth("main"))
	if wG2.Code != http.StatusOK {
		t.Fatalf("PUT group staff: want 200, got %d (%s)", wG2.Code, wG2.Body.String())
	}
	var rAfterG2 pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[len(proposer.appliedEntries())-1].Payload, &rAfterG2)
	store.SetHaloRealm(&rAfterG2)

	// Reject inheritance cycle (readers includes staff -> cycle!).
	wCycle := doRequest(t, routes, "PUT", "/api/v1/halo/realms/main/groups/readers", `{"label":"Readers","roles":["viewer"],"included_groups":["staff"]}`, haloWriteKeyAuth("main"))
	if wCycle.Code != http.StatusBadRequest || !strings.Contains(wCycle.Body.String(), "cycle") {
		t.Fatalf("expected cycle 400, got %d (%s)", wCycle.Code, wCycle.Body.String())
	}

	// Create user in staff -> effective roles should include both editor & viewer, effective groups staff & readers.
	store.SetHaloUserRecord(&pb.HaloUserRecord{
		Id:       "u1",
		RealmId:  "main",
		Username: "alice",
		Groups:   []string{"staff"},
		Roles:    []string{},
	})
	wUsers := doRequest(t, routes, "GET", "/api/v1/halo/realms/main/users", "", haloReadKeyAuth("main"))
	if wUsers.Code != http.StatusOK {
		t.Fatalf("GET users: want 200, got %d", wUsers.Code)
	}
	var users []admin.HaloUserRecordDTO
	_ = json.Unmarshal(wUsers.Body.Bytes(), &users)
	if len(users) != 1 || len(users[0].EffectiveRoles) != 2 || len(users[0].EffectiveGroups) != 2 {
		t.Fatalf("expected inherited effective_roles & effective_groups, got %+v", users)
	}

	// Update group readers to add auditor -> triggers user.roles_changed webhook fan-out for alice!
	wG1Upd := doRequest(t, routes, "PUT", "/api/v1/halo/realms/main/groups/readers", `{"label":"Readers","roles":["viewer","auditor"]}`, haloWriteKeyAuth("main"))
	if wG1Upd.Code != http.StatusOK {
		t.Fatalf("PUT group readers update: want 200, got %d (%s)", wG1Upd.Code, wG1Upd.Body.String())
	}
	var rAfterG1Upd pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[len(proposer.appliedEntries())-1].Payload, &rAfterG1Upd)
	store.SetHaloRealm(&rAfterG1Upd)

	deadline := time.Now().Add(3 * time.Second)
	for hookHits.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if hookHits.Load() < 1 {
		t.Fatalf("expected user.roles_changed webhook fan-out after group update")
	}

	// Delete role viewer -> stripped from readers group.
	wDelRole := doRequest(t, routes, "DELETE", "/api/v1/halo/realms/main/roles/viewer", "", haloWriteKeyAuth("main"))
	if wDelRole.Code != http.StatusOK {
		t.Fatalf("DELETE role viewer: want 200, got %d (%s)", wDelRole.Code, wDelRole.Body.String())
	}
	var rAfterDelRole pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[len(proposer.appliedEntries())-1].Payload, &rAfterDelRole)
	store.SetHaloRealm(&rAfterDelRole)
	for _, g := range rAfterDelRole.GroupDefinitions {
		for _, rn := range g.Roles {
			if rn == "viewer" {
				t.Fatalf("deleted role viewer still present in group %s", g.Name)
			}
		}
	}

	// Delete group readers -> stripped from staff.IncludedGroups.
	wDelGrp := doRequest(t, routes, "DELETE", "/api/v1/halo/realms/main/groups/readers", "", haloWriteKeyAuth("main"))
	if wDelGrp.Code != http.StatusOK {
		t.Fatalf("DELETE group readers: want 200, got %d (%s)", wDelGrp.Code, wDelGrp.Body.String())
	}
	var rAfterDelGrp pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[len(proposer.appliedEntries())-1].Payload, &rAfterDelGrp)
	for _, g := range rAfterDelGrp.GroupDefinitions {
		for _, inc := range g.IncludedGroups {
			if inc == "readers" {
				t.Fatalf("deleted group readers still referenced in %s.included_groups", g.Name)
			}
		}
	}
}

func TestHaloPhase3_SecurityAuditFixes(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	store.SetHaloRealm(&pb.HaloRealm{Id: "sec-realm", DisplayName: "Sec", JwtAlgorithm: "ES256"})
	store.SetHaloUserRecord(&pb.HaloUserRecord{Id: "u1", RealmId: "sec-realm", Username: "alice"})

	// 1. Finding #5: invalid base_url / invite_base_url rejected with 400.
	badBaseURLs := []string{
		"javascript:alert(1)",
		"http://evil.example.com",
		"https://user:pass@app.example.com",
		"https://app.example.com?next=evil",
		"https://app.example.com#frag",
		"http://localhost:3000", // not registered on any enabled OIDC client
	}
	for _, bad := range badBaseURLs {
		b, _ := json.Marshal(map[string]any{"username": "bob", "base_url": bad})
		if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/sec-realm/invites", string(b), haloWriteKeyAuth("sec-realm")); w.Code != http.StatusBadRequest {
			t.Errorf("invite base_url %q: want 400, got %d (%s)", bad, w.Code, w.Body.String())
		}
		bReset, _ := json.Marshal(map[string]any{"base_url": bad})
		if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/sec-realm/users/u1/reset-link", string(bReset), haloWriteKeyAuth("sec-realm")); w.Code != http.StatusBadRequest {
			t.Errorf("reset-link base_url %q: want 400, got %d (%s)", bad, w.Code, w.Body.String())
		}
		bLegacy, _ := json.Marshal(map[string]any{"invite": true, "username": "bob", "invite_base_url": bad})
		if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/sec-realm/users", string(bLegacy), haloWriteKeyAuth("sec-realm")); w.Code != http.StatusBadRequest {
			t.Errorf("legacy invite_base_url %q: want 400, got %d (%s)", bad, w.Code, w.Body.String())
		}
	}

	// Valid .onion base_url accepted.
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/sec-realm/invites", `{"username":"onion-user","base_url":"http://examplev3aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"}`, haloWriteKeyAuth("sec-realm")); w.Code != http.StatusCreated {
		t.Fatalf("valid .onion base_url: want 201, got %d (%s)", w.Code, w.Body.String())
	}

	// 2. Finding #8: malformed JSON on reset-link returns 400 instead of silently defaulting.
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/sec-realm/users/u1/reset-link", `{bad-json`, haloWriteKeyAuth("sec-realm")); w.Code != http.StatusBadRequest {
		t.Fatalf("malformed json reset-link: want 400, got %d (%s)", w.Code, w.Body.String())
	}
	// Empty body still allowed (EOF).
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/sec-realm/users/u1/reset-link", ``, haloWriteKeyAuth("sec-realm")); w.Code != http.StatusCreated {
		t.Fatalf("empty body reset-link: want 201, got %d (%s)", w.Code, w.Body.String())
	}

	// 3. Finding #4: >256 ad-hoc role definitions rejected with 400.
	fullDefs := make([]*pb.HaloRoleDef, 256)
	for i := range fullDefs {
		fullDefs[i] = &pb.HaloRoleDef{Name: "r" + jsonNumber(i)}
	}
	store.SetHaloRealm(&pb.HaloRealm{Id: "full-realm", DisplayName: "Full", RoleDefinitions: fullDefs})
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/full-realm/invites", `{"username":"overflow","roles":["one-too-many"]}`, haloWriteKeyAuth("full-realm")); w.Code != http.StatusBadRequest {
		t.Fatalf("overflow ad-hoc role on invite: want 400, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/full-realm/users", `{"username":"overflow-u","roles":["one-too-many"]}`, haloWriteKeyAuth("full-realm")); w.Code != http.StatusBadRequest {
		t.Fatalf("overflow ad-hoc role on create user: want 400, got %d (%s)", w.Code, w.Body.String())
	}
}

func jsonNumber(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestHalo_DefaultReturnURL_And_InviteReturnTo(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	// Invalid default_return_url rejected on create.
	for _, bad := range []string{"javascript:alert(1)", "http://evil.example.com/app", "https://user:pass@app.example.com/app", "https://app.example.com\\evil"} {
		b, _ := json.Marshal(map[string]any{"id": "bad-ret", "default_return_url": bad})
		if w := doRequest(t, routes, "POST", "/api/v1/halo/realms", string(b), adminAuth()); w.Code != http.StatusBadRequest {
			t.Errorf("default_return_url %q: want 400, got %d (%s)", bad, w.Code, w.Body.String())
		}
	}

	// Valid default_return_url round-trips on create, get, and update.
	wCreate := doRequest(t, routes, "POST", "/api/v1/halo/realms", `{
		"id": "ret-realm",
		"display_name": "Return Realm",
		"default_return_url": "https://app.example.com/admin"
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST realm default_return_url: want 201, got %d (%s)", wCreate.Code, wCreate.Body.String())
	}
	var createdDTO admin.HaloRealmDTO
	_ = json.Unmarshal(wCreate.Body.Bytes(), &createdDTO)
	if createdDTO.DefaultReturnURL != "https://app.example.com/admin" {
		t.Fatalf("expected default_return_url round-trip, got %q", createdDTO.DefaultReturnURL)
	}
	var pbRealm pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbRealm)
	store.SetHaloRealm(&pbRealm)

	// Invalid return_to rejected on invite create (does not match default_return_url / OIDC / bound domain).
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/ret-realm/invites", `{"username":"alice","return_to":"https://evil.example.net/cb"}`, haloWriteKeyAuth("ret-realm")); w.Code != http.StatusBadRequest {
		t.Fatalf("untrusted invite return_to: want 400, got %d (%s)", w.Code, w.Body.String())
	}

	// Valid return_to matching realm default_return_url origin is stored in MetadataJson.
	before := len(proposer.appliedEntries())
	wInv := doRequest(t, routes, "POST", "/api/v1/halo/realms/ret-realm/invites", `{"username":"alice","return_to":"https://app.example.com/settings"}`, haloWriteKeyAuth("ret-realm"))
	if wInv.Code != http.StatusCreated {
		t.Fatalf("valid invite return_to: want 201, got %d (%s)", wInv.Code, wInv.Body.String())
	}
	var tok pb.HaloTokenRecord
	_ = proto.Unmarshal(proposer.appliedEntries()[before].Payload, &tok)
	if !strings.Contains(tok.MetadataJson, `"return_to":"https://app.example.com/settings"`) {
		t.Fatalf("expected MetadataJson with return_to, got %q", tok.MetadataJson)
	}

	// PUT invalid default_return_url rejected; PUT valid update succeeds; PUT "" clears it.
	if w := doRequest(t, routes, "PUT", "/api/v1/halo/realms/ret-realm", `{"default_return_url":"ftp://app.example.com"}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid default_return_url: want 400, got %d", w.Code)
	}
	wUpd := doRequest(t, routes, "PUT", "/api/v1/halo/realms/ret-realm", `{"default_return_url":"https://app.example.com/home"}`, adminAuth())
	if wUpd.Code != http.StatusOK || !strings.Contains(wUpd.Body.String(), `"default_return_url":"https://app.example.com/home"`) {
		t.Fatalf("PUT valid default_return_url: status=%d body=%s", wUpd.Code, wUpd.Body.String())
	}
	wClr := doRequest(t, routes, "PUT", "/api/v1/halo/realms/ret-realm", `{"default_return_url":""}`, adminAuth())
	if wClr.Code != http.StatusOK || strings.Contains(wClr.Body.String(), `"default_return_url"`) {
		t.Fatalf("PUT clear default_return_url: status=%d body=%s", wClr.Code, wClr.Body.String())
	}
}
