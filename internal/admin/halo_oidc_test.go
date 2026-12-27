package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func manageKeyAuth() *admin.AuthInfo {
	return &admin.AuthInfo{
		Username:       "manager",
		Role:           pb.UserRole_ADMIN,
		KeyID:          "k_manage",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE, pb.APIKeyScope_SCOPE_MANAGE},
		AllowedDomains: []string{"*"},
	}
}

func setupHaloOIDCTest(t *testing.T) (*config.Store, *mockRaftProposer, http.Handler) {
	t.Helper()
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	store.SetHaloRealm(&pb.HaloRealm{
		Id:           "main",
		DisplayName:  "Main Realm",
		JwtAlgorithm: "ES256",
	})
	return store, proposer, h.Routes()
}

func TestHaloOIDC_CRUD_SecretLifecycle_Transitions_And_Revoke(t *testing.T) {
	store, proposer, routes := setupHaloOIDCTest(t)

	// Empty list initially.
	wList0 := doRequest(t, routes, "GET", "/api/v1/halo/realms/main/oidc-clients", "", manageKeyAuth())
	if wList0.Code != http.StatusOK || strings.TrimSpace(wList0.Body.String()) != "[]" {
		t.Fatalf("GET initial oidc-clients: status=%d body=%s", wList0.Code, wList0.Body.String())
	}

	// Create confidential client with auto-generated client_id.
	wCreate := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/oidc-clients", `{
		"name": "Grafana",
		"redirect_uris": ["https://grafana.example.com/login/generic_oauth"],
		"post_logout_redirect_uris": ["https://grafana.example.com/"],
		"allowed_scopes": ["openid", "profile", "email", "groups", "offline_access"],
		"required_roles": ["viewer"],
		"required_groups": ["ops"],
		"id_token_alg": "RS256",
		"access_token_ttl_seconds": 600,
		"refresh_token_ttl_days": 14
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST oidc-client: status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}
	var created admin.HaloOIDCClientSecretResponse
	if err := json.Unmarshal(wCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if !strings.HasPrefix(created.ClientID, "halo_") {
		t.Fatalf("expected auto-generated halo_<hex> client_id, got %q", created.ClientID)
	}
	if !strings.HasPrefix(created.ClientSecret, "flaron_oidc_") || len(created.ClientSecret) < 40 {
		t.Fatalf("unexpected client_secret format: %q", created.ClientSecret)
	}
	if created.Public || !created.HasClientSecret || !created.Enabled || !created.RequirePKCE {
		t.Fatalf("unexpected created flags: %+v", created)
	}
	if created.AccessTokenTTLSeconds != 600 || created.RefreshTokenTTLDays != 14 || created.IDTokenAlg != "RS256" {
		t.Fatalf("unexpected created settings: %+v", created)
	}

	// Verify stored secret is SHA-256 hash only.
	var pbClient pb.HaloOIDCClient
	if err := proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbClient); err != nil {
		t.Fatalf("unmarshal pb client: %v", err)
	}
	wantHash := sha256.Sum256([]byte(created.ClientSecret))
	if !bytes.Equal(pbClient.ClientSecretHash, wantHash[:]) {
		t.Fatalf("stored client_secret_hash does not match SHA-256 of returned secret")
	}
	hashHex := hex.EncodeToString(wantHash[:])
	store.SetHaloOIDCClient(&pbClient)

	// GET and LIST never return client_secret or hash.
	wGet := doRequest(t, routes, "GET", "/api/v1/halo/realms/main/oidc-clients/"+created.ClientID, "", manageKeyAuth())
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET oidc-client: status=%d body=%s", wGet.Code, wGet.Body.String())
	}
	for _, needle := range []string{`"client_secret"`, `"client_secret_hash"`, created.ClientSecret, hashHex} {
		if strings.Contains(wGet.Body.String(), needle) {
			t.Fatalf("GET leaked %q: %s", needle, wGet.Body.String())
		}
	}
	wList := doRequest(t, routes, "GET", "/api/v1/halo/realms/main/oidc-clients", "", manageKeyAuth())
	if wList.Code != http.StatusOK {
		t.Fatalf("LIST oidc-clients: status=%d body=%s", wList.Code, wList.Body.String())
	}
	for _, needle := range []string{`"client_secret"`, `"client_secret_hash"`, created.ClientSecret, hashHex} {
		if strings.Contains(wList.Body.String(), needle) {
			t.Fatalf("LIST leaked %q: %s", needle, wList.Body.String())
		}
	}

	// Update confidential client (stays confidential) -> does not return secret.
	wUpd := doRequest(t, routes, "PUT", "/api/v1/halo/realms/main/oidc-clients/"+created.ClientID, `{
		"name": "Grafana Prod",
		"redirect_uris": ["https://grafana.example.com/login/generic_oauth"],
		"skip_consent": true,
		"require_pkce": false
	}`, adminAuth())
	if wUpd.Code != http.StatusOK {
		t.Fatalf("PUT oidc-client: status=%d body=%s", wUpd.Code, wUpd.Body.String())
	}
	if strings.Contains(wUpd.Body.String(), `"client_secret"`) {
		t.Fatalf("confidential->confidential PUT must not return client_secret: %s", wUpd.Body.String())
	}
	var pbUpd pb.HaloOIDCClient
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &pbUpd)
	if !bytes.Equal(pbUpd.ClientSecretHash, wantHash[:]) || pbUpd.RequirePkce || !pbUpd.SkipConsent {
		t.Fatalf("unexpected updated confidential client: %+v", &pbUpd)
	}
	store.SetHaloOIDCClient(&pbUpd)

	// Rotate secret -> returns new secret and updates hash.
	wRot := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/oidc-clients/"+created.ClientID+"/rotate-secret", "", adminAuth())
	if wRot.Code != http.StatusOK {
		t.Fatalf("POST rotate-secret: status=%d body=%s", wRot.Code, wRot.Body.String())
	}
	var rotated admin.HaloOIDCClientSecretResponse
	_ = json.Unmarshal(wRot.Body.Bytes(), &rotated)
	if !strings.HasPrefix(rotated.ClientSecret, "flaron_oidc_") || rotated.ClientSecret == created.ClientSecret {
		t.Fatalf("rotate-secret did not issue a new secret: %q", rotated.ClientSecret)
	}
	var pbRot pb.HaloOIDCClient
	_ = proto.Unmarshal(proposer.appliedEntries()[2].Payload, &pbRot)
	newHash := sha256.Sum256([]byte(rotated.ClientSecret))
	if !bytes.Equal(pbRot.ClientSecretHash, newHash[:]) {
		t.Fatalf("rotated secret hash mismatch")
	}
	store.SetHaloOIDCClient(&pbRot)

	// Revoke bumps revoked_before_unix monotonically (even within same second).
	wRev1 := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/oidc-clients/"+created.ClientID+"/revoke", "", adminAuth())
	if wRev1.Code != http.StatusOK {
		t.Fatalf("POST revoke #1: status=%d body=%s", wRev1.Code, wRev1.Body.String())
	}
	var pbRev1 pb.HaloOIDCClient
	_ = proto.Unmarshal(proposer.appliedEntries()[3].Payload, &pbRev1)
	if pbRev1.RevokedBeforeUnix <= 0 {
		t.Fatalf("expected positive revoked_before_unix, got %d", pbRev1.RevokedBeforeUnix)
	}
	store.SetHaloOIDCClient(&pbRev1)

	wRev2 := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/oidc-clients/"+created.ClientID+"/revoke", "", adminAuth())
	if wRev2.Code != http.StatusOK {
		t.Fatalf("POST revoke #2: status=%d body=%s", wRev2.Code, wRev2.Body.String())
	}
	var pbRev2 pb.HaloOIDCClient
	_ = proto.Unmarshal(proposer.appliedEntries()[4].Payload, &pbRev2)
	if pbRev2.RevokedBeforeUnix <= pbRev1.RevokedBeforeUnix {
		t.Fatalf("expected monotonic revoked_before_unix bump: %d <= %d", pbRev2.RevokedBeforeUnix, pbRev1.RevokedBeforeUnix)
	}
	store.SetHaloOIDCClient(&pbRev2)

	// Transition Confidential -> Public clears secret hash and forces require_pkce=true.
	wToPub := doRequest(t, routes, "PUT", "/api/v1/halo/realms/main/oidc-clients/"+created.ClientID, `{
		"name": "Grafana Public",
		"public": true,
		"require_pkce": false,
		"redirect_uris": ["https://grafana.example.com/login/generic_oauth"]
	}`, adminAuth())
	if wToPub.Code != http.StatusOK {
		t.Fatalf("PUT confidential->public: status=%d body=%s", wToPub.Code, wToPub.Body.String())
	}
	if strings.Contains(wToPub.Body.String(), `"client_secret"`) {
		t.Fatalf("confidential->public must not emit client_secret: %s", wToPub.Body.String())
	}
	var pbPub pb.HaloOIDCClient
	_ = proto.Unmarshal(proposer.appliedEntries()[5].Payload, &pbPub)
	if !pbPub.Public || !pbPub.RequirePkce || len(pbPub.ClientSecretHash) != 0 {
		t.Fatalf("confidential->public did not clear secret / force PKCE: %+v", &pbPub)
	}
	store.SetHaloOIDCClient(&pbPub)

	// Rotate-secret on public client returns 400.
	wRotPub := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/oidc-clients/"+created.ClientID+"/rotate-secret", "", adminAuth())
	if wRotPub.Code != http.StatusBadRequest {
		t.Fatalf("rotate-secret on public client: want 400, got %d (%s)", wRotPub.Code, wRotPub.Body.String())
	}

	// Transition Public -> Confidential generates and reveals a new secret once.
	wToConf := doRequest(t, routes, "PUT", "/api/v1/halo/realms/main/oidc-clients/"+created.ClientID, `{
		"name": "Grafana Confidential",
		"public": false,
		"redirect_uris": ["https://grafana.example.com/login/generic_oauth"]
	}`, adminAuth())
	if wToConf.Code != http.StatusOK {
		t.Fatalf("PUT public->confidential: status=%d body=%s", wToConf.Code, wToConf.Body.String())
	}
	var toConfResp admin.HaloOIDCClientSecretResponse
	_ = json.Unmarshal(wToConf.Body.Bytes(), &toConfResp)
	if toConfResp.Public || !toConfResp.HasClientSecret || !strings.HasPrefix(toConfResp.ClientSecret, "flaron_oidc_") {
		t.Fatalf("public->confidential did not reveal new secret: %+v", toConfResp)
	}
	var pbConf pb.HaloOIDCClient
	_ = proto.Unmarshal(proposer.appliedEntries()[6].Payload, &pbConf)
	confHash := sha256.Sum256([]byte(toConfResp.ClientSecret))
	if !bytes.Equal(pbConf.ClientSecretHash, confHash[:]) {
		t.Fatalf("public->confidential hash mismatch")
	}
	store.SetHaloOIDCClient(&pbConf)

	// Duplicate client_id returns 409.
	wDup := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/oidc-clients", fmt.Sprintf(`{
		"client_id": %q,
		"name": "Dup",
		"redirect_uris": ["https://app.example.com/cb"]
	}`, created.ClientID), adminAuth())
	if wDup.Code != http.StatusConflict {
		t.Fatalf("duplicate client_id: want 409, got %d", wDup.Code)
	}

	// Delete client.
	wDel := doRequest(t, routes, "DELETE", "/api/v1/halo/realms/main/oidc-clients/"+created.ClientID, "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE oidc-client: status=%d body=%s", wDel.Code, wDel.Body.String())
	}
	if proposer.appliedEntries()[7].Type != pb.EntryType_HALO_OIDC_CLIENT_DELETE {
		t.Fatalf("expected HALO_OIDC_CLIENT_DELETE entry, got %v", proposer.appliedEntries()[7].Type)
	}
}

func TestHaloOIDC_Validation_And_CreatePublic(t *testing.T) {
	_, proposer, routes := setupHaloOIDCTest(t)

	// Valid public native/SPA/loopback/onion client forces require_pkce and has no secret.
	wPub := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/oidc-clients", `{
		"client_id": "mobile-app",
		"name": "Photos App",
		"public": true,
		"require_pkce": false,
		"redirect_uris": [
			"https://photos.example.com/cb",
			"http://localhost:3000/cb",
			"http://127.0.0.1:8080/cb",
			"http://[::1]:9000/cb",
			"http://examplev3aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion/cb",
			"app.immich://oauth"
		],
		"post_logout_redirect_uris": ["https://photos.example.com/"]
	}`, adminAuth())
	if wPub.Code != http.StatusCreated {
		t.Fatalf("create valid public client: status=%d body=%s", wPub.Code, wPub.Body.String())
	}
	if strings.Contains(wPub.Body.String(), `"client_secret"`) {
		t.Fatalf("public create must not emit client_secret: %s", wPub.Body.String())
	}
	var pubDTO admin.HaloOIDCClientDTO
	_ = json.Unmarshal(wPub.Body.Bytes(), &pubDTO)
	if !pubDTO.Public || !pubDTO.RequirePKCE || pubDTO.HasClientSecret {
		t.Fatalf("unexpected public DTO: %+v", pubDTO)
	}
	if pubDTO.AccessTokenTTLSeconds != 300 || pubDTO.RefreshTokenTTLDays != 30 {
		t.Fatalf("expected default TTLs 300/30, got %d/%d", pubDTO.AccessTokenTTLSeconds, pubDTO.RefreshTokenTTLDays)
	}
	if len(proposer.appliedEntries()) != 1 {
		t.Fatalf("expected 1 applied entry, got %d", len(proposer.appliedEntries()))
	}

	// Build >32 redirect URIs payload.
	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("https://app.example.com/cb/%d", i)
	}
	tooManyJSON, _ := json.Marshal(tooMany)

	badCases := []struct {
		name string
		body string
	}{
		{"missing name", `{"redirect_uris":["https://app.example.com/cb"]}`},
		{"bad client_id uppercase", `{"client_id":"BadID","name":"App","redirect_uris":["https://app.example.com/cb"]}`},
		{"bad client_id short", `{"client_id":"a","name":"App","redirect_uris":["https://app.example.com/cb"]}`},
		{"empty redirect_uris", `{"name":"App","redirect_uris":[]}`},
		{"too many redirect_uris", fmt.Sprintf(`{"name":"App","redirect_uris":%s}`, tooManyJSON)},
		{"http non-loopback", `{"name":"App","redirect_uris":["http://app.example.com/cb"]}`},
		{"redirect fragment", `{"name":"App","redirect_uris":["https://app.example.com/cb#frag"]}`},
		{"redirect bare fragment", `{"name":"App","redirect_uris":["https://app.example.com/cb#"]}`},
		{"redirect userinfo", `{"name":"App","redirect_uris":["https://user:pass@app.example.com/cb"]}`},
		{"redirect wildcard host", `{"name":"App","redirect_uris":["https://*.example.com/cb"]}`},
		{"redirect javascript scheme", `{"name":"App","redirect_uris":["javascript:alert(1)"]}`},
		{"redirect data scheme", `{"name":"App","redirect_uris":["data:text/html,hi"]}`},
		{"redirect file scheme", `{"name":"App","redirect_uris":["file:///etc/passwd"]}`},
		{"bad post_logout http", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"post_logout_redirect_uris":["http://app.example.com/out"]}`},
		{"too many post_logout", fmt.Sprintf(`{"name":"App","redirect_uris":["https://app.example.com/cb"],"post_logout_redirect_uris":%s}`, tooManyJSON)},
		{"scopes empty array", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"allowed_scopes":[]}`},
		{"scopes missing openid", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"allowed_scopes":["profile","email"]}`},
		{"scopes unknown", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"allowed_scopes":["openid","superadmin"]}`},
		{"invalid id_token_alg", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"id_token_alg":"HS256"}`},
		{"access ttl too low", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"access_token_ttl_seconds":30}`},
		{"access ttl too high", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"access_token_ttl_seconds":90000}`},
		{"refresh ttl negative", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"refresh_token_ttl_days":-1}`},
		{"refresh ttl too high", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"refresh_token_ttl_days":366}`},
	}

	for _, tc := range badCases {
		w := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/oidc-clients", tc.body, adminAuth())
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d (%s)", tc.name, w.Code, w.Body.String())
		}
	}

	// Non-existent realm returns 404.
	wNoRealm := doRequest(t, routes, "GET", "/api/v1/halo/realms/missing/oidc-clients", "", adminAuth())
	if wNoRealm.Code != http.StatusNotFound {
		t.Fatalf("missing realm GET: want 404, got %d", wNoRealm.Code)
	}
}

func TestHaloOIDC_RBAC_And_Follower(t *testing.T) {
	store, _, routes := setupHaloOIDCTest(t)
	store.SetHaloOIDCClient(&pb.HaloOIDCClient{
		ClientId:     "app1",
		RealmId:      "main",
		Name:         "App One",
		Enabled:      true,
		RedirectUris: []string{"https://app.example.com/cb"},
	})

	// Unauthenticated -> 401.
	wNoAuth := doRequest(t, routes, "GET", "/api/v1/halo/realms/main/oidc-clients", "", nil)
	if wNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET: want 401, got %d", wNoAuth.Code)
	}

	// Operator -> 403 on all endpoints.
	for _, ep := range []struct{ method, path, body string }{
		{"GET", "/api/v1/halo/realms/main/oidc-clients", ""},
		{"GET", "/api/v1/halo/realms/main/oidc-clients/app1", ""},
		{"POST", "/api/v1/halo/realms/main/oidc-clients", `{"name":"X","redirect_uris":["https://app.example.com/cb"]}`},
	} {
		w := doRequest(t, routes, ep.method, ep.path, ep.body, operatorAuth("*"))
		if w.Code != http.StatusForbidden {
			t.Errorf("operator %s %s: want 403, got %d", ep.method, ep.path, w.Code)
		}
	}

	// Manage API key -> allowed on GET, forbidden on all mutations.
	for _, path := range []string{"/api/v1/halo/realms/main/oidc-clients", "/api/v1/halo/realms/main/oidc-clients/app1"} {
		w := doRequest(t, routes, "GET", path, "", manageKeyAuth())
		if w.Code != http.StatusOK {
			t.Errorf("manage GET %s: want 200, got %d (%s)", path, w.Code, w.Body.String())
		}
	}
	for _, ep := range []struct{ method, path, body string }{
		{"POST", "/api/v1/halo/realms/main/oidc-clients", `{"name":"X","redirect_uris":["https://app.example.com/cb"]}`},
		{"PUT", "/api/v1/halo/realms/main/oidc-clients/app1", `{"name":"X","redirect_uris":["https://app.example.com/cb"]}`},
		{"DELETE", "/api/v1/halo/realms/main/oidc-clients/app1", ""},
		{"POST", "/api/v1/halo/realms/main/oidc-clients/app1/rotate-secret", ""},
		{"POST", "/api/v1/halo/realms/main/oidc-clients/app1/revoke", ""},
	} {
		w := doRequest(t, routes, ep.method, ep.path, ep.body, manageKeyAuth())
		if w.Code != http.StatusForbidden {
			t.Errorf("manage %s %s: want 403, got %d (%s)", ep.method, ep.path, w.Code, w.Body.String())
		}
	}

	// Follower -> 503 on writes.
	followerH := admin.NewHandler(store, &mockRaftProposer{isLeader: false})
	wFollower := doRequest(t, followerH.Routes(), "POST", "/api/v1/halo/realms/main/oidc-clients", `{"name":"X","redirect_uris":["https://app.example.com/cb"]}`, adminAuth())
	if wFollower.Code != http.StatusServiceUnavailable {
		t.Fatalf("follower POST: want 503, got %d", wFollower.Code)
	}
}
