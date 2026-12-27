package admin_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	haloemail "github.com/flaron-cdn/flaron/internal/halo/email"
	"google.golang.org/protobuf/proto"
)

func TestHaloAAA_Realms_Keys_Users_Invites_EmailProviders_Templates_Audit(t *testing.T) {
	// Mock Resend API server for test email & invite delivery
	var emailSentCount int
	mockMailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		emailSentCount++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"msg_test_123"}`))
	}))
	defer mockMailSrv.Close()

	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	auditLog := admin.NewAuditLog(100)
	h := admin.NewHandler(store, proposer,
		admin.WithAuditStore(auditLog),
		admin.WithHaloEmailSenderOptions(
			haloemail.WithAllowInsecureHTTPForTest(),
			haloemail.WithEndpointOverrideForTest(mockMailSrv.URL),
		),
	)
	routes := h.Routes()
	store.SetDomain(&pb.DomainConfig{Domain: "app.example.com", Origin: "web"})

	// 1. Follower returns 503 on writes
	followerH := admin.NewHandler(store, &mockRaftProposer{isLeader: false})
	wFollower := doRequest(t, followerH.Routes(), "POST", "/api/v1/halo/realms", `{"id":"r-fail"}`, adminAuth())
	if wFollower.Code != http.StatusServiceUnavailable {
		t.Fatalf("follower POST realm: want 503, got %d", wFollower.Code)
	}

	// 2. Email Provider CRUD + secret masking + preservation on blank update + test send
	wProvCreate := doRequest(t, routes, "POST", "/api/v1/halo/email-providers", `{
		"id": "prov-resend",
		"name": "Primary Resend",
		"provider_type": "resend",
		"from_address": "auth@example.com",
		"from_name": "Example Auth",
		"api_key": "re_super_secret_token_999"
	}`, adminAuth())
	if wProvCreate.Code != http.StatusCreated {
		t.Fatalf("POST email provider: status=%d body=%s", wProvCreate.Code, wProvCreate.Body.String())
	}
	if strings.Contains(wProvCreate.Body.String(), "re_super_secret_token_999") {
		t.Fatalf("raw email provider api_key leaked in response: %s", wProvCreate.Body.String())
	}
	var provDTO admin.HaloEmailProviderDTO
	_ = json.Unmarshal(wProvCreate.Body.Bytes(), &provDTO)
	if !provDTO.HasAPIKey || provDTO.ID != "prov-resend" {
		t.Fatalf("unexpected email provider DTO: %+v", provDTO)
	}
	var pbProv pb.HaloEmailProvider
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbProv)
	store.SetHaloEmailProvider(&pbProv)

	// Update with blank api_key preserves stored secret
	wProvUpd := doRequest(t, routes, "PUT", "/api/v1/halo/email-providers/prov-resend", `{
		"name": "Updated Resend",
		"provider_type": "resend",
		"from_address": "auth@example.com"
	}`, adminAuth())
	if wProvUpd.Code != http.StatusOK {
		t.Fatalf("PUT email provider: status=%d body=%s", wProvUpd.Code, wProvUpd.Body.String())
	}
	var pbProvUpd pb.HaloEmailProvider
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &pbProvUpd)
	if pbProvUpd.ApiKey != "re_super_secret_token_999" {
		t.Fatalf("blank api_key on update wiped stored secret!")
	}
	store.SetHaloEmailProvider(&pbProvUpd)

	// Send test email
	wMailTest := doRequest(t, routes, "POST", "/api/v1/halo/email-providers/prov-resend/test", `{"to":"alice@example.com"}`, adminAuth())
	if wMailTest.Code != http.StatusOK || !strings.Contains(wMailTest.Body.String(), "msg_test_123") {
		t.Fatalf("POST email provider test: status=%d body=%s", wMailTest.Code, wMailTest.Body.String())
	}

	// 3. Realm CRUD + auto-generated keys + template validation & preview
	wBadTmpl := doRequest(t, routes, "POST", "/api/v1/halo/realms", `{
		"id": "bad-realm",
		"theme": {"custom_css": "body { color: red; } </style><script>alert(1)</script>"}
	}`, adminAuth())
	if wBadTmpl.Code != http.StatusBadRequest {
		t.Fatalf("invalid theme custom_css: want 400, got %d", wBadTmpl.Code)
	}

	wRealmCreate := doRequest(t, routes, "POST", "/api/v1/halo/realms", `{
		"id": "main",
		"display_name": "Main Realm",
		"rp_id": "example.com",
		"cookie_domain": ".example.com",
		"jwt_algorithm": "ES256",
		"email_provider_id": "prov-resend",
		"auth_policy": {
			"registration_mode": "invite_only",
			"email_mode": "required_verified",
			"allowed_login_methods": ["password", "passkey", "magic_link", "totp"],
			"mfa_policy": "optional"
		}
	}`, adminAuth())
	if wRealmCreate.Code != http.StatusCreated {
		t.Fatalf("POST realm: status=%d body=%s", wRealmCreate.Code, wRealmCreate.Body.String())
	}
	if strings.Contains(wRealmCreate.Body.String(), "private_key") || strings.Contains(wRealmCreate.Body.String(), "cookie_signing_key") {
		t.Fatalf("private signing material leaked in realm DTO: %s", wRealmCreate.Body.String())
	}
	var realmDTO admin.HaloRealmDTO
	_ = json.Unmarshal(wRealmCreate.Body.Bytes(), &realmDTO)
	if len(realmDTO.SigningKeys) != 1 || !realmDTO.SigningKeys[0].Primary {
		t.Fatalf("expected 1 auto-generated primary signing key: %+v", realmDTO.SigningKeys)
	}
	var pbRealm pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[2].Payload, &pbRealm)
	if len(pbRealm.CookieSigningKey) != 32 || len(pbRealm.SigningKeys) != 1 {
		t.Fatalf("persisted realm missing auto-generated keys")
	}
	store.SetHaloRealm(&pbRealm)

	// Rotate signing key -> keeps old key retiring & publishes both in JWKS
	wRotate := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/keys/rotate", `{"algorithm":"EdDSA","grace_hours":24}`, adminAuth())
	if wRotate.Code != http.StatusOK {
		t.Fatalf("POST rotate key: status=%d body=%s", wRotate.Code, wRotate.Body.String())
	}
	var pbRealmRot pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[3].Payload, &pbRealmRot)
	store.SetHaloRealm(&pbRealmRot)

	wJWKS := doRequest(t, routes, "GET", "/api/v1/halo/realms/main/jwks", "", adminAuth())
	if wJWKS.Code != http.StatusOK || !strings.Contains(wJWKS.Body.String(), pbRealmRot.SigningKeys[0].Kid) || !strings.Contains(wJWKS.Body.String(), pbRealmRot.SigningKeys[1].Kid) {
		t.Fatalf("GET realm JWKS: status=%d body=%s", wJWKS.Code, wJWKS.Body.String())
	}

	// Template preview (page + email)
	wPrevPage := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/templates/preview", `{"kind":"page","template":"login"}`, adminAuth())
	if wPrevPage.Code != http.StatusOK || !strings.Contains(wPrevPage.Body.String(), "Main Realm") {
		t.Fatalf("preview page: status=%d body=%s", wPrevPage.Code, wPrevPage.Body.String())
	}
	wPrevEmail := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/templates/preview", `{"kind":"email","template":"invite"}`, adminAuth())
	if wPrevEmail.Code != http.StatusOK || !strings.Contains(wPrevEmail.Body.String(), "subject") {
		t.Fatalf("preview email: status=%d body=%s", wPrevEmail.Code, wPrevEmail.Body.String())
	}

	// 4. Connect domain Halo config to realm with passthrough + protected_rules
	wDomHalo := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com/halo", `{
		"enabled": true,
		"realm_id": "main",
		"mode": "passthrough",
		"expose_root_routes": true,
		"allow_onion_http": true,
		"protected_rules": [{"path_prefix": "/admin", "methods": ["GET"], "required_roles": ["admin"], "require_mfa": true}]
	}`, adminAuth())
	if wDomHalo.Code != http.StatusOK {
		t.Fatalf("PUT domain halo realm bind: status=%d body=%s", wDomHalo.Code, wDomHalo.Body.String())
	}
	var domHaloDTO admin.HaloConfigResponse
	_ = json.Unmarshal(wDomHalo.Body.Bytes(), &domHaloDTO)
	if !domHaloDTO.Enabled || domHaloDTO.RealmID != "main" || domHaloDTO.Mode != "passthrough" || len(domHaloDTO.ProtectedRules) != 1 {
		t.Fatalf("unexpected domain halo DTO: %+v", domHaloDTO)
	}

	// 5. Realm Users (direct create + revoke + invite)
	wUserCreate := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/users", `{
		"username": "alice",
		"email": "alice@example.com",
		"password": "very-strong-password-123",
		"roles": ["admin"]
	}`, adminAuth())
	if wUserCreate.Code != http.StatusCreated {
		t.Fatalf("POST realm user: status=%d body=%s", wUserCreate.Code, wUserCreate.Body.String())
	}
	var userDTO admin.HaloUserRecordDTO
	_ = json.Unmarshal(wUserCreate.Body.Bytes(), &userDTO)
	if !userDTO.HasPassword || userDTO.SessionEpoch != 1 {
		t.Fatalf("unexpected realm user DTO: %+v", userDTO)
	}
	var pbUser pb.HaloUserRecord
	entries := proposer.appliedEntries()
	_ = proto.Unmarshal(entries[len(entries)-1].Payload, &pbUser)
	store.SetHaloUserRecord(&pbUser)

	wRevoke := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/users/"+userDTO.ID+"/revoke", "", adminAuth())
	if wRevoke.Code != http.StatusOK || !strings.Contains(wRevoke.Body.String(), `"session_epoch":2`) {
		t.Fatalf("POST revoke user: status=%d body=%s", wRevoke.Code, wRevoke.Body.String())
	}

	// Send invite email
	wInvite := doRequest(t, routes, "POST", "/api/v1/halo/realms/main/users", `{
		"invite": true,
		"email": "bob@example.com",
		"roles": ["member"]
	}`, adminAuth())
	if wInvite.Code != http.StatusCreated || !strings.Contains(wInvite.Body.String(), `"email_sent":true`) {
		t.Fatalf("POST invite: status=%d body=%s", wInvite.Code, wInvite.Body.String())
	}
	if emailSentCount != 2 {
		t.Fatalf("expected 2 outbound emails (test + invite), got %d", emailSentCount)
	}

	// 6. Halo Audit Log endpoint filters halo.* events
	auditLog.Record(admin.AuditEntry{
		Timestamp: time.Now().UTC(),
		User:      "alice",
		Action:    "halo.login_success",
		Resource:  "main",
		Result:    "success",
	})
	auditLog.Record(admin.AuditEntry{
		Timestamp: time.Now().UTC(),
		User:      "admin",
		Action:    "domain.update",
		Resource:  "app.example.com",
		Result:    "success",
	})
	wAudit := doRequest(t, routes, "GET", "/api/v1/halo/audit?realm_id=main", "", adminAuth())
	if wAudit.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/halo/audit: status=%d body=%s", wAudit.Code, wAudit.Body.String())
	}
	var auditRes admin.AuditQueryResult
	_ = json.Unmarshal(wAudit.Body.Bytes(), &auditRes)
	if auditRes.Total != 1 || auditRes.Entries[0].Action != "halo.login_success" {
		t.Fatalf("unexpected halo audit result: %+v", auditRes)
	}
}

func TestShieldV2_AdminAPI_FormGateSecretRotation_And_PrivacyPassIssuer(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()
	store.SetDomain(&pb.DomainConfig{Domain: "app.example.com", Origin: "web"})

	// 1. Update domain Shield with v2 fields -> auto-generates site_key & secret_key, masks secret_key on response
	wShield := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com/shield", `{
		"enabled": true,
		"mode": "enforce",
		"challenge_mode": "passive",
		"privacy_pass": {"enabled": true, "self_issuer_enabled": true, "batch_size": 5, "external_issuer_urls": ["https://issuer.example.org"]},
		"behavioural": {"enabled": true, "honeypot_enabled": true, "timing_enabled": true, "min_form_dwell_ms": 1000, "entropy_threshold": 35, "tor_safe_mode": true},
		"form_gate": {"enabled": true, "default_mode": "managed", "protected_post_paths": ["/contact"], "token_ttl_seconds": 300}
	}`, adminAuth())
	if wShield.Code != http.StatusOK {
		t.Fatalf("PUT shield v2: status=%d body=%s", wShield.Code, wShield.Body.String())
	}
	var sc admin.ShieldConfigResponse
	_ = json.Unmarshal(wShield.Body.Bytes(), &sc)
	if sc.ChallengeMode != "passive" || sc.PrivacyPass == nil || sc.Behavioural == nil || sc.FormGate == nil {
		t.Fatalf("missing Shield v2 fields in response: %+v", sc)
	}
	if sc.FormGate.SiteKey == "" || !sc.FormGate.HasSecretKey || sc.FormGate.SecretKey != "" {
		t.Fatalf("expected auto-generated site_key + masked secret_key, got %+v", sc.FormGate)
	}
	var pbDom pb.DomainConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbDom)
	store.SetDomain(&pbDom)

	// 2. Rotate Form-Gate secret returns new secret once
	wRotGate := doRequest(t, routes, "POST", "/api/v1/domains/app.example.com/shield/rotate-gate-secret", "", adminAuth())
	if wRotGate.Code != http.StatusOK || !strings.Contains(wRotGate.Body.String(), "fg_sec_") {
		t.Fatalf("POST rotate-gate-secret: status=%d body=%s", wRotGate.Code, wRotGate.Body.String())
	}

	// 3. Privacy Pass issuer initial GET (unconfigured) + rotate x2 (active + retiring, private key never leaked)
	wPP0 := doRequest(t, routes, "GET", "/api/v1/shield/privacypass", "", adminAuth())
	if wPP0.Code != http.StatusOK || !strings.Contains(wPP0.Body.String(), `"configured":false`) {
		t.Fatalf("GET initial privacypass: status=%d body=%s", wPP0.Code, wPP0.Body.String())
	}

	wPP1 := doRequest(t, routes, "POST", "/api/v1/shield/privacypass/rotate", `{"grace_hours":24}`, adminAuth())
	if wPP1.Code != http.StatusOK {
		t.Fatalf("POST rotate privacypass #1: status=%d body=%s", wPP1.Code, wPP1.Body.String())
	}
	if strings.Contains(wPP1.Body.String(), "rsa_private_key") {
		t.Fatalf("RSA private key leaked in privacypass response: %s", wPP1.Body.String())
	}
	var pbIss1 pb.ShieldPrivacyPassIssuer
	_ = proto.Unmarshal(proposer.appliedEntries()[2].Payload, &pbIss1)
	store.SetShieldPPIssuer(&pbIss1)

	wPP2 := doRequest(t, routes, "POST", "/api/v1/shield/privacypass/rotate", `{"grace_hours":48}`, adminAuth())
	if wPP2.Code != http.StatusOK {
		t.Fatalf("POST rotate privacypass #2: status=%d body=%s", wPP2.Code, wPP2.Body.String())
	}
	var ppSummary admin.ShieldPrivacyPassIssuerSummaryDTO
	_ = json.Unmarshal(wPP2.Body.Bytes(), &ppSummary)
	if !ppSummary.Configured || ppSummary.KeyID == pbIss1.KeyId || len(ppSummary.RetiringKeys) != 1 || ppSummary.RetiringKeys[0].KeyID != pbIss1.KeyId {
		t.Fatalf("unexpected rotated Privacy Pass issuer summary: %+v", ppSummary)
	}
}

func TestHaloAdmin_RejectsUnsafeJWTHeaderAndReservedCustomFields(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	// Unsafe/reserved jwt_header_name rejected on realm creation
	for _, badHdr := range []string{"Authorization", "Host", "Cookie", "Connection", "X-Forwarded-For", "X-Halo-CSRF", "X-Halo-User", "X-Real-IP", "X-Bad Header"} {
		body := `{"id":"r-bad-hdr","jwt_header_name":"` + badHdr + `"}`
		w := doRequest(t, routes, "POST", "/api/v1/halo/realms", body, adminAuth())
		if w.Code != http.StatusBadRequest {
			t.Errorf("jwt_header_name %q: want 400, got %d (%s)", badHdr, w.Code, w.Body.String())
		}
	}

	// Reserved OIDC custom_fields keys rejected on realm creation
	for _, badKey := range []string{"email", "email_verified", "preferred_username", "name", "sub", "roles", "zoneinfo"} {
		body := `{"id":"r-bad-cf","auth_policy":{"custom_fields":[{"key":"` + badKey + `","label":"Spoof","field_type":"text","requirement":"optional","include_in_jwt":true}]}}`
		w := doRequest(t, routes, "POST", "/api/v1/halo/realms", body, adminAuth())
		if w.Code != http.StatusBadRequest {
			t.Errorf("reserved custom field %q: want 400, got %d (%s)", badKey, w.Code, w.Body.String())
		}
	}

	// Valid custom X-* jwt_header_name and safe custom field accepted
	wOK := doRequest(t, routes, "POST", "/api/v1/halo/realms", `{
		"id": "r-valid",
		"jwt_header_name": "X-Custom-JWT",
		"auth_policy": {
			"custom_fields": [{"key":"team","label":"Team","field_type":"text","requirement":"optional","include_in_jwt":true}]
		}
	}`, adminAuth())
	if wOK.Code != http.StatusCreated {
		t.Fatalf("valid realm creation: want 201, got %d (%s)", wOK.Code, wOK.Body.String())
	}
	var created pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &created)
	store.SetHaloRealm(&created)

	// Unsafe jwt_header_name also rejected on PUT update
	wBadPut := doRequest(t, routes, "PUT", "/api/v1/halo/realms/r-valid", `{"jwt_header_name":"Authorization"}`, adminAuth())
	if wBadPut.Code != http.StatusBadRequest {
		t.Fatalf("PUT unsafe jwt_header_name: want 400, got %d (%s)", wBadPut.Code, wBadPut.Body.String())
	}
}

func TestHaloAdmin_RS256RealmCreateUpdateAndRotate(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	wCreate := doRequest(t, routes, "POST", "/api/v1/halo/realms", `{
		"id": "rsa-realm",
		"display_name": "RSA Realm",
		"jwt_algorithm": "RS256"
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST RS256 realm: status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}
	var createdDTO admin.HaloRealmDTO
	if err := json.Unmarshal(wCreate.Body.Bytes(), &createdDTO); err != nil {
		t.Fatalf("unmarshal realm DTO: %v", err)
	}
	if createdDTO.JWTAlgorithm != "RS256" || len(createdDTO.SigningKeys) != 1 || createdDTO.SigningKeys[0].Algorithm != "RS256" {
		t.Fatalf("unexpected RS256 realm DTO: %+v", createdDTO)
	}
	var pbRealm pb.HaloRealm
	if err := proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbRealm); err != nil {
		t.Fatalf("unmarshal pb realm: %v", err)
	}
	store.SetHaloRealm(&pbRealm)

	// Update keeping RS256 succeeds.
	wUpd := doRequest(t, routes, "PUT", "/api/v1/halo/realms/rsa-realm", `{
		"display_name": "RSA Realm Updated",
		"jwt_algorithm": "RS256"
	}`, adminAuth())
	if wUpd.Code != http.StatusOK {
		t.Fatalf("PUT RS256 realm: status=%d body=%s", wUpd.Code, wUpd.Body.String())
	}

	// Reject unsupported algorithm.
	wBad := doRequest(t, routes, "PUT", "/api/v1/halo/realms/rsa-realm", `{"jwt_algorithm":"HS256"}`, adminAuth())
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("PUT HS256 realm: want 400, got %d", wBad.Code)
	}

	// Rotate to a new RS256 key.
	wRot := doRequest(t, routes, "POST", "/api/v1/halo/realms/rsa-realm/keys/rotate", `{"algorithm":"RS256","grace_hours":24}`, adminAuth())
	if wRot.Code != http.StatusOK {
		t.Fatalf("POST rotate RS256 key: status=%d body=%s", wRot.Code, wRot.Body.String())
	}
	var pbRot pb.HaloRealm
	if err := proto.Unmarshal(proposer.appliedEntries()[2].Payload, &pbRot); err != nil {
		t.Fatalf("unmarshal rotated pb realm: %v", err)
	}
	if len(pbRot.SigningKeys) != 2 || pbRot.SigningKeys[1].Algorithm != "RS256" {
		t.Fatalf("expected 2 signing keys with RS256 new key, got %+v", pbRot.SigningKeys)
	}
	store.SetHaloRealm(&pbRot)

	wJWKS := doRequest(t, routes, "GET", "/api/v1/halo/realms/rsa-realm/jwks", "", adminAuth())
	if wJWKS.Code != http.StatusOK || !strings.Contains(wJWKS.Body.String(), `"alg":"RS256"`) || !strings.Contains(wJWKS.Body.String(), `"kty":"RSA"`) {
		t.Fatalf("GET RS256 realm JWKS: status=%d body=%s", wJWKS.Code, wJWKS.Body.String())
	}
}
