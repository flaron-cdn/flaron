package admin_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestDomainPasswordPolicy_CreateUpdateMaskRotate_And_Validation(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	store.SetOrigin(&pb.OriginServer{Name: "web", Address: "198.51.100.10", Port: 443, Tls: true})

	// 1. Create domain with invalid password_config -> 400.
	wBad := doRequest(t, routes, "POST", "/api/v1/domains", `{
		"domain": "bad.example.com",
		"origin": "web",
		"password_config": {
			"enabled": true,
			"policy": {"min_length": 4}
		}
	}`, adminAuth())
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("create domain invalid password_config: want 400, got %d (%s)", wBad.Code, wBad.Body.String())
	}

	// 2. Create domain with valid password_config -> auto-generates secret, masks on response.
	wCreate := doRequest(t, routes, "POST", "/api/v1/domains", `{
		"domain": "app.example.com",
		"origin": "web",
		"password_config": {
			"enabled": true,
			"check_breached_offline": true,
			"policy": {
				"min_length": 12,
				"min_strength": 3,
				"min_char_classes": 3,
				"min_chars_per_class": 2,
				"combination_mode": "or",
				"check_hibp": true,
				"hibp_min_count": 2,
				"reject_user_context": true
			}
		}
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("create domain password_config: want 201, got %d (%s)", wCreate.Code, wCreate.Body.String())
	}
	var domDTO admin.DomainResponse
	if err := json.Unmarshal(wCreate.Body.Bytes(), &domDTO); err != nil {
		t.Fatalf("unmarshal domain: %v", err)
	}
	if domDTO.PasswordConfig == nil || !domDTO.PasswordConfig.Enabled || !domDTO.PasswordConfig.HasVerifySecret || domDTO.PasswordConfig.VerifySecret != "" {
		t.Fatalf("expected masked password_config with auto-generated secret, got %+v", domDTO.PasswordConfig)
	}
	var pbDom pb.DomainConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbDom)
	origSecret := pbDom.GetPasswordConfig().GetVerifySecret()
	if !strings.HasPrefix(origSecret, "flaron_pw_") || len(origSecret) < 40 {
		t.Fatalf("unexpected generated verify_secret: %q", origSecret)
	}
	store.SetDomain(&pbDom)

	// 3. Dedicated GET returns masked DTO.
	wGet := doRequest(t, routes, "GET", "/api/v1/domains/app.example.com/password-policy", "", adminAuth())
	if wGet.Code != http.StatusOK || strings.Contains(wGet.Body.String(), origSecret) {
		t.Fatalf("GET password-policy: status=%d body=%s", wGet.Code, wGet.Body.String())
	}
	var getDTO admin.DomainPasswordConfigDTO
	_ = json.Unmarshal(wGet.Body.Bytes(), &getDTO)
	if !getDTO.Enabled || !getDTO.HasVerifySecret || !getDTO.CheckBreachedOffline || getDTO.Policy == nil || getDTO.Policy.CombinationMode != "or" {
		t.Fatalf("unexpected GET password-policy DTO: %+v", getDTO)
	}

	// 4. Dedicated PUT preserves existing verify_secret when omitted; rejects short custom secret & invalid policy.
	wPutShort := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com/password-policy", `{
		"enabled": true,
		"verify_secret": "too-short"
	}`, adminAuth())
	if wPutShort.Code != http.StatusBadRequest {
		t.Fatalf("PUT short custom verify_secret: want 400, got %d (%s)", wPutShort.Code, wPutShort.Body.String())
	}

	wPutBad := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com/password-policy", `{
		"enabled": true,
		"policy": {"combination_mode": "invalid"}
	}`, adminAuth())
	if wPutBad.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid password-policy: want 400, got %d", wPutBad.Code)
	}

	wPut := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com/password-policy", `{
		"enabled": true,
		"check_breached_offline": false,
		"policy": {"min_length": 10, "min_strength": 2}
	}`, adminAuth())
	if wPut.Code != http.StatusOK || strings.Contains(wPut.Body.String(), origSecret) {
		t.Fatalf("PUT password-policy: status=%d body=%s", wPut.Code, wPut.Body.String())
	}
	var pbUpd pb.DomainConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &pbUpd)
	if pbUpd.GetPasswordConfig().GetVerifySecret() != origSecret {
		t.Fatalf("PUT wiped existing verify_secret!")
	}
	if pbUpd.GetPasswordConfig().GetPolicy().GetMinLength() != 10 {
		t.Fatalf("expected updated min_length 10, got %d", pbUpd.GetPasswordConfig().GetPolicy().GetMinLength())
	}
	store.SetDomain(&pbUpd)

	// 5. Rotate secret returns new secret once with Cache-Control: no-store and updates stored value.
	wRot := doRequest(t, routes, "POST", "/api/v1/domains/app.example.com/password-policy/rotate-secret", "", adminAuth())
	if wRot.Code != http.StatusOK {
		t.Fatalf("POST rotate-secret: want 200, got %d (%s)", wRot.Code, wRot.Body.String())
	}
	if cc := wRot.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("rotate-secret Cache-Control: want no-store, got %q", cc)
	}
	var rotResp map[string]string
	_ = json.Unmarshal(wRot.Body.Bytes(), &rotResp)
	newSecret := rotResp["verify_secret"]
	if !strings.HasPrefix(newSecret, "flaron_pw_") || newSecret == origSecret {
		t.Fatalf("expected rotated verify_secret, got %q", newSecret)
	}
	var pbRot pb.DomainConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[2].Payload, &pbRot)
	if pbRot.GetPasswordConfig().GetVerifySecret() != newSecret {
		t.Fatalf("persisted verify_secret mismatch after rotate")
	}
	store.SetDomain(&pbRot)

	// 6. Regular domain PUT without password_config preserves existing PasswordConfig.
	wDomPut := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com", `{
		"origin": "web",
		"cache_enabled": true
	}`, adminAuth())
	if wDomPut.Code != http.StatusOK {
		t.Fatalf("PUT domain preserve password_config: want 200, got %d (%s)", wDomPut.Code, wDomPut.Body.String())
	}
	var pbDomAfter pb.DomainConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[3].Payload, &pbDomAfter)
	if pbDomAfter.GetPasswordConfig().GetVerifySecret() != newSecret {
		t.Fatalf("domain PUT wiped PasswordConfig!")
	}
}
