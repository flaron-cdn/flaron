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

func TestHaloPhase4_PasswordPolicy_RoundTrip_Validation_And_UserEnforcement(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	// 1. Validation rejections (400).
	badPolicies := []struct {
		name string
		body string
	}{
		{"min_length 5", `{"id":"bad1","auth_policy":{"password_policy":{"min_length":5}}}`},
		{"min_length 65", `{"id":"bad2","auth_policy":{"password_policy":{"min_length":65}}}`},
		{"min_strength 5", `{"id":"bad3","auth_policy":{"password_policy":{"min_strength":5}}}`},
		{"min_char_classes 5", `{"id":"bad4","auth_policy":{"password_policy":{"min_char_classes":5}}}`},
		{"min_chars_per_class 9", `{"id":"bad5","auth_policy":{"password_policy":{"min_char_classes":2,"min_chars_per_class":9}}}`},
		{"unknown class", `{"id":"bad6","auth_policy":{"password_policy":{"required_classes":["upper","emoji"]}}}`},
		{"invalid combo mode", `{"id":"bad7","auth_policy":{"password_policy":{"combination_mode":"xor"}}}`},
		{"negative hibp_min_count", `{"id":"bad8","auth_policy":{"password_policy":{"check_hibp":true,"hibp_min_count":-1}}}`},
	}
	for _, tc := range badPolicies {
		w := doRequest(t, routes, "POST", "/api/v1/halo/realms", tc.body, adminAuth())
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d (%s)", tc.name, w.Code, w.Body.String())
		}
	}

	// 2. Round-trip create/get/update with password_policy (min_length=6, OR, required_classes, HIBP).
	wCreate := doRequest(t, routes, "POST", "/api/v1/halo/realms", `{
		"id": "pw-short",
		"display_name": "Short PW",
		"auth_policy": {
			"check_breached_passwords": true,
			"password_policy": {
				"min_length": 6,
				"min_strength": 3,
				"min_char_classes": 3,
				"min_chars_per_class": 2,
				"required_classes": ["upper", "digit"],
				"combination_mode": "or",
				"check_hibp": true,
				"hibp_min_count": 5,
				"reject_user_context": true
			}
		}
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST realm with password_policy: want 201, got %d (%s)", wCreate.Code, wCreate.Body.String())
	}
	var createdDTO admin.HaloRealmDTO
	if err := json.Unmarshal(wCreate.Body.Bytes(), &createdDTO); err != nil {
		t.Fatalf("unmarshal realm DTO: %v", err)
	}
	if createdDTO.AuthPolicy == nil || createdDTO.AuthPolicy.PasswordPolicy == nil {
		t.Fatalf("expected password_policy in response: %+v", createdDTO.AuthPolicy)
	}
	pp := createdDTO.AuthPolicy.PasswordPolicy
	if pp.MinLength != 6 || pp.MinStrength != 3 || pp.MinCharClasses != 3 || pp.MinCharsPerClass != 2 || pp.CombinationMode != "or" || !pp.CheckHIBP || pp.HIBPMinCount != 5 || !pp.RejectUserContext {
		t.Fatalf("unexpected password_policy DTO: %+v", pp)
	}
	var pbShort pb.HaloRealm
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbShort)
	store.SetHaloRealm(&pbShort)

	// GET returns persisted password_policy.
	wGet := doRequest(t, routes, "GET", "/api/v1/halo/realms/pw-short", "", adminAuth())
	if wGet.Code != http.StatusOK || !strings.Contains(wGet.Body.String(), `"hibp_min_count":5`) {
		t.Fatalf("GET realm password_policy: status=%d body=%s", wGet.Code, wGet.Body.String())
	}

	// Update to min_length=8, combination_mode="and".
	wUpd := doRequest(t, routes, "PUT", "/api/v1/halo/realms/pw-short", `{
		"auth_policy": {
			"password_policy": {
				"min_length": 8,
				"combination_mode": "and"
			}
		}
	}`, adminAuth())
	if wUpd.Code != http.StatusOK {
		t.Fatalf("PUT realm password_policy: want 200, got %d (%s)", wUpd.Code, wUpd.Body.String())
	}
	var updDTO admin.HaloRealmDTO
	_ = json.Unmarshal(wUpd.Body.Bytes(), &updDTO)
	if updDTO.AuthPolicy.PasswordPolicy.MinLength != 8 || updDTO.AuthPolicy.PasswordPolicy.CombinationMode != "and" {
		t.Fatalf("unexpected updated password_policy: %+v", updDTO.AuthPolicy.PasswordPolicy)
	}

	// Reset back to min_length=6 for user creation check.
	store.SetHaloRealm(&pbShort)

	// 3. Realm min_length=6 allows 6-char user password; rejects 5-char and >72-byte passwords.
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/pw-short/users", `{"username":"u5","password":"abcde"}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Fatalf("5-char password on min_length=6 realm: want 400, got %d (%s)", w.Code, w.Body.String())
	}
	wU6 := doRequest(t, routes, "POST", "/api/v1/halo/realms/pw-short/users", `{"username":"u6","password":"abcdef"}`, adminAuth())
	if wU6.Code != http.StatusCreated {
		t.Fatalf("6-char password on min_length=6 realm: want 201, got %d (%s)", wU6.Code, wU6.Body.String())
	}
	tooLong := strings.Repeat("a", 73)
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/pw-short/users", `{"username":"u73","password":"`+tooLong+`"}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Fatalf("73-byte password: want 400, got %d (%s)", w.Code, w.Body.String())
	}

	// 4. Default min_length=12 realm rejects 10-char password on create and update.
	store.SetHaloRealm(&pb.HaloRealm{Id: "pw-default", DisplayName: "Default", JwtAlgorithm: "ES256"})
	if w := doRequest(t, routes, "POST", "/api/v1/halo/realms/pw-default/users", `{"username":"u10","password":"abcdefghij"}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Fatalf("10-char password on default min_length=12 realm: want 400, got %d (%s)", w.Code, w.Body.String())
	}
	store.SetHaloUserRecord(&pb.HaloUserRecord{Id: "u_def", RealmId: "pw-default", Username: "bob"})
	if w := doRequest(t, routes, "PUT", "/api/v1/halo/realms/pw-default/users/u_def", `{"password":"abcdefghij"}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Fatalf("10-char password update on default min_length=12 realm: want 400, got %d (%s)", w.Code, w.Body.String())
	}
}
