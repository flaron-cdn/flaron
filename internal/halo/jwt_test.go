package halo

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/golang-jwt/jwt/v5"
)

func testFixedTime() time.Time {
	return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
}

func TestJWT_ES256_EdDSA_ProfileClaims_And_KeyRotation(t *testing.T) {
	for _, alg := range []string{JWTAlgES256, JWTAlgEdDSA} {
		t.Run(alg, func(t *testing.T) {
			key1, err := GenerateSigningKey(alg)
			if err != nil {
				t.Fatalf("GenerateSigningKey(%s): %v", alg, err)
			}
			if key1.Kid == "" || len(key1.PrivateKeyDer) == 0 || !json.Valid([]byte(key1.PublicJwkJson)) {
				t.Fatalf("invalid generated key: %+v", key1)
			}

			realm := &pb.HaloRealm{
				Id:            "realm-jwt",
				JwtAlgorithm:  alg,
				JwtTtlSeconds: 120,
				JwtIssuer:     "https://auth.example.com",
				JwtAudience:   "api.example.com",
				SigningKeys:   []*pb.HaloSigningKey{key1},
				AuthPolicy: &pb.HaloAuthPolicy{
					FieldPolicies: []*pb.HaloProfileFieldPolicy{
						{FieldName: "display_name", Requirement: "optional", IncludeInJwt: true},
						{FieldName: "phone_number", Requirement: "optional", IncludeInJwt: false},
						{FieldName: "address", Requirement: "optional", IncludeInJwt: true},
						{FieldName: "locale", Requirement: "optional", IncludeInJwt: true},
					},
					CustomFields: []*pb.HaloCustomFieldDef{
						{Key: "department", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
						{Key: "internal_note", FieldType: "text", Requirement: "optional", IncludeInJwt: false},
					},
				},
			}
			user := &pb.HaloUserRecord{
				Id:            "01JUSER123",
				RealmId:       "realm-jwt",
				Username:      "alice",
				Email:         "alice@example.com",
				EmailVerified: true,
				DisplayName:   "Alice Example",
				PhoneNumber:   "+15550199",
				Address:       &pb.HaloAddress{Locality: "Sydney", Country: "AU"},
				Locale:        "en-AU",
				CustomFields:  map[string]string{"department": "eng", "internal_note": "secret"},
				Roles:         []string{"editor"},
				Groups:        []string{"core"},
				SessionEpoch:  1,
			}

			now := time.Now().UTC()
			store := NewStore()
			tok1, err := MintJWT(store, realm, user, []string{"pwd", "totp"}, now)
			if err != nil {
				t.Fatalf("MintJWT: %v", err)
			}

			claims, err := VerifyJWT(tok1, realm, now)
			if err != nil {
				t.Fatalf("VerifyJWT: %v", err)
			}
			if claims["sub"] != "01JUSER123" || claims["preferred_username"] != "alice" || claims["name"] != "Alice Example" || claims["department"] != "eng" || claims["locale"] != "en-AU" {
				t.Fatalf("unexpected JWT claims: %v", claims)
			}
			if _, leaked := claims["phone_number"]; leaked {
				t.Fatal("phone_number with include_in_jwt=false leaked into JWT")
			}
			if _, leaked := claims["internal_note"]; leaked {
				t.Fatal("custom field with include_in_jwt=false leaked into JWT")
			}

			// Rotate signing key with 1-hour grace period
			rotatedRealm, key2, err := RotateSigningKey(realm, alg, time.Hour)
			if err != nil {
				t.Fatalf("RotateSigningKey: %v", err)
			}
			if key2.Kid == key1.Kid || len(rotatedRealm.SigningKeys) != 2 {
				t.Fatalf("unexpected rotated keys: %+v", rotatedRealm.SigningKeys)
			}

			// Old token still verifies during grace window
			if _, err := VerifyJWT(tok1, rotatedRealm, now); err != nil {
				t.Fatalf("old token failed verification during grace window: %v", err)
			}

			// New token uses key2 and verifies
			tok2, err := MintJWT(store, rotatedRealm, user, []string{"pwd"}, now)
			if err != nil {
				t.Fatalf("MintJWT rotated: %v", err)
			}
			if _, err := VerifyJWT(tok2, rotatedRealm, now); err != nil {
				t.Fatalf("VerifyJWT rotated: %v", err)
			}

			// JWKS publishes both keys during grace window
			rec := httptest.NewRecorder()
			ServeJWKS(rec, httptest.NewRequest(http.MethodGet, EndpointJWKS, nil), rotatedRealm, now)
			if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "*" || rec.Header().Get("Cache-Control") != "public, max-age=300" {
				t.Fatalf("unexpected JWKS headers: code=%d hdr=%v", rec.Code, rec.Header())
			}
			var jwks struct {
				Keys []map[string]any `json:"keys"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) != 2 {
				t.Fatalf("expected 2 keys in JWKS during grace, got %d (err=%v)", len(jwks.Keys), err)
			}

			// After grace expiry, JWKS excludes retiring key1 and VerifyJWT rejects tok1
			afterGrace := now.Add(2 * time.Hour)
			recAfter := httptest.NewRecorder()
			ServeJWKS(recAfter, httptest.NewRequest(http.MethodGet, EndpointJWKS, nil), rotatedRealm, afterGrace)
			var jwksAfter struct {
				Keys []map[string]any `json:"keys"`
			}
			if err := json.Unmarshal(recAfter.Body.Bytes(), &jwksAfter); err != nil || len(jwksAfter.Keys) != 1 || jwksAfter.Keys[0]["kid"] != key2.Kid {
				t.Fatalf("expected only primary key %s after grace, got %+v", key2.Kid, jwksAfter.Keys)
			}
		})
	}
}

func TestJWT_ReservedOIDCDenylist_And_StrictVerifyJWT(t *testing.T) {
	key, err := GenerateSigningKey(JWTAlgES256)
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	realm := &pb.HaloRealm{
		Id:            "realm-strict",
		JwtAlgorithm:  JWTAlgES256,
		JwtTtlSeconds: 120,
		JwtIssuer:     "https://auth.example.com",
		JwtAudience:   "api.example.com",
		SigningKeys:   []*pb.HaloSigningKey{key},
		AuthPolicy: &pb.HaloAuthPolicy{
			CustomFields: []*pb.HaloCustomFieldDef{
				{Key: "email", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: " email_verified ", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: "preferred_username", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: "name", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: "given_name", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: "family_name", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: "phone_number", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: "address", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: "locale", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: "zoneinfo", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
				{Key: "safe_team", FieldType: "text", Requirement: "optional", IncludeInJwt: true},
			},
		},
	}
	user := &pb.HaloUserRecord{
		Id:            "u1",
		RealmId:       "realm-strict",
		Username:      "alice",
		Email:         "alice@example.com",
		EmailVerified: false,
		CustomFields: map[string]string{
			"email":              "spoofed@example.com",
			" email_verified ":   "true",
			"preferred_username": "admin",
			"name":               "Spoofed Name",
			"given_name":         "Spoof",
			"family_name":        "User",
			"phone_number":       "+15550000",
			"address":            "spoofed",
			"locale":             "xx-XX",
			"zoneinfo":           "Etc/UTC",
			"safe_team":          "platform",
		},
	}
	now := testFixedTime()
	tok, err := MintJWT(nil, realm, user, []string{"pwd"}, now)
	if err != nil {
		t.Fatalf("MintJWT: %v", err)
	}
	claims, err := VerifyJWT(tok, realm, now)
	if err != nil {
		t.Fatalf("VerifyJWT: %v", err)
	}
	if claims["email"] != "alice@example.com" || claims["email_verified"] != false || claims["preferred_username"] != "alice" {
		t.Fatalf("reserved OIDC claim overwritten: %v", claims)
	}
	for _, blocked := range []string{"name", "given_name", "family_name", "phone_number", "address", "locale", "zoneinfo"} {
		if _, exists := claims[blocked]; exists {
			t.Fatalf("reserved OIDC custom field %q leaked into JWT claims", blocked)
		}
	}
	if claims["safe_team"] != "platform" {
		t.Fatalf("safe custom field missing: %v", claims["safe_team"])
	}

	// VerifyJWT strict checks: missing kid, missing exp, wrong iss, wrong aud, wrong realm.
	method, signer, err := parseSigningKey(key)
	if err != nil {
		t.Fatalf("parseSigningKey: %v", err)
	}
	signCustom := func(hdrKid string, c jwt.MapClaims) string {
		t.Helper()
		tk := jwt.NewWithClaims(method, c)
		if hdrKid != "" {
			tk.Header["kid"] = hdrKid
		}
		s, err := tk.SignedString(signer)
		if err != nil {
			t.Fatalf("SignedString: %v", err)
		}
		return s
	}
	badCases := []struct {
		name string
		tok  string
	}{
		{"missing kid", signCustom("", jwt.MapClaims{"iss": realm.JwtIssuer, "aud": realm.JwtAudience, "exp": now.Add(time.Minute).Unix(), "realm": realm.Id})},
		{"missing exp", signCustom(key.Kid, jwt.MapClaims{"iss": realm.JwtIssuer, "aud": realm.JwtAudience, "realm": realm.Id})},
		{"wrong iss", signCustom(key.Kid, jwt.MapClaims{"iss": "https://evil.example.com", "aud": realm.JwtAudience, "exp": now.Add(time.Minute).Unix(), "realm": realm.Id})},
		{"wrong aud", signCustom(key.Kid, jwt.MapClaims{"iss": realm.JwtIssuer, "aud": "wrong.example.com", "exp": now.Add(time.Minute).Unix(), "realm": realm.Id})},
		{"wrong realm", signCustom(key.Kid, jwt.MapClaims{"iss": realm.JwtIssuer, "aud": realm.JwtAudience, "exp": now.Add(time.Minute).Unix(), "realm": "other-realm"})},
	}
	for _, bc := range badCases {
		if _, err := VerifyJWT(bc.tok, realm, now); err == nil {
			t.Errorf("VerifyJWT should have rejected %s", bc.name)
		}
	}
}
