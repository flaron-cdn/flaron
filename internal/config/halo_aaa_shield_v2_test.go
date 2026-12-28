package config_test

import (
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestStore_HaloAAAAndShieldV2_CRUDAndSnapshotRestore(t *testing.T) {
	s := config.NewStore()

	// 1. HaloEmailProvider CRUD
	s.SetHaloEmailProvider(&pb.HaloEmailProvider{
		Id:           "prov-resend",
		Name:         "Primary Resend",
		ProviderType: "resend",
		FromAddress:  "auth@example.com",
		FromName:     "Example Auth",
		ReplyTo:      "support@example.com",
		ApiKey:       "re_test_key_placeholder",
		CustomHeaders: map[string]string{
			"X-App": "example",
		},
		CreatedAtUnix: 1700000000,
		UpdatedAtUnix: 1700000001,
	})
	prov, ok := s.GetHaloEmailProvider("prov-resend")
	if !ok || prov.ProviderType != "resend" || prov.CustomHeaders["X-App"] != "example" {
		t.Fatalf("unexpected email provider: ok=%v prov=%+v", ok, prov)
	}
	// Clone isolation check
	prov.Name = "mutated"
	if again, _ := s.GetHaloEmailProvider("prov-resend"); again.Name != "Primary Resend" {
		t.Fatalf("GetHaloEmailProvider leaked mutable reference")
	}

	// 2. HaloRealm CRUD
	s.SetHaloRealm(&pb.HaloRealm{
		Id:               "realm-main",
		DisplayName:      "Example Main",
		RpId:             "example.com",
		RpName:           "Example",
		CookieDomain:     ".example.com",
		CookieName:       "__Host-halo",
		CookieSigningKey: []byte("0123456789abcdef0123456789abcdef"),
		SessionTtlDays:   14,
		JwtAlgorithm:     "ES256",
		JwtTtlSeconds:    300,
		JwtHeaderName:    "X-Halo-JWT",
		JwtIssuer:        "https://example.com",
		JwtAudience:      "example-apps",
		EmailProviderId:  "prov-resend",
		SigningKeys: []*pb.HaloSigningKey{
			{
				Kid:           "k1",
				Algorithm:     "ES256",
				PrivateKeyDer: []byte{1, 2, 3},
				PublicJwkJson: `{"kty":"EC","kid":"k1"}`,
				CreatedAtUnix: 1700000000,
				Primary:       true,
			},
		},
		AuthPolicy: &pb.HaloAuthPolicy{
			RegistrationMode:       "invite_only",
			EmailMode:              "required_verified",
			AllowedLoginMethods:    []string{"password", "passkey", "magic_link", "totp"},
			MfaPolicy:              "optional",
			CheckBreachedPasswords: true,
			RequireFormGate:        true,
			PowDifficulty:          16,
			ResetTokenTtlMinutes:   30,
			InviteTokenTtlHours:    72,
			MagicTokenTtlMinutes:   15,
			VerifyTokenTtlHours:    24,
			FieldPolicies: []*pb.HaloProfileFieldPolicy{
				{FieldName: "display_name", Requirement: "optional", UserEditable: true, IncludeInJwt: true},
			},
			CustomFields: []*pb.HaloCustomFieldDef{
				{Key: "department", Label: "Department", FieldType: "select", Options: []string{"eng", "ops"}, Requirement: "optional", UserEditable: true, IncludeInJwt: true},
			},
		},
		Theme: &pb.HaloThemeConfig{
			BrandName:   "Example",
			LogoUrl:     "/.edge/assets/logo.svg",
			AccentColor: "#2563eb",
			ColorMode:   "auto",
			PageTemplates: map[string]string{
				"login": "<h1>Sign in</h1>",
			},
			EmailTemplates: map[string]string{
				"verify": "<p>Verify</p>",
			},
			EmailSubjects: map[string]string{
				"verify": "Verify your email",
			},
			Assets: map[string]*pb.ShieldAsset{
				"logo.svg": {ContentType: "image/svg+xml", Data: []byte("<svg/>")},
			},
			SupportUrl: "https://example.com/support",
			PrivacyUrl: "https://example.com/privacy",
			TermsUrl:   "https://example.com/terms",
		},
		CreatedAtUnix: 1700000000,
		UpdatedAtUnix: 1700000002,
	})
	if realms := s.ListHaloRealms(); len(realms) != 1 || realms[0].Id != "realm-main" {
		t.Fatalf("unexpected realms list: %+v", realms)
	}

	// 3. HaloUserRecord CRUD & secondary lookups
	s.SetHaloUserRecord(&pb.HaloUserRecord{
		Id:            "usr-1",
		RealmId:       "realm-main",
		Username:      "Alice",
		Email:         "Alice@Example.com",
		EmailVerified: true,
		DisplayName:   "Alice Example",
		GivenName:     "Alice",
		FamilyName:    "Example",
		PhoneNumber:   "+15550100",
		Address: &pb.HaloAddress{
			Formatted:     "123 Example St",
			StreetAddress: "123 Example St",
			Locality:      "Sydney",
			Region:        "NSW",
			PostalCode:    "2000",
			Country:       "AU",
		},
		Locale:   "en-AU",
		Timezone: "Australia/Sydney",
		CustomFields: map[string]string{
			"department": "eng",
		},
		PasswordHash:        []byte("$2a$10$dummyhash"),
		EnabledLoginMethods: []string{"password", "passkey"},
		Roles:               []string{"member", "editor"},
		Groups:              []string{"staff"},
		SessionEpoch:        2,
		Totp: &pb.HaloTOTPConfig{
			Secret:             []byte("totp-secret"),
			Enabled:            true,
			LastUsedStep:       56666666,
			RecoveryCodeHashes: [][]byte{[]byte("hash1")},
		},
		Passkeys: []*pb.HaloPasskeyCredential{
			{
				Id:              "cred-abc",
				Name:            "Hardware Key",
				RawId:           []byte{9, 8, 7},
				PublicKey:       []byte{4, 5, 6},
				AttestationType: "none",
				SignCount:       4,
				BackupEligible:  true,
				Transports:      []string{"usb", "nfc"},
				CreatedAtUnix:   1700000010,
			},
		},
		CreatedAtUnix: 1700000000,
		UpdatedAtUnix: 1700000010,
	})
	if u, ok := s.GetHaloUserRecordByUsername("realm-main", "alice"); !ok || u.Id != "usr-1" {
		t.Fatalf("GetHaloUserRecordByUsername failed: ok=%v u=%+v", ok, u)
	}
	if u, ok := s.GetHaloUserRecordByEmail("realm-main", "alice@example.com"); !ok || u.Id != "usr-1" {
		t.Fatalf("GetHaloUserRecordByEmail failed: ok=%v u=%+v", ok, u)
	}
	if u, ok := s.GetHaloUserRecordByPasskeyID("realm-main", "cred-abc"); !ok || u.Id != "usr-1" {
		t.Fatalf("GetHaloUserRecordByPasskeyID failed: ok=%v u=%+v", ok, u)
	}
	if users := s.ListHaloUserRecords("realm-main"); len(users) != 1 {
		t.Fatalf("ListHaloUserRecords(realm-main) = %d, want 1", len(users))
	}

	// 4. HaloTokenRecord CRUD + expiry GC
	s.SetHaloToken(&pb.HaloTokenRecord{
		RealmId:       "realm-main",
		TokenHash:     "hash-live",
		Purpose:       "invite",
		Email:         "bob@example.com",
		Roles:         []string{"member"},
		Groups:        []string{"beta"},
		ExpiresAtUnix: 1700005000,
		CreatedAtUnix: 1700001000,
	})
	s.SetHaloToken(&pb.HaloTokenRecord{
		RealmId:       "realm-main",
		TokenHash:     "hash-expired",
		Purpose:       "magic_link",
		UserId:        "usr-1",
		ExpiresAtUnix: 1700000500,
		CreatedAtUnix: 1700000100,
	})
	if removed := s.DeleteExpiredHaloTokens(1700001000); removed != 1 {
		t.Fatalf("DeleteExpiredHaloTokens removed %d, want 1", removed)
	}
	if _, ok := s.GetHaloToken("realm-main", "hash-expired"); ok {
		t.Fatal("expired token should have been deleted")
	}

	// 5. ShieldPrivacyPassIssuer CRUD
	s.SetShieldPPIssuer(&pb.ShieldPrivacyPassIssuer{
		KeyId:            "pp-k2",
		RsaPrivateKeyDer: []byte{10, 20},
		RsaPublicKeyDer:  []byte{30, 40},
		TokenKeyId:       []byte{50, 60},
		CreatedAtUnix:    1700000000,
		Primary:          true,
		RetiringKeys: []*pb.ShieldPPKey{
			{
				KeyId:           "pp-k1",
				RsaPublicKeyDer: []byte{70, 80},
				TokenKeyId:      []byte{90, 91},
				RetireAtUnix:    1700099999,
			},
		},
	})

	// 6. DomainConfig with HaloConfig v2 + ShieldConfig v2 additive fields
	s.SetDomain(&pb.DomainConfig{
		Domain: "app.example.com",
		Origin: "origin-1",
		Halo: &pb.HaloConfig{
			Enabled:          true,
			RealmId:          "realm-main",
			Mode:             "gate",
			ExposeRootRoutes: true,
			LoginPath:        "/login",
			LogoutPath:       "/logout",
			RegisterPath:     "/register",
			AccountPath:      "/account",
			AllowOnionHttp:   true,
			ProtectedRules: []*pb.HaloPathRule{
				{PathPrefix: "/admin", Methods: []string{"GET", "POST"}, RequiredRoles: []string{"editor"}, RequireMfa: true},
			},
		},
		Shield: &pb.ShieldConfig{
			Enabled:       true,
			Mode:          "enforce",
			ChallengeMode: "passive",
			PrivacyPass: &pb.ShieldPrivacyPassConfig{
				Enabled:            true,
				SelfIssuerEnabled:  true,
				BatchSize:          5,
				ExternalIssuerUrls: []string{"https://issuer.example.org"},
			},
			Behavioural: &pb.ShieldBehaviouralConfig{
				Enabled:          true,
				HoneypotEnabled:  true,
				TimingEnabled:    true,
				MinFormDwellMs:   1200,
				EntropyThreshold: 40,
				TorSafeMode:      true,
			},
			FormGate: &pb.ShieldFormGateConfig{
				Enabled:            true,
				DefaultMode:        "managed",
				SiteKey:            "fg_site_123",
				SecretKey:          "fg_secret_456",
				ProtectedPostPaths: []string{"/contact", "/signup"},
				TokenTtlSeconds:    300,
			},
		},
	})

	// 7. Full protobuf Snapshot -> Marshal -> Unmarshal -> Restore round-trip
	raw, err := proto.Marshal(s.Snapshot())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var snap pb.Snapshot
	if err := proto.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}

	s2 := config.NewStore()
	s2.Restore(&snap)

	if r2, ok := s2.GetHaloRealm("realm-main"); !ok || r2.JwtAlgorithm != "ES256" || len(r2.SigningKeys) != 1 || r2.Theme == nil || r2.Theme.Assets["logo.svg"] == nil {
		t.Fatalf("restored HaloRealm mismatch: ok=%v r=%+v", ok, r2)
	}
	if u2, ok := s2.GetHaloUserRecord("realm-main", "usr-1"); !ok || u2.SessionEpoch != 2 || u2.Address == nil || u2.Address.Country != "AU" || len(u2.Passkeys) != 1 {
		t.Fatalf("restored HaloUserRecord mismatch: ok=%v u=%+v", ok, u2)
	}
	if tok2, ok := s2.GetHaloToken("realm-main", "hash-live"); !ok || tok2.Purpose != "invite" {
		t.Fatalf("restored HaloTokenRecord mismatch: ok=%v tok=%+v", ok, tok2)
	}
	if p2, ok := s2.GetHaloEmailProvider("prov-resend"); !ok || p2.FromAddress != "auth@example.com" {
		t.Fatalf("restored HaloEmailProvider mismatch: ok=%v p=%+v", ok, p2)
	}
	if iss2 := s2.GetShieldPPIssuer(); iss2 == nil || iss2.KeyId != "pp-k2" || len(iss2.RetiringKeys) != 1 || iss2.RetiringKeys[0].KeyId != "pp-k1" {
		t.Fatalf("restored ShieldPrivacyPassIssuer mismatch: %+v", iss2)
	}
	dc2, ok := s2.GetDomain("app.example.com")
	if !ok || dc2.Halo == nil || dc2.Halo.RealmId != "realm-main" || !dc2.Halo.AllowOnionHttp || len(dc2.Halo.ProtectedRules) != 1 {
		t.Fatalf("restored DomainConfig.Halo mismatch: %+v", dc2)
	}
	if dc2.Shield == nil || dc2.Shield.ChallengeMode != "passive" || dc2.Shield.PrivacyPass == nil || dc2.Shield.Behavioural == nil || dc2.Shield.FormGate == nil {
		t.Fatalf("restored DomainConfig.Shield v2 fields mismatch: %+v", dc2.Shield)
	}

	// 8. Delete helpers
	s2.DeleteHaloToken("realm-main", "hash-live")
	s2.DeleteHaloUserRecord("realm-main", "usr-1")
	s2.DeleteHaloRealm("realm-main")
	s2.DeleteHaloEmailProvider("prov-resend")
	s2.SetShieldPPIssuer(nil)
	if len(s2.ListHaloTokens("")) != 0 || len(s2.ListHaloUserRecords("")) != 0 || len(s2.ListHaloRealms()) != 0 || len(s2.ListHaloEmailProviders()) != 0 || s2.GetShieldPPIssuer() != nil {
		t.Fatal("expected all deleted Halo AAA / Shield PP issuer buckets to be empty")
	}
}

func TestStore_HaloWebhooksAndPhase2Fields_CRUDAndSnapshotCascade(t *testing.T) {
	s := config.NewStore()
	s.SetHaloRealm(&pb.HaloRealm{
		Id:                 "r1",
		DisplayName:        "Realm One",
		SovereigntyGroupId: "eu-only",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Countries: []string{"DE"},
		},
		EncryptUsersAtRest: true,
		DekVersion:         2,
	})
	s.SetHaloRealm(&pb.HaloRealm{Id: "r2", DisplayName: "Realm Two"})

	s.SetHaloUserRecord(&pb.HaloUserRecord{
		Id:               "u1",
		RealmId:          "r1",
		Username:         "alice",
		EncryptedPayload: []byte("enc-user-payload"),
		DekVersion:       2,
	})
	s.SetHaloToken(&pb.HaloTokenRecord{
		RealmId:          "r1",
		TokenHash:        "th1",
		Purpose:          "verify",
		EncryptedPayload: []byte("enc-token-payload"),
		DekVersion:       2,
	})
	s.SetAPIKey(&pb.APIKey{
		KeyId:             "ak1",
		Scopes:            []pb.APIKeyScope{pb.APIKeyScope_SCOPE_HALO_READ, pb.APIKeyScope_SCOPE_HALO_WRITE},
		AllowedHaloRealms: []string{"r1"},
	})

	s.SetHaloWebhook(&pb.HaloWebhook{
		Id:              "wh-b",
		RealmId:         "r1",
		Name:            "Webhook B",
		Url:             "https://hooks.example.com/b",
		SecretEncrypted: []byte("enc-b"),
		Events:          []string{"user.created", "user.deleted"},
		Enabled:         true,
		CreatedAtUnix:   1700000000,
		UpdatedAtUnix:   1700000001,
	})
	s.SetHaloWebhook(&pb.HaloWebhook{
		Id:              "wh-a",
		RealmId:         "r1",
		Name:            "Webhook A",
		Url:             "https://hooks.example.com/a",
		SecretEncrypted: []byte("enc-a"),
		Events:          []string{"user.updated"},
		Enabled:         false,
		CreatedAtUnix:   1700000000,
		UpdatedAtUnix:   1700000002,
	})
	s.SetHaloWebhook(&pb.HaloWebhook{
		Id:      "wh-other",
		RealmId: "r2",
		Name:    "Other Realm Hook",
		Url:     "https://hooks.example.org/other",
		Enabled: true,
	})

	// Clone isolation
	got, ok := s.GetHaloWebhook("r1", "wh-a")
	if !ok || got.Name != "Webhook A" {
		t.Fatalf("GetHaloWebhook failed: ok=%v got=%+v", ok, got)
	}
	got.Name = "mutated"
	if again, _ := s.GetHaloWebhook("r1", "wh-a"); again.Name != "Webhook A" {
		t.Fatal("GetHaloWebhook leaked mutable reference")
	}

	// Deterministic sorting & realm filtering
	all := s.ListHaloWebhooks("")
	if len(all) != 3 || all[0].RealmId != "r1" || all[0].Id != "wh-a" || all[1].Id != "wh-b" || all[2].RealmId != "r2" {
		t.Fatalf("unexpected webhook sort order: %+v", all)
	}
	if r1Only := s.ListHaloWebhooks("r1"); len(r1Only) != 2 {
		t.Fatalf("ListHaloWebhooks(r1) len = %d, want 2", len(r1Only))
	}

	// Snapshot round-trip
	raw, err := proto.Marshal(s.Snapshot())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var snap pb.Snapshot
	if err := proto.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	s2 := config.NewStore()
	s2.Restore(&snap)

	if r1, ok := s2.GetHaloRealm("r1"); !ok || !r1.EncryptUsersAtRest || r1.DekVersion != 2 || r1.SovereigntyGroupId != "eu-only" {
		t.Fatalf("restored r1 mismatch: ok=%v r1=%+v", ok, r1)
	}
	if u1, ok := s2.GetHaloUserRecord("r1", "u1"); !ok || string(u1.EncryptedPayload) != "enc-user-payload" || u1.DekVersion != 2 {
		t.Fatalf("restored u1 mismatch: ok=%v u1=%+v", ok, u1)
	}
	if t1, ok := s2.GetHaloToken("r1", "th1"); !ok || string(t1.EncryptedPayload) != "enc-token-payload" || t1.DekVersion != 2 {
		t.Fatalf("restored t1 mismatch: ok=%v t1=%+v", ok, t1)
	}
	if ak, ok := s2.GetAPIKey("ak1"); !ok || len(ak.Scopes) != 2 || len(ak.AllowedHaloRealms) != 1 || ak.AllowedHaloRealms[0] != "r1" {
		t.Fatalf("restored api key mismatch: ok=%v ak=%+v", ok, ak)
	}
	if len(s2.ListHaloWebhooks("")) != 3 {
		t.Fatalf("restored webhooks len = %d, want 3", len(s2.ListHaloWebhooks("")))
	}

	// Delete single webhook and cascade-delete on realm delete
	s2.DeleteHaloWebhook("r1", "wh-a")
	if _, ok := s2.GetHaloWebhook("r1", "wh-a"); ok {
		t.Fatal("wh-a should be deleted")
	}
	s2.DeleteHaloRealm("r1")
	if len(s2.ListHaloWebhooks("r1")) != 0 {
		t.Fatalf("expected 0 webhooks in deleted realm r1, got %d", len(s2.ListHaloWebhooks("r1")))
	}
	if _, ok := s2.GetHaloWebhook("r2", "wh-other"); !ok {
		t.Fatal("r2/wh-other should remain intact after deleting r1")
	}
}

func TestStore_HaloPhase3DelegationAndDefinitions_SnapshotRoundTripAndClone(t *testing.T) {
	s := config.NewStore()
	s.SetHaloRealm(&pb.HaloRealm{
		Id:              "team",
		DisplayName:     "Team Realm",
		RealmAdminRoles: []string{"realm-admin"},
		RealmOwnerRoles: []string{"realm-owner"},
		RoleDefinitions: []*pb.HaloRoleDef{
			{Name: "editor", Label: "Editor", Description: "Edit content"},
			{Name: "viewer", Label: "Viewer", Description: "Read content"},
		},
		GroupDefinitions: []*pb.HaloGroupDef{
			{
				Name:           "editorial",
				Label:          "Editorial",
				Description:    "Editorial staff",
				Roles:          []string{"editor"},
				IncludedGroups: []string{"readers"},
			},
			{
				Name:  "readers",
				Label: "Readers",
				Roles: []string{"viewer"},
			},
		},
	})
	s.SetHaloUserRecord(&pb.HaloUserRecord{
		Id:        "u-owner",
		RealmId:   "team",
		Username:  "alice",
		RealmRole: "owner",
		Roles:     []string{"editor"},
		Groups:    []string{"editorial"},
	})
	s.SetHaloToken(&pb.HaloTokenRecord{
		RealmId:       "team",
		TokenHash:     "inv-1",
		Purpose:       "invite",
		Username:      "bob",
		DisplayName:   "Bob Example",
		RealmRole:     "admin",
		CreatedBy:     "alice",
		LockUsername:  true,
		Roles:         []string{"viewer"},
		Groups:        []string{"readers"},
		ExpiresAtUnix: 1900000000,
	})

	// Clone isolation on nested repeated messages
	gotRealm, ok := s.GetHaloRealm("team")
	if !ok {
		t.Fatal("missing team realm")
	}
	gotRealm.RoleDefinitions[0].Label = "Mutated"
	gotRealm.GroupDefinitions[0].Roles[0] = "mutated"
	gotRealm.RealmAdminRoles[0] = "mutated"
	checkRealm, _ := s.GetHaloRealm("team")
	if checkRealm.RoleDefinitions[0].Label != "Editor" ||
		checkRealm.GroupDefinitions[0].Roles[0] != "editor" ||
		checkRealm.RealmAdminRoles[0] != "realm-admin" {
		t.Fatal("GetHaloRealm leaked mutable nested slice/message references")
	}

	// Full protobuf marshal -> unmarshal -> Restore round-trip
	raw, err := proto.Marshal(s.Snapshot())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var snap pb.Snapshot
	if err := proto.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	s2 := config.NewStore()
	s2.Restore(&snap)

	r2, ok := s2.GetHaloRealm("team")
	if !ok {
		t.Fatal("restored store missing team realm")
	}
	if len(r2.RealmAdminRoles) != 1 || r2.RealmAdminRoles[0] != "realm-admin" ||
		len(r2.RealmOwnerRoles) != 1 || r2.RealmOwnerRoles[0] != "realm-owner" {
		t.Fatalf("restored realm admin/owner roles mismatch: %+v", r2)
	}
	if len(r2.RoleDefinitions) != 2 || r2.RoleDefinitions[0].Name != "editor" || r2.RoleDefinitions[0].Label != "Editor" || r2.RoleDefinitions[0].Description != "Edit content" {
		t.Fatalf("restored role_definitions mismatch: %+v", r2.RoleDefinitions)
	}
	if len(r2.GroupDefinitions) != 2 || r2.GroupDefinitions[0].Name != "editorial" ||
		len(r2.GroupDefinitions[0].Roles) != 1 || r2.GroupDefinitions[0].Roles[0] != "editor" ||
		len(r2.GroupDefinitions[0].IncludedGroups) != 1 || r2.GroupDefinitions[0].IncludedGroups[0] != "readers" {
		t.Fatalf("restored group_definitions mismatch: %+v", r2.GroupDefinitions)
	}

	u2, ok := s2.GetHaloUserRecord("team", "u-owner")
	if !ok || u2.RealmRole != "owner" {
		t.Fatalf("restored user realm_role mismatch: ok=%v u=%+v", ok, u2)
	}

	t2, ok := s2.GetHaloToken("team", "inv-1")
	if !ok || t2.Username != "bob" || t2.DisplayName != "Bob Example" ||
		t2.RealmRole != "admin" || t2.CreatedBy != "alice" || !t2.LockUsername {
		t.Fatalf("restored token phase 3 fields mismatch: ok=%v t=%+v", ok, t2)
	}
}

func TestStore_HaloPasswordPolicy_SnapshotRoundTripAndClone(t *testing.T) {
	s := config.NewStore()
	s.SetHaloRealm(&pb.HaloRealm{
		Id:          "pw-realm",
		DisplayName: "Password Policy Realm",
		AuthPolicy: &pb.HaloAuthPolicy{
			CheckBreachedPasswords: true,
			PasswordPolicy: &pb.HaloPasswordPolicy{
				MinLength:         12,
				MinStrength:       3,
				MinCharClasses:    3,
				MinCharsPerClass:  2,
				RequiredClasses:   []string{"upper", "lower", "digit"},
				CombinationMode:   "or",
				CheckHibp:         true,
				HibpMinCount:      5,
				RejectUserContext: true,
			},
		},
	})

	// Clone isolation
	got, ok := s.GetHaloRealm("pw-realm")
	if !ok || got.AuthPolicy == nil || got.AuthPolicy.PasswordPolicy == nil {
		t.Fatal("missing password policy on realm")
	}
	got.AuthPolicy.PasswordPolicy.RequiredClasses[0] = "mutated"
	got.AuthPolicy.PasswordPolicy.MinLength = 99
	check, _ := s.GetHaloRealm("pw-realm")
	if check.AuthPolicy.PasswordPolicy.RequiredClasses[0] != "upper" ||
		check.AuthPolicy.PasswordPolicy.MinLength != 12 {
		t.Fatal("GetHaloRealm leaked mutable PasswordPolicy references")
	}

	// Full protobuf marshal -> unmarshal -> Restore round-trip
	raw, err := proto.Marshal(s.Snapshot())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var snap pb.Snapshot
	if err := proto.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	s2 := config.NewStore()
	s2.Restore(&snap)

	r2, ok := s2.GetHaloRealm("pw-realm")
	if !ok || r2.AuthPolicy == nil || !r2.AuthPolicy.CheckBreachedPasswords || r2.AuthPolicy.PasswordPolicy == nil {
		t.Fatalf("restored realm missing auth/password policy: ok=%v r=%+v", ok, r2)
	}
	pp := r2.AuthPolicy.PasswordPolicy
	if pp.MinLength != 12 || pp.MinStrength != 3 || pp.MinCharClasses != 3 || pp.MinCharsPerClass != 2 ||
		len(pp.RequiredClasses) != 3 || pp.RequiredClasses[0] != "upper" || pp.RequiredClasses[1] != "lower" || pp.RequiredClasses[2] != "digit" ||
		pp.CombinationMode != "or" || !pp.CheckHibp || pp.HibpMinCount != 5 || !pp.RejectUserContext {
		t.Fatalf("restored password_policy mismatch: %+v", pp)
	}
}
