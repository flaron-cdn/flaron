package halo

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/golang-jwt/jwt/v5"
)

func TestRBAC_ValidationAndCycleDetection(t *testing.T) {
	if got, err := ValidateRBACSlug("  Eng.Ops-1:Team_A "); err != nil || got != "eng.ops-1:team_a" {
		t.Fatalf("ValidateRBACSlug valid = (%q, %v)", got, err)
	}
	for _, bad := range []string{"", "-lead", "bad slug", "a/b", strings.Repeat("a", 65)} {
		if _, err := ValidateRBACSlug(bad); err == nil {
			t.Errorf("ValidateRBACSlug should reject %q", bad)
		}
	}

	if r, err := ValidateRealmRole("member"); err != nil || r != "" {
		t.Fatalf("ValidateRealmRole(member) = (%q, %v)", r, err)
	}
	if r, err := ValidateRealmRole("Owner"); err != nil || r != "owner" {
		t.Fatalf("ValidateRealmRole(Owner) = (%q, %v)", r, err)
	}
	if _, err := ValidateRealmRole("superadmin"); err == nil {
		t.Fatal("expected error for invalid realm_role")
	}

	defs, err := ValidateRoleDefinitions([]*pb.HaloRoleDef{
		{Name: "Viewer", Label: "Viewer"},
		{Name: "admin", Label: "Admin"},
	})
	if err != nil || len(defs) != 2 || defs[0].Name != "admin" {
		t.Fatalf("ValidateRoleDefinitions = (%+v, %v)", defs, err)
	}
	if _, err := ValidateRoleDefinitions([]*pb.HaloRoleDef{{Name: "a"}, {Name: "A"}}); err == nil {
		t.Fatal("expected duplicate role error")
	}

	// Valid DAG
	groups, err := ValidateGroupDefinitions([]*pb.HaloGroupDef{
		{Name: "base", Roles: []string{"viewer"}},
		{Name: "eng", Roles: []string{"dev"}, IncludedGroups: []string{"base"}},
		{Name: "lead", Roles: []string{"owner_role"}, IncludedGroups: []string{"eng"}},
	})
	if err != nil || len(groups) != 3 {
		t.Fatalf("valid group DAG failed: %v", err)
	}

	// Self-cycle
	if _, err := ValidateGroupDefinitions([]*pb.HaloGroupDef{
		{Name: "self", IncludedGroups: []string{"self"}},
	}); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected self-cycle error, got %v", err)
	}

	// 3-node cycle
	if _, err := ValidateGroupDefinitions([]*pb.HaloGroupDef{
		{Name: "a", IncludedGroups: []string{"b"}},
		{Name: "b", IncludedGroups: []string{"c"}},
		{Name: "c", IncludedGroups: []string{"a"}},
	}); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected 3-node cycle error, got %v", err)
	}
}

func TestRBAC_Inheritance_Delegation_And_AdHocHelpers(t *testing.T) {
	realm := &pb.HaloRealm{
		Id:              "r1",
		RealmAdminRoles: []string{"realm-admin"},
		RealmOwnerRoles: []string{"realm-owner"},
		RoleDefinitions: []*pb.HaloRoleDef{
			{Name: "viewer"}, {Name: "dev"}, {Name: "realm-admin"}, {Name: "realm-owner"},
		},
		GroupDefinitions: []*pb.HaloGroupDef{
			{Name: "base", Roles: []string{"viewer"}},
			{Name: "eng", Roles: []string{"dev"}, IncludedGroups: []string{"base"}},
			{Name: "admins", Roles: []string{"realm-admin"}, IncludedGroups: []string{"eng"}},
			{Name: "owners", Roles: []string{"realm-owner"}, IncludedGroups: []string{"admins"}},
		},
	}

	effR, effG := ResolveEffectiveRolesAndGroups(realm, []string{"legacy-direct"}, []string{"eng", "unregistered"})
	wantR := []string{"dev", "legacy-direct", "viewer"}
	wantG := []string{"base", "eng", "unregistered"}
	if !slices.Equal(effR, wantR) || !slices.Equal(effG, wantG) {
		t.Fatalf("ResolveEffectiveRolesAndGroups = (%v, %v), want (%v, %v)", effR, effG, wantR, wantG)
	}

	// EffectiveRealmRole
	member := &pb.HaloUserRecord{Id: "u1", Roles: []string{"dev"}}
	if got := EffectiveRealmRole(realm, member); got != "" {
		t.Fatalf("member EffectiveRealmRole = %q, want empty", got)
	}
	adminByGroup := &pb.HaloUserRecord{Id: "u2", Groups: []string{"admins"}}
	if got := EffectiveRealmRole(realm, adminByGroup); got != "admin" {
		t.Fatalf("adminByGroup EffectiveRealmRole = %q, want admin", got)
	}
	ownerByGroup := &pb.HaloUserRecord{Id: "u3", Groups: []string{"owners"}}
	if got := EffectiveRealmRole(realm, ownerByGroup); got != "owner" {
		t.Fatalf("ownerByGroup EffectiveRealmRole = %q, want owner", got)
	}
	disabledOwner := &pb.HaloUserRecord{Id: "u4", RealmRole: "owner", Disabled: true}
	if got := EffectiveRealmRole(realm, disabledOwner); got != "" {
		t.Fatalf("disabled owner EffectiveRealmRole = %q, want empty", got)
	}
	if !IsOwnerAccount(realm, disabledOwner) {
		t.Fatal("disabled owner IsOwnerAccount must return true for target protection")
	}
	disabledGroupOwner := &pb.HaloUserRecord{Id: "u5", Groups: []string{"owners"}, Disabled: true}
	if !IsOwnerAccount(realm, disabledGroupOwner) {
		t.Fatal("disabled group-inherited owner IsOwnerAccount must return true")
	}

	if !GroupGrantsOwnerTransitively(realm, "owners") || GroupGrantsOwnerTransitively(realm, "admins") {
		t.Fatal("GroupGrantsOwnerTransitively mismatch")
	}
	if !GrantsOwnerRole(realm, nil, []string{"owners"}) || GrantsOwnerRole(realm, []string{"dev"}, []string{"eng"}) {
		t.Fatal("GrantsOwnerRole mismatch")
	}

	// EnsureAdHocDefinitions
	changed, updated, err := EnsureAdHocDefinitions(realm, []string{"dev", "custom-role"}, []string{"custom-group"})
	if err != nil || !changed || len(updated.RoleDefinitions) != 5 || len(updated.GroupDefinitions) != 5 {
		t.Fatalf("EnsureAdHocDefinitions unexpected: changed=%v roles=%d groups=%d err=%v", changed, len(updated.RoleDefinitions), len(updated.GroupDefinitions), err)
	}
	if ch2, _, err := EnsureAdHocDefinitions(updated, []string{"custom-role"}, []string{"custom-group"}); err != nil || ch2 {
		t.Fatalf("EnsureAdHocDefinitions should be idempotent: ch2=%v err=%v", ch2, err)
	}
	// Overflow > maxRBACDefinitions (256) returns error.
	tooMany := make([]string, maxRBACDefinitions+1)
	for i := range tooMany {
		tooMany[i] = "r-" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26))
	}
	if _, _, err := EnsureAdHocDefinitions(&pb.HaloRealm{Id: "r-cap"}, tooMany, nil); err == nil {
		t.Fatal("expected error when EnsureAdHocDefinitions exceeds maxRBACDefinitions")
	}

	// DeleteRoleDefinition strips from groups
	afterDelRole, ok := DeleteRoleDefinition(updated, "viewer")
	if !ok || slices.Contains(afterDelRole.GroupDefinitions[0].Roles, "viewer") {
		t.Fatalf("DeleteRoleDefinition did not strip role from group: %+v", afterDelRole.GroupDefinitions)
	}
	// DeleteGroupDefinition strips from included_groups
	afterDelGrp, ok := DeleteGroupDefinition(afterDelRole, "eng")
	if !ok {
		t.Fatal("DeleteGroupDefinition returned false")
	}
	for _, g := range afterDelGrp.GroupDefinitions {
		if g.Name == "admins" && slices.Contains(g.IncludedGroups, "eng") {
			t.Fatal("DeleteGroupDefinition did not strip from included_groups")
		}
	}
}

func TestRBAC_ValidateAccountReturnTo(t *testing.T) {
	store := NewStore()
	realm := &pb.HaloRealm{Id: "r1"}
	store.SyncRealm(realm)
	store.Sync("app.example.com", &pb.HaloConfig{Enabled: true, RealmId: "r1"})
	store.Sync("234567abcdef234567.onion", &pb.HaloConfig{Enabled: true, RealmId: "r1"})
	store.SyncOIDCClients([]*pb.HaloOIDCClient{
		{
			RealmId:      "r1",
			ClientId:     "oidc-app",
			Enabled:      true,
			RedirectUris: []string{"https://grafana.example.com/callback", "http://127.0.0.1:8080/cb"},
		},
		{
			RealmId:      "r1",
			ClientId:     "disabled-app",
			Enabled:      false,
			RedirectUris: []string{"https://disabled.example.com/cb"},
		},
	})

	allowed := []string{
		"https://app.example.com/dashboard",
		"https://app.example.com:443/dashboard",
		"https://grafana.example.com/home",
		"http://127.0.0.1:8080/after",
		"http://234567abcdef234567.onion/home",
		"http://234567abcdef234567.onion:80/home",
	}
	for _, u := range allowed {
		if got := ValidateAccountReturnTo(u, realm, store, "auth.example.com"); got != u {
			t.Errorf("ValidateAccountReturnTo(%q) = %q, want allowed", u, got)
		}
	}

	rejected := []string{
		"",
		"https://evil.example.com/",
		"https://disabled.example.com/",
		"http://app.example.com/",
		"https://app.example.com:8443/",
		"http://234567abcdef234567.onion:9999/",
		"https://app.example.com\\evil",
		"http://127.0.0.1:9999/",
		"https://user:pass@app.example.com/",
		"javascript:alert(1)",
		"https://app.example.com/\nbad",
		"https://app.example.com/" + strings.Repeat("a", 2050),
	}
	for _, u := range rejected {
		if got := ValidateAccountReturnTo(u, realm, store, "auth.example.com"); got != "" {
			t.Errorf("ValidateAccountReturnTo(%q) = %q, want rejected", u, got)
		}
	}
}

func TestRBAC_EffectiveRolesWiredInJWT_OIDC_And_Middleware(t *testing.T) {
	env := newOIDCTestEnv(t, JWTAlgES256)
	env.realm.GroupDefinitions = []*pb.HaloGroupDef{
		{Name: "base", Roles: []string{"reader"}},
		{Name: "team", Roles: []string{"writer"}, IncludedGroups: []string{"base"}},
	}
	env.store.SyncRealm(env.realm)
	env.user.Roles = nil
	env.user.Groups = []string{"team"}
	env.user.RealmRole = "owner"
	env.store.SyncUser(env.user)

	// 1. Gateway JWT includes inherited roles & groups.
	tok, err := MintJWT(nil, env.realm, env.user, []string{"pwd"}, env.now)
	if err != nil {
		t.Fatalf("MintJWT: %v", err)
	}
	claims, err := VerifyJWT(tok, env.realm, env.now)
	if err != nil {
		t.Fatalf("VerifyJWT: %v", err)
	}
	if _, ok := claims["realm_role"]; ok {
		t.Fatal("gateway JWT must not leak realm_role")
	}
	gotRoles, _ := claims["roles"].([]any)
	if len(gotRoles) != 2 || gotRoles[0] != "reader" || gotRoles[1] != "writer" {
		t.Fatalf("JWT roles = %v, want [reader writer]", gotRoles)
	}

	// 2. OIDC scoped claims emit effective roles/groups and NEVER realm_role.
	oidcClaims := jwt.MapClaims{}
	applyOIDCScopedClaims(oidcClaims, env.realm, env.user, []string{"openid", "roles", "groups"})
	if _, leaked := oidcClaims["realm_role"]; leaked {
		t.Fatal("OIDC claims must not emit realm_role")
	}
	if er, _ := oidcClaims["roles"].([]string); !slices.Equal(er, []string{"reader", "writer"}) {
		t.Fatalf("OIDC roles = %v, want [reader writer]", er)
	}
	if eg, _ := oidcClaims["groups"].([]string); !slices.Equal(eg, []string{"base", "team"}) {
		t.Fatalf("OIDC groups = %v, want [base team]", eg)
	}

	// 3. OIDC client policy check honors inherited role.
	client := &pb.HaloOIDCClient{Enabled: true, RequiredRoles: []string{"reader"}}
	if !isUserAllowedForOIDCClient(env.realm, env.user, client) {
		t.Fatal("expected inherited role 'reader' to satisfy OIDC required_roles")
	}

	// 4. Middleware stamps effective X-Halo-Roles / X-Halo-Groups and enforces inherited RBAC rule.
	env.cfg.ProtectedRules = []*pb.HaloPathRule{
		{PathPrefix: "/docs", RequiredRoles: []string{"reader"}},
	}
	env.store.Sync("auth.example.com", env.cfg)
	var hdrRoles, hdrGroups string
	h := env.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdrRoles = r.Header.Get(haloRolesHeader)
		hdrGroups = r.Header.Get(haloGroupsHeader)
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "https://auth.example.com/docs/index", nil)
	req.AddCookie(env.sessionCookie())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || hdrRoles != "reader,writer" || hdrGroups != "base,team" {
		t.Fatalf("middleware = %d roles=%q groups=%q", rec.Code, hdrRoles, hdrGroups)
	}
}
