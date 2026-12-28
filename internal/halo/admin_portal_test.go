package halo

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
)

type portalTestEnv struct {
	t        *testing.T
	now      time.Time
	store    *Store
	mut      *LocalMutator
	mw       *Middleware
	acctSvc  *AccountService
	handler  http.Handler
	realm    *pb.HaloRealm
	cfg      *pb.HaloConfig
	key      []byte
	mu       sync.Mutex
	webhooks []string
}

func newPortalTestEnv(t *testing.T) *portalTestEnv {
	t.Helper()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	key := []byte("0123456789abcdef0123456789abcdef")
	realm := &pb.HaloRealm{
		Id:               "realm-p3",
		DisplayName:      "Portal Realm",
		CookieSigningKey: key,
		SessionTtlDays:   7,
		RealmAdminRoles:  []string{"realm-admin"},
		RealmOwnerRoles:  []string{"realm-owner"},
		RoleDefinitions: []*pb.HaloRoleDef{
			{Name: "editor", Label: "Editor"},
			{Name: "realm-owner", Label: "Owner Role"},
		},
		GroupDefinitions: []*pb.HaloGroupDef{
			{Name: "staff", Roles: []string{"editor"}},
			{Name: "exec", Roles: []string{"realm-owner"}},
		},
		AuthPolicy: &pb.HaloAuthPolicy{
			AllowedLoginMethods: []string{"password"},
			RegistrationMode:    "invite_only",
			EmailMode:           "optional",
		},
	}
	cfg := &pb.HaloConfig{
		Enabled:          true,
		Mode:             "gate",
		RealmId:          realm.Id,
		CookieSigningKey: key,
	}
	store := NewStore()
	store.Sync("portal.example.com", cfg)
	store.SyncRealm(realm)

	mut := NewLocalMutator(store, &fakeProposer{}, func() bool { return true })
	env := &portalTestEnv{t: t, now: now, store: store, mut: mut, realm: realm, cfg: cfg, key: key}

	renderer := NewRenderer()
	acctSvc := NewAccountService(renderer, DefaultMetrics())
	mw := NewMiddleware(store, WithTimeFunc(func() time.Time { return env.now }), WithMutator(mut))
	mw.SetFlowHandler(NewFlowHandler().ServeRoute)
	mw.SetAccountHandler(acctSvc.HandleAccount)
	mw.SetAdminPortalHandler(acctSvc.HandleAdminPortal)
	mw.SetTemplateRenderer(renderer)
	mw.SetWebhookEmitter(func(_, event string, _ map[string]any) {
		env.mu.Lock()
		env.webhooks = append(env.webhooks, event)
		env.mu.Unlock()
	})

	env.mw = mw
	env.acctSvc = acctSvc
	env.handler = mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	return env
}

func (e *portalTestEnv) addUser(id, username, email, realmRole string, roles, groups []string) *pb.HaloUserRecord {
	e.t.Helper()
	pwHash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-battery-staple"), bcrypt.MinCost)
	if err != nil {
		e.t.Fatalf("bcrypt: %v", err)
	}
	u := &pb.HaloUserRecord{
		Id:           id,
		RealmId:      e.realm.Id,
		Username:     username,
		Email:        email,
		RealmRole:    realmRole,
		Roles:        roles,
		Groups:       groups,
		PasswordHash: pwHash,
		SessionEpoch: 1,
	}
	e.store.SyncUser(u)
	return u
}

func (e *portalTestEnv) cookieFor(u *pb.HaloUserRecord, issuedAt time.Time) *http.Cookie {
	val := SignCookieV2(SessionClaimsV2{
		RealmID:      e.realm.Id,
		Host:         "portal.example.com",
		UserID:       u.Id,
		SessionEpoch: u.SessionEpoch,
		AMR:          []string{"pwd"},
		IssuedAt:     issuedAt,
	}, u.PasswordHash, e.key)
	return &http.Cookie{Name: defaultCookieName, Value: val}
}

func (e *portalTestEnv) getAdminCSRF(sess *http.Cookie, query string) (string, *http.Cookie, *httptest.ResponseRecorder) {
	req := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointAdmin+query, nil)
	req.Header.Set("Accept", "text/html")
	req.AddCookie(sess)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	csrf := extractHiddenInput(rec.Body.String(), "csrf_token")
	csrfCookie := findCookie(rec.Result().Cookies(), csrfCookieName)
	return csrf, csrfCookie, rec
}

func (e *portalTestEnv) postAdmin(sess, csrfCookie *http.Cookie, vals url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "https://portal.example.com"+EndpointAdmin, strings.NewReader(vals.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	if sess != nil {
		req.AddCookie(sess)
	}
	if csrfCookie != nil {
		req.AddCookie(csrfCookie)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestAdminPortal_Auth_Hierarchy_StepUp_And_NoLastOwnerLockout(t *testing.T) {
	env := newPortalTestEnv(t)
	owner := env.addUser("u-owner", "owner1", "owner@example.com", "owner", nil, nil)
	admin := env.addUser("u-admin", "admin1", "admin@example.com", "admin", nil, nil)
	member := env.addUser("u-member", "member1", "member@example.com", "", nil, []string{"staff"})

	// 1. Unauthenticated HTML redirects to login; JSON returns 401.
	unauthHTML := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointAdmin, nil)
	unauthHTML.Header.Set("Accept", "text/html")
	recUnauth := httptest.NewRecorder()
	env.handler.ServeHTTP(recUnauth, unauthHTML)
	if recUnauth.Code != http.StatusSeeOther || !strings.HasPrefix(recUnauth.Header().Get("Location"), EndpointLogin) {
		t.Fatalf("unauth HTML = %d %q", recUnauth.Code, recUnauth.Header().Get("Location"))
	}

	// 2. Member receives 403 denied page.
	memSess := env.cookieFor(member, env.now)
	_, _, recMem := env.getAdminCSRF(memSess, "")
	if recMem.Code != http.StatusForbidden || !strings.Contains(recMem.Body.String(), "Access denied") {
		t.Fatalf("member GET admin = %d", recMem.Code)
	}

	// 3. Admin cannot manage owner, assign owner tier, assign owner-granting group, or modify owner-granting group.
	admSess := env.cookieFor(admin, env.now)
	csrf, csrfCookie, recAdm := env.getAdminCSRF(admSess, "")
	if recAdm.Code != http.StatusOK || !strings.Contains(recAdm.Body.String(), "Owner (read-only)") {
		t.Fatalf("admin GET = %d (expected read-only owner row)", recAdm.Code)
	}
	if bad := env.postAdmin(admSess, csrfCookie, url.Values{
		"csrf_token": {csrf}, "action": {"update_user"}, "user_id": {owner.Id}, "display_name": {"Hacked"},
	}); bad.Code != http.StatusForbidden {
		t.Fatalf("admin editing owner = %d, want 403", bad.Code)
	}
	if bad := env.postAdmin(admSess, csrfCookie, url.Values{
		"csrf_token": {csrf}, "action": {"update_user"}, "user_id": {member.Id}, "realm_role": {"owner"},
	}); bad.Code != http.StatusForbidden {
		t.Fatalf("admin promoting to owner = %d, want 403", bad.Code)
	}
	if bad := env.postAdmin(admSess, csrfCookie, url.Values{
		"csrf_token": {csrf}, "action": {"update_user"}, "user_id": {member.Id}, "groups": {"exec"},
	}); bad.Code != http.StatusForbidden {
		t.Fatalf("admin assigning owner-granting group = %d, want 403", bad.Code)
	}
	if bad := env.postAdmin(admSess, csrfCookie, url.Values{
		"csrf_token": {csrf}, "action": {"upsert_group"}, "name": {"sneaky"}, "included_groups": {"exec"},
	}); bad.Code != http.StatusForbidden {
		t.Fatalf("admin creating group inheriting exec = %d, want 403", bad.Code)
	}

	// 3b. Disabled owner remains protected from non-owner admin (cannot edit/delete/reset MFA).
	disabledOwner := env.addUser("u-dis-owner", "disowner", "disowner@example.com", "owner", nil, nil)
	disabledOwner.Disabled = true
	env.store.SyncUser(disabledOwner)
	if bad := env.postAdmin(admSess, csrfCookie, url.Values{
		"csrf_token": {csrf}, "action": {"update_user"}, "user_id": {disabledOwner.Id}, "realm_role": {"member"},
	}); bad.Code != http.StatusForbidden {
		t.Fatalf("admin modifying disabled owner = %d, want 403", bad.Code)
	}
	if bad := env.postAdmin(admSess, csrfCookie, url.Values{
		"csrf_token": {csrf}, "action": {"reset_mfa"}, "user_id": {disabledOwner.Id},
	}); bad.Code != http.StatusForbidden && bad.Code != http.StatusSeeOther {
		t.Fatalf("admin reset_mfa disabled owner = %d, want 403", bad.Code)
	}
	if bad := env.postAdmin(admSess, csrfCookie, url.Values{
		"csrf_token": {csrf}, "action": {"delete_user"}, "user_id": {disabledOwner.Id}, "confirm_delete": {"1"},
	}); bad.Code != http.StatusForbidden && bad.Code != http.StatusSeeOther {
		t.Fatalf("admin deleting disabled owner = %d, want 403", bad.Code)
	}

	// 4. Stale session (>15m) triggers step-up redirect on sensitive actions incl. role/group promotions.
	staleSess := env.cookieFor(owner, env.now.Add(-20*time.Minute))
	sCSRF, sCSRFCookie, _ := env.getAdminCSRF(staleSess, "")
	stepUp := env.postAdmin(staleSess, sCSRFCookie, url.Values{
		"csrf_token": {sCSRF}, "action": {"delete_user"}, "user_id": {member.Id}, "confirm_delete": {"1"},
	})
	if stepUp.Code != http.StatusSeeOther || !strings.Contains(stepUp.Header().Get("Location"), "reauth=1") {
		t.Fatalf("stale delete_user = %d %q, want 303 reauth=1", stepUp.Code, stepUp.Header().Get("Location"))
	}
	stepUpRole := env.postAdmin(staleSess, sCSRFCookie, url.Values{
		"csrf_token": {sCSRF}, "action": {"update_user"}, "user_id": {member.Id}, "roles": {"realm-owner"},
	})
	if stepUpRole.Code != http.StatusSeeOther || !strings.Contains(stepUpRole.Header().Get("Location"), "reauth=1") {
		t.Fatalf("stale role-based owner promotion = %d %q, want 303 reauth=1", stepUpRole.Code, stepUpRole.Header().Get("Location"))
	}
	stepUpInv := env.postAdmin(staleSess, sCSRFCookie, url.Values{
		"csrf_token": {sCSRF}, "action": {"create_invite"}, "groups": {"exec"},
	})
	if stepUpInv.Code != http.StatusSeeOther || !strings.Contains(stepUpInv.Header().Get("Location"), "reauth=1") {
		t.Fatalf("stale owner-group invite = %d %q, want 303 reauth=1", stepUpInv.Code, stepUpInv.Header().Get("Location"))
	}
	stepUpGrp := env.postAdmin(staleSess, sCSRFCookie, url.Values{
		"csrf_token": {sCSRF}, "action": {"upsert_group"}, "name": {"new-owners"}, "roles": {"realm-owner"},
	})
	if stepUpGrp.Code != http.StatusSeeOther || !strings.Contains(stepUpGrp.Header().Get("Location"), "reauth=1") {
		t.Fatalf("stale owner-granting upsert_group = %d %q, want 303 reauth=1", stepUpGrp.Code, stepUpGrp.Header().Get("Location"))
	}

	// 5. Fresh owner can demote self (NO last-owner lockout).
	ownSess := env.cookieFor(owner, env.now)
	oCSRF, oCSRFCookie, _ := env.getAdminCSRF(ownSess, "?view=users&edit="+owner.Id)
	selfDemote := env.postAdmin(ownSess, oCSRFCookie, url.Values{
		"csrf_token": {oCSRF}, "action": {"update_user"}, "user_id": {owner.Id}, "realm_role": {"member"},
	})
	if selfDemote.Code != http.StatusOK {
		t.Fatalf("owner self-demote = %d", selfDemote.Code)
	}
	if got, _ := env.store.GetUserByID(env.realm.Id, owner.Id); got.RealmRole != "" {
		t.Fatalf("expected owner self-demoted to member, got %q", got.RealmRole)
	}
}

func TestAdminPortal_EmailOptionalInvite_Register_ResetLink_And_GroupWebhookFanout(t *testing.T) {
	env := newPortalTestEnv(t)
	owner := env.addUser("u-owner", "owner1", "owner@example.com", "owner", nil, nil)
	member := env.addUser("u-member", "member1", "", "", nil, []string{"staff"})
	member.Totp = &pb.HaloTOTPConfig{Secret: []byte("sec"), Enabled: true}
	env.store.SyncUser(member)

	ownSess := env.cookieFor(owner, env.now)
	csrf, csrfCookie, _ := env.getAdminCSRF(ownSess, "?view=invites")

	// 1. Create email-optional invite with locked username, display name, realm_role, and ad-hoc role/group.
	invRec := env.postAdmin(ownSess, csrfCookie, url.Values{
		"csrf_token":    {csrf},
		"action":        {"create_invite"},
		"username":      {"newbie"},
		"lock_username": {"1"},
		"display_name":  {"New User"},
		"realm_role":    {"admin"},
		"new_role":      {"beta-tester"},
		"new_group":     {"beta-team"},
		"ttl_hours":     {"48"},
	})
	if invRec.Code != http.StatusOK || !strings.Contains(invRec.Body.String(), "Invite link created") {
		t.Fatalf("create_invite = %d", invRec.Code)
	}
	inviteURL := extractHiddenInput(invRec.Body.String(), "onetime-link")
	if inviteURL == "" {
		// input uses id="onetime-link" value="..."
		idx := strings.Index(invRec.Body.String(), `id="onetime-link"`)
		if idx < 0 {
			t.Fatal("missing one-time invite link input")
		}
		vIdx := strings.Index(invRec.Body.String()[idx:], `value="`)
		rest := invRec.Body.String()[idx+vIdx+len(`value="`):]
		inviteURL = rest[:strings.IndexByte(rest, '"')]
	}
	// html.EscapeString turns & into &amp;; parse token safely.
	inviteURL = strings.ReplaceAll(inviteURL, "&amp;", "&")
	parsedInv, err := url.Parse(inviteURL)
	if err != nil || parsedInv.Query().Get("invite") == "" {
		t.Fatalf("invalid invite URL %q: %v", inviteURL, err)
	}

	// Verify ad-hoc definitions auto-registered.
	rAfter, _ := env.store.GetRealm(env.realm.Id)
	if changed, _, err := EnsureAdHocDefinitions(rAfter, []string{"beta-tester"}, []string{"beta-team"}); err != nil || changed {
		t.Fatalf("expected ad-hoc role/group auto-registered on realm: changed=%v err=%v", changed, err)
	}

	// 2. Register with invite attempting to tamper username -> locked to "newbie", redirects to ?setup=1.
	regGet := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointRegister+"?invite="+url.QueryEscape(parsedInv.Query().Get("invite")), nil)
	regGet.Header.Set("Accept", "text/html")
	regGetRec := httptest.NewRecorder()
	env.handler.ServeHTTP(regGetRec, regGet)
	if regGetRec.Code != http.StatusOK || !strings.Contains(regGetRec.Body.String(), "readonly") {
		t.Fatalf("register GET locked username = %d", regGetRec.Code)
	}
	regCSRF := extractHiddenInput(regGetRec.Body.String(), "csrf_token")
	regCSRFCookie := findCookie(regGetRec.Result().Cookies(), csrfCookieName)

	regPost := httptest.NewRequest(http.MethodPost, "https://portal.example.com"+EndpointRegister, strings.NewReader(url.Values{
		"csrf_token": {regCSRF},
		"invite":     {parsedInv.Query().Get("invite")},
		"username":   {"tampered"},
		"password":   {"super-secret-password-99"},
	}.Encode()))
	regPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	regPost.Header.Set("Accept", "text/html")
	regPost.AddCookie(regCSRFCookie)
	regPostRec := httptest.NewRecorder()
	env.handler.ServeHTTP(regPostRec, regPost)
	if regPostRec.Code != http.StatusSeeOther || regPostRec.Header().Get("Location") != EndpointAccount+"?setup=1" {
		t.Fatalf("register POST redirect = %d %q", regPostRec.Code, regPostRec.Header().Get("Location"))
	}
	newUser, ok := env.store.GetUserByUsername(env.realm.Id, "newbie")
	if !ok || newUser.RealmRole != "admin" || newUser.DisplayName != "New User" {
		t.Fatalf("invited user mismatch: ok=%v user=%+v", ok, newUser)
	}

	// Verify /.edge/account?setup=1 renders onboarding banner and Manage Realm Users link.
	acctReq := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointAccount+"?setup=1", nil)
	acctReq.Header.Set("Accept", "text/html")
	acctReq.AddCookie(env.cookieFor(newUser, env.now))
	acctRec := httptest.NewRecorder()
	env.handler.ServeHTTP(acctRec, acctReq)
	if acctRec.Code != http.StatusOK || !strings.Contains(acctRec.Body.String(), "Finish securing it") || !strings.Contains(acctRec.Body.String(), "Manage Realm Users") {
		t.Fatalf("account ?setup=1 missing banner or Manage Realm Users link: %d", acctRec.Code)
	}

	// 3. Mint reset link with clear_mfa=1 for email-less member (verify audit events).
	var auditMu sync.Mutex
	var auditEvents []AuditEvent
	env.mw.SetAuditRecorder(func(ev AuditEvent) {
		auditMu.Lock()
		auditEvents = append(auditEvents, ev)
		auditMu.Unlock()
	})
	csrf2, csrfCookie2, _ := env.getAdminCSRF(ownSess, "?view=users&edit="+member.Id)
	rstRec := env.postAdmin(ownSess, csrfCookie2, url.Values{
		"csrf_token":  {csrf2},
		"action":      {"mint_reset_link"},
		"user_id":     {member.Id},
		"ttl_minutes": {"30"},
		"clear_mfa":   {"1"},
	})
	if rstRec.Code != http.StatusOK || !strings.Contains(rstRec.Body.String(), "Password reset link created") {
		t.Fatalf("mint_reset_link = %d", rstRec.Code)
	}
	mAfter, _ := env.store.GetUserByID(env.realm.Id, member.Id)
	if mAfter.Totp != nil || mAfter.SessionEpoch != 2 {
		t.Fatalf("clear_mfa did not clear TOTP / bump epoch: %+v", mAfter)
	}
	var sawMFAReset, sawResetClearMFA bool
	auditMu.Lock()
	for _, ev := range auditEvents {
		if ev.Event == "admin_mfa_reset" {
			sawMFAReset = true
		}
		if ev.Event == "reset_link_minted" && strings.Contains(ev.Detail, "clear_mfa=true") {
			sawResetClearMFA = true
		}
	}
	auditMu.Unlock()
	if !sawMFAReset || !sawResetClearMFA {
		t.Fatalf("expected admin_mfa_reset and reset_link_minted(clear_mfa=true) audits, got %+v", auditEvents)
	}

	// Verify unauthenticated /.edge/account preserves validated return_to across login redirect.
	unauthAcct := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointAccount+"?return_to="+url.QueryEscape("https://portal.example.com/app"), nil)
	unauthAcct.Header.Set("Accept", "text/html")
	unauthAcctRec := httptest.NewRecorder()
	env.handler.ServeHTTP(unauthAcctRec, unauthAcct)
	if unauthAcctRec.Code != http.StatusSeeOther || !strings.Contains(unauthAcctRec.Header().Get("Location"), url.QueryEscape("return_to=")) {
		t.Fatalf("unauth account redirect dropped return_to: %d %q", unauthAcctRec.Code, unauthAcctRec.Header().Get("Location"))
	}

	// 4. Editing group "staff" triggers user.roles_changed webhook fan-out; cycle rejected with 400.
	csrf3, csrfCookie3, _ := env.getAdminCSRF(ownSess, "?view=roles")
	cycRec := env.postAdmin(ownSess, csrfCookie3, url.Values{
		"csrf_token":      {csrf3},
		"action":          {"upsert_group"},
		"name":            {"staff"},
		"included_groups": {"staff"},
	})
	if cycRec.Code != http.StatusBadRequest || !strings.Contains(cycRec.Body.String(), "cycle") {
		t.Fatalf("cycle group = %d, want 400 cycle error", cycRec.Code)
	}
	okGrp := env.postAdmin(ownSess, csrfCookie3, url.Values{
		"csrf_token": {csrf3},
		"action":     {"upsert_group"},
		"name":       {"staff"},
		"roles":      {"editor", "beta-tester"},
	})
	if okGrp.Code != http.StatusOK {
		t.Fatalf("upsert_group = %d", okGrp.Code)
	}
	env.mu.Lock()
	sawRolesChanged := false
	for _, ev := range env.webhooks {
		if ev == WebhookEventUserRolesChanged {
			sawRolesChanged = true
		}
	}
	env.mu.Unlock()
	if !sawRolesChanged {
		t.Fatalf("expected user.roles_changed webhook fan-out, got %v", env.webhooks)
	}
}

func TestAdminPortal_ReturnToSingleEncoded(t *testing.T) {
	env := newPortalTestEnv(t)
	owner := env.addUser("u-owner", "owner1", "owner@example.com", "owner", nil, nil)
	env.addUser("u-member", "member1", "member@example.com", "", nil, []string{"staff"})
	const defaultTarget = "https://app.example.com/admin"
	env.realm.DefaultReturnUrl = defaultTarget
	env.store.SyncRealm(env.realm)
	// Register a non-default .onion OIDC origin to verify non-default overrides are still propagated.
	env.store.SyncOIDCClients([]*pb.HaloOIDCClient{{
		ClientId:     "onion-hub",
		RealmId:      env.realm.Id,
		Enabled:      true,
		RedirectUris: []string{"http://exampleonion12345678901234567890123456789012345678901234.onion/callback"},
	}})

	ownSess := env.cookieFor(owner, env.now)

	// Case A: return_to matches realm DefaultReturnUrl -> omit from internal links/forms, keep visible Back link.
	defaultEscaped := url.QueryEscape(defaultTarget)
	for _, view := range []string{"users", "invites", "roles"} {
		req := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointAdmin+"?view="+view+"&return_to="+defaultEscaped, nil)
		req.Header.Set("Accept", "text/html")
		req.AddCookie(ownSess)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("default GET admin view=%s status=%d", view, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `href="`+defaultTarget+`"`) {
			t.Fatalf("default view=%s missing visible Back link to %s", view, defaultTarget)
		}
		for _, want := range []string{
			`href="` + EndpointAdmin + `?view=users"`,
			`href="` + EndpointAdmin + `?view=invites"`,
			`href="` + EndpointAdmin + `?view=roles"`,
			`href="` + EndpointAccount + `"`,
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("default view=%s missing clean link %s", view, want)
			}
		}
		if strings.Contains(body, "return_to=") || strings.Contains(body, `name="return_to"`) {
			t.Fatalf("default view=%s unexpectedly kept redundant return_to param/input", view)
		}
	}
	reqAcctDef := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointAccount+"?return_to="+defaultEscaped, nil)
	reqAcctDef.Header.Set("Accept", "text/html")
	reqAcctDef.AddCookie(ownSess)
	recAcctDef := httptest.NewRecorder()
	env.handler.ServeHTTP(recAcctDef, reqAcctDef)
	if recAcctDef.Code != http.StatusOK {
		t.Fatalf("default GET account status=%d", recAcctDef.Code)
	}
	acctDefBody := recAcctDef.Body.String()
	if !strings.Contains(acctDefBody, `href="`+defaultTarget+`"`) {
		t.Fatalf("default account missing visible Back link to %s", defaultTarget)
	}
	if !strings.Contains(acctDefBody, `href="`+EndpointAdmin+`"`) || strings.Contains(acctDefBody, "return_to=") || strings.Contains(acctDefBody, `name="return_to"`) {
		t.Fatalf("default account unexpectedly kept redundant return_to param/input")
	}

	// Case B: non-default .onion return_to -> propagate single-encoded return_to across all links/forms.
	onionTarget := "http://exampleonion12345678901234567890123456789012345678901234.onion/admin"
	escaped := url.QueryEscape(onionTarget)
	// Go html/template's URL query-value escaper emits lowercase hex (%3a/%2f).
	escapedLower := strings.ToLower(escaped)

	for _, view := range []string{"users", "invites", "roles"} {
		req := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointAdmin+"?view="+view+"&return_to="+escaped, nil)
		req.Header.Set("Accept", "text/html")
		req.AddCookie(ownSess)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("onion GET admin view=%s status=%d", view, rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`href="` + EndpointAdmin + `?view=users&amp;return_to=` + escapedLower + `"`,
			`href="` + EndpointAdmin + `?view=invites&amp;return_to=` + escapedLower + `"`,
			`href="` + EndpointAdmin + `?view=roles&amp;return_to=` + escapedLower + `"`,
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("onion view=%s missing expected single-encoded link %s", view, want)
			}
		}
		if view == "invites" {
			wantAction := `action="` + EndpointAdmin + `?view=invites&amp;return_to=` + escapedLower + `"`
			if !strings.Contains(body, wantAction) {
				t.Fatalf("onion view=invites missing expected single-encoded form action %s", wantAction)
			}
		}
		if view == "roles" {
			wantEditRole := `href="` + EndpointAdmin + `?view=roles&amp;edit_role=editor&amp;return_to=` + escapedLower + `"`
			wantEditGroup := `href="` + EndpointAdmin + `?view=roles&amp;edit_group=staff&amp;return_to=` + escapedLower + `"`
			if !strings.Contains(body, wantEditRole) || !strings.Contains(body, wantEditGroup) {
				t.Fatalf("onion view=roles missing expected single-encoded edit links")
			}
		}
		if view == "users" {
			wantEditUser := `href="` + EndpointAdmin + `?view=users&amp;edit=u-member&amp;return_to=` + escapedLower + `"`
			if !strings.Contains(body, wantEditUser) {
				t.Fatalf("onion view=users missing expected single-encoded edit user link %s", wantEditUser)
			}
		}
		lowerBody := strings.ToLower(body)
		for _, bad := range []string{"%26", "%3d", "%253a", "%252f"} {
			if strings.Contains(lowerBody, bad) {
				t.Fatalf("onion view=%s contains double-encoded sequence %q", view, bad)
			}
		}
	}

	// Verify Account page's "Manage Realm Users" link is also single-encoded for non-default return_to.
	reqAcct := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointAccount+"?return_to="+escaped, nil)
	reqAcct.Header.Set("Accept", "text/html")
	reqAcct.AddCookie(ownSess)
	recAcct := httptest.NewRecorder()
	env.handler.ServeHTTP(recAcct, reqAcct)
	if recAcct.Code != http.StatusOK {
		t.Fatalf("onion GET account status=%d", recAcct.Code)
	}
	acctBody := recAcct.Body.String()
	wantAdminLink := `href="` + EndpointAdmin + `?return_to=` + escaped + `"`
	if !strings.Contains(acctBody, wantAdminLink) {
		t.Fatalf("onion account missing expected link %s", wantAdminLink)
	}
	lowerAcct := strings.ToLower(acctBody)
	for _, bad := range []string{"%26", "%3d", "%253a", "%252f"} {
		if strings.Contains(lowerAcct, bad) {
			t.Fatalf("onion account contains double-encoded sequence %q", bad)
		}
	}
}

func TestAdminPortal_PlainLanguageRedesignZeroSelect(t *testing.T) {
	env := newPortalTestEnv(t)
	owner := env.addUser("u-owner", "owner1", "owner@example.com", "owner", nil, nil)
	admin := env.addUser("u-admin", "admin1", "admin@example.com", "admin", nil, nil)
	env.addUser("u-member", "member1", "member@example.com", "", []string{"adhoc_role"}, []string{"staff", "adhoc_grp"})
	env.store.SyncToken(&pb.HaloTokenRecord{
		RealmId:       env.realm.Id,
		TokenHash:     "inv-adhoc-1",
		Purpose:       TokenPurposeInvite,
		Roles:         []string{"inv_role"},
		Groups:        []string{"inv_grp"},
		ExpiresAtUnix: env.now.Add(24 * time.Hour).Unix(),
		CreatedAtUnix: env.now.Unix(),
	})

	ownSess := env.cookieFor(owner, env.now)
	admSess := env.cookieFor(admin, env.now)

	getView := func(sess *http.Cookie, query string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://portal.example.com"+EndpointAdmin+query, nil)
		req.Header.Set("Accept", "text/html")
		req.AddCookie(sess)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s%s = %d: %s", EndpointAdmin, query, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	// Zero <select> across users (including edit), invites, and roles views.
	for _, q := range []string{"?view=users", "?view=users&edit=u-member", "?view=invites", "?view=roles"} {
		body := getView(ownSess, q)
		if strings.Contains(strings.ToLower(body), "<select") {
			t.Fatalf("admin view %s must contain zero native <select> elements", q)
		}
	}

	// Radio cards: Owner sees Member/Admin/Owner; Admin sees ONLY Member/Admin (no Owner radio).
	for _, q := range []string{"?view=invites", "?view=users&edit=u-member"} {
		ownBody := getView(ownSess, q)
		for _, want := range []string{
			`type="radio" name="realm_role" value=""`,
			`type="radio" name="realm_role" value="admin"`,
			`type="radio" name="realm_role" value="owner"`,
			`Grants: editor`,
			`Editor`,
			`@staff`,
			`adhoc_role`,
			`adhoc_grp`,
			`inv_role`,
			`inv_grp`,
		} {
			if !strings.Contains(ownBody, want) {
				t.Fatalf("owner view %s missing %q", q, want)
			}
		}
		admBody := getView(admSess, q)
		if strings.Contains(admBody, `value="owner"`) {
			t.Fatalf("admin view %s must NOT expose owner radio card", q)
		}
		if !strings.Contains(admBody, `type="radio" name="realm_role" value="admin"`) {
			t.Fatalf("admin view %s missing admin radio card", q)
		}
	}

	// Plain-language headings/explainers check.
	rolesBody := getView(ownSess, "?view=roles")
	for _, want := range []string{"Roles are individual permissions", "Roles in this group", "Also includes groups", "Total permissions"} {
		if !strings.Contains(rolesBody, want) {
			t.Fatalf("roles view missing plain-language copy %q", want)
		}
	}
}
