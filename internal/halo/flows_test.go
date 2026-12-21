package halo

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo/email"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

type capturedEmail struct {
	providerType string
	msg          email.Message
}

type mockEmailSender struct {
	ptype string
	mu    *sync.Mutex
	sent  *[]capturedEmail
}

func (m *mockEmailSender) Type() string { return m.ptype }

func (m *mockEmailSender) Send(_ context.Context, msg email.Message) (*email.SendResult, error) {
	m.mu.Lock()
	*m.sent = append(*m.sent, capturedEmail{providerType: m.ptype, msg: msg})
	m.mu.Unlock()
	return &email.SendResult{ProviderMessageID: "mock-msg-1", ProviderType: m.ptype, StatusCode: 200}, nil
}

type noopProposer struct{}

func (noopProposer) Propose(_ pb.EntryType, _ proto.Message) error { return nil }

type flowTestHarness struct {
	t      *testing.T
	store  *Store
	mut    *LocalMutator
	mw     *Middleware
	fh     *FlowHandler
	now    time.Time
	mu     sync.Mutex
	emails []capturedEmail
	audits []AuditEvent
	cfg    *pb.HaloConfig
	realm  *pb.HaloRealm
}

func newFlowTestHarness(t *testing.T, policy *pb.HaloAuthPolicy, extraOpts ...FlowOption) *flowTestHarness {
	t.Helper()
	h := &flowTestHarness{
		t:     t,
		store: NewStore(),
		now:   time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC),
	}
	h.mut = NewLocalMutator(h.store, noopProposer{}, func() bool { return true })

	signingKey := []byte("0123456789abcdef0123456789abcdef")
	h.realm = &pb.HaloRealm{
		Id:               "realm-1",
		DisplayName:      "Example Realm",
		CookieSigningKey: signingKey,
		SessionTtlDays:   7,
		EmailProviderId:  "prov-1",
		AuthPolicy:       policy,
		Theme: &pb.HaloThemeConfig{
			BrandName:   "Example Auth",
			AccentColor: "#2563eb",
		},
	}
	h.cfg = &pb.HaloConfig{
		Enabled:          true,
		RealmId:          "realm-1",
		Mode:             "gate",
		CookieSigningKey: signingKey,
	}
	h.store.SyncRealm(h.realm)
	h.store.Sync("app.example.com", h.cfg)
	h.store.SyncEmailProvider(&pb.HaloEmailProvider{
		Id:           "prov-1",
		Name:         "Mock Resend",
		ProviderType: email.ProviderResend,
		FromAddress:  "noreply@example.com",
		ApiKey:       "re_mock_key",
	})

	opts := []FlowOption{
		WithEmailSenderFactory(func(cfg email.ProviderConfig) (email.Sender, error) {
			return &mockEmailSender{ptype: cfg.Type, mu: &h.mu, sent: &h.emails}, nil
		}),
	}
	opts = append(opts, extraOpts...)
	h.fh = NewFlowHandler(opts...)

	h.mw = NewMiddleware(h.store, WithTimeFunc(func() time.Time { return h.now }), WithMutator(h.mut))
	h.mw.SetFlowHandler(h.fh.ServeRoute)
	h.mw.SetAuditRecorder(func(ev AuditEvent) {
		h.mu.Lock()
		h.audits = append(h.audits, ev)
		h.mu.Unlock()
	})
	return h
}

func (h *flowTestHarness) handler() http.Handler {
	return h.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("protected-ok:" + r.Header.Get(haloUserHeader)))
	}))
}

func (h *flowTestHarness) assertCSPNonce(rec *httptest.ResponseRecorder) {
	h.t.Helper()
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'nonce-") {
		h.t.Fatalf("missing CSP script-src nonce header: %q", csp)
	}
	if strings.Contains(strings.ToLower(rec.Body.String()), "onclick=") {
		h.t.Fatalf("rendered HTML contains forbidden inline onclick=")
	}
}

func (h *flowTestHarness) getCSRF(path string) (string, []*http.Cookie) {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+path, nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	h.handler().ServeHTTP(rec, req)
	h.assertCSPNonce(rec)
	for _, c := range rec.Result().Cookies() {
		if c.Name == csrfCookieName {
			return c.Value, rec.Result().Cookies()
		}
	}
	h.t.Fatalf("GET %s did not set CSRF cookie (status=%d)", path, rec.Code)
	return "", nil
}

func (h *flowTestHarness) postForm(path string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://app.example.com"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.handler().ServeHTTP(rec, req)
	return rec
}

func extractQueryTokenFromEmail(t *testing.T, textBody, param string) string {
	t.Helper()
	idx := strings.Index(textBody, param+"=")
	if idx < 0 {
		t.Fatalf("email body missing %s=: %s", param, textBody)
	}
	rest := textBody[idx+len(param)+1:]
	end := strings.IndexAny(rest, "& \r\n\t\"'")
	if end >= 0 {
		rest = rest[:end]
	}
	unesc, err := url.QueryUnescape(rest)
	if err != nil {
		t.Fatalf("unescape token: %v", err)
	}
	return unesc
}

func TestFlows_Registration_AllEmailModes(t *testing.T) {
	t.Run("email_mode=none username-only signup", func(t *testing.T) {
		h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
			RegistrationMode:    "open",
			EmailMode:           "none",
			AllowedLoginMethods: []string{"password"},
		})
		csrf, cookies := h.getCSRF(EndpointRegister)
		rec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"anon_user"},
			"password":   {"correct-horse-battery-staple-99"},
		}, cookies)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 redirect after signup, got %d: %s", rec.Code, rec.Body.String())
		}
		u, ok := h.store.GetUserByUsername("realm-1", "anon_user")
		if !ok || u.Email != "" {
			t.Fatalf("expected username-only user with empty email, got ok=%v user=%+v", ok, u)
		}
	})

	t.Run("email_mode=optional", func(t *testing.T) {
		h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
			RegistrationMode:    "open",
			EmailMode:           "optional",
			AllowedLoginMethods: []string{"password"},
		})
		csrf, cookies := h.getCSRF(EndpointRegister)
		rec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"opt_user"},
			"password":   {"correct-horse-battery-staple-99"},
		}, cookies)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 redirect, got %d", rec.Code)
		}
	})

	t.Run("email_mode=required_unverified", func(t *testing.T) {
		h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
			RegistrationMode:    "open",
			EmailMode:           "required_unverified",
			AllowedLoginMethods: []string{"password"},
		})
		csrf, cookies := h.getCSRF(EndpointRegister)
		// Missing email fails with 400.
		bad := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"noemail_user"},
			"password":   {"correct-horse-battery-staple-99"},
		}, cookies)
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 when email missing, got %d", bad.Code)
		}

		// Valid email signs in immediately without verification.
		okRec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"unver_user"},
			"email":      {"unver@example.com"},
			"password":   {"correct-horse-battery-staple-99"},
		}, cookies)
		if okRec.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 redirect, got %d", okRec.Code)
		}
		u, ok := h.store.GetUserByUsername("realm-1", "unver_user")
		if !ok || u.Email != "unver@example.com" || u.EmailVerified {
			t.Fatalf("unexpected user: ok=%v u=%+v", ok, u)
		}
	})

	t.Run("email_mode=required_verified blocks login until verified", func(t *testing.T) {
		h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
			RegistrationMode:    "open",
			EmailMode:           "required_verified",
			AllowedLoginMethods: []string{"password"},
		})
		csrf, cookies := h.getCSRF(EndpointRegister)
		rec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"ver_user"},
			"email":      {"ver@example.com"},
			"password":   {"correct-horse-battery-staple-99"},
		}, cookies)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 verification notice page, got %d", rec.Code)
		}
		h.assertCSPNonce(rec)

		// Must have sent a verification email.
		if len(h.emails) != 1 || h.emails[0].msg.To != "ver@example.com" {
			t.Fatalf("expected 1 verify email, got %+v", h.emails)
		}
		verifyTok := extractQueryTokenFromEmail(t, h.emails[0].msg.TextBody, "token")

		// Login BEFORE verification is blocked with 403.
		loginCSRF, loginCookies := h.getCSRF(EndpointLogin)
		blockedRec := h.postForm(EndpointLogin, url.Values{
			"csrf_token": {loginCSRF},
			"username":   {"ver_user"},
			"password":   {"correct-horse-battery-staple-99"},
		}, loginCookies)
		if blockedRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 before email verification, got %d", blockedRec.Code)
		}

		// Scanner-safe GET verify MUST NOT verify or burn the token on GET!
		verPath := EndpointVerify + "?token=" + url.QueryEscape(verifyTok)
		verCSRF, verCookies := h.getCSRF(verPath)
		uBefore, _ := h.store.GetUserByUsername("realm-1", "ver_user")
		if uBefore.EmailVerified {
			t.Fatal("GET verify must be read-only and NOT mark EmailVerified=true")
		}

		// POST confirm verifies the email and burns the single-use token.
		verRec := h.postForm(EndpointVerify, url.Values{
			"csrf_token": {verCSRF},
			"token":      {verifyTok},
		}, verCookies)
		if verRec.Code != http.StatusOK {
			t.Fatalf("POST verify status = %d, want 200", verRec.Code)
		}
		h.assertCSPNonce(verRec)

		u, _ := h.store.GetUserByUsername("realm-1", "ver_user")
		if !u.EmailVerified {
			t.Fatal("expected user.EmailVerified == true after POST verify")
		}

		// Now login succeeds with 303 + session cookie!
		okLogin := h.postForm(EndpointLogin, url.Values{
			"csrf_token": {loginCSRF},
			"username":   {"ver_user"},
			"password":   {"correct-horse-battery-staple-99"},
		}, loginCookies)
		if okLogin.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 after verification, got %d: %s", okLogin.Code, okLogin.Body.String())
		}
	})
}

func TestFlows_InviteOnlyClosedAndBreachedPassword(t *testing.T) {
	h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
		RegistrationMode:       "invite_only",
		EmailMode:              "required_verified",
		AllowedLoginMethods:    []string{"password"},
		CheckBreachedPasswords: true,
	})

	// Without invite -> 403.
	reqNoInv := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointRegister, nil)
	recNoInv := httptest.NewRecorder()
	h.handler().ServeHTTP(recNoInv, reqNoInv)
	if recNoInv.Code != http.StatusForbidden {
		t.Fatalf("invite_only without token: got %d, want 403", recNoInv.Code)
	}

	// Issue single-use invite token with locked email + roles/groups.
	invTok, err := issueToken(context.Background(), h.mut, "realm-1", TokenPurposeInvite, "", "invited@example.com", []string{"editor"}, []string{"staff"}, 24*time.Hour, h.now)
	if err != nil {
		t.Fatalf("issueToken(invite): %v", err)
	}

	invPath := EndpointRegister + "?invite=" + url.QueryEscape(invTok)
	csrf, cookies := h.getCSRF(invPath)

	// Breached password rejected (12+ chars in top100k.txt: "qwerty123456" or "123456789012" — test "123456789012" or "password1234").
	// Also verify short password rejected.
	shortRec := h.postForm(invPath, url.Values{
		"csrf_token": {csrf},
		"username":   {"inv_user"},
		"email":      {"spoofed@evil.example"},
		"password":   {"short"},
	}, cookies)
	if shortRec.Code != http.StatusBadRequest {
		t.Fatalf("short password: got %d, want 400", shortRec.Code)
	}

	breachedRec := h.postForm(invPath, url.Values{
		"csrf_token": {csrf},
		"username":   {"inv_user"},
		"password":   {"123456789012"},
	}, cookies)
	if breachedRec.Code != http.StatusBadRequest || !strings.Contains(breachedRec.Body.String(), "data breach") {
		t.Fatalf("expected breached password rejection, got %d: %s", breachedRec.Code, breachedRec.Body.String())
	}

	// Valid strong password succeeds, locks email to invited@example.com, assigns roles/groups, and burns invite.
	okRec := h.postForm(invPath, url.Values{
		"csrf_token": {csrf},
		"username":   {"inv_user"},
		"email":      {"ignored-override@example.org"},
		"password":   {"unbreached-long-passphrase-2026!"},
	}, cookies)
	if okRec.Code != http.StatusSeeOther {
		t.Fatalf("invite signup: got %d, want 303: %s", okRec.Code, okRec.Body.String())
	}
	u, ok := h.store.GetUserByUsername("realm-1", "inv_user")
	if !ok || u.Email != "invited@example.com" || !u.EmailVerified || len(u.Roles) != 1 || u.Roles[0] != "editor" || len(u.Groups) != 1 || u.Groups[0] != "staff" {
		t.Fatalf("unexpected invited user: ok=%v u=%+v", ok, u)
	}

	// Reusing the same invite token fails with 403.
	replayReq := httptest.NewRequest(http.MethodGet, "https://app.example.com"+invPath, nil)
	replayRec := httptest.NewRecorder()
	h.handler().ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusForbidden {
		t.Fatalf("replayed invite token: got %d, want 403", replayRec.Code)
	}

	// Closed mode without invite -> 403.
	hClosed := newFlowTestHarness(t, &pb.HaloAuthPolicy{RegistrationMode: "closed"})
	closedRec := httptest.NewRecorder()
	hClosed.handler().ServeHTTP(closedRec, httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointRegister, nil))
	if closedRec.Code != http.StatusForbidden {
		t.Fatalf("closed registration: got %d, want 403", closedRec.Code)
	}
}

func TestProfile_FieldPolicyMatrixAndCustomFields(t *testing.T) {
	policy := &pb.HaloAuthPolicy{
		EmailMode: "optional",
		FieldPolicies: []*pb.HaloProfileFieldPolicy{
			{FieldName: "display_name", Requirement: FieldRequirementRequired, UserEditable: false, IncludeInJwt: true},
			{FieldName: "phone_number", Requirement: FieldRequirementOptional, UserEditable: true},
			{FieldName: "address", Requirement: FieldRequirementRequired, UserEditable: true},
			{FieldName: "locale", Requirement: FieldRequirementHidden, UserEditable: false},
		},
		CustomFields: []*pb.HaloCustomFieldDef{
			{Key: "plan", Label: "Plan", FieldType: "select", Options: []string{"free", "pro"}, Requirement: FieldRequirementRequired, UserEditable: false},
			{Key: "website", Label: "Website", FieldType: "url", Requirement: FieldRequirementOptional, UserEditable: true},
			{Key: "tos", Label: "Accept ToS", FieldType: "boolean", Requirement: FieldRequirementRequired, UserEditable: false},
		},
	}

	descs := BuildProfileFieldDescriptors(policy, nil, false)
	for _, d := range descs {
		if d.Key == "locale" {
			t.Fatal("hidden field locale must not appear in descriptors")
		}
	}

	// Registration form validation: invalid select option rejected.
	badReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{
		"field_display_name":      {"Alice"},
		"field_address_formatted": {"123 Main St"},
		"field_plan":              {"enterprise-invalid"},
		"field_tos":               {"true"},
	}.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = badReq.ParseForm()
	if err := ApplyAndValidateProfileForm(badReq, policy, &pb.HaloUserRecord{}, false); err == nil {
		t.Fatal("expected invalid select option to fail")
	}

	// Registration form validation: unsafe javascript: URL rejected.
	badURLReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{
		"field_display_name":      {"Alice"},
		"field_address_formatted": {"123 Main St"},
		"field_plan":              {"pro"},
		"field_website":           {"javascript:alert(1)"},
		"field_tos":               {"true"},
	}.Encode()))
	badURLReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = badURLReq.ParseForm()
	if err := ApplyAndValidateProfileForm(badURLReq, policy, &pb.HaloUserRecord{}, false); err == nil {
		t.Fatal("expected javascript: URL to fail")
	}

	// Valid registration populates fields including structured HaloAddress and ignores hidden locale.
	user := &pb.HaloUserRecord{}
	okReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{
		"field_display_name":        {"Alice Example"},
		"field_phone_number":        {"+61 400 000 000"},
		"field_locale":              {"evil-hidden"},
		"field_address_street":      {"10 Harbor Rd"},
		"field_address_locality":    {"Sydney"},
		"field_address_country":     {"AU"},
		"field_address_postal_code": {"2000"},
		"field_plan":                {"pro"},
		"field_website":             {"https://alice.example.com"},
		"field_tos":                 {"true"},
	}.Encode()))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = okReq.ParseForm()
	if err := ApplyAndValidateProfileForm(okReq, policy, user, false); err != nil {
		t.Fatalf("ApplyAndValidateProfileForm(valid): %v", err)
	}
	if user.DisplayName != "Alice Example" || user.Locale != "" ||
		user.Address == nil || user.Address.Locality != "Sydney" || user.Address.Country != "AU" ||
		user.CustomFields["plan"] != "pro" || user.CustomFields["website"] != "https://alice.example.com" {
		t.Fatalf("unexpected user profile: %+v", user)
	}

	// Self-service update MUST NOT overwrite user_editable=false fields (display_name, plan),
	// while allowing user_editable=true fields (phone_number, website).
	selfReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{
		"field_display_name": {"Hacked Name"},
		"field_phone_number": {"+61 499 999 999"},
		"field_plan":         {"free"},
		"field_website":      {"https://new.example.com"},
	}.Encode()))
	selfReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = selfReq.ParseForm()
	if err := ApplyAndValidateProfileForm(selfReq, policy, user, true); err != nil {
		t.Fatalf("ApplyAndValidateProfileForm(self-service): %v", err)
	}
	if user.DisplayName != "Alice Example" || user.CustomFields["plan"] != "pro" {
		t.Fatalf("non-editable fields were overwritten: display_name=%q plan=%q", user.DisplayName, user.CustomFields["plan"])
	}
	if user.PhoneNumber != "+61 499 999 999" || user.CustomFields["website"] != "https://new.example.com" {
		t.Fatalf("editable fields were not updated: phone=%q website=%q", user.PhoneNumber, user.CustomFields["website"])
	}
}

func TestFlows_MagicLink_ScannerSafeAndMFAStepUp(t *testing.T) {
	h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
		AllowedLoginMethods: []string{"password", "magic_link"},
		MfaPolicy:           "required",
	})
	pwHash, _ := bcrypt.GenerateFromPassword([]byte("strong-passphrase-for-magic-test"), bcrypt.MinCost)
	h.store.SyncUser(&pb.HaloUserRecord{
		Id:            "01MAGICUSER",
		RealmId:       "realm-1",
		Username:      "alice",
		Email:         "alice@example.com",
		EmailVerified: true,
		PasswordHash:  pwHash,
		SessionEpoch:  1,
	})

	csrf, cookies := h.getCSRF(EndpointMagic)

	// Non-enumerating: unknown email returns identical 200 notice and sends 0 emails.
	unkRec := h.postForm(EndpointMagic, url.Values{
		"csrf_token": {csrf},
		"email":      {"nobody@example.com"},
	}, cookies)
	if unkRec.Code != http.StatusOK || !strings.Contains(unkRec.Body.String(), magicGenericNotice) {
		t.Fatalf("unknown email magic response: %d", unkRec.Code)
	}
	if len(h.emails) != 0 {
		t.Fatalf("expected 0 emails for unknown user, got %d", len(h.emails))
	}

	// Known email returns identical 200 notice and sends magic link email.
	knownRec := h.postForm(EndpointMagic, url.Values{
		"csrf_token": {csrf},
		"email":      {"alice@example.com"},
	}, cookies)
	if knownRec.Code != http.StatusOK || !strings.Contains(knownRec.Body.String(), magicGenericNotice) {
		t.Fatalf("known email magic response: %d", knownRec.Code)
	}
	if len(h.emails) != 1 {
		t.Fatalf("expected 1 magic email, got %d", len(h.emails))
	}
	magicTok := extractQueryTokenFromEmail(t, h.emails[0].msg.TextBody, "token")

	// Scanner-safe GET twice: MUST NOT consume the token on GET!
	for i := 0; i < 2; i++ {
		getReq := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointMagic+"?token="+url.QueryEscape(magicTok), nil)
		getRec := httptest.NewRecorder()
		h.handler().ServeHTTP(getRec, getReq)
		if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "Continue to sign in") {
			t.Fatalf("GET magic confirm #%d: status=%d", i+1, getRec.Code)
		}
		h.assertCSPNonce(getRec)
	}

	// POST confirm consumes single-use token and triggers MFA step-up (mfa_pending cookie, redirect /.edge/mfa, NO session cookie).
	confCSRF, confCookies := h.getCSRF(EndpointMagic + "?token=" + url.QueryEscape(magicTok))
	redeemRec := h.postForm(EndpointMagic, url.Values{
		"csrf_token": {confCSRF},
		"token":      {magicTok},
	}, confCookies)
	if redeemRec.Code != http.StatusSeeOther || redeemRec.Header().Get("Location") != EndpointMFA {
		t.Fatalf("expected 303 redirect to %s for MFA step-up, got %d -> %q", EndpointMFA, redeemRec.Code, redeemRec.Header().Get("Location"))
	}
	hasMFACookie, hasSessionCookie := false, false
	for _, c := range redeemRec.Result().Cookies() {
		if c.Name == mfaCookieName && c.Value != "" {
			hasMFACookie = true
		}
		if c.Name == defaultCookieName && c.Value != "" {
			hasSessionCookie = true
		}
	}
	if !hasMFACookie || hasSessionCookie {
		t.Fatalf("expected mfa cookie only (mfa=%v session=%v)", hasMFACookie, hasSessionCookie)
	}

	// Replay of consumed magic token MUST fail with 400.
	replayRec := h.postForm(EndpointMagic, url.Values{
		"csrf_token": {confCSRF},
		"token":      {magicTok},
	}, confCookies)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("replayed magic token: got %d, want 400", replayRec.Code)
	}
}

func TestFlows_ForgotReset_EpochRevocation_AndEmailChange(t *testing.T) {
	h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
		AllowedLoginMethods:    []string{"password"},
		CheckBreachedPasswords: true,
	})
	oldHash, _ := bcrypt.GenerateFromPassword([]byte("old-strong-password-1234"), bcrypt.MinCost)
	h.store.SyncUser(&pb.HaloUserRecord{
		Id:            "01RESETUSER",
		RealmId:       "realm-1",
		Username:      "bob",
		Email:         "bob@example.com",
		EmailVerified: true,
		PasswordHash:  oldHash,
		SessionEpoch:  1,
	})

	// Mint an active v2 session cookie at epoch 1 and verify access works.
	oldCookieVal := SignCookieV2(SessionClaimsV2{
		RealmID:      "realm-1",
		Host:         "app.example.com",
		UserID:       "01RESETUSER",
		SessionEpoch: 1,
		AMR:          []string{"pwd"},
		IssuedAt:     h.now,
	}, oldHash, h.realm.CookieSigningKey)

	checkAccess := func(cookieVal string) int {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/private", nil)
		req.AddCookie(&http.Cookie{Name: defaultCookieName, Value: cookieVal})
		rec := httptest.NewRecorder()
		h.handler().ServeHTTP(rec, req)
		return rec.Code
	}
	if code := checkAccess(oldCookieVal); code != http.StatusOK {
		t.Fatalf("expected 200 with active epoch-1 session, got %d", code)
	}

	// Non-enumerating forgot for unknown email sends 0 emails.
	csrf, cookies := h.getCSRF(EndpointForgot)
	unkRec := h.postForm(EndpointForgot, url.Values{
		"csrf_token": {csrf},
		"email":      {"missing@example.com"},
	}, cookies)
	if unkRec.Code != http.StatusOK || !strings.Contains(unkRec.Body.String(), forgotGenericNotice) || len(h.emails) != 0 {
		t.Fatalf("unexpected unknown forgot behavior: status=%d emails=%d", unkRec.Code, len(h.emails))
	}

	// Forgot for bob sends reset link.
	okForgot := h.postForm(EndpointForgot, url.Values{
		"csrf_token": {csrf},
		"email":      {"bob@example.com"},
	}, cookies)
	if okForgot.Code != http.StatusOK || len(h.emails) != 1 {
		t.Fatalf("expected 1 reset email, status=%d emails=%d", okForgot.Code, len(h.emails))
	}
	resetTok := extractQueryTokenFromEmail(t, h.emails[0].msg.TextBody, "token")

	// Complete password reset.
	resetPath := EndpointReset + "?token=" + url.QueryEscape(resetTok)
	rCSRF, rCookies := h.getCSRF(resetPath)
	resetRec := h.postForm(resetPath, url.Values{
		"csrf_token":       {rCSRF},
		"password":         {"brand-new-strong-passphrase-2026!"},
		"password_confirm": {"brand-new-strong-passphrase-2026!"},
	}, rCookies)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("password reset failed: status=%d body=%s", resetRec.Code, resetRec.Body.String())
	}
	h.assertCSPNonce(resetRec)

	// Session epoch MUST have bumped to 2 -> old cookie immediately rejected (401)!
	updatedBob, _ := h.store.GetUserByID("realm-1", "01RESETUSER")
	if updatedBob.SessionEpoch != 2 {
		t.Fatalf("SessionEpoch = %d, want 2", updatedBob.SessionEpoch)
	}
	if code := checkAccess(oldCookieVal); code != http.StatusUnauthorized {
		t.Fatalf("expected old session cookie revoked (401) after reset, got %d", code)
	}
	// Security alert email MUST have been dispatched.
	if len(h.emails) != 2 || h.emails[1].msg.Tags["template"] != "security_alert" {
		t.Fatalf("expected security_alert email after reset, got %+v", h.emails)
	}

	// Email-change verification: superseded token is rejected; active PendingEmail token promotes,
	// bumps SessionEpoch++, and alerts old address (only on POST with CSRF, never on GET).
	staleTok, err := issueToken(context.Background(), h.mut, "realm-1", TokenPurposeEmailChange, updatedBob.Id, "stale.old@example.com", nil, nil, time.Hour, h.now)
	if err != nil {
		t.Fatalf("issueToken(stale email_change): %v", err)
	}
	updatedBob.PendingEmail = "bob.new@example.com"
	h.store.SyncUser(updatedBob)

	staleCSRF, staleCookies := h.getCSRF(EndpointVerify + "?token=" + url.QueryEscape(staleTok))
	staleRec := h.postForm(EndpointVerify, url.Values{
		"csrf_token": {staleCSRF},
		"token":      {staleTok},
	}, staleCookies)
	if staleRec.Code != http.StatusBadRequest {
		t.Fatalf("superseded email_change token: got %d, want 400", staleRec.Code)
	}

	changeTok, err := issueToken(context.Background(), h.mut, "realm-1", TokenPurposeEmailChange, updatedBob.Id, "bob.new@example.com", nil, nil, time.Hour, h.now)
	if err != nil {
		t.Fatalf("issueToken(email_change): %v", err)
	}
	epochBeforeChange := updatedBob.SessionEpoch
	vCSRF, vCookies := h.getCSRF(EndpointVerify + "?token=" + url.QueryEscape(changeTok))
	verRec := h.postForm(EndpointVerify, url.Values{
		"csrf_token": {vCSRF},
		"token":      {changeTok},
	}, vCookies)
	if verRec.Code != http.StatusOK {
		t.Fatalf("POST email_change verify status = %d, want 200", verRec.Code)
	}
	finalBob, _ := h.store.GetUserByID("realm-1", "01RESETUSER")
	if finalBob.Email != "bob.new@example.com" || finalBob.PendingEmail != "" || !finalBob.EmailVerified {
		t.Fatalf("email_change promotion failed: %+v", finalBob)
	}
	if finalBob.SessionEpoch != epochBeforeChange+1 {
		t.Fatalf("expected email_change to bump SessionEpoch to %d, got %d", epochBeforeChange+1, finalBob.SessionEpoch)
	}
	if len(h.emails) != 3 || h.emails[2].msg.To != "bob@example.com" || h.emails[2].msg.Tags["template"] != "security_alert" {
		t.Fatalf("expected security_alert sent to old email bob@example.com, got %+v", h.emails)
	}
}

func TestFlows_FormGateAndHoneypotEnforcement(t *testing.T) {
	h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
		RegistrationMode:    "open",
		EmailMode:           "none",
		AllowedLoginMethods: []string{"password"},
		RequireFormGate:     true,
	}, WithFormGateSpecProvider(func(domain string) PageFormGate {
		return PageFormGate{
			Enabled:       true,
			SiteKey:       "fg_site_test",
			Mode:          "managed",
			HoneypotField: "website_hp",
			HoneypotToken: "hp_tok",
		}
	}))
	h.mw.SetFormGateVerifier(func(domain, clientIP, token string) error {
		if token != "valid-gate-token" {
			return errors.New("invalid gate token")
		}
		return nil
	})

	csrf, cookies := h.getCSRF(EndpointRegister)

	// 1. Missing gate token rejected with 403.
	rejNoTok := h.postForm(EndpointRegister, url.Values{
		"csrf_token": {csrf},
		"username":   {"gate_user"},
		"password":   {"strong-passphrase-for-gate-2026"},
	}, cookies)
	if rejNoTok.Code != http.StatusForbidden {
		t.Fatalf("missing gate token: got %d, want 403", rejNoTok.Code)
	}

	// 2. Filled honeypot rejected with 403 even with valid gate token.
	rejHP := h.postForm(EndpointRegister, url.Values{
		"csrf_token":   {csrf},
		"username":     {"gate_user"},
		"password":     {"strong-passphrase-for-gate-2026"},
		"_flaron_gate": {"valid-gate-token"},
		"website_hp":   {"https://spam.invalid"},
	}, cookies)
	if rejHP.Code != http.StatusForbidden {
		t.Fatalf("filled honeypot: got %d, want 403", rejHP.Code)
	}

	// 3. Valid gate token + empty honeypot succeeds (303).
	okRec := h.postForm(EndpointRegister, url.Values{
		"csrf_token":   {csrf},
		"username":     {"gate_user"},
		"password":     {"strong-passphrase-for-gate-2026"},
		"_flaron_gate": {"valid-gate-token"},
	}, cookies)
	if okRec.Code != http.StatusSeeOther {
		t.Fatalf("valid gate token: got %d, want 303: %s", okRec.Code, okRec.Body.String())
	}
}

func TestFlows_SecurityRemediation_RateLimitsReservedClaimsAndBcryptCap(t *testing.T) {
	// 1. Registration limiter records attempts and keys on realmID (blocks wildcard subdomain rotation).
	h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
		RegistrationMode:    "open",
		EmailMode:           "none",
		AllowedLoginMethods: []string{"password"},
	})
	h.store.Sync("*.example.com", h.cfg)

	for i := 0; i < rateLimitMax; i++ {
		host := "sub" + string(rune('a'+i)) + ".example.com"
		getReq := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointRegister, nil)
		getReq.RemoteAddr = "198.51.100.55:1234"
		getRec := httptest.NewRecorder()
		h.handler().ServeHTTP(getRec, getReq)
		var csrfVal string
		for _, c := range getRec.Result().Cookies() {
			if c.Name == csrfCookieName {
				csrfVal = c.Value
			}
		}
		form := url.Values{"csrf_token": {csrfVal}, "username": {"ab"}, "password": {"short"}}
		postReq := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointRegister, strings.NewReader(form.Encode()))
		postReq.RemoteAddr = "198.51.100.55:1234"
		postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range getRec.Result().Cookies() {
			postReq.AddCookie(c)
		}
		postRec := httptest.NewRecorder()
		h.handler().ServeHTTP(postRec, postReq)
		if postRec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: got %d, want 400", i, postRec.Code)
		}
	}

	// 6th attempt on a fresh wildcard subdomain MUST hit 429 Too Many Requests!
	sixthReq := httptest.NewRequest(http.MethodPost, "https://fresh.example.com"+EndpointRegister, strings.NewReader("username=x"))
	sixthReq.RemoteAddr = "198.51.100.55:9999"
	sixthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sixthRec := httptest.NewRecorder()
	h.handler().ServeHTTP(sixthRec, sixthReq)
	if sixthRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 6th registration attempt across wildcard subdomains, got %d", sixthRec.Code)
	}

	// 2. Password > 72 bytes returns clean 400 (never bcrypt 500).
	if err := validateNewPassword(strings.Repeat("a", 73), nil); err == nil {
		t.Fatal("expected 73-byte password to fail validation")
	}
	if err := validateNewPassword(strings.Repeat("a", 72), nil); err != nil {
		t.Fatalf("expected 72-byte password to pass validation, got %v", err)
	}

	// 3. Reserved OIDC claim keys are rejected in custom profile fields.
	for _, reserved := range []string{"email_verified", "preferred_username", "sub", "roles", "groups", "amr", "zoneinfo"} {
		if !IsReservedProfileFieldKey(reserved) {
			t.Fatalf("expected %q to be reserved", reserved)
		}
		pol := &pb.HaloAuthPolicy{
			CustomFields: []*pb.HaloCustomFieldDef{
				{Key: reserved, Label: "Spoof", FieldType: "text", Requirement: FieldRequirementOptional, UserEditable: true, IncludeInJwt: true},
			},
		}
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("field_"+reserved+"=true"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_ = req.ParseForm()
		if err := ApplyAndValidateProfileForm(req, pol, &pb.HaloUserRecord{}, false); err == nil {
			t.Fatalf("expected reserved custom field %q to be rejected", reserved)
		}
	}
}

func TestFlows_RememberMeAndMagicPrivacyNotice(t *testing.T) {
	h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
		RegistrationMode:    "open",
		EmailMode:           "none",
		AllowedLoginMethods: []string{"password", "magic_link"},
	})
	h.realm.Theme = &pb.HaloThemeConfig{PrivacyUrl: "https://example.com/privacy"}
	h.store.SyncRealm(h.realm)

	pwHash, _ := bcrypt.GenerateFromPassword([]byte("correct-horse-battery-staple-99"), bcrypt.MinCost)
	h.store.SyncUser(&pb.HaloUserRecord{
		Id:            "01RMUSER",
		RealmId:       h.realm.Id,
		Username:      "alice_rm",
		Email:         "alice.rm@example.com",
		EmailVerified: true,
		PasswordHash:  pwHash,
		SessionEpoch:  1,
	})

	// 1. Password login: default off (session cookie) vs remember_me=1 (persistent TTL).
	csrf, cookies := h.getCSRF(EndpointLogin)
	sessRec := h.postForm(EndpointLogin, url.Values{
		"csrf_token": {csrf},
		"username":   {"alice_rm"},
		"password":   {"correct-horse-battery-staple-99"},
	}, cookies)
	if sessRec.Code != http.StatusSeeOther {
		t.Fatalf("default realm login status=%d, want 303", sessRec.Code)
	}
	var gotSess *http.Cookie
	for _, c := range sessRec.Result().Cookies() {
		if c.Name == defaultCookieName {
			gotSess = c
		}
	}
	if gotSess == nil || gotSess.MaxAge != 0 {
		t.Fatalf("expected session cookie (MaxAge=0) when remember_me unset, got %+v", gotSess)
	}

	csrf2, cookies2 := h.getCSRF(EndpointLogin)
	remRec := h.postForm(EndpointLogin, url.Values{
		"csrf_token":  {csrf2},
		"username":    {"alice_rm"},
		"password":    {"correct-horse-battery-staple-99"},
		"remember_me": {"1"},
	}, cookies2)
	if remRec.Code != http.StatusSeeOther {
		t.Fatalf("remember_me realm login status=%d, want 303", remRec.Code)
	}
	var gotRem *http.Cookie
	for _, c := range remRec.Result().Cookies() {
		if c.Name == defaultCookieName {
			gotRem = c
		}
	}
	wantMaxAge := int(h.realm.SessionTtlDays) * 86400
	if gotRem == nil || gotRem.MaxAge != wantMaxAge {
		t.Fatalf("expected persistent cookie MaxAge=%d when remember_me=1, got %+v", wantMaxAge, gotRem)
	}

	// 2. Magic link confirm page renders unchecked remember_me and safe Privacy Notice link.
	requestMagicTok := func() string {
		prev := len(h.emails)
		mc, mcookies := h.getCSRF(EndpointMagic)
		rec := h.postForm(EndpointMagic, url.Values{
			"csrf_token": {mc},
			"email":      {"alice.rm@example.com"},
		}, mcookies)
		if rec.Code != http.StatusOK || len(h.emails) != prev+1 {
			t.Fatalf("request magic failed: status=%d emails=%d", rec.Code, len(h.emails))
		}
		return extractQueryTokenFromEmail(t, h.emails[len(h.emails)-1].msg.TextBody, "token")
	}

	tok1 := requestMagicTok()
	getReq := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointMagic+"?token="+url.QueryEscape(tok1), nil)
	getRec := httptest.NewRecorder()
	h.handler().ServeHTTP(getRec, getReq)
	magicHTML := getRec.Body.String()
	if !strings.Contains(magicHTML, `id="remember_me" name="remember_me" type="checkbox" value="1">`) ||
		strings.Contains(magicHTML, `value="1" checked`) {
		t.Fatalf("magic confirm page must render unchecked remember_me checkbox")
	}
	wantNotice := `Signing in uses a cookie (See <a href="https://example.com/privacy" rel="noopener noreferrer">Privacy Notice</a>)`
	if !strings.Contains(magicHTML, wantNotice) {
		t.Fatalf("magic confirm page missing expected privacy notice %q", wantNotice)
	}

	// Unsafe javascript: PrivacyUrl must be omitted.
	h.realm.Theme = &pb.HaloThemeConfig{PrivacyUrl: "javascript:alert(1)"}
	h.store.SyncRealm(h.realm)
	getRecUnsafe := httptest.NewRecorder()
	h.handler().ServeHTTP(getRecUnsafe, httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointMagic+"?token="+url.QueryEscape(tok1), nil))
	if strings.Contains(getRecUnsafe.Body.String(), "javascript:") || !strings.Contains(getRecUnsafe.Body.String(), "Signing in uses a cookie.") {
		t.Fatalf("magic confirm page must drop unsafe PrivacyUrl and fall back to plain notice")
	}

	// Redeem tok1 without remember_me -> session cookie (MaxAge=0).
	mc1, mcookies1 := h.getCSRF(EndpointMagic + "?token=" + url.QueryEscape(tok1))
	red1 := h.postForm(EndpointMagic, url.Values{"csrf_token": {mc1}, "token": {tok1}}, mcookies1)
	if red1.Code != http.StatusSeeOther {
		t.Fatalf("magic redeem without remember_me status=%d", red1.Code)
	}
	var mCookie1 *http.Cookie
	for _, c := range red1.Result().Cookies() {
		if c.Name == defaultCookieName {
			mCookie1 = c
		}
	}
	if mCookie1 == nil || mCookie1.MaxAge != 0 {
		t.Fatalf("expected session cookie from magic redeem, got %+v", mCookie1)
	}

	// Redeem tok2 with remember_me=1 -> persistent cookie.
	tok2 := requestMagicTok()
	mc2, mcookies2 := h.getCSRF(EndpointMagic + "?token=" + url.QueryEscape(tok2))
	red2 := h.postForm(EndpointMagic, url.Values{"csrf_token": {mc2}, "token": {tok2}, "remember_me": {"1"}}, mcookies2)
	if red2.Code != http.StatusSeeOther {
		t.Fatalf("magic redeem with remember_me status=%d", red2.Code)
	}
	var mCookie2 *http.Cookie
	for _, c := range red2.Result().Cookies() {
		if c.Name == defaultCookieName {
			mCookie2 = c
		}
	}
	if mCookie2 == nil || mCookie2.MaxAge != wantMaxAge {
		t.Fatalf("expected persistent cookie MaxAge=%d from magic redeem, got %+v", wantMaxAge, mCookie2)
	}

	// 3. MFA step-up propagates remember_me flag through MFAPendingState.
	h.store.SyncUser(&pb.HaloUserRecord{
		Id:            "01RMMFA",
		RealmId:       h.realm.Id,
		Username:      "mfa_rm",
		Email:         "mfa.rm@example.com",
		EmailVerified: true,
		PasswordHash:  pwHash,
		SessionEpoch:  1,
		Totp:          &pb.HaloTOTPConfig{Enabled: true, Secret: []byte("12345678901234567890")},
	})
	mfaCSRF, mfaCookies := h.getCSRF(EndpointLogin)
	mfaStart := h.postForm(EndpointLogin, url.Values{
		"csrf_token":  {mfaCSRF},
		"username":    {"mfa_rm"},
		"password":    {"correct-horse-battery-staple-99"},
		"remember_me": {"1"},
	}, mfaCookies)
	if mfaStart.Code != http.StatusSeeOther || mfaStart.Header().Get("Location") != EndpointMFA {
		t.Fatalf("expected redirect to MFA, got %d -> %q", mfaStart.Code, mfaStart.Header().Get("Location"))
	}
	var pendingCookie *http.Cookie
	for _, c := range mfaStart.Result().Cookies() {
		if c.Name == mfaCookieName {
			pendingCookie = c
		}
	}
	if pendingCookie == nil {
		t.Fatal("missing mfa pending cookie")
	}
	rawPending, err := ValidatePendingCookie("mfa", pendingCookie.Value, effectiveSigningKey(h.cfg, h.realm), h.mw.Now())
	if err != nil {
		t.Fatalf("ValidatePendingCookie: %v", err)
	}
	var st MFAPendingState
	if err := json.Unmarshal(rawPending, &st); err != nil {
		t.Fatalf("unmarshal MFAPendingState: %v", err)
	}
	if !st.RememberMe {
		t.Fatal("expected MFAPendingState.RememberMe == true")
	}
}
