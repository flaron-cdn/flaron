package halo

import (
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
)

func TestPWMeterJS_EndpointAndZeroNetwork(t *testing.T) {
	h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
		RegistrationMode:    "open",
		EmailMode:           "none",
		AllowedLoginMethods: []string{"password"},
	})

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "https://app.example.com"+EndpointPWMeterJS, nil)
		rec := httptest.NewRecorder()
		h.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s = %d, want 200", method, EndpointPWMeterJS, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/javascript; charset=utf-8" {
			t.Fatalf("Content-Type = %q, want application/javascript; charset=utf-8", ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=3600" {
			t.Fatalf("Cache-Control = %q, want public, max-age=3600", cc)
		}
		if xcto := rec.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
			t.Fatalf("X-Content-Type-Options = %q, want nosniff", xcto)
		}
		if method == http.MethodGet {
			body := rec.Body.String()
			if len(body) == 0 {
				t.Fatal("pw-meter.js body is empty")
			}
			// pw-meter.js may only make same-origin fetch calls to /.edge/pw-policy and /.edge/hibp-range/ (zero third-party calls).
			for _, forbidden := range []string{"api.pwnedpasswords.com", "https://", "http://", "XMLHttpRequest", "sendBeacon"} {
				if strings.Contains(body, forbidden) {
					t.Fatalf("pw-meter.js must not make third-party network calls (found %q)", forbidden)
				}
			}
			for _, want := range []string{"/.edge/pw-policy", "/.edge/hibp-range/", `credentials: "same-origin"`} {
				if !strings.Contains(body, want) {
					t.Fatalf("pw-meter.js missing expected same-origin reference %q", want)
				}
			}
		}
	}
}

func TestPasswordPolicy_TemplatesAndCSPNonce(t *testing.T) {
	h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
		RegistrationMode:    "open",
		EmailMode:           "optional",
		AllowedLoginMethods: []string{"password"},
		PasswordPolicy: &pb.HaloPasswordPolicy{
			MinLength:        12,
			MinStrength:      3,
			MinCharClasses:   3,
			MinCharsPerClass: 2,
			CombinationMode:  "or",
		},
	})
	acct := NewAccountService(nil, nil)
	h.mw.SetAccountHandler(acct.HandleAccount)

	assertPWMarkup := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d: %s", name, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, `<p id="pw-policy-hint"`) {
			t.Fatalf("%s missing zero-JS #pw-policy-hint summary", name)
		}
		if !strings.Contains(body, `data-pw-meter`) {
			t.Fatalf("%s missing data-pw-meter element", name)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		idx := strings.Index(csp, "script-src 'nonce-")
		if idx < 0 {
			t.Fatalf("%s missing script-src nonce in CSP: %q", name, csp)
		}
		nonce := csp[idx+len("script-src 'nonce-"):]
		end := strings.IndexByte(nonce, '\'')
		if end > 0 {
			nonce = nonce[:end]
		}
		wantScript := `<script src="/.edge/pw-meter.js" nonce="` + nonce + `" defer></script>`
		if !strings.Contains(body, wantScript) {
			t.Fatalf("%s missing matching script tag %q", name, wantScript)
		}
	}

	// Register page.
	regReq := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointRegister, nil)
	regReq.Header.Set("Accept", "text/html")
	regRec := httptest.NewRecorder()
	h.handler().ServeHTTP(regRec, regReq)
	assertPWMarkup("register", regRec)

	// Reset page with valid token.
	rawTok, hashHex, err := acctGenerateToken()
	if err != nil {
		t.Fatalf("generate reset token: %v", err)
	}
	if err := h.mut.UpsertToken(t.Context(), &pb.HaloTokenRecord{
		RealmId:       h.realm.Id,
		TokenHash:     hashHex,
		Purpose:       TokenPurposeReset,
		UserId:        "u-reset-tpl",
		Email:         "alice@example.com",
		ExpiresAtUnix: h.now.Add(time.Hour).Unix(),
		CreatedAtUnix: h.now.Unix(),
	}); err != nil {
		t.Fatalf("upsert reset token: %v", err)
	}
	resetReq := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointReset+"?token="+url.QueryEscape(rawTok), nil)
	resetReq.Header.Set("Accept", "text/html")
	resetRec := httptest.NewRecorder()
	h.handler().ServeHTTP(resetRec, resetReq)
	assertPWMarkup("reset", resetRec)

	// Account page after signup.
	csrf, cookies := h.getCSRF(EndpointRegister)
	signupRec := h.postForm(EndpointRegister, url.Values{
		"csrf_token": {csrf},
		"username":   {"alice"},
		"email":      {"alice@example.com"},
		"password":   {"cobalt-timber-quartz-lantern-74"},
	}, cookies)
	if signupRec.Code != http.StatusSeeOther {
		t.Fatalf("signup = %d: %s", signupRec.Code, signupRec.Body.String())
	}
	sessionCookies := signupRec.Result().Cookies()
	acctReq := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointAccount, nil)
	acctReq.Header.Set("Accept", "text/html")
	for _, c := range sessionCookies {
		acctReq.AddCookie(c)
	}
	acctRec := httptest.NewRecorder()
	h.handler().ServeHTTP(acctRec, acctReq)
	assertPWMarkup("account", acctRec)

	// OIDC visitor pages must stay strictly zero-JS.
	renderer := NewRenderer()
	for _, page := range []string{"consent", "oidc_denied", "oidc_logout"} {
		out, err := renderer.RenderPage(page, h.realm.Theme, PageData{
			BrandName: "Example Auth",
			OIDC: &PageOIDCView{
				AppName:        "Sample App",
				RedirectOrigin: "https://rp.example.com",
				Scopes:         []PageOIDCScopeView{{Name: "openid", Description: "Verify your identity"}},
			},
		})
		if err != nil {
			t.Fatalf("RenderPage(%q): %v", page, err)
		}
		if strings.Contains(strings.ToLower(string(out)), "<script") {
			t.Fatalf("template %q must stay strictly zero-JS", page)
		}
	}
}

func TestPasswordPolicy_RegisterResetAccountAndHIBP(t *testing.T) {
	t.Run("min_length_6_enforced_across_register_reset_account", func(t *testing.T) {
		h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
			RegistrationMode:    "open",
			EmailMode:           "optional",
			AllowedLoginMethods: []string{"password"},
			PasswordPolicy: &pb.HaloPasswordPolicy{
				MinLength:       6,
				CombinationMode: "and",
			},
		})
		acct := NewAccountService(nil, nil)
		h.mw.SetAccountHandler(acct.HandleAccount)

		csrf, cookies := h.getCSRF(EndpointRegister)
		badReg := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"bob"},
			"password":   {"abcde"},
		}, cookies)
		if badReg.Code != http.StatusBadRequest {
			t.Fatalf("register 5-char = %d, want 400", badReg.Code)
		}
		okReg := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"bob"},
			"email":      {"bob@example.com"},
			"password":   {"zqxjmk"},
		}, cookies)
		if okReg.Code != http.StatusSeeOther {
			t.Fatalf("register 6-char = %d: %s", okReg.Code, okReg.Body.String())
		}

		// Reset with 5 chars rejected, 6 chars accepted.
		user, _ := h.store.GetUserByUsername("realm-1", "bob")
		rawTok, hashHex, err := acctGenerateToken()
		if err != nil {
			t.Fatalf("generate token: %v", err)
		}
		if err := h.mut.UpsertToken(t.Context(), &pb.HaloTokenRecord{
			RealmId:       h.realm.Id,
			TokenHash:     hashHex,
			Purpose:       TokenPurposeReset,
			UserId:        user.Id,
			Email:         user.Email,
			ExpiresAtUnix: h.now.Add(time.Hour).Unix(),
			CreatedAtUnix: h.now.Unix(),
		}); err != nil {
			t.Fatalf("upsert token: %v", err)
		}
		rCSRF, rCookies := h.getCSRF(EndpointReset + "?token=" + url.QueryEscape(rawTok))
		badReset := h.postForm(EndpointReset+"?token="+url.QueryEscape(rawTok), url.Values{
			"csrf_token":       {rCSRF},
			"password":         {"abcde"},
			"password_confirm": {"abcde"},
		}, rCookies)
		if badReset.Code != http.StatusBadRequest {
			t.Fatalf("reset 5-char = %d, want 400", badReset.Code)
		}
		okReset := h.postForm(EndpointReset+"?token="+url.QueryEscape(rawTok), url.Values{
			"csrf_token":       {rCSRF},
			"password":         {"vbnmkp"},
			"password_confirm": {"vbnmkp"},
		}, rCookies)
		if okReset.Code != http.StatusOK || !strings.Contains(okReset.Body.String(), "updated") {
			t.Fatalf("reset 6-char = %d: %s", okReset.Code, okReset.Body.String())
		}

		// Sign in with new password and test account change_password.
		lCSRF, lCookies := h.getCSRF(EndpointLogin)
		loginRec := h.postForm(EndpointLogin, url.Values{
			"csrf_token": {lCSRF},
			"username":   {"bob"},
			"password":   {"vbnmkp"},
		}, lCookies)
		if loginRec.Code != http.StatusSeeOther {
			t.Fatalf("login = %d: %s", loginRec.Code, loginRec.Body.String())
		}
		aCSRF, aCookies := getCSRFWithCookies(t, h, EndpointAccount, loginRec.Result().Cookies())
		badChange := h.postForm(EndpointAccount, url.Values{
			"csrf_token":       {aCSRF},
			"action":           {"change_password"},
			"current_password": {"vbnmkp"},
			"new_password":     {"abcde"},
			"password_confirm": {"abcde"},
		}, aCookies)
		if badChange.Code != http.StatusBadRequest {
			t.Fatalf("account change 5-char = %d, want 400: %s", badChange.Code, badChange.Body.String())
		}
		okChange := h.postForm(EndpointAccount, url.Values{
			"csrf_token":       {aCSRF},
			"action":           {"change_password"},
			"current_password": {"vbnmkp"},
			"new_password":     {"wertyq"},
			"password_confirm": {"wertyq"},
		}, aCookies)
		if okChange.Code != http.StatusOK || !strings.Contains(okChange.Body.String(), "Password updated") {
			t.Fatalf("account change 6-char = %d: %s", okChange.Code, okChange.Body.String())
		}
	})

	t.Run("or_mode_breach_and_user_context", func(t *testing.T) {
		h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
			RegistrationMode:       "open",
			EmailMode:              "optional",
			AllowedLoginMethods:    []string{"password"},
			CheckBreachedPasswords: true,
			PasswordPolicy: &pb.HaloPasswordPolicy{
				MinLength:         12,
				MinStrength:       3,
				MinCharClasses:    3,
				MinCharsPerClass:  2,
				CombinationMode:   "or",
				RejectUserContext: true,
			},
		})
		csrf, cookies := h.getCSRF(EndpointRegister)

		// Offline breached password rejected even outside OR.
		breachRec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"carol"},
			"password":   {"password123456"},
		}, cookies)
		if breachRec.Code != http.StatusBadRequest {
			t.Fatalf("breached password = %d, want 400", breachRec.Code)
		}

		// User-context password rejected even outside OR.
		ctxRec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"caroline"},
			"email":      {"caroline@example.com"},
			"password":   {"Caroline-99-Zx!"},
		}, cookies)
		if ctxRec.Code != http.StatusBadRequest {
			t.Fatalf("user-context password = %d, want 400", ctxRec.Code)
		}

		// Profile field_display_name form key is also screened under reject_user_context.
		dispRec := h.postForm(EndpointRegister, url.Values{
			"csrf_token":         {csrf},
			"username":           {"member42"},
			"email":              {"member42@example.com"},
			"field_display_name": {"Starlight"},
			"password":           {"Starlight-99-Zx!"},
		}, cookies)
		if dispRec.Code != http.StatusBadRequest || !strings.Contains(strings.ToLower(dispRec.Body.String()), "username") {
			t.Fatalf("field_display_name user-context password = %d, want 400: %s", dispRec.Code, dispRec.Body.String())
		}

		// All-lowercase strong passphrase satisfies OR via quality score.
		passRec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"carol"},
			"email":      {"carol@example.com"},
			"password":   {"cobalt timber quartz lantern meadow"},
		}, cookies)
		if passRec.Code != http.StatusSeeOther {
			t.Fatalf("OR strong passphrase = %d: %s", passRec.Code, passRec.Body.String())
		}

		// Short class mix (12 chars, 3x2 classes) satisfies OR via classes.
		mixRec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"dave"},
			"email":      {"dave@example.com"},
			"password":   {"Qx7mK2pZ9wLr"},
		}, cookies)
		if mixRec.Code != http.StatusSeeOther {
			t.Fatalf("OR class mix = %d: %s", mixRec.Code, mixRec.Body.String())
		}
	})

	t.Run("hibp_reject_and_fail_open", func(t *testing.T) {
		pwnedPW := "cobalt-pwned-lantern-8811"
		sum := sha1.Sum([]byte(pwnedPW))
		fullHex := strings.ToUpper(hex.EncodeToString(sum[:]))
		prefix, suffix := fullHex[:5], fullHex[5:]

		var failServer atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if failServer.Load() {
				http.Error(w, "upstream down", http.StatusInternalServerError)
				return
			}
			if r.Header.Get("Add-Padding") != "true" {
				t.Errorf("missing Add-Padding: true header")
			}
			if strings.TrimPrefix(r.URL.Path, "/") == prefix {
				_, _ = w.Write([]byte(suffix + ":42\n00000000000000000000000000000000000:0\n"))
				return
			}
			_, _ = w.Write([]byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\n"))
		}))
		defer srv.Close()

		hibp := pwstrength.NewHIBPClient(pwstrength.WithHIBPBaseURL(srv.URL))
		h := newFlowTestHarness(t, &pb.HaloAuthPolicy{
			RegistrationMode:    "open",
			EmailMode:           "none",
			AllowedLoginMethods: []string{"password"},
			PasswordPolicy: &pb.HaloPasswordPolicy{
				MinLength:       12,
				CombinationMode: "and",
				CheckHibp:       true,
				HibpMinCount:    1,
			},
		})
		h.mw = NewMiddleware(h.store,
			WithTimeFunc(func() time.Time { return h.now }),
			WithMutator(h.mut),
			WithHIBPClient(hibp),
		)
		h.mw.SetFlowHandler(h.fh.ServeRoute)

		csrf, cookies := h.getCSRF(EndpointRegister)
		hitRec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"eve1"},
			"password":   {pwnedPW},
		}, cookies)
		if hitRec.Code != http.StatusBadRequest || !strings.Contains(strings.ToLower(hitRec.Body.String()), "breach") {
			t.Fatalf("HIBP hit = %d: %s", hitRec.Code, hitRec.Body.String())
		}

		// New uncached password with HIBP returning 500 fails open cleanly.
		failServer.Store(true)
		openRec := h.postForm(EndpointRegister, url.Values{
			"csrf_token": {csrf},
			"username":   {"eve2"},
			"password":   {"timber-quartz-meadow-7744"},
		}, cookies)
		if openRec.Code != http.StatusSeeOther {
			t.Fatalf("HIBP fail-open = %d: %s", openRec.Code, openRec.Body.String())
		}
	})
}

func getCSRFWithCookies(t *testing.T, h *flowTestHarness, path string, inCookies []*http.Cookie) (string, []*http.Cookie) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+path, nil)
	req.Header.Set("Accept", "text/html")
	for _, c := range inCookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.handler().ServeHTTP(rec, req)
	byName := make(map[string]*http.Cookie)
	for _, c := range inCookies {
		byName[c.Name] = c
	}
	var csrf string
	for _, c := range rec.Result().Cookies() {
		if c.Name == csrfCookieName {
			csrf = c.Value
		}
		byName[c.Name] = c
	}
	out := make([]*http.Cookie, 0, len(byName))
	for _, c := range byName {
		out = append(out, c)
	}
	if csrf == "" {
		t.Fatalf("GET %s did not set CSRF cookie (status=%d)", path, rec.Code)
	}
	return csrf, out
}
