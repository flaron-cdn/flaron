package halo

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

func TestValidateDefaultReturnURL(t *testing.T) {
	for _, okURL := range []string{
		"",
		"https://app.example.com/admin",
		"https://portal.example.org:8443/dashboard?tab=1",
		"http://exampleonion12345678901234567890123456789012345678901234.onion/app",
	} {
		if _, err := ValidateDefaultReturnURL(okURL); err != nil {
			t.Errorf("ValidateDefaultReturnURL(%q) unexpected error: %v", okURL, err)
		}
	}
	for _, badURL := range []string{
		"http://app.example.com/admin",
		"javascript:alert(1)",
		"/relative/path",
		"https://user:pass@app.example.com/",
		"https://app.example.com\\evil",
		"https://app.example.com/\nheader",
		"https://app.example.com/" + strings.Repeat("a", 2050),
	} {
		if _, err := ValidateDefaultReturnURL(badURL); err == nil {
			t.Errorf("ValidateDefaultReturnURL(%q) expected error", badURL)
		}
	}
}

func TestPostAuthRedirect_InviteDefaultAndAccountUX(t *testing.T) {
	const authHost = "auth.example.com"
	const appHost = "app.example.com"
	const appDest = "https://" + appHost + "/admin"
	const evilDest = "https://evil.example.net/steal"

	f, _, h := newDeviceTestFixture(t, authHost)
	f.store.Sync(appHost, f.domainCfg)
	f.realm.AuthPolicy.RegistrationMode = "invite"
	f.realm.AuthPolicy.EmailMode = "optional"
	f.store.SyncRealm(f.realm)

	owner := proto.Clone(f.user).(*pb.HaloUserRecord)
	owner.RealmRole = RealmRoleOwner
	f.store.SyncUser(owner)
	ownerSess := f.sessionCookieFor(owner, authHost, []string{"pwd"}, f.now)

	f.mw.SetAdminPortalHandler(f.acctSvc.HandleAdminPortal)
	csrfVal := "csrf-ret-1"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal, Path: "/", Secure: true}

	// 1. Invite minted from /.edge/admin?return_to=https://app.example.com/admin stores return_to in MetadataJson,
	// and completing /.edge/register?invite=... redirects 303 directly to appDest.
	createForm := url.Values{
		"csrf_token": {csrfVal},
		"action":     {"create_invite"},
		"username":   {"invited1"},
		"email":      {"invited1@example.com"},
		"return_to":  {appDest},
	}
	reqInv := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointAdmin+"?view=invites&return_to="+url.QueryEscape(appDest), strings.NewReader(createForm.Encode()))
	reqInv.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqInv.Header.Set("Accept", "text/html")
	reqInv.AddCookie(ownerSess)
	reqInv.AddCookie(csrfCookie)
	recInv := httptest.NewRecorder()
	h.ServeHTTP(recInv, reqInv)
	if recInv.Code != http.StatusOK {
		t.Fatalf("create_invite = %d: %s", recInv.Code, recInv.Body.String())
	}
	toks := f.store.ListTokensByRealm(f.realm.Id)
	var invTok *pb.HaloTokenRecord
	for _, tk := range toks {
		if tk != nil && tk.Purpose == TokenPurposeInvite && tk.Username == "invited1" {
			invTok = tk
			break
		}
	}
	if invTok == nil || !strings.Contains(invTok.MetadataJson, appDest) {
		t.Fatalf("expected invite MetadataJson to contain %q, got %+v", appDest, invTok)
	}
	// Verify DEK seals MetadataJson cleanly for encrypted realms.
	dek := bytes.Repeat([]byte{0x42}, 32)
	sealed, err := SealTokenRecord(invTok, dek, 1)
	if err != nil || sealed.MetadataJson != "" {
		t.Fatalf("SealTokenRecord leaked invite return_to: err=%v meta=%q", err, sealed.MetadataJson)
	}

	// Extract raw invite token from rendered HTML.
	body := recInv.Body.String()
	idx := strings.Index(body, "invite=")
	if idx < 0 {
		t.Fatalf("invite link missing from admin portal response")
	}
	rawInvite := body[idx+len("invite="):]
	if end := strings.IndexAny(rawInvite, "\"'&< \n"); end >= 0 {
		rawInvite = rawInvite[:end]
	}
	rawInvite, _ = url.QueryUnescape(rawInvite)

	regForm := url.Values{
		"csrf_token": {csrfVal},
		"username":   {"invited1"},
		"email":      {"invited1@example.com"},
		"password":   {"cobalt-timber-quartz-lantern-74"},
	}
	reqReg := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointRegister+"?invite="+url.QueryEscape(rawInvite), strings.NewReader(regForm.Encode()))
	reqReg.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqReg.Header.Set("Accept", "text/html")
	reqReg.AddCookie(csrfCookie)
	recReg := httptest.NewRecorder()
	h.ServeHTTP(recReg, reqReg)
	if recReg.Code != http.StatusSeeOther || recReg.Header().Get("Location") != appDest {
		t.Fatalf("invite register redirect = %d loc=%q, want 303 %q", recReg.Code, recReg.Header().Get("Location"), appDest)
	}

	// 2. Standalone realm (no return_to, no DefaultReturnUrl) redirects invitees to /.edge/account?setup=1.
	standaloneTok, standaloneHash, _ := acctGenerateToken()
	f.store.SyncToken(&pb.HaloTokenRecord{
		RealmId:       f.realm.Id,
		TokenHash:     standaloneHash,
		Purpose:       TokenPurposeInvite,
		Username:      "standalone1",
		Email:         "standalone1@example.com",
		ExpiresAtUnix: f.now.Add(3600 * 1e9).Unix(),
		CreatedAtUnix: f.now.Unix(),
	})
	reqEvil := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointRegister+"?invite="+url.QueryEscape(standaloneTok)+"&return_to="+url.QueryEscape(evilDest), strings.NewReader(url.Values{
		"csrf_token": {csrfVal},
		"username":   {"standalone1"},
		"email":      {"standalone1@example.com"},
		"return_to":  {evilDest},
		"password":   {"cobalt-timber-quartz-lantern-74"},
	}.Encode()))
	reqEvil.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqEvil.Header.Set("Accept", "text/html")
	reqEvil.AddCookie(csrfCookie)
	recEvil := httptest.NewRecorder()
	h.ServeHTTP(recEvil, reqEvil)
	wantSetup := EndpointAccount + "?setup=1"
	if recEvil.Code != http.StatusSeeOther || recEvil.Header().Get("Location") != wantSetup {
		t.Fatalf("standalone invite with evil return_to = %d loc=%q, want 303 %q", recEvil.Code, recEvil.Header().Get("Location"), wantSetup)
	}

	// 3. Configure DefaultReturnUrl on realm (even on a separate host not in store? Here appHost is in store AND DefaultReturnUrl itself allows its origin).
	rDef := proto.Clone(f.realm).(*pb.HaloRealm)
	rDef.DefaultReturnUrl = appDest
	f.store.SyncRealm(rDef)
	f.realm = rDef

	// 3a. Direct password login redirects to DefaultReturnUrl when next == "/".
	pwHash, _ := bcrypt.GenerateFromPassword([]byte("correct-horse-battery-99"), bcrypt.MinCost)
	owner.PasswordHash = pwHash
	f.store.SyncUser(owner)
	ownerSess = f.sessionCookieFor(owner, authHost, []string{"pwd"}, f.now)
	reqLogin := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointLogin, strings.NewReader(url.Values{
		"csrf_token": {csrfVal},
		"username":   {owner.Username},
		"password":   {"correct-horse-battery-99"},
	}.Encode()))
	reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLogin.Header.Set("Accept", "text/html")
	reqLogin.AddCookie(csrfCookie)
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusSeeOther || recLogin.Header().Get("Location") != appDest {
		t.Fatalf("password login redirect = %d loc=%q, want 303 %q", recLogin.Code, recLogin.Header().Get("Location"), appDest)
	}

	// 3b. Explicit non-"/" next (e.g. OIDC authorize) still wins over DefaultReturnUrl.
	oidcNext := EndpointOIDCAuthorize + "?client_id=abc&response_type=code"
	reqLoginNext := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointLogin+"?next="+url.QueryEscape(oidcNext), strings.NewReader(url.Values{
		"csrf_token": {csrfVal},
		"username":   {owner.Username},
		"password":   {"correct-horse-battery-99"},
		"next":       {oidcNext},
	}.Encode()))
	reqLoginNext.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLoginNext.Header.Set("Accept", "text/html")
	reqLoginNext.AddCookie(csrfCookie)
	recLoginNext := httptest.NewRecorder()
	h.ServeHTTP(recLoginNext, reqLoginNext)
	if recLoginNext.Code != http.StatusSeeOther || recLoginNext.Header().Get("Location") != oidcNext {
		t.Fatalf("login with explicit next = %d loc=%q, want 303 %q", recLoginNext.Code, recLoginNext.Header().Get("Location"), oidcNext)
	}

	// 3c. Cross-device login claim redirects to DefaultReturnUrl when next == "/".
	devC, st, meta := deviceStartAndReadMeta(t, h, f, authHost, "login", "/", csrfVal, []*http.Cookie{csrfCookie}, false)
	reqAppr := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointDevice, strings.NewReader(url.Values{
		"csrf_token": {csrfVal},
		"action":     {"approve"},
		"t":          {st.ApprovalToken},
		"choice":     {meta.VerifyCode},
	}.Encode()))
	reqAppr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqAppr.AddCookie(ownerSess)
	reqAppr.AddCookie(csrfCookie)
	recAppr := httptest.NewRecorder()
	h.ServeHTTP(recAppr, reqAppr)
	if recAppr.Code != http.StatusOK {
		t.Fatalf("device approve = %d: %s", recAppr.Code, recAppr.Body.String())
	}

	reqClaim := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointDeviceClaim, strings.NewReader("csrf_token="+csrfVal))
	reqClaim.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqClaim.Header.Set("Accept", "application/json")
	reqClaim.AddCookie(devC)
	reqClaim.AddCookie(csrfCookie)
	recClaim := httptest.NewRecorder()
	h.ServeHTTP(recClaim, reqClaim)
	var claimOut struct {
		OK       bool   `json:"ok"`
		Redirect string `json:"redirect"`
	}
	if err := json.Unmarshal(recClaim.Body.Bytes(), &claimOut); err != nil || !claimOut.OK || claimOut.Redirect != appDest {
		t.Fatalf("device claim redirect = %d %s, want %q", recClaim.Code, recClaim.Body.String(), appDest)
	}

	// 3d. Passkey login finish redirects to DefaultReturnUrl when next == "/".
	va := newVirtualAuthenticator(t)
	reqRB := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointWebAuthnRegisterBegin, strings.NewReader(`{"name":"Key"}`))
	reqRB.Header.Set(csrfHeaderName, csrfVal)
	reqRB.AddCookie(ownerSess)
	reqRB.AddCookie(csrfCookie)
	recRB := httptest.NewRecorder()
	h.ServeHTTP(recRB, reqRB)
	var regOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.Unmarshal(recRB.Body.Bytes(), &regOpts)
	waC := findCookie(recRB.Result().Cookies(), waCookieName)
	att := va.makeAttestationBody(t, authHost, "https://"+authHost, regOpts.PublicKey.Challenge, 0, true)
	reqRF := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointWebAuthnRegisterFinish, bytes.NewReader(att))
	reqRF.Header.Set(csrfHeaderName, csrfVal)
	reqRF.AddCookie(ownerSess)
	reqRF.AddCookie(csrfCookie)
	reqRF.AddCookie(waC)
	h.ServeHTTP(httptest.NewRecorder(), reqRF)

	reqLB := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointWebAuthnLoginBegin, strings.NewReader(`{"next":"/"}`))
	recLB := httptest.NewRecorder()
	h.ServeHTTP(recLB, reqLB)
	var logOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.Unmarshal(recLB.Body.Bytes(), &logOpts)
	waLC := findCookie(recLB.Result().Cookies(), waCookieName)
	ass := va.makeAssertionBody(t, authHost, "https://"+authHost, logOpts.PublicKey.Challenge, owner.Id, 1, true)
	reqLF := httptest.NewRequest(http.MethodPost, "https://"+authHost+EndpointWebAuthnLoginFinish, bytes.NewReader(ass))
	reqLF.AddCookie(waLC)
	recLF := httptest.NewRecorder()
	h.ServeHTTP(recLF, reqLF)
	var lfOut struct {
		Authenticated bool   `json:"authenticated"`
		Redirect      string `json:"redirect"`
	}
	if err := json.Unmarshal(recLF.Body.Bytes(), &lfOut); err != nil || !lfOut.Authenticated || lfOut.Redirect != appDest {
		t.Fatalf("passkey login redirect = %d %s, want %q", recLF.Code, recLF.Body.String(), appDest)
	}
	if clearedCSRF := findCookie(recLF.Result().Cookies(), csrfCookieName); clearedCSRF == nil || clearedCSRF.MaxAge >= 0 {
		t.Fatalf("passkey login finish must clear pre-auth CSRF cookie, got %+v", clearedCSRF)
	}

	// 4. /.edge/account renders Passkeys before Password, collapses Change password inside <details>,
	// and shows Continue to app.example.com inside ?setup=1 alert.
	reqAcct := httptest.NewRequest(http.MethodGet, "https://"+authHost+EndpointAccount+"?setup=1", nil)
	reqAcct.Header.Set("Accept", "text/html")
	reqAcct.AddCookie(ownerSess)
	recAcct := httptest.NewRecorder()
	h.ServeHTTP(recAcct, reqAcct)
	if recAcct.Code != http.StatusOK {
		t.Fatalf("GET account = %d: %s", recAcct.Code, recAcct.Body.String())
	}
	acctHTML := recAcct.Body.String()
	pkIdx := strings.Index(acctHTML, "<h2>Passkeys</h2>")
	pwIdx := strings.Index(acctHTML, "<h2>Password</h2>")
	if pkIdx < 0 || pwIdx < 0 || pkIdx > pwIdx {
		t.Fatalf("expected Passkeys before Password on account page (pk=%d pw=%d)", pkIdx, pwIdx)
	}
	if !strings.Contains(acctHTML, "<summary>Change password</summary>") {
		t.Fatal("expected change_password form collapsed inside <details><summary>Change password</summary>")
	}
	if !strings.Contains(acctHTML, "Continue to "+appHost) {
		t.Fatalf("expected setup alert to link to %s", appHost)
	}
}
