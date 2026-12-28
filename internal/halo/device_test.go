package halo

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

func newDeviceTestFixture(t *testing.T, host string) (*m4Fixture, *FlowHandler, http.Handler) {
	t.Helper()
	f := newM4Fixture(t, host)
	fh := NewFlowHandler()
	f.mw.SetFlowHandler(fh.ServeRoute)
	h := f.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	return f, fh, h
}

func deviceStartAndReadMeta(t *testing.T, h http.Handler, f *m4Fixture, host, mode, nextURL, csrfVal string, cookies []*http.Cookie, onion bool) (*http.Cookie, DevicePendingState, deviceTokenMeta) {
	t.Helper()
	form := url.Values{
		"csrf_token": {csrfVal},
		"action":     {"start"},
		"mode":       {mode},
	}
	if nextURL != "" {
		form.Set("next", nextURL)
	}
	scheme := "https"
	if onion {
		scheme = "http"
	}
	req := httptest.NewRequest(http.MethodPost, scheme+"://"+host+EndpointDevice, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Firefox/130.0")
	if onion {
		req.Header.Set("X-Flaron-Tor", "onion")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s start = %d: %s", EndpointDevice, rec.Code, rec.Body.String())
	}
	cName := deviceCookieName
	if onion {
		cName = onionDeviceCookie
	}
	devC := findCookie(rec.Result().Cookies(), cName)
	if devC == nil {
		t.Fatalf("expected cookie %s from device start", cName)
	}
	if onion && devC.Secure {
		t.Fatal("onion device cookie must have Secure=false")
	}
	if !onion && !devC.Secure {
		t.Fatal("https device cookie must have Secure=true")
	}
	rawState, err := ValidatePendingCookie("device", devC.Value, f.signingKey, f.now)
	if err != nil {
		t.Fatalf("validate device cookie: %v", err)
	}
	var st DevicePendingState
	if err := json.Unmarshal(rawState, &st); err != nil {
		t.Fatalf("unmarshal device cookie: %v", err)
	}
	tokRec, ok := f.store.GetToken(f.realm.Id, devicePendingHash(st.ApprovalToken))
	if !ok || tokRec == nil {
		t.Fatal("device pending token not found in store")
	}
	var meta deviceTokenMeta
	if err := json.Unmarshal([]byte(tokRec.MetadataJson), &meta); err != nil {
		t.Fatalf("unmarshal device meta: %v", err)
	}
	return devC, st, meta
}

func TestDevice_EndToEndLoginAndReAuth(t *testing.T) {
	const host = "dev.example.com"
	f, _, h := newDeviceTestFixture(t, host)
	csrfVal := "csrf-dev-e2e"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal, Path: "/", Secure: true}
	phoneSess := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now)

	// --- A. GET /.edge/device without active cookie does NOT write to Raft ---
	reqInit := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointDevice, nil)
	reqInit.Header.Set("Accept", "text/html")
	recInit := httptest.NewRecorder()
	h.ServeHTTP(recInit, reqInit)
	if recInit.Code != http.StatusOK || !strings.Contains(recInit.Body.String(), "Generate QR code") {
		t.Fatalf("GET initial device = %d: %s", recInit.Code, recInit.Body.String())
	}
	if recInit.Header().Get("Referrer-Policy") != "no-referrer" || recInit.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing strict device headers: %v", recInit.Header())
	}

	// --- B. End-to-end device_login ---
	devC, st, meta := deviceStartAndReadMeta(t, h, f, host, "login", "/portal", csrfVal, []*http.Cookie{csrfCookie}, false)

	// Requester GET shows QR SVG, approval link, and 2-digit verification number.
	reqShow := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointDevice, nil)
	reqShow.Header.Set("Accept", "text/html")
	reqShow.AddCookie(devC)
	recShow := httptest.NewRecorder()
	h.ServeHTTP(recShow, reqShow)
	if recShow.Code != http.StatusOK || !strings.Contains(recShow.Body.String(), "<svg") || !strings.Contains(recShow.Body.String(), meta.VerifyCode) {
		t.Fatalf("active requester GET missing QR/code: %d", recShow.Code)
	}

	// Unauthenticated phone GET redirects to login with next.
	reqPhoneUnauth := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointDevice+"?t="+st.ApprovalToken, nil)
	reqPhoneUnauth.Header.Set("Accept", "text/html")
	recPhoneUnauth := httptest.NewRecorder()
	h.ServeHTTP(recPhoneUnauth, reqPhoneUnauth)
	if recPhoneUnauth.Code != http.StatusSeeOther || !strings.Contains(recPhoneUnauth.Header().Get("Location"), "next=") {
		t.Fatalf("unauth phone GET = %d loc=%q", recPhoneUnauth.Code, recPhoneUnauth.Header().Get("Location"))
	}

	// Authenticated phone GET renders 3 choices with zero <script> tags.
	reqPhone := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointDevice+"?t="+st.ApprovalToken, nil)
	reqPhone.Header.Set("Accept", "text/html")
	reqPhone.AddCookie(phoneSess)
	recPhone := httptest.NewRecorder()
	h.ServeHTTP(recPhone, reqPhone)
	if recPhone.Code != http.StatusOK || strings.Contains(strings.ToLower(recPhone.Body.String()), "<script") {
		t.Fatalf("phone GET = %d (must be zero-JS)", recPhone.Code)
	}

	// Phone approves with matching 2-digit code.
	apprForm := url.Values{
		"csrf_token": {csrfVal},
		"action":     {"approve"},
		"t":          {st.ApprovalToken},
		"choice":     {meta.VerifyCode},
	}
	reqAppr := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDevice, strings.NewReader(apprForm.Encode()))
	reqAppr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqAppr.Header.Set("Accept", "text/html")
	reqAppr.AddCookie(phoneSess)
	reqAppr.AddCookie(csrfCookie)
	recAppr := httptest.NewRecorder()
	h.ServeHTTP(recAppr, reqAppr)
	if recAppr.Code != http.StatusOK || !strings.Contains(recAppr.Body.String(), "approved") {
		t.Fatalf("phone approve = %d: %s", recAppr.Code, recAppr.Body.String())
	}

	// Status returns "approved" and NEVER mints a session cookie on GET.
	reqStat := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointDeviceStatus, nil)
	reqStat.AddCookie(devC)
	recStat := httptest.NewRecorder()
	h.ServeHTTP(recStat, reqStat)
	if recStat.Code != http.StatusOK || !strings.Contains(recStat.Body.String(), `"approved"`) {
		t.Fatalf("device-status = %d: %s", recStat.Code, recStat.Body.String())
	}
	if findCookie(recStat.Result().Cookies(), defaultCookieName) != nil {
		t.Fatal("GET device-status must NEVER mint session cookie")
	}

	// Claim mints fresh v2 session with AMR=["device"].
	claimForm := url.Values{"csrf_token": {csrfVal}}
	reqClaim := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDeviceClaim, strings.NewReader(claimForm.Encode()))
	reqClaim.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqClaim.Header.Set("Accept", "application/json")
	reqClaim.AddCookie(devC)
	reqClaim.AddCookie(csrfCookie)
	recClaim := httptest.NewRecorder()
	h.ServeHTTP(recClaim, reqClaim)
	if recClaim.Code != http.StatusOK {
		t.Fatalf("device-claim = %d: %s", recClaim.Code, recClaim.Body.String())
	}
	newSess := findCookie(recClaim.Result().Cookies(), defaultCookieName)
	if newSess == nil {
		t.Fatal("device-claim did not mint session cookie")
	}
	if clearedCSRF := findCookie(recClaim.Result().Cookies(), csrfCookieName); clearedCSRF == nil || clearedCSRF.MaxAge >= 0 {
		t.Fatalf("device-claim login must clear pre-auth CSRF cookie, got %+v", clearedCSRF)
	}
	claims, err := ValidateCookieV2(newSess.Value, f.signingKey)
	if err != nil || len(claims.AMR) != 1 || claims.AMR[0] != "device" {
		t.Fatalf("unexpected claimed session claims=%+v err=%v", claims, err)
	}

	// Immediately register passkey with ZERO password -> 200!
	reqReg := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin, strings.NewReader(`{"name":"Desktop Key"}`))
	reqReg.Header.Set(csrfHeaderName, csrfVal)
	reqReg.AddCookie(newSess)
	reqReg.AddCookie(csrfCookie)
	recReg := httptest.NewRecorder()
	h.ServeHTTP(recReg, reqReg)
	if recReg.Code != http.StatusOK {
		t.Fatalf("passkey begin immediately after device login = %d: %s", recReg.Code, recReg.Body.String())
	}

	// Double-claim MUST fail.
	reqClaim2 := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDeviceClaim, strings.NewReader(claimForm.Encode()))
	reqClaim2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqClaim2.Header.Set("Accept", "application/json")
	reqClaim2.AddCookie(devC)
	reqClaim2.AddCookie(csrfCookie)
	recClaim2 := httptest.NewRecorder()
	h.ServeHTTP(recClaim2, reqClaim2)
	if recClaim2.Code != http.StatusBadRequest {
		t.Fatalf("double claim = %d, want 400", recClaim2.Code)
	}

	// --- C. End-to-end device_reauth on stale (>10m) session ---
	staleSess := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now.Add(-45*time.Minute))
	rDevC, rSt, rMeta := deviceStartAndReadMeta(t, h, f, host, "reauth", EndpointAccount, csrfVal, []*http.Cookie{staleSess, csrfCookie}, false)
	rAppr := url.Values{"csrf_token": {csrfVal}, "action": {"approve"}, "t": {rSt.ApprovalToken}, "choice": {rMeta.VerifyCode}}
	reqRA := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDevice, strings.NewReader(rAppr.Encode()))
	reqRA.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRA.Header.Set("Accept", "text/html")
	reqRA.AddCookie(phoneSess)
	reqRA.AddCookie(csrfCookie)
	recRA := httptest.NewRecorder()
	h.ServeHTTP(recRA, reqRA)
	if recRA.Code != http.StatusOK {
		t.Fatalf("reauth approve = %d: %s", recRA.Code, recRA.Body.String())
	}
	reqRC := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDeviceClaim, strings.NewReader(claimForm.Encode()))
	reqRC.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRC.Header.Set("Accept", "application/json")
	reqRC.AddCookie(staleSess)
	reqRC.AddCookie(rDevC)
	reqRC.AddCookie(csrfCookie)
	recRC := httptest.NewRecorder()
	h.ServeHTTP(recRC, reqRC)
	if recRC.Code != http.StatusOK {
		t.Fatalf("reauth claim = %d: %s", recRC.Code, recRC.Body.String())
	}
	raC := findCookie(recRC.Result().Cookies(), reauthCookieName)
	if raC == nil {
		t.Fatal("reauth claim did not mint reauth cookie")
	}
	reqReg2 := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin, strings.NewReader(`{"name":"Unlocked Key"}`))
	reqReg2.Header.Set(csrfHeaderName, csrfVal)
	reqReg2.AddCookie(staleSess)
	reqReg2.AddCookie(raC)
	reqReg2.AddCookie(csrfCookie)
	recReg2 := httptest.NewRecorder()
	h.ServeHTTP(recReg2, reqReg2)
	if recReg2.Code != http.StatusOK {
		t.Fatalf("passkey begin after device_reauth = %d: %s", recReg2.Code, recReg2.Body.String())
	}
}

func TestDevice_SecurityMatrixAndTorZeroJS(t *testing.T) {
	const host = "secdev.example.com"
	f, _, h := newDeviceTestFixture(t, host)
	csrfVal := "csrf-dev-sec"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal, Path: "/", Secure: true}
	phoneSess := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now)

	pwHash2, _ := bcrypt.GenerateFromPassword([]byte("bob-pass-123456"), bcrypt.MinCost)
	bob := &pb.HaloUserRecord{Id: "usr_bob", RealmId: f.realm.Id, Username: "bob", Email: "bob@example.com", EmailVerified: true, PasswordHash: pwHash2, SessionEpoch: 1}
	f.store.SyncUser(bob)
	bobSess := f.sessionCookieFor(bob, host, []string{"pwd"}, f.now)

	// 1. Wrong 2-digit number destroys pending token immediately & marks denied.
	devC1, st1, meta1 := deviceStartAndReadMeta(t, h, f, host, "login", "/", csrfVal, []*http.Cookie{csrfCookie}, false)
	wrongChoice := "99"
	if meta1.VerifyCode == "99" {
		wrongChoice = "10"
	}
	wrongForm := url.Values{"csrf_token": {csrfVal}, "action": {"approve"}, "t": {st1.ApprovalToken}, "choice": {wrongChoice}}
	reqW := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDevice, strings.NewReader(wrongForm.Encode()))
	reqW.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqW.AddCookie(phoneSess)
	reqW.AddCookie(csrfCookie)
	recW := httptest.NewRecorder()
	h.ServeHTTP(recW, reqW)
	if recW.Code != http.StatusBadRequest {
		t.Fatalf("wrong number = %d, want 400", recW.Code)
	}
	if _, exists := f.store.GetToken(f.realm.Id, devicePendingHash(st1.ApprovalToken)); exists {
		t.Fatal("pending token must be destroyed after wrong 2-digit number")
	}
	reqStat1 := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointDeviceStatus, nil)
	reqStat1.AddCookie(devC1)
	recStat1 := httptest.NewRecorder()
	h.ServeHTTP(recStat1, reqStat1)
	if !strings.Contains(recStat1.Body.String(), `"denied"`) {
		t.Fatalf("expected denied status after wrong number, got %s", recStat1.Body.String())
	}

	// 2. Explicit Deny cancels request.
	_, st2, _ := deviceStartAndReadMeta(t, h, f, host, "login", "/", csrfVal, []*http.Cookie{csrfCookie}, false)
	denyForm := url.Values{"csrf_token": {csrfVal}, "action": {"deny"}, "t": {st2.ApprovalToken}}
	reqD := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDevice, strings.NewReader(denyForm.Encode()))
	reqD.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqD.AddCookie(phoneSess)
	reqD.AddCookie(csrfCookie)
	recD := httptest.NewRecorder()
	h.ServeHTTP(recD, reqD)
	if recD.Code != http.StatusOK || !strings.Contains(recD.Body.String(), "denied") {
		t.Fatalf("explicit deny = %d: %s", recD.Code, recD.Body.String())
	}

	// 3. Cross-user reauth rejected (403) & cancels pending request.
	_, st3, meta3 := deviceStartAndReadMeta(t, h, f, host, "reauth", EndpointAccount, csrfVal, []*http.Cookie{phoneSess, csrfCookie}, false)
	xuForm := url.Values{"csrf_token": {csrfVal}, "action": {"approve"}, "t": {st3.ApprovalToken}, "choice": {meta3.VerifyCode}}
	reqXU := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDevice, strings.NewReader(xuForm.Encode()))
	reqXU.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqXU.AddCookie(bobSess)
	reqXU.AddCookie(csrfCookie)
	recXU := httptest.NewRecorder()
	h.ServeHTTP(recXU, reqXU)
	if recXU.Code != http.StatusForbidden {
		t.Fatalf("cross-user reauth approve = %d, want 403", recXU.Code)
	}

	// 4. Missing or forged device cookie cannot claim.
	reqForged := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDeviceClaim, strings.NewReader("csrf_token="+csrfVal))
	reqForged.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqForged.Header.Set("Accept", "application/json")
	reqForged.AddCookie(csrfCookie)
	reqForged.AddCookie(&http.Cookie{Name: deviceCookieName, Value: "forged.sig"})
	recForged := httptest.NewRecorder()
	h.ServeHTTP(recForged, reqForged)
	if recForged.Code != http.StatusBadRequest {
		t.Fatalf("forged cookie claim = %d, want 400", recForged.Code)
	}

	// 5. Cross-host approval rejected (400) even when authenticated on otherHost.
	otherHost := "other.example.com"
	f.store.Sync(otherHost, f.domainCfg)
	otherSess := f.sessionCookieFor(f.user, otherHost, []string{"pwd"}, f.now)
	_, stH, metaH := deviceStartAndReadMeta(t, h, f, host, "login", "/", csrfVal, []*http.Cookie{csrfCookie}, false)
	chForm := url.Values{"csrf_token": {csrfVal}, "action": {"approve"}, "t": {stH.ApprovalToken}, "choice": {metaH.VerifyCode}}
	reqCH := httptest.NewRequest(http.MethodPost, "https://"+otherHost+EndpointDevice, strings.NewReader(chForm.Encode()))
	reqCH.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCH.AddCookie(otherSess)
	reqCH.AddCookie(csrfCookie)
	recCH := httptest.NewRecorder()
	h.ServeHTTP(recCH, reqCH)
	if recCH.Code != http.StatusBadRequest {
		t.Fatalf("cross-host approve = %d, want 400", recCH.Code)
	}

	// 6. Disabled user cannot claim approved login.
	devDis, stDis, metaDis := deviceStartAndReadMeta(t, h, f, host, "login", "/", csrfVal, []*http.Cookie{csrfCookie}, false)
	dAppr := url.Values{"csrf_token": {csrfVal}, "action": {"approve"}, "t": {stDis.ApprovalToken}, "choice": {metaDis.VerifyCode}}
	reqDA := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDevice, strings.NewReader(dAppr.Encode()))
	reqDA.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDA.AddCookie(bobSess)
	reqDA.AddCookie(csrfCookie)
	h.ServeHTTP(httptest.NewRecorder(), reqDA)
	bobDis := proto.Clone(bob).(*pb.HaloUserRecord)
	bobDis.Disabled = true
	f.store.SyncUser(bobDis)
	reqDC := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointDeviceClaim, strings.NewReader("csrf_token="+csrfVal))
	reqDC.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDC.Header.Set("Accept", "application/json")
	reqDC.AddCookie(devDis)
	reqDC.AddCookie(csrfCookie)
	recDC := httptest.NewRecorder()
	h.ServeHTTP(recDC, reqDC)
	if recDC.Code != http.StatusForbidden {
		t.Fatalf("disabled user claim = %d, want 403", recDC.Code)
	}

	// 7. Tor .onion uses halo_dev (Secure=false), hides real IP, and renders zero JS.
	onionHost := "exampleonion12345678901234567890123456789012345678901234.onion"
	f.store.Sync(onionHost, f.domainCfg)
	onionCSRF := &http.Cookie{Name: onionCSRFName, Value: csrfVal, Path: "/", Secure: false}
	devO, _, metaO := deviceStartAndReadMeta(t, h, f, onionHost, "login", "/", csrfVal, []*http.Cookie{onionCSRF}, true)
	if metaO.ClientIP != "Tor .onion" {
		t.Fatalf("onion ClientIP = %q, want Tor .onion", metaO.ClientIP)
	}
	reqO := httptest.NewRequest(http.MethodGet, "http://"+onionHost+EndpointDevice, nil)
	reqO.Header.Set("Accept", "text/html")
	reqO.Header.Set("X-Flaron-Tor", "onion")
	reqO.AddCookie(devO)
	recO := httptest.NewRecorder()
	h.ServeHTTP(recO, reqO)
	if recO.Code != http.StatusOK || strings.Contains(strings.ToLower(recO.Body.String()), "<script") {
		t.Fatalf("onion device page = %d (must be zero-JS)", recO.Code)
	}

	// 8. Superseded pending token is deleted when handleDeviceStart overwrites an active device cookie.
	devOld, stOld, _ := deviceStartAndReadMeta(t, h, f, host, "login", "/", csrfVal, []*http.Cookie{csrfCookie}, false)
	_, stNew, _ := deviceStartAndReadMeta(t, h, f, host, "login", "/", csrfVal, []*http.Cookie{csrfCookie, devOld}, false)
	if _, exists := f.store.GetToken(f.realm.Id, devicePendingHash(stOld.ApprovalToken)); exists {
		t.Fatal("superseded pending device token should be deleted on new start")
	}
	if _, exists := f.store.GetToken(f.realm.Id, devicePendingHash(stNew.ApprovalToken)); !exists {
		t.Fatal("new pending device token should exist")
	}

	// 9. DisableDeviceApproval: true disables endpoints (404) & hides button on login.
	disabledRealm := proto.Clone(f.realm).(*pb.HaloRealm)
	disabledRealm.AuthPolicy.DisableDeviceApproval = true
	f.store.SyncRealm(disabledRealm)
	reqOff := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointDevice, nil)
	reqOff.Header.Set("Accept", "text/html")
	recOff := httptest.NewRecorder()
	h.ServeHTTP(recOff, reqOff)
	if recOff.Code != http.StatusNotFound {
		t.Fatalf("disabled device endpoint = %d, want 404", recOff.Code)
	}
	reqLogin := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointLogin, nil)
	reqLogin.Header.Set("Accept", "text/html")
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	if strings.Contains(recLogin.Body.String(), "Sign in with another device") {
		t.Fatal("login page must hide device button when DisableDeviceApproval is true")
	}
}

func TestWebAuthnReAuthBegin_RateLimited(t *testing.T) {
	const host = "rl.example.com"
	f, _, h := newDeviceTestFixture(t, host)
	csrfVal := "csrf-wa-rl"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal, Path: "/", Secure: true}
	withPK := proto.Clone(f.user).(*pb.HaloUserRecord)
	withPK.Passkeys = []*pb.HaloPasskeyCredential{{
		Id:        "pk_rl_1",
		Name:      "Key",
		RawId:     []byte("raw-id-rl-1"),
		PublicKey: []byte("pub-key-rl-1"),
	}}
	f.store.SyncUser(withPK)
	sess := f.sessionCookieFor(withPK, host, []string{"pwd"}, f.now)

	var got429 bool
	for i := 0; i < 31; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnReAuthBegin, strings.NewReader(`{}`))
		req.Header.Set(csrfHeaderName, csrfVal)
		req.AddCookie(sess)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			if rec.Header().Get("Retry-After") != "900" {
				t.Fatalf("expected Retry-After: 900 on 429, got %q", rec.Header().Get("Retry-After"))
			}
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected POST /.edge/webauthn-reauth-begin to rate-limit after 30 requests with 429")
	}
}

func TestLoginPage_EmptyAllowedLoginMethodsDefaultsPasskeyAndDevice(t *testing.T) {
	const host = "defaults.example.com"
	f, _, h := newDeviceTestFixture(t, host)

	for _, tc := range []struct {
		name   string
		policy *pb.HaloAuthPolicy
	}{
		{name: "nil_policy", policy: nil},
		{name: "empty_allowed_methods", policy: &pb.HaloAuthPolicy{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rCopy := proto.Clone(f.realm).(*pb.HaloRealm)
			rCopy.AuthPolicy = tc.policy
			f.store.SyncRealm(rCopy)

			m := buildAllowedMethods(tc.policy)
			if !m.Password || !m.Passkey || !m.TOTP || m.MagicLink {
				t.Fatalf("buildAllowedMethods(%s) = %+v, want Password+Passkey+TOTP (no MagicLink)", tc.name, m)
			}
			if !realmAllowsMethod(tc.policy, "password") || !realmAllowsMethod(tc.policy, "passkey") || !realmAllowsMethod(tc.policy, "totp") || realmAllowsMethod(tc.policy, "magic_link") {
				t.Fatalf("realmAllowsMethod defaults mismatch for %s", tc.name)
			}

			req := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointLogin, nil)
			req.Header.Set("Accept", "text/html")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", EndpointLogin, rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			for _, want := range []string{`id="passkey-login-btn"`, "Sign in with a passkey", "Sign in with another device"} {
				if !strings.Contains(body, want) {
					t.Fatalf("login HTML (%s) missing %q", tc.name, want)
				}
			}
		})
	}
}
