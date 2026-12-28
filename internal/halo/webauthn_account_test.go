package halo

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo/email"
	"github.com/fxamacker/cbor/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

// --- Minimal In-Memory Proposer & Virtual P-256 WebAuthn Authenticator for Tests ---

type m4TestProposer struct{}

func (m4TestProposer) Propose(_ pb.EntryType, _ proto.Message) error { return nil }

type m4MockEmailSender struct {
	mu   sync.Mutex
	sent []email.Message
}

func (m *m4MockEmailSender) Type() string { return "resend" }

func (m *m4MockEmailSender) Send(_ context.Context, msg email.Message) (*email.SendResult, error) {
	m.mu.Lock()
	m.sent = append(m.sent, msg)
	m.mu.Unlock()
	return &email.SendResult{ProviderMessageID: "msg-test-1"}, nil
}

type virtualAuthenticator struct {
	credID []byte
	priv   *ecdsa.PrivateKey
	aaguid [16]byte
}

func newVirtualAuthenticator(t *testing.T) *virtualAuthenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p256 key: %v", err)
	}
	credID := make([]byte, 32)
	_, _ = rand.Read(credID)
	return &virtualAuthenticator{
		credID: credID,
		priv:   priv,
	}
}

func (va *virtualAuthenticator) cosePublicKey(t *testing.T) []byte {
	t.Helper()
	pubBytes, err := va.priv.PublicKey.Bytes()
	if err != nil || len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		t.Fatalf("encode p256 public key: len=%d err=%v", len(pubBytes), err)
	}
	xBytes := pubBytes[1:33]
	yBytes := pubBytes[33:65]
	coseKey := map[int]any{
		1:  2,      // kty: EC2
		3:  -7,     // alg: ES256
		-1: 1,      // crv: P-256
		-2: xBytes, // x
		-3: yBytes, // y
	}
	b, err := cbor.Marshal(coseKey)
	if err != nil {
		t.Fatalf("marshal cose key: %v", err)
	}
	return b
}

func (va *virtualAuthenticator) makeAttestationBody(t *testing.T, rpID, origin, challengeB64 string, signCount uint32, uv bool) []byte {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    origin,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(0x01 | 0x40) // UP | AT
	if uv {
		flags |= 0x04 // UV
	}
	cosePub := va.cosePublicKey(t)

	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, signCount)
	authData.Write(va.aaguid[:])
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(va.credID)))
	authData.Write(va.credID)
	authData.Write(cosePub)

	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData.Bytes(),
	})
	if err != nil {
		t.Fatalf("marshal attObj: %v", err)
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(va.credID)
	body, _ := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		},
	})
	return body
}

func (va *virtualAuthenticator) makeAssertionBody(t *testing.T, rpID, origin, challengeB64, userID string, signCount uint32, uv bool) []byte {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    origin,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(0x01) // UP
	if uv {
		flags |= 0x04 // UV
	}
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, signCount)

	cdHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authData.Bytes()...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, va.priv, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(va.credID)
	body, _ := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData.Bytes()),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString([]byte(userID)),
		},
	})
	return body
}

// --- Test Harness ---

type m4Fixture struct {
	store      *Store
	mut        *LocalMutator
	mw         *Middleware
	waSvc      *WebAuthnService
	acctSvc    *AccountService
	metrics    *Metrics
	reg        *prometheus.Registry
	mailer     *m4MockEmailSender
	now        time.Time
	realm      *pb.HaloRealm
	domainCfg  *pb.HaloConfig
	user       *pb.HaloUserRecord
	signingKey []byte
	auditsMu   sync.Mutex
	audits     []AuditEvent
}

func newM4Fixture(t *testing.T, host string) *m4Fixture {
	t.Helper()
	now := time.Unix(1700000000, 0).UTC()
	signingKey := []byte("0123456789abcdef0123456789abcdef")

	pwHash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-battery-99"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}

	signingJWK, err := GenerateSigningKey("ES256")
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}

	realm := &pb.HaloRealm{
		Id:               "realm-main",
		DisplayName:      "Example Auth",
		RpId:             host,
		RpName:           "Example Auth",
		CookieSigningKey: signingKey,
		SessionTtlDays:   7,
		JwtAlgorithm:     "ES256",
		JwtTtlSeconds:    300,
		SigningKeys:      []*pb.HaloSigningKey{signingJWK},
		EmailProviderId:  "email-main",
		AuthPolicy: &pb.HaloAuthPolicy{
			RegistrationMode:       "open",
			EmailMode:              "required_verified",
			AllowedLoginMethods:    []string{"password", "passkey", "magic_link", "totp"},
			MfaPolicy:              "optional",
			CheckBreachedPasswords: true,
			FieldPolicies: []*pb.HaloProfileFieldPolicy{
				{FieldName: "display_name", Requirement: "optional", UserEditable: true, IncludeInJwt: true},
				{FieldName: "given_name", Requirement: "optional", UserEditable: true},
				{FieldName: "family_name", Requirement: "optional", UserEditable: false},
				{FieldName: "phone_number", Requirement: "hidden", UserEditable: true},
			},
			CustomFields: []*pb.HaloCustomFieldDef{
				{Key: "team", Label: "Team", FieldType: "select", Options: []string{"infra", "web"}, Requirement: "optional", UserEditable: true},
				{Key: "website", Label: "Website", FieldType: "url", Requirement: "optional", UserEditable: true},
			},
		},
	}

	domainCfg := &pb.HaloConfig{
		Enabled:          true,
		RealmId:          realm.Id,
		Mode:             "gate",
		ExposeRootRoutes: true,
		AllowOnionHttp:   true,
		ProtectedRules: []*pb.HaloPathRule{
			{PathPrefix: "/admin", RequireMfa: true},
		},
	}

	user := &pb.HaloUserRecord{
		Id:            "usr_01TESTUSER0001",
		RealmId:       realm.Id,
		Username:      "alice",
		Email:         "alice@example.com",
		EmailVerified: true,
		DisplayName:   "Alice",
		FamilyName:    "Immutable",
		PasswordHash:  pwHash,
		SessionEpoch:  1,
		Roles:         []string{"member"},
		CreatedAtUnix: now.Unix(),
	}

	store := NewStore()
	store.Sync(host, domainCfg)
	store.SyncRealm(realm)
	store.SyncUser(user)
	store.SyncEmailProvider(&pb.HaloEmailProvider{
		Id:           "email-main",
		ProviderType: "resend",
		FromAddress:  "noreply@example.com",
		ApiKey:       "re_test_key",
	})

	f := &m4Fixture{
		store:      store,
		now:        now,
		realm:      realm,
		domainCfg:  domainCfg,
		user:       user,
		signingKey: signingKey,
		mailer:     &m4MockEmailSender{},
	}

	f.reg = prometheus.NewRegistry()
	f.metrics = NewMetrics(f.reg)
	f.mut = NewLocalMutator(store, m4TestProposer{}, nil)
	renderer := NewRenderer()
	f.waSvc = NewWebAuthnService(renderer, f.metrics)
	f.acctSvc = NewAccountService(renderer, f.metrics)
	f.acctSvc.SetEmailSenderFactory(func(_ email.ProviderConfig) (email.Sender, error) {
		return f.mailer, nil
	})

	f.mw = NewMiddleware(store, WithTimeFunc(func() time.Time { return f.now }), WithMutator(f.mut))
	f.mw.SetTemplateRenderer(renderer)
	f.mw.SetWebAuthnHandler(f.waSvc.HandleWebAuthn)
	f.mw.SetTOTPHandler(f.waSvc.HandleMFA)
	f.mw.SetAccountHandler(f.acctSvc.HandleAccount)
	f.mw.SetAuditRecorder(NewSanitizingAuditRecorder(func(ev AuditEvent) {
		f.auditsMu.Lock()
		f.audits = append(f.audits, ev)
		f.auditsMu.Unlock()
	}))

	return f
}

func (f *m4Fixture) sessionCookieFor(user *pb.HaloUserRecord, host string, amr []string, issuedAt time.Time) *http.Cookie {
	val := SignCookieV2(SessionClaimsV2{
		RealmID:      f.realm.Id,
		Host:         host,
		UserID:       user.Id,
		SessionEpoch: user.SessionEpoch,
		AMR:          amr,
		IssuedAt:     issuedAt,
	}, user.PasswordHash, f.signingKey)
	return &http.Cookie{Name: defaultCookieName, Value: val}
}

func (f *m4Fixture) hasAuditEvent(event, outcome string) bool {
	f.auditsMu.Lock()
	defer f.auditsMu.Unlock()
	for _, ev := range f.audits {
		if ev.Event == event && (outcome == "" || ev.Outcome == outcome) {
			return true
		}
	}
	return false
}

// --- Tests ---

func TestWebAuthn_RegisterUVLoginCloneDetectionAndOnion(t *testing.T) {
	host := "auth.example.com"
	f := newM4Fixture(t, host)
	handler := f.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Got-JWT", r.Header.Get(defaultJWTHeader))
		w.WriteHeader(http.StatusOK)
	}))

	va := newVirtualAuthenticator(t)
	sessCookie := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now)
	csrfVal := "test-csrf-token-1234"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal}

	// 1. Begin Passkey Registration (authenticated + CSRF + re-auth current_password).
	reqRegBegin := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin, strings.NewReader(`{"name":"Laptop Key","current_password":"correct-horse-battery-99"}`))
	reqRegBegin.AddCookie(sessCookie)
	reqRegBegin.AddCookie(csrfCookie)
	reqRegBegin.Header.Set(csrfHeaderName, csrfVal)
	recRegBegin := httptest.NewRecorder()
	handler.ServeHTTP(recRegBegin, reqRegBegin)
	if recRegBegin.Code != http.StatusOK {
		t.Fatalf("register/begin status=%d body=%s", recRegBegin.Code, recRegBegin.Body.String())
	}
	var regOpts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(recRegBegin.Body.Bytes(), &regOpts); err != nil || regOpts.PublicKey.Challenge == "" {
		t.Fatalf("parse register/begin options: err=%v body=%s", err, recRegBegin.Body.String())
	}
	var waCookie *http.Cookie
	for _, c := range recRegBegin.Result().Cookies() {
		if c.Name == waCookieName {
			waCookie = c
		}
	}
	if waCookie == nil {
		t.Fatal("expected signed WebAuthn challenge cookie from register/begin")
	}

	// 2. Finish Passkey Registration with real P-256 attestation + re-auth header.
	attBody := va.makeAttestationBody(t, host, "https://"+host, regOpts.PublicKey.Challenge, 1, true)
	reqRegFin := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterFinish, bytes.NewReader(attBody))
	reqRegFin.AddCookie(sessCookie)
	reqRegFin.AddCookie(csrfCookie)
	reqRegFin.AddCookie(waCookie)
	reqRegFin.Header.Set(csrfHeaderName, csrfVal)
	reqRegFin.Header.Set(headerCurrentPassword, "correct-horse-battery-99")
	recRegFin := httptest.NewRecorder()
	handler.ServeHTTP(recRegFin, reqRegFin)
	if recRegFin.Code != http.StatusOK {
		t.Fatalf("register/finish status=%d body=%s", recRegFin.Code, recRegFin.Body.String())
	}
	uAfterReg, _ := f.store.GetUserByID(f.realm.Id, f.user.Id)
	if len(uAfterReg.Passkeys) != 1 || uAfterReg.Passkeys[0].Name != "Laptop Key" {
		t.Fatalf("passkey not persisted: %+v", uAfterReg.Passkeys)
	}
	if !f.hasAuditEvent(AuditEventPasskeyRegister, "success") {
		t.Fatal("missing passkey_register audit event")
	}

	// 3. Discoverable Passwordless UV Login (empty username, UV=true, signCount=2).
	doPasskeyLogin := func(signCount uint32, uv, rememberMe bool) *httptest.ResponseRecorder {
		beginPayload := fmt.Sprintf(`{"next":"/admin/panel","remember_me":%v}`, rememberMe)
		reqB := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnLoginBegin, strings.NewReader(beginPayload))
		recB := httptest.NewRecorder()
		handler.ServeHTTP(recB, reqB)
		if recB.Code != http.StatusOK {
			t.Fatalf("login/begin status=%d body=%s", recB.Code, recB.Body.String())
		}
		var logOpts struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		_ = json.Unmarshal(recB.Body.Bytes(), &logOpts)
		var cWA *http.Cookie
		for _, c := range recB.Result().Cookies() {
			if c.Name == waCookieName {
				cWA = c
			}
		}
		assBody := va.makeAssertionBody(t, host, "https://"+host, logOpts.PublicKey.Challenge, f.user.Id, signCount, uv)
		reqF := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnLoginFinish, bytes.NewReader(assBody))
		reqF.AddCookie(cWA)
		recF := httptest.NewRecorder()
		handler.ServeHTTP(recF, reqF)
		return recF
	}

	recLogin := doPasskeyLogin(2, true, false)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("discoverable UV login status=%d body=%s", recLogin.Code, recLogin.Body.String())
	}
	if !strings.Contains(recLogin.Body.String(), `"hwk"`) || !strings.Contains(recLogin.Body.String(), `"uv"`) {
		t.Fatalf("expected amr [hwk,uv], got %s", recLogin.Body.String())
	}
	var passkeySession *http.Cookie
	for _, c := range recLogin.Result().Cookies() {
		if c.Name == defaultCookieName {
			passkeySession = c
		}
	}
	if passkeySession == nil {
		t.Fatal("expected v2 session cookie from passkey login")
	}
	if passkeySession.MaxAge != 0 {
		t.Fatalf("expected session cookie (MaxAge=0) when remember_me=false, got %d", passkeySession.MaxAge)
	}

	// UV passkey satisfies MFA in 1 step -> /admin (RequireMfa: true) succeeds immediately!
	reqAdmin := httptest.NewRequest(http.MethodGet, "https://"+host+"/admin/panel", nil)
	reqAdmin.AddCookie(passkeySession)
	recAdmin := httptest.NewRecorder()
	handler.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK || recAdmin.Header().Get("X-Got-JWT") == "" {
		t.Fatalf("UV passkey session should satisfy RequireMfa route: code=%d jwt=%q", recAdmin.Code, recAdmin.Header().Get("X-Got-JWT"))
	}

	// 4. Sign-count monotonic advance (signCount=3) with remember_me=true succeeds and sets persistent TTL;
	// rollback (signCount=2) triggers clone alert 403!
	rec3 := doPasskeyLogin(3, true, true)
	if rec3.Code != http.StatusOK {
		t.Fatalf("monotonic sign_count=3 failed: %d %s", rec3.Code, rec3.Body.String())
	}
	var passkeyPersist *http.Cookie
	for _, c := range rec3.Result().Cookies() {
		if c.Name == defaultCookieName {
			passkeyPersist = c
		}
	}
	wantPersist := sessionCookieMaxAge(f.domainCfg, f.realm, true)
	if passkeyPersist == nil || passkeyPersist.MaxAge != wantPersist {
		t.Fatalf("expected persistent passkey cookie MaxAge=%d, got %+v", wantPersist, passkeyPersist)
	}
	recClone := doPasskeyLogin(2, true, false)
	if recClone.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on sign_count rollback clone, got %d %s", recClone.Code, recClone.Body.String())
	}
	if !f.hasAuditEvent(AuditEventPasskeyClone, "blocked") {
		t.Fatal("expected passkey_clone_alert audit event")
	}
	if v := testutil.ToFloat64(f.metrics.AuthTotal.WithLabelValues(f.realm.Id, "passkey", "clone_warning")); v < 1 {
		t.Fatalf("expected clone_warning metric >= 1, got %v", v)
	}

	// 5. .onion HTTP WebAuthn origin support (http://example.onion with X-Flaron-Tor: onion).
	onionHost := "exampletestonion123456.onion"
	f.store.Sync(onionHost, f.domainCfg)
	onionRealm := proto.Clone(f.realm).(*pb.HaloRealm)
	onionRealm.RpId = onionHost
	f.store.SyncRealm(onionRealm)
	reqOnionBegin := httptest.NewRequest(http.MethodPost, "http://"+onionHost+EndpointWebAuthnLoginBegin, strings.NewReader(`{}`))
	reqOnionBegin.Header.Set("X-Flaron-Tor", "onion")
	reqOnionBegin.Header.Set("Origin", "http://"+onionHost)
	recOnionBegin := httptest.NewRecorder()
	handler.ServeHTTP(recOnionBegin, reqOnionBegin)
	if recOnionBegin.Code != http.StatusOK {
		t.Fatalf(".onion login/begin status=%d body=%s", recOnionBegin.Code, recOnionBegin.Body.String())
	}
	var onionCookie *http.Cookie
	for _, c := range recOnionBegin.Result().Cookies() {
		if c.Name == onionWACookie {
			onionCookie = c
		}
	}
	if onionCookie == nil || onionCookie.Secure {
		t.Fatalf("expected non-Secure %s cookie on .onion HTTP, got %+v", onionWACookie, onionCookie)
	}
}

func TestTOTP_EnrollReplayGuardRecoveryAndMFAStepUp(t *testing.T) {
	host := "mfa.example.com"
	f := newM4Fixture(t, host)
	handler := f.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	sessCookie := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now)
	csrfVal := "csrf-mfa-test-1234"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal}

	// 1. Start TOTP enrollment via /.edge/account (HTML response with QR SVG + CSP nonce + re-auth).
	formStart := url.Values{"csrf_token": {csrfVal}, "action": {"start_totp"}, "current_password": {"correct-horse-battery-99"}}
	reqStart := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointAccount, strings.NewReader(formStart.Encode()))
	reqStart.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStart.Header.Set("Accept", "text/html")
	reqStart.AddCookie(sessCookie)
	reqStart.AddCookie(csrfCookie)
	recStart := httptest.NewRecorder()
	handler.ServeHTTP(recStart, reqStart)
	if recStart.Code != http.StatusOK {
		t.Fatalf("start_totp status=%d body=%s", recStart.Code, recStart.Body.String())
	}
	if !strings.Contains(recStart.Body.String(), "<svg") || !strings.Contains(recStart.Header().Get("Content-Security-Policy"), "script-src 'nonce-") {
		t.Fatalf("start_totp missing QR SVG or CSP nonce: csp=%q", recStart.Header().Get("Content-Security-Policy"))
	}
	var pendingTOTPCookie *http.Cookie
	for _, c := range recStart.Result().Cookies() {
		if c.Name == acctTOTPCookieName {
			pendingTOTPCookie = c
		}
	}
	if pendingTOTPCookie == nil {
		t.Fatal("expected pending TOTP enrollment cookie")
	}

	// Decode bound pending TOTP state from signed cookie to compute valid 6-digit TOTP code.
	rawPendingTOTP, err := ValidatePendingCookie("totp_enroll", pendingTOTPCookie.Value, f.signingKey, f.now)
	if err != nil {
		t.Fatalf("decode pending totp secret: %v", err)
	}
	var totpState acctPendingTOTPState
	if err := json.Unmarshal(rawPendingTOTP, &totpState); err != nil || len(totpState.Secret) == 0 {
		t.Fatalf("unmarshal pending totp state: err=%v state=%+v", err, totpState)
	}
	secret := totpState.Secret
	code1 := ComputeTOTP(secret, f.now)

	// 2. Confirm TOTP -> enables TOTP and returns 8 single-use recovery codes ONCE.
	formConf := url.Values{"csrf_token": {csrfVal}, "action": {"confirm_totp"}, "code": {code1}, "current_password": {"correct-horse-battery-99"}}
	reqConf := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointAccount, strings.NewReader(formConf.Encode()))
	reqConf.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqConf.Header.Set("Accept", "application/json")
	reqConf.AddCookie(sessCookie)
	reqConf.AddCookie(csrfCookie)
	reqConf.AddCookie(pendingTOTPCookie)
	recConf := httptest.NewRecorder()
	handler.ServeHTTP(recConf, reqConf)
	if recConf.Code != http.StatusOK {
		t.Fatalf("confirm_totp status=%d body=%s", recConf.Code, recConf.Body.String())
	}
	var confOut struct {
		TOTPEnabled   bool     `json:"totp_enabled"`
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(recConf.Body.Bytes(), &confOut); err != nil || !confOut.TOTPEnabled || len(confOut.RecoveryCodes) != 8 {
		t.Fatalf("unexpected confirm_totp response: %+v", confOut)
	}

	// 3. MFA Step-Up page GET /.edge/mfa renders cleanly with CSP nonce and zero inline onclick=.
	pendingRec := httptest.NewRecorder()
	_ = WriteMFAPendingCookie(pendingRec, httptest.NewRequest(http.MethodGet, "https://"+host, nil), f.domainCfg, f.realm, MFAPendingState{
		RealmID:    f.realm.Id,
		UserID:     f.user.Id,
		Host:       host,
		PrimaryAMR: "pwd",
		NextURL:    "/admin/home",
		RememberMe: true,
	}, f.now)
	mfaCookie := pendingRec.Result().Cookies()[0]

	reqMFAGet := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointMFA, nil)
	reqMFAGet.Header.Set("Accept", "text/html")
	reqMFAGet.AddCookie(mfaCookie)
	recMFAGet := httptest.NewRecorder()
	handler.ServeHTTP(recMFAGet, reqMFAGet)
	if recMFAGet.Code != http.StatusOK {
		t.Fatalf("GET /.edge/mfa status=%d", recMFAGet.Code)
	}
	if !strings.Contains(recMFAGet.Header().Get("Content-Security-Policy"), "script-src 'nonce-") {
		t.Fatalf("GET /.edge/mfa missing CSP nonce: %q", recMFAGet.Header().Get("Content-Security-Policy"))
	}
	if strings.Contains(strings.ToLower(recMFAGet.Body.String()), "onclick=") {
		t.Fatal("GET /.edge/mfa must not contain inline onclick=")
	}
	var mfaCSRFCookie *http.Cookie
	for _, c := range recMFAGet.Result().Cookies() {
		if c.Name == csrfCookieName {
			mfaCSRFCookie = c
		}
	}

	// 4. Advance clock by 30s (next step) -> POST /.edge/mfa with TOTP code succeeds!
	f.now = f.now.Add(30 * time.Second)
	code2 := ComputeTOTP(secret, f.now)
	postMFA := func(code string) *httptest.ResponseRecorder {
		fv := url.Values{"csrf_token": {mfaCSRFCookie.Value}, "code": {code}}
		req := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointMFA, strings.NewReader(fv.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(mfaCookie)
		req.AddCookie(mfaCSRFCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	recMFAOK := postMFA(code2)
	if recMFAOK.Code != http.StatusOK || !strings.Contains(recMFAOK.Body.String(), `"totp"`) {
		t.Fatalf("POST /.edge/mfa TOTP failed: %d %s", recMFAOK.Code, recMFAOK.Body.String())
	}
	var mfaSess *http.Cookie
	for _, c := range recMFAOK.Result().Cookies() {
		if c.Name == defaultCookieName {
			mfaSess = c
		}
	}
	if wantMFA := sessionCookieMaxAge(f.domainCfg, f.realm, true); mfaSess == nil || mfaSess.MaxAge != wantMFA {
		t.Fatalf("MFA step-up did not preserve RememberMe=true: got %+v, want MaxAge=%d", mfaSess, wantMFA)
	}

	// 5. Replaying the exact same TOTP code MUST fail (401)!
	recReplay := postMFA(code2)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code must be rejected with 401, got %d %s", recReplay.Code, recReplay.Body.String())
	}

	// 6. Recovery code succeeds ONCE, then fails on replay!
	recRecOK := postMFA(confOut.RecoveryCodes[0])
	if recRecOK.Code != http.StatusOK || !strings.Contains(recRecOK.Body.String(), `"recovery"`) {
		t.Fatalf("recovery code MFA failed: %d %s", recRecOK.Code, recRecOK.Body.String())
	}
	recRecReplay := postMFA(confOut.RecoveryCodes[0])
	if recRecReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed recovery code must be rejected with 401, got %d", recRecReplay.Code)
	}
}

func TestAccount_ProfileEmailPasswordlessLockoutAndRevoke(t *testing.T) {
	host := "acct.example.com"
	f := newM4Fixture(t, host)
	handler := f.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	csrfVal := "csrf-acct-9999"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal}
	postAcct := func(sess *http.Cookie, vals url.Values) *httptest.ResponseRecorder {
		vals.Set("csrf_token", csrfVal)
		req := httptest.NewRequest(http.MethodPost, "https://"+host+"/account", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		req.AddCookie(sess)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	sess := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now)

	// 1. GET /account (root alias) returns HTML with CSP nonce.
	reqGet := httptest.NewRequest(http.MethodGet, "https://"+host+"/account", nil)
	reqGet.Header.Set("Accept", "text/html")
	reqGet.AddCookie(sess)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK || !strings.Contains(recGet.Header().Get("Content-Security-Policy"), "script-src 'nonce-") {
		t.Fatalf("GET /account failed: code=%d csp=%q", recGet.Code, recGet.Header().Get("Content-Security-Policy"))
	}

	// 2. Profile update respects editable/hidden/select policies.
	recBadOpt := postAcct(sess, url.Values{"action": {"update_profile"}, "field_team": {"invalid-team"}})
	if recBadOpt.Code != http.StatusBadRequest {
		t.Fatalf("invalid select option status=%d, want 400", recBadOpt.Code)
	}
	recProf := postAcct(sess, url.Values{
		"action":             {"update_profile"},
		"field_display_name": {"Alice Updated"},
		"field_given_name":   {"Alice"},
		"field_family_name":  {"ShouldBeIgnored"}, // UserEditable: false
		"field_phone_number": {"+15550001111"},    // hidden
		"field_team":         {"infra"},
		"field_website":      {"https://example.com"},
	})
	if recProf.Code != http.StatusOK {
		t.Fatalf("update_profile failed: %d %s", recProf.Code, recProf.Body.String())
	}
	u1, _ := f.store.GetUserByID(f.realm.Id, f.user.Id)
	if u1.DisplayName != "Alice Updated" || u1.FamilyName != "Immutable" || u1.PhoneNumber != "" || u1.CustomFields["team"] != "infra" {
		t.Fatalf("profile policy not respected: %+v", u1)
	}

	// 3. Email change requires re-auth when session is stale (>10m), succeeds with current_password,
	//    and dispatches BOTH email_change_verify (new) and security_alert (old)!
	staleSess := f.sessionCookieFor(u1, host, []string{"pwd"}, f.now.Add(-45*time.Minute))
	recEmailDenied := postAcct(staleSess, url.Values{"action": {"change_email"}, "new_email": {"alice2@example.com"}})
	if recEmailDenied.Code != http.StatusForbidden {
		t.Fatalf("stale session change_email status=%d, want 403", recEmailDenied.Code)
	}
	recEmailOK := postAcct(staleSess, url.Values{
		"action":           {"change_email"},
		"current_password": {"correct-horse-battery-99"},
		"new_email":        {"alice2@example.com"},
	})
	if recEmailOK.Code != http.StatusOK {
		t.Fatalf("change_email failed: %d %s", recEmailOK.Code, recEmailOK.Body.String())
	}
	u2, _ := f.store.GetUserByID(f.realm.Id, f.user.Id)
	if u2.PendingEmail != "alice2@example.com" {
		t.Fatalf("expected PendingEmail=alice2@example.com, got %q", u2.PendingEmail)
	}
	f.mailer.mu.Lock()
	sentCount := len(f.mailer.sent)
	f.mailer.mu.Unlock()
	if sentCount != 2 {
		t.Fatalf("expected 2 emails (email_change_verify + security_alert), got %d", sentCount)
	}

	// 4. Password change rejects breached password and short password; succeeds with strong password.
	recShort := postAcct(sess, url.Values{"action": {"change_password"}, "current_password": {"correct-horse-battery-99"}, "new_password": {"short"}})
	if recShort.Code != http.StatusBadRequest {
		t.Fatalf("short password status=%d, want 400", recShort.Code)
	}
	recBreached := postAcct(sess, url.Values{"action": {"change_password"}, "current_password": {"correct-horse-battery-99"}, "new_password": {"password1234"}})
	if recBreached.Code != http.StatusBadRequest {
		t.Fatalf("breached password status=%d, want 400", recBreached.Code)
	}
	recPW := postAcct(sess, url.Values{"action": {"change_password"}, "current_password": {"correct-horse-battery-99"}, "new_password": {"UltraStrongUniquePass#2026!"}})
	if recPW.Code != http.StatusOK {
		t.Fatalf("change_password failed: %d %s", recPW.Code, recPW.Body.String())
	}
	u3, _ := f.store.GetUserByID(f.realm.Id, f.user.Id)
	if u3.SessionEpoch <= u2.SessionEpoch {
		t.Fatalf("change_password must bump session_epoch: old=%d new=%d", u2.SessionEpoch, u3.SessionEpoch)
	}
	sess = f.sessionCookieFor(u3, host, []string{"pwd"}, f.now)

	// 5. Disable password (go passwordless): blocked when no passkey & magic_link disabled for user; allowed with passkey!
	u3Mod := proto.Clone(u3).(*pb.HaloUserRecord)
	u3Mod.EnabledLoginMethods = []string{"password", "passkey"}
	f.store.SyncUser(u3Mod)

	recDisFail := postAcct(sess, url.Values{"action": {"disable_password"}, "current_password": {"UltraStrongUniquePass#2026!"}})
	if recDisFail.Code != http.StatusBadRequest {
		t.Fatalf("disable_password without passkey/magic should fail 400, got %d", recDisFail.Code)
	}

	u3WithPK := proto.Clone(u3Mod).(*pb.HaloUserRecord)
	u3WithPK.Passkeys = []*pb.HaloPasskeyCredential{{Id: "pk-1", Name: "Primary Key", RawId: []byte("pk1"), PublicKey: []byte("pub1")}}
	f.store.SyncUser(u3WithPK)

	recDisOK := postAcct(sess, url.Values{"action": {"disable_password"}, "current_password": {"UltraStrongUniquePass#2026!"}})
	if recDisOK.Code != http.StatusOK {
		t.Fatalf("disable_password with passkey failed: %d %s", recDisOK.Code, recDisOK.Body.String())
	}
	u4, _ := f.store.GetUserByID(f.realm.Id, f.user.Id)
	if !u4.PasswordDisabled {
		t.Fatal("expected PasswordDisabled=true")
	}
	sess = f.sessionCookieFor(u4, host, []string{"hwk", "uv"}, f.now)

	// 6. Rename passkey succeeds; deleting the ONLY passkey when password is disabled is blocked!
	recRen := postAcct(sess, url.Values{"action": {"rename_passkey"}, "passkey_id": {"pk-1"}, "name": {"Hardware Key"}})
	if recRen.Code != http.StatusOK {
		t.Fatalf("rename_passkey failed: %d %s", recRen.Code, recRen.Body.String())
	}
	recDelBlocked := postAcct(sess, url.Values{"action": {"delete_passkey"}, "passkey_id": {"pk-1"}})
	if recDelBlocked.Code != http.StatusBadRequest {
		t.Fatalf("deleting last passkey while passwordless must be blocked (400), got %d", recDelBlocked.Code)
	}

	// 7. Sign out everywhere bumps session_epoch and invalidates previous session cookie.
	recRev := postAcct(sess, url.Values{"action": {"revoke_sessions"}})
	if recRev.Code != http.StatusOK {
		t.Fatalf("revoke_sessions failed: %d %s", recRev.Code, recRev.Body.String())
	}
	reqAfterRev := httptest.NewRequest(http.MethodGet, "https://"+host+"/account", nil)
	reqAfterRev.AddCookie(sess)
	recAfterRev := httptest.NewRecorder()
	handler.ServeHTTP(recAfterRev, reqAfterRev)
	if recAfterRev.Code != http.StatusUnauthorized {
		t.Fatalf("old session cookie should be rejected after revoke_sessions, got %d", recAfterRev.Code)
	}

	// 8. Double-registering metrics on same registry never panics and counters work cleanly.
	mDup := NewMetrics(f.reg)
	mDup.PrivacyPassTotal.WithLabelValues("origin", "verified").Inc()
	mDup.FormGateTotal.WithLabelValues("managed", "pass").Inc()
	if testutil.ToFloat64(f.metrics.PrivacyPassTotal.WithLabelValues("origin", "verified")) != 1 {
		t.Fatal("PrivacyPassTotal counter mismatch")
	}
	if testutil.ToFloat64(f.metrics.FormGateTotal.WithLabelValues("managed", "pass")) != 1 {
		t.Fatal("FormGateTotal counter mismatch")
	}
}

func TestSecurity_P0_ReAuthTOTPOverwriteAndMFARefreshBlocked(t *testing.T) {
	host := "sec1.example.com"
	f := newM4Fixture(t, host)
	handler := f.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	csrfVal := "csrf-sec-1"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal}
	freshSess := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now)
	staleSess := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now.Add(-45*time.Minute))

	// 1. On a STALE (>10m) session without a reauth cookie, sensitive actions MUST fail with 403.
	for _, action := range []string{"start_totp", "delete_passkey", "update_login_methods", "change_email"} {
		vals := url.Values{"csrf_token": {csrfVal}, "action": {action}, "new_email": {"new@example.com"}, "passkey_id": {"pk-1"}, "methods": {"password"}}
		req := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointAccount, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		req.AddCookie(staleSess)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("stale action %s without reauth status=%d, want 403", action, rec.Code)
		}
	}

	// 2. WebAuthn register/begin on stale session without current_password or reauth cookie MUST fail with 403.
	reqWA := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin, strings.NewReader(`{"name":"Rogue Key"}`))
	reqWA.AddCookie(staleSess)
	reqWA.AddCookie(csrfCookie)
	reqWA.Header.Set(csrfHeaderName, csrfVal)
	recWA := httptest.NewRecorder()
	handler.ServeHTTP(recWA, reqWA)
	if recWA.Code != http.StatusForbidden {
		t.Fatalf("stale register/begin without reauth status=%d, want 403", recWA.Code)
	}

	// 2b. Fresh (<=10m) session unlocks register/begin without re-entering password (200).
	reqWAFresh := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin, strings.NewReader(`{"name":"Fresh Key"}`))
	reqWAFresh.AddCookie(freshSess)
	reqWAFresh.AddCookie(csrfCookie)
	reqWAFresh.Header.Set(csrfHeaderName, csrfVal)
	recWAFresh := httptest.NewRecorder()
	handler.ServeHTTP(recWAFresh, reqWAFresh)
	if recWAFresh.Code != http.StatusOK {
		t.Fatalf("fresh register/begin status=%d, want 200: %s", recWAFresh.Code, recWAFresh.Body.String())
	}

	// 2c. ReAuth cookie minted via reauth_password unlocks stale session, and SessionEpoch bump invalidates it.
	reauthForm := url.Values{"csrf_token": {csrfVal}, "action": {"reauth_password"}, "current_password": {"correct-horse-battery-99"}}
	reqRA := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointAccount, strings.NewReader(reauthForm.Encode()))
	reqRA.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRA.Header.Set("Accept", "application/json")
	reqRA.AddCookie(staleSess)
	reqRA.AddCookie(csrfCookie)
	recRA := httptest.NewRecorder()
	handler.ServeHTTP(recRA, reqRA)
	if recRA.Code != http.StatusOK {
		t.Fatalf("reauth_password status=%d: %s", recRA.Code, recRA.Body.String())
	}
	var raCookie *http.Cookie
	for _, c := range recRA.Result().Cookies() {
		if c.Name == reauthCookieName {
			raCookie = c
		}
	}
	if raCookie == nil {
		t.Fatal("expected signed reauth cookie from reauth_password")
	}
	reqWRA := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin, strings.NewReader(`{"name":"Unlocked Key"}`))
	reqWRA.AddCookie(staleSess)
	reqWRA.AddCookie(raCookie)
	reqWRA.AddCookie(csrfCookie)
	reqWRA.Header.Set(csrfHeaderName, csrfVal)
	recWRA := httptest.NewRecorder()
	handler.ServeHTTP(recWRA, reqWRA)
	if recWRA.Code != http.StatusOK {
		t.Fatalf("stale register/begin with reauth cookie status=%d, want 200: %s", recWRA.Code, recWRA.Body.String())
	}
	if _, ok := ReadReAuthCookie(reqWRA, f.domainCfg, f.realm, host, f.user.Id, f.user.SessionEpoch+1, f.signingKey, f.now); ok {
		t.Fatal("reauth cookie must be rejected after SessionEpoch bump")
	}

	// 3. TOTP overwrite MUST be blocked (409) when TOTP is already enabled.
	secret, _ := GenerateTOTPSecret()
	uWithTOTP := proto.Clone(f.user).(*pb.HaloUserRecord)
	uWithTOTP.Totp = &pb.HaloTOTPConfig{Secret: secret, Enabled: true}
	f.store.SyncUser(uWithTOTP)

	valsOverwrite := url.Values{"csrf_token": {csrfVal}, "action": {"start_totp"}, "current_password": {"correct-horse-battery-99"}}
	reqOW := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointAccount, strings.NewReader(valsOverwrite.Encode()))
	reqOW.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOW.Header.Set("Accept", "application/json")
	reqOW.AddCookie(freshSess)
	reqOW.AddCookie(csrfCookie)
	recOW := httptest.NewRecorder()
	handler.ServeHTTP(recOW, reqOW)
	if recOW.Code != http.StatusConflict {
		t.Fatalf("start_totp when already enabled status=%d, want 409", recOW.Code)
	}

	// 4. POST /.edge/mfa MUST reject already-authenticated session without MFAPendingCookie (401).
	valsMFA := url.Values{"csrf_token": {csrfVal}, "code": {ComputeTOTP(secret, f.now)}}
	reqMFARefresh := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointMFA, strings.NewReader(valsMFA.Encode()))
	reqMFARefresh.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqMFARefresh.AddCookie(freshSess)
	reqMFARefresh.AddCookie(csrfCookie)
	recMFARefresh := httptest.NewRecorder()
	handler.ServeHTTP(recMFARefresh, reqMFARefresh)
	if recMFARefresh.Code != http.StatusUnauthorized {
		t.Fatalf("POST /.edge/mfa without MFAPendingCookie status=%d, want 401", recMFARefresh.Code)
	}

	// 5. >72-byte password returns clean 400 (never 500 bcrypt.ErrPasswordTooLong).
	longPW := strings.Repeat("A1b2C3d4!", 10) // 90 bytes
	valsLong := url.Values{"csrf_token": {csrfVal}, "action": {"change_password"}, "current_password": {"correct-horse-battery-99"}, "new_password": {longPW}}
	reqLong := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointAccount, strings.NewReader(valsLong.Encode()))
	reqLong.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLong.Header.Set("Accept", "application/json")
	reqLong.AddCookie(freshSess)
	reqLong.AddCookie(csrfCookie)
	recLong := httptest.NewRecorder()
	handler.ServeHTTP(recLong, reqLong)
	if recLong.Code != http.StatusBadRequest {
		t.Fatalf(">72B password status=%d, want 400", recLong.Code)
	}
}

func TestSecurity_P0_NonUVPasskeyMFABypassAndDoubleTapBlocked(t *testing.T) {
	host := "sec2.example.com"
	f := newM4Fixture(t, host)
	f.realm.AuthPolicy.MfaPolicy = "required"
	f.store.SyncRealm(f.realm)

	handler := f.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Register a passkey first.
	va := newVirtualAuthenticator(t)
	sess := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now)
	csrfVal := "csrf-sec-2"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal}

	reqRB := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin, strings.NewReader(`{"name":"Key","current_password":"correct-horse-battery-99"}`))
	reqRB.AddCookie(sess)
	reqRB.AddCookie(csrfCookie)
	reqRB.Header.Set(csrfHeaderName, csrfVal)
	recRB := httptest.NewRecorder()
	handler.ServeHTTP(recRB, reqRB)
	var regOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.Unmarshal(recRB.Body.Bytes(), &regOpts)
	var waCookie *http.Cookie
	for _, c := range recRB.Result().Cookies() {
		if c.Name == waCookieName {
			waCookie = c
		}
	}
	attBody := va.makeAttestationBody(t, host, "https://"+host, regOpts.PublicKey.Challenge, 0, false)
	reqRF := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterFinish, bytes.NewReader(attBody))
	reqRF.AddCookie(sess)
	reqRF.AddCookie(csrfCookie)
	reqRF.AddCookie(waCookie)
	reqRF.Header.Set(csrfHeaderName, csrfVal)
	reqRF.Header.Set(headerCurrentPassword, "correct-horse-battery-99")
	recRF := httptest.NewRecorder()
	handler.ServeHTTP(recRF, reqRF)
	if recRF.Code != http.StatusOK {
		t.Fatalf("register finish failed: %d %s", recRF.Code, recRF.Body.String())
	}

	attemptUV0Login := func() *httptest.ResponseRecorder {
		reqB := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnLoginBegin, strings.NewReader(`{}`))
		recB := httptest.NewRecorder()
		handler.ServeHTTP(recB, reqB)
		var opts struct {
			PublicKey struct{ Challenge string } `json:"publicKey"`
		}
		_ = json.Unmarshal(recB.Body.Bytes(), &opts)
		var cWA *http.Cookie
		for _, c := range recB.Result().Cookies() {
			if c.Name == waCookieName {
				cWA = c
			}
		}
		assBody := va.makeAssertionBody(t, host, "https://"+host, opts.PublicKey.Challenge, f.user.Id, 0, false)
		reqF := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnLoginFinish, bytes.NewReader(assBody))
		reqF.AddCookie(cWA)
		recF := httptest.NewRecorder()
		handler.ServeHTTP(recF, reqF)
		return recF
	}

	// 1. With mfa_policy=required and NO TOTP enrolled, UV=0 passkey MUST fail closed (403)!
	recFailClosed := attemptUV0Login()
	if recFailClosed.Code != http.StatusForbidden {
		t.Fatalf("UV=0 passkey with mfa_policy=required and no TOTP status=%d, want 403", recFailClosed.Code)
	}

	// 2. With TOTP enrolled, UV=0 passkey triggers MFAPendingCookie (PrimaryAMR="hwk");
	//    attempting passkey double-tap via /.edge/webauthn/login/begin MUST be rejected (400)!
	uNow, _ := f.store.GetUserByID(f.realm.Id, f.user.Id)
	uTOTP := proto.Clone(uNow).(*pb.HaloUserRecord)
	sec, _ := GenerateTOTPSecret()
	uTOTP.Totp = &pb.HaloTOTPConfig{Secret: sec, Enabled: true}
	f.store.SyncUser(uTOTP)

	recStepUp := attemptUV0Login()
	if recStepUp.Code != http.StatusOK || !strings.Contains(recStepUp.Body.String(), `"mfa_required":true`) {
		t.Fatalf("UV=0 passkey with TOTP should require MFA step-up, got %d %s", recStepUp.Code, recStepUp.Body.String())
	}
	var mfaCookie *http.Cookie
	for _, c := range recStepUp.Result().Cookies() {
		if c.Name == mfaCookieName {
			mfaCookie = c
		}
	}
	if mfaCookie == nil {
		t.Fatal("expected MFAPendingCookie")
	}

	reqDoubleTap := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnLoginBegin, strings.NewReader(`{}`))
	reqDoubleTap.AddCookie(mfaCookie)
	recDoubleTap := httptest.NewRecorder()
	handler.ServeHTTP(recDoubleTap, reqDoubleTap)
	if recDoubleTap.Code != http.StatusBadRequest {
		t.Fatalf("same-factor passkey double-tap must be rejected (400), got %d %s", recDoubleTap.Code, recDoubleTap.Body.String())
	}
}

func TestSecurity_P1_SyncedPasskeyChallengeReplayAndCrossUserIndex(t *testing.T) {
	host := "sec3.example.com"
	f := newM4Fixture(t, host)
	handler := f.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Register a synced passkey (sign_count = 0).
	va := newVirtualAuthenticator(t)
	sess := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now)
	csrfVal := "csrf-sec-3"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal}

	registerForUser := func(u *pb.HaloUserRecord, pw string) *httptest.ResponseRecorder {
		s := f.sessionCookieFor(u, host, []string{"pwd"}, f.now)
		reqB := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin, strings.NewReader(`{"name":"Synced Key","current_password":"`+pw+`"}`))
		reqB.AddCookie(s)
		reqB.AddCookie(csrfCookie)
		reqB.Header.Set(csrfHeaderName, csrfVal)
		recB := httptest.NewRecorder()
		handler.ServeHTTP(recB, reqB)
		var opts struct {
			PublicKey struct{ Challenge string } `json:"publicKey"`
		}
		_ = json.Unmarshal(recB.Body.Bytes(), &opts)
		var cWA *http.Cookie
		for _, c := range recB.Result().Cookies() {
			if c.Name == waCookieName {
				cWA = c
			}
		}
		att := va.makeAttestationBody(t, host, "https://"+host, opts.PublicKey.Challenge, 0, true)
		reqF := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterFinish, bytes.NewReader(att))
		reqF.AddCookie(s)
		reqF.AddCookie(csrfCookie)
		reqF.AddCookie(cWA)
		reqF.Header.Set(csrfHeaderName, csrfVal)
		reqF.Header.Set(headerCurrentPassword, pw)
		recF := httptest.NewRecorder()
		handler.ServeHTTP(recF, reqF)
		return recF
	}

	if rec := registerForUser(f.user, "correct-horse-battery-99"); rec.Code != http.StatusOK {
		t.Fatalf("register synced key failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. Login once with sign_count=0 -> succeeds; replaying EXACT (wa_cookie, assertion) MUST fail (400)!
	reqLB := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnLoginBegin, strings.NewReader(`{}`))
	recLB := httptest.NewRecorder()
	handler.ServeHTTP(recLB, reqLB)
	var logOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.Unmarshal(recLB.Body.Bytes(), &logOpts)
	var cWA *http.Cookie
	for _, c := range recLB.Result().Cookies() {
		if c.Name == waCookieName {
			cWA = c
		}
	}
	assBody := va.makeAssertionBody(t, host, "https://"+host, logOpts.PublicKey.Challenge, f.user.Id, 0, true)

	req1 := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnLoginFinish, bytes.NewReader(assBody))
	req1.AddCookie(cWA)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first synced passkey login failed: %d %s", rec1.Code, rec1.Body.String())
	}

	reqReplay := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnLoginFinish, bytes.NewReader(assBody))
	reqReplay.AddCookie(cWA)
	recReplay := httptest.NewRecorder()
	handler.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusBadRequest {
		t.Fatalf("replayed synced passkey challenge must be rejected (400), got %d %s", recReplay.Code, recReplay.Body.String())
	}

	// 2. Cross-user duplicate credID registration MUST be rejected (409 Conflict).
	pwHash2, _ := bcrypt.GenerateFromPassword([]byte("second-user-pass-99"), bcrypt.MinCost)
	bob := &pb.HaloUserRecord{
		Id:            "usr_01TESTUSER0002",
		RealmId:       f.realm.Id,
		Username:      "bob",
		Email:         "bob@example.com",
		EmailVerified: true,
		PasswordHash:  pwHash2,
		SessionEpoch:  1,
	}
	f.store.SyncUser(bob)
	if recDup := registerForUser(bob, "second-user-pass-99"); recDup.Code != http.StatusConflict {
		t.Fatalf("cross-user duplicate passkey registration status=%d, want 409", recDup.Code)
	}

	// 3. Account JSON Cache-Control: no-store & HTML Referrer-Policy: same-origin + Audit sanitization.
	reqJSON := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointAccount, nil)
	reqJSON.Header.Set("Accept", "application/json")
	reqJSON.AddCookie(sess)
	recJSON := httptest.NewRecorder()
	handler.ServeHTTP(recJSON, reqJSON)
	if recJSON.Header().Get("Cache-Control") != "no-store" || recJSON.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("account JSON missing no-store/nosniff headers: %v", recJSON.Header())
	}

	reqHTML := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointAccount, nil)
	reqHTML.Header.Set("Accept", "text/html")
	reqHTML.AddCookie(sess)
	recHTML := httptest.NewRecorder()
	handler.ServeHTTP(recHTML, reqHTML)
	if recHTML.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatalf("account HTML missing Referrer-Policy: same-origin, got %q", recHTML.Header().Get("Referrer-Policy"))
	}

	var captured AuditEvent
	recFn := NewSanitizingAuditRecorder(func(ev AuditEvent) { captured = ev })
	recFn(AuditEvent{
		Event:    "halo.login\r\nforged",
		Username: "alice\x1b[31m\u0085\u2028bad",
		Detail:   strings.Repeat("é", 300),
	})
	if strings.ContainsAny(captured.Username, "\r\n\x1b\u0085\u2028") || strings.ContainsAny(captured.Event, "\r\n") {
		t.Fatalf("audit sanitizer failed to strip control chars: %+v", captured)
	}
	if len([]rune(captured.Detail)) != maxAuditDetailLen {
		t.Fatalf("UTF-8 rune truncation len = %d, want %d", len([]rune(captured.Detail)), maxAuditDetailLen)
	}
}

func TestAccountTemplate_SecurityControlsAndUnicodeWebAuthnReAuth(t *testing.T) {
	const host = "app.example.com"
	f := newM4Fixture(t, host)
	unicodePW := "cobalt-café-lantern-99"
	pwHash, err := bcrypt.GenerateFromPassword([]byte(unicodePW), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	f.user.PasswordHash = pwHash
	f.store.SyncUser(f.user)
	handler := f.mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Use a stale (>10m) session so the pre-verified "Verify it's you" card and inline current_password prompts render.
	sess := f.sessionCookieFor(f.user, host, []string{"pwd"}, f.now.Add(-45*time.Minute))
	csrfVal := "csrf-acct-sec-1"
	csrfCookie := &http.Cookie{Name: csrfCookieName, Value: csrfVal, Path: "/", Secure: true, HttpOnly: true}

	// 1. Account HTML renders Verify card, Add passkey panel + CSP-nonced script + TOTP setup (before enrollment).
	getAcct := func() string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointAccount, nil)
		req.Header.Set("Accept", "text/html")
		req.AddCookie(sess)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", EndpointAccount, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	html1 := getAcct()
	for _, want := range []string{
		`Verify it's you`,
		`value="reauth_password"`,
		`id="passkey-register-btn"`,
		`navigator.credentials.create`,
		`X-Halo-CSRF`,
		`id="passkey_current_password"`,
		`value="start_totp"`,
		`id="totp_start_pw"`,
		`value="change_password"`,
	} {
		if !strings.Contains(html1, want) {
			t.Fatalf("account HTML (pre-enrollment) missing %q", want)
		}
	}
	if strings.Contains(html1, `value="disable_password"`) {
		t.Fatal("disable_password should stay hidden before any passkey is registered")
	}

	// 2. Wrong password at WebAuthn register/begin is rejected (403).
	badBegin := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin,
		strings.NewReader(`{"name":"Laptop","current_password":"wrong-password"}`))
	badBegin.Header.Set("Content-Type", "application/json")
	badBegin.Header.Set(csrfHeaderName, csrfVal)
	badBegin.AddCookie(sess)
	badBegin.AddCookie(csrfCookie)
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, badBegin)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("register/begin with wrong password = %d, want 403: %s", recBad.Code, recBad.Body.String())
	}

	// 3. Unicode current_password in JSON begin -> finish with NO X-Halo-Current-Password header succeeds via signed state.ReAuthVerified.
	beginBody, _ := json.Marshal(map[string]string{
		"name":             "Laptop Key",
		"current_password": unicodePW,
	})
	reqBegin := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterBegin, bytes.NewReader(beginBody))
	reqBegin.Header.Set("Content-Type", "application/json")
	reqBegin.Header.Set(csrfHeaderName, csrfVal)
	reqBegin.AddCookie(sess)
	reqBegin.AddCookie(csrfCookie)
	recBegin := httptest.NewRecorder()
	handler.ServeHTTP(recBegin, reqBegin)
	if recBegin.Code != http.StatusOK {
		t.Fatalf("register/begin (unicode password) = %d: %s", recBegin.Code, recBegin.Body.String())
	}
	var regOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	if err := json.Unmarshal(recBegin.Body.Bytes(), &regOpts); err != nil {
		t.Fatalf("unmarshal begin opts: %v", err)
	}
	var waCookie *http.Cookie
	for _, c := range recBegin.Result().Cookies() {
		if c.Name == waCookieName {
			waCookie = c
		}
	}
	if waCookie == nil {
		t.Fatal("register/begin did not set wa challenge cookie")
	}

	va := newVirtualAuthenticator(t)
	attBody := va.makeAttestationBody(t, host, "https://"+host, regOpts.PublicKey.Challenge, 0, true)
	reqFinish := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnRegisterFinish, bytes.NewReader(attBody))
	reqFinish.Header.Set("Content-Type", "application/json")
	reqFinish.Header.Set(csrfHeaderName, csrfVal)
	// Intentionally omit headerCurrentPassword to verify signed ReAuthVerified flow!
	reqFinish.AddCookie(sess)
	reqFinish.AddCookie(csrfCookie)
	reqFinish.AddCookie(waCookie)
	recFinish := httptest.NewRecorder()
	handler.ServeHTTP(recFinish, reqFinish)
	if recFinish.Code != http.StatusOK {
		t.Fatalf("register/finish without X-Halo-Current-Password = %d: %s", recFinish.Code, recFinish.Body.String())
	}

	// 4. Browser TOTP flow: start_totp (with current_password) renders QR without empty bottom heading,
	// and confirm_totp (code ONLY, no current_password) succeeds via signed ReAuthVerified state.
	startForm := url.Values{"csrf_token": {csrfVal}, "action": {"start_totp"}, "current_password": {unicodePW}}
	reqStart := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointAccount, strings.NewReader(startForm.Encode()))
	reqStart.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStart.Header.Set("Accept", "text/html")
	reqStart.AddCookie(sess)
	reqStart.AddCookie(csrfCookie)
	recStart := httptest.NewRecorder()
	handler.ServeHTTP(recStart, reqStart)
	if recStart.Code != http.StatusOK {
		t.Fatalf("start_totp = %d: %s", recStart.Code, recStart.Body.String())
	}
	if strings.Contains(recStart.Body.String(), "<h2>Authenticator app</h2>") {
		t.Fatal("bottom empty Authenticator app heading should be hidden while QRSVG enrollment is active")
	}
	var totpCookie *http.Cookie
	for _, c := range recStart.Result().Cookies() {
		if c.Name == acctTOTPCookieName {
			totpCookie = c
		}
	}
	if totpCookie == nil {
		t.Fatal("start_totp did not set pending totp_enroll cookie")
	}
	rawTOTP, err := ValidatePendingCookie("totp_enroll", totpCookie.Value, f.signingKey, f.now)
	if err != nil {
		t.Fatalf("decode pending totp cookie: %v", err)
	}
	var totpState acctPendingTOTPState
	if err := json.Unmarshal(rawTOTP, &totpState); err != nil || !totpState.ReAuthVerified {
		t.Fatalf("expected ReAuthVerified=true in pending totp state, err=%v state=%+v", err, totpState)
	}
	// Intentionally omit current_password on confirm_totp to verify browser flow!
	confForm := url.Values{"csrf_token": {csrfVal}, "action": {"confirm_totp"}, "code": {ComputeTOTP(totpState.Secret, f.now)}}
	reqConf := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointAccount, strings.NewReader(confForm.Encode()))
	reqConf.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqConf.Header.Set("Accept", "text/html")
	reqConf.AddCookie(sess)
	reqConf.AddCookie(csrfCookie)
	reqConf.AddCookie(totpCookie)
	recConf := httptest.NewRecorder()
	handler.ServeHTTP(recConf, reqConf)
	if recConf.Code != http.StatusOK || !strings.Contains(recConf.Body.String(), "Save your recovery codes") {
		t.Fatalf("confirm_totp without current_password = %d: %s", recConf.Code, recConf.Body.String())
	}

	// 5. Verify rename/remove passkey, regenerate/disable TOTP, and disable_password controls render post-enrollment.
	u, _ := f.store.GetUserByID(f.realm.Id, f.user.Id)
	updated := proto.Clone(u).(*pb.HaloUserRecord)

	html2 := getAcct()
	for _, want := range []string{
		`id="passkey-reauth-btn"`,
		`value="rename_passkey"`,
		`value="delete_passkey"`,
		`name="current_password"`,
		`value="regenerate_recovery"`,
		`value="disable_totp"`,
		`value="disable_password"`,
		`Laptop Key`,
	} {
		if !strings.Contains(html2, want) {
			t.Fatalf("account HTML (post-enrollment) missing %q", want)
		}
	}
	if strings.Contains(html2, `value="start_totp"`) {
		t.Fatal("start_totp should not appear when TOTP is already enabled")
	}

	// 5b. WebAuthn passkey step-up re-auth (begin -> UV=1 assertion -> finish) mints signed reauth cookie.
	reqRB := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnReAuthBegin, strings.NewReader(`{}`))
	reqRB.Header.Set(csrfHeaderName, csrfVal)
	reqRB.AddCookie(sess)
	reqRB.AddCookie(csrfCookie)
	recRB := httptest.NewRecorder()
	handler.ServeHTTP(recRB, reqRB)
	if recRB.Code != http.StatusOK {
		t.Fatalf("webauthn-reauth-begin = %d: %s", recRB.Code, recRB.Body.String())
	}
	var raOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	if err := json.Unmarshal(recRB.Body.Bytes(), &raOpts); err != nil {
		t.Fatalf("unmarshal reauth opts: %v", err)
	}
	var raWACookie *http.Cookie
	for _, c := range recRB.Result().Cookies() {
		if c.Name == waCookieName {
			raWACookie = c
		}
	}
	assBody := va.makeAssertionBody(t, host, "https://"+host, raOpts.PublicKey.Challenge, f.user.Id, 1, true)
	reqRF := httptest.NewRequest(http.MethodPost, "https://"+host+EndpointWebAuthnReAuthFinish, bytes.NewReader(assBody))
	reqRF.Header.Set(csrfHeaderName, csrfVal)
	reqRF.AddCookie(sess)
	reqRF.AddCookie(csrfCookie)
	reqRF.AddCookie(raWACookie)
	recRF := httptest.NewRecorder()
	handler.ServeHTTP(recRF, reqRF)
	if recRF.Code != http.StatusOK {
		t.Fatalf("webauthn-reauth-finish = %d: %s", recRF.Code, recRF.Body.String())
	}
	var passkeyReAuthCookie *http.Cookie
	for _, c := range recRF.Result().Cookies() {
		if c.Name == reauthCookieName {
			passkeyReAuthCookie = c
		}
	}
	if passkeyReAuthCookie == nil {
		t.Fatal("webauthn-reauth-finish did not set signed reauth cookie")
	}
	// With reauth cookie, account page renders verified banner and omits current_password inputs.
	reqUnlocked := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointAccount, nil)
	reqUnlocked.Header.Set("Accept", "text/html")
	reqUnlocked.AddCookie(sess)
	reqUnlocked.AddCookie(passkeyReAuthCookie)
	recUnlocked := httptest.NewRecorder()
	handler.ServeHTTP(recUnlocked, reqUnlocked)
	if recUnlocked.Code != http.StatusOK || !strings.Contains(recUnlocked.Body.String(), "Identity verified") || strings.Contains(recUnlocked.Body.String(), `id="passkey_current_password"`) {
		t.Fatalf("unlocked account page mismatch: code=%d", recUnlocked.Code)
	}

	// 6. Passwordless account must NOT be prompted for current_password.
	pwless := proto.Clone(updated).(*pb.HaloUserRecord)
	pwless.PasswordHash = nil
	pwless.PasswordDisabled = true
	f.store.SyncUser(pwless)
	sess = f.sessionCookieFor(pwless, host, []string{"hwk", "uv"}, f.now.Add(-45*time.Minute))
	html3 := getAcct()
	if strings.Contains(html3, `id="passkey_current_password"`) || strings.Contains(html3, `name="current_password"`) {
		t.Fatal("passwordless account must not render current_password inputs")
	}
}
