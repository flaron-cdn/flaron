package admin_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo"
	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

type applyingProposer struct {
	store    *config.Store
	isLeader bool
}

func (p *applyingProposer) IsLeader() bool        { return p.isLeader }
func (p *applyingProposer) LeaderAddress() string { return "127.0.0.1:4646" }
func (p *applyingProposer) Apply(entry *pb.RaftLogEntry, _ time.Duration) error {
	switch entry.Type {
	case pb.EntryType_USER_CREATE, pb.EntryType_USER_UPDATE:
		var u pb.User
		if err := proto.Unmarshal(entry.Payload, &u); err != nil {
			return err
		}
		p.store.SetUser(&u)
	case pb.EntryType_USER_DELETE:
		var u pb.User
		if err := proto.Unmarshal(entry.Payload, &u); err != nil {
			return err
		}
		p.store.DeleteUser(u.Username)
	case pb.EntryType_GLOBAL_SETTINGS_UPDATE:
		var g pb.GlobalSettings
		if err := proto.Unmarshal(entry.Payload, &g); err != nil {
			return err
		}
		p.store.SetGlobalSettings(&g)
	}
	return nil
}

type mfaTestEnv struct {
	t        *testing.T
	store    *config.Store
	proposer *applyingProposer
	authSvc  *admin.Service
	session  *admin.SessionManager
	mw       *admin.Middleware
	apiMux   http.Handler
	uiMux    http.Handler
}

func newMFATestEnv(t *testing.T) *mfaTestEnv {
	t.Helper()
	store := config.NewStore()
	proposer := &applyingProposer{store: store, isLeader: true}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	session := admin.NewSessionManager(key, time.Hour)
	authSvc := admin.NewService(store, store, admin.ServiceConfig{
		LockoutThreshold: 5,
		LockoutDuration:  5 * time.Minute,
	})
	mw := admin.NewMiddleware(authSvc, session, admin.MiddlewareConfig{
		RateLimit:       1000,
		RateLimitWindow: time.Minute,
	})
	h := admin.NewHandler(store, proposer, admin.WithAuthService(authSvc), admin.WithSessionManager(session))
	ui, err := admin.NewUIServer(admin.UIServerConfig{
		Store:       store,
		ConfigStore: store,
		Proposer:    proposer,
		Auth:        authSvc,
		Session:     session,
		Raft:        &mockRaftReader{localID: "node-1", state: "Leader", isLeader: true, leaderID: "node-1", term: 1, voterCount: 1},
		StartTime:   time.Now(),
	})
	if err != nil {
		t.Fatalf("NewUIServer: %v", err)
	}
	apiMux := mw.SecurityHeaders(mw.RequireCSRF(mw.RequireAuth(mw.RateLimit(h.Routes()))))
	return &mfaTestEnv{
		t:        t,
		store:    store,
		proposer: proposer,
		authSvc:  authSvc,
		session:  session,
		mw:       mw,
		apiMux:   apiMux,
		uiMux:    ui.Routes(),
	}
}

func (e *mfaTestEnv) seedUser(username, password string, role pb.UserRole) *pb.User {
	e.t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		e.t.Fatalf("bcrypt: %v", err)
	}
	u := &pb.User{
		Username:       username,
		PasswordHash:   hash,
		Role:           role,
		AllowedDomains: []string{"*"},
	}
	e.store.SetUser(u)
	return u
}

func (e *mfaTestEnv) doUI(method, target, host, origin string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		switch v := body.(type) {
		case []byte:
			buf.Write(v)
		default:
			_ = json.NewEncoder(&buf).Encode(body)
		}
	}
	req := httptest.NewRequest(method, "https://"+host+target, &buf)
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Flaron-Admin", "1")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	e.uiMux.ServeHTTP(w, req)
	return w
}

func (e *mfaTestEnv) doAPI(method, target, host, origin string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		switch v := body.(type) {
		case []byte:
			buf.Write(v)
		default:
			_ = json.NewEncoder(&buf).Encode(body)
		}
	}
	req := httptest.NewRequest(method, "https://"+host+target, &buf)
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Flaron-Admin", "1")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	e.apiMux.ServeHTTP(w, req)
	return w
}

func findCookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

type adminSoftAuth struct {
	credID []byte
	priv   *ecdsa.PrivateKey
	aaguid [16]byte
}

func newAdminSoftAuth(t *testing.T) *adminSoftAuth {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p256 key: %v", err)
	}
	credID := make([]byte, 32)
	_, _ = rand.Read(credID)
	return &adminSoftAuth{credID: credID, priv: priv}
}

func (va *adminSoftAuth) cosePubKey(t *testing.T) []byte {
	t.Helper()
	pubBytes, err := va.priv.PublicKey.Bytes()
	if err != nil || len(pubBytes) != 65 {
		t.Fatalf("encode pubkey: err=%v len=%d", err, len(pubBytes))
	}
	b, err := cbor.Marshal(map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: pubBytes[1:33],
		-3: pubBytes[33:65],
	})
	if err != nil {
		t.Fatalf("marshal cose key: %v", err)
	}
	return b
}

func (va *adminSoftAuth) attestation(t *testing.T, rpID, origin, challenge string, signCount uint32) []byte {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challenge,
		"origin":    origin,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	var ad bytes.Buffer
	ad.Write(rpHash[:])
	ad.WriteByte(0x01 | 0x04 | 0x40) // UP | UV | AT
	_ = binary.Write(&ad, binary.BigEndian, signCount)
	ad.Write(va.aaguid[:])
	_ = binary.Write(&ad, binary.BigEndian, uint16(len(va.credID)))
	ad.Write(va.credID)
	ad.Write(va.cosePubKey(t))

	attObj, _ := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": ad.Bytes(),
	})
	idB64 := base64.RawURLEncoding.EncodeToString(va.credID)
	out, _ := json.Marshal(map[string]any{
		"id":    idB64,
		"rawId": idB64,
		"type":  "public-key",
		"response": map[string]any{
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
		},
	})
	return out
}

func (va *adminSoftAuth) assertion(t *testing.T, rpID, origin, challenge, userHandle string, signCount uint32) []byte {
	return va.assertionWithUV(t, rpID, origin, challenge, userHandle, signCount, true)
}

func (va *adminSoftAuth) assertionWithUV(t *testing.T, rpID, origin, challenge, userHandle string, signCount uint32, uv bool) []byte {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challenge,
		"origin":    origin,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	var ad bytes.Buffer
	ad.Write(rpHash[:])
	flags := byte(0x01) // UP
	if uv {
		flags |= 0x04 // UV
	}
	ad.WriteByte(flags)
	_ = binary.Write(&ad, binary.BigEndian, signCount)

	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte(nil), ad.Bytes()...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, va.priv, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	idB64 := base64.RawURLEncoding.EncodeToString(va.credID)
	out, _ := json.Marshal(map[string]any{
		"id":    idB64,
		"rawId": idB64,
		"type":  "public-key",
		"response": map[string]any{
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad.Bytes()),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString([]byte(userHandle)),
		},
	})
	return out
}

func TestAdminMFA_TOTPAndRecoveryCodeFlow(t *testing.T) {
	env := newMFATestEnv(t)
	pw := "Correct!HorseBattery99"
	env.seedUser("alice", pw, pb.UserRole_ADMIN)

	// Initial password login (no MFA yet).
	w := env.doUI(http.MethodPost, "/login", "admin.example.com", "", map[string]string{
		"username": "alice", "password": pw,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("login status = %d body=%s", w.Code, w.Body.String())
	}
	sess := findCookie(w, admin.SessionCookieName)
	if sess == nil {
		t.Fatal("expected session cookie")
	}

	// Begin TOTP enrollment (requires current_password when not in mfa_enroll or recent webauthn+uv).
	noReauth := env.doAPI(http.MethodPost, "/api/v1/me/totp/begin", "admin.example.com", "", nil, sess)
	if noReauth.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on totp/begin without current_password, got %d", noReauth.Code)
	}
	w = env.doAPI(http.MethodPost, "/api/v1/me/totp/begin", "admin.example.com", "", map[string]string{
		"current_password": pw,
	}, sess)
	if w.Code != http.StatusOK {
		t.Fatalf("totp begin = %d body=%s", w.Code, w.Body.String())
	}
	var beginResp map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &beginResp)
	if beginResp["secret"] == "" || !strings.Contains(beginResp["qr_svg"], "<svg") || !strings.HasPrefix(beginResp["otpauth_uri"], "otpauth://totp/") {
		t.Fatalf("unexpected totp begin response: %+v", beginResp)
	}
	waCookie := findCookie(w, admin.WAChallengeCookieName)
	if waCookie == nil {
		t.Fatal("expected __Host-wa-challenge cookie")
	}

	secret, err := halo.DecodeTOTPSecretBase32(beginResp["secret"])
	if err != nil {
		t.Fatalf("decode totp secret: %v", err)
	}
	code := halo.ComputeTOTP(secret, time.Now())

	// Confirm TOTP enrollment.
	w = env.doAPI(http.MethodPost, "/api/v1/me/totp/confirm", "admin.example.com", "", map[string]string{
		"code": code, "current_password": pw,
	}, sess, waCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("totp confirm = %d body=%s", w.Code, w.Body.String())
	}
	var confirmResp struct {
		TOTPEnabled            bool     `json:"totp_enabled"`
		RecoveryCodes          []string `json:"recovery_codes"`
		RecoveryCodesRemaining int      `json:"recovery_codes_remaining"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &confirmResp)
	if !confirmResp.TOTPEnabled || len(confirmResp.RecoveryCodes) != 8 || confirmResp.RecoveryCodesRemaining != 8 {
		t.Fatalf("unexpected totp confirm resp: %+v", confirmResp)
	}

	// Verify zero secret leakage in /api/v1/me, /api/v1/me/security, /api/v1/users.
	for _, ep := range []string{"/api/v1/me", "/api/v1/me/security", "/api/v1/users"} {
		chk := env.doAPI(http.MethodGet, ep, "admin.example.com", "", nil, sess)
		if chk.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", ep, chk.Code)
		}
		raw := chk.Body.String()
		if strings.Contains(raw, beginResp["secret"]) || strings.Contains(raw, "totp_secret") || strings.Contains(raw, "recovery_code_hashes") {
			t.Fatalf("secret leaked in %s: %s", ep, raw)
		}
	}

	// Password login clears any stale session cookie and requires MFA.
	w = env.doUI(http.MethodPost, "/login", "admin.example.com", "", map[string]string{
		"username": "alice", "password": pw,
	}, sess)
	if w.Code != http.StatusOK {
		t.Fatalf("mfa login = %d body=%s", w.Code, w.Body.String())
	}
	if cleared := findCookie(w, admin.SessionCookieName); cleared == nil || cleared.MaxAge != -1 {
		t.Fatalf("expected stale session cookie to be cleared on mfa_required, got %+v", cleared)
	}
	var chall admin.LoginMFAChallengeResponse
	_ = json.Unmarshal(w.Body.Bytes(), &chall)
	if !chall.MFARequired || chall.Username != "alice" {
		t.Fatalf("expected mfa_required challenge, got %+v", chall)
	}
	pending := findCookie(w, admin.MFAPendingCookieName)
	if pending == nil {
		t.Fatal("expected __Host-mfa-pending cookie")
	}

	// Replay of the exact same TOTP code used at confirm must be rejected.
	w = env.doUI(http.MethodPost, "/login/mfa/totp", "admin.example.com", "", map[string]string{
		"code": code,
	}, pending)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed totp code, got %d body=%s", w.Code, w.Body.String())
	}

	// Valid single-use recovery code succeeds.
	recCode := confirmResp.RecoveryCodes[0]
	w = env.doUI(http.MethodPost, "/login/mfa/totp", "admin.example.com", "", map[string]string{
		"code": recCode,
	}, pending)
	if w.Code != http.StatusOK {
		t.Fatalf("recovery code login = %d body=%s", w.Code, w.Body.String())
	}
	if findCookie(w, admin.SessionCookieName) == nil {
		t.Fatal("expected session cookie after recovery login")
	}

	// Reusing the same recovery code must fail.
	w = env.doUI(http.MethodPost, "/login/mfa/totp", "admin.example.com", "", map[string]string{
		"code": recCode,
	}, pending)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reused recovery code, got %d", w.Code)
	}
}

func TestAdminMFA_PasskeyRegisterDiscoverableLoginAndCloneGuard(t *testing.T) {
	env := newMFATestEnv(t)
	host := "admin.example.com"
	origin := "https://" + host
	env.store.SetGlobalSettings(&pb.GlobalSettings{AdminHost: host})

	pw := "Str0ng!Passphrase#2026"
	env.seedUser("bob", pw, pb.UserRole_ADMIN)

	w := env.doUI(http.MethodPost, "/login", host, origin, map[string]string{"username": "bob", "password": pw})
	sess := findCookie(w, admin.SessionCookieName)
	if sess == nil {
		t.Fatalf("expected session cookie, code=%d body=%s", w.Code, w.Body.String())
	}

	// Mismatched origin rejected strictly.
	bad := env.doAPI(http.MethodPost, "/api/v1/me/passkeys/begin", host, "https://evil.example.net", map[string]string{
		"name": "Bad Key", "current_password": pw,
	}, sess)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on mismatched origin, got %d", bad.Code)
	}

	// Begin passkey registration.
	w = env.doAPI(http.MethodPost, "/api/v1/me/passkeys/begin", host, origin, map[string]string{
		"name": "Desk Key", "current_password": pw,
	}, sess)
	if w.Code != http.StatusOK {
		t.Fatalf("passkeys/begin = %d body=%s", w.Code, w.Body.String())
	}
	waCookie := findCookie(w, admin.WAChallengeCookieName)
	var createOpts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &createOpts)

	soft := newAdminSoftAuth(t)
	attBody := soft.attestation(t, host, origin, createOpts.PublicKey.Challenge, 1)

	w = env.doAPI(http.MethodPost, "/api/v1/me/passkeys/finish", host, origin, attBody, sess, waCookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("passkeys/finish = %d body=%s", w.Code, w.Body.String())
	}
	var regResp struct {
		Passkey admin.PasskeyMetaDTO `json:"passkey"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &regResp)
	if !strings.HasPrefix(regResp.Passkey.ID, "pk_") || regResp.Passkey.Name != "Desk Key" {
		t.Fatalf("unexpected passkey resp: %+v", regResp.Passkey)
	}

	// Replay of the registration challenge must fail.
	replay := env.doAPI(http.MethodPost, "/api/v1/me/passkeys/finish", host, origin, attBody, sess, waCookie)
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on registration replay, got %d", replay.Code)
	}

	// Rename passkey.
	w = env.doAPI(http.MethodPatch, "/api/v1/me/passkeys/"+regResp.Passkey.ID, host, origin, map[string]string{"name": "Primary Key"}, sess)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Primary Key") {
		t.Fatalf("rename passkey = %d body=%s", w.Code, w.Body.String())
	}

	// Discoverable passkey login (empty username).
	w = env.doUI(http.MethodPost, "/login/passkey/begin", host, origin, map[string]string{})
	if w.Code != http.StatusOK {
		t.Fatalf("login/passkey/begin = %d body=%s", w.Code, w.Body.String())
	}
	loginWACookie := findCookie(w, admin.WAChallengeCookieName)
	var reqOpts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &reqOpts)

	assertBody := soft.assertion(t, host, origin, reqOpts.PublicKey.Challenge, "bob", 2)
	w = env.doUI(http.MethodPost, "/login/passkey/finish", host, origin, assertBody, loginWACookie)
	if w.Code != http.StatusOK {
		t.Fatalf("login/passkey/finish = %d body=%s", w.Code, w.Body.String())
	}
	var me admin.MeResponse
	_ = json.Unmarshal(w.Body.Bytes(), &me)
	if me.Username != "bob" || me.PasskeyCount != 1 {
		t.Fatalf("unexpected me after passkey login: %+v", me)
	}
	u, _ := env.store.GetUser("bob")
	if u.Passkeys[0].SignCount != 2 || u.Passkeys[0].LastUsedAtUnix == 0 {
		t.Fatalf("expected sign_count=2 and last_used set, got %+v", u.Passkeys[0])
	}

	// Challenge replay rejected.
	replay = env.doUI(http.MethodPost, "/login/passkey/finish", host, origin, assertBody, loginWACookie)
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on assertion replay, got %d", replay.Code)
	}

	// Non-UV passwordless assertion must be rejected with 403/401.
	w = env.doUI(http.MethodPost, "/login/passkey/begin", host, origin, map[string]string{})
	loginWACookie = findCookie(w, admin.WAChallengeCookieName)
	_ = json.Unmarshal(w.Body.Bytes(), &reqOpts)
	noUVBody := soft.assertionWithUV(t, host, origin, reqOpts.PublicKey.Challenge, "bob", 3, false)
	w = env.doUI(http.MethodPost, "/login/passkey/finish", host, origin, noUVBody, loginWACookie)
	if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Fatalf("expected 401/403 on non-UV passwordless assertion, got %d body=%s", w.Code, w.Body.String())
	}

	// Unauthenticated passkey begin is always discoverable (no allowCredentials enumeration).
	w = env.doUI(http.MethodPost, "/login/passkey/begin", host, origin, map[string]string{"username": "bob"})
	if w.Code != http.StatusOK {
		t.Fatalf("login/passkey/begin = %d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"allowCredentials"`) {
		t.Fatalf("expected no allowCredentials on unauthenticated passkey begin, got %s", w.Body.String())
	}
	loginWACookie = findCookie(w, admin.WAChallengeCookieName)
	_ = json.Unmarshal(w.Body.Bytes(), &reqOpts)
	cloneBody := soft.assertion(t, host, origin, reqOpts.PublicKey.Challenge, "bob", 1)
	w = env.doUI(http.MethodPost, "/login/passkey/finish", host, origin, cloneBody, loginWACookie)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on clone sign_count regression, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestAdminMFA_ForcedEnrollmentScopeIsolationAndLastFactorGuard(t *testing.T) {
	env := newMFATestEnv(t)
	host := "admin.example.com"
	env.store.SetGlobalSettings(&pb.GlobalSettings{AdminRequireMfa: true})
	pw := "Forced!EnrollSecret#42"
	env.seedUser("carol", pw, pb.UserRole_ADMIN)

	w := env.doUI(http.MethodPost, "/login", host, "", map[string]string{"username": "carol", "password": pw})
	if w.Code != http.StatusOK {
		t.Fatalf("login = %d body=%s", w.Code, w.Body.String())
	}
	var chall admin.LoginMFAChallengeResponse
	_ = json.Unmarshal(w.Body.Bytes(), &chall)
	if !chall.MFAEnrollmentRequired {
		t.Fatalf("expected mfa_enrollment_required=true, got %+v", chall)
	}
	if c := findCookie(w, admin.SessionCookieName); c != nil && (c.Value != "" || c.MaxAge >= 0) {
		t.Fatalf("must not issue full session before forced enrollment completes, got %+v", c)
	}
	enrollCookie := findCookie(w, admin.MFAPendingCookieName)
	if enrollCookie == nil {
		t.Fatal("expected __Host-mfa-pending enrollment cookie")
	}

	// Scope isolation: non-enrollment routes must return 401.
	for _, path := range []string{"/api/v1/me", "/api/v1/me/security", "/api/v1/domains", "/api/v1/users"} {
		chk := env.doAPI(http.MethodGet, path, host, "", nil, enrollCookie)
		if chk.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s with enroll cookie, got %d", path, chk.Code)
		}
	}
	if chk := env.doAPI(http.MethodDelete, "/api/v1/me/totp", host, "", nil, enrollCookie); chk.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on DELETE /api/v1/me/totp with enroll cookie, got %d", chk.Code)
	}

	// Enrollment POST succeeds and upgrades to full session cookie.
	w = env.doAPI(http.MethodPost, "/api/v1/me/totp/begin", host, "", nil, enrollCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("totp/begin with enroll cookie = %d body=%s", w.Code, w.Body.String())
	}
	var beginResp map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &beginResp)
	waCookie := findCookie(w, admin.WAChallengeCookieName)
	secret, _ := halo.DecodeTOTPSecretBase32(beginResp["secret"])
	code := halo.ComputeTOTP(secret, time.Now())

	w = env.doAPI(http.MethodPost, "/api/v1/me/totp/confirm", host, "", map[string]string{"code": code}, enrollCookie, waCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("totp/confirm with enroll cookie = %d body=%s", w.Code, w.Body.String())
	}
	fullSess := findCookie(w, admin.SessionCookieName)
	if fullSess == nil {
		t.Fatal("expected full __Host-session cookie after enrollment confirm")
	}

	// Last-factor guard prevents removing sole TOTP factor while admin_require_mfa is true.
	w = env.doAPI(http.MethodDelete, "/api/v1/me/totp", host, "", map[string]string{"current_password": pw}, fullSess)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 removing last factor under admin_require_mfa, got %d body=%s", w.Code, w.Body.String())
	}

	// Old mfa_enroll cookie must be rejected after MFA is already enabled.
	if stale := env.doAPI(http.MethodPost, "/api/v1/me/totp/begin", host, "", nil, enrollCookie); stale.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 reusing mfa_enroll cookie after MFA enabled, got %d", stale.Code)
	}

	// Revoke own sessions bumps epoch: old cookie stops working, new cookie works.
	w = env.doAPI(http.MethodPost, "/api/v1/me/revoke-sessions", host, "", nil, fullSess)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke-sessions = %d body=%s", w.Code, w.Body.String())
	}
	refreshed := findCookie(w, admin.SessionCookieName)
	if refreshed == nil {
		t.Fatal("expected refreshed session cookie after revoke-sessions")
	}
	if oldChk := env.doAPI(http.MethodGet, "/api/v1/me", host, "", nil, fullSess); oldChk.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session cookie to be revoked (401), got %d", oldChk.Code)
	}
	if newChk := env.doAPI(http.MethodGet, "/api/v1/me", host, "", nil, refreshed); newChk.Code != http.StatusOK {
		t.Fatalf("expected refreshed session cookie to work (200), got %d", newChk.Code)
	}
}

func TestAdminMFA_AdminResetPasswordPolicyProtoCloneAndSettings(t *testing.T) {
	env := newMFATestEnv(t)
	host := "admin.example.com"
	adminPW := "RootAdmin!Vault#882"
	userPW := "Dave!OperatorKey#991"
	env.seedUser("rootadmin", adminPW, pb.UserRole_ADMIN)
	dave := env.seedUser("dave", userPW, pb.UserRole_OPERATOR)
	dave.TotpEnabled = true
	dave.TotpSecret = []byte("12345678901234567890")
	dave.TotpLastStep = 99
	dave.RecoveryCodeHashes = [][]byte{{1, 2, 3}}
	env.store.SetUser(dave)

	w := env.doUI(http.MethodPost, "/login", host, "", map[string]string{"username": "rootadmin", "password": adminPW})
	adminSess := findCookie(w, admin.SessionCookieName)
	w = env.doUI(http.MethodPost, "/login", host, "", map[string]string{"username": "dave", "password": userPW})
	if findCookie(w, admin.MFAPendingCookieName) == nil {
		t.Fatal("expected pending MFA cookie for dave login")
	}
	// Dave has TOTP enabled so login gives pending cookie; build valid session cookie for epoch check.
	daveSess, _ := env.session.Create(admin.AuthInfo{
		Username:            "dave",
		Role:                pb.UserRole_OPERATOR,
		AllowedDomains:      []string{"*"},
		PasswordFingerprint: admin.PasswordFingerprint(dave.PasswordHash),
		SessionEpoch:        0,
		AMR:                 []string{"pwd", "totp"},
	})

	// Password policy rejects username-containing and weak passwords.
	w = env.doAPI(http.MethodPost, "/api/v1/users", host, "", map[string]any{
		"username": "mallory", "password": "mallory-password-123!", "role": "OPERATOR", "allowed_domains": []string{"example.com"},
	}, adminSess)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for username-containing password, got %d body=%s", w.Code, w.Body.String())
	}

	// Updating role/domains preserves MFA fields via proto.Clone.
	newRole := "ADMIN"
	w = env.doAPI(http.MethodPut, "/api/v1/users/dave", host, "", map[string]any{"role": newRole}, adminSess)
	if w.Code != http.StatusOK {
		t.Fatalf("update user = %d body=%s", w.Code, w.Body.String())
	}
	daveAfter, _ := env.store.GetUser("dave")
	if !daveAfter.TotpEnabled || daveAfter.TotpLastStep != 99 || len(daveAfter.TotpSecret) == 0 || len(daveAfter.RecoveryCodeHashes) != 1 {
		t.Fatalf("MFA fields were clobbered on user update: %+v", daveAfter)
	}

	// Pending mfa_verify cookie is invalidated immediately by SessionEpoch bump.
	uNow, _ := env.store.GetUser("dave")
	stalePending, err := env.session.CreateMFAPending(uNow, "mfa_verify")
	if err != nil {
		t.Fatalf("CreateMFAPending: %v", err)
	}

	// Admin revoke-sessions bumps epoch and immediately kills Dave's session AND pending MFA cookie.
	w = env.doAPI(http.MethodPost, "/api/v1/users/dave/revoke-sessions", host, "", nil, adminSess)
	if w.Code != http.StatusOK {
		t.Fatalf("admin revoke-sessions = %d body=%s", w.Code, w.Body.String())
	}
	if chk := env.doAPI(http.MethodGet, "/api/v1/me", host, "", nil, daveSess); chk.Code != http.StatusUnauthorized {
		t.Fatalf("expected revoked dave session to return 401, got %d", chk.Code)
	}
	if chk := env.doUI(http.MethodPost, "/login/mfa/totp", host, "", map[string]string{"code": "123456"}, stalePending); chk.Code != http.StatusUnauthorized {
		t.Fatalf("expected revoked dave mfa_pending cookie to return 401, got %d", chk.Code)
	}

	// Admin reset-mfa clears all MFA fields and increments epoch again.
	uBefore, _ := env.store.GetUser("dave")
	prevEpoch := uBefore.SessionEpoch
	w = env.doAPI(http.MethodPost, "/api/v1/users/dave/reset-mfa", host, "", nil, adminSess)
	if w.Code != http.StatusOK {
		t.Fatalf("reset-mfa = %d body=%s", w.Code, w.Body.String())
	}
	resetDave, _ := env.store.GetUser("dave")
	if resetDave.TotpEnabled || len(resetDave.TotpSecret) != 0 || resetDave.TotpLastStep != 0 || len(resetDave.RecoveryCodeHashes) != 0 || resetDave.SessionEpoch != prevEpoch+1 {
		t.Fatalf("expected all MFA cleared and epoch bumped, got %+v", resetDave)
	}

	// Settings validation for geodns_dyna_ttl and geodns_max_ips_per_family.
	w = env.doAPI(http.MethodPut, "/api/v1/settings", host, "", map[string]any{
		"admin_require_mfa":         true,
		"geodns_dyna_ttl":           5,
		"geodns_max_ips_per_family": 2,
	}, adminSess)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for geodns_dyna_ttl=5, got %d body=%s", w.Code, w.Body.String())
	}
	w = env.doAPI(http.MethodPut, "/api/v1/settings", host, "", map[string]any{
		"admin_require_mfa":         true,
		"geodns_dyna_ttl":           30,
		"geodns_max_ips_per_family": 5,
	}, adminSess)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for geodns_max_ips_per_family=5, got %d body=%s", w.Code, w.Body.String())
	}
	w = env.doAPI(http.MethodPut, "/api/v1/settings", host, "", map[string]any{
		"admin_require_mfa":         true,
		"geodns_dyna_ttl":           30,
		"geodns_max_ips_per_family": 2,
	}, adminSess)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid settings, got %d body=%s", w.Code, w.Body.String())
	}
	var sResp admin.SettingsResponse
	_ = json.Unmarshal(w.Body.Bytes(), &sResp)
	if !sResp.AdminRequireMFA || sResp.GeoDNSDynaTTL != 30 || sResp.GeoDNSMaxIPsPerFamily != 2 {
		t.Fatalf("unexpected settings response: %+v", sResp)
	}
}
