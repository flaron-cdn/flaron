package halo

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

type oidcTestEnv struct {
	t          *testing.T
	now        time.Time
	store      *Store
	mut        *LocalMutator
	mw         *Middleware
	handler    http.Handler
	realm      *pb.HaloRealm
	cfg        *pb.HaloConfig
	user       *pb.HaloUserRecord
	pw         string
	signingKey []byte
}

func newOIDCTestEnv(t *testing.T, alg string) *oidcTestEnv {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	k, err := GenerateSigningKey(alg)
	if err != nil {
		t.Fatalf("GenerateSigningKey(%s): %v", alg, err)
	}
	signingKey := []byte("0123456789abcdef0123456789abcdef")
	realm := &pb.HaloRealm{
		Id:               "realm-oidc",
		DisplayName:      "OIDC Test Realm",
		CookieSigningKey: signingKey,
		JwtAlgorithm:     alg,
		JwtTtlSeconds:    300,
		JwtIssuer:        "https://auth.example.com",
		SigningKeys:      []*pb.HaloSigningKey{k},
		SessionTtlDays:   7,
		AuthPolicy: &pb.HaloAuthPolicy{
			AllowedLoginMethods: []string{"password"},
		},
	}
	cfg := &pb.HaloConfig{
		Enabled:          true,
		Mode:             "gate",
		RealmId:          realm.Id,
		CookieSigningKey: signingKey,
		AllowOnionHttp:   true,
	}
	pw := "correct-horse-battery-staple"
	pwHash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	user := &pb.HaloUserRecord{
		Id:            "u-alice",
		RealmId:       realm.Id,
		Username:      "alice",
		Email:         "alice@example.com",
		EmailVerified: true,
		DisplayName:   "Alice Example",
		GivenName:     "Alice",
		FamilyName:    "Example",
		Locale:        "en-US",
		Timezone:      "UTC",
		Roles:         []string{"staff"},
		Groups:        []string{"engineering"},
		PasswordHash:  pwHash,
		SessionEpoch:  1,
	}

	store := NewStore()
	store.Sync("auth.example.com", cfg)
	store.Sync("234567abcdef234567.onion", cfg)
	store.SyncRealm(realm)
	store.SyncUser(user)

	mut := NewLocalMutator(store, &fakeProposer{}, func() bool { return true })
	env := &oidcTestEnv{
		t:          t,
		now:        now,
		store:      store,
		mut:        mut,
		realm:      realm,
		cfg:        cfg,
		user:       user,
		pw:         pw,
		signingKey: signingKey,
	}
	mw := NewMiddleware(store, WithTimeFunc(func() time.Time { return env.now }), WithMutator(mut))
	mw.SetFlowHandler(NewFlowHandler().ServeRoute)
	mw.SetTemplateRenderer(NewRenderer())
	env.mw = mw
	env.handler = mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin"))
	}))
	return env
}

func (e *oidcTestEnv) addClient(c *pb.HaloOIDCClient, rawSecret string) {
	e.t.Helper()
	if rawSecret != "" {
		sum := sha256.Sum256([]byte(rawSecret))
		c.ClientSecretHash = sum[:]
	}
	c.RealmId = e.realm.Id
	existing := e.store.ListOIDCClients(e.realm.Id)
	existing = append(existing, c)
	e.store.SyncOIDCClients(existing)
}

func (e *oidcTestEnv) sessionCookie() *http.Cookie {
	val := SignCookieV2(SessionClaimsV2{
		RealmID:      e.realm.Id,
		Host:         "auth.example.com",
		UserID:       e.user.Id,
		SessionEpoch: e.user.SessionEpoch,
		AMR:          []string{"pwd"},
		IssuedAt:     e.now,
	}, e.user.PasswordHash, e.signingKey)
	return &http.Cookie{Name: defaultCookieName, Value: val}
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func extractHiddenInput(htmlBody, name string) string {
	needle := `name="` + name + `" value="`
	idx := strings.Index(htmlBody, needle)
	if idx < 0 {
		return ""
	}
	rest := htmlBody[idx+len(needle):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestOIDC_RS256_ES256_EdDSA_JWKS_And_KeySelection(t *testing.T) {
	for _, alg := range []string{JWTAlgES256, JWTAlgRS256, JWTAlgEdDSA} {
		t.Run(alg, func(t *testing.T) {
			k, err := GenerateSigningKey(alg)
			if err != nil {
				t.Fatalf("GenerateSigningKey(%s): %v", alg, err)
			}
			if !strings.HasPrefix(k.Kid, "halo_") {
				t.Fatalf("expected halo_ thumbprint kid, got %q", k.Kid)
			}
			var jwk map[string]string
			if err := json.Unmarshal([]byte(k.PublicJwkJson), &jwk); err != nil {
				t.Fatalf("unmarshal jwk: %v", err)
			}
			if jwk["alg"] != alg || jwk["use"] != "sig" || jwk["kid"] != k.Kid {
				t.Fatalf("unexpected jwk metadata: %+v", jwk)
			}
			if alg == JWTAlgRS256 && (jwk["kty"] != "RSA" || jwk["n"] == "" || jwk["e"] == "") {
				t.Fatalf("invalid RSA JWK: %+v", jwk)
			}
			// Verify RFC 7638 thumbprint matches for RSA.
			if alg == JWTAlgRS256 {
				canon := `{"e":"` + jwk["e"] + `","kty":"RSA","n":"` + jwk["n"] + `"}`
				sum := sha256.Sum256([]byte(canon))
				wantKid := "halo_" + base64.RawURLEncoding.EncodeToString(sum[:12])
				if k.Kid != wantKid {
					t.Fatalf("RSA RFC 7638 kid = %q, want %q", k.Kid, wantKid)
				}
			}

			realm := &pb.HaloRealm{
				Id:            "realm-alg",
				JwtAlgorithm:  alg,
				JwtTtlSeconds: 300,
				JwtIssuer:     "https://auth.example.com",
				SigningKeys:   []*pb.HaloSigningKey{k},
			}
			user := &pb.HaloUserRecord{
				Id:       "u1",
				RealmId:  "realm-alg",
				Username: "alice",
			}
			now := testFixedTime()
			tok, err := MintJWT(nil, realm, user, []string{"pwd"}, now)
			if err != nil {
				t.Fatalf("MintJWT(%s): %v", alg, err)
			}
			if _, err := VerifyJWT(tok, realm, now); err != nil {
				t.Fatalf("VerifyJWT(%s): %v", alg, err)
			}

			// Key confusion: signing with alg:none or HS256 using same kid must fail.
			noneTok := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
				"iss": realm.JwtIssuer, "exp": now.Add(time.Minute).Unix(), "realm": realm.Id,
			})
			noneTok.Header["kid"] = k.Kid
			noneStr, _ := noneTok.SignedString(jwt.UnsafeAllowNoneSignatureType)
			if _, err := VerifyJWT(noneStr, realm, now); err == nil {
				t.Fatalf("VerifyJWT accepted alg:none for %s", alg)
			}
			hsTok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
				"iss": realm.JwtIssuer, "exp": now.Add(time.Minute).Unix(), "realm": realm.Id,
			})
			hsTok.Header["kid"] = k.Kid
			hsStr, _ := hsTok.SignedString([]byte("secret"))
			if _, err := VerifyJWT(hsStr, realm, now); err == nil {
				t.Fatalf("VerifyJWT accepted HS256 for %s", alg)
			}

			// JWKS includes key.
			rec := httptest.NewRecorder()
			ServeJWKS(rec, httptest.NewRequest(http.MethodGet, EndpointWellKnownJWKS, nil), realm, now)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), k.Kid) {
				t.Fatalf("JWKS missing kid %s: %d %s", k.Kid, rec.Code, rec.Body.String())
			}

			// selectActiveSigningKeyByAlg
			got, err := selectActiveSigningKeyByAlg(realm, "", now.Unix())
			if err != nil || got.Kid != k.Kid {
				t.Fatalf("selectActiveSigningKeyByAlg empty failed: %v", err)
			}
			got, err = selectActiveSigningKeyByAlg(realm, alg, now.Unix())
			if err != nil || got.Kid != k.Kid {
				t.Fatalf("selectActiveSigningKeyByAlg(%s) failed: %v", alg, err)
			}
			other := JWTAlgRS256
			if alg == JWTAlgRS256 {
				other = JWTAlgES256
			}
			if _, err := selectActiveSigningKeyByAlg(realm, other, now.Unix()); err == nil {
				t.Fatalf("expected error selecting missing alg %s", other)
			}
		})
	}
}

func TestOIDC_Discovery_PublicAndOnion(t *testing.T) {
	env := newOIDCTestEnv(t, JWTAlgRS256)

	// HTTPS discovery with explicit JwtIssuer (public, never gated).
	req := httptest.NewRequest(http.MethodGet, "https://auth.example.com"+EndpointWellKnownOIDC, nil)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected CORS *, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	var doc oidcDiscoveryDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal discovery: %v", err)
	}
	if doc.Issuer != "https://auth.example.com" ||
		doc.AuthorizationEndpoint != "https://auth.example.com"+EndpointOIDCAuthorize ||
		doc.TokenEndpoint != "https://auth.example.com"+EndpointOIDCToken ||
		doc.UserInfoEndpoint != "https://auth.example.com"+EndpointOIDCUserInfo ||
		doc.RevocationEndpoint != "https://auth.example.com"+EndpointOIDCRevoke ||
		doc.EndSessionEndpoint != "https://auth.example.com"+EndpointOIDCLogout ||
		doc.JWKSURI != "https://auth.example.com"+EndpointWellKnownJWKS {
		t.Fatalf("unexpected discovery doc: %+v", doc)
	}

	// Clear JwtIssuer and test .onion HTTP discovery.
	env.realm.JwtIssuer = ""
	env.store.SyncRealm(env.realm)
	onionReq := httptest.NewRequest(http.MethodGet, "http://234567abcdef234567.onion"+EndpointWellKnownOIDC, nil)
	onionReq.Header.Set("X-Flaron-Tor", "onion")
	onionRec := httptest.NewRecorder()
	env.handler.ServeHTTP(onionRec, onionReq)
	if onionRec.Code != http.StatusOK {
		t.Fatalf("onion discovery status = %d, want 200", onionRec.Code)
	}
	var onionDoc oidcDiscoveryDoc
	_ = json.Unmarshal(onionRec.Body.Bytes(), &onionDoc)
	if onionDoc.Issuer != "http://234567abcdef234567.onion" {
		t.Fatalf("onion issuer = %q, want http://234567abcdef234567.onion", onionDoc.Issuer)
	}
}

func TestOIDC_Mutator_ConsumeAndRevoke_LocalRemoteAndConcurrent(t *testing.T) {
	store := NewStore()
	local := NewLocalMutator(store, &fakeProposer{}, func() bool { return true })
	srv := httptest.NewServer(NewInternalMutateHandler(local))
	defer srv.Close()
	remote := NewRemoteMutator(srv.Client(), func() (string, error) { return srv.URL, nil })
	ctx := context.Background()
	exp := time.Now().Add(time.Minute).Unix()

	// Concurrent single-use consume: exactly 1 succeeds, others get ErrMutatorConflict.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins, conflicts := 0, 0
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				err = local.ConsumeOIDCCode(ctx, "r1", "code-1", exp)
			} else {
				err = remote.ConsumeOIDCCode(ctx, "r1", "code-1", exp)
			}
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				wins++
			} else if errors.Is(err, ErrMutatorConflict) {
				conflicts++
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 || conflicts != 9 {
		t.Fatalf("concurrent ConsumeOIDCCode wins=%d conflicts=%d, want 1 and 9", wins, conflicts)
	}

	// Revocation check round-trip.
	rev, err := remote.IsOIDCTokenRevoked(ctx, "r1", "jti-1")
	if err != nil || rev {
		t.Fatalf("expected unrevoked jti-1, got (%v, %v)", rev, err)
	}
	if err := remote.RevokeOIDCToken(ctx, "r1", "jti-1", exp); err != nil {
		t.Fatalf("RevokeOIDCToken: %v", err)
	}
	rev, err = remote.IsOIDCTokenRevoked(ctx, "r1", "jti-1")
	if err != nil || !rev {
		t.Fatalf("expected revoked jti-1, got (%v, %v)", rev, err)
	}

	// Follower returns ErrMutatorNotLeader.
	follower := NewLocalMutator(store, &fakeProposer{}, func() bool { return false })
	if err := follower.ConsumeOIDCCode(ctx, "r1", "code-2", exp); !errors.Is(err, ErrMutatorNotLeader) {
		t.Fatalf("follower ConsumeOIDCCode = %v, want ErrMutatorNotLeader", err)
	}
}

func TestOIDC_AuthCodePKCE_Consent_Replay_UserInfo_Refresh_Revoke_Logout(t *testing.T) {
	for _, alg := range []string{JWTAlgES256, JWTAlgRS256, JWTAlgEdDSA} {
		t.Run(alg, func(t *testing.T) {
			env := newOIDCTestEnv(t, alg)
			secret := "s3cr3t+with/special=chars&more"
			redirectURI := "https://grafana.example.com/login/generic_oauth"
			postLogoutURI := "https://grafana.example.com/logged-out"
			env.addClient(&pb.HaloOIDCClient{
				ClientId:               "grafana-app",
				Name:                   "Grafana Example",
				Enabled:                true,
				Public:                 false,
				RequirePkce:            true,
				SkipConsent:            false,
				RedirectUris:           []string{redirectURI},
				PostLogoutRedirectUris: []string{postLogoutURI},
				AllowedScopes:          []string{"openid", "profile", "email", "groups", "roles", "offline_access"},
				AccessTokenTtlSeconds:  300,
				RefreshTokenTtlDays:    30,
			}, secret)

			verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
			challenge := pkceS256(verifier)
			authURL := "https://auth.example.com" + EndpointOIDCAuthorize + "?" + url.Values{
				"client_id":             {"grafana-app"},
				"redirect_uri":          {redirectURI},
				"response_type":         {"code"},
				"scope":                 {"openid profile email groups roles offline_access"},
				"state":                 {"xyz-state"},
				"nonce":                 {"nonce-123"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			}.Encode()

			// 1. GET authorize renders zero-JS consent page.
			req := httptest.NewRequest(http.MethodGet, authURL, nil)
			req.AddCookie(env.sessionCookie())
			rec := httptest.NewRecorder()
			env.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("consent GET status = %d, body=%s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if strings.Contains(strings.ToLower(body), "<script") {
				t.Fatal("consent page must contain zero <script> tags")
			}
			if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'none'") {
				t.Fatalf("consent CSP missing script-src 'none': %q", rec.Header().Get("Content-Security-Policy"))
			}
			if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "https://grafana.example.com") {
				t.Fatalf("consent CSP form-action missing redirect origin: %q", rec.Header().Get("Content-Security-Policy"))
			}
			if strings.Contains(body, "border-left:") {
				t.Fatal("consent template must not use asymmetrical border-left bars")
			}
			if !strings.Contains(body, "https://grafana.example.com") || strings.Contains(body, "/login/generic_oauth") {
				t.Fatal("consent redirect indicator should display origin only, not full path")
			}
			if !strings.Contains(body, "Switch account") || !strings.Contains(body, "prompt=login") {
				t.Fatal("consent page missing Switch account link")
			}
			if strings.Index(body, `value="allow"`) > strings.Index(body, `value="deny"`) {
				t.Fatal("Allow button must appear first in DOM")
			}

			csrf := extractHiddenInput(body, "csrf_token")
			consentTok := extractHiddenInput(body, "consent_token")
			csrfCookie := findCookie(rec.Result().Cookies(), csrfCookieName)
			if csrf == "" || consentTok == "" || csrfCookie == nil {
				t.Fatalf("missing consent form tokens/cookie: csrf=%q tok=%q cookie=%v", csrf, consentTok, csrfCookie)
			}

			// 2. Bad CSRF rejected with 403.
			badCSRF := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCAuthorize, strings.NewReader(url.Values{
				"csrf_token":    {"wrong"},
				"consent_token": {consentTok},
				"decision":      {"allow"},
			}.Encode()))
			badCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			badCSRF.AddCookie(env.sessionCookie())
			badCSRF.AddCookie(csrfCookie)
			badCSRFRec := httptest.NewRecorder()
			env.handler.ServeHTTP(badCSRFRec, badCSRF)
			if badCSRFRec.Code != http.StatusForbidden {
				t.Fatalf("bad CSRF status = %d, want 403", badCSRFRec.Code)
			}

			// 3. Decision=deny redirects error=access_denied.
			denyReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCAuthorize, strings.NewReader(url.Values{
				"csrf_token":    {csrf},
				"consent_token": {consentTok},
				"decision":      {"deny"},
			}.Encode()))
			denyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			denyReq.AddCookie(env.sessionCookie())
			denyReq.AddCookie(csrfCookie)
			denyRec := httptest.NewRecorder()
			env.handler.ServeHTTP(denyRec, denyReq)
			if denyRec.Code != http.StatusSeeOther || !strings.Contains(denyRec.Header().Get("Location"), "error=access_denied") {
				t.Fatalf("deny redirect = %d %q", denyRec.Code, denyRec.Header().Get("Location"))
			}

			// 4. Decision=allow issues 60s authorization code.
			allowReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCAuthorize, strings.NewReader(url.Values{
				"csrf_token":    {csrf},
				"consent_token": {consentTok},
				"decision":      {"allow"},
			}.Encode()))
			allowReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			allowReq.AddCookie(env.sessionCookie())
			allowReq.AddCookie(csrfCookie)
			allowRec := httptest.NewRecorder()
			env.handler.ServeHTTP(allowRec, allowReq)
			if allowRec.Code != http.StatusSeeOther {
				t.Fatalf("allow status = %d, want 303 (body=%s)", allowRec.Code, allowRec.Body.String())
			}
			loc, err := url.Parse(allowRec.Header().Get("Location"))
			if err != nil {
				t.Fatalf("parse location: %v", err)
			}
			if loc.Query().Get("state") != "xyz-state" || loc.Query().Get("code") == "" {
				t.Fatalf("unexpected callback URL: %s", loc.String())
			}
			authCode := loc.Query().Get("code")

			// 5. Exchange with wrong PKCE verifier fails.
			badPKCE := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {authCode},
				"redirect_uri":  {redirectURI},
				"code_verifier": {"wrong-verifier-012345678901234567890123456789"},
			}.Encode()))
			badPKCE.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			badPKCE.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape("grafana-app")+":"+url.QueryEscape(secret))))
			badPKCERec := httptest.NewRecorder()
			env.handler.ServeHTTP(badPKCERec, badPKCE)
			if badPKCERec.Code != http.StatusBadRequest || !strings.Contains(badPKCERec.Body.String(), "invalid_grant") {
				t.Fatalf("wrong PKCE = %d %s", badPKCERec.Code, badPKCERec.Body.String())
			}

			// 6. Exchange via RFC 6749 §2.3.1 URL-encoded client_secret_basic succeeds.
			tokReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {authCode},
				"redirect_uri":  {redirectURI},
				"code_verifier": {verifier},
			}.Encode()))
			tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			tokReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape("grafana-app")+":"+url.QueryEscape(secret))))
			tokRec := httptest.NewRecorder()
			env.handler.ServeHTTP(tokRec, tokReq)
			if tokRec.Code != http.StatusOK {
				t.Fatalf("token exchange = %d %s", tokRec.Code, tokRec.Body.String())
			}
			if tokRec.Header().Get("Cache-Control") != "no-store" || tokRec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("missing no-store/no-cache headers: %v", tokRec.Header())
			}
			var tokResp oidcTokenResponse
			if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
				t.Fatalf("unmarshal token resp: %v", err)
			}
			if tokResp.AccessToken == "" || tokResp.IDToken == "" || tokResp.RefreshToken == "" || tokResp.TokenType != "Bearer" {
				t.Fatalf("incomplete token response: %+v", tokResp)
			}

			// Verify ID token claims & at_hash.
			idClaims, err := parseAndVerifyOIDCJWT(tokResp.IDToken, env.realm, "https://auth.example.com", "JWT", env.now, true)
			if err != nil {
				t.Fatalf("verify id_token: %v", err)
			}
			wantATHash := computeATHash(tokResp.AccessToken, alg)
			if idClaims["sub"] != env.user.Id || idClaims["nonce"] != "nonce-123" || idClaims["at_hash"] != wantATHash || idClaims["email"] != "alice@example.com" {
				t.Fatalf("unexpected id_token claims: %+v", idClaims)
			}

			// 7. Replaying same auth code returns 400 invalid_grant.
			replayReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {authCode},
				"redirect_uri":  {redirectURI},
				"code_verifier": {verifier},
			}.Encode()))
			replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			replayReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape("grafana-app")+":"+url.QueryEscape(secret))))
			replayRec := httptest.NewRecorder()
			env.handler.ServeHTTP(replayRec, replayReq)
			if replayRec.Code != http.StatusBadRequest || !strings.Contains(replayRec.Body.String(), "invalid_grant") {
				t.Fatalf("code replay = %d %s", replayRec.Code, replayRec.Body.String())
			}

			// 8. UserInfo accepts access_token, rejects id_token (typ confusion).
			uiReq := httptest.NewRequest(http.MethodGet, "https://auth.example.com"+EndpointOIDCUserInfo, nil)
			uiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
			uiRec := httptest.NewRecorder()
			env.handler.ServeHTTP(uiRec, uiReq)
			if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), `"email":"alice@example.com"`) {
				t.Fatalf("userinfo = %d %s", uiRec.Code, uiRec.Body.String())
			}
			uiIDReq := httptest.NewRequest(http.MethodGet, "https://auth.example.com"+EndpointOIDCUserInfo, nil)
			uiIDReq.Header.Set("Authorization", "Bearer "+tokResp.IDToken)
			uiIDRec := httptest.NewRecorder()
			env.handler.ServeHTTP(uiIDRec, uiIDReq)
			if uiIDRec.Code != http.StatusUnauthorized {
				t.Fatalf("userinfo accepted id_token: %d", uiIDRec.Code)
			}

			// 9. Refresh token rotation succeeds once, replay fails.
			rtReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {tokResp.RefreshToken},
				"client_id":     {"grafana-app"},
				"client_secret": {secret},
			}.Encode()))
			rtReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rtRec := httptest.NewRecorder()
			env.handler.ServeHTTP(rtRec, rtReq)
			if rtRec.Code != http.StatusOK {
				t.Fatalf("refresh = %d %s", rtRec.Code, rtRec.Body.String())
			}
			var rtResp oidcTokenResponse
			_ = json.Unmarshal(rtRec.Body.Bytes(), &rtResp)
			if rtResp.RefreshToken == "" || rtResp.RefreshToken == tokResp.RefreshToken {
				t.Fatal("refresh token did not rotate")
			}

			// Replay old refresh token fails.
			rtReplay := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {tokResp.RefreshToken},
				"client_id":     {"grafana-app"},
				"client_secret": {secret},
			}.Encode()))
			rtReplay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rtReplayRec := httptest.NewRecorder()
			env.handler.ServeHTTP(rtReplayRec, rtReplay)
			if rtReplayRec.Code != http.StatusBadRequest {
				t.Fatalf("refresh replay = %d %s", rtReplayRec.Code, rtReplayRec.Body.String())
			}

			// 10. RFC 7009 revoke revokes new refresh token and access token.
			revReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCRevoke, strings.NewReader(url.Values{
				"token":         {rtResp.RefreshToken},
				"client_id":     {"grafana-app"},
				"client_secret": {secret},
			}.Encode()))
			revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			revRec := httptest.NewRecorder()
			env.handler.ServeHTTP(revRec, revReq)
			if revRec.Code != http.StatusOK {
				t.Fatalf("revoke refresh = %d %s", revRec.Code, revRec.Body.String())
			}
			afterRev := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {rtResp.RefreshToken},
				"client_id":     {"grafana-app"},
				"client_secret": {secret},
			}.Encode()))
			afterRev.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			afterRevRec := httptest.NewRecorder()
			env.handler.ServeHTTP(afterRevRec, afterRev)
			if afterRevRec.Code != http.StatusBadRequest {
				t.Fatalf("revoked refresh accepted: %d", afterRevRec.Code)
			}

			// Revoke access token and verify userinfo rejects it.
			revAT := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCRevoke, strings.NewReader(url.Values{
				"token":         {rtResp.AccessToken},
				"client_id":     {"grafana-app"},
				"client_secret": {secret},
			}.Encode()))
			revAT.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			revATRec := httptest.NewRecorder()
			env.handler.ServeHTTP(revATRec, revAT)
			if revATRec.Code != http.StatusOK {
				t.Fatalf("revoke access_token = %d", revATRec.Code)
			}
			uiAfterRev := httptest.NewRequest(http.MethodGet, "https://auth.example.com"+EndpointOIDCUserInfo, nil)
			uiAfterRev.Header.Set("Authorization", "Bearer "+rtResp.AccessToken)
			uiAfterRevRec := httptest.NewRecorder()
			env.handler.ServeHTTP(uiAfterRevRec, uiAfterRev)
			if uiAfterRevRec.Code != http.StatusUnauthorized {
				t.Fatalf("userinfo accepted revoked access_token: %d", uiAfterRevRec.Code)
			}

			// 11. RP-initiated logout with valid id_token_hint (even expired) & exact post_logout_redirect_uri.
			env.now = env.now.Add(24 * time.Hour)
			logoutURL := "https://auth.example.com" + EndpointOIDCLogout + "?" + url.Values{
				"id_token_hint":            {tokResp.IDToken},
				"post_logout_redirect_uri": {postLogoutURI},
				"state":                    {"bye"},
			}.Encode()
			loRec := httptest.NewRecorder()
			env.handler.ServeHTTP(loRec, httptest.NewRequest(http.MethodGet, logoutURL, nil))
			if loRec.Code != http.StatusSeeOther || loRec.Header().Get("Location") != postLogoutURI+"?state=bye" {
				t.Fatalf("logout redirect = %d %q", loRec.Code, loRec.Header().Get("Location"))
			}
			if c := findCookie(loRec.Result().Cookies(), defaultCookieName); c == nil || c.MaxAge >= 0 {
				t.Fatalf("logout did not clear session cookie: %+v", loRec.Result().Cookies())
			}

			// Unregistered post_logout_redirect_uri does NOT redirect (renders zero-JS logged-out page).
			badLOURL := "https://auth.example.com" + EndpointOIDCLogout + "?" + url.Values{
				"client_id":                {"grafana-app"},
				"post_logout_redirect_uri": {"https://evil.example.com/steal"},
			}.Encode()
			badLORec := httptest.NewRecorder()
			env.handler.ServeHTTP(badLORec, httptest.NewRequest(http.MethodGet, badLOURL, nil))
			if badLORec.Code != http.StatusOK || badLORec.Header().Get("Location") != "" || strings.Contains(strings.ToLower(badLORec.Body.String()), "<script") {
				t.Fatalf("unvalidated logout redirect leaked: %d %q", badLORec.Code, badLORec.Header().Get("Location"))
			}
		})
	}
}

func TestOIDC_Policies_OpenRedirect_SkipConsent_Prompt_And_RevokedBefore(t *testing.T) {
	env := newOIDCTestEnv(t, JWTAlgES256)
	redirectURI := "https://app.example.com/callback"
	env.addClient(&pb.HaloOIDCClient{
		ClientId:              "pub-spa",
		Name:                  "Public SPA",
		Enabled:               true,
		Public:                true,
		RequirePkce:           true,
		SkipConsent:           true,
		RedirectUris:          []string{redirectURI},
		AllowedScopes:         []string{"openid", "profile", "offline_access"},
		RequiredRoles:         []string{"secret-admin-role"},
		RequiredGroups:        []string{"secret-vault-group"},
		AccessTokenTtlSeconds: 300,
		RefreshTokenTtlDays:   7,
	}, "")

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
	makeAuthURL := func(redir, prompt string) string {
		q := url.Values{
			"client_id":             {"pub-spa"},
			"redirect_uri":          {redir},
			"response_type":         {"code"},
			"scope":                 {"openid profile offline_access"},
			"code_challenge":        {pkceS256(verifier)},
			"code_challenge_method": {"S256"},
		}
		if prompt != "" {
			q.Set("prompt", prompt)
		}
		return "https://auth.example.com" + EndpointOIDCAuthorize + "?" + q.Encode()
	}

	// 1. Open redirect refused with 400 (no Location header).
	evilReq := httptest.NewRequest(http.MethodGet, makeAuthURL("https://evil.example.com/callback", ""), nil)
	evilReq.AddCookie(env.sessionCookie())
	evilRec := httptest.NewRecorder()
	env.handler.ServeHTTP(evilRec, evilReq)
	if evilRec.Code != http.StatusBadRequest || evilRec.Header().Get("Location") != "" {
		t.Fatalf("open redirect not refused: %d %q", evilRec.Code, evilRec.Header().Get("Location"))
	}

	// 2. Missing required_roles/required_groups -> non-leaking 403 oidc_denied (zero JS).
	deniedReq := httptest.NewRequest(http.MethodGet, makeAuthURL(redirectURI, ""), nil)
	deniedReq.AddCookie(env.sessionCookie())
	deniedRec := httptest.NewRecorder()
	env.handler.ServeHTTP(deniedRec, deniedReq)
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("policy denial status = %d, want 403", deniedRec.Code)
	}
	deniedBody := deniedRec.Body.String()
	if strings.Contains(deniedBody, "secret-admin-role") || strings.Contains(deniedBody, "secret-vault-group") {
		t.Fatal("oidc_denied leaked required role/group names")
	}
	if strings.Contains(strings.ToLower(deniedBody), "<script") {
		t.Fatal("oidc_denied must contain zero <script> tags")
	}
	if strings.Contains(deniedBody, "border-left:") {
		t.Fatal("oidc_denied must not use asymmetrical border-left bars")
	}

	// 3. prompt=none unauthenticated -> login_required; denied -> access_denied.
	noneUnauth := httptest.NewRecorder()
	env.handler.ServeHTTP(noneUnauth, httptest.NewRequest(http.MethodGet, makeAuthURL(redirectURI, "none"), nil))
	if noneUnauth.Code != http.StatusSeeOther || !strings.Contains(noneUnauth.Header().Get("Location"), "error=login_required") {
		t.Fatalf("prompt=none unauth = %d %q", noneUnauth.Code, noneUnauth.Header().Get("Location"))
	}
	noneDeniedReq := httptest.NewRequest(http.MethodGet, makeAuthURL(redirectURI, "none"), nil)
	noneDeniedReq.AddCookie(env.sessionCookie())
	noneDeniedRec := httptest.NewRecorder()
	env.handler.ServeHTTP(noneDeniedRec, noneDeniedReq)
	if noneDeniedRec.Code != http.StatusSeeOther || !strings.Contains(noneDeniedRec.Header().Get("Location"), "error=access_denied") {
		t.Fatalf("prompt=none denied = %d %q", noneDeniedRec.Code, noneDeniedRec.Header().Get("Location"))
	}

	// Grant user required role & group.
	env.user.Roles = []string{"secret-admin-role"}
	env.user.Groups = []string{"secret-vault-group"}
	env.store.SyncUser(env.user)

	// 4. prompt=login forces fresh login even when authenticated; round-trip succeeds once.
	plReq := httptest.NewRequest(http.MethodGet, makeAuthURL(redirectURI, "login"), nil)
	plReq.AddCookie(env.sessionCookie())
	plRec := httptest.NewRecorder()
	env.handler.ServeHTTP(plRec, plReq)
	if plRec.Code != http.StatusSeeOther || !strings.HasPrefix(plRec.Header().Get("Location"), EndpointLogin+"?prompt=login&next=") {
		t.Fatalf("prompt=login redirect = %d %q", plRec.Code, plRec.Header().Get("Location"))
	}
	rrCookie := findCookie(plRec.Result().Cookies(), oidcReauthReqName)
	if rrCookie == nil {
		t.Fatal("expected oidc_reauth_req cookie")
	}

	// GET /.edge/login?prompt=login shows login form even when authenticated.
	loginGetReq := httptest.NewRequest(http.MethodGet, "https://auth.example.com"+plRec.Header().Get("Location"), nil)
	loginGetReq.AddCookie(env.sessionCookie())
	loginGetReq.AddCookie(rrCookie)
	loginGetRec := httptest.NewRecorder()
	env.handler.ServeHTTP(loginGetRec, loginGetReq)
	if loginGetRec.Code != http.StatusOK || !strings.Contains(loginGetRec.Body.String(), `name="password"`) {
		t.Fatalf("GET login prompt=login = %d", loginGetRec.Code)
	}
	loginCSRF := extractHiddenInput(loginGetRec.Body.String(), "csrf_token")
	loginCSRFCookie := findCookie(loginGetRec.Result().Cookies(), csrfCookieName)
	loginNext := extractHiddenInput(loginGetRec.Body.String(), "next")

	// POST login sets fresh session + oidc_reauth_ok cookie.
	loginPost := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointLogin, strings.NewReader(url.Values{
		"csrf_token": {loginCSRF},
		"username":   {"alice"},
		"password":   {env.pw},
		"next":       {loginNext},
	}.Encode()))
	loginPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginPost.AddCookie(loginCSRFCookie)
	loginPost.AddCookie(rrCookie)
	loginPostRec := httptest.NewRecorder()
	env.handler.ServeHTTP(loginPostRec, loginPost)
	if loginPostRec.Code != http.StatusSeeOther {
		t.Fatalf("login POST = %d", loginPostRec.Code)
	}
	newSess := findCookie(loginPostRec.Result().Cookies(), defaultCookieName)
	roCookie := findCookie(loginPostRec.Result().Cookies(), oidcReauthOKName)
	if newSess == nil || roCookie == nil {
		t.Fatalf("expected fresh session and oidc_reauth_ok cookies, got %+v", loginPostRec.Result().Cookies())
	}

	// Follow redirect back to authorize with skip_consent=true -> issues code directly.
	afterPL := httptest.NewRequest(http.MethodGet, makeAuthURL(redirectURI, "login"), nil)
	afterPL.AddCookie(newSess)
	afterPL.AddCookie(roCookie)
	afterPLRec := httptest.NewRecorder()
	env.handler.ServeHTTP(afterPLRec, afterPL)
	if afterPLRec.Code != http.StatusSeeOther || !strings.Contains(afterPLRec.Header().Get("Location"), "code=") {
		t.Fatalf("post prompt=login authorize = %d %q", afterPLRec.Code, afterPLRec.Header().Get("Location"))
	}
	loc, _ := url.Parse(afterPLRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	// 5. Public client exchanges code with client_auth_method=none.
	tokReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"pub-spa"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	env.handler.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("public token exchange = %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp oidcTokenResponse
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	// 6. revoked_before_unix invalidates access_token at userinfo and refresh_token at token endpoint.
	c, _ := env.store.GetOIDCClient(env.realm.Id, "pub-spa")
	updated := proto.Clone(c).(*pb.HaloOIDCClient)
	updated.RevokedBeforeUnix = env.now.Unix() + 1
	env.store.SyncOIDCClients([]*pb.HaloOIDCClient{updated})

	uiReq := httptest.NewRequest(http.MethodGet, "https://auth.example.com"+EndpointOIDCUserInfo, nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	uiRec := httptest.NewRecorder()
	env.handler.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusUnauthorized {
		t.Fatalf("userinfo accepted token issued before revoked_before_unix: %d", uiRec.Code)
	}
	rtReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"pub-spa"},
		"refresh_token": {tokResp.RefreshToken},
	}.Encode()))
	rtReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rtRec := httptest.NewRecorder()
	env.handler.ServeHTTP(rtRec, rtReq)
	if rtRec.Code != http.StatusBadRequest {
		t.Fatalf("token endpoint accepted refresh issued before revoked_before_unix: %d", rtRec.Code)
	}
	// Reset revoked_before_unix and verify session_epoch bump invalidates both.
	updated2 := proto.Clone(updated).(*pb.HaloOIDCClient)
	updated2.RevokedBeforeUnix = 0
	env.store.SyncOIDCClients([]*pb.HaloOIDCClient{updated2})
	env.user.SessionEpoch++
	env.store.SyncUser(env.user)
	uiEpoch := httptest.NewRecorder()
	env.handler.ServeHTTP(uiEpoch, uiReq)
	if uiEpoch.Code != http.StatusUnauthorized {
		t.Fatalf("userinfo accepted stale session_epoch: %d", uiEpoch.Code)
	}
	rtEpoch := httptest.NewRecorder()
	env.handler.ServeHTTP(rtEpoch, rtReq)
	if rtEpoch.Code != http.StatusBadRequest {
		t.Fatalf("refresh accepted stale session_epoch: %d", rtEpoch.Code)
	}
}

func TestOIDC_SecurityAuditFixes(t *testing.T) {
	// 1. Deterministic earliest-expiring eviction + separate consumedRefresh map.
	nowUnix := time.Now().Unix()
	m := make(map[string]int64, maxOIDCEphemeralEntries)
	// Fill with half short-lived and half long-lived entries.
	for i := 0; i < maxOIDCEphemeralEntries/2; i++ {
		m["short-"+strconv.Itoa(i)] = nowUnix + 10
	}
	for i := 0; i < maxOIDCEphemeralEntries/2; i++ {
		m["long-"+strconv.Itoa(i)] = nowUnix + 86400
	}
	insertOIDCTTLMap(m, "new-long", nowUnix+99999, nowUnix)
	if _, ok := m["new-long"]; !ok {
		t.Fatal("expected new-long entry to be inserted")
	}
	longCount := 0
	for k := range m {
		if strings.HasPrefix(k, "long-") {
			longCount++
		}
	}
	if longCount != maxOIDCEphemeralEntries/2 {
		t.Fatalf("deterministic eviction dropped long-lived entries: got %d, want %d", longCount, maxOIDCEphemeralEntries/2)
	}

	// Verify consumedCodes and consumedRefresh maps are isolated.
	mut := NewLocalMutator(NewStore(), &fakeProposer{}, func() bool { return true })
	if err := mut.ConsumeOIDCCode(context.Background(), "r1", "jti-same", nowUnix+60); err != nil {
		t.Fatalf("ConsumeOIDCCode code: %v", err)
	}
	if err := mut.ConsumeOIDCCode(context.Background(), "r1", "rt:jti-same", nowUnix+86400); err != nil {
		t.Fatalf("ConsumeOIDCCode rt: %v", err)
	}
	if err := mut.ConsumeOIDCCode(context.Background(), "r1", "rt:jti-same", nowUnix+86400); !errors.Is(err, ErrMutatorConflict) {
		t.Fatalf("expected ErrMutatorConflict on rt replay, got %v", err)
	}

	// 2-7. End-to-end checks on env.
	env := newOIDCTestEnv(t, JWTAlgES256)
	secret := "audit-secret-value"
	redirectURI := "https://app.example.com/cb"
	postLogoutURI := "https://app.example.com/logout-done"
	client := &pb.HaloOIDCClient{
		ClientId:               "audit-app",
		Name:                   "Audit App",
		Enabled:                true,
		Public:                 false,
		RequirePkce:            true,
		SkipConsent:            true,
		RedirectUris:           []string{redirectURI},
		PostLogoutRedirectUris: []string{postLogoutURI},
		AllowedScopes:          []string{"openid", "profile", "email", "offline_access"},
		RequiredRoles:          []string{"member"},
		AccessTokenTtlSeconds:  300,
		RefreshTokenTtlDays:    7,
	}
	env.user.Roles = []string{"member"}
	env.store.SyncUser(env.user)
	env.addClient(client, secret)

	verifier := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
	issueCode := func() string {
		t.Helper()
		u := "https://auth.example.com" + EndpointOIDCAuthorize + "?" + url.Values{
			"client_id":             {"audit-app"},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"scope":                 {"openid profile email offline_access"},
			"code_challenge":        {pkceS256(verifier)},
			"code_challenge_method": {"S256"},
		}.Encode()
		req := httptest.NewRequest(http.MethodGet, u, nil)
		req.AddCookie(env.sessionCookie())
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("issueCode status = %d", rec.Code)
		}
		loc, _ := url.Parse(rec.Header().Get("Location"))
		return loc.Query().Get("code")
	}

	// (6) Body-only params & Basic/Form mismatch rejected.
	c1 := issueCode()
	qsReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken+"?"+url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {c1},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"client_id":     {"audit-app"},
		"client_secret": {secret},
	}.Encode(), nil)
	qsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	qsRec := httptest.NewRecorder()
	env.handler.ServeHTTP(qsRec, qsReq)
	if qsRec.Code != http.StatusUnauthorized {
		t.Fatalf("token accepted query-string client credentials: %d", qsRec.Code)
	}

	mismatchReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"other-app"},
		"code":          {c1},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}.Encode()))
	mismatchReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mismatchReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("audit-app:"+secret)))
	mismatchRec := httptest.NewRecorder()
	env.handler.ServeHTTP(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusUnauthorized {
		t.Fatalf("token accepted mismatched Basic/PostForm client_id: %d", mismatchRec.Code)
	}

	// Exchange c1 legitimately to obtain access_token and refresh_token.
	tokReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {c1},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("audit-app:"+secret)))
	tokRec := httptest.NewRecorder()
	env.handler.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange = %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp oidcTokenResponse
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	// (7) VerifyJWT rejects typ=at+jwt access tokens.
	if _, err := VerifyJWT(tokResp.AccessToken, env.realm, env.now); err == nil {
		t.Fatal("VerifyJWT must reject OIDC access_token (typ=at+jwt)")
	}

	// (7) oidcRedirectOrigin strips unsafe CSP source chars.
	if _, src := oidcRedirectOrigin("https://evil.example.com;script-src/cb"); src != "" {
		t.Fatalf("expected empty cspSource for unsafe redirect origin, got %q", src)
	}

	// (3) In-flight auth code issued before RevokedBeforeUnix rejected.
	c2 := issueCode()
	storedC, _ := env.store.GetOIDCClient(env.realm.Id, "audit-app")
	revokedC := proto.Clone(storedC).(*pb.HaloOIDCClient)
	revokedC.RevokedBeforeUnix = env.now.Unix() + 1
	env.store.SyncOIDCClients([]*pb.HaloOIDCClient{revokedC})
	c2Req := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {c2},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}.Encode()))
	c2Req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c2Req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("audit-app:"+secret)))
	c2Rec := httptest.NewRecorder()
	env.handler.ServeHTTP(c2Rec, c2Req)
	if c2Rec.Code != http.StatusBadRequest || !strings.Contains(c2Rec.Body.String(), "invalid_grant") {
		t.Fatalf("in-flight code before RevokedBeforeUnix accepted: %d %s", c2Rec.Code, c2Rec.Body.String())
	}

	// Restore client and test (2) UserInfo rejects user who lost required_roles.
	env.store.SyncOIDCClients([]*pb.HaloOIDCClient{storedC})
	env.user.Roles = nil
	env.store.SyncUser(env.user)
	uiReq := httptest.NewRequest(http.MethodGet, "https://auth.example.com"+EndpointOIDCUserInfo, nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	uiRec := httptest.NewRecorder()
	env.handler.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusForbidden {
		t.Fatalf("userinfo allowed user missing required_roles: %d %s", uiRec.Code, uiRec.Body.String())
	}
	env.user.Roles = []string{"member"}
	env.store.SyncUser(env.user)

	// (5) Refresh grant rejects removed offline_access; strips removed optional scope.
	noEmailC := proto.Clone(storedC).(*pb.HaloOIDCClient)
	noEmailC.AllowedScopes = []string{"openid", "profile", "offline_access"}
	env.store.SyncOIDCClients([]*pb.HaloOIDCClient{noEmailC})
	rtReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
	}.Encode()))
	rtReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rtReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("audit-app:"+secret)))
	rtRec := httptest.NewRecorder()
	env.handler.ServeHTTP(rtRec, rtReq)
	if rtRec.Code != http.StatusOK {
		t.Fatalf("refresh with narrowed scopes failed: %d %s", rtRec.Code, rtRec.Body.String())
	}
	var rtResp oidcTokenResponse
	_ = json.Unmarshal(rtRec.Body.Bytes(), &rtResp)
	if strings.Contains(rtResp.Scope, "email") {
		t.Fatalf("removed scope 'email' leaked into refreshed token: %q", rtResp.Scope)
	}

	noOfflineC := proto.Clone(storedC).(*pb.HaloOIDCClient)
	noOfflineC.AllowedScopes = []string{"openid", "profile"}
	env.store.SyncOIDCClients([]*pb.HaloOIDCClient{noOfflineC})
	rtNoOff := httptest.NewRequest(http.MethodPost, "https://auth.example.com"+EndpointOIDCToken, strings.NewReader(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rtResp.RefreshToken},
	}.Encode()))
	rtNoOff.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rtNoOff.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("audit-app:"+secret)))
	rtNoOffRec := httptest.NewRecorder()
	env.handler.ServeHTTP(rtNoOffRec, rtNoOff)
	if rtNoOffRec.Code != http.StatusBadRequest {
		t.Fatalf("refresh succeeded after offline_access removed: %d", rtNoOffRec.Code)
	}

	// (4) Logout: disabled client does not redirect; id_token_hint without aud does not redirect; clears oidc_reauth_ok.
	disabledC := proto.Clone(storedC).(*pb.HaloOIDCClient)
	disabledC.Enabled = false
	env.store.SyncOIDCClients([]*pb.HaloOIDCClient{disabledC})
	loDisabled := httptest.NewRecorder()
	env.handler.ServeHTTP(loDisabled, httptest.NewRequest(http.MethodGet, "https://auth.example.com"+EndpointOIDCLogout+"?"+url.Values{
		"client_id":                {"audit-app"},
		"post_logout_redirect_uri": {postLogoutURI},
	}.Encode(), nil))
	if loDisabled.Header().Get("Location") != "" {
		t.Fatalf("logout redirected for disabled client: %q", loDisabled.Header().Get("Location"))
	}
	if c := findCookie(loDisabled.Result().Cookies(), oidcReauthOKName); c == nil || c.MaxAge >= 0 {
		t.Fatalf("logout did not clear oidc_reauth_ok cookie: %+v", loDisabled.Result().Cookies())
	}

	// Re-enable client and pass gateway JWT (no aud) as id_token_hint -> must not redirect.
	env.store.SyncOIDCClients([]*pb.HaloOIDCClient{storedC})
	gwJWT, err := MintJWT(nil, env.realm, env.user, []string{"pwd"}, env.now)
	if err != nil {
		t.Fatalf("MintJWT: %v", err)
	}
	loNoAud := httptest.NewRecorder()
	env.handler.ServeHTTP(loNoAud, httptest.NewRequest(http.MethodGet, "https://auth.example.com"+EndpointOIDCLogout+"?"+url.Values{
		"client_id":                {"audit-app"},
		"id_token_hint":            {gwJWT},
		"post_logout_redirect_uri": {postLogoutURI},
	}.Encode(), nil))
	if loNoAud.Header().Get("Location") != "" {
		t.Fatalf("logout redirected for id_token_hint without aud: %q", loNoAud.Header().Get("Location"))
	}
}

func TestOIDC_EmailScopeOmitsEmailVerifiedWhenEmailEmpty(t *testing.T) {
	claims := jwt.MapClaims{}
	applyOIDCScopedClaims(claims, nil, &pb.HaloUserRecord{
		Id:            "u-no-email",
		Username:      "noemail",
		Email:         "",
		EmailVerified: false,
	}, []string{"openid", "email"})
	if _, ok := claims["email"]; ok {
		t.Fatal("expected email claim omitted when user.Email is empty")
	}
	if _, ok := claims["email_verified"]; ok {
		t.Fatal("expected email_verified claim omitted when user.Email is empty")
	}

	withEmail := jwt.MapClaims{}
	applyOIDCScopedClaims(withEmail, nil, &pb.HaloUserRecord{
		Id:            "u-with-email",
		Username:      "alice",
		Email:         "alice@example.com",
		EmailVerified: true,
	}, []string{"openid", "email"})
	if withEmail["email"] != "alice@example.com" || withEmail["email_verified"] != true {
		t.Fatalf("expected email and email_verified when user.Email present, got %+v", withEmail)
	}
}
