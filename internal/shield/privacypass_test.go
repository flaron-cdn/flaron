package shield

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPrivacyPass_KeyPairPEMAndSPKI(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	kp, err := GeneratePrivacyPassKeyPair(now)
	if err != nil {
		t.Fatalf("GeneratePrivacyPassKeyPair: %v", err)
	}

	pemBytes, err := kp.MarshalPrivateKeyPEM()
	if err != nil {
		t.Fatalf("MarshalPrivateKeyPEM: %v", err)
	}
	loaded, err := LoadPrivacyPassKeyPair(pemBytes, now)
	if err != nil {
		t.Fatalf("LoadPrivacyPassKeyPair: %v", err)
	}
	if loaded.TokenKeyID != kp.TokenKeyID {
		t.Fatalf("reloaded TokenKeyID mismatch")
	}

	// Parse RSASSA-PSS SPKI DER back to *rsa.PublicKey.
	pub1, err := ParsePrivacyPassPublicKeyDER(kp.TokenKeyDER)
	if err != nil {
		t.Fatalf("ParsePrivacyPassPublicKeyDER(RSASSA-PSS): %v", err)
	}
	if pub1.N.Cmp(kp.PublicKey.N) != 0 {
		t.Fatal("parsed RSASSA-PSS modulus mismatch")
	}

	// Also ensure standard rsaEncryption PKIX SPKI DER parses cleanly (external issuers).
	pkixDER, err := x509.MarshalPKIXPublicKey(kp.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pub2, err := ParsePrivacyPassPublicKeyDER(pkixDER)
	if err != nil {
		t.Fatalf("ParsePrivacyPassPublicKeyDER(PKIX): %v", err)
	}
	if pub2.N.Cmp(kp.PublicKey.N) != 0 {
		t.Fatal("parsed PKIX modulus mismatch")
	}
}

func mintClientTestToken(t *testing.T, mgr *PrivacyPassManager, domain, issuerName string, key *PrivacyPassKeyPair) (PrivacyPassToken, string) {
	t.Helper()

	var nonce [ppNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatalf("rand nonce: %v", err)
	}
	tc := TokenChallenge{
		TokenType:  PrivacyPassTokenTypeBlindRSA,
		IssuerName: issuerName,
		OriginInfo: domain,
	}
	chalDigest, err := tc.Digest()
	if err != nil {
		t.Fatalf("challenge digest: %v", err)
	}

	tok := PrivacyPassToken{
		TokenType:       PrivacyPassTokenTypeBlindRSA,
		Nonce:           nonce,
		ChallengeDigest: chalDigest,
		TokenKeyID:      key.TokenKeyID,
	}
	authInput := tok.AuthenticatorInput()

	blindedMsg, blindState, err := BlindRSAClientBlind(key.PublicKey, authInput)
	if err != nil {
		t.Fatalf("BlindRSAClientBlind: %v", err)
	}

	// Build 259-byte RFC 9578 TokenRequest: type(2) || truncated_key_id(1) || blinded_msg(256).
	reqWire := make([]byte, 0, ppTokenRequestLen)
	reqWire = binary.BigEndian.AppendUint16(reqWire, PrivacyPassTokenTypeBlindRSA)
	reqWire = append(reqWire, key.TokenKeyID[0])
	reqWire = append(reqWire, blindedMsg...)

	// Unverified client MUST be rejected with 401.
	reqUnauth := httptest.NewRequest(http.MethodPost, "https://"+domain+EndpointPPIssue, bytes.NewReader(reqWire))
	reqUnauth.Header.Set("Content-Type", MediaTypePrivateTokenRequest)
	recUnauth := httptest.NewRecorder()
	mgr.ServeIssue(recUnauth, reqUnauth, false)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unverified pp-issue status = %d, want 401", recUnauth.Code)
	}

	// Verified client receives 256-byte blind_sig.
	reqAuth := httptest.NewRequest(http.MethodPost, "https://"+domain+EndpointPPIssue, bytes.NewReader(reqWire))
	reqAuth.Header.Set("Content-Type", MediaTypePrivateTokenRequest)
	recAuth := httptest.NewRecorder()
	mgr.ServeIssue(recAuth, reqAuth, true)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("verified pp-issue status = %d body=%q, want 200", recAuth.Code, recAuth.Body.String())
	}
	if ct := recAuth.Header().Get("Content-Type"); ct != MediaTypePrivateTokenResponse {
		t.Fatalf("pp-issue Content-Type = %q, want %q", ct, MediaTypePrivateTokenResponse)
	}
	blindSig := recAuth.Body.Bytes()
	if len(blindSig) != ppRSAKeyBytes {
		t.Fatalf("blind_sig len = %d, want %d", len(blindSig), ppRSAKeyBytes)
	}

	sig, err := BlindRSAClientFinalize(key.PublicKey, blindState, blindSig)
	if err != nil {
		t.Fatalf("BlindRSAClientFinalize: %v", err)
	}
	copy(tok.Authenticator[:], sig)

	authHeader := `PrivateToken token="` + base64.URLEncoding.EncodeToString(tok.MarshalBinary()) + `"`
	return tok, authHeader
}

func TestPrivacyPass_FullRoundTripAndReplayAndRotation(t *testing.T) {
	now := time.Unix(1700000100, 0).UTC()
	mgr := NewPrivacyPassManager(func() time.Time { return now })

	key1, err := GeneratePrivacyPassKeyPair(now)
	if err != nil {
		t.Fatalf("gen key1: %v", err)
	}
	key2, err := GeneratePrivacyPassKeyPair(now.Add(time.Hour))
	if err != nil {
		t.Fatalf("gen key2: %v", err)
	}
	mgr.SetIssuerKeys(key1, nil)

	// 1. Directory endpoint returns RFC 9578 JSON with /.edge/pp-issue.
	reqDir := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointPPDirectory, nil)
	recDir := httptest.NewRecorder()
	mgr.ServeDirectory(recDir, reqDir)
	if recDir.Code != http.StatusOK {
		t.Fatalf("directory status = %d", recDir.Code)
	}
	if ct := recDir.Header().Get("Content-Type"); ct != MediaTypePrivateTokenDirectory {
		t.Fatalf("directory Content-Type = %q", ct)
	}
	var dirDoc ppDirectoryDocument
	if err := json.Unmarshal(recDir.Body.Bytes(), &dirDoc); err != nil {
		t.Fatalf("decode directory: %v", err)
	}
	if dirDoc.IssuerRequestURI != EndpointPPIssue || len(dirDoc.TokenKeys) != 1 || dirDoc.TokenKeys[0].TokenType != 2 {
		t.Fatalf("unexpected directory doc: %+v", dirDoc)
	}

	// 2. WWW-Authenticate header format.
	cfg := PrivacyPassConfig{Enabled: true, SelfIssuer: true}
	wwwAuth := mgr.WWWAuthenticateHeader("app.example.com", cfg)
	if !strings.HasPrefix(wwwAuth, "PrivateToken challenge=") || !strings.Contains(wwwAuth, ", token-key=") {
		t.Fatalf("unexpected WWW-Authenticate: %q", wwwAuth)
	}

	// 3. Mint and redeem token on origin.
	tok1, header1 := mintClientTestToken(t, mgr, "app.example.com", "app.example.com", key1)
	verified, err := mgr.VerifyAuthorizationHeader(context.Background(), header1, "app.example.com", cfg)
	if err != nil {
		t.Fatalf("VerifyAuthorizationHeader failed: %v", err)
	}
	if verified.Nonce != tok1.Nonce {
		t.Fatal("verified nonce mismatch")
	}

	// 4. Replaying the same token MUST fail with ErrPPReplayed.
	if _, err := mgr.VerifyAuthorizationHeader(context.Background(), header1, "app.example.com", cfg); !errors.Is(err, ErrPPReplayed) {
		t.Fatalf("replay err = %v, want ErrPPReplayed", err)
	}

	// 5. Wrong domain MUST fail with ErrPPChallengeMismatch.
	_, headerOtherDom := mintClientTestToken(t, mgr, "other.example.com", "other.example.com", key1)
	if _, err := mgr.VerifyAuthorizationHeader(context.Background(), headerOtherDom, "app.example.com", cfg); !errors.Is(err, ErrPPChallengeMismatch) {
		t.Fatalf("wrong domain err = %v, want ErrPPChallengeMismatch", err)
	}

	// 6. Tampered authenticator MUST fail signature verification.
	tokTampered, _ := mintClientTestToken(t, mgr, "app.example.com", "app.example.com", key1)
	tokTampered.Authenticator[0] ^= 0xff
	tamperedHeader := "PrivateToken token=" + base64.RawURLEncoding.EncodeToString(tokTampered.MarshalBinary())
	if _, err := mgr.VerifyAuthorizationHeader(context.Background(), tamperedHeader, "app.example.com", cfg); !errors.Is(err, ErrPPVerificationFailed) {
		t.Fatalf("tampered sig err = %v, want ErrPPVerificationFailed", err)
	}

	// 7. Rotate keys (active=key2, retiring=key1): directory lists both, tokens from key1 still verify!
	_, headerRetiring := mintClientTestToken(t, mgr, "app.example.com", "app.example.com", key1)
	mgr.SetIssuerKeys(key2, key1)

	recDir2 := httptest.NewRecorder()
	mgr.ServeDirectory(recDir2, httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointPPDirectory, nil))
	var dirDoc2 ppDirectoryDocument
	if err := json.Unmarshal(recDir2.Body.Bytes(), &dirDoc2); err != nil {
		t.Fatalf("decode rotated directory: %v", err)
	}
	if len(dirDoc2.TokenKeys) != 2 {
		t.Fatalf("rotated directory key count = %d, want 2", len(dirDoc2.TokenKeys))
	}

	if _, err := mgr.VerifyAuthorizationHeader(context.Background(), headerRetiring, "app.example.com", cfg); err != nil {
		t.Fatalf("retiring key token failed after rotation: %v", err)
	}
	_, headerNew := mintClientTestToken(t, mgr, "app.example.com", "app.example.com", key2)
	if _, err := mgr.VerifyAuthorizationHeader(context.Background(), headerNew, "app.example.com", cfg); err != nil {
		t.Fatalf("new active key token failed: %v", err)
	}
}

func TestPrivacyPass_ExternalIssuerSSRFAndVerification(t *testing.T) {
	mgr := NewPrivacyPassManager(nil)

	blockedURLs := []string{
		"http://issuer.example.com/.well-known/private-token-issuer-directory",
		"https://127.0.0.1/.well-known/private-token-issuer-directory",
		"https://10.0.0.5/.well-known/private-token-issuer-directory",
		"https://169.254.169.254/latest/meta-data/",
		"https://100.64.1.1/.well-known/private-token-issuer-directory",
		"https://[::1]/.well-known/private-token-issuer-directory",
		"https://[64:ff9b::7f00:1]/.well-known/private-token-issuer-directory",
		"https://localhost/.well-known/private-token-issuer-directory",
		"https://user:pass@issuer.example.com/.well-known/private-token-issuer-directory",
	}
	for _, u := range blockedURLs {
		if _, err := mgr.fetchExternalIssuerKeys(context.Background(), u); !errors.Is(err, ErrPPExternalIssuerBlocked) {
			t.Fatalf("expected SSRF block for %q, got err=%v", u, err)
		}
	}

	// Test legitimate external issuer fetch + token redemption via local test server.
	extMgr := NewPrivacyPassManager(nil)
	extKey, err := GeneratePrivacyPassKeyPair(time.Now().UTC())
	if err != nil {
		t.Fatalf("gen ext key: %v", err)
	}
	extMgr.SetIssuerKeys(extKey, nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extMgr.ServeDirectory(w, r)
	}))
	defer srv.Close()

	originMgr := NewPrivacyPassManager(nil)
	originMgr.allowInsecureURL = true
	originMgr.extHTTPClient = srv.Client()

	// Token issued by external issuer (hostname = 127.0.0.1).
	_, extHeader := mintClientTestToken(t, extMgr, "site.example.com", "127.0.0.1", extKey)
	extCfg := PrivacyPassConfig{
		Enabled:              true,
		AllowExternalIssuers: true,
		TrustedIssuerURLs:    []string{srv.URL + EndpointPPDirectory},
	}
	if _, err := originMgr.VerifyAuthorizationHeader(context.Background(), extHeader, "site.example.com", extCfg); err != nil {
		t.Fatalf("external issuer token verification failed: %v", err)
	}

	// Origin-bound check: token minted with OriginInfo="" MUST be rejected cross-origin.
	tcEmptyOrigin := TokenChallenge{TokenType: PrivacyPassTokenTypeBlindRSA, IssuerName: "127.0.0.1", OriginInfo: ""}
	emptyDigest, _ := tcEmptyOrigin.Digest()
	if matchesExpectedChallenge(emptyDigest, "site.example.com", "127.0.0.1") {
		t.Fatal("empty OriginInfo TokenChallenge must not match origin-bound site")
	}

	// Singleflight + 60s negative cache for unknown token_key_id prevents external-fetch storms.
	var extHits atomic.Int32
	stormSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extHits.Add(1)
		extMgr.ServeDirectory(w, r)
	}))
	defer stormSrv.Close()

	stormMgr := NewPrivacyPassManager(nil)
	stormMgr.allowInsecureURL = true
	stormMgr.extHTTPClient = stormSrv.Client()
	stormCfg := PrivacyPassConfig{
		Enabled:              true,
		AllowExternalIssuers: true,
		TrustedIssuerURLs:    []string{stormSrv.URL + EndpointPPDirectory},
	}
	var fakeKeyID [ppTokenKeyIDLen]byte
	fakeKeyID[0] = 0xab
	for i := 0; i < 5; i++ {
		if pub, _ := stormMgr.findMatchingKey(context.Background(), fakeKeyID, "site.example.com", stormCfg); pub != nil {
			t.Fatal("expected nil for unknown key id")
		}
	}
	if extHits.Load() != 1 {
		t.Fatalf("expected single cached fetch for repeated unknown key_id, got %d hits", extHits.Load())
	}
}

func TestPrivacyPass_IssuePerClientQuota(t *testing.T) {
	now := time.Unix(1700004000, 0).UTC()
	st := NewStore()
	st.SyncConfig(&DomainShieldConfig{
		Domain:  "quota.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PrivacyPass: PrivacyPassConfig{
			Enabled:    true,
			SelfIssuer: true,
		},
	})
	sh := New(Config{
		Store:            st,
		Themes:           MustNewThemeManager(),
		ClusterSecret:    []byte("0123456789abcdef0123456789abcdef"),
		NowFunc:          func() time.Time { return now },
		IsVerifiedClient: func(_ *http.Request) bool { return true },
	})
	h := sh.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Burst is 2; 3rd rapid request MUST be throttled with 429 + Retry-After: 12.
	var got429 bool
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://quota.example.com"+EndpointPPIssue, bytes.NewReader(make([]byte, ppTokenRequestLen)))
		req.Header.Set("Content-Type", MediaTypePrivateTokenRequest)
		req.RemoteAddr = "198.51.100.88:1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			if rec.Header().Get("Retry-After") != "12" {
				t.Fatalf("expected Retry-After=12, got %q", rec.Header().Get("Retry-After"))
			}
			break
		}
	}
	if !got429 {
		t.Fatal("expected per-client /.edge/pp-issue quota to return 429")
	}
}
