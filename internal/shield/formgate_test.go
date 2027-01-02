package shield

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crypto/x509"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func solveTestPoWBytes(t *testing.T, challengeHex string, diff uint8) string {
	t.Helper()
	prefix, err := hex.DecodeString(challengeHex)
	if err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	buf := make([]byte, len(prefix)+8)
	copy(buf, prefix)
	for counter := uint64(0); ; counter++ {
		binary.BigEndian.PutUint64(buf[len(prefix):], counter)
		sum := sha256.Sum256(buf)
		if LeadingZeroBits(sum[:]) >= int(diff) {
			return hex.EncodeToString(buf)
		}
	}
}

func TestFlatEdgePaths_ZeroLegacyAliasesAndPassthroughNonShieldEdge(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "app.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
	})
	sh := New(Config{
		Store:         store,
		Themes:        MustNewThemeManager(),
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
	})

	originHits := 0
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin:" + r.URL.Path))
	})
	handler := sh.IngressMiddleware(origin)

	// Built-in flat JS endpoints MUST serve 200 JS.
	for _, ep := range []string{EndpointGateJS, EndpointPassiveJS} {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+ep, nil)
		req.RemoteAddr = "198.51.100.10:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", ep, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/javascript") {
			t.Fatalf("GET %s Content-Type = %q", ep, ct)
		}
	}

	// Non-Shield /.edge/ paths (e.g. Tor /.edge/onion-shim.js) MUST NOT be hijacked by Shield.
	reqTor := httptest.NewRequest(http.MethodGet, "https://app.example.com/.edge/onion-shim.js", nil)
	reqTor.RemoteAddr = "198.51.100.10:1234"
	recTor := httptest.NewRecorder()
	handler.ServeHTTP(recTor, reqTor)
	if recTor.Code != http.StatusOK || recTor.Body.String() != "origin:/.edge/onion-shim.js" {
		t.Fatalf("expected non-shield /.edge/ path to pass through, got %d %q", recTor.Code, recTor.Body.String())
	}

	// Legacy /_edge/* paths MUST NOT be intercepted as Shield aliases.
	for _, legacy := range []string{"/_edge/shield/make-challenge", "/_edge/shield/verify", "/_edge/verify-session", "/_edge/shield/assets/load.mjs"} {
		req := httptest.NewRequest(http.MethodPost, "https://app.example.com"+legacy, nil)
		req.RemoteAddr = "198.51.100.10:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Body.String() != "origin:"+legacy {
			t.Fatalf("legacy path %s was unexpectedly handled by Shield: status=%d body=%q", legacy, rec.Code, rec.Body.String())
		}
	}
	if originHits != 5 {
		t.Fatalf("originHits = %d, want 5", originHits)
	}
}

func TestPassiveMode_InjectPlainGzipCSPAndUnderAttackEscalation(t *testing.T) {
	store := NewStore()
	cfg := &DomainShieldConfig{
		Domain:        "passive.example.com",
		Enabled:       true,
		Mode:          ModeEnforce,
		ChallengeMode: ChallengeModePassive,
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           8,
			ChallengeHTTPCode:    418,
			ChallengeBeforeCache: false,
		},
	}
	store.SyncConfig(cfg)

	sh := New(Config{
		Store:         store,
		Themes:        MustNewThemeManager(),
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
	})

	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/plain":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-testNonce42'")
			_, _ = w.Write([]byte("<!doctype html><html><head><title>Hi</title></head><body>Hello</body></html>"))
		case "/gzip":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "gzip")
			var gz bytes.Buffer
			gw := gzip.NewWriter(&gz)
			_, _ = gw.Write([]byte("<html><head></head><body>Gzipped</body></html>"))
			_ = gw.Close()
			_, _ = w.Write(gz.Bytes())
		case "/api":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	})
	handler := sh.IngressMiddleware(sh.ChallengeMiddleware(origin))

	// 1. Plain HTML gets passive.js injected with CSP nonce and ZERO interstitial.
	reqPlain := httptest.NewRequest(http.MethodGet, "https://passive.example.com/plain", nil)
	reqPlain.Header.Set("Accept", "text/html")
	reqPlain.RemoteAddr = "198.51.100.20:1234"
	recPlain := httptest.NewRecorder()
	handler.ServeHTTP(recPlain, reqPlain)
	if recPlain.Code != http.StatusOK {
		t.Fatalf("passive plain status = %d, want 200", recPlain.Code)
	}
	wantTag := `<script src="/.edge/passive.js" nonce="testNonce42" defer></script></head>`
	if !strings.Contains(recPlain.Body.String(), wantTag) {
		t.Fatalf("passive plain missing injected nonce tag: %s", recPlain.Body.String())
	}

	// 2. Gzipped HTML gets decompressed, injected, and cleanly re-gzipped.
	reqGz := httptest.NewRequest(http.MethodGet, "https://passive.example.com/gzip", nil)
	reqGz.Header.Set("Accept", "text/html")
	reqGz.RemoteAddr = "198.51.100.21:1234"
	recGz := httptest.NewRecorder()
	handler.ServeHTTP(recGz, reqGz)
	if recGz.Code != http.StatusOK || recGz.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("passive gzip status=%d ce=%q", recGz.Code, recGz.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(bytes.NewReader(recGz.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip decode failed: %v", err)
	}
	decoded, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatalf("gzip read failed: %v", err)
	}
	if !strings.Contains(string(decoded), `<script src="/.edge/passive.js" defer></script></head>`) {
		t.Fatalf("passive gzip missing injected script: %s", string(decoded))
	}

	// 3. JSON response passes through untouched.
	reqJSON := httptest.NewRequest(http.MethodGet, "https://passive.example.com/api", nil)
	reqJSON.RemoteAddr = "198.51.100.22:1234"
	recJSON := httptest.NewRecorder()
	handler.ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK || recJSON.Body.String() != `{"ok":true}` {
		t.Fatalf("passive JSON altered: %d %q", recJSON.Code, recJSON.Body.String())
	}

	// 4. UnderAttack escalates passive mode to full 418 interstitial!
	cfgUA := *cfg
	cfgUA.UnderAttack = true
	store.SyncConfig(&cfgUA)

	reqUA := httptest.NewRequest(http.MethodGet, "https://passive.example.com/plain", nil)
	reqUA.Proto = "HTTP/2.0"
	reqUA.Header.Set("Accept", "text/html,application/xhtml+xml")
	reqUA.Header.Set("Accept-Language", "en-US,en;q=0.9")
	reqUA.Header.Set("Sec-CH-UA", `"Chromium";v="131"`)
	reqUA.Header.Set("Sec-Fetch-Site", "none")
	reqUA.Header.Set("Sec-Fetch-Mode", "navigate")
	reqUA.Header.Set("Sec-Fetch-Dest", "document")
	reqUA.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	reqUA.RemoteAddr = "198.51.100.23:1234"
	recUA := httptest.NewRecorder()
	handler.ServeHTTP(recUA, reqUA)
	if recUA.Code != 418 {
		t.Fatalf("passive + UnderAttack status = %d, want 418 interstitial", recUA.Code)
	}
}

func TestChallengeModeOff_NoInterstitial(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:        "off.example.com",
		Enabled:       true,
		Mode:          ModeEnforce,
		ChallengeMode: ChallengeModeOff,
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           8,
			ChallengeBeforeCache: true,
		},
	})
	sh := New(Config{Store: store, Themes: MustNewThemeManager(), ClusterSecret: []byte("0123456789abcdef0123456789abcdef")})
	handler := sh.IngressMiddleware(sh.ChallengeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	req := httptest.NewRequest(http.MethodGet, "https://off.example.com/", nil)
	req.RemoteAddr = "198.51.100.30:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("challenge_mode=off status = %d, want 200", rec.Code)
	}
}

func TestFormGate_WidgetSiteVerifyProtectedPOSTAndHaloAPI(t *testing.T) {
	now := time.Unix(1700001000, 0).UTC()
	clock := func() time.Time { return now }

	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "forms.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PoW: DomainPoWConfig{
			Enabled:    false,
			Difficulty: 8,
		},
		Behavioural: BehaviouralConfig{
			Enabled:            true,
			TimingEnabled:      true,
			MinFormDwellMs:     1200,
			HoneypotEnabled:    true,
			RequireInteraction: true,
		},
		FormGate: FormGateConfig{
			Enabled:            true,
			Mode:               FormGateManaged,
			SiteKey:            "fg_site_test_123",
			SiteSecret:         "fg_secret_test_xyz",
			ProtectedPOSTPaths: []string{"/contact", "/auth/*"},
			TokenTTL:           5 * time.Minute,
			Difficulty:         8,
		},
	})

	sh := New(Config{
		Store:         store,
		Themes:        MustNewThemeManager(),
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
		NowFunc:       clock,
	})

	var lastOriginStatus, lastOriginBody string
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastOriginStatus = r.Header.Get(HeaderShieldStatus)
		b, _ := io.ReadAll(r.Body)
		lastOriginBody = string(b)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("accepted"))
	})
	handler := sh.IngressMiddleware(origin)

	mintWidgetToken := func(t *testing.T, clientIP string, filledHP bool, keyboardOnly bool) (int, map[string]any) {
		t.Helper()
		reqCh := httptest.NewRequest(http.MethodPost, "https://forms.example.com"+EndpointGateChallenge, strings.NewReader(`{"sitekey":"fg_site_test_123"}`))
		reqCh.Header.Set("Origin", "https://forms.example.com")
		reqCh.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
		reqCh.RemoteAddr = clientIP + ":1234"
		recCh := httptest.NewRecorder()
		handler.ServeHTTP(recCh, reqCh)
		if recCh.Code != http.StatusOK {
			t.Fatalf("gate-challenge status = %d body=%s", recCh.Code, recCh.Body.String())
		}
		var chResp struct {
			Challenge      string `json:"challenge"`
			ChallengeToken string `json:"challenge_token"`
			Difficulty     uint8  `json:"difficulty"`
			HoneypotField  string `json:"honeypot_field"`
			HoneypotToken  string `json:"honeypot_token"`
		}
		if err := json.Unmarshal(recCh.Body.Bytes(), &chResp); err != nil {
			t.Fatalf("decode gate-challenge: %v", err)
		}
		if chResp.HoneypotField == "" || chResp.HoneypotToken == "" {
			t.Fatalf("missing dynamic honeypot in gate-challenge response: %+v", chResp)
		}

		// Advance clock past minFormDwellMs.
		now = now.Add(2 * time.Second)
		sol := solveTestPoWBytes(t, chResp.Challenge, chResp.Difficulty)
		hasChrome := true
		langCnt := 2
		plugCnt := 3
		outerW := 1440
		hpVal := ""
		if filledHP {
			hpVal = "spam-bot-value"
		}
		beh := &BehaviouralSummary{
			KeyboardOnly:  keyboardOnly,
			DwellMs:       2000,
			HoneypotField: chResp.HoneypotField,
			HoneypotValue: hpVal,
			HoneypotToken: chResp.HoneypotToken,
		}
		if !keyboardOnly {
			beh.PointerEvents = 12
			beh.PointerVarianceBucket = 2
			beh.FocusEvents = 2
		}
		vBody, _ := json.Marshal(gateVerifyRequest{
			SiteKey:        "fg_site_test_123",
			Token:          sol,
			ChallengeToken: chResp.ChallengeToken,
			Signals: &ClientPoWSignals{
				HasChrome:   &hasChrome,
				LangCount:   &langCnt,
				PluginCount: &plugCnt,
				OuterWidth:  &outerW,
				SolveMs:     150,
			},
			Behavioural: beh,
		})
		reqVer := httptest.NewRequest(http.MethodPost, "https://forms.example.com"+EndpointGateVerify, bytes.NewReader(vBody))
		reqVer.Header.Set("Origin", "https://forms.example.com")
		reqVer.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
		reqVer.RemoteAddr = clientIP + ":1234"
		recVer := httptest.NewRecorder()
		handler.ServeHTTP(recVer, reqVer)
		var out map[string]any
		_ = json.Unmarshal(recVer.Body.Bytes(), &out)
		return recVer.Code, out
	}

	// 1. Bot filling honeypot is blocked with 403.
	codeHP, _ := mintWidgetToken(t, "198.51.100.40", true, false)
	if codeHP != http.StatusForbidden {
		t.Fatalf("filled honeypot status = %d, want 403", codeHP)
	}

	// 2. Keyboard-only a11y user passes cleanly and verifies via /.edge/siteverify!
	codeA11y, outA11y := mintWidgetToken(t, "198.51.100.41", false, true)
	if codeA11y != http.StatusOK || outA11y["verified"] != true {
		t.Fatalf("a11y gate-verify failed: code=%d out=%+v", codeA11y, outA11y)
	}
	tok1 := outA11y["token"].(string)

	// Wrong secret rejected.
	reqBadSec := httptest.NewRequest(http.MethodPost, "https://forms.example.com"+EndpointSiteVerify,
		strings.NewReader(`{"secret":"wrong","response":"`+tok1+`"}`))
	reqBadSec.RemoteAddr = "198.51.100.99:1234"
	recBadSec := httptest.NewRecorder()
	handler.ServeHTTP(recBadSec, reqBadSec)
	var svBad FormGateResult
	_ = json.Unmarshal(recBadSec.Body.Bytes(), &svBad)
	if svBad.Success {
		t.Fatalf("expected siteverify failure with wrong secret, got %+v", svBad)
	}

	// Valid secret + remoteip succeeds once, replay fails.
	svForm := url.Values{
		"secret":   {"fg_secret_test_xyz"},
		"response": {tok1},
		"remoteip": {"198.51.100.41"},
	}
	reqSV := httptest.NewRequest(http.MethodPost, "https://forms.example.com"+EndpointSiteVerify, strings.NewReader(svForm.Encode()))
	reqSV.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSV.RemoteAddr = "198.51.100.99:1234"
	recSV := httptest.NewRecorder()
	handler.ServeHTTP(recSV, reqSV)
	var svOK FormGateResult
	_ = json.Unmarshal(recSV.Body.Bytes(), &svOK)
	if !svOK.Success || svOK.Hostname != "forms.example.com" {
		t.Fatalf("siteverify failed: %+v", svOK)
	}

	reqSVReplay := httptest.NewRequest(http.MethodPost, "https://forms.example.com"+EndpointSiteVerify, strings.NewReader(svForm.Encode()))
	reqSVReplay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSVReplay.RemoteAddr = "198.51.100.99:1234"
	recSVReplay := httptest.NewRecorder()
	handler.ServeHTTP(recSVReplay, reqSVReplay)
	var svRep FormGateResult
	_ = json.Unmarshal(recSVReplay.Body.Bytes(), &svRep)
	if svRep.Success {
		t.Fatalf("expected siteverify replay rejection, got %+v", svRep)
	}

	// 3. Edge-enforced POST gating on /contact (header token) and /auth/signup (form-encoded + multipart).
	reqNoTok := httptest.NewRequest(http.MethodPost, "https://forms.example.com/contact", strings.NewReader("msg=hi"))
	reqNoTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqNoTok.RemoteAddr = "198.51.100.42:1234"
	recNoTok := httptest.NewRecorder()
	handler.ServeHTTP(recNoTok, reqNoTok)
	if recNoTok.Code != http.StatusForbidden {
		t.Fatalf("protected POST without token status = %d, want 403", recNoTok.Code)
	}

	// Header token passes and preserves body.
	_, outHdr := mintWidgetToken(t, "198.51.100.42", false, false)
	tokHdr := outHdr["token"].(string)
	reqHdr := httptest.NewRequest(http.MethodPost, "https://forms.example.com/contact", strings.NewReader("msg=hello"))
	reqHdr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqHdr.Header.Set(HeaderEdgeGateToken, tokHdr)
	reqHdr.RemoteAddr = "198.51.100.42:1234"
	recHdr := httptest.NewRecorder()
	handler.ServeHTTP(recHdr, reqHdr)
	if recHdr.Code != http.StatusOK || lastOriginStatus != "formgate=pass" || lastOriginBody != "msg=hello" {
		t.Fatalf("protected POST header token failed: code=%d status=%q body=%q", recHdr.Code, lastOriginStatus, lastOriginBody)
	}

	// URL-encoded _flaron_gate form field passes AND preserves full body for origin!
	_, outForm := mintWidgetToken(t, "198.51.100.43", false, false)
	tokForm := outForm["token"].(string)
	rawFormBody := url.Values{"email": {"alice@example.com"}, DefaultGateFormField: {tokForm}}.Encode()
	reqForm := httptest.NewRequest(http.MethodPost, "https://forms.example.com/auth/signup", strings.NewReader(rawFormBody))
	reqForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqForm.RemoteAddr = "198.51.100.43:1234"
	recForm := httptest.NewRecorder()
	handler.ServeHTTP(recForm, reqForm)
	if recForm.Code != http.StatusOK || lastOriginBody != rawFormBody {
		t.Fatalf("protected POST urlencoded failed: code=%d body=%q", recForm.Code, lastOriginBody)
	}

	// Multipart form field passes AND preserves multipart body!
	_, outMP := mintWidgetToken(t, "198.51.100.44", false, false)
	tokMP := outMP["token"].(string)
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("username", "alice")
	_ = mw.WriteField(DefaultGateFormField, tokMP)
	_ = mw.Close()
	reqMP := httptest.NewRequest(http.MethodPost, "https://forms.example.com/auth/register", bytes.NewReader(mpBuf.Bytes()))
	reqMP.Header.Set("Content-Type", mw.FormDataContentType())
	reqMP.RemoteAddr = "198.51.100.44:1234"
	recMP := httptest.NewRecorder()
	handler.ServeHTTP(recMP, reqMP)
	if recMP.Code != http.StatusOK || !strings.Contains(lastOriginBody, "alice") {
		t.Fatalf("protected POST multipart failed: code=%d body=%q", recMP.Code, lastOriginBody)
	}

	// 4. In-process Halo API: IssueFormGateWidgetSpec + VerifyFormGateToken.
	spec := sh.IssueFormGateWidgetSpec("forms.example.com")
	if !spec.Enabled || spec.ScriptURL != EndpointGateJS || spec.SiteKey != "fg_site_test_123" || spec.HoneypotField == "" || spec.HoneypotToken == "" {
		t.Fatalf("unexpected Halo widget spec: %+v", spec)
	}
	_, outHalo := mintWidgetToken(t, "198.51.100.45", false, false)
	tokHalo := outHalo["token"].(string)
	resHalo, err := sh.VerifyFormGateToken("forms.example.com", "198.51.100.45", tokHalo, 5*time.Minute)
	if err != nil || !resHalo.Success {
		t.Fatalf("Halo VerifyFormGateToken failed: res=%+v err=%v", resHalo, err)
	}
	if _, err := sh.VerifyFormGateToken("forms.example.com", "198.51.100.45", tokHalo, 5*time.Minute); err == nil {
		t.Fatal("expected Halo VerifyFormGateToken replay to fail")
	}
}

func TestMiddleware_PrivacyPassEndToEnd(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "pp.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           8,
			ChallengeHTTPCode:    418,
			ChallengeBeforeCache: true,
		},
		PrivacyPass: PrivacyPassConfig{
			Enabled:    true,
			SelfIssuer: true,
		},
	})

	kp, err := GeneratePrivacyPassKeyPair(time.Now().UTC())
	if err != nil {
		t.Fatalf("gen keypair: %v", err)
	}

	sh := New(Config{
		Store:         store,
		Themes:        MustNewThemeManager(),
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
		IsVerifiedClient: func(r *http.Request) bool {
			return r.Header.Get("X-Test-Halo-Verified") == "1"
		},
	})
	sh.SetPrivacyPassKeys(kp, nil)

	var seenShieldStatus string
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenShieldStatus = r.Header.Get(HeaderShieldStatus)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("protected-page"))
	})
	handler := sh.IngressMiddleware(sh.ChallengeMiddleware(origin))

	// 1. Unauthenticated request receives 418 + RFC 9577 WWW-Authenticate: PrivateToken header.
	reqCh := httptest.NewRequest(http.MethodGet, "https://pp.example.com/secret", nil)
	reqCh.Header.Set("Accept", "text/html")
	reqCh.RemoteAddr = "198.51.100.50:1234"
	recCh := httptest.NewRecorder()
	handler.ServeHTTP(recCh, reqCh)
	if recCh.Code != 418 {
		t.Fatalf("expected 418 challenge, got %d", recCh.Code)
	}
	if www := recCh.Header().Get("WWW-Authenticate"); !strings.HasPrefix(www, "PrivateToken challenge=") {
		t.Fatalf("missing WWW-Authenticate PrivateToken header: %q", www)
	}

	// 2. Directory endpoint serves issuer key.
	reqDir := httptest.NewRequest(http.MethodGet, "https://pp.example.com"+EndpointPPDirectory, nil)
	reqDir.RemoteAddr = "198.51.100.50:1234"
	recDir := httptest.NewRecorder()
	handler.ServeHTTP(recDir, reqDir)
	if recDir.Code != http.StatusOK || !strings.Contains(recDir.Body.String(), EndpointPPIssue) {
		t.Fatalf("directory endpoint failed: %d %s", recDir.Code, recDir.Body.String())
	}

	// 3. Issue blinded token via POST /.edge/pp-issue (gated behind verified Halo/Shield client).
	var nonce [ppNonceLen]byte
	_, _ = rand.Read(nonce[:])
	tc := TokenChallenge{TokenType: PrivacyPassTokenTypeBlindRSA, IssuerName: "pp.example.com", OriginInfo: "pp.example.com"}
	chalDigest, _ := tc.Digest()
	tok := PrivacyPassToken{
		TokenType:       PrivacyPassTokenTypeBlindRSA,
		Nonce:           nonce,
		ChallengeDigest: chalDigest,
		TokenKeyID:      kp.TokenKeyID,
	}
	blindedMsg, blindState, err := BlindRSAClientBlind(kp.PublicKey, tok.AuthenticatorInput())
	if err != nil {
		t.Fatalf("blind: %v", err)
	}
	reqWire := make([]byte, 0, ppTokenRequestLen)
	reqWire = binary.BigEndian.AppendUint16(reqWire, PrivacyPassTokenTypeBlindRSA)
	reqWire = append(reqWire, kp.TokenKeyID[0])
	reqWire = append(reqWire, blindedMsg...)

	// Unverified -> 401.
	reqIssFail := httptest.NewRequest(http.MethodPost, "https://pp.example.com"+EndpointPPIssue, bytes.NewReader(reqWire))
	reqIssFail.Header.Set("Content-Type", MediaTypePrivateTokenRequest)
	reqIssFail.RemoteAddr = "198.51.100.50:1234"
	recIssFail := httptest.NewRecorder()
	handler.ServeHTTP(recIssFail, reqIssFail)
	if recIssFail.Code != http.StatusUnauthorized {
		t.Fatalf("unverified pp-issue status = %d, want 401", recIssFail.Code)
	}

	// Verified via IsVerifiedClient (Halo) -> 200 blind_sig.
	reqIssOK := httptest.NewRequest(http.MethodPost, "https://pp.example.com"+EndpointPPIssue, bytes.NewReader(reqWire))
	reqIssOK.Header.Set("Content-Type", MediaTypePrivateTokenRequest)
	reqIssOK.Header.Set("X-Test-Halo-Verified", "1")
	reqIssOK.RemoteAddr = "198.51.100.50:1234"
	recIssOK := httptest.NewRecorder()
	handler.ServeHTTP(recIssOK, reqIssOK)
	if recIssOK.Code != http.StatusOK {
		t.Fatalf("verified pp-issue status = %d body=%q", recIssOK.Code, recIssOK.Body.String())
	}

	sig, err := BlindRSAClientFinalize(kp.PublicKey, blindState, recIssOK.Body.Bytes())
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	copy(tok.Authenticator[:], sig)
	authHdr := `PrivateToken token="` + base64.URLEncoding.EncodeToString(tok.MarshalBinary()) + `"`

	// 4. Redeem token on challenged origin request -> 200 OK, X-Flaron-Shield-Status: privacypass=pass!
	reqRedeem := httptest.NewRequest(http.MethodGet, "https://pp.example.com/secret", nil)
	reqRedeem.Header.Set("Accept", "text/html")
	reqRedeem.Header.Set("Authorization", authHdr)
	reqRedeem.RemoteAddr = "203.0.113.88:1234"
	recRedeem := httptest.NewRecorder()
	handler.ServeHTTP(recRedeem, reqRedeem)
	if recRedeem.Code != http.StatusOK || seenShieldStatus != "privacypass=pass" {
		t.Fatalf("Privacy Pass redemption failed: code=%d status=%q", recRedeem.Code, seenShieldStatus)
	}

	// 5. Replaying the same token MUST be rejected and challenged (418)!
	reqReplay := httptest.NewRequest(http.MethodGet, "https://pp.example.com/secret", nil)
	reqReplay.Header.Set("Accept", "text/html")
	reqReplay.Header.Set("Authorization", authHdr)
	reqReplay.RemoteAddr = "203.0.113.88:1234"
	recReplay := httptest.NewRecorder()
	handler.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != 418 {
		t.Fatalf("replayed Privacy Pass token should be challenged (418), got %d", recReplay.Code)
	}
}

func TestShieldV2_ProtoSyncAndPassiveHelpers(t *testing.T) {
	sc := &pb.ShieldConfig{
		Enabled:       true,
		ChallengeMode: ChallengeModePassive,
		PrivacyPass: &pb.ShieldPrivacyPassConfig{
			Enabled:            true,
			SelfIssuerEnabled:  true,
			BatchSize:          5,
			ExternalIssuerUrls: []string{"https://issuer.example.com/.well-known/private-token-issuer-directory"},
		},
		Behavioural: &pb.ShieldBehaviouralConfig{
			Enabled:          true,
			HoneypotEnabled:  true,
			TimingEnabled:    true,
			MinFormDwellMs:   1500,
			EntropyThreshold: 50,
			TorSafeMode:      true,
		},
		FormGate: &pb.ShieldFormGateConfig{
			Enabled:            true,
			DefaultMode:        FormGateInteractive,
			SiteKey:            "sk_1",
			SecretKey:          "sec_1",
			ProtectedPostPaths: []string{"/login", "/api/"},
			TokenTtlSeconds:    180,
		},
	}
	rt := ConfigFromProto("v2.example.com", sc)
	if rt.EffectiveChallengeMode() != ChallengeModePassive {
		t.Fatalf("ChallengeMode = %q", rt.EffectiveChallengeMode())
	}
	if !rt.PrivacyPass.Enabled || !rt.PrivacyPass.SelfIssuer || rt.PrivacyPass.BatchSize != 5 || !rt.PrivacyPass.AllowExternalIssuers {
		t.Fatalf("PrivacyPass mapping failed: %+v", rt.PrivacyPass)
	}
	if !rt.Behavioural.Enabled || !rt.Behavioural.HoneypotEnabled || !rt.Behavioural.TimingEnabled || rt.Behavioural.MinFormDwellMs != 1500 || !rt.Behavioural.TorSafeMode {
		t.Fatalf("Behavioural mapping failed: %+v", rt.Behavioural)
	}
	if !rt.FormGate.Enabled || rt.FormGate.Mode != FormGateInteractive || rt.FormGate.TokenTTL != 180*time.Second {
		t.Fatalf("FormGate mapping failed: %+v", rt.FormGate)
	}

	// SyncIssuerProto round-trip (active + retiring).
	kp1, err := GeneratePrivacyPassKeyPair(time.Now().UTC())
	if err != nil {
		t.Fatalf("gen kp1: %v", err)
	}
	kp2, err := GeneratePrivacyPassKeyPair(time.Now().UTC())
	if err != nil {
		t.Fatalf("gen kp2: %v", err)
	}
	der1, _ := x509.MarshalPKCS8PrivateKey(kp1.PrivateKey)
	der2, _ := x509.MarshalPKCS8PrivateKey(kp2.PrivateKey)
	sh := New(Config{ClusterSecret: []byte("0123456789abcdef0123456789abcdef")})
	if err := sh.SyncPrivacyPassIssuerProto(&pb.ShieldPrivacyPassIssuer{
		KeyId:            "k1",
		RsaPrivateKeyDer: der1,
		CreatedAtUnix:    time.Now().Unix(),
		RetiringKeys: []*pb.ShieldPPKey{
			{
				KeyId:            "k2",
				RsaPrivateKeyDer: der2,
				CreatedAtUnix:    time.Now().Add(-time.Hour).Unix(),
				RetireAtUnix:     time.Now().Add(time.Hour).Unix(),
			},
		},
	}); err != nil {
		t.Fatalf("SyncPrivacyPassIssuerProto: %v", err)
	}
	act, ret := sh.PrivacyPass().IssuerKeys()
	if act == nil || ret == nil || act.TokenKeyID != kp1.TokenKeyID || ret.TokenKeyID != kp2.TokenKeyID {
		t.Fatalf("synced keys mismatch: act=%v ret=%v", act, ret)
	}
	if err := sh.SyncPrivacyPassIssuerProto(nil); err != nil {
		t.Fatalf("SyncPrivacyPassIssuerProto(nil): %v", err)
	}

	// Passive script injector </body> fallback, idempotence, Unwrap, Flush.
	bodyOnly := injectPassiveScriptHTML([]byte("<html><body>hello</body></html>"), "")
	if !strings.Contains(string(bodyOnly), `<script src="/.edge/passive.js" defer></script></body>`) {
		t.Fatalf("body fallback failed: %s", string(bodyOnly))
	}
	if again := injectPassiveScriptHTML(bodyOnly, ""); !bytes.Equal(again, bodyOnly) {
		t.Fatal("injectPassiveScriptHTML should be idempotent")
	}
	rec := httptest.NewRecorder()
	inj := newHTMLScriptInjector(rec, EndpointPassiveJS)
	if inj.Unwrap() != rec {
		t.Fatal("Unwrap mismatch")
	}
	inj.Flush()
	if !matchesProtectedPOSTPath("/api/submit", []string{"/api/"}) || matchesProtectedPOSTPath("/other", []string{"/api/"}) {
		t.Fatal("matchesProtectedPOSTPath prefix check failed")
	}

	// Verify interactive escalation on gate-verify when behavioural score >= 65.
	now := time.Unix(1700002000, 0).UTC()
	st2 := NewStore()
	st2.SyncConfig(&DomainShieldConfig{
		Domain:  "esc.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		Behavioural: BehaviouralConfig{
			Enabled:            true,
			TimingEnabled:      true,
			MinFormDwellMs:     1200,
			HoneypotEnabled:    true,
			RequireInteraction: true,
		},
		FormGate: FormGateConfig{
			Enabled:    true,
			Mode:       FormGateManaged,
			SiteKey:    "sk_esc",
			SiteSecret: "sec_esc",
			Difficulty: 8,
		},
	})
	sh2 := New(Config{
		Store:         st2,
		Themes:        MustNewThemeManager(),
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
		NowFunc:       func() time.Time { return now },
	})
	h2 := sh2.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	reqC := httptest.NewRequest(http.MethodPost, "https://esc.example.com"+EndpointGateChallenge, strings.NewReader(`{"sitekey":"sk_esc"}`))
	reqC.RemoteAddr = "198.51.100.60:1234"
	recC := httptest.NewRecorder()
	h2.ServeHTTP(recC, reqC)
	var chData struct {
		Challenge      string `json:"challenge"`
		ChallengeToken string `json:"challenge_token"`
		Difficulty     uint8  `json:"difficulty"`
		HoneypotField  string `json:"honeypot_field"`
		HoneypotToken  string `json:"honeypot_token"`
	}
	_ = json.Unmarshal(recC.Body.Bytes(), &chData)
	now = now.Add(800 * time.Millisecond) // fast_submit (+30) + synthetic_linear_pointer (+35) = 65 -> interactive!
	sol := solveTestPoWBytes(t, chData.Challenge, chData.Difficulty)
	vReqBody, _ := json.Marshal(gateVerifyRequest{
		SiteKey:        "sk_esc",
		Token:          sol,
		ChallengeToken: chData.ChallengeToken,
		Behavioural: &BehaviouralSummary{
			PointerEvents:         10,
			PointerVarianceBucket: 0,
			DwellMs:               800,
			HoneypotField:         chData.HoneypotField,
			HoneypotToken:         chData.HoneypotToken,
		},
	})
	reqV := httptest.NewRequest(http.MethodPost, "https://esc.example.com"+EndpointGateVerify, bytes.NewReader(vReqBody))
	reqV.RemoteAddr = "198.51.100.60:1234"
	recV := httptest.NewRecorder()
	h2.ServeHTTP(recV, reqV)
	if recV.Code != http.StatusOK || !strings.Contains(recV.Body.String(), `"interactive_required":true`) {
		t.Fatalf("expected interactive_required=true, got %d %s", recV.Code, recV.Body.String())
	}

	// Test standalone ChallengeMiddleware in passive mode (without IngressMiddleware).
	st3 := NewStore()
	st3.SyncConfig(&DomainShieldConfig{
		Domain:        "standalone.example.com",
		Enabled:       true,
		Mode:          ModeEnforce,
		ChallengeMode: ChallengeModePassive,
		PoW:           DomainPoWConfig{Enabled: true, Difficulty: 8},
	})
	sh3 := New(Config{Store: st3, Themes: MustNewThemeManager(), ClusterSecret: []byte("0123456789abcdef0123456789abcdef")})
	h3 := sh3.ChallengeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><head></head><body>ok</body></html>"))
	}))
	reqS := httptest.NewRequest(http.MethodGet, "https://standalone.example.com/", nil)
	reqS.RemoteAddr = "198.51.100.61:1234"
	recS := httptest.NewRecorder()
	h3.ServeHTTP(recS, reqS)
	if recS.Code != http.StatusOK || !strings.Contains(recS.Body.String(), EndpointPassiveJS) {
		t.Fatalf("standalone ChallengeMiddleware passive failed: %d %s", recS.Code, recS.Body.String())
	}
}

func TestFormGate_SecurityHardening_StepUpProofHeadlessSiteKeyUTF8Case(t *testing.T) {
	now := time.Unix(1700003000, 0).UTC()
	st := NewStore()
	st.SyncConfig(&DomainShieldConfig{
		Domain:  "hard.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PoW: DomainPoWConfig{
			Enabled:           true,
			Difficulty:        8,
			HeadlessThreshold: 50,
			HeadlessAction:    HeadlessActionDrop,
			HeadlessPoWBonus:  2,
		},
		Behavioural: BehaviouralConfig{
			Enabled:            true,
			TimingEnabled:      true,
			MinFormDwellMs:     1200,
			HoneypotEnabled:    true,
			RequireInteraction: true,
		},
		FormGate: FormGateConfig{
			Enabled:            true,
			Mode:               FormGateManaged,
			SiteKey:            "sk_hard",
			SiteSecret:         "sec_hard",
			ProtectedPOSTPaths: []string{"/contact"},
			Difficulty:         8,
		},
	})
	sh := New(Config{
		Store:         st,
		Themes:        MustNewThemeManager(),
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
		NowFunc:       func() time.Time { return now },
	})
	h := sh.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Missing sitekey MUST be rejected (403) when SiteKey is configured.
	reqNoSK := httptest.NewRequest(http.MethodPost, "https://hard.example.com"+EndpointGateChallenge, strings.NewReader(`{}`))
	reqNoSK.RemoteAddr = "198.51.100.70:1234"
	recNoSK := httptest.NewRecorder()
	h.ServeHTTP(recNoSK, reqNoSK)
	if recNoSK.Code != http.StatusForbidden {
		t.Fatalf("missing sitekey status = %d, want 403", recNoSK.Code)
	}

	// 2. Spoofed interactive_completed boolean MUST NOT bypass step-up; server-signed step_up_token + bumped PoW succeeds.
	reqC := httptest.NewRequest(http.MethodPost, "https://hard.example.com"+EndpointGateChallenge, strings.NewReader(`{"sitekey":"sk_hard"}`))
	reqC.RemoteAddr = "198.51.100.70:1234"
	recC := httptest.NewRecorder()
	h.ServeHTTP(recC, reqC)
	var chData struct {
		Challenge      string `json:"challenge"`
		ChallengeToken string `json:"challenge_token"`
		Difficulty     uint8  `json:"difficulty"`
		HoneypotField  string `json:"honeypot_field"`
		HoneypotToken  string `json:"honeypot_token"`
	}
	_ = json.Unmarshal(recC.Body.Bytes(), &chData)

	now = now.Add(800 * time.Millisecond) // triggers interactive score=65
	sol1 := solveTestPoWBytes(t, chData.Challenge, chData.Difficulty)
	hasChrome := true
	langCnt, plugCnt, outerW := 2, 3, 1440
	cleanSig := &ClientPoWSignals{HasChrome: &hasChrome, LangCount: &langCnt, PluginCount: &plugCnt, OuterWidth: &outerW, SolveMs: 120}

	// Attempt bypass with raw JSON interactive_completed=true and bogus step_up_token.
	spoofPayload, _ := json.Marshal(map[string]any{
		"sitekey":               "sk_hard",
		"token":                 sol1,
		"challenge_token":       chData.ChallengeToken,
		"interactive_completed": true,
		"step_up_token":         "su1.bogus.sig",
		"signals":               cleanSig,
		"behavioural": map[string]any{
			"pointerEvents":         10,
			"pointerVarianceBucket": 0,
			"dwellMs":               800,
			"honeypotField":         chData.HoneypotField,
			"honeypotToken":         chData.HoneypotToken,
		},
	})
	reqSpoof := httptest.NewRequest(http.MethodPost, "https://hard.example.com"+EndpointGateVerify, bytes.NewReader(spoofPayload))
	reqSpoof.RemoteAddr = "198.51.100.70:1234"
	recSpoof := httptest.NewRecorder()
	h.ServeHTTP(recSpoof, reqSpoof)
	var stepResp struct {
		Verified            bool             `json:"verified"`
		InteractiveRequired bool             `json:"interactive_required"`
		StepUpToken         string           `json:"step_up_token"`
		RetryChallenge      ChallengePayload `json:"retry_challenge"`
	}
	_ = json.Unmarshal(recSpoof.Body.Bytes(), &stepResp)
	if stepResp.Verified || !stepResp.InteractiveRequired || stepResp.StepUpToken == "" || stepResp.RetryChallenge.Difficulty <= chData.Difficulty {
		t.Fatalf("expected server-signed step-up challenge, got %+v", stepResp)
	}

	// Solving the server-issued bumped retry_challenge with valid step_up_token succeeds!
	sol2 := solveTestPoWBytes(t, stepResp.RetryChallenge.Challenge, stepResp.RetryChallenge.Difficulty)
	stepOKBody, _ := json.Marshal(gateVerifyRequest{
		SiteKey:        "sk_hard",
		Token:          sol2,
		ChallengeToken: stepResp.RetryChallenge.ChallengeToken,
		StepUpToken:    stepResp.StepUpToken,
		Signals:        cleanSig,
		Behavioural: &BehaviouralSummary{
			PointerEvents:         10,
			PointerVarianceBucket: 0,
			DwellMs:               800,
			HoneypotField:         chData.HoneypotField,
			HoneypotToken:         chData.HoneypotToken,
		},
	})
	reqStepOK := httptest.NewRequest(http.MethodPost, "https://hard.example.com"+EndpointGateVerify, bytes.NewReader(stepOKBody))
	reqStepOK.RemoteAddr = "198.51.100.70:1234"
	recStepOK := httptest.NewRecorder()
	h.ServeHTTP(recStepOK, reqStepOK)
	if recStepOK.Code != http.StatusOK || !strings.Contains(recStepOK.Body.String(), `"verified":true`) {
		t.Fatalf("valid server-signed step-up should succeed, got %d %s", recStepOK.Code, recStepOK.Body.String())
	}

	// 3. Headless webdriver drop MUST enforce via combinedScore even when behavioural signals are clean.
	reqC2 := httptest.NewRequest(http.MethodPost, "https://hard.example.com"+EndpointGateChallenge, strings.NewReader(`{"sitekey":"sk_hard"}`))
	reqC2.RemoteAddr = "198.51.100.71:1234"
	recC2 := httptest.NewRecorder()
	h.ServeHTTP(recC2, reqC2)
	var ch2 struct {
		Challenge      string `json:"challenge"`
		ChallengeToken string `json:"challenge_token"`
		Difficulty     uint8  `json:"difficulty"`
		HoneypotField  string `json:"honeypot_field"`
		HoneypotToken  string `json:"honeypot_token"`
	}
	_ = json.Unmarshal(recC2.Body.Bytes(), &ch2)
	now = now.Add(2 * time.Second)
	solH := solveTestPoWBytes(t, ch2.Challenge, ch2.Difficulty)
	botBody, _ := json.Marshal(gateVerifyRequest{
		SiteKey:        "sk_hard",
		Token:          solH,
		ChallengeToken: ch2.ChallengeToken,
		Signals:        &ClientPoWSignals{Webdriver: true, SolveMs: 120},
		Behavioural: &BehaviouralSummary{
			PointerEvents:         12,
			PointerVarianceBucket: 2,
			DwellMs:               2000,
			HoneypotField:         ch2.HoneypotField,
			HoneypotToken:         ch2.HoneypotToken,
		},
	})
	reqBot := httptest.NewRequest(http.MethodPost, "https://hard.example.com"+EndpointGateVerify, bytes.NewReader(botBody))
	reqBot.RemoteAddr = "198.51.100.71:1234"
	recBot := httptest.NewRecorder()
	h.ServeHTTP(recBot, reqBot)
	if recBot.Code != http.StatusForbidden {
		t.Fatalf("webdriver headless drop should return 403, got %d %s", recBot.Code, recBot.Body.String())
	}

	// 4. Case-insensitive protected POST path matching.
	if !matchesProtectedPOSTPath("/CONTACT", []string{"/contact"}) {
		t.Fatal("expected case-insensitive protected POST path match")
	}

	// 5. UTF-8-safe ASCII case folding in injectPassiveScriptHTML (Turkish İ expands under bytes.ToLower).
	turkishHTML := []byte("<html><head><title>\u0130stanbul \u0130\u0130</title></HEAD><body>hi</body></html>")
	injected := injectPassiveScriptHTML(turkishHTML, "")
	if !strings.Contains(string(injected), `<title>İstanbul İİ</title><script src="/.edge/passive.js" defer></script></HEAD>`) {
		t.Fatalf("UTF-8 injection corrupted HTML: %s", string(injected))
	}
}

func TestFormGate_ChallengeIncludesMinDwellMs(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		beh  BehaviouralConfig
		want int64
	}{
		{
			name: "timing disabled returns 0",
			beh:  BehaviouralConfig{Enabled: true, TimingEnabled: false, MinFormDwellMs: 0},
			want: 0,
		},
		{
			name: "behavioural disabled returns 0",
			beh:  BehaviouralConfig{Enabled: false, TimingEnabled: true, MinFormDwellMs: 1500},
			want: 0,
		},
		{
			name: "timing enabled uses default 1200ms",
			beh:  BehaviouralConfig{Enabled: true, TimingEnabled: true, MinFormDwellMs: 0},
			want: defaultMinFormDwellMs,
		},
		{
			name: "custom min dwell returned",
			beh:  BehaviouralConfig{Enabled: true, TimingEnabled: true, MinFormDwellMs: 1500},
			want: 1500,
		},
		{
			name: "positive min dwell implies timing active",
			beh:  BehaviouralConfig{Enabled: true, TimingEnabled: false, MinFormDwellMs: 900},
			want: 900,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore()
			store.SyncConfig(&DomainShieldConfig{
				Domain:      "dwell.example.com",
				Enabled:     true,
				Mode:        ModeEnforce,
				Behavioural: tc.beh,
				FormGate: FormGateConfig{
					Enabled:    true,
					Mode:       FormGateManaged,
					SiteKey:    "sk_dwell",
					SiteSecret: "ss_dwell",
				},
			})
			s := New(Config{
				Store:         store,
				ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
				NowFunc:       func() time.Time { return now },
			})
			h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodPost, "https://dwell.example.com"+EndpointGateChallenge, strings.NewReader(`{"sitekey":"sk_dwell"}`))
			req.RemoteAddr = "198.51.100.88:1234"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("gate-challenge status = %d body=%s", rec.Code, rec.Body.String())
			}
			var body struct {
				MinDwellMs *int64 `json:"min_dwell_ms"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode gate-challenge: %v", err)
			}
			if body.MinDwellMs == nil {
				t.Fatalf("missing min_dwell_ms in response: %s", rec.Body.String())
			}
			if *body.MinDwellMs != tc.want {
				t.Fatalf("min_dwell_ms = %d, want %d", *body.MinDwellMs, tc.want)
			}
		})
	}
}

func TestGateJSNodeSuite(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping gate_test.mjs")
	}
	scriptPath := filepath.Join("assets", "gate_test.mjs")
	cmd := exec.Command(nodePath, "--test", scriptPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node --test %s failed: %v\n%s", scriptPath, err, string(out))
	}
}
