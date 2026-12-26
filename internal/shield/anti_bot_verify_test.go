package shield

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
)

func TestDropAIScrapers_MetaWebindexerAndStealthIPv6(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:          "example.com",
		Enabled:         true,
		Mode:            ModeEnforce,
		DropAIScrapers:  true,
		AllowCIDRs:      []string{"2a03:2880:9999::/48"},
		AllowUserAgents: []string{"TrustedPartnerBot/1.0"},
		PoW: DomainPoWConfig{
			Enabled:    true,
			Difficulty: 8,
		},
	})
	compileDomainShieldConfig(mustGetConfig(t, store, "example.com"))

	sh := New(Config{
		Store:         store,
		ClusterSecret: []byte("test-secret-0123456789abcdef"),
	})
	h := sh.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. meta-webindexer UA token dropped on regular page AND at /.edge/challenge & /.edge/verify-challenge.
	metaWebindexerUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 (compatible; meta-webindexer/1.1)"
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/post/1"},
		{http.MethodPost, EndpointMakeChallenge},
		{http.MethodPost, EndpointVerifyChallenge},
	} {
		req := httptest.NewRequest(tc.method, "https://example.com"+tc.path, bytes.NewReader([]byte(`{}`)))
		req.Host = "example.com"
		req.RemoteAddr = "203.0.113.10:443"
		req.Header.Set("User-Agent", metaWebindexerUA)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with meta-webindexer: want 403, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. Meta IPv6 stealth crawler spoofing Chrome/159.0.0.0 (no bot token) dropped as ai_scraper:meta-stealth.
	stealthReq := httptest.NewRequest(http.MethodGet, "https://example.com/post/2", nil)
	stealthReq.Host = "example.com"
	stealthReq.RemoteAddr = "[2a03:2880:15ff:43::]:443"
	stealthReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36")
	cfg, _ := store.Get("example.com")
	cls := Classify(stealthReq, cfg)
	if !cls.Drop || cls.DropReason != "ai_scraper:meta-stealth" {
		t.Fatalf("expected ai_scraper:meta-stealth drop, got %+v", cls)
	}

	// 3. facebookexternalhit / WhatsApp preview from 2a03:2880:: is NOT dropped as meta-stealth,
	//    while spoofing those tokens mid-string inside a Chrome UA IS still dropped.
	for _, previewUA := range []string{
		"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
		"WhatsApp/2.25.1 i",
	} {
		pReq := httptest.NewRequest(http.MethodGet, "https://example.com/post/3", nil)
		pReq.Host = "example.com"
		pReq.RemoteAddr = "[2a03:2880:15ff:43::]:443"
		pReq.Header.Set("User-Agent", previewUA)
		pCls := Classify(pReq, cfg)
		if pCls.Drop {
			t.Fatalf("preview UA %q should not be dropped, got %+v", previewUA, pCls)
		}
	}
	spoofPreviewReq := httptest.NewRequest(http.MethodGet, "https://example.com/post/3b", nil)
	spoofPreviewReq.Host = "example.com"
	spoofPreviewReq.RemoteAddr = "[2a03:2880:15ff:43::]:443"
	spoofPreviewReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/159.0.0.0 Safari/537.36 whatsapp")
	if c := Classify(spoofPreviewReq, cfg); !c.Drop || c.DropReason != "ai_scraper:meta-stealth" {
		t.Fatalf("spoofed substring whatsapp from meta IPv6 should drop, got %+v", c)
	}

	// 4. AllowCIDRs and AllowUserAgents take precedence over meta-stealth.
	cidrReq := httptest.NewRequest(http.MethodGet, "https://example.com/post/4", nil)
	cidrReq.Host = "example.com"
	cidrReq.RemoteAddr = "[2a03:2880:9999::1]:443"
	cidrReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/159.0.0.0 Safari/537.36")
	if c := Classify(cidrReq, cfg); c.Drop || !c.ExemptPoW {
		t.Fatalf("AllowCIDRs should exempt meta-stealth, got %+v", c)
	}
	uaReq := httptest.NewRequest(http.MethodGet, "https://example.com/post/5", nil)
	uaReq.Host = "example.com"
	uaReq.RemoteAddr = "[2a03:2880:15ff:43::]:443"
	uaReq.Header.Set("User-Agent", "TrustedPartnerBot/1.0")
	if c := Classify(uaReq, cfg); c.Drop || !c.ExemptPoW {
		t.Fatalf("AllowUserAgents should exempt meta-stealth, got %+v", c)
	}
}

func TestVerifyChallenge_RejectsBotsAndSpoofedClients(t *testing.T) {
	now := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	makeServer := func(mode string, headlessAction string, ja4 string) http.Handler {
		store := NewStore()
		store.SyncConfig(&DomainShieldConfig{
			Domain:              "example.com",
			Enabled:             true,
			Mode:                mode,
			DropAIScrapers:      false, // isolate verify-challenge UA-class enforcement
			ExemptNonGetFromPoW: true,  // ensure POST non_get exemption does NOT bypass bot rejection at /.edge/*
			PoW: DomainPoWConfig{
				Enabled:           true,
				Difficulty:        8,
				HeadlessThreshold: 60,
				HeadlessAction:    headlessAction,
			},
		})
		sh := New(Config{
			Store:         store,
			ClusterSecret: []byte("test-secret-0123456789abcdef"),
			NowFunc:       func() time.Time { return now },
			RequestMetaProvider: func(r *http.Request) RequestMeta {
				return RequestMeta{JA4: ja4}
			},
		})
		return sh.IngressMiddleware(sh.ChallengeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})))
	}

	solve := func(t *testing.T, h http.Handler, ua, proto, secCH string, sig *ClientPoWSignals) *httptest.ResponseRecorder {
		t.Helper()
		mkReq := httptest.NewRequest(http.MethodPost, "https://example.com"+EndpointMakeChallenge, nil)
		mkReq.Host = "example.com"
		mkReq.RemoteAddr = "198.51.100.42:1234"
		mkReq.Proto = proto
		mkReq.Header.Set("User-Agent", ua)
		if secCH != "" {
			mkReq.Header.Set("Sec-CH-UA", secCH)
		}
		mkRec := httptest.NewRecorder()
		h.ServeHTTP(mkRec, mkReq)
		if mkRec.Code != http.StatusOK {
			t.Fatalf("make-challenge: want 200, got %d %s", mkRec.Code, mkRec.Body.String())
		}
		var payload ChallengePayload
		if err := json.Unmarshal(mkRec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		sol := solvePoWForTest(t, payload.Challenge, payload.Difficulty)
		body, _ := json.Marshal(verifyChallengeRequest{
			Token:          sol,
			ChallengeToken: payload.ChallengeToken,
			Signals:        sig,
		})
		vReq := httptest.NewRequest(http.MethodPost, "https://example.com"+EndpointVerifyChallenge, bytes.NewReader(body))
		vReq.Host = "example.com"
		vReq.RemoteAddr = "198.51.100.42:1234"
		vReq.Proto = proto
		vReq.Header.Set("User-Agent", ua)
		if secCH != "" {
			vReq.Header.Set("Sec-CH-UA", secCH)
		}
		vRec := httptest.NewRecorder()
		h.ServeHTTP(vRec, vReq)
		return vRec
	}

	hasChromeTrue := true
	one := 1
	cleanSig := &ClientPoWSignals{
		HasChrome:   &hasChromeTrue,
		LangCount:   &one,
		PluginCount: &one,
		OuterWidth:  &one,
		SolveMs:     200,
	}
	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	badJA4 := "t13d0312h1_abc123_def456" // non-h2 ALPN & <=4 ciphers -> ja4_ua_mismatch

	hEnforceLog := makeServer(ModeEnforce, HeadlessActionLog, "")
	hEnforceBadJA4 := makeServer(ModeEnforce, HeadlessActionLog, badJA4)

	// 1. known_bot, cli_library, and empty UA rejected (403) at /.edge/challenge AND /.edge/verify-challenge.
	for _, botUA := range []string{
		"Mozilla/5.0 (compatible; meta-webindexer/1.1)",
		"curl/8.7.1",
		"",
	} {
		mkBot := httptest.NewRequest(http.MethodPost, "https://example.com"+EndpointMakeChallenge, nil)
		mkBot.Host = "example.com"
		mkBot.RemoteAddr = "198.51.100.42:1234"
		mkBot.Proto = "HTTP/2.0"
		if botUA != "" {
			mkBot.Header.Set("User-Agent", botUA)
		}
		mkRec := httptest.NewRecorder()
		hEnforceLog.ServeHTTP(mkRec, mkBot)
		if mkRec.Code != http.StatusForbidden {
			t.Fatalf("make-challenge for %q should return 403, got %d %s", botUA, mkRec.Code, mkRec.Body.String())
		}
	}

	// Verify-challenge also rejects known_bot/cli_library/empty directly (using a valid challenge token).
	mintWithUA := func(ua string) ChallengePayload {
		mkReq := httptest.NewRequest(http.MethodPost, "https://example.com"+EndpointMakeChallenge, nil)
		mkReq.Host = "example.com"
		mkReq.RemoteAddr = "198.51.100.42:1234"
		mkReq.Proto = "HTTP/2.0"
		mkReq.Header.Set("User-Agent", ua)
		mkReq.Header.Set("Sec-CH-UA", `"Chromium";v="131"`)
		mkRec := httptest.NewRecorder()
		hEnforceLog.ServeHTTP(mkRec, mkReq)
		if mkRec.Code != http.StatusOK {
			t.Fatalf("mint chrome challenge failed: %d %s", mkRec.Code, mkRec.Body.String())
		}
		var p ChallengePayload
		_ = json.Unmarshal(mkRec.Body.Bytes(), &p)
		return p
	}
	for _, botUA := range []string{
		"Mozilla/5.0 (compatible; meta-webindexer/1.1)",
		"curl/8.7.1",
		"",
	} {
		p := mintWithUA(chromeUA)
		sol := solvePoWForTest(t, p.Challenge, p.Difficulty)
		body, _ := json.Marshal(verifyChallengeRequest{Token: sol, ChallengeToken: p.ChallengeToken, Signals: cleanSig})
		vReq := httptest.NewRequest(http.MethodPost, "https://example.com"+EndpointVerifyChallenge, bytes.NewReader(body))
		vReq.Host = "example.com"
		vReq.RemoteAddr = "198.51.100.42:1234"
		vReq.Proto = "HTTP/2.0"
		if botUA != "" {
			vReq.Header.Set("User-Agent", botUA)
		}
		vRec := httptest.NewRecorder()
		hEnforceLog.ServeHTTP(vRec, vReq)
		// Note: UA-family mismatch may return 403 invalid_solution; either way NO cookie issued.
		if vRec.Code != http.StatusForbidden || len(vRec.Result().Cookies()) != 0 {
			t.Fatalf("verify-challenge for %q should return 403 with no cookie, got %d cookies=%d", botUA, vRec.Code, len(vRec.Result().Cookies()))
		}
	}

	// 3. spoofed + software_webgl (score 35 < 60, HeadlessActionLog) rejected (403, no cookie).
	rSpoofHeadless := solve(t, hEnforceBadJA4, chromeUA, "HTTP/1.1", "", &ClientPoWSignals{
		WebGLRenderer: "SwiftShader",
		HasChrome:     &hasChromeTrue,
		LangCount:     &one,
		PluginCount:   &one,
		OuterWidth:    &one,
		SolveMs:       200,
	})
	if rSpoofHeadless.Code != http.StatusForbidden || len(rSpoofHeadless.Result().Cookies()) != 0 {
		t.Fatalf("spoofed + software_webgl should be rejected with 403, got %d cookies=%d body=%s", rSpoofHeadless.Code, len(rSpoofHeadless.Result().Cookies()), rSpoofHeadless.Body.String())
	}

	// 4. spoofed with missing_sec_ch_ua + ja4_ua_mismatch (even with clean JS signals) rejected (403).
	rSpoofHeader := solve(t, hEnforceBadJA4, chromeUA, "HTTP/2.0", "", cleanSig)
	if rSpoofHeader.Code != http.StatusForbidden || len(rSpoofHeader.Result().Cookies()) != 0 {
		t.Fatalf("spoofed missing_sec_ch_ua + ja4_ua_mismatch should be rejected with 403, got %d cookies=%d", rSpoofHeader.Code, len(rSpoofHeader.Result().Cookies()))
	}

	// 5. Real Chrome over HTTP/1.1 corporate proxy (Sec-CH-UA present, clean JS signals) STILL passes!
	rProxy := solve(t, hEnforceBadJA4, chromeUA, "HTTP/1.1", `"Chromium";v="131"`, cleanSig)
	if rProxy.Code != http.StatusOK || len(rProxy.Result().Cookies()) == 0 {
		t.Fatalf("real Chrome behind HTTP/1.1 proxy should pass, got %d body=%s", rProxy.Code, rProxy.Body.String())
	}

	// 6. webdriver alone scores 65 >= 60 and triggers HeadlessActionDrop.
	hEnforceDrop := makeServer(ModeEnforce, HeadlessActionDrop, "")
	wdAssess := EvaluateHeadlessSignals(&ClientPoWSignals{Webdriver: true, HasChrome: &hasChromeTrue, LangCount: &one, PluginCount: &one, OuterWidth: &one, SolveMs: 200}, chromeUA)
	if wdAssess.Score < defaultHeadlessThreshold {
		t.Fatalf("expected webdriver alone score >= %d, got %d", defaultHeadlessThreshold, wdAssess.Score)
	}
	rWD := solve(t, hEnforceDrop, chromeUA, "HTTP/2.0", `"Chromium";v="131"`, &ClientPoWSignals{
		Webdriver:   true,
		HasChrome:   &hasChromeTrue,
		LangCount:   &one,
		PluginCount: &one,
		OuterWidth:  &one,
		SolveMs:     200,
	})
	if rWD.Code != http.StatusForbidden {
		t.Fatalf("webdriver alone under HeadlessActionDrop should return 403, got %d body=%s", rWD.Code, rWD.Body.String())
	}

	// 7. Monitor mode logs without returning 403.
	hMonitor := makeServer(ModeMonitor, HeadlessActionLog, "")
	rMon := solve(t, hMonitor, "Mozilla/5.0 (compatible; meta-webindexer/1.1)", "HTTP/2.0", "", cleanSig)
	if rMon.Code != http.StatusOK {
		t.Fatalf("monitor mode should not return 403, got %d body=%s", rMon.Code, rMon.Body.String())
	}

	// 8. Verify analytics classifies meta-webindexer as known_bot.
	if cls := analytics.ClassifyUA("Mozilla/5.0 (compatible; meta-webindexer/1.1)", nil, "HTTP/2.0", ""); cls.Class != analytics.UAClassKnownBot {
		t.Fatalf("expected meta-webindexer classified as known_bot, got %+v", cls)
	}
}

func mustGetConfig(t *testing.T, s *Store, domain string) *DomainShieldConfig {
	t.Helper()
	cfg, ok := s.Get(domain)
	if !ok {
		t.Fatalf("config missing for %s", domain)
	}
	return cfg
}
