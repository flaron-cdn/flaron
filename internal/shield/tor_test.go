package shield

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestShield_TorExitPolicies_AndRFPTolerance(t *testing.T) {
	// 1. RFP tolerance unit verification: Tor Browser RFP signals (software WebGL,
	//    empty plugins, letterboxed viewport) must score 0 when torRFPTolerance=true,
	//    while webdriver=true still scores >= 55!
	zero := 0
	one := 1
	torBrowserSig := &ClientPoWSignals{
		Webdriver:     false,
		WebGLRenderer: "Mesa/X.org llvmpipe",
		PluginCount:   &zero,
		LangCount:     &one,
		OuterWidth:    &zero,
		ScreenMatch:   true,
	}
	ua := "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"

	strictAssess := EvaluateHeadlessSignalsWithOptions(torBrowserSig, ua, 16, 500, false)
	if strictAssess.Score < 60 {
		t.Fatalf("expected non-RFP-tolerant score >= 60 for Tor Browser signals, got %d (%v)", strictAssess.Score, strictAssess.Signals)
	}
	torAssess := EvaluateHeadlessSignalsWithOptions(torBrowserSig, ua, 16, 500, true)
	if torAssess.Score != 0 {
		t.Fatalf("expected RFP-tolerant score == 0 for genuine Tor Browser signals, got %d (%v)", torAssess.Score, torAssess.Signals)
	}

	botSig := *torBrowserSig
	botSig.Webdriver = true
	botAssess := EvaluateHeadlessSignalsWithOptions(&botSig, ua, 16, 500, true)
	if botAssess.Score < 55 {
		t.Fatalf("expected webdriver bot to remain penalized even with RFP tolerance, got %d", botAssess.Score)
	}

	// 2. Tor exit policies in IngressMiddleware: block, allow (bypass PoW), challenge, rate_limit_rpm.
	store := NewStore()
	sh := New(Config{
		Store:         store,
		ClusterSecret: []byte("shield-tor-test-secret-0123456789"),
	})
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := sh.IngressMiddleware(okHandler)

	// Policy: block -> 403 for X-Flaron-Tor: exit.
	store.SyncConfig(&DomainShieldConfig{
		Domain:        "block.example.test",
		Enabled:       true,
		Mode:          ModeEnforce,
		TorExitPolicy: TorPolicyBlock,
	})
	reqBlock := httptest.NewRequest(http.MethodGet, "https://block.example.test/", nil)
	reqBlock.Header.Set(HeaderFlaronTor, "exit")
	recBlock := httptest.NewRecorder()
	h.ServeHTTP(recBlock, reqBlock)
	if recBlock.Code != http.StatusForbidden {
		t.Fatalf("tor_exit_policy=block: want 403, got %d", recBlock.Code)
	}

	// Policy: allow -> bypasses pre-cache PoW for Tor exit while regular IP still gets 418.
	store.SyncConfig(&DomainShieldConfig{
		Domain:        "allow.example.test",
		Enabled:       true,
		Mode:          ModeEnforce,
		TorExitPolicy: TorPolicyAllow,
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           16,
			ChallengeBeforeCache: true,
		},
	})
	reqAllowTor := httptest.NewRequest(http.MethodGet, "https://allow.example.test/page", nil)
	reqAllowTor.Header.Set(HeaderFlaronTor, "exit")
	recAllowTor := httptest.NewRecorder()
	h.ServeHTTP(recAllowTor, reqAllowTor)
	if recAllowTor.Code != http.StatusOK {
		t.Fatalf("tor_exit_policy=allow: want 200 (PoW bypass), got %d", recAllowTor.Code)
	}
	recRegular := httptest.NewRecorder()
	h.ServeHTTP(recRegular, httptest.NewRequest(http.MethodGet, "https://allow.example.test/page", nil))
	if recRegular.Code != 418 {
		t.Fatalf("regular visitor on allow.example.test: want 418, got %d", recRegular.Code)
	}

	// Policy: tor_rate_limit_rpm=2 -> 3rd request from same exit IP returns 429.
	store.SyncConfig(&DomainShieldConfig{
		Domain:          "rl.example.test",
		Enabled:         true,
		Mode:            ModeEnforce,
		TorExitPolicy:   TorPolicyRateLimit,
		TorRateLimitRPM: 2,
	})
	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://rl.example.test/feed", nil)
		req.RemoteAddr = "198.51.100.55:12345"
		req.Header.Set(HeaderFlaronTor, "exit")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		want := http.StatusOK
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("tor_rate_limit_rpm iter %d: want %d, got %d", i, want, rec.Code)
		}
	}

	// Policy: tor_pow_difficulty override on effectivePoWDifficulty.
	cfgDiff := &DomainShieldConfig{
		Domain:           "diff.example.test",
		Enabled:          true,
		PoW:              DomainPoWConfig{Enabled: true, Difficulty: 20},
		TorPoWDifficulty: 14,
	}
	reqTorDiff := httptest.NewRequest(http.MethodGet, "https://diff.example.test/", nil)
	reqTorDiff.Header.Set(HeaderFlaronTor, "exit")
	if got := sh.effectivePoWDifficulty(reqTorDiff, "diff.example.test", "diff.example.test", "198.51.100.55", RequestMeta{}, cfgDiff); got != 14 {
		t.Fatalf("TorPoWDifficulty override: want 14, got %d", got)
	}
}
