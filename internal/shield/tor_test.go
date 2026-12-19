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

func TestShield_TorAllow_BypassPoWAndRateLimit_OnionAndExit(t *testing.T) {
	store := NewStore()
	sh := New(Config{
		Store:         store,
		ClusterSecret: []byte("shield-tor-allow-test-secret-0123"),
	})

	var lastShieldStatus string
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastShieldStatus = r.Header.Get(HeaderShieldStatus)
		w.WriteHeader(http.StatusOK)
	})
	fullPipeline := sh.IngressMiddleware(sh.ChallengeMiddleware(okHandler))

	// 1. X-Flaron-Tor: onion + TorPolicyAllow (TorRateLimitRPM=0) bypasses BOTH
	//    pre-cache and post-cache PoW AND tight generic per-IP rate limiting on 127.0.0.1.
	for _, preCache := range []bool{true, false} {
		dom := "onion-post.example.test"
		if preCache {
			dom = "onion-pre.example.test"
		}
		store.SyncConfig(&DomainShieldConfig{
			Domain:        dom,
			Enabled:       true,
			Mode:          ModeEnforce,
			TorExitPolicy: TorPolicyAllow,
			PoW: DomainPoWConfig{
				Enabled:              true,
				Difficulty:           16,
				ChallengeBeforeCache: preCache,
			},
			RateLimit: RateLimitConfig{
				Enabled:     true,
				PerIPRPS:    0.1,
				PerIPBurst:  1,
				GlobalRPS:   0.1,
				GlobalBurst: 1,
			},
		})
		for i := 1; i <= 5; i++ {
			lastShieldStatus = ""
			req := httptest.NewRequest(http.MethodGet, "https://"+dom+"/article", nil)
			req.RemoteAddr = "127.0.0.1:41000"
			req.Header.Set(HeaderFlaronTor, "onion")
			rec := httptest.NewRecorder()
			fullPipeline.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("onion allow (preCache=%v) iter %d: want 200, got %d", preCache, i, rec.Code)
			}
			if lastShieldStatus != "exempt=tor_onion_allow" {
				t.Fatalf("onion allow (preCache=%v) iter %d: %s = %q, want exempt=tor_onion_allow", preCache, i, HeaderShieldStatus, lastShieldStatus)
			}
		}
		// Regular clearnet visitor on the same domain still gets 418/429.
		recReg := httptest.NewRecorder()
		reqReg := httptest.NewRequest(http.MethodGet, "https://"+dom+"/article", nil)
		reqReg.RemoteAddr = "203.0.113.9:1234"
		fullPipeline.ServeHTTP(recReg, reqReg)
		if recReg.Code != 418 {
			t.Fatalf("regular visitor on %s: want 418, got %d", dom, recReg.Code)
		}
	}

	// 2. X-Flaron-Tor: exit + TorPolicyAllow (TorRateLimitRPM=0) bypasses PoW AND generic per-IP RL.
	store.SyncConfig(&DomainShieldConfig{
		Domain:        "exit-allow.example.test",
		Enabled:       true,
		Mode:          ModeEnforce,
		TorExitPolicy: TorPolicyAllow,
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           16,
			ChallengeBeforeCache: false,
		},
		RateLimit: RateLimitConfig{
			Enabled:    true,
			PerIPRPS:   0.1,
			PerIPBurst: 1,
		},
	})
	for i := 1; i <= 4; i++ {
		lastShieldStatus = ""
		req := httptest.NewRequest(http.MethodGet, "https://exit-allow.example.test/page", nil)
		req.RemoteAddr = "198.51.100.88:5555"
		req.Header.Set(HeaderFlaronTor, "exit")
		rec := httptest.NewRecorder()
		fullPipeline.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("exit allow (RPM=0) iter %d: want 200, got %d", i, rec.Code)
		}
		if lastShieldStatus != "exempt=tor_exit_allow" {
			t.Fatalf("exit allow iter %d: %s = %q, want exempt=tor_exit_allow", i, HeaderShieldStatus, lastShieldStatus)
		}
	}

	// 3. X-Flaron-Tor: exit + TorPolicyAllow + TorRateLimitRPM=3 overrides tighter generic per-IP RL (burst=1)
	//    while enforcing the dedicated Tor RPM cap on the 4th request.
	store.SyncConfig(&DomainShieldConfig{
		Domain:          "exit-allow-rpm.example.test",
		Enabled:         true,
		Mode:            ModeEnforce,
		TorExitPolicy:   TorPolicyAllow,
		TorRateLimitRPM: 3,
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           16,
			ChallengeBeforeCache: true,
		},
		RateLimit: RateLimitConfig{
			Enabled:    true,
			PerIPRPS:   0.1,
			PerIPBurst: 1,
		},
	})
	for i := 1; i <= 4; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://exit-allow-rpm.example.test/page", nil)
		req.RemoteAddr = "198.51.100.99:5555"
		req.Header.Set(HeaderFlaronTor, "exit")
		rec := httptest.NewRecorder()
		fullPipeline.ServeHTTP(rec, req)
		want := http.StatusOK
		if i == 4 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("exit allow (RPM=3) iter %d: want %d, got %d", i, want, rec.Code)
		}
	}

	// 4. X-Flaron-Tor: onion + TorPolicyBlock is NOT blocked (block applies strictly to clearnet exits).
	store.SyncConfig(&DomainShieldConfig{
		Domain:        "block-exits-only.example.test",
		Enabled:       true,
		Mode:          ModeEnforce,
		TorExitPolicy: TorPolicyBlock,
	})
	reqOnionOnBlock := httptest.NewRequest(http.MethodGet, "https://block-exits-only.example.test/", nil)
	reqOnionOnBlock.RemoteAddr = "127.0.0.1:42000"
	reqOnionOnBlock.Header.Set(HeaderFlaronTor, "onion")
	recOnionOnBlock := httptest.NewRecorder()
	fullPipeline.ServeHTTP(recOnionOnBlock, reqOnionOnBlock)
	if recOnionOnBlock.Code != http.StatusOK {
		t.Fatalf("onion on tor_exit_policy=block: want 200 (never drop .onion), got %d", recOnionOnBlock.Code)
	}
	reqExitOnBlock := httptest.NewRequest(http.MethodGet, "https://block-exits-only.example.test/", nil)
	reqExitOnBlock.RemoteAddr = "198.51.100.44:1234"
	reqExitOnBlock.Header.Set(HeaderFlaronTor, "exit")
	recExitOnBlock := httptest.NewRecorder()
	fullPipeline.ServeHTTP(recExitOnBlock, reqExitOnBlock)
	if recExitOnBlock.Code != http.StatusForbidden {
		t.Fatalf("exit on tor_exit_policy=block: want 403, got %d", recExitOnBlock.Code)
	}
}
