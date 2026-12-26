package shield

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
)

func solvePoWForTest(t *testing.T, challengeHex string, difficulty uint8) string {
	t.Helper()
	prefix, err := hex.DecodeString(challengeHex)
	if err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	buf := make([]byte, len(prefix)+8)
	copy(buf, prefix)
	for nonce := uint64(0); nonce < 10_000_000; nonce++ {
		for i := 0; i < 8; i++ {
			buf[len(prefix)+i] = byte(nonce >> (i * 8))
		}
		sum := sha256.Sum256(buf)
		if LeadingZeroBits(sum[:]) >= int(difficulty) {
			return hex.EncodeToString(buf)
		}
	}
	t.Fatalf("failed to solve difficulty %d", difficulty)
	return ""
}

func TestEvaluateHeadlessSignals(t *testing.T) {
	hasChromeFalse := false
	hasChromeTrue := true
	zero := 0
	two := 2
	w1280 := 1280

	chromeUA := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36"

	// Real browser -> low score (0).
	human := EvaluateHeadlessSignals(&ClientPoWSignals{
		Webdriver:     false,
		WebGLRenderer: "ANGLE (Apple, Apple M2, OpenGL 4.1)",
		HasChrome:     &hasChromeTrue,
		LangCount:     &two,
		PluginCount:   &two,
		OuterWidth:    &w1280,
		SolveMs:       450,
		HashRate:      200_000,
	}, chromeUA)
	if human.Score != 0 || len(human.Signals) != 0 {
		t.Fatalf("human browser scored non-zero: %+v", human)
	}

	// Headless Playwright/Puppeteer -> high score (>= 90).
	bot := EvaluateHeadlessSignals(&ClientPoWSignals{
		Webdriver:     true,
		WebGLRenderer: "Google SwiftShader",
		HasChrome:     &hasChromeFalse,
		LangCount:     &zero,
		PluginCount:   &zero,
		OuterWidth:    &zero,
		SolveMs:       5,
		HashRate:      10_000_000,
	}, chromeUA)
	if bot.Score < 90 || len(bot.Signals) < 5 {
		t.Fatalf("headless bot scored too low: %+v", bot)
	}
}

func TestHeadlessActions_DropAndBumpPoW_AndCookieBinding(t *testing.T) {
	now := time.Date(2026, 4, 15, 16, 0, 0, 0, time.UTC)
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PoW: DomainPoWConfig{
			Enabled:           true,
			Difficulty:        8,
			CookieBinding:     CookieBindASN,
			HeadlessThreshold: 60,
			HeadlessAction:    HeadlessActionDrop,
		},
	})

	eng := analytics.New(analytics.Config{NodeID: "edge-01"})
	eng.SetNow(now)

	sh := New(Config{
		Store:         store,
		ClusterSecret: []byte("test-secret-0123456789abcdef"),
		NowFunc:       func() time.Time { return now },
	})

	handler := analytics.Middleware(eng, sh.IngressMiddleware(sh.ChallengeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))))

	// 1. Make challenge with ASN AS64500.
	mkReq := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/challenge", nil)
	mkReq.Host = "example.com"
	mkReq.RemoteAddr = "198.51.100.10:1234"
	mkReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
	mkReq.Header.Set("X-Geo-ASN", "AS64500")
	mkRec := httptest.NewRecorder()
	handler.ServeHTTP(mkRec, mkReq)
	if mkRec.Code != http.StatusOK {
		t.Fatalf("make-challenge: %d %s", mkRec.Code, mkRec.Body.String())
	}
	var payload ChallengePayload
	_ = json.Unmarshal(mkRec.Body.Bytes(), &payload)
	sol := solvePoWForTest(t, payload.Challenge, payload.Difficulty)

	// 2. Submit solution with headless signals -> HeadlessActionDrop rejects with 403!
	zero := 0
	hasChromeFalse := false
	verifyBody, _ := json.Marshal(verifyChallengeRequest{
		Token:          sol,
		ChallengeToken: payload.ChallengeToken,
		Signals: &ClientPoWSignals{
			Webdriver:     true,
			WebGLRenderer: "SwiftShader",
			HasChrome:     &hasChromeFalse,
			OuterWidth:    &zero,
			SolveMs:       120,
		},
	})
	vReq := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/verify-challenge", bytes.NewReader(verifyBody))
	vReq.Host = "example.com"
	vReq.RemoteAddr = "198.51.100.10:1234"
	vReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
	vReq.Header.Set("X-Geo-ASN", "AS64500")
	vRec := httptest.NewRecorder()
	handler.ServeHTTP(vRec, vReq)
	if vRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on headless drop, got %d %s", vRec.Code, vRec.Body.String())
	}

	// 3. Switch to HeadlessActionBumpPoW -> first headless solve returns 409 with retry_challenge at higher difficulty!
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PoW: DomainPoWConfig{
			Enabled:           true,
			Difficulty:        8,
			CookieBinding:     CookieBindASN,
			HeadlessThreshold: 60,
			HeadlessAction:    HeadlessActionBumpPoW,
			HeadlessPoWBonus:  2,
		},
	})
	mkRec2 := httptest.NewRecorder()
	handler.ServeHTTP(mkRec2, mkReq.Clone(mkReq.Context()))
	var p2 ChallengePayload
	_ = json.Unmarshal(mkRec2.Body.Bytes(), &p2)
	sol2 := solvePoWForTest(t, p2.Challenge, p2.Difficulty)
	vBody2, _ := json.Marshal(verifyChallengeRequest{
		Token:          sol2,
		ChallengeToken: p2.ChallengeToken,
		Signals:        &ClientPoWSignals{Webdriver: true, WebGLRenderer: "llvmpipe", SolveMs: 80},
	})
	vReq2 := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/verify-challenge", bytes.NewReader(vBody2))
	vReq2.Host = "example.com"
	vReq2.Proto = "HTTP/2.0"
	vReq2.RemoteAddr = "198.51.100.10:1234"
	vReq2.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
	vReq2.Header.Set("Sec-CH-UA", `"Chromium";v="128"`)
	vReq2.Header.Set("X-Geo-ASN", "AS64500")
	vRec2 := httptest.NewRecorder()
	handler.ServeHTTP(vRec2, vReq2)
	if vRec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 bump_pow on first headless solve, got %d %s", vRec2.Code, vRec2.Body.String())
	}
	var retryResp struct {
		RetryChallenge ChallengePayload `json:"retry_challenge"`
	}
	_ = json.Unmarshal(vRec2.Body.Bytes(), &retryResp)
	if retryResp.RetryChallenge.Difficulty != 10 {
		t.Fatalf("expected bumped difficulty 10 (8+2), got %d", retryResp.RetryChallenge.Difficulty)
	}

	// Solve the bumped challenge -> succeeds and sets ASN-bound clearance cookie!
	solBumped := solvePoWForTest(t, retryResp.RetryChallenge.Challenge, retryResp.RetryChallenge.Difficulty)
	vBody3, _ := json.Marshal(verifyChallengeRequest{
		Token:          solBumped,
		ChallengeToken: retryResp.RetryChallenge.ChallengeToken,
		Signals:        &ClientPoWSignals{Webdriver: true, WebGLRenderer: "llvmpipe", SolveMs: 220},
	})
	vReq3 := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/verify-challenge", bytes.NewReader(vBody3))
	vReq3.Host = "example.com"
	vReq3.Proto = "HTTP/2.0"
	vReq3.RemoteAddr = "198.51.100.10:1234"
	vReq3.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
	vReq3.Header.Set("Sec-CH-UA", `"Chromium";v="128"`)
	vReq3.Header.Set("X-Geo-ASN", "AS64500")
	vRec3 := httptest.NewRecorder()
	handler.ServeHTTP(vRec3, vReq3)
	if vRec3.Code != http.StatusOK {
		t.Fatalf("expected 200 on bumped solve, got %d %s", vRec3.Code, vRec3.Body.String())
	}
	cookies := vRec3.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected clearance cookie")
	}

	// Same ASN passes; DIFFERENT ASN fails ASN cookie binding!
	pageSameASN := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	pageSameASN.Host = "example.com"
	pageSameASN.RemoteAddr = "198.51.100.99:443"
	pageSameASN.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
	pageSameASN.Header.Set("X-Geo-ASN", "AS64500")
	pageSameASN.AddCookie(cookies[0])
	recSame := httptest.NewRecorder()
	handler.ServeHTTP(recSame, pageSameASN)
	if recSame.Code != http.StatusOK {
		t.Fatalf("same ASN should pass clearance, got %d", recSame.Code)
	}

	pageOtherASN := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	pageOtherASN.Host = "example.com"
	pageOtherASN.RemoteAddr = "203.0.113.5:443"
	pageOtherASN.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
	pageOtherASN.Header.Set("X-Geo-ASN", "AS64999")
	pageOtherASN.AddCookie(cookies[0])
	recOther := httptest.NewRecorder()
	handler.ServeHTTP(recOther, pageOtherASN)
	if recOther.Code == http.StatusOK {
		t.Fatal("different ASN must NOT pass ASN-bound clearance cookie")
	}
}

func TestClearanceReplayTracker(t *testing.T) {
	now := time.Now()
	tr := NewClearanceReplayTracker(100, time.Hour)
	for i := 1; i <= 3; i++ {
		_, _, rep := tr.RecordAndCheck("cookie-1", "198.51.100."+string(rune('0'+i)), "AS64500", now)
		if rep {
			t.Fatalf("should not flag replay at %d IPs on same ASN", i)
		}
	}
	// 4th distinct IP triggers replay!
	ips, asns, rep := tr.RecordAndCheck("cookie-1", "198.51.100.9", "AS64500", now)
	if !rep || ips != 4 || asns != 1 {
		t.Fatalf("expected replay at 4 distinct IPs, got ips=%d asns=%d rep=%v", ips, asns, rep)
	}
	// Cross-ASN replay triggers immediately on 2nd ASN!
	_, _, rep2 := tr.RecordAndCheck("cookie-2", "198.51.100.1", "AS64500", now)
	if rep2 {
		t.Fatal("single ASN should not trigger replay")
	}
	_, asns2, rep2 := tr.RecordAndCheck("cookie-2", "203.0.113.1", "AS64501", now)
	if !rep2 || asns2 != 2 {
		t.Fatalf("expected cross-ASN replay, got asns=%d rep=%v", asns2, rep2)
	}
}

func TestClusterRateCoordinator_ZeroRTTAndDeltaSync(t *testing.T) {
	now := time.Date(2026, 4, 15, 16, 0, 5, 0, time.UTC)
	nodeA := NewClusterRateCoordinator(ClusterRLConfig{
		NodeID:               "edge-a",
		WindowSeconds:        10,
		HeavyHitterThreshold: 5,
		NowFunc:              func() time.Time { return now },
	})
	nodeB := NewClusterRateCoordinator(ClusterRLConfig{
		NodeID:               "edge-b",
		WindowSeconds:        10,
		HeavyHitterThreshold: 5,
		NowFunc:              func() time.Time { return now },
	})

	// Global limit: 1 rps * 10s window = 10 req / 10s fleet-wide!
	// Node A serves 6 requests; Node B serves 4 requests -> after delta sync,
	// fleet effective count = 10, so the 11th request on either node is DENIED!
	for i := 0; i < 6; i++ {
		if !nodeA.Allow("example.com|global", 1.0, 10, true, now) {
			t.Fatalf("nodeA req %d unexpectedly denied", i)
		}
	}
	for i := 0; i < 4; i++ {
		if !nodeB.Allow("example.com|global", 1.0, 10, true, now) {
			t.Fatalf("nodeB req %d unexpectedly denied", i)
		}
	}

	// Non-global low-hitter (< 5) is NOT exported; heavy-hitter (>= 5) IS exported.
	for i := 0; i < 3; i++ {
		nodeA.Allow("example.com|asn:AS1", 10.0, 100, false, now)
	}
	for i := 0; i < 6; i++ {
		nodeA.Allow("example.com|asn:AS2", 10.0, 100, false, now)
	}

	deltaA := nodeA.ExportDeltas()
	if _, lowExported := deltaA.Counters["example.com|asn:AS1"]; lowExported {
		t.Fatal("low-hitter key (<5) should not be exported in delta batch")
	}
	if deltaA.Counters["example.com|asn:AS2"] != 6 {
		t.Fatalf("heavy-hitter key should be exported with count 6, got %d", deltaA.Counters["example.com|asn:AS2"])
	}

	deltaB := nodeB.ExportDeltas()
	nodeA.MergePeerDeltas("edge-b", deltaB)
	nodeB.MergePeerDeltas("edge-a", deltaA)

	// 11th fleet-wide request MUST be rejected on both nodes!
	if nodeA.Allow("example.com|global", 1.0, 10, true, now) {
		t.Fatal("nodeA should reject 11th fleet-wide request after delta sync")
	}
	if nodeB.Allow("example.com|global", 1.0, 10, true, now) {
		t.Fatal("nodeB should reject 11th fleet-wide request after delta sync")
	}

	// Verify RateLimiter integration with scope="cluster" and key_by="asn".
	rl := NewRateLimiter(func() time.Time { return now })
	rl.SetClusterCoordinator(nodeA)
	cfg := &RateLimitConfig{
		Enabled:    true,
		Scope:      RateLimitScopeCluster,
		KeyBy:      RateLimitKeyASN,
		PerIPRPS:   0.6, // 6 req / 10s window -> AS2 already at 6 on nodeA!
		PerIPBurst: 6,
	}
	allowed, reason, _ := rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com",
		ASN:    "AS2",
	}, cfg)
	if allowed || reason != "per_asn" {
		t.Fatalf("expected per_asn cluster rate limit block, got allowed=%v reason=%q", allowed, reason)
	}
}

func TestMitigationRulesAndUnderAttackMode(t *testing.T) {
	now := time.Date(2026, 4, 15, 17, 0, 0, 0, time.UTC)
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:      "example.com",
		Enabled:     true,
		Mode:        ModeEnforce,
		UnderAttack: true,
		PoW: DomainPoWConfig{
			Enabled:    true,
			Difficulty: 8,
		},
	})

	ms := NewMitigationStore()
	ms.SetRules([]MitigationRule{
		{
			ID:         "drop-bad-asn",
			Domain:     "", // global
			MatchType:  MatchASN,
			MatchValue: "AS64599",
			Action:     MitigationDrop,
			ExpiresAt:  now.Add(time.Hour),
			Reason:     "scraper fleet",
		},
		{
			ID:         "drop-subnet",
			Domain:     "example.com",
			MatchType:  MatchSubnet,
			MatchValue: "203.0.113.0/24",
			Action:     MitigationDrop,
			ExpiresAt:  now.Add(time.Hour),
		},
		{
			ID:         "expired-rule",
			Domain:     "example.com",
			MatchType:  MatchIP,
			MatchValue: "198.51.100.5",
			Action:     MitigationDrop,
			ExpiresAt:  now.Add(-time.Minute),
		},
	})

	sh := New(Config{
		Store:         store,
		Mitigations:   ms,
		ClusterSecret: []byte("secret-key-0123456789"),
		NowFunc:       func() time.Time { return now },
	})

	handler := sh.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Global ASN drop rule triggers 403.
	reqASN := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	reqASN.Host = "example.com"
	reqASN.RemoteAddr = "198.51.100.20:443"
	reqASN.Header.Set("X-Geo-ASN", "AS64599")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, reqASN)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("global ASN drop: want 403, got %d", rec.Code)
	}

	// 2. CIDR subnet rule drops matching IP inside 203.0.113.0/24.
	reqSub := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	reqSub.Host = "example.com"
	reqSub.RemoteAddr = "203.0.113.77:443"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqSub)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("subnet CIDR drop: want 403, got %d", rec.Code)
	}

	// 3. Expired rule is ignored (passes with modern Chrome headers).
	reqExp := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	reqExp.Host = "example.com"
	reqExp.Proto = "HTTP/2.0"
	reqExp.RemoteAddr = "198.51.100.5:443"
	reqExp.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36")
	reqExp.Header.Set("Sec-CH-UA", `"Chromium";v="128"`)
	reqExp.Header.Set("Sec-Fetch-Mode", "navigate")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqExp)
	if rec.Code != http.StatusOK {
		t.Fatalf("expired rule should not drop modern browser, got %d", rec.Code)
	}

	// 4. Under-Attack mode drops ancient browser automatically!
	reqAncient := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	reqAncient.Host = "example.com"
	reqAncient.RemoteAddr = "198.51.100.6:443"
	reqAncient.Header.Set("User-Agent", "Mozilla/5.0 Chrome/60.0.0.0 Safari/537.36")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqAncient)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("under_attack should drop ancient browser, got %d", rec.Code)
	}

	// 5. PruneExpired removes only the expired rule.
	if pruned := ms.PruneExpired(now); pruned != 1 {
		t.Fatalf("expected 1 pruned rule, got %d", pruned)
	}
}
