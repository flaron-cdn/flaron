package shield

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSecurity_WildcardDomainRateLimitAndMitigationMatch(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "*.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		RateLimit: RateLimitConfig{
			Enabled:    true,
			PerIPRPS:   1,
			PerIPBurst: 2,
		},
	})

	ms := NewMitigationStore()
	ms.SetRules([]MitigationRule{
		{
			ID:         "drop-asn-wildcard",
			Domain:     "*.example.com",
			MatchType:  MatchASN,
			MatchValue: "AS64555",
			Action:     MitigationDrop,
		},
	})

	sh := New(Config{
		Store:         store,
		Mitigations:   ms,
		ClusterSecret: []byte("test-secret-0123456789abcdef"),
		NowFunc:       func() time.Time { return now },
	})

	h := sh.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Varying wildcard subdomains share ONE canonical rate-limit bucket ("*.example.com").
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("https://sub%d.example.com/page", i), nil)
		req.Host = fmt.Sprintf("sub%d.example.com", i)
		req.RemoteAddr = "198.51.100.10:1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if i < 2 && rec.Code != http.StatusOK {
			t.Fatalf("req %d: expected 200, got %d", i, rec.Code)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("req 3 across wildcard subdomains bypassed RL: got %d", rec.Code)
		}
	}

	sh.limiter.mu.RLock()
	numDomains := len(sh.limiter.domains)
	sh.limiter.mu.RUnlock()
	if numDomains != 1 {
		t.Fatalf("expected 1 canonical wildcard domain limiter, got %d", numDomains)
	}

	// 2. Wildcard mitigation rule matches subdomains AND blocks static/.css & /.edge/* requests!
	for _, path := range []string{"/page", "/style.css", "/.edge/challenge"} {
		req := httptest.NewRequest(http.MethodPost, "https://foo.example.com"+path, nil)
		req.Host = "foo.example.com"
		req.RemoteAddr = "203.0.113.5:5555"
		req.Header.Set("X-Geo-ASN", "AS64555")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("wildcard MitigationDrop on %s: want 403, got %d", path, rec.Code)
		}
	}
}

func TestSecurity_ClassifierHardening_DropPriorityAndAcceptAndStatic(t *testing.T) {
	cfg := &DomainShieldConfig{
		Enabled:             true,
		DropAIScrapers:      true,
		ExemptStaticAssets:  true,
		ExemptAcceptHeaders: []string{"application/activity+json"},
	}

	// AI scraper with static .css or Accept: application/activity+json MUST still be dropped!
	reqBotCSS := httptest.NewRequest(http.MethodGet, "https://example.com/app.css", nil)
	reqBotCSS.Header.Set("User-Agent", "GPTBot/1.0")
	if got := Classify(reqBotCSS, cfg); !got.Drop {
		t.Fatalf("AI scraper bypassed drop via .css: %+v", got)
	}

	reqBotAccept := httptest.NewRequest(http.MethodGet, "https://example.com/feed", nil)
	reqBotAccept.Header.Set("User-Agent", "ClaudeBot/1.0")
	reqBotAccept.Header.Set("Accept", "application/activity+json")
	if got := Classify(reqBotAccept, cfg); !got.Drop {
		t.Fatalf("AI scraper bypassed drop via Accept header: %+v", got)
	}

	// Accept with q=0 or text/html higher/equal q MUST NOT exempt PoW.
	for _, acc := range []string{
		"application/activity+json;q=0",
		"text/html, application/activity+json;q=0.5",
		"text/html, application/activity+json",
	} {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/u/alice", nil)
		req.Header.Set("Accept", acc)
		if got := Classify(req, cfg); got.ExemptPoW {
			t.Fatalf("Accept %q should not exempt PoW: %+v", acc, got)
		}
	}

	// Matrix-URI ;x.css, bare /.css, and POST /app.css MUST NOT be classified as static!
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/.css"},
		{http.MethodGet, "/admin;x.css"},
		{http.MethodPost, "/app.css"},
	} {
		req := httptest.NewRequest(tc.method, "https://example.com"+tc.path, nil)
		if got := Classify(req, cfg); got.IsStatic || got.ExemptRateLimit {
			t.Fatalf("%s %s should not be static-exempt: %+v", tc.method, tc.path, got)
		}
	}
}

func TestSecurity_HeadlessMissingSignalsAndDualChallengeRaceAndUnderAttack(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PoW: DomainPoWConfig{
			Enabled:           true,
			Difficulty:        8,
			HeadlessThreshold: 60,
			HeadlessAction:    HeadlessActionBumpPoW,
			HeadlessPoWBonus:  2,
		},
	})

	sh := New(Config{
		Store:         store,
		ClusterSecret: []byte("test-secret-0123456789abcdef"),
		NowFunc:       func() time.Time { return now },
	})
	h := sh.IngressMiddleware(sh.ChallengeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	// 1. Pre-fetch TWO base-difficulty challenges before submitting either.
	makeChallenge := func() ChallengePayload {
		req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/challenge", nil)
		req.Host = "example.com"
		req.RemoteAddr = "198.51.100.20:1111"
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("make-challenge failed: %d %s", rec.Code, rec.Body.String())
		}
		var p ChallengePayload
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		return p
	}
	c1 := makeChallenge()
	c2 := makeChallenge()

	// 2. Submit c1 with OMITTED signals (nil) -> must score >= threshold and return 409 bump!
	submit := func(c ChallengePayload, sig *ClientPoWSignals) *httptest.ResponseRecorder {
		sol := solvePoWForTest(t, c.Challenge, c.Difficulty)
		body, _ := json.Marshal(verifyChallengeRequest{
			Token:          sol,
			ChallengeToken: c.ChallengeToken,
			Signals:        sig,
		})
		req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/verify-challenge", bytes.NewReader(body))
		req.Host = "example.com"
		req.Proto = "HTTP/2.0"
		req.RemoteAddr = "198.51.100.20:1111"
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
		req.Header.Set("Sec-CH-UA", `"Chromium";v="128"`)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	r1 := submit(c1, nil)
	if r1.Code != http.StatusConflict {
		t.Fatalf("omitted signals should trigger 409 bump_pow, got %d %s", r1.Code, r1.Body.String())
	}

	// 3. Submit pre-fetched base-difficulty c2 -> MUST STILL return 409 (solvedDiff 8 < bumpedDiff 10)!
	r2 := submit(c2, nil)
	if r2.Code != http.StatusConflict {
		t.Fatalf("second pre-fetched base-difficulty challenge bypassed bump_pow: got %d %s", r2.Code, r2.Body.String())
	}
}

func TestSecurity_EdgeEndpointThrottleAndSingleIPAdaptiveAntiAmplification(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PoW: DomainPoWConfig{
			Enabled:       true,
			Difficulty:    12,
			MaxDifficulty: 20,
		},
	})

	sh := New(Config{
		Store:          store,
		ClusterSecret:  []byte("test-secret-0123456789abcdef"),
		NowFunc:        func() time.Time { return now },
		AdaptiveLoadPM: 10,
	})
	h := sh.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Hammer /.edge/challenge from a single IP:
	// 1. Per-IP edge throttle kicks in after burst (30 -> 429).
	// 2. Adaptive difficulty stays at base (12) because load is deduplicated per client subnet!
	throttled := false
	for i := 0; i < 40; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/challenge", nil)
		req.Host = "example.com"
		req.Proto = "HTTP/2.0"
		req.RemoteAddr = "198.51.100.77:9999"
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36")
		req.Header.Set("Sec-CH-UA", `"Chromium";v="128"`)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			throttled = true
			break
		}
		var p ChallengePayload
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if p.Difficulty != 12 {
			t.Fatalf("single-IP spam amplified adaptive difficulty to %d (want 12)", p.Difficulty)
		}
	}
	if !throttled {
		t.Fatal("expected /.edge/challenge to be rate-limited per IP")
	}
}

func TestSecurity_DefaultCookieBindingRemainsNoneAndReplayFailsClosed(t *testing.T) {
	// Guardrail: default cookie binding stays "none" unless explicitly configured.
	if got := ResolveCookieBinding("", false); got != CookieBindNone {
		t.Fatalf("expected default cookie binding to remain %q, got %q", CookieBindNone, got)
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PoW: DomainPoWConfig{
			Enabled:        true,
			Difficulty:     8,
			HeadlessAction: HeadlessActionLog, // even under default "log", replay MUST fail closed in ModeEnforce!
		},
	})
	sh := New(Config{
		Store:         store,
		ClusterSecret: []byte("test-secret-0123456789abcdef"),
		NowFunc:       func() time.Time { return now },
	})
	cookieVal := sh.signer.SignClearanceCookieWithMeta("example.com", "chrome", "", 8, 0, nil, now, time.Hour)
	cfg, _ := store.Get("example.com")

	// First use from ASN 1 passes; second use from DIFFERENT ASN triggers fail-closed replay rejection!
	r1 := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r1.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0")
	r1.AddCookie(&http.Cookie{Name: DefaultClearanceCookieName, Value: cookieVal})
	if _, ok := sh.verifyClearance(r1, "example.com", "198.51.100.1", "AS64501", cfg); !ok {
		t.Fatal("first clearance use should pass")
	}

	r2 := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r2.Header.Set("User-Agent", "Mozilla/5.0 Chrome/128.0")
	r2.AddCookie(&http.Cookie{Name: DefaultClearanceCookieName, Value: cookieVal})
	if _, ok := sh.verifyClearance(r2, "example.com", "203.0.113.9", "AS64502", cfg); ok {
		t.Fatal("replayed clearance across ASNs should fail closed in ModeEnforce")
	}
}
