package shield

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestClassifyAllowCIDRs(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:         "example.com",
		Enabled:        true,
		DropAIScrapers: true,
		ExtraDropUserAgents: []string{
			"BadScraper",
		},
		AllowCIDRs: []string{
			"198.51.100.0/24",
			"203.0.113.42",
			"2001:db8:abcd::/48",
			"2001:db8::99",
			"::ffff:192.0.2.0/120",
			"::ffff:192.0.2.250",
			"not-a-valid-cidr",
		},
	})

	cfg, ok := store.Get("example.com")
	if !ok {
		t.Fatal("expected domain config to be present")
	}

	cases := []struct {
		name       string
		remoteAddr string
		ua         string
		wantExempt bool
	}{
		{name: "ipv4 cidr match", remoteAddr: "198.51.100.17:44321", ua: "Mozilla/5.0", wantExempt: true},
		{name: "ipv4 bare match", remoteAddr: "203.0.113.42:8080", ua: "Mozilla/5.0", wantExempt: true},
		{name: "ipv4-mapped ipv6 client matches ipv4 cidr", remoteAddr: "[::ffff:198.51.100.88]:1234", ua: "Mozilla/5.0", wantExempt: true},
		{name: "ipv4 client matches ipv4-mapped ipv6 cidr", remoteAddr: "192.0.2.15:1234", ua: "Mozilla/5.0", wantExempt: true},
		{name: "ipv4 client matches bare ipv4-mapped ipv6", remoteAddr: "192.0.2.250:1234", ua: "Mozilla/5.0", wantExempt: true},
		{name: "ipv6 cidr match", remoteAddr: "[2001:db8:abcd:12::1]:54321", ua: "Mozilla/5.0", wantExempt: true},
		{name: "ipv6 bare match", remoteAddr: "[2001:db8::99]:54321", ua: "Mozilla/5.0", wantExempt: true},
		{name: "allow_cidr overrides ai scraper drop", remoteAddr: "198.51.100.5:443", ua: "GPTBot/1.0", wantExempt: true},
		{name: "allow_cidr overrides extra drop ua", remoteAddr: "203.0.113.42:443", ua: "BadScraper/2.0", wantExempt: true},
		{name: "non-matching ipv4", remoteAddr: "203.0.113.5:443", ua: "Mozilla/5.0", wantExempt: false},
		{name: "non-matching ipv6", remoteAddr: "[2001:db8:ffff::1]:443", ua: "Mozilla/5.0", wantExempt: false},
		{name: "unparseable remote addr", remoteAddr: "unknown-peer", ua: "Mozilla/5.0", wantExempt: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
			req.RemoteAddr = tc.remoteAddr
			req.Header.Set("User-Agent", tc.ua)
			c := Classify(req, cfg)
			if tc.wantExempt {
				if c.Drop || !c.ExemptRateLimit || !c.ExemptPoW || c.ExemptReason != "allow_cidr" {
					t.Fatalf("expected allow_cidr exemption, got %+v", c)
				}
			} else if c.ExemptReason == "allow_cidr" {
				t.Fatalf("unexpected allow_cidr exemption for %s: %+v", tc.remoteAddr, c)
			}
		})
	}
}

func TestAllowCIDRMitigationDropPrecedence(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:     "example.com",
		Enabled:    true,
		AllowCIDRs: []string{"198.51.100.0/24"},
		RateLimit:  RateLimitConfig{Enabled: true, GlobalRPS: 1, GlobalBurst: 1},
	})
	ms := NewMitigationStore()
	ms.Upsert(MitigationRule{
		ID:         "drop-emergency",
		Domain:     "example.com",
		MatchType:  MatchIP,
		MatchValue: "198.51.100.77",
		Action:     MitigationDrop,
	})
	s := New(Config{
		Store:       store,
		Mitigations: ms,
		NowFunc:     func() time.Time { return now },
	})
	h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.RemoteAddr = "198.51.100.77:5555"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected mitigation drop 403 to override allow_cidr, got %d", rec.Code)
	}
}

func TestClassifyAllowPathRegexes(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:              "example.com",
		Enabled:             true,
		DropAIScrapers:      true,
		ExtraDropUserAgents: []string{"EvilBot"},
		AllowPathRegexes: []string{
			`^/feeds/[^/]+/rss$`,
			`^/healthz(/|$)`,
			`[unclosed-regex`,
		},
	})

	cfg, _ := store.Get("example.com")

	cases := []struct {
		name       string
		path       string
		ua         string
		wantDrop   bool
		wantExempt bool
	}{
		{name: "suffix pattern match", path: "/feeds/news/rss", ua: "Mozilla/5.0", wantExempt: true},
		{name: "prefix pattern exact match", path: "/healthz", ua: "Mozilla/5.0", wantExempt: true},
		{name: "prefix pattern sub-path match", path: "/healthz/ready", ua: "Mozilla/5.0", wantExempt: true},
		{name: "non-matching path", path: "/feeds/news/html", ua: "Mozilla/5.0"},
		{name: "ai scraper drop beats allow_path_regex", path: "/feeds/news/rss", ua: "GPTBot/1.0", wantDrop: true},
		{name: "extra ua drop beats allow_path_regex", path: "/healthz/live", ua: "EvilBot/9.0", wantDrop: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com"+tc.path, nil)
			req.Header.Set("User-Agent", tc.ua)
			c := Classify(req, cfg)
			if tc.wantDrop {
				if !c.Drop {
					t.Fatalf("expected drop, got %+v", c)
				}
				return
			}
			if tc.wantExempt {
				if !c.ExemptPoW || !c.ExemptRateLimit || c.ExemptReason != "allow_path_regex" {
					t.Fatalf("expected allow_path_regex exemption, got %+v", c)
				}
			} else if c.ExemptReason == "allow_path_regex" || c.Drop {
				t.Fatalf("expected neither drop nor allow_path_regex exemption, got %+v", c)
			}
		})
	}
}

func TestClassifyExemptAcceptFromRateLimit(t *testing.T) {
	baseCfg := &DomainShieldConfig{
		Domain:              "example.com",
		Enabled:             true,
		DropAIScrapers:      true,
		ExemptAcceptHeaders: []string{"application/activity+json"},
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com/users/alice", nil)
	req.Header.Set("Accept", "application/activity+json")
	req.Header.Set("User-Agent", "ExampleRelay/1.0")

	c := Classify(req, baseCfg)
	if !c.ExemptPoW || c.ExemptRateLimit || c.ExemptReason != "accept" {
		t.Fatalf("expected ExemptPoW=true ExemptRateLimit=false reason=accept, got %+v", c)
	}

	optInCfg := *baseCfg
	optInCfg.ExemptAcceptFromRateLimit = true
	c = Classify(req, &optInCfg)
	if !c.ExemptPoW || !c.ExemptRateLimit || c.ExemptReason != "accept" {
		t.Fatalf("expected ExemptPoW=true ExemptRateLimit=true reason=accept, got %+v", c)
	}

	// Browser spoof including text/html at equal quality must not be exempted.
	spoofReq := httptest.NewRequest(http.MethodGet, "https://example.com/users/alice", nil)
	spoofReq.Header.Set("Accept", "application/activity+json, text/html")
	c = Classify(spoofReq, &optInCfg)
	if c.ExemptPoW || c.ExemptRateLimit {
		t.Fatalf("expected html accept spoof to be denied exemption, got %+v", c)
	}

	// AI scraper must still be dropped even when ExemptAcceptFromRateLimit is enabled.
	botReq := httptest.NewRequest(http.MethodGet, "https://example.com/users/alice", nil)
	botReq.Header.Set("Accept", "application/activity+json")
	botReq.Header.Set("User-Agent", "ClaudeBot/1.0")
	c = Classify(botReq, &optInCfg)
	if !c.Drop {
		t.Fatalf("expected AI scraper drop to beat accept exemption, got %+v", c)
	}
}

func TestRateLimiterUnverifiedPoolIsolation(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(func() time.Time { return now })

	cfg := &RateLimitConfig{
		Enabled:               true,
		GlobalRPS:             1,
		GlobalBurst:           2,
		PerIPRPS:              1,
		PerIPBurst:            2,
		UnverifiedGlobalRPS:   1,
		UnverifiedGlobalBurst: 2,
		UnverifiedPerIPRPS:    1,
		UnverifiedPerIPBurst:  1,
	}

	// Unverified IP #1 hits unverified_per_ip on 2nd request.
	ok, reason, _ := rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.1", Path: "/",
	}, cfg)
	if !ok {
		t.Fatalf("expected first unverified req allowed, got %s", reason)
	}
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.1", Path: "/",
	}, cfg)
	if ok || reason != "unverified_per_ip" {
		t.Fatalf("expected unverified_per_ip, got ok=%v reason=%q", ok, reason)
	}

	// Unverified IP #2 consumes the last unverified_global token.
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.2", Path: "/",
	}, cfg)
	if !ok {
		t.Fatalf("expected second unverified IP allowed, got %s", reason)
	}
	// Unverified IP #3 is blocked by unverified_global.
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.3", Path: "/",
	}, cfg)
	if ok || reason != "unverified_global" {
		t.Fatalf("expected unverified_global, got ok=%v reason=%q", ok, reason)
	}

	// Verified client still has its full independent main pool.
	for i := 0; i < 2; i++ {
		ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
			Domain: "example.com", ClientIP: "198.51.100.10", Path: "/", PoWVerified: true,
		}, cfg)
		if !ok {
			t.Fatalf("expected verified req %d allowed despite exhausted unverified pool, got %s", i+1, reason)
		}
	}
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.10", Path: "/", PoWVerified: true,
	}, cfg)
	if ok || reason != "per_ip" {
		t.Fatalf("expected main per_ip limit after burst, got ok=%v reason=%q", ok, reason)
	}

	// PoW-exempt request uses main pool (not unverified pool) — verified above already spent 2 global tokens on example.com,
	// so test ExemptPoW on a fresh domain with exhausted unverified pool.
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "exempt.example.com", ClientIP: "198.51.100.20", Path: "/",
	}, cfg)
	if !ok {
		t.Fatalf("expected unverified allowed on fresh domain: %s", reason)
	}
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "exempt.example.com", ClientIP: "198.51.100.21", Path: "/",
	}, cfg)
	if !ok {
		t.Fatalf("expected unverified #2 allowed on fresh domain: %s", reason)
	}
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "exempt.example.com", ClientIP: "198.51.100.22", Path: "/",
	}, cfg)
	if ok || reason != "unverified_global" {
		t.Fatalf("expected unverified_global on fresh domain, got ok=%v reason=%q", ok, reason)
	}
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "exempt.example.com", ClientIP: "198.51.100.23", Path: "/api/v1/posts", ExemptPoW: true, ExemptReason: "api",
	}, cfg)
	if !ok {
		t.Fatalf("expected exempt_pow request to use main pool and pass, got %s", reason)
	}
}

func TestRateLimiterUnverifiedPoolPartialFallbackAndClusterKeys(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	coord := NewClusterRateCoordinator(ClusterRLConfig{
		NodeID:        "node-1",
		WindowSeconds: 1,
		NowFunc:       func() time.Time { return now },
	})
	rl := NewRateLimiter(func() time.Time { return now })
	rl.SetClusterCoordinator(coord)

	// Only unverified global configured in cluster scope; per-IP falls back to dl.perKey.
	cfg := &RateLimitConfig{
		Enabled:               true,
		Scope:                 RateLimitScopeCluster,
		GlobalRPS:             5,
		GlobalBurst:           5,
		PerIPRPS:              1,
		PerIPBurst:            2,
		UnverifiedGlobalRPS:   1,
		UnverifiedGlobalBurst: 1,
	}

	ok, reason, _ := rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.1", Path: "/",
	}, cfg)
	if !ok {
		t.Fatalf("expected first request allowed, got %s", reason)
	}
	// Second IP hits unverified_global in cluster mode.
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.2", Path: "/",
	}, cfg)
	if ok || reason != "unverified_global" {
		t.Fatalf("expected cluster unverified_global, got ok=%v reason=%q", ok, reason)
	}
	// Verified request uses separate cluster key "example.com|global" and passes.
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.2", Path: "/", PoWVerified: true,
	}, cfg)
	if !ok {
		t.Fatalf("expected verified request to bypass unverified cluster key, got %s", reason)
	}

	// Only unverified per-IP configured in cluster scope; uses "|unverified|ip:".
	cfg2 := &RateLimitConfig{
		Enabled:              true,
		Scope:                RateLimitScopeCluster,
		PerIPRPS:             5,
		PerIPBurst:           5,
		UnverifiedPerIPRPS:   1,
		UnverifiedPerIPBurst: 1,
	}
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "sub.example.com", ClientIP: "198.51.100.5", Path: "/",
	}, cfg2)
	if !ok {
		t.Fatalf("expected first req allowed: %s", reason)
	}
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "sub.example.com", ClientIP: "198.51.100.5", Path: "/",
	}, cfg2)
	if ok || reason != "unverified_per_ip" {
		t.Fatalf("expected cluster unverified_per_ip, got ok=%v reason=%q", ok, reason)
	}
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "sub.example.com", ClientIP: "198.51.100.5", Path: "/", PoWVerified: true,
	}, cfg2)
	if !ok {
		t.Fatalf("expected verified request to use separate main per_ip key, got %s", reason)
	}

	coord.mu.RLock()
	defer coord.mu.RUnlock()
	for _, wantKey := range []string{
		"example.com|unverified|global",
		"example.com|global",
		"sub.example.com|unverified|ip:198.51.100.5",
		"sub.example.com|ip:198.51.100.5",
	} {
		if coord.localCur[wantKey] != 1 {
			t.Fatalf("expected cluster key %q count=1, got %d (keys=%v)", wantKey, coord.localCur[wantKey], coord.localCur)
		}
	}
}

func TestRateLimiterRichTierMatchersIsolatedAndBypass(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(func() time.Time { return now })

	cfg := &RateLimitConfig{
		Enabled:     true,
		GlobalRPS:   1,
		GlobalBurst: 1,
		Tiers: []RateLimitTierConfig{
			// Matcher-less tier must be ignored (must not act as catch-all bypass).
			{Name: "empty-matcher", Bypass: true},
			// Invalid ASN matcher must fail closed (skipped).
			{Name: "bad-asn", PathRegex: "^/", ASNs: []string{"not-an-asn"}, Bypass: true},
			// Invalid pow_verified value must fail closed.
			{Name: "bad-pow", PathRegex: "^/", PoWVerified: "maybe", Bypass: true},
			// Bypass tier matching exempt_reason + normalized ASN + UA regex.
			{
				Name:           "relay-bypass",
				ExemptReasons:  []string{"accept"},
				ASNs:           []string{"64496", "as64497"},
				UserAgentRegex: `^ExampleRelay/`,
				Bypass:         true,
			},
			// Isolated tier matching ua_classes + pow_verified + path_regex.
			{
				Name:        "cli-isolated",
				PathRegex:   `^/api/`,
				UAClasses:   []string{analytics.UAClassCLILibrary},
				PoWVerified: "unverified",
				Isolated:    true,
				GlobalRPS:   1,
				GlobalBurst: 2,
			},
			// First-match shadow check: should NOT be reached when cli-isolated matches.
			{
				Name:        "api-catchall",
				PathRegex:   `^/api/`,
				GlobalRPS:   1,
				GlobalBurst: 1,
			},
		},
	}

	// Exhaust global pool first.
	ok, reason, _ := rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.1", Path: "/home",
	}, cfg)
	if !ok {
		t.Fatalf("expected global burst allowed: %s", reason)
	}
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain: "example.com", ClientIP: "198.51.100.2", Path: "/home",
	}, cfg)
	if ok || reason != "global" {
		t.Fatalf("expected global limit after burst, got ok=%v reason=%q", ok, reason)
	}

	// Bypass tier matches normalized ASN "AS64496" even though global is exhausted.
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain:       "example.com",
		ClientIP:     "198.51.100.3",
		ASN:          "as64496",
		UserAgent:    "ExampleRelay/2.0",
		ExemptReason: "accept",
		Path:         "/inbox",
	}, cfg)
	if !ok {
		t.Fatalf("expected relay-bypass allowed, got %s", reason)
	}

	// AND semantics: missing matching UA must fail relay-bypass and hit exhausted global.
	ok, reason, _ = rl.AllowWithContext(RateLimitRequest{
		Domain:       "example.com",
		ClientIP:     "198.51.100.3",
		ASN:          "AS64496",
		UserAgent:    "OtherClient/1.0",
		ExemptReason: "accept",
		Path:         "/inbox",
	}, cfg)
	if ok || reason != "global" {
		t.Fatalf("expected AND mismatch to fall through to exhausted global, got ok=%v reason=%q", ok, reason)
	}

	// Isolated tier passes 2 requests even though global pool is already exhausted.
	cliReq := RateLimitRequest{
		Domain:      "example.com",
		ClientIP:    "198.51.100.4",
		Path:        "/api/v1/items",
		UAClass:     analytics.UAClassCLILibrary,
		PoWVerified: false,
	}
	for i := 0; i < 2; i++ {
		ok, reason, _ = rl.AllowWithContext(cliReq, cfg)
		if !ok {
			t.Fatalf("expected isolated tier req %d allowed despite exhausted global, got %s", i+1, reason)
		}
	}
	ok, reason, _ = rl.AllowWithContext(cliReq, cfg)
	if ok || reason != "tier_global:cli-isolated" {
		t.Fatalf("expected isolated tier cap, got ok=%v reason=%q", ok, reason)
	}

	// PoWVerified=true does not match cli-isolated (pow_verified=unverified) -> hits api-catchall.
	verifiedAPIReq := cliReq
	verifiedAPIReq.PoWVerified = true
	ok, reason, _ = rl.AllowWithContext(verifiedAPIReq, cfg)
	if ok || reason != "global" {
		t.Fatalf("expected verified api req to miss cli-isolated and hit global, got ok=%v reason=%q", ok, reason)
	}
}

func TestStoreSyncWithProfilesMergeAndPrecedence(t *testing.T) {
	store := NewStore()
	profiles := map[string]*pb.ShieldProfile{
		"base": {
			Id:                  "base",
			Name:                "Base",
			AllowCidrs:          []string{"198.51.100.0/24", "203.0.113.1"},
			AllowUserAgents:     []string{"MonitorA", "MonitorB"},
			AllowPathPrefixes:   []string{"/status", "/health"},
			AllowPathRegexes:    []string{`^/feeds/.*/rss$`, `^/ping$`},
			ExemptAcceptHeaders: []string{"application/activity+json"},
			ExtraDropUserAgents: []string{"DropA"},
			RateLimitTiers: []*pb.RateLimitTier{
				{
					Name:        "profile-tier",
					PathRegex:   `^/api/`,
					GlobalRps:   1,
					GlobalBurst: 1,
					Asns:        []string{"64496"},
					Isolated:    true,
				},
			},
		},
		"extra": {
			Id:                  "extra",
			Name:                "Extra",
			AllowCidrs:          []string{"203.0.113.1", "2001:db8::/48"},
			AllowUserAgents:     []string{"MonitorB", "MonitorC"},
			ExemptAcceptHeaders: []string{"application/ld+json"},
			ExtraDropUserAgents: []string{"DropB"},
			RateLimitTiers: []*pb.RateLimitTier{
				{
					Name:        "extra-tier",
					PathRegex:   `^/search`,
					Bypass:      true,
					PowVerified: "verified",
					UaClasses:   []string{analytics.UAClassModernBrowser},
				},
			},
		},
	}

	sc := &pb.ShieldConfig{
		Enabled:             true,
		ProfileIds:          []string{"base", "missing-id", "base", "extra"},
		AllowCidrs:          []string{"198.51.100.0/24", "192.0.2.10"},
		AllowUserAgents:     []string{"MonitorC", "DomainUA"},
		AllowPathPrefixes:   []string{"/health", "/domain-ok"},
		AllowPathRegexes:    []string{`^/ping$`, `^/custom/.*$`},
		ExemptAcceptHeaders: []string{"application/activity+json", "application/atom+xml"},
		ExtraDropUserAgents: []string{"DropA", "DropDomain"},
		RateLimit: &pb.ShieldRateLimitConfig{
			Enabled:               true,
			GlobalRps:             10,
			GlobalBurst:           10,
			UnverifiedGlobalRps:   2,
			UnverifiedGlobalBurst: 3,
			UnverifiedPerIpRps:    1,
			UnverifiedPerIpBurst:  2,
			Tiers: []*pb.RateLimitTier{
				{
					Name:          "domain-tier",
					PathRegex:     `^/api/`,
					Bypass:        true,
					ExemptReasons: []string{"api"},
				},
			},
		},
	}

	store.SyncWithProfiles("example.com", sc, profiles)
	cfg, ok := store.Get("example.com")
	if !ok {
		t.Fatal("expected example.com in store")
	}

	if got, want := cfg.ProfileIDs, []string{"base", "missing-id", "extra"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ProfileIDs = %v, want %v", got, want)
	}
	if got, want := cfg.AllowCIDRs, []string{"198.51.100.0/24", "203.0.113.1", "2001:db8::/48", "192.0.2.10"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("AllowCIDRs = %v, want %v", got, want)
	}
	if got, want := cfg.AllowUserAgents, []string{"MonitorA", "MonitorB", "MonitorC", "DomainUA"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("AllowUserAgents = %v, want %v", got, want)
	}
	if got, want := cfg.AllowPathPrefixes, []string{"/status", "/health", "/domain-ok"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("AllowPathPrefixes = %v, want %v", got, want)
	}
	if got, want := cfg.AllowPathRegexes, []string{`^/feeds/.*/rss$`, `^/ping$`, `^/custom/.*$`}; !reflect.DeepEqual(got, want) {
		t.Fatalf("AllowPathRegexes = %v, want %v", got, want)
	}
	if got, want := cfg.ExemptAcceptHeaders, []string{"application/activity+json", "application/ld+json", "application/atom+xml"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ExemptAcceptHeaders = %v, want %v", got, want)
	}
	if got, want := cfg.ExtraDropUserAgents, []string{"DropA", "DropB", "DropDomain"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtraDropUserAgents = %v, want %v", got, want)
	}
	if cfg.RateLimit.UnverifiedGlobalRPS != 2 || cfg.RateLimit.UnverifiedGlobalBurst != 3 ||
		cfg.RateLimit.UnverifiedPerIPRPS != 1 || cfg.RateLimit.UnverifiedPerIPBurst != 2 {
		t.Fatalf("unexpected unverified RL config: %+v", cfg.RateLimit)
	}
	if len(cfg.RateLimit.Tiers) != 3 {
		t.Fatalf("expected 3 tiers (domain + 2 profile), got %d", len(cfg.RateLimit.Tiers))
	}
	if cfg.RateLimit.Tiers[0].Name != "domain-tier" ||
		cfg.RateLimit.Tiers[1].Name != "profile-tier" ||
		cfg.RateLimit.Tiers[2].Name != "extra-tier" {
		t.Fatalf("expected domain tier first then profile tiers, got %+v", cfg.RateLimit.Tiers)
	}

	// Verify compiled CIDRs and regexes take effect in Classify.
	req := httptest.NewRequest(http.MethodGet, "https://example.com/feeds/tech/rss", nil)
	req.RemoteAddr = "192.0.2.9:1234"
	c := Classify(req, cfg)
	if c.ExemptReason != "allow_path_regex" {
		t.Fatalf("expected merged profile regex to match, got %+v", c)
	}

	// Verify SyncWithProfiles(nil) deletes domain.
	store.SyncWithProfiles("example.com", nil, profiles)
	if _, exists := store.Get("example.com"); exists {
		t.Fatal("expected nil SyncWithProfiles to delete domain")
	}
}

func TestMiddlewareVerifiesPoWBeforeRateLimitUnverifiedPool(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	secret := []byte("0123456789abcdef0123456789abcdef")

	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		RateLimit: RateLimitConfig{
			Enabled:               true,
			GlobalRPS:             5,
			GlobalBurst:           5,
			UnverifiedGlobalRPS:   1,
			UnverifiedGlobalBurst: 1,
		},
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           8,
			ClearanceTTL:         time.Hour,
			ChallengeBeforeCache: false,
		},
	})

	s := New(Config{
		Store:         store,
		ClusterSecret: secret,
		NowFunc:       func() time.Time { return now },
	})
	var gotStatus string
	h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotStatus = r.Header.Get(HeaderShieldStatus)
		w.WriteHeader(http.StatusOK)
	}))

	ua := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"

	// Unverified #1 consumes the single unverified_global token.
	r1 := httptest.NewRequest(http.MethodGet, "https://example.com/a", nil)
	r1.RemoteAddr = "198.51.100.10:1111"
	r1.Header.Set("User-Agent", ua)
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("expected first unverified request 200, got %d", w1.Code)
	}

	// Unverified #2 is rate-limited with 429.
	r2 := httptest.NewRequest(http.MethodGet, "https://example.com/b", nil)
	r2.RemoteAddr = "198.51.100.11:2222"
	r2.Header.Set("User-Agent", ua)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected second unverified request 429, got %d", w2.Code)
	}

	// PoW-verified client is evaluated against the main pool and succeeds with 200.
	clearanceIP := "198.51.100.12"
	uaFamily := ExtractUAFamily(ua)
	bindKey := CookieBindingKey(CookieBindNone, clearanceIP, "")
	cookieVal := s.signer.SignClearanceCookieWithMeta("example.com", uaFamily, bindKey, 8, 0, nil, now, time.Hour)

	r3 := httptest.NewRequest(http.MethodGet, "https://example.com/c", nil)
	r3.RemoteAddr = clearanceIP + ":3333"
	r3.Header.Set("User-Agent", ua)
	r3.AddCookie(&http.Cookie{Name: DefaultClearanceCookieName, Value: cookieVal})
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, r3)
	if w3.Code != http.StatusOK {
		t.Fatalf("expected PoW-verified request 200 despite exhausted unverified pool, got %d", w3.Code)
	}
	if gotStatus != "pow=pass" {
		t.Fatalf("expected X-Flaron-Shield-Status=pow=pass, got %q", gotStatus)
	}
}

func TestMiddlewareVerifiesPrivacyPassBeforeRateLimitUnverifiedPool(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	key, err := GeneratePrivacyPassKeyPair(now)
	if err != nil {
		t.Fatalf("generate privacy pass keypair: %v", err)
	}
	ppMgr := NewPrivacyPassManager(func() time.Time { return now })
	ppMgr.SetIssuerKeys(key, nil)

	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		RateLimit: RateLimitConfig{
			Enabled:               true,
			GlobalRPS:             5,
			GlobalBurst:           5,
			UnverifiedGlobalRPS:   1,
			UnverifiedGlobalBurst: 1,
		},
		PrivacyPass: PrivacyPassConfig{
			Enabled:    true,
			SelfIssuer: true,
		},
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           8,
			ChallengeBeforeCache: true,
		},
	})

	s := New(Config{
		Store:       store,
		PrivacyPass: ppMgr,
		NowFunc:     func() time.Time { return now },
	})
	var gotStatus string
	h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotStatus = r.Header.Get(HeaderShieldStatus)
		w.WriteHeader(http.StatusOK)
	}))

	// Unverified #1 drains unverified_global (then gets 418 pre-cache PoW challenge).
	r1 := httptest.NewRequest(http.MethodGet, "https://example.com/a", nil)
	r1.RemoteAddr = "198.51.100.30:1111"
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code != defaultChallengeHTTPCode {
		t.Fatalf("expected first unverified request %d challenge, got %d", defaultChallengeHTTPCode, w1.Code)
	}

	// Unverified #2 hits unverified_global 429.
	r2 := httptest.NewRequest(http.MethodGet, "https://example.com/b", nil)
	r2.RemoteAddr = "198.51.100.31:2222"
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected second unverified request 429, got %d", w2.Code)
	}

	// Privacy Pass verified client is routed to main pool and passes pre-cache PoW.
	_, authHdr := mintClientTestToken(t, ppMgr, "example.com", "example.com", key)
	r3 := httptest.NewRequest(http.MethodGet, "https://example.com/c", nil)
	r3.RemoteAddr = "198.51.100.32:3333"
	r3.Header.Set("Authorization", authHdr)
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, r3)
	if w3.Code != http.StatusOK {
		t.Fatalf("expected privacy pass request 200 despite exhausted unverified pool, got %d", w3.Code)
	}
	if gotStatus != "privacypass=pass" {
		t.Fatalf("expected X-Flaron-Shield-Status=privacypass=pass, got %q", gotStatus)
	}

	// Valid token placed after maxPrivacyPassAuthHeaders invalid PrivateToken headers must not be checked.
	_, cappedAuthHdr := mintClientTestToken(t, ppMgr, "example.com", "example.com", key)
	r4 := httptest.NewRequest(http.MethodGet, "https://example.com/d", nil)
	r4.RemoteAddr = "198.51.100.33:4444"
	for i := 0; i < maxPrivacyPassAuthHeaders; i++ {
		r4.Header.Add("Authorization", "PrivateToken token=AAAA")
	}
	r4.Header.Add("Authorization", cappedAuthHdr)
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, r4)
	if w4.Code != http.StatusTooManyRequests {
		t.Fatalf("expected capped privacy pass request beyond %d headers to remain unverified (429), got %d", maxPrivacyPassAuthHeaders, w4.Code)
	}
}

func TestNormalizeASNParity(t *testing.T) {
	cases := map[string]string{
		"64496":      "AS64496",
		"as64496":    "AS64496",
		" AS0064496": "AS64496",
		"0":          "",
		"AS0":        "",
		"4294967296": "",
		"AS":         "",
		"not-an-asn": "",
		"":           "",
	}
	for in, want := range cases {
		if got := normalizeASN(in); got != want {
			t.Fatalf("normalizeASN(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMiddlewareFormGateRemainsAfterRateLimit(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	secret := []byte("0123456789abcdef0123456789abcdef")

	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		RateLimit: RateLimitConfig{
			Enabled:               true,
			GlobalRPS:             5,
			GlobalBurst:           5,
			UnverifiedGlobalRPS:   1,
			UnverifiedGlobalBurst: 1,
		},
		FormGate: FormGateConfig{
			Enabled:            true,
			SiteKey:            "site-key-1",
			SiteSecret:         "site-secret-1",
			ProtectedPOSTPaths: []string{"/submit"},
		},
	})

	s := New(Config{
		Store:         store,
		ClusterSecret: secret,
		NowFunc:       func() time.Time { return now },
	})
	h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// First unverified POST consumes unverified_global token and reaches Form-Gate (blocked 403).
	r1 := httptest.NewRequest(http.MethodPost, "https://example.com/submit", nil)
	r1.RemoteAddr = "198.51.100.20:1111"
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code == http.StatusTooManyRequests || w1.Code == http.StatusOK {
		t.Fatalf("expected first POST to pass RL and hit form gate, got %d", w1.Code)
	}

	// Second unverified POST is stopped by rate limit (429) before Form-Gate.
	r2 := httptest.NewRequest(http.MethodPost, "https://example.com/submit", nil)
	r2.RemoteAddr = "198.51.100.21:2222"
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected second POST to return 429 before form gate, got %d", w2.Code)
	}
}
