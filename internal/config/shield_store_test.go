package config_test

import (
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestStore_ShieldAndCachePolicy_SnapshotRestore(t *testing.T) {
	s := config.NewStore()

	if _, ok := s.GetShieldConfig("app.example.com"); ok {
		t.Fatal("expected no shield config before domain is added")
	}
	if s.IsShieldEnabled("app.example.com") {
		t.Fatal("expected IsShieldEnabled false before domain is added")
	}
	if _, ok := s.GetCachePolicyConfig("app.example.com"); ok {
		t.Fatal("expected no cache policy before domain is added")
	}

	s.SetDomain(&pb.DomainConfig{
		Domain:         "app.example.com",
		Origin:         "origin-1",
		CacheEnabled:   true,
		RedirectStatus: 302,
		ExtraPorts: []*pb.ExtraPort{
			{Port: 8448, Protocol: "https", OriginPort: 8448},
		},
		Shield: &pb.ShieldConfig{
			Enabled:               true,
			Mode:                  "enforce",
			DropAiScrapers:        true,
			ExtraDropUserAgents:   []string{"EvilBot/1.0"},
			AllowPathPrefixes:     []string{"/healthz"},
			AllowUserAgents:       []string{"SearchBot/1.0"},
			ExemptApiFromPow:      true,
			ExemptStaticAssets:    true,
			ExemptWellKnown:       true,
			ExemptMachineMetadata: true,
			ExemptNonGetFromPow:   true,
			ExemptAcceptHeaders:   []string{"application/activity+json"},
			Theme: &pb.ShieldThemeConfig{
				Title:            "Verifying your browser",
				Subtitle:         "One moment please",
				ChallengeMessage: "Checking browser session...",
				RateLimitTitle:   "Slow down",
				RateLimitMessage: "Heavy unauthenticated traffic right now.",
				ContactUrl:       "mailto:admin@example.com",
				LoginUrl:         "/login",
				LoginLabel:       "Sign in",
				LogoUrl:          "/_edge/shield/assets/brand.svg",
				DoneLogoUrl:      "/_edge/shield/assets/brand-done.webp",
				CustomCss:        ":root { --accent: #2563eb; }",
				Assets: map[string]*pb.ShieldAsset{
					"brand.svg": {
						ContentType: "image/svg+xml",
						Data:        []byte("<svg/>"),
					},
				},
			},
			Auth: &pb.ShieldAuthConfig{
				Enabled:                 true,
				CookieName:              "__Host-flaron-auth",
				SessionTtlSeconds:       86400,
				CacheTtlSeconds:         600,
				NegativeCacheTtlSeconds: 30,
				InjectSpaBridge:         true,
				Rules: []*pb.AuthVerifierRule{
					{
						Name:                 "spa-token",
						LocalStorageKey:      "session",
						LocalStorageJsonPath: "token|accessToken",
						CookieNames:          []string{"auth_token"},
						HeaderBearer:         true,
						VerifyMethod:         "POST",
						VerifyPath:           "/api/session/check",
						CredentialPlacement:  "json_body",
						JsonBodyField:        "token",
						ValidStatusCodes:     []int32{200},
						ValidJsonField:       "user.id",
						MinTokenLength:       16,
					},
				},
			},
			RateLimit: &pb.ShieldRateLimitConfig{
				Enabled:           true,
				GlobalRps:         20.0,
				GlobalBurst:       40,
				PerIpRps:          2.0,
				PerIpBurst:        10,
				RetryAfterSeconds: 30,
				Tiers: []*pb.RateLimitTier{
					{
						Name:        "deep-pagination",
						QueryRegex:  `(?:^|&)page=(?:[3-9]|[0-9]{2,})`,
						GlobalRps:   2.5,
						GlobalBurst: 5,
					},
				},
			},
			Pow: &pb.ShieldPoWConfig{
				Enabled:              true,
				Difficulty:           20,
				MaxDifficulty:        22,
				ClearanceTtlHours:    672,
				ChallengeHttpCode:    418,
				ChallengeBeforeCache: false,
				BindIpPrefix:         true,
			},
		},
		CachePolicy: &pb.CachePolicyConfig{
			CacheUnauthHtml:             true,
			CacheUnauthJson:             true,
			DefaultUnauthTtlSeconds:     45,
			StaleWhileRevalidateSeconds: 90,
			BypassPathPrefixes:          []string{"/_edge/", "/auth/"},
			PathRules: []*pb.CachePathRule{
				{PathPrefix: "/post/", TtlSeconds: 60},
				{PathPrefix: "/api/user", Bypass: true},
			},
		},
	})

	if !s.IsShieldEnabled("app.example.com") {
		t.Fatal("expected IsShieldEnabled true")
	}

	snap := s.Snapshot()
	data, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}

	var restored pb.Snapshot
	if err := proto.Unmarshal(data, &restored); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}

	s2 := config.NewStore()
	s2.Restore(&restored)

	dc, ok := s2.GetDomain("app.example.com")
	if !ok {
		t.Fatal("expected domain after restore")
	}
	if len(dc.ExtraPorts) != 1 || dc.ExtraPorts[0].OriginPort != 8448 {
		t.Fatalf("expected extra port origin_port=8448, got %+v", dc.ExtraPorts)
	}

	sc, ok := s2.GetShieldConfig("app.example.com")
	if !ok {
		t.Fatal("expected shield config after restore")
	}
	if !sc.Enabled || sc.Mode != "enforce" || sc.Theme == nil || sc.Theme.LoginUrl != "/login" {
		t.Fatalf("unexpected shield theme/mode: %+v", sc)
	}
	if asset := sc.Theme.Assets["brand.svg"]; asset == nil || string(asset.Data) != "<svg/>" {
		t.Fatalf("unexpected restored shield asset: %+v", asset)
	}
	if sc.Auth == nil || len(sc.Auth.Rules) != 1 || sc.Auth.Rules[0].ValidJsonField != "user.id" {
		t.Fatalf("unexpected shield auth rules: %+v", sc.Auth)
	}
	if sc.RateLimit == nil || sc.RateLimit.GlobalRps != 20.0 || len(sc.RateLimit.Tiers) != 1 {
		t.Fatalf("unexpected shield rate_limit config: %+v", sc.RateLimit)
	}
	if sc.Pow == nil || sc.Pow.Difficulty != 20 || sc.Pow.ClearanceTtlHours != 672 || !sc.Pow.BindIpPrefix {
		t.Fatalf("unexpected shield pow config: %+v", sc.Pow)
	}

	cp, ok := s2.GetCachePolicyConfig("app.example.com")
	if !ok {
		t.Fatal("expected cache policy after restore")
	}
	if !cp.CacheUnauthHtml || !cp.CacheUnauthJson || cp.DefaultUnauthTtlSeconds != 45 || len(cp.PathRules) != 2 || len(cp.BypassPathPrefixes) != 2 {
		t.Fatalf("unexpected cache policy after restore: %+v", cp)
	}
}

func TestStore_AllowedPeers_NormalizeAndSnapshotRestore(t *testing.T) {
	s := config.NewStore()

	// Canonicalize IPv4, bracketed IPv6, IPv4-mapped IPv6, single-host CIDR, and network CIDR.
	s.SetAllowedPeer(&pb.AllowedPeer{Ip: "203.0.113.10/32", Label: "node-v4", AddedAt: 100, AddedBy: "admin"})
	s.SetAllowedPeer(&pb.AllowedPeer{Ip: "[2001:0db8:0000:0000::5]", Label: "node-v6", AddedAt: 101, AddedBy: "admin"})
	s.SetAllowedPeer(&pb.AllowedPeer{Ip: "198.51.100.77/24", Label: "net-v4", AddedAt: 102, AddedBy: "admin"})

	if p, ok := s.GetAllowedPeer("2001:db8::5"); !ok || p.Label != "node-v6" {
		t.Fatalf("expected canonical IPv6 lookup to succeed, got ok=%v p=%+v", ok, p)
	}
	if p, ok := s.GetAllowedPeer("::ffff:203.0.113.10"); !ok || p.Ip != "203.0.113.10" {
		t.Fatalf("expected IPv4-mapped IPv6 lookup to match 203.0.113.10, got ok=%v p=%+v", ok, p)
	}
	if p, ok := s.GetAllowedPeer("198.51.100.0/24"); !ok || p.Ip != "198.51.100.0/24" {
		t.Fatalf("expected masked CIDR 198.51.100.0/24, got ok=%v p=%+v", ok, p)
	}

	snap := s.Snapshot()
	data, err := proto.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var restored pb.Snapshot
	if err := proto.Unmarshal(data, &restored); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	s2 := config.NewStore()
	s2.Restore(&restored)
	if got := s2.ListAllowedPeers(); len(got) != 3 {
		t.Fatalf("expected 3 restored allowed peers, got %d", len(got))
	}

	s2.DeleteAllowedPeer("2001:0db8::5")
	if _, ok := s2.GetAllowedPeer("2001:db8::5"); ok {
		t.Fatal("expected deleted IPv6 peer to be absent")
	}
}
