package shield

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// stubThemeProvider implements ThemeProvider for core middleware tests without
// depending on ThemeManager's internal template rendering.
type stubThemeProvider struct {
	mu             sync.Mutex
	challengeCalls int
	rateLimitCalls int
	assetCalls     int
	lastClientCfg  ClientShieldConfig
}

func (st *stubThemeProvider) RenderChallenge(w http.ResponseWriter, statusCode int, theme *ThemeConfig, traceID, retryURL string, clientCfg ClientShieldConfig) error {
	st.mu.Lock()
	st.challengeCalls++
	st.lastClientCfg = clientCfg
	st.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(statusCode)
	_, _ = w.Write([]byte("<html>challenge:" + traceID + "</html>"))
	return nil
}

func (st *stubThemeProvider) RenderRateLimit(w http.ResponseWriter, theme *ThemeConfig, traceID, retryURL string, retryAfterSeconds int, clientCfg ClientShieldConfig) error {
	st.mu.Lock()
	st.rateLimitCalls++
	st.lastClientCfg = clientCfg
	st.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte("<html>rate-limited:" + strconv.Itoa(retryAfterSeconds) + "</html>"))
	return nil
}

func (st *stubThemeProvider) ServeAsset(w http.ResponseWriter, r *http.Request, theme *ThemeConfig, assetName string) {
	st.mu.Lock()
	st.assetCalls++
	st.mu.Unlock()
	if theme != nil {
		if a, ok := theme.Assets[assetName]; ok {
			w.Header().Set("Content-Type", a.ContentType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(a.Data)
			return
		}
	}
	http.NotFound(w, r)
}

func makeFakeJWT(exp int64) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"u1","exp":%d}`, exp)))
	sig := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	return hdr + "." + pay + "." + sig
}

func solveCoreTestPoW(t *testing.T, challengeHex string, difficulty uint8) string {
	t.Helper()
	seed, err := hex.DecodeString(challengeHex)
	if err != nil {
		t.Fatalf("decode challenge hex: %v", err)
	}
	buf := make([]byte, len(seed)+8)
	copy(buf, seed)
	for nonce := uint64(0); nonce < 1_000_000; nonce++ {
		binary.BigEndian.PutUint64(buf[len(seed):], nonce)
		sum := sha256.Sum256(buf)
		if LeadingZeroBits(sum[:]) >= int(difficulty) {
			return hex.EncodeToString(buf)
		}
	}
	t.Fatalf("failed to solve test PoW at difficulty %d", difficulty)
	return ""
}

func originFromTestServer(t *testing.T, srv *httptest.Server) OriginTarget {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server url: %v", err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	port, _ := strconv.Atoi(portStr)
	return OriginTarget{
		Addr:               host,
		Port:               int32(port),
		TLS:                u.Scheme == "https",
		InsecureSkipVerify: true,
	}
}

func TestStoreSyncWildcardAndDefaults(t *testing.T) {
	store := NewStore()
	var changed []string
	store.OnChange(func(domain string, cfg *DomainShieldConfig) {
		if cfg == nil {
			changed = append(changed, "del:"+domain)
		} else {
			changed = append(changed, "set:"+domain)
		}
	})

	store.Sync("*.Example.COM", &pb.ShieldConfig{
		Enabled: true,
		Theme: &pb.ShieldThemeConfig{
			Title:    "Check",
			LoginUrl: "/signin",
			Assets: map[string]*pb.ShieldAsset{
				"logo.svg": {ContentType: "image/svg+xml", Data: []byte("<svg/>")},
			},
		},
		Auth: &pb.ShieldAuthConfig{
			Enabled: true,
			Rules: []*pb.AuthVerifierRule{
				{Name: "r1", LocalStorageKey: "acct", LocalStorageJsonPath: "token", VerifyPath: "/api/me"},
			},
		},
		Pow: &pb.ShieldPoWConfig{Enabled: true},
	})

	cfg, ok := store.Get("sub.example.com")
	if !ok || !cfg.Enabled {
		t.Fatalf("expected wildcard match for sub.example.com, got ok=%v cfg=%+v", ok, cfg)
	}
	if cfg.Auth.CookieName != DefaultAuthCookieName || cfg.PoW.Difficulty != defaultPoWDifficulty || cfg.PoW.ChallengeHTTPCode != 418 {
		t.Fatalf("unexpected defaults: auth=%+v pow=%+v", cfg.Auth, cfg.PoW)
	}
	cc := cfg.ClientConfig()
	if cc.LoginURL != "/signin" || len(cc.LocalStorageExtractors) != 1 || cc.LocalStorageExtractors[0].Key != "acct" {
		t.Fatalf("unexpected ClientConfig: %+v", cc)
	}

	store.Sync("*.example.com", nil)
	if _, ok := store.Get("sub.example.com"); ok {
		t.Fatal("expected wildcard entry deleted")
	}
	if len(changed) != 2 || changed[0] != "set:*.example.com" || changed[1] != "del:*.example.com" {
		t.Fatalf("unexpected change callbacks: %v", changed)
	}
}

func TestClassifierPriorityAndExemptions(t *testing.T) {
	cfg := &DomainShieldConfig{
		Enabled:               true,
		DropAIScrapers:        true,
		ExtraDropUserAgents:   []string{"BadScraper"},
		AllowPathPrefixes:     []string{"/federation/", "/_custom/"},
		AllowUserAgents:       []string{"GoodSearchBot/1.0"},
		ExemptWellKnown:       true,
		ExemptStaticAssets:    true,
		ExemptMachineMetadata: true,
		ExemptAPIFromPoW:      true,
		ExemptNonGetFromPoW:   true,
		ExemptAcceptHeaders:   []string{"application/activity+json"},
	}

	tests := []struct {
		name     string
		method   string
		path     string
		ua       string
		accept   string
		wantDrop bool
		wantRL   bool // ExemptRateLimit
		wantPoW  bool // ExemptPoW
	}{
		{"well-known", "GET", "/.well-known/acme-challenge/abc", "GPTBot/1.0", "", false, true, true},
		{"static-asset", "GET", "/assets/app.woff2", "Mozilla/5.0", "", false, true, true},
		{"allow-prefix", "GET", "/federation/inbox", "curl/8.0", "", false, true, true},
		{"accept-exempt", "GET", "/u/alice", "RemoteServer/1.0", "application/activity+json", false, false, true},
		{"allow-ua", "GET", "/post/1", "GoodSearchBot/1.0", "text/html", false, true, true},
		{"ai-scraper-on-robots", "GET", "/robots.txt", "Mozilla/5.0 (compatible; GPTBot/1.0)", "", true, false, false},
		{"ai-scraper-on-rss", "GET", "/c/news.rss", "ClaudeBot/1.0", "", true, false, false},
		{"custom-drop-ua", "GET", "/sitemap.xml", "MyBadScraper/2", "", true, false, false},
		{"normal-robots", "GET", "/robots.txt", "Mozilla/5.0", "", false, true, true},
		{"normal-opensearch", "GET", "/opensearch.xml", "Mozilla/5.0", "", false, true, true},
		{"normal-rss", "GET", "/c/news.rss", "FeedReader/1.0", "", false, true, true},
		{"normal-atom", "GET", "/updates.atom", "FeedReader/1.0", "", false, true, true},
		{"html-feed-not-exempt", "GET", "/feed", "Mozilla/5.0", "text/html", false, false, false},
		{"api-get", "GET", "/api/v3/post/list", "Mozilla/5.0", "application/json", false, false, true},
		{"post-non-get", "POST", "/submit", "Mozilla/5.0", "text/html", false, false, true},
		{"normal-html-get", "GET", "/post/42", "Mozilla/5.0", "text/html", false, false, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "https://app.example.com"+tc.path, nil)
			if tc.ua != "" {
				req.Header.Set("User-Agent", tc.ua)
			}
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			got := Classify(req, cfg)
			if got.Drop != tc.wantDrop || got.ExemptRateLimit != tc.wantRL || got.ExemptPoW != tc.wantPoW {
				t.Fatalf("got %+v, want Drop=%v ExemptRL=%v ExemptPoW=%v", got, tc.wantDrop, tc.wantRL, tc.wantPoW)
			}
		})
	}
}

func TestCookieSignerAuthAndClearance(t *testing.T) {
	signer := NewCookieSigner([]byte("cluster-secret-for-tests"))
	now := time.Unix(1_750_000_000, 0)

	// Auth cookie roundtrip + domain binding + expiry
	val := signer.SignAuthCookie("app.example.com", SubjectHash("app.example.com", "secret-tok"), "spa-rule", now, time.Hour)
	claims, err := signer.VerifyAuthCookie(val, "app.example.com", now.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("VerifyAuthCookie failed: %v", err)
	}
	if claims.RuleName != "spa-rule" || claims.Domain != "app.example.com" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if _, err := signer.VerifyAuthCookie(val, "other.example.com", now.Add(time.Minute)); err != ErrCookieMismatch {
		t.Fatalf("expected ErrCookieMismatch for cross-domain cookie, got %v", err)
	}
	if _, err := signer.VerifyAuthCookie(val, "app.example.com", now.Add(2*time.Hour)); err != ErrExpiredCookie {
		t.Fatalf("expected ErrExpiredCookie, got %v", err)
	}
	if _, err := signer.VerifyAuthCookie(val+"x", "app.example.com", now); err != ErrInvalidCookie {
		t.Fatalf("expected ErrInvalidCookie on tamper, got %v", err)
	}

	// Clearance cookie: /24 IPv4 prefix binding & UA family binding
	clr := signer.SignClearanceCookie("app.example.com", ExtractUAFamily("Mozilla/5.0 Chrome/124.0"), IPPrefix("198.51.100.12"), now, 24*time.Hour)
	if _, err := signer.VerifyClearanceCookie(clr, "app.example.com", ExtractUAFamily("Mozilla/5.0 Chrome/125.0"), IPPrefix("198.51.100.99"), true, now.Add(time.Hour)); err != nil {
		t.Fatalf("expected same Chrome family + same /24 to pass: %v", err)
	}
	if _, err := signer.VerifyClearanceCookie(clr, "app.example.com", ExtractUAFamily("Mozilla/5.0 Firefox/126.0"), IPPrefix("198.51.100.12"), true, now.Add(time.Hour)); err != ErrCookieMismatch {
		t.Fatalf("expected UA family mismatch, got %v", err)
	}
	if _, err := signer.VerifyClearanceCookie(clr, "app.example.com", ExtractUAFamily("Mozilla/5.0 Chrome/124.0"), IPPrefix("203.0.113.5"), true, now.Add(time.Hour)); err != ErrCookieMismatch {
		t.Fatalf("expected IP /24 mismatch when bindIP=true, got %v", err)
	}
	if _, err := signer.VerifyClearanceCookie(clr, "app.example.com", ExtractUAFamily("Mozilla/5.0 Chrome/124.0"), IPPrefix("203.0.113.5"), false, now.Add(time.Hour)); err != nil {
		t.Fatalf("expected IP change allowed when bindIP=false: %v", err)
	}
	if IPPrefix("2001:db8:abcd:1234::1") != "2001:db8:abcd::/48" {
		t.Fatalf("unexpected IPv6 /48 prefix: %s", IPPrefix("2001:db8:abcd:1234::1"))
	}
}

func TestOriginVerifierSpoofBlockingCachingAndSingleflight(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	validJWT := makeFakeJWT(now.Add(time.Hour).Unix())
	forgedJWT := makeFakeJWT(now.Add(time.Hour).Unix()) + "A" // valid base64url syntax, wrong signature on origin
	expiredJWT := makeFakeJWT(now.Add(-time.Hour).Unix())
	validSPAToken := "valid_spa_token_0123456789abcdef"
	validSessionCookie := "valid_session_cookie_0123456789"

	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		switch r.URL.Path {
		case "/api/v3/site":
			// Mimic endpoints that return HTTP 200 even for unauthenticated/invalid JWTs,
			// distinguishing logged-in users via my_user != null.
			authz := r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			if authz == "Bearer "+validJWT {
				_, _ = w.Write([]byte(`{"site_view":{},"my_user":{"local_user":{"id":42}}}`))
			} else {
				_, _ = w.Write([]byte(`{"site_view":{},"my_user":null}`))
			}
		case "/api/i":
			body, _ := io.ReadAll(r.Body)
			var payload map[string]string
			_ = json.Unmarshal(body, &payload)
			w.Header().Set("Content-Type", "application/json")
			if payload["i"] == validSPAToken {
				_, _ = w.Write([]byte(`{"id":"user-99","username":"alice"}`))
			} else {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid"}`))
			}
		case "/user/settings":
			if strings.Contains(r.Header.Get("Cookie"), "session="+validSessionCookie) {
				// Ensure unrelated cookies were NOT forwarded.
				if strings.Contains(r.Header.Get("Cookie"), "unrelated=") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusOK)
				return
			}
			// Redirect to login — verifier must NOT follow redirect and must treat 302 as invalid.
			http.Redirect(w, r, "/auth/login", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer origin.Close()

	target := originFromTestServer(t, origin)
	verifier := NewOriginVerifier(OriginVerifierConfig{
		Resolver:           OriginResolverFunc(func(host string) (OriginTarget, bool) { return target, true }),
		NowFunc:            func() time.Time { return now },
		FailedVerifyPerMin: 60,
		FailedVerifyBurst:  3,
	})

	jwtRule := AuthVerifierRule{
		Name:                "jwt-rule",
		CookieNames:         []string{"jwt"},
		HeaderBearer:        true,
		VerifyMethod:        "GET",
		VerifyPath:          "/api/v3/site",
		CredentialPlacement: PlacementBearerHeader,
		ValidStatusCodes:    []int{200},
		ValidJSONField:      "my_user",
		RequireJWTFormat:    true,
		MinTokenLength:      16,
	}

	// 1. Spoofed non-JWT cookie ("jwt=fake1234567890123") rejected locally with 0 origin calls!
	ok, err := verifier.Verify(context.Background(), "app.example.com", "198.51.100.1", ExtractedCredential{
		Rule: jwtRule, Token: "fake1234567890123", Source: "origin_cookie",
	}, 10*time.Minute, 30*time.Second)
	if err != nil || ok || originHits.Load() != 0 {
		t.Fatalf("expected bogus JWT rejected locally with 0 origin hits; ok=%v err=%v hits=%d", ok, err, originHits.Load())
	}

	// 2. Expired JWT rejected locally with 0 origin calls!
	ok, err = verifier.Verify(context.Background(), "app.example.com", "198.51.100.1", ExtractedCredential{
		Rule: jwtRule, Token: expiredJWT, Source: "origin_cookie",
	}, 10*time.Minute, 30*time.Second)
	if err != nil || ok || originHits.Load() != 0 {
		t.Fatalf("expected expired JWT rejected locally with 0 origin hits; ok=%v err=%v hits=%d", ok, err, originHits.Load())
	}

	// 3. Valid-syntax forged JWT hits origin once, gets 200 {my_user: null} -> REJECTED + negative-cached!
	for i := 0; i < 5; i++ {
		ok, err = verifier.Verify(context.Background(), "app.example.com", "198.51.100.2", ExtractedCredential{
			Rule: jwtRule, Token: forgedJWT, Source: "origin_cookie",
		}, 10*time.Minute, 30*time.Second)
		if err != nil || ok {
			t.Fatalf("forged JWT must not authenticate: iter=%d ok=%v err=%v", i, ok, err)
		}
	}
	if originHits.Load() != 1 {
		t.Fatalf("expected negative cache to keep forged JWT origin hits at 1, got %d", originHits.Load())
	}

	// 4. Concurrent valid JWT requests coalesce via singleflight & positive cache (only 1 origin hit!).
	originHits.Store(0)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := verifier.Verify(context.Background(), "app.example.com", "198.51.100.3", ExtractedCredential{
				Rule: jwtRule, Token: validJWT, Source: "bearer",
			}, 10*time.Minute, 30*time.Second)
			if e != nil || !v {
				t.Errorf("expected valid JWT to authenticate: v=%v err=%v", v, e)
			}
		}()
	}
	wg.Wait()
	if originHits.Load() != 1 {
		t.Fatalf("expected singleflight+cache to hit origin once, got %d", originHits.Load())
	}

	// 5. JSON body verifier (POST /api/i with {"i": token} + valid_json_field: "id").
	spaRule := AuthVerifierRule{
		Name:                "spa-json-body",
		LocalStorageKey:     "account",
		VerifyMethod:        "POST",
		VerifyPath:          "/api/i",
		CredentialPlacement: PlacementJSONBody,
		JSONBodyField:       "i",
		ValidStatusCodes:    []int{200},
		ValidJSONField:      "id",
		MinTokenLength:      16,
	}
	ok, err = verifier.Verify(context.Background(), "app.example.com", "198.51.100.4", ExtractedCredential{
		Rule: spaRule, Token: validSPAToken, Source: "verify_session",
	}, 10*time.Minute, 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("expected JSON body verifier to accept valid token: ok=%v err=%v", ok, err)
	}

	// 6. Forward-cookies verifier: forwards only configured cookies; rejects 302 redirect.
	cookieRule := AuthVerifierRule{
		Name:                "session-cookie",
		CookieNames:         []string{"session", "remember_token"},
		VerifyMethod:        "GET",
		VerifyPath:          "/user/settings",
		CredentialPlacement: PlacementForwardCookies,
		ValidStatusCodes:    []int{200},
		MinTokenLength:      16,
	}
	reqGood := httptest.NewRequest("GET", "https://app.example.com/", nil)
	reqGood.AddCookie(&http.Cookie{Name: "session", Value: validSessionCookie})
	reqGood.AddCookie(&http.Cookie{Name: "unrelated", Value: "should-not-be-forwarded"})
	creds := ExtractCredentials(reqGood, []AuthVerifierRule{cookieRule})
	if len(creds) != 1 {
		t.Fatalf("expected 1 extracted cookie credential, got %d", len(creds))
	}
	ok, err = verifier.Verify(context.Background(), "app.example.com", "198.51.100.5", creds[0], 10*time.Minute, 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("expected valid session cookie to verify: ok=%v err=%v", ok, err)
	}

	reqBad := httptest.NewRequest("GET", "https://app.example.com/", nil)
	reqBad.AddCookie(&http.Cookie{Name: "session", Value: "invalid_session_cookie_123456"})
	badCreds := ExtractCredentials(reqBad, []AuthVerifierRule{cookieRule})
	ok, err = verifier.Verify(context.Background(), "app.example.com", "198.51.100.6", badCreds[0], 10*time.Minute, 30*time.Second)
	if err != nil || ok {
		t.Fatalf("expected 302 login redirect to reject invalid session cookie: ok=%v err=%v", ok, err)
	}

	// 7. Per-IP failed verification throttling stops bots flooding unique random tokens.
	var sawThrottle bool
	for i := 0; i < 6; i++ {
		_, err = verifier.Verify(context.Background(), "app.example.com", "198.51.100.99", ExtractedCredential{
			Rule: spaRule, Token: fmt.Sprintf("random_invalid_token_%06d", i), Source: "verify_session",
		}, 10*time.Minute, 30*time.Second)
		if err == ErrVerifyRateLimited {
			sawThrottle = true
			break
		}
	}
	if !sawThrottle {
		t.Fatal("expected per-IP failed verification throttling to trigger")
	}
}

func TestRateLimiterRotatingIPsTiersAndPerIP(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	rl := NewRateLimiter(func() time.Time { return now })

	cfg := &DomainShieldConfig{
		Domain:  "app.example.com",
		Enabled: true,
		RateLimit: RateLimitConfig{
			Enabled:     true,
			GlobalRPS:   5,
			GlobalBurst: 10,
			PerIPRPS:    1,
			PerIPBurst:  3,
			RetryAfter:  45 * time.Second,
			Tiers: []RateLimitTierConfig{
				{
					Name:        "deep-pagination",
					QueryRegex:  `(?:^|&)page=(?:[3-9]|[0-9]{2,})`,
					GlobalRPS:   1,
					GlobalBurst: 2,
				},
			},
		},
	}
	rl.SyncDomain("app.example.com", cfg)

	// 1. Deep pagination tier caps globally at 2 across rotating IPs without exhausting site global bucket (10).
	for i := 0; i < 2; i++ {
		ok, _, _ := rl.Allow("app.example.com", fmt.Sprintf("10.0.0.%d", i+1), "/posts", "page=25", &cfg.RateLimit)
		if !ok {
			t.Fatalf("tier request %d should be allowed", i)
		}
	}
	ok, reason, retry := rl.Allow("app.example.com", "10.0.0.99", "/posts", "page=26", &cfg.RateLimit)
	if ok || reason != "tier_global:deep-pagination" || retry != 45 {
		t.Fatalf("expected tier_global:deep-pagination rejection with retry=45, got ok=%v reason=%q retry=%d", ok, reason, retry)
	}

	// 2. Single abusive IP is stopped by per_ip cap (3) without exhausting global pool (8 remaining).
	for i := 0; i < 3; i++ {
		ok, _, _ := rl.Allow("app.example.com", "192.0.2.50", "/", "", &cfg.RateLimit)
		if !ok {
			t.Fatalf("per-ip request %d should be allowed", i)
		}
	}
	ok, reason, _ = rl.Allow("app.example.com", "192.0.2.50", "/", "", &cfg.RateLimit)
	if ok || reason != "per_ip" {
		t.Fatalf("expected per_ip rejection, got ok=%v reason=%q", ok, reason)
	}

	// 3. Rotating proxy flood: 100 distinct IPs can only take the remaining 5 global tokens!
	allowedCount := 0
	globalRejected := 0
	for i := 0; i < 100; i++ {
		ok, reason, _ := rl.Allow("app.example.com", fmt.Sprintf("198.51.%d.%d", i/250, (i%250)+1), "/", "", &cfg.RateLimit)
		if ok {
			allowedCount++
		} else if reason == "global" {
			globalRejected++
		}
	}
	if allowedCount != 5 || globalRejected != 95 {
		t.Fatalf("expected 5 allowed and 95 global rejections across 100 rotating IPs, got allowed=%d globalRejected=%d", allowedCount, globalRejected)
	}
}

func TestShieldFullPipelineEndToEnd(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	validToken := "valid_spa_token_abcdef0123456789"

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/verify" {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			if body["token"] == validToken {
				_, _ = w.Write([]byte(`{"ok":true,"user":{"id":"u-1"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Echo scrubbed headers to verify spoofing protection.
		if r.Header.Get("X-Flaron-Auth") != "" || r.Header.Get("X-Away-Bypass") != "" || r.Header.Get("X-TLS-Fingerprint-JA4") != "" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("spoofed header leaked"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()

	target := originFromTestServer(t, origin)
	store := NewStore()
	themes := &stubThemeProvider{}
	var decisionsMu sync.Mutex
	var decisions []string

	sh := New(Config{
		Store: store,
		Verifier: NewOriginVerifier(OriginVerifierConfig{
			Resolver: OriginResolverFunc(func(host string) (OriginTarget, bool) { return target, true }),
			NowFunc:  func() time.Time { return now },
		}),
		Themes:        themes,
		ClusterSecret: []byte("test-cluster-secret-32bytes-long!"),
		NowFunc:       func() time.Time { return now },
		OnDecision: func(domain, action, reason string) {
			decisionsMu.Lock()
			decisions = append(decisions, action+":"+reason)
			decisionsMu.Unlock()
		},
	})

	store.SyncConfig(&DomainShieldConfig{
		Domain:                "app.example.com",
		Enabled:               true,
		Mode:                  ModeEnforce,
		DropAIScrapers:        true,
		ExemptWellKnown:       true,
		ExemptStaticAssets:    true,
		ExemptMachineMetadata: true,
		ExemptAPIFromPoW:      true,
		ExemptNonGetFromPoW:   true,
		Theme: &ThemeConfig{
			Title:    "Checking browser",
			LoginURL: "/login",
			Assets: map[string]AssetData{
				"brand.svg": {ContentType: "image/svg+xml", Data: []byte("<svg>ok</svg>")},
			},
		},
		Auth: AuthConfig{
			Enabled:          true,
			CookieName:       DefaultAuthCookieName,
			SessionTTL:       24 * time.Hour,
			CacheTTL:         10 * time.Minute,
			NegativeCacheTTL: 30 * time.Second,
			Rules: []AuthVerifierRule{
				{
					Name:                 "spa",
					LocalStorageKey:      "session",
					LocalStorageJSONPath: "token",
					VerifyMethod:         "POST",
					VerifyPath:           "/api/verify",
					CredentialPlacement:  PlacementJSONBody,
					JSONBodyField:        "token",
					ValidStatusCodes:     []int{200},
					ValidJSONField:       "user.id",
					MinTokenLength:       16,
				},
			},
		},
		RateLimit: RateLimitConfig{
			Enabled:     true,
			GlobalRPS:   10,
			GlobalBurst: 3,
			RetryAfter:  20 * time.Second,
		},
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           8, // fast deterministic test difficulty
			ClearanceTTL:         24 * time.Hour,
			ChallengeHTTPCode:    418,
			ChallengeBeforeCache: false,
			BindIPPrefix:         true,
		},
	})

	// Simulate pipeline: IngressMiddleware -> Cache stub (serves /cached) -> ChallengeMiddleware -> Origin stub
	cacheStub := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/cached" && !IsAuthenticated(r.Context()) {
				w.Header().Set("X-Cache-Status", "HIT")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("cached-hit"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	originStub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Flaron-Auth") != "" || r.Header.Get("X-Away-Bypass") != "" || r.Header.Get("X-TLS-Fingerprint-JA4") != "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	})
	handler := sh.IngressMiddleware(cacheStub(sh.ChallengeMiddleware(originStub)))

	// 1. Header scrubbing even on non-shielded domain.
	reqScrub := httptest.NewRequest("GET", "https://unshielded.example.com/", nil)
	reqScrub.Header.Set("X-Flaron-Auth", "forged")
	reqScrub.Header.Set("X-Away-Bypass", "1")
	reqScrub.Header.Set("X-TLS-Fingerprint-JA4", "spoof")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, reqScrub)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected scrubbed headers on unshielded domain, got %d", rec.Code)
	}

	// 1b. Flat /.edge/* Shield endpoints MUST return 404 on non-shielded domains (never reach origin).
	for _, p := range []string{
		"/.edge/assets/brand.svg",
		"/.edge/challenge",
		"/.edge/gate.js",
		"/.edge/verify-session",
	} {
		reqUnshieldedEdge := httptest.NewRequest("GET", "https://unshielded.example.com"+p, nil)
		recEdge := httptest.NewRecorder()
		handler.ServeHTTP(recEdge, reqUnshieldedEdge)
		if recEdge.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s on non-shielded domain, got %d body=%q", p, recEdge.Code, recEdge.Body.String())
		}
	}

	// 2. AI scraper dropped with 403.
	reqBot := httptest.NewRequest("GET", "https://app.example.com/post/1", nil)
	reqBot.Header.Set("User-Agent", "GPTBot/1.0")
	reqBot.RemoteAddr = "198.51.100.10:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBot)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for AI scraper, got %d", rec.Code)
	}

	// 3. Domain-scoped asset endpoint serves uploaded asset and 404s unknown asset.
	reqAsset := httptest.NewRequest("GET", "https://app.example.com/.edge/assets/brand.svg", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqAsset)
	if rec.Code != http.StatusOK || rec.Body.String() != "<svg>ok</svg>" {
		t.Fatalf("expected 200 uploaded asset, got %d %q", rec.Code, rec.Body.String())
	}
	reqMissAsset := httptest.NewRequest("GET", "https://app.example.com/.edge/assets/other.svg", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqMissAsset)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown asset, got %d", rec.Code)
	}

	// 4. Post-cache PoW: cached page serves HIT immediately without PoW!
	reqCached := httptest.NewRequest("GET", "https://app.example.com/cached", nil)
	reqCached.Header.Set("Accept", "text/html")
	reqCached.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqCached.RemoteAddr = "198.51.100.20:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqCached)
	if rec.Code != http.StatusOK || rec.Body.String() != "cached-hit" {
		t.Fatalf("expected cached HIT before PoW, got %d %q", rec.Code, rec.Body.String())
	}

	// 5. Cache miss triggers PoW challenge (418).
	reqMiss := httptest.NewRequest("GET", "https://app.example.com/post/99", nil)
	reqMiss.Header.Set("Accept", "text/html")
	reqMiss.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqMiss.RemoteAddr = "198.51.100.21:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqMiss)
	if rec.Code != 418 {
		t.Fatalf("expected 418 challenge on cache miss, got %d", rec.Code)
	}

	// 6. Solve PoW via /.edge/challenge -> /.edge/verify-challenge -> get clearance cookie.
	reqMake := httptest.NewRequest("POST", "https://app.example.com/.edge/challenge", nil)
	reqMake.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqMake.RemoteAddr = "198.51.100.22:1234"
	recMake := httptest.NewRecorder()
	handler.ServeHTTP(recMake, reqMake)
	if recMake.Code != http.StatusOK {
		t.Fatalf("make-challenge failed: %d %s", recMake.Code, recMake.Body.String())
	}
	var payload ChallengePayload
	if err := json.Unmarshal(recMake.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode challenge payload: %v", err)
	}
	solution := solveCoreTestPoW(t, payload.Challenge, payload.Difficulty)

	verifyBody, _ := json.Marshal(map[string]string{
		"token":           solution,
		"challenge_token": payload.ChallengeToken,
	})
	reqVerify := httptest.NewRequest("POST", "https://app.example.com/.edge/verify-challenge", bytes.NewReader(verifyBody))
	reqVerify.Proto = "HTTP/2.0"
	reqVerify.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqVerify.Header.Set("Sec-CH-UA", `"Chromium";v="125"`)
	reqVerify.RemoteAddr = "198.51.100.22:1234"
	recVerify := httptest.NewRecorder()
	handler.ServeHTTP(recVerify, reqVerify)
	if recVerify.Code != http.StatusOK {
		t.Fatalf("verify challenge failed: %d %s", recVerify.Code, recVerify.Body.String())
	}
	var clearanceCookie *http.Cookie
	for _, c := range recVerify.Result().Cookies() {
		if c.Name == DefaultClearanceCookieName {
			clearanceCookie = c
		}
	}
	if clearanceCookie == nil {
		t.Fatal("expected clearance cookie after PoW verification")
	}

	// Subsequent request with clearance cookie reaches origin!
	reqCleared := httptest.NewRequest("GET", "https://app.example.com/post/99", nil)
	reqCleared.Header.Set("Accept", "text/html")
	reqCleared.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqCleared.RemoteAddr = "198.51.100.23:1234" // same /24!
	reqCleared.AddCookie(clearanceCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqCleared)
	if rec.Code != http.StatusOK || rec.Body.String() != "origin-ok" {
		t.Fatalf("expected cleared request to reach origin, got %d %q", rec.Code, rec.Body.String())
	}

	// 7. Global burst (3) is now exhausted -> next unauth request gets friendly 429!
	reqRL := httptest.NewRequest("GET", "https://app.example.com/post/100", nil)
	reqRL.Header.Set("Accept", "text/html")
	reqRL.RemoteAddr = "203.0.113.55:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqRL)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "20" {
		t.Fatalf("expected 429 with Retry-After=20, got %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}

	// 8. Verify-session endpoint: cross-origin rejected, invalid token -> 401, valid token -> 200 + auth cookie!
	reqXOrigin := httptest.NewRequest("POST", "https://app.example.com/.edge/verify-session", strings.NewReader(`{"token":"`+validToken+`"}`))
	reqXOrigin.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqXOrigin)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin verify-session, got %d", rec.Code)
	}

	reqBadTok := httptest.NewRequest("POST", "https://app.example.com/.edge/verify-session", strings.NewReader(`{"token":"invalid_token_0123456789"}`))
	reqBadTok.Header.Set("Origin", "https://app.example.com")
	reqBadTok.RemoteAddr = "203.0.113.60:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBadTok)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid session token, got %d", rec.Code)
	}

	reqGoodTok := httptest.NewRequest("POST", "https://app.example.com/.edge/verify-session", strings.NewReader(`{"token":"`+validToken+`"}`))
	reqGoodTok.Header.Set("Origin", "https://app.example.com")
	reqGoodTok.RemoteAddr = "203.0.113.61:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqGoodTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid session token, got %d %s", rec.Code, rec.Body.String())
	}
	var authCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == DefaultAuthCookieName {
			authCookie = c
		}
	}
	if authCookie == nil || !authCookie.HttpOnly || !authCookie.Secure {
		t.Fatalf("expected HttpOnly Secure auth cookie, got %+v", authCookie)
	}

	// 9. Authenticated user bypasses exhausted global rate limit AND PoW!
	for i := 0; i < 5; i++ {
		reqAuth := httptest.NewRequest("GET", "https://app.example.com/post/101", nil)
		reqAuth.Header.Set("Accept", "text/html")
		reqAuth.RemoteAddr = "203.0.113.61:1234"
		reqAuth.AddCookie(authCookie)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, reqAuth)
		if rec.Code != http.StatusOK || rec.Body.String() != "origin-ok" {
			t.Fatalf("authenticated request %d should bypass rate limit & PoW, got %d", i, rec.Code)
		}
	}

	// 10. DELETE /.edge/verify-session clears the auth cookie.
	reqLogout := httptest.NewRequest("DELETE", "https://app.example.com/.edge/verify-session", nil)
	reqLogout.Header.Set("Origin", "https://app.example.com")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqLogout)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on logout, got %d", rec.Code)
	}

	// 11. Monitor mode logs & observes without blocking AI scrapers, rate limits, or PoW.
	monitorCfg, _ := store.Get("app.example.com")
	monCopy := *monitorCfg
	monCopy.Mode = ModeMonitor
	store.SyncConfig(&monCopy)

	reqMon := httptest.NewRequest("GET", "https://app.example.com/post/200", nil)
	reqMon.Header.Set("User-Agent", "GPTBot/1.0")
	reqMon.RemoteAddr = "203.0.113.90:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqMon)
	if rec.Code != http.StatusOK {
		t.Fatalf("monitor mode must not block, got %d", rec.Code)
	}
}

func TestShieldConcurrentStoreUpdateAndRequests(t *testing.T) {
	store := NewStore()
	sh := New(Config{
		Store:         store,
		Themes:        MustNewThemeManager(),
		ClusterSecret: []byte("concurrent-test-secret"),
	})
	store.SyncConfig(&DomainShieldConfig{
		Domain:             "race.example.com",
		Enabled:            true,
		Mode:               ModeEnforce,
		DropAIScrapers:     true,
		ExemptStaticAssets: true,
		Theme: &ThemeConfig{
			Title:    "Verify",
			LoginURL: "/login",
			Assets: map[string]AssetData{
				"icon.svg": {ContentType: "image/svg+xml", Data: []byte("<svg/>")},
			},
		},
		RateLimit: RateLimitConfig{
			Enabled:     true,
			GlobalRPS:   50,
			GlobalBurst: 25,
			PerIPRPS:    10,
			PerIPBurst:  5,
		},
		PoW: DomainPoWConfig{
			Enabled:           true,
			Difficulty:        10,
			ChallengeHTTPCode: 418,
		},
	})

	handler := sh.IngressMiddleware(sh.ChallengeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	var wg sync.WaitGroup
	// Concurrent readers/requests across rotating IPs + asset requests
	for i := 0; i < 16; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				targetURL := "https://race.example.com/page"
				if j%5 == 0 {
					targetURL = "https://race.example.com/.edge/assets/icon.svg"
				}
				req := httptest.NewRequest("GET", targetURL, nil)
				req.Header.Set("Accept", "text/html")
				req.RemoteAddr = fmt.Sprintf("198.51.%d.%d:1234", i, j+1)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK && rec.Code != 418 && rec.Code != http.StatusTooManyRequests {
					t.Errorf("unexpected status %d", rec.Code)
				}
			}
		}()
	}

	// Concurrent live Raft-style config updates
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 10; j++ {
			store.Sync("race.example.com", &pb.ShieldConfig{
				Enabled: true,
				Mode:    ModeEnforce,
				Theme: &pb.ShieldThemeConfig{
					Title:    "Verify",
					LoginUrl: "/login",
					Assets: map[string]*pb.ShieldAsset{
						"icon.svg": {ContentType: "image/svg+xml", Data: []byte("<svg/>")},
					},
				},
				RateLimit: &pb.ShieldRateLimitConfig{
					Enabled:     true,
					GlobalRps:   float64(50 + j),
					GlobalBurst: 25,
					PerIpRps:    10,
					PerIpBurst:  5,
				},
				Pow: &pb.ShieldPoWConfig{
					Enabled:           true,
					Difficulty:        10,
					ChallengeHttpCode: 418,
				},
			})
		}
	}()

	wg.Wait()
}

func TestGateJSAnimatedShieldIconOnly(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/.edge/gate.js", nil)
	rec := httptest.NewRecorder()
	ServeBuiltInScript(rec, req, "gate.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for gate.js, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"fg-brand", ">Shield<", "fg-label"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("expected gate.js to omit %q", forbidden)
		}
	}
	for _, required := range []string{
		"<svg",
		"fgspin",
		"fgthrob",
		"fgpop",
		".fg-sr",
		"#10b981",
		"aria-live=\"polite\"",
		"adoptedStyleSheets",
		"MessageChannel",
		"requestSubmit",
		"min_dwell_ms",
		`width="18" height="18"`,
	} {
		if !strings.Contains(body, required) {
			t.Fatalf("expected gate.js to contain %q", required)
		}
	}
}
