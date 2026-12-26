package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/cache"
	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/metrics"
	"github.com/flaron-cdn/flaron/internal/proxy"
	"github.com/flaron-cdn/flaron/internal/shield"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/http2"
	"google.golang.org/protobuf/proto"
)

func solveIntegrationPoW(t *testing.T, challengeHex string, difficulty uint8) string {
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
		if shield.LeadingZeroBits(sum[:]) >= int(difficulty) {
			return hex.EncodeToString(buf)
		}
	}
	t.Fatalf("failed to solve integration PoW at difficulty %d", difficulty)
	return ""
}

func TestEdgePipelineShieldCacheAndProxyIntegration(t *testing.T) {
	const (
		testDomain = "app.example.com"
		validToken = "valid_session_token_0123456789abcdef"
	)

	var originPageHits atomic.Int32
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/session":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			if body["token"] == validToken {
				_, _ = w.Write([]byte(`{"active":true,"user":{"id":"u-42"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"active":false}`))
			return
		case "/api/jwt-check":
			w.Header().Set("Content-Type", "application/json")
			// Always returns 200; valid only when user != null.
			_, _ = w.Write([]byte(`{"user":null}`))
			return
		default:
			if r.Header.Get("X-Flaron-Auth") != "" || r.Header.Get("X-Away-Bypass") != "" || r.Header.Get("X-TLS-Fingerprint-JA4") != "" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("forged header reached origin"))
				return
			}
			n := originPageHits.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=60")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "<html><body>page-render-%d</body></html>", n)
		}
	}))
	defer originSrv.Close()

	u, err := url.Parse(originSrv.URL)
	if err != nil {
		t.Fatalf("parse origin url: %v", err)
	}
	originHost, originPortStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split origin host/port: %v", err)
	}
	originPort, _ := strconv.Atoi(originPortStr)

	cfgStore := config.NewStore()
	cfgStore.SetOrigin(&pb.OriginServer{
		Name:          "origin-1",
		Address:       originHost,
		Ipv4Addresses: []string{originHost},
		Port:          int32(originPort),
		Tls:           false,
	})
	cfgStore.SetDomain(&pb.DomainConfig{
		Domain:       testDomain,
		Origin:       "origin-1",
		CacheEnabled: true,
		Shield: &pb.ShieldConfig{
			Enabled:               true,
			Mode:                  "enforce",
			DropAiScrapers:        true,
			ExemptWellKnown:       true,
			ExemptStaticAssets:    true,
			ExemptMachineMetadata: true,
			ExemptApiFromPow:      true,
			ExemptNonGetFromPow:   true,
			Theme: &pb.ShieldThemeConfig{
				Title:            "Browser Verification",
				RateLimitTitle:   "Traffic Limit Reached",
				RateLimitMessage: "Heavy unauthenticated load. Sign in for unlimited access.",
				LoginUrl:         "/login",
				LoginLabel:       "Sign In",
				LogoUrl:          "/.edge/assets/custom-logo.svg",
				Assets: map[string]*pb.ShieldAsset{
					"custom-logo.svg": {
						ContentType: "image/svg+xml",
						Data:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`),
					},
				},
			},
			Auth: &pb.ShieldAuthConfig{
				Enabled:                 true,
				CookieName:              shield.DefaultAuthCookieName,
				SessionTtlSeconds:       3600,
				CacheTtlSeconds:         300,
				NegativeCacheTtlSeconds: 30,
				Rules: []*pb.AuthVerifierRule{
					{
						Name:                 "spa-token",
						LocalStorageKey:      "session",
						LocalStorageJsonPath: "token",
						VerifyMethod:         "POST",
						VerifyPath:           "/api/session",
						CredentialPlacement:  shield.PlacementJSONBody,
						JsonBodyField:        "token",
						ValidStatusCodes:     []int32{200},
						ValidJsonField:       "user.id",
						MinTokenLength:       16,
					},
					{
						Name:                "cookie-jwt",
						CookieNames:         []string{"jwt"},
						HeaderBearer:        true,
						VerifyMethod:        "GET",
						VerifyPath:          "/api/jwt-check",
						CredentialPlacement: shield.PlacementBearerHeader,
						ValidStatusCodes:    []int32{200},
						ValidJsonField:      "user",
						RequireJwtFormat:    true,
						MinTokenLength:      16,
					},
				},
			},
			RateLimit: &pb.ShieldRateLimitConfig{
				Enabled:           true,
				GlobalRps:         0.01, // very slow refill for deterministic burst exhaustion
				GlobalBurst:       4,
				RetryAfterSeconds: 25,
				Tiers: []*pb.RateLimitTier{
					{
						Name:        "deep-pagination",
						QueryRegex:  `(?:^|&)page=(?:[3-9]|[0-9]{2,})`,
						GlobalRps:   0.01,
						GlobalBurst: 1,
					},
				},
			},
			Pow: &pb.ShieldPoWConfig{
				Enabled:              true,
				Difficulty:           8,
				ClearanceTtlHours:    24,
				ChallengeHttpCode:    418,
				ChallengeBeforeCache: false,
				BindIpPrefix:         true,
			},
		},
		CachePolicy: &pb.CachePolicyConfig{
			CacheUnauthHtml:             true,
			DefaultUnauthTtlSeconds:     60,
			StaleWhileRevalidateSeconds: 120,
		},
	})

	domainStore := &proxyDomainStore{store: cfgStore, originTLSInsecureVerify: true}
	proxySrv, err := proxy.New(proxy.Config{
		Store:          domainStore,
		OriginResolver: domainStore,
		NodeID:         "edge-test",
		Logger:         slog.Default(),
	})
	if err != nil {
		t.Fatalf("create proxy: %v", err)
	}

	cachePolicyStore := cache.NewPolicyStore()
	dc, _ := cfgStore.GetDomain(testDomain)
	cachePolicyStore.Sync(testDomain, cachePolicyFromProto(dc.CachePolicy, dc.Shield))

	responseCache := cache.New(cache.DefaultConfig())
	defer responseCache.Close()
	responseCache.SetPolicyStore(cachePolicyStore)
	responseCache.SetAuthChecker(func(r *http.Request) bool {
		return shield.IsAuthenticated(r.Context())
	})

	shieldStore := shield.NewStore()
	shieldStore.Sync(testDomain, dc.Shield)

	metricsReg := prometheus.NewRegistry()
	metricsCollector := metrics.NewCollector(metricsReg)

	shieldMW := shield.New(shield.Config{
		Store: shieldStore,
		Verifier: shield.NewOriginVerifier(shield.OriginVerifierConfig{
			Resolver: &shieldOriginResolver{store: cfgStore, originTLSInsecureVerify: true},
		}),
		Themes:        shield.MustNewThemeManager(),
		ClusterSecret: deriveKey("integration-cluster-secret", "shield"),
		Logger:        slog.Default(),
		OnDecision:    shieldMetricsObserver(metricsCollector),
	})

	handler := buildEdgePipeline(
		nil, nil, nil, nil, nil,
		shieldMW,
		responseCache,
		&storeCacheChecker{store: cfgStore},
		nil,
		proxySrv.HTTPSHandler(),
		slog.Default(),
	)

	// 1. Spoofed Cookie: jwt=fake + forged internal headers do NOT bypass PoW (must get 418)!
	reqSpoof := httptest.NewRequest("GET", "https://"+testDomain+"/posts/hello", nil)
	reqSpoof.Header.Set("Accept", "text/html")
	reqSpoof.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqSpoof.Header.Set("X-Flaron-Auth", "forged")
	reqSpoof.Header.Set("X-Away-Bypass", "1")
	reqSpoof.AddCookie(&http.Cookie{Name: "jwt", Value: "fake_spoofed_jwt_value_123456"})
	reqSpoof.RemoteAddr = "198.51.100.1:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, reqSpoof)
	if rec.Code != 418 {
		t.Fatalf("spoofed jwt cookie must NOT bypass PoW, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Browser Verification") {
		t.Fatalf("expected custom theme title in challenge HTML, got: %s", rec.Body.String())
	}

	// 2. Solve PoW via /.edge/challenge -> /.edge/verify-challenge -> get clearance cookie.
	reqMake := httptest.NewRequest("POST", "https://"+testDomain+shield.EndpointMakeChallenge, nil)
	reqMake.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqMake.RemoteAddr = "198.51.100.2:1234"
	recMake := httptest.NewRecorder()
	handler.ServeHTTP(recMake, reqMake)
	if recMake.Code != http.StatusOK {
		t.Fatalf("make-challenge failed: %d", recMake.Code)
	}
	var ch shield.ChallengePayload
	if err := json.Unmarshal(recMake.Body.Bytes(), &ch); err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}
	solution := solveIntegrationPoW(t, ch.Challenge, ch.Difficulty)
	verifyBody, _ := json.Marshal(map[string]string{
		"token":           solution,
		"challenge_token": ch.ChallengeToken,
	})
	reqVer := httptest.NewRequest("POST", "https://"+testDomain+shield.EndpointVerifyChallenge, bytes.NewReader(verifyBody))
	reqVer.Proto = "HTTP/2.0"
	reqVer.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqVer.Header.Set("Sec-CH-UA", `"Chromium";v="125"`)
	reqVer.RemoteAddr = "198.51.100.2:1234"
	recVer := httptest.NewRecorder()
	handler.ServeHTTP(recVer, reqVer)
	if recVer.Code != http.StatusOK {
		t.Fatalf("verify challenge failed: %d %s", recVer.Code, recVer.Body.String())
	}
	var clearance *http.Cookie
	for _, c := range recVer.Result().Cookies() {
		if c.Name == shield.DefaultClearanceCookieName {
			clearance = c
		}
	}
	if clearance == nil {
		t.Fatal("expected clearance cookie")
	}

	// 3. Cleared unauth visitor fetches /home -> MISS (hits origin once & warms cache).
	reqWarm := httptest.NewRequest("GET", "https://"+testDomain+"/home", nil)
	reqWarm.Header.Set("Accept", "text/html")
	reqWarm.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqWarm.RemoteAddr = "198.51.100.2:1234"
	reqWarm.AddCookie(clearance)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqWarm)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Cache-Status") != "MISS" {
		t.Fatalf("expected 200 MISS on cache warm, got %d cache=%q", rec.Code, rec.Header().Get("X-Cache-Status"))
	}
	if originPageHits.Load() != 1 {
		t.Fatalf("expected 1 origin hit, got %d", originPageHits.Load())
	}

	// 4. Another unauth visitor (NO clearance cookie!) requests /home -> served from cache HIT before PoW!
	reqHit := httptest.NewRequest("GET", "https://"+testDomain+"/home", nil)
	reqHit.Header.Set("Accept", "text/html")
	reqHit.Header.Set("User-Agent", "Mozilla/5.0 Firefox/126.0")
	reqHit.RemoteAddr = "203.0.113.10:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqHit)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Cache-Status") != "HIT" {
		t.Fatalf("expected 200 HIT on cached unauth page, got %d cache=%q", rec.Code, rec.Header().Get("X-Cache-Status"))
	}
	if originPageHits.Load() != 1 {
		t.Fatalf("cache HIT must not touch origin; hits=%d", originPageHits.Load())
	}

	// 5. Deep pagination tier (?page=15) caps at 1 globally, then returns themed 429 HTML!
	reqPage1 := httptest.NewRequest("GET", "https://"+testDomain+"/posts?page=15", nil)
	reqPage1.Header.Set("Accept", "text/html")
	reqPage1.RemoteAddr = "203.0.113.20:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqPage1)
	if rec.Code != 418 { // allowed by tier burst=1 (4th global token), then challenged on cache miss
		t.Fatalf("expected 418 on first deep-page miss, got %d", rec.Code)
	}

	reqPage2 := httptest.NewRequest("GET", "https://"+testDomain+"/posts?page=16", nil)
	reqPage2.Header.Set("Accept", "text/html")
	reqPage2.RemoteAddr = "203.0.113.21:1234" // different rotating IP!
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqPage2)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "25" {
		t.Fatalf("expected 429 with Retry-After=25 on deep-pagination tier, got %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if !strings.Contains(rec.Body.String(), "Traffic Limit Reached") || !strings.Contains(rec.Body.String(), "/login") {
		t.Fatalf("expected themed 429 HTML with custom title and login link, got: %s", rec.Body.String())
	}

	// 6. Declarative POST /.edge/verify-session -> __Host-flaron-auth bypasses exhausted rate limit & PoW AND bypasses cache!
	reqSess := httptest.NewRequest("POST", "https://"+testDomain+shield.EndpointVerifySession, strings.NewReader(`{"token":"`+validToken+`"}`))
	reqSess.Header.Set("Origin", "https://"+testDomain)
	reqSess.RemoteAddr = "203.0.113.30:1234"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqSess)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify-session failed: %d %s", rec.Code, rec.Body.String())
	}
	var authCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == shield.DefaultAuthCookieName {
			authCookie = c
		}
	}
	if authCookie == nil {
		t.Fatal("expected signed auth cookie from verify-session")
	}

	// Authenticated request to /home bypasses exhausted global rate limit, bypasses PoW, AND bypasses unauth HTML cache!
	reqAuth := httptest.NewRequest("GET", "https://"+testDomain+"/home", nil)
	reqAuth.Header.Set("Accept", "text/html")
	reqAuth.RemoteAddr = "203.0.113.30:1234"
	reqAuth.AddCookie(authCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqAuth)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Cache-Status") != "BYPASS" {
		t.Fatalf("authenticated request must bypass rate limit, PoW, and unauth HTML cache; got %d cache=%q", rec.Code, rec.Header().Get("X-Cache-Status"))
	}
	if originPageHits.Load() != 2 {
		t.Fatalf("authenticated request must reach origin fresh, expected 2 origin hits, got %d", originPageHits.Load())
	}

	// 7. health.edge.internal on port 80 returns 200 OK normally and 503 when draining.
	httpHandler := proxySrv.HTTPHandler()
	reqHealth := httptest.NewRequest("GET", "http://health.edge.internal/", nil)
	rec = httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, reqHealth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for health.edge.internal, got %d", rec.Code)
	}
	proxySrv.SetDraining(true)
	rec = httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, reqHealth)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for health.edge.internal while draining, got %d", rec.Code)
	}
	// Other hosts still 301 redirect to HTTPS on port 80.
	reqRedir := httptest.NewRequest("GET", "http://"+testDomain+"/foo?a=1", nil)
	rec = httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, reqRedir)
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "https://"+testDomain+"/foo?a=1" {
		t.Fatalf("expected 301 redirect for normal host, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 8. Verify Shield Prometheus counters incremented across challenge, pow, ratelimit, verify_session, auth_bypass.
	recMetrics := httptest.NewRecorder()
	metrics.Handler(metricsReg).ServeHTTP(recMetrics, httptest.NewRequest("GET", "/metrics", nil))
	metricsBody := recMetrics.Body.String()
	for _, want := range []string{
		`flaron_shield_requests_total{action="challenge"} 2`,
		`flaron_shield_requests_total{action="ratelimit"} 1`,
		`flaron_shield_requests_total{action="auth_bypass"} 1`,
		`flaron_shield_pow_total{outcome="issued"} 1`,
		`flaron_shield_pow_total{outcome="passed"} 1`,
		`flaron_shield_auth_verify_total{outcome="valid"} 1`,
	} {
		if !strings.Contains(metricsBody, want) {
			t.Fatalf("expected Prometheus metric %q in /metrics output:\n%s", want, metricsBody)
		}
	}

	// 9. Verify custom Shield auth cookie names propagate into cache.Policy.AuthCookieNames.
	customPolicy := cachePolicyFromProto(
		&pb.CachePolicyConfig{CacheUnauthHtml: true, DefaultUnauthTtlSeconds: 30},
		&pb.ShieldConfig{
			Enabled: true,
			Auth: &pb.ShieldAuthConfig{
				Enabled:    true,
				CookieName: "__Host-custom-edge-auth",
				Rules: []*pb.AuthVerifierRule{
					{Name: "custom", CookieNames: []string{"custom_sid", "alt_tok"}},
				},
			},
		},
	)
	if customPolicy == nil || len(customPolicy.AuthCookieNames) != 3 {
		t.Fatalf("expected 3 AuthCookieNames propagated from Shield.Auth, got %+v", customPolicy)
	}
}

func TestEdgeHTTP2ALPNAndStreamingServerConfig(t *testing.T) {
	issuer := acme.NewSelfSignedIssuer(24 * time.Hour)
	bundle, err := issuer.Issue(t.Context(), "h2.example.com", nil)
	if err != nil {
		t.Fatalf("issue self-signed cert: %v", err)
	}
	tlsCert, err := tls.X509KeyPair(bundle.CertPEM, bundle.KeyPEM)
	if err != nil {
		t.Fatalf("parse keypair: %v", err)
	}

	tlsCfg := newEdgeTLSConfig(staticCertProvider{cert: &tlsCert})
	srv, err := newEdgeHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(r.Proto))
	}), tlsCfg)
	if err != nil {
		t.Fatalf("newEdgeHTTPServer: %v", err)
	}
	if srv.WriteTimeout != 0 {
		t.Fatalf("expected WriteTimeout=0 for SSE/streaming safety, got %v", srv.WriteTimeout)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	client := &http.Client{
		Transport: &http2.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         "h2.example.com",
			},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := client.Get("https://" + ln.Addr().String() + "/ping")
	if err != nil {
		t.Fatalf("http2 GET failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 negotiation, got %s", resp.Proto)
	}
}

type staticCertProvider struct {
	cert *tls.Certificate
}

func (p staticCertProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return p.cert, nil
}

func TestWaitForRaftReplayRestoresExtraPortsAndShield(t *testing.T) {
	dataDir := t.TempDir()

	// Pick an ephemeral localhost port for Raft.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc port: %v", err)
	}
	raftAddr := ln.Addr().String()
	_ = ln.Close()

	// 1. Bootstrap a single-node cluster and commit a DomainConfig with ExtraPorts + Shield.
	node1, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:    "replay-test",
		BindAddr:  raftAddr,
		DataDir:   dataDir,
		Bootstrap: true,
		Logger:    slog.Default(),
	})
	if err != nil {
		t.Fatalf("bootstrap node1: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !node1.IsLeader() {
		if time.Now().After(deadline) {
			_ = node1.Shutdown()
			t.Fatal("node1 failed to elect leader")
		}
		time.Sleep(50 * time.Millisecond)
	}

	payload, err := proto.Marshal(&pb.DomainConfig{
		Domain: "chat.example.com",
		Origin: "origin-1",
		ExtraPorts: []*pb.ExtraPort{
			{Port: 18448, Protocol: "https", OriginPort: 443},
		},
		Shield: &pb.ShieldConfig{Enabled: true, Mode: "enforce"},
	})
	if err != nil {
		_ = node1.Shutdown()
		t.Fatalf("marshal domain: %v", err)
	}
	if err := node1.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_CONFIG_UPDATE,
		Payload: payload,
	}, 5*time.Second); err != nil {
		_ = node1.Shutdown()
		t.Fatalf("apply domain: %v", err)
	}
	if err := node1.Shutdown(); err != nil {
		t.Fatalf("shutdown node1: %v", err)
	}

	// 2. Copy persisted raft.db into a fresh directory (cluster.Node.Shutdown leaves
	// the BoltDB fd open in-process) and reopen via NewNode (simulating `flaron serve`).
	dataDir2 := t.TempDir()
	dbBytes, err := os.ReadFile(filepath.Join(dataDir, "raft.db"))
	if err != nil {
		t.Fatalf("read persisted raft.db: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir2, "raft.db"), dbBytes, 0o600); err != nil {
		t.Fatalf("write copied raft.db: %v", err)
	}

	node2, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:   "replay-test",
		BindAddr: raftAddr,
		DataDir:  dataDir2,
		Logger:   slog.Default(),
	})
	if err != nil {
		t.Fatalf("reopen node2: %v", err)
	}
	defer func() { _ = node2.Shutdown() }()

	waitForRaftReplay(node2, 10*time.Second, slog.Default())

	ports := collectExtraPorts(node2)
	if len(ports) != 1 || ports[0] != 18448 {
		t.Fatalf("expected extra port [18448] immediately after waitForRaftReplay, got %v", ports)
	}
	dc, ok := node2.Store().GetDomain("chat.example.com")
	if !ok || dc.Shield == nil || !dc.Shield.Enabled {
		t.Fatalf("expected replayed domain with Shield enabled, got ok=%v dc=%+v", ok, dc)
	}
}

func TestShieldSecretCrossNodeCookiePortability(t *testing.T) {
	const (
		testDomain = "portal.example.com"
		validToken = "valid_cross_node_token_0123456789"
	)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/session" {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["token"] == validToken {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"user":{"id":"u-1"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()

	u, _ := url.Parse(origin.URL)
	originHost, originPortStr, _ := net.SplitHostPort(u.Host)
	originPort, _ := strconv.Atoi(originPortStr)

	makeNodeHandler := func(nodeSecret string) http.Handler {
		cfgStore := config.NewStore()
		cfgStore.SetOrigin(&pb.OriginServer{
			Name:          "origin-1",
			Address:       originHost,
			Ipv4Addresses: []string{originHost},
			Port:          int32(originPort),
		})
		shieldCfg := &pb.ShieldConfig{
			Enabled: true,
			Mode:    "enforce",
			Auth: &pb.ShieldAuthConfig{
				Enabled:           true,
				CookieName:        shield.DefaultAuthCookieName,
				SessionTtlSeconds: 3600,
				Rules: []*pb.AuthVerifierRule{
					{
						Name:                "spa",
						LocalStorageKey:     "session",
						VerifyMethod:        "POST",
						VerifyPath:          "/api/session",
						CredentialPlacement: shield.PlacementJSONBody,
						JsonBodyField:       "token",
						ValidStatusCodes:    []int32{200},
						ValidJsonField:      "user.id",
						MinTokenLength:      16,
					},
				},
			},
			Pow: &pb.ShieldPoWConfig{
				Enabled:           true,
				Difficulty:        8,
				ClearanceTtlHours: 24,
				ChallengeHttpCode: 418,
				BindIpPrefix:      false,
			},
		}
		cfgStore.SetDomain(&pb.DomainConfig{
			Domain: testDomain,
			Origin: "origin-1",
			Shield: shieldCfg,
		})
		sStore := shield.NewStore()
		sStore.Sync(testDomain, shieldCfg)
		sh := shield.New(shield.Config{
			Store: sStore,
			Verifier: shield.NewOriginVerifier(shield.OriginVerifierConfig{
				Resolver: &shieldOriginResolver{store: cfgStore},
			}),
			Themes:        shield.MustNewThemeManager(),
			ClusterSecret: resolveShieldSecret(nodeSecret),
			Logger:        slog.Default(),
		})
		return sh.IngressMiddleware(sh.ChallengeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("origin-ok"))
		})))
	}

	// 1. With shared FLARON_SHIELD_SECRET and DIFFERENT FLARON_NODE_SECRET values:
	t.Setenv("FLARON_SHIELD_SECRET", "shared-fleet-shield-secret-for-tests")
	nodeA := makeNodeHandler("node-a-unique-secret")
	nodeB := makeNodeHandler("node-b-unique-secret")

	// Mint auth cookie on Node A -> verify accepted on Node B.
	reqAuth := httptest.NewRequest("POST", "https://"+testDomain+shield.EndpointVerifySession, strings.NewReader(`{"token":"`+validToken+`"}`))
	reqAuth.Header.Set("Origin", "https://"+testDomain)
	recA := httptest.NewRecorder()
	nodeA.ServeHTTP(recA, reqAuth)
	if recA.Code != http.StatusOK {
		t.Fatalf("nodeA verify-session failed: %d", recA.Code)
	}
	var authCookie *http.Cookie
	for _, c := range recA.Result().Cookies() {
		if c.Name == shield.DefaultAuthCookieName {
			authCookie = c
		}
	}
	if authCookie == nil {
		t.Fatal("expected auth cookie from nodeA")
	}

	reqBAuth := httptest.NewRequest("GET", "https://"+testDomain+"/dashboard", nil)
	reqBAuth.Header.Set("Accept", "text/html")
	reqBAuth.AddCookie(authCookie)
	recB := httptest.NewRecorder()
	nodeB.ServeHTTP(recB, reqBAuth)
	if recB.Code != http.StatusOK {
		t.Fatalf("expected nodeA auth cookie to validate on nodeB via shared FLARON_SHIELD_SECRET, got %d", recB.Code)
	}

	// Mint PoW challenge on Node A -> verify solution on Node B -> clearance works on Node A!
	reqMake := httptest.NewRequest("POST", "https://"+testDomain+shield.EndpointMakeChallenge, nil)
	reqMake.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	recMake := httptest.NewRecorder()
	nodeA.ServeHTTP(recMake, reqMake)
	if recMake.Code != http.StatusOK {
		t.Fatalf("nodeA make-challenge failed: %d", recMake.Code)
	}
	var ch shield.ChallengePayload
	if err := json.Unmarshal(recMake.Body.Bytes(), &ch); err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}
	sol := solveIntegrationPoW(t, ch.Challenge, ch.Difficulty)
	verBody, _ := json.Marshal(map[string]string{"token": sol, "challenge_token": ch.ChallengeToken})
	reqVerB := httptest.NewRequest("POST", "https://"+testDomain+shield.EndpointVerifyChallenge, bytes.NewReader(verBody))
	reqVerB.Proto = "HTTP/2.0"
	reqVerB.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqVerB.Header.Set("Sec-CH-UA", `"Chromium";v="125"`)
	recVerB := httptest.NewRecorder()
	nodeB.ServeHTTP(recVerB, reqVerB)
	if recVerB.Code != http.StatusOK {
		t.Fatalf("expected nodeA PoW challenge to verify on nodeB, got %d %s", recVerB.Code, recVerB.Body.String())
	}
	var clrCookie *http.Cookie
	for _, c := range recVerB.Result().Cookies() {
		if c.Name == shield.DefaultClearanceCookieName {
			clrCookie = c
		}
	}
	if clrCookie == nil {
		t.Fatal("expected clearance cookie from nodeB")
	}

	reqAClr := httptest.NewRequest("GET", "https://"+testDomain+"/page", nil)
	reqAClr.Header.Set("Accept", "text/html")
	reqAClr.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	reqAClr.AddCookie(clrCookie)
	recAClr := httptest.NewRecorder()
	nodeA.ServeHTTP(recAClr, reqAClr)
	if recAClr.Code != http.StatusOK {
		t.Fatalf("expected nodeB clearance cookie to validate on nodeA, got %d", recAClr.Code)
	}

	// 2. Fallback: when FLARON_SHIELD_SECRET is unset, keys derive from FLARON_NODE_SECRET.
	t.Setenv("FLARON_SHIELD_SECRET", "")
	if bytes.Equal(resolveShieldSecret("node-a-unique-secret"), resolveShieldSecret("node-b-unique-secret")) {
		t.Fatal("expected distinct derived shield keys when FLARON_SHIELD_SECRET is unset")
	}
	if !bytes.Equal(resolveShieldSecret("node-a-unique-secret"), deriveKey("node-a-unique-secret", "shield")) {
		t.Fatal("expected fallback to deriveKey(nodeSecret, \"shield\")")
	}
}
