package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/aurora"
	"github.com/flaron-cdn/flaron/internal/certstore"
	"github.com/flaron-cdn/flaron/internal/cluster"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/fetchproxy"
	speed "github.com/flaron-cdn/flaron/internal/probes/speed"
	"github.com/flaron-cdn/flaron/internal/proxy"
	"github.com/flaron-cdn/flaron/internal/secrets"
	"github.com/flaron-cdn/flaron/internal/shield"
	"github.com/flaron-cdn/flaron/internal/waf"
	"google.golang.org/protobuf/proto"
)

func startTestRaftNode(t *testing.T) *cluster.Node {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	raftAddr := ln.Addr().String()
	_ = ln.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:    "edge-test-1",
		BindAddr:  raftAddr,
		DataDir:   t.TempDir(),
		Bootstrap: true,
		Logger:    logger,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() { _ = node.Shutdown() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if node.IsLeader() {
			return node
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("test raft node did not become leader")
	return nil
}

func TestPlatformLiveWiringAndHotReload(t *testing.T) {
	node := startTestRaftNode(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 1. Aurora Map live FSM sync
	aStore := aurora.NewStore()
	syncAuroraStore(node, aStore, logger)
	if err := node.SetAuroraMap(&pb.AuroraMapEntry{
		Id:      "m1",
		Domain:  "example.com",
		Name:    "blocked",
		Entries: map[string]string{"203.0.113.5": "1"},
	}); err != nil {
		t.Fatalf("SetAuroraMap: %v", err)
	}
	if maps := aStore.GetMaps("example.com"); maps["blocked"] == nil || maps["blocked"].Entries["203.0.113.5"] != "1" {
		t.Fatalf("expected aurora map synced live, got %+v", maps)
	}
	if err := node.DeleteAuroraMap("example.com", "blocked"); err != nil {
		t.Fatalf("DeleteAuroraMap: %v", err)
	}
	if maps := aStore.GetMaps("example.com"); maps["blocked"] != nil {
		t.Fatalf("expected aurora map deleted live, got %+v", maps)
	}

	// 2. Global WAF live FSM sync
	wafMW, err := waf.NewMiddleware(waf.Config{
		DomainConfig: &storeWAFConfig{store: node.Store()},
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("waf.NewMiddleware: %v", err)
	}
	syncWAFConfig(node, wafMW, logger)

	// Enable domain with WAF
	dcBytes, _ := proto.Marshal(&pb.DomainConfig{
		Domain:     "app.example.com",
		Origin:     "orig-1",
		WafEnabled: true,
		HealthCheck: &pb.HealthCheckConfig{
			Path:             "/healthz",
			IntervalSeconds:  10,
			TimeoutSeconds:   2,
			FailureThreshold: 2,
		},
	})
	origBytes, _ := proto.Marshal(&pb.OriginServer{
		Name:    "orig-1",
		Address: "203.0.113.20",
		Port:    8080,
	})
	if err := node.Apply(&pb.RaftLogEntry{Type: pb.EntryType_ORIGIN_UPDATE, Payload: origBytes}, 5*time.Second); err != nil {
		t.Fatalf("apply origin: %v", err)
	}

	hc := proxy.NewHealthChecker(proxy.HealthCheckConfig{})
	syncHealthChecker(node, hc, logger)

	if err := node.Apply(&pb.RaftLogEntry{Type: pb.EntryType_CONFIG_UPDATE, Payload: dcBytes}, 5*time.Second); err != nil {
		t.Fatalf("apply domain: %v", err)
	}
	if statuses := hc.Statuses(); len(statuses) != 1 || !statuses["orig-1"] {
		t.Fatalf("expected orig-1 registered in live HealthChecker, got %+v", statuses)
	}

	// Push Global WAF rule via FSM
	wafBytes, _ := proto.Marshal(&pb.WAFConfig{
		GlobalEnabled:        true,
		DefaultParanoiaLevel: 2,
		CustomRules:          []string{`SecRule REQUEST_URI "@contains /custom-deny" "id:299100,phase:1,deny,status:403,nolog"`},
	})
	if err := node.Apply(&pb.RaftLogEntry{Type: pb.EntryType_WAF_RULE_UPDATE, Payload: wafBytes}, 5*time.Second); err != nil {
		t.Fatalf("apply waf config: %v", err)
	}
	h := wafMW.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/custom-deny", nil)
	req.Host = "app.example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from live Global WAF rule, got %d", rec.Code)
	}

	// 3. GlobalSettings live hot-reloader across all wired components
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	authSvc := admin.NewService(node.Store(), node.Store(), admin.ServiceConfig{LockoutThreshold: 10, LockoutDuration: 15 * time.Minute})
	sessMgr := admin.NewSessionManager(key, 4*time.Hour)
	adminMW := admin.NewMiddleware(authSvc, sessMgr, admin.MiddlewareConfig{RateLimit: 20, RateLimitWindow: time.Minute})
	analyticsEng := analytics.New(analytics.Config{Logger: logger})
	speedRunner := speed.NewRunner(speed.Config{EdgeLocation: "edge-test-1"})
	fetchH := fetchproxy.NewHandler(fetchproxy.Config{
		Validator:    &fetchProxyKeyValidator{auth: authSvc},
		AllowedHosts: map[string]struct{}{"*": {}},
		Logger:       logger,
	})
	proxySrv, err := proxy.New(proxy.Config{
		Store:  &proxyDomainStore{store: node.Store()},
		NodeID: "edge-test-1",
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	reloader := &runtimeReloader{
		node:              node,
		dataDir:           t.TempDir(),
		defaultSigningKey: key,
		proxySrv:          proxySrv,
		wafMW:             wafMW,
		healthChecker:     hc,
		analyticsEngine:   analyticsEng,
		adminAuth:         authSvc,
		adminSession:      sessMgr,
		adminMiddleware:   adminMW,
		optional: &optionalServices{
			speedRunner:  speedRunner,
			fetchHandler: fetchH,
		},
		logger: logger,
	}
	node.FSM().SetGlobalSettingsChangeFunc(reloader.Apply)

	newSignKey := make([]byte, 32)
	_, _ = rand.Read(newSignKey)
	gsBytes, _ := proto.Marshal(&pb.GlobalSettings{
		AdminEmail:                   "ops@example.com",
		DefaultTtl:                   180,
		DefaultMaxBodyBytes:          8 << 20,
		ProxyTimeoutSeconds:          15,
		SessionTtlHours:              12,
		AdminRateLimit:               100,
		AuthLockoutThreshold:         5,
		AuthLockoutMinutes:           30,
		SpeedProbeIntervalSeconds:    120,
		HealthCheckIntervalSeconds:   20,
		MetricsRollupIntervalSeconds: 30,
		WebrtcSessionTimeoutSeconds:  45,
		FetchProxyMaxResponseBytes:   4 << 20,
		SessionSigningKey:            newSignKey,
		AcmeStaging:                  true,
	})
	if err := node.Apply(&pb.RaftLogEntry{Type: pb.EntryType_GLOBAL_SETTINGS_UPDATE, Payload: gsBytes}, 5*time.Second); err != nil {
		t.Fatalf("apply global settings: %v", err)
	}

	// Verify session cookie minted after signing key rotation verifies cleanly.
	cookie, err := sessMgr.Create(admin.AuthInfo{Username: "alice", Role: pb.UserRole_ADMIN})
	if err != nil {
		t.Fatalf("sessMgr.Create after rotation: %v", err)
	}
	if info, err := sessMgr.Verify(cookie.Value); err != nil || info.Username != "alice" {
		t.Fatalf("sessMgr.Verify after rotation: info=%+v err=%v", info, err)
	}

	// 4. Quasar setup + CertStoreManager ImportPEM & DeleteCert
	secStore, err := secrets.NewStore(deriveKey("test-secret", "secrets"))
	if err != nil {
		t.Fatalf("secrets.NewStore: %v", err)
	}
	qCtrl, qDB, err := setupQuasar(node, t.TempDir(), secStore, logger)
	if err != nil {
		t.Fatalf("setupQuasar: %v", err)
	}
	defer func() { _ = qDB.Close() }()
	if qCtrl == nil {
		t.Fatal("expected non-nil quasar control service")
	}

	cs, err := certstore.NewStore(t.TempDir(), deriveKey("test-secret", "certstore"))
	if err != nil {
		t.Fatalf("certstore.NewStore: %v", err)
	}
	selfSigned := acme.NewSelfSignedIssuer(24 * time.Hour)
	bundle, err := selfSigned.Issue(context.Background(), "upload.example.com", []string{"upload.example.com"})
	if err != nil {
		t.Fatalf("selfSigned.Issue: %v", err)
	}
	certMgr := &certStoreManagerAdapter{
		store:   cs,
		node:    node,
		logger:  logger,
		timeout: 5 * time.Second,
	}
	meta, err := certMgr.ImportPEM(context.Background(), "upload.example.com", bundle.CertPEM, bundle.KeyPEM)
	if err != nil {
		t.Fatalf("ImportPEM: %v", err)
	}
	if meta.Domain != "upload.example.com" || len(meta.Sha256Fingerprint) == 0 {
		t.Fatalf("unexpected imported cert meta: %+v", meta)
	}
	if _, ok := node.Store().GetCertMeta("upload.example.com"); !ok {
		t.Fatal("expected imported cert metadata in Raft store")
	}
	if err := certMgr.DeleteCert(context.Background(), "upload.example.com"); err != nil {
		t.Fatalf("DeleteCert: %v", err)
	}
	if _, ok := node.Store().GetCertMeta("upload.example.com"); ok {
		t.Fatal("expected cert metadata deleted from Raft store")
	}
}

type wiringTestCertProvider struct {
	cert tls.Certificate
}

func (p wiringTestCertProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return &p.cert, nil
}

func TestShieldMitigationsJA4AndClusterRLWiring(t *testing.T) {
	node := startTestRaftNode(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 1. Live Raft -> MitigationStore sync (SetMitigation & DeleteMitigation).
	mStore := shield.NewMitigationStore()
	syncMitigations(node, mStore, logger)
	now := time.Now().UTC()
	if err := node.SetMitigation(&pb.MitigationRule{
		Id:         "mit-asn-1",
		Domain:     "app.example.com",
		MatchType:  shield.MatchASN,
		MatchValue: "AS64512",
		Action:     shield.MitigationDrop,
		ExpiresAt:  now.Add(10 * time.Minute).Unix(),
		Reason:     "abuse burst",
		CreatedBy:  "admin",
		CreatedAt:  now.Unix(),
	}); err != nil {
		t.Fatalf("SetMitigation: %v", err)
	}
	rule, matched := mStore.Match("app.example.com", shield.MitigationContext{ASN: "AS64512"}, now)
	if !matched || rule.ID != "mit-asn-1" || rule.Action != shield.MitigationDrop {
		t.Fatalf("expected mitigation rule matched, got matched=%v rule=%+v", matched, rule)
	}
	if err := node.DeleteMitigation("mit-asn-1"); err != nil {
		t.Fatalf("DeleteMitigation: %v", err)
	}
	if _, matched := mStore.Match("app.example.com", shield.MitigationContext{ASN: "AS64512"}, now); matched {
		t.Fatal("expected deleted mitigation rule to stop matching")
	}

	// 2. Internal :4648 RL delta handler merges peer counters into ClusterRateCoordinator.
	coord := shield.NewClusterRateCoordinator(shield.ClusterRLConfig{
		NodeID:        "edge-test-1",
		WindowSeconds: 10,
	})
	rlHandler := newInternalRLDeltasHandler(coord)
	peerBatch := shield.RateDeltaBatch{
		NodeID:        "edge-peer-2",
		WindowID:      now.Unix() / 10,
		WindowSeconds: 10,
		Counters:      map[string]int64{"rl:global:app.example.com": 10},
		SentAt:        now,
	}
	body, err := json.Marshal(peerBatch)
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, internalRLDeltasPath, bytes.NewReader(body))
	rlHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 from internal RL delta handler, got %d", rec.Code)
	}
	// Limit is 1 rps * 10s = 10 requests; peer already consumed 10, so next local request must be denied.
	if coord.Allow("rl:global:app.example.com", 1, 10, true, now) {
		t.Fatal("expected ClusterRateCoordinator.Allow to deny once peer deltas saturated fleet budget")
	}

	// 3. Real TLS handshake via newEdgeTLSConfig + newEdgeHTTPServer captures live JA4 fingerprint.
	issuer := acme.NewSelfSignedIssuer(time.Hour)
	bundle, err := issuer.Issue(context.Background(), "ja4.example.com", []string{"ja4.example.com"})
	if err != nil {
		t.Fatalf("issue self-signed cert: %v", err)
	}
	tlsCert, err := tls.X509KeyPair(bundle.CertPEM, bundle.KeyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	edgeTLS := newEdgeTLSConfig(wiringTestCertProvider{cert: tlsCert})
	var capturedJA4 string
	srv, err := newEdgeHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedJA4 = analytics.JA4FromRequest(r)
		w.WriteHeader(http.StatusOK)
	}), edgeTLS)
	if err != nil {
		t.Fatalf("newEdgeHTTPServer: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", edgeTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // test-only self-signed localhost cert
				ServerName:         "ja4.example.com",
			},
		},
	}
	resp, err := client.Get("https://" + ln.Addr().String() + "/probe")
	if err != nil {
		t.Fatalf("HTTPS GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if !strings.HasPrefix(capturedJA4, "t") || len(strings.Split(capturedJA4, "_")) != 3 {
		t.Fatalf("expected valid JA4 fingerprint captured on TLS handshake, got %q", capturedJA4)
	}

	// 4. ClusterAnalyticsFanout queries local engine cleanly.
	eng := analytics.New(analytics.Config{NodeID: "edge-test-1", Logger: logger})
	eng.Record(analytics.RequestEvent{
		Timestamp:    now,
		Domain:       "app.example.com",
		StatusCode:   http.StatusTooManyRequests,
		ClientIP:     "203.0.113.42",
		Subnet:       "203.0.113.0/24",
		ASN:          "AS64512",
		Country:      "AU",
		JA4:          capturedJA4,
		ShieldAction: "ratelimit",
		ShieldReason: "cluster_global",
	})
	eng.Flush()

	fanout := buildAnalyticsFanout(node, "edge-test-1", eng, http.DefaultClient, nil)
	sum, errs := fanout.QuerySecuritySummary(context.Background(), "all", "app.example.com", now.Add(-time.Hour), now.Add(time.Hour), analytics.Tier1Min)
	if len(errs) != 0 {
		t.Fatalf("unexpected fanout peer errors: %+v", errs)
	}
	if sum.TotalRequests != 1 || sum.ShieldRateLimits != 1 {
		t.Fatalf("expected 1 total / 1 rate-limited in fanout summary, got %+v", sum)
	}
}

func TestEdgePipeline_ScrubsForgedHeadersAndStampsAuthoritativeUpstreamHeaders(t *testing.T) {
	var upstreamHeaders http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	origHost, origPortStr, err := net.SplitHostPort(strings.TrimPrefix(origin.URL, "http://"))
	if err != nil {
		t.Fatalf("parse origin URL: %v", err)
	}
	var origPort int32
	for _, ch := range origPortStr {
		origPort = origPort*10 + int32(ch-'0')
	}

	node := startTestRaftNode(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	origBytes, _ := proto.Marshal(&pb.OriginServer{Name: "orig-attr", Address: origHost, Port: origPort})
	if err := node.Apply(&pb.RaftLogEntry{Type: pb.EntryType_ORIGIN_UPDATE, Payload: origBytes}, 5*time.Second); err != nil {
		t.Fatalf("apply origin: %v", err)
	}
	dcBytes, _ := proto.Marshal(&pb.DomainConfig{Domain: "attr.example.com", Origin: "orig-attr"})
	if err := node.Apply(&pb.RaftLogEntry{Type: pb.EntryType_CONFIG_UPDATE, Payload: dcBytes}, 5*time.Second); err != nil {
		t.Fatalf("apply domain: %v", err)
	}

	proxySrv, err := proxy.New(proxy.Config{
		Store:  &proxyDomainStore{store: node.Store()},
		NodeID: "edge-test-1",
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	shieldStore := shield.NewStore()
	shieldStore.SyncConfig(&shield.DomainShieldConfig{
		Domain:              "attr.example.com",
		Enabled:             true,
		Mode:                shield.ModeEnforce,
		ExemptAPIFromPoW:    true,
		ExemptNonGetFromPoW: true,
		PoW: shield.DomainPoWConfig{
			Enabled:       true,
			Difficulty:    16,
			CookieBinding: shield.CookieBindNone,
			ClearanceTTL:  time.Hour,
		},
	})
	shieldMW := shield.New(shield.Config{
		Store:         shieldStore,
		ClusterSecret: []byte("test-secret-key-32-bytes-long!!!"),
		Logger:        logger,
	})
	eng := analytics.New(analytics.Config{NodeID: "edge-test-1", Logger: logger})

	handler := buildEdgePipelineWithOptions(
		eng, nil, nil,
		nil, nil, nil, nil,
		shieldMW, nil, nil, nil,
		proxySrv.HTTPSHandler(),
		logger,
	)

	// Send a request with forged client X-Flaron-*, X-Geo-*, X-Away-*, X-Edge-Location
	// AND a spoofed modern Chrome UA over HTTP/1.0 (triggers X-Flaron-UA-Spoof).
	req := httptest.NewRequest(http.MethodPost, "https://attr.example.com/api/v1/signup", nil)
	req.Proto = "HTTP/1.0"
	req.ProtoMajor = 1
	req.ProtoMinor = 0
	req.Host = "attr.example.com"
	req.RemoteAddr = "203.0.113.55:44444"
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("X-Flaron-JA4", "forged-ja4")
	req.Header.Set("X-Flaron-Shield-Status", "pow=pass")
	req.Header.Set("X-Flaron-Shield-Difficulty", "24")
	req.Header.Set("X-Geo-Country", "ZZ")
	req.Header.Set("X-Geo-ASN", "AS99999")
	req.Header.Set("X-Geo-ASN-Org", "Forged ISP")
	req.Header.Set("X-Edge-Location", "forged-edge")
	req.Header.Set("X-Away-Challenge-Pow-Result", "pass")
	req = req.WithContext(analytics.WithJA4(req.Context(), "t13d1516h2_8daaf6152771_e5627efa2ab1"))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}

	if got := upstreamHeaders.Get("X-Flaron-JA4"); got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatalf("X-Flaron-JA4 = %q, want authoritative JA4", got)
	}
	if got := upstreamHeaders.Get("X-Flaron-UA-Class"); got != analytics.UAClassSpoofed {
		t.Fatalf("X-Flaron-UA-Class = %q, want %q", got, analytics.UAClassSpoofed)
	}
	if got := upstreamHeaders.Get("X-Flaron-UA-Spoof"); got == "" {
		t.Fatal("expected non-empty X-Flaron-UA-Spoof for Chrome-over-HTTP/1.0")
	}
	if got := upstreamHeaders.Get("X-Flaron-Shield-Status"); got != "exempt=api" {
		t.Fatalf("X-Flaron-Shield-Status = %q, want exempt=api (forged pow=pass scrubbed)", got)
	}
	if got := upstreamHeaders.Get("X-Flaron-Shield-Difficulty"); got != "" {
		t.Fatalf("forged X-Flaron-Shield-Difficulty leaked: %q", got)
	}
	if got := upstreamHeaders.Get("X-Geo-Country"); got != "" {
		t.Fatalf("forged X-Geo-Country leaked: %q", got)
	}
	if got := upstreamHeaders.Get("X-Geo-ASN"); got != "" {
		t.Fatalf("forged X-Geo-ASN leaked: %q", got)
	}
	if got := upstreamHeaders.Get("X-Geo-ASN-Org"); got != "" {
		t.Fatalf("forged X-Geo-ASN-Org leaked: %q", got)
	}
	if got := upstreamHeaders.Get("X-Edge-Location"); got != "edge-test-1" {
		t.Fatalf("X-Edge-Location = %q, want edge-test-1", got)
	}
	if got := upstreamHeaders.Get("X-Away-Challenge-Pow-Result"); got != "" {
		t.Fatalf("forged X-Away-* leaked: %q", got)
	}
}
