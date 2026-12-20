package analytics_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
)

func TestComputeJA4AndConnContext(t *testing.T) {
	hello1 := &tls.ClientHelloInfo{
		ServerName:        "example.com",
		SupportedVersions: []uint16{0x0a0a, tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites:      []uint16{0x1a1a, tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256},
		SupportedCurves:   []tls.CurveID{tls.CurveID(0x2a2a), tls.X25519, tls.CurveP256},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256},
		SupportedProtos:   []string{"h2", "http/1.1"},
	}
	// Same client with rotated GREASE values MUST produce identical JA4.
	hello2 := &tls.ClientHelloInfo{
		ServerName:        "other.example.org",
		SupportedVersions: []uint16{0x3a3a, tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites:      []uint16{0x4a4a, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384},
		SupportedCurves:   []tls.CurveID{tls.CurveID(0x5a5a), tls.CurveP256, tls.X25519},
		SignatureSchemes:  []tls.SignatureScheme{tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256},
		SupportedProtos:   []string{"h2", "http/1.1"},
	}

	fp1 := analytics.ComputeJA4(hello1)
	fp2 := analytics.ComputeJA4(hello2)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("GREASE rotation changed JA4: %q vs %q", fp1, fp2)
	}
	if !strings.HasPrefix(fp1, "t13d03") || !strings.Contains(fp1, "h2_") {
		t.Fatalf("unexpected JA4 format: %q", fp1)
	}

	// IP literal SNI -> 'i', no ALPN -> '00', TLS 1.2 -> '12'.
	helloIP := &tls.ClientHelloInfo{
		ServerName:        "192.0.2.1",
		SupportedVersions: []uint16{tls.VersionTLS12},
		CipherSuites:      []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
	fpIP := analytics.ComputeJA4(helloIP)
	if !strings.HasPrefix(fpIP, "t12i01") || !strings.Contains(fpIP, "00_") {
		t.Fatalf("unexpected IP/TLS1.2 JA4: %q", fpIP)
	}

	// ConnContext + RecordClientHelloJA4 -> JA4FromRequest round-trip.
	connCtx := analytics.WithJA4ConnContext(context.Background(), nil)
	recorded := analytics.RecordClientHelloJA4(connCtx, hello1)
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil).WithContext(connCtx)
	if got := analytics.JA4FromRequest(req); got != recorded || got != fp1 {
		t.Fatalf("JA4FromRequest = %q, want %q", got, fp1)
	}
}

func TestClassifyUA_AllClassesAndSpoofFlags(t *testing.T) {
	// 1. Empty UA
	if got := analytics.ClassifyUA("", nil, "HTTP/2.0", ""); got.Class != analytics.UAClassEmpty {
		t.Fatalf("empty UA: want %q, got %+v", analytics.UAClassEmpty, got)
	}

	// 2. Known bot
	if got := analytics.ClassifyUA("Mozilla/5.0 (compatible; GPTBot/1.0)", nil, "HTTP/2.0", ""); got.Class != analytics.UAClassKnownBot {
		t.Fatalf("known bot: want %q, got %+v", analytics.UAClassKnownBot, got)
	}

	// 3. CLI / Headless library
	for _, ua := range []string{"curl/8.4.0", "python-requests/2.31.0", "Go-http-client/2.0", "Mozilla/5.0 HeadlessChrome/124.0.0.0"} {
		if got := analytics.ClassifyUA(ua, nil, "HTTP/2.0", ""); got.Class != analytics.UAClassCLILibrary {
			t.Fatalf("CLI %q: want %q, got %+v", ua, analytics.UAClassCLILibrary, got)
		}
	}

	// 4. Ancient browser
	if got := analytics.ClassifyUA("Mozilla/5.0 Chrome/65.0.3325.181 Safari/537.36", nil, "HTTP/1.1", ""); got.Class != analytics.UAClassAncientBrowser {
		t.Fatalf("ancient browser: want %q, got %+v", analytics.UAClassAncientBrowser, got)
	}

	// 5. Legitimate modern Chrome over HTTP/2 with Sec-CH-UA + Sec-Fetch + h2 JA4
	modernH := http.Header{
		"Sec-Ch-Ua":      {`"Chromium";v="128", "Google Chrome";v="128"`},
		"Sec-Fetch-Mode": {"navigate"},
		"Accept":         {"text/html,application/xhtml+xml"},
	}
	chromeUA := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
	good := analytics.ClassifyUA(chromeUA, modernH, "HTTP/2.0", "t13d1506h2_aabbccddeeff_112233445566")
	if good.Class != analytics.UAClassModernBrowser || good.SpoofMismatch || good.MajorVersion != 128 {
		t.Fatalf("legit Chrome misclassified: %+v", good)
	}

	// 6. Spoofed Chrome over HTTP/1.1 missing Sec-CH-UA and Sec-Fetch + bad JA4
	spoofH := http.Header{"Accept": {"text/html"}}
	spoof := analytics.ClassifyUA(chromeUA, spoofH, "HTTP/1.1", "t12d0303h1_aabbccddeeff_112233445566")
	if spoof.Class != analytics.UAClassSpoofed || !spoof.SpoofMismatch {
		t.Fatalf("spoofed Chrome not detected: %+v", spoof)
	}
	flagSet := map[string]bool{}
	for _, f := range spoof.MismatchFlags {
		flagSet[f] = true
	}
	for _, want := range []string{analytics.FlagMissingSecCHUA, analytics.FlagMissingSecFetch, analytics.FlagH1ModernChrome, analytics.FlagJA4UAMismatch} {
		if !flagSet[want] {
			t.Errorf("missing expected spoof flag %q in %v", want, spoof.MismatchFlags)
		}
	}

	// 7. Firefox with Chromium Sec-CH-UA -> sec_ch_on_firefox -> spoofed
	ffH := http.Header{"Sec-Ch-Ua": {`"Chromium";v="128"`}}
	ffSpoof := analytics.ClassifyUA("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0", ffH, "HTTP/2.0", "")
	if ffSpoof.Class != analytics.UAClassSpoofed || !ffSpoof.SpoofMismatch {
		t.Fatalf("Firefox with Sec-CH-UA not flagged as spoofed: %+v", ffSpoof)
	}
}

func TestASNReaderFallbackAndSubnetPrefix(t *testing.T) {
	reader, err := analytics.NewASNReader("")
	if err != nil {
		t.Fatalf("empty ASNReader: %v", err)
	}
	defer func() { _ = reader.Close() }()
	if reader.Available() {
		t.Fatal("empty ASNReader should not report Available")
	}
	if info := reader.LookupString("198.51.100.42:443"); info.Code != "AS0" {
		t.Fatalf("want AS0 fallback, got %+v", info)
	}

	// IPv4 /24, IPv4-mapped IPv6 /24, IPv6 /48
	if got := analytics.SubnetPrefix(netip.MustParseAddr("198.51.100.42")); got != "198.51.100.0/24" {
		t.Fatalf("ipv4 prefix = %q", got)
	}
	if got := analytics.SubnetPrefix(netip.MustParseAddr("::ffff:198.51.100.42")); got != "198.51.100.0/24" {
		t.Fatalf("v4-mapped prefix = %q", got)
	}
	if got := analytics.SubnetPrefix(netip.MustParseAddr("2001:db8:abcd:1234::1")); got != "2001:db8:abcd::/48" {
		t.Fatalf("ipv6 prefix = %q", got)
	}
}

func TestSignalSinkReplaces403HeuristicAndBoundsTopK(t *testing.T) {
	engine := analytics.New(analytics.Config{NodeID: "edge-01"})
	now := time.Date(2026, 4, 15, 14, 0, 0, 0, time.UTC)
	engine.SetNow(now)

	// 1. Plain 403 from origin (NOT WAF!) must NOT increment WAFBlocks!
	origin403 := analytics.Middleware(engine, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.com/private", nil)
	req.Host = "example.com"
	req.RemoteAddr = "198.51.100.10:1234"
	origin403.ServeHTTP(httptest.NewRecorder(), req)

	// 2. Explicit WAF block increments WAFBlocks and records SecurityEvent.
	wafBlock := analytics.Middleware(engine, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		analytics.SetClientGeo(r, "US", "AS64500", "Example Net")
		analytics.MarkWAFBlockedWithRule(r, "942100")
		w.WriteHeader(http.StatusForbidden)
	}))
	reqWAF := httptest.NewRequest(http.MethodGet, "https://example.com/search?q=1+OR+1=1", nil)
	reqWAF.Host = "example.com"
	reqWAF.RemoteAddr = "198.51.100.11:2345"
	reqWAF = reqWAF.WithContext(analytics.WithJA4(reqWAF.Context(), "t13d0504h2_111111111111_222222222222"))
	wafBlock.ServeHTTP(httptest.NewRecorder(), reqWAF)

	// 3. Shield challenge + PoW passed with latency and headless signals.
	shieldHandler := analytics.Middleware(engine, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		analytics.SetClientGeo(r, "DE", "AS64501", "Cloud Host")
		analytics.RecordShield(r, analytics.ShieldSignal{
			Action:          "pow_passed",
			Reason:          "verified",
			HeadlessScore:   75,
			HeadlessSignals: []string{"webdriver", "software_webgl"},
			PoWSolveMs:      240,
		})
		w.WriteHeader(http.StatusOK)
	}))
	reqShield := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/verify-challenge", nil)
	reqShield.Host = "example.com"
	reqShield.RemoteAddr = "203.0.113.5:443"
	shieldHandler.ServeHTTP(httptest.NewRecorder(), reqShield)

	// 4. Stress top-K bounds: 150 distinct ASNs and 80 distinct paths.
	for i := 0; i < 150; i++ {
		engine.Record(analytics.RequestEvent{
			Timestamp:  now,
			Domain:     "example.com",
			StatusCode: 200,
			ASN:        fmt.Sprintf("AS%d", 65000+i),
			Path:       fmt.Sprintf("/p/%d", i%80),
			ClientIP:   fmt.Sprintf("198.51.100.%d", (i%250)+1),
			Subnet:     fmt.Sprintf("198.51.%d.0/24", i),
		})
	}

	engine.Flush()
	buckets := engine.Query(now.Add(-time.Minute), now.Add(time.Minute), analytics.Tier1Min)
	if len(buckets) != 1 {
		t.Fatalf("want 1 bucket, got %d", len(buckets))
	}
	b := buckets[0]
	if b.WAFBlocks != 1 {
		t.Fatalf("want exactly 1 WAFBlock (ignoring non-WAF 403), got %d", b.WAFBlocks)
	}
	if b.ShieldPoWPassed != 1 {
		t.Fatalf("want 1 ShieldPoWPassed, got %d", b.ShieldPoWPassed)
	}
	if b.HeadlessSignals["webdriver"] != 1 || b.HeadlessSignals["software_webgl"] != 1 {
		t.Fatalf("unexpected headless signals: %+v", b.HeadlessSignals)
	}
	if b.PoWSolveMsP50 != 240 || b.PoWSolveMsP95 != 240 {
		t.Fatalf("unexpected PoW solve percentiles: p50=%d p95=%d", b.PoWSolveMsP50, b.PoWSolveMsP95)
	}
	if len(b.ASNs) > analytics.MaxTopK {
		t.Fatalf("ASNs exceeded MaxTopK: %d > %d", len(b.ASNs), analytics.MaxTopK)
	}
	if len(b.Paths) > analytics.MaxTopPaths {
		t.Fatalf("Paths exceeded MaxTopPaths: %d > %d", len(b.Paths), analytics.MaxTopPaths)
	}

	// Security event ring query filtering.
	evs := engine.QuerySecurityEvents(analytics.SecurityEventFilter{MinHeadlessScore: 70})
	if len(evs) != 1 || evs[0].ASN != "AS64501" || evs[0].HeadlessScore != 75 {
		t.Fatalf("unexpected filtered security events: %+v", evs)
	}
	wafEvs := engine.QuerySecurityEvents(analytics.SecurityEventFilter{Action: "waf_block"})
	if len(wafEvs) != 1 || wafEvs[0].RuleID != "942100" {
		t.Fatalf("unexpected waf events: %+v", wafEvs)
	}
}

func TestClusterAnalyticsFanout(t *testing.T) {
	now := time.Date(2026, 4, 15, 15, 0, 0, 0, time.UTC)

	localEng := analytics.New(analytics.Config{NodeID: "edge-01"})
	localEng.SetNow(now)
	localEng.Record(analytics.RequestEvent{
		Timestamp:    now,
		Domain:       "example.com",
		StatusCode:   403,
		WAFBlocked:   true,
		ASN:          "AS64500",
		ASNOrg:       "Net A",
		JA4:          "t13d0504h2_aaaaaaaaaaaa_bbbbbbbbbbbb",
		Subnet:       "198.51.100.0/24",
		Path:         "/api",
		ShieldAction: "drop",
		ClientIP:     "198.51.100.1",
	})
	localEng.Flush()

	peerEng := analytics.New(analytics.Config{NodeID: "edge-02"})
	peerEng.SetNow(now)
	peerEng.Record(analytics.RequestEvent{
		Timestamp:    now.Add(5 * time.Second),
		Domain:       "example.com",
		StatusCode:   418,
		ASN:          "AS64500",
		ASNOrg:       "Net A",
		JA4:          "t13d0504h2_aaaaaaaaaaaa_bbbbbbbbbbbb",
		Subnet:       "198.51.100.0/24",
		Path:         "/api",
		ShieldAction: "challenge",
		ClientIP:     "198.51.100.2",
	})
	peerEng.Flush()

	peerMux := http.NewServeMux()
	peerMux.Handle(analytics.InternalAnalyticsPath, analytics.NewInternalAnalyticsHandler(peerEng))
	peerMux.Handle(analytics.InternalSecurityEventsPath, analytics.NewInternalSecurityEventsHandler(peerEng))
	peerMux.Handle(analytics.InternalSecuritySummaryPath, analytics.NewInternalSecuritySummaryHandler(peerEng))
	peerSrv := httptest.NewServer(peerMux)
	defer peerSrv.Close()

	fanout := analytics.NewClusterAnalyticsFanout(analytics.FanoutConfig{
		LocalNodeID: "edge-01",
		Engine:      localEng,
		Scheme:      "http",
		Timeout:     2 * time.Second,
		Peers: func() []analytics.AnalyticsPeer {
			return []analytics.AnalyticsPeer{
				{NodeID: "edge-01", InternalAddr: "127.0.0.1:4648"},
				{NodeID: "edge-02", InternalAddr: strings.TrimPrefix(peerSrv.URL, "http://")},
			}
		},
	})

	from, to := now.Add(-time.Minute), now.Add(time.Minute)
	sum, errs := fanout.QuerySecuritySummary(context.Background(), "all", "example.com", from, to, analytics.Tier1Min)
	if len(errs) != 0 {
		t.Fatalf("unexpected fanout errs: %+v", errs)
	}
	if sum.TotalRequests != 2 || sum.WAFBlocks != 1 || sum.ShieldChallenges != 1 {
		t.Fatalf("unexpected merged summary: %+v", sum)
	}
	if len(sum.TopASNs) != 1 || sum.TopASNs[0].Requests != 2 || sum.TopASNs[0].UniqueIPs != 2 {
		t.Fatalf("unexpected merged TopASNs: %+v", sum.TopASNs)
	}

	// Merged events sorted newest-first (edge-02 event at +5s comes before edge-01 event at +0s).
	evs, errs := fanout.QuerySecurityEvents(context.Background(), "all", analytics.SecurityEventFilter{Domain: "example.com"})
	if len(errs) != 0 || len(evs) != 2 {
		t.Fatalf("want 2 merged events, got %d (errs=%v)", len(evs), errs)
	}
	if evs[0].NodeID != "edge-02" || evs[1].NodeID != "edge-01" {
		t.Fatalf("events not sorted newest-first across peers: %+v", evs)
	}

	// Single-node query (node=edge-02) returns only edge-02.
	evs2, errs := fanout.QuerySecurityEvents(context.Background(), "edge-02", analytics.SecurityEventFilter{})
	if len(errs) != 0 || len(evs2) != 1 || evs2[0].NodeID != "edge-02" {
		t.Fatalf("single-node filter failed: evs=%+v errs=%v", evs2, errs)
	}
}
