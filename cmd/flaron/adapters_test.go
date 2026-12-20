package main

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/cache"
	"github.com/flaron-cdn/flaron/internal/certstore"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/dns"
	"github.com/flaron-cdn/flaron/internal/fetchproxy"
	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/flaron-cdn/flaron/internal/probe"
	"github.com/flaron-cdn/flaron/internal/proxy"
	"github.com/flaron-cdn/flaron/internal/rum"
	"github.com/flaron-cdn/flaron/internal/waf"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestProxyDomainStore_LookupDomain_Found(t *testing.T) {
	store := config.NewStore()
	store.SetOrigin(&pb.OriginServer{
		Name:    "web1",
		Address: "10.0.0.1",
		Port:    8080,
		Tls:     true,
	})
	store.SetDomain(&pb.DomainConfig{
		Domain:       "example.com",
		Origin:       "web1",
		Websocket:    true,
		MaxBodyBytes: 1024,
		RedirectTo:   "",
		Wildcard:     false,
		ExtraPorts:   []*pb.ExtraPort{{Port: 8443, Protocol: "https"}},
	})

	adapter := &proxyDomainStore{store: store}
	info, ok := adapter.LookupDomain("example.com")
	if !ok {
		t.Fatal("expected domain to be found")
	}
	if info.Domain != "example.com" {
		t.Fatalf("domain: got %q, want %q", info.Domain, "example.com")
	}
	if info.OriginAddr != "10.0.0.1" {
		t.Fatalf("origin addr: got %q, want %q", info.OriginAddr, "10.0.0.1")
	}
	if info.OriginPort != 8080 {
		t.Fatalf("origin port: got %d, want %d", info.OriginPort, 8080)
	}
	if !info.OriginTLS {
		t.Fatal("expected OriginTLS=true")
	}
	if !info.Websocket {
		t.Fatal("expected Websocket=true")
	}
	if info.MaxBodyBytes != 1024 {
		t.Fatalf("max body: got %d, want %d", info.MaxBodyBytes, 1024)
	}
	if len(info.ExtraPorts) != 1 || info.ExtraPorts[0].Port != 8443 {
		t.Fatalf("extra ports: got %v", info.ExtraPorts)
	}
}

func TestProxyDomainStore_LookupDomain_NotFound(t *testing.T) {
	store := config.NewStore()
	adapter := &proxyDomainStore{store: store}
	_, ok := adapter.LookupDomain("missing.com")
	if ok {
		t.Fatal("expected not found")
	}
}

func TestProxyDomainStore_LookupDomain_DirectIP(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{
		Domain: "direct.com",
		Origin: "192.168.1.1",
	})

	adapter := &proxyDomainStore{store: store}
	info, ok := adapter.LookupDomain("direct.com")
	if !ok {
		t.Fatal("expected domain to be found")
	}
	if info.OriginAddr != "192.168.1.1" {
		t.Fatalf("origin addr: got %q, want %q", info.OriginAddr, "192.168.1.1")
	}
	if info.OriginPort != 80 {
		t.Fatalf("origin port: got %d, want 80 (default)", info.OriginPort)
	}
}

func TestProxyCertProvider_GetCertificate_NotFound(t *testing.T) {
	cs := mustCertStore(t)

	adapter := &proxyCertProvider{store: cs}
	_, err := adapter.GetCertificate(&tls.ClientHelloInfo{ServerName: "missing.com"})
	if err == nil {
		t.Fatal("expected error for missing cert")
	}
}

func TestStoreCertChecker_CertStatuses(t *testing.T) {
	store := config.NewStore()
	now := time.Now()

	store.SetCertMeta(&pb.CertMetadata{
		Domain:   "expiring.com",
		NotAfter: timestamppb.New(now.Add(48 * time.Hour)),
	})
	store.SetCertMeta(&pb.CertMetadata{
		Domain:   "fresh.com",
		NotAfter: timestamppb.New(now.Add(60 * 24 * time.Hour)),
	})
	store.SetCertMeta(&pb.CertMetadata{
		Domain: "no-expiry.com",
	})

	adapter := &storeCertChecker{store: store}
	statuses := adapter.CertStatuses()

	if len(statuses) != 2 {
		t.Fatalf("expected 2 statuses (skip nil NotAfter), got %d", len(statuses))
	}

	found := make(map[string]bool)
	for _, s := range statuses {
		found[s.Domain] = true
		if s.Domain == "expiring.com" && !s.Warning {
			t.Error("expected warning for cert expiring in 2 days")
		}
		if s.Domain == "fresh.com" && s.Warning {
			t.Error("expected no warning for cert expiring in 60 days")
		}
	}
	if !found["expiring.com"] || !found["fresh.com"] {
		t.Fatalf("expected both expiring.com and fresh.com, got %v", found)
	}
}

func TestStoreRenewalLockReader(t *testing.T) {
	store := config.NewStore()
	store.SetRenewalLock(&pb.CertRenewalLock{
		Domain:       "locked.com",
		LockedByNode: "node-1",
		ExpiresAt:    timestamppb.New(time.Now().Add(5 * time.Minute)),
	})

	adapter := &storeRenewalLockReader{store: store}
	lock, ok := adapter.GetRenewalLock("locked.com")
	if !ok {
		t.Fatal("expected lock found")
	}
	if lock.Domain != "locked.com" {
		t.Fatalf("domain: got %q, want %q", lock.Domain, "locked.com")
	}

	_, ok = adapter.GetRenewalLock("missing.com")
	if ok {
		t.Fatal("expected not found")
	}
}

func TestStoreCertMetaReader(t *testing.T) {
	store := config.NewStore()
	store.SetCertMeta(&pb.CertMetadata{
		Domain: "test.com",
		Issuer: "test-ca",
	})

	adapter := &storeCertMetaReader{store: store}
	meta, ok := adapter.GetCertMeta("test.com")
	if !ok {
		t.Fatal("expected meta found")
	}
	if meta.Domain != "test.com" {
		t.Fatalf("domain: got %q, want %q", meta.Domain, "test.com")
	}

	metas := adapter.ListCertMeta()
	if len(metas) != 1 {
		t.Fatalf("expected 1 meta, got %d", len(metas))
	}
}

func mustCertStore(t *testing.T) *certstore.Store {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	cs, err := certstore.NewStore(t.TempDir(), key)
	if err != nil {
		t.Fatalf("new certstore: %v", err)
	}
	return cs
}

func TestStoreWAFConfig_Enabled(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{
		Domain:                "waf.com",
		WafEnabled:            true,
		WafParanoiaLevel:      2,
		WafDetectionOnly:      true,
		WafBodyBypassPrefixes: []string{"/_matrix/media"},
		WafBodyLimitAction:    "skip",
	})

	adapter := &storeWAFConfig{store: store}
	cfg, ok := adapter.WAFConfigForDomain("waf.com")
	if !ok {
		t.Fatal("expected domain found")
	}
	if !cfg.Enabled {
		t.Error("expected WAF enabled")
	}
	if cfg.ParanoiaLevel != 2 {
		t.Errorf("paranoia: got %d, want 2", cfg.ParanoiaLevel)
	}
	if !cfg.DetectionOnly {
		t.Error("expected detection-only mode")
	}
	if len(cfg.BodyBypassPrefixes) != 1 || cfg.BodyBypassPrefixes[0] != "/_matrix/media" {
		t.Errorf("body bypass prefixes: got %v, want [/_matrix/media]", cfg.BodyBypassPrefixes)
	}
	if cfg.BodyLimitAction != "skip" {
		t.Errorf("body limit action: got %q, want skip", cfg.BodyLimitAction)
	}
}

func TestStoreWAFConfig_Missing(t *testing.T) {
	store := config.NewStore()
	adapter := &storeWAFConfig{store: store}
	_, ok := adapter.WAFConfigForDomain("missing.com")
	if ok {
		t.Fatal("expected not found")
	}
}

func TestStoreCacheChecker_Enabled(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{
		Domain:       "cached.com",
		CacheEnabled: true,
	})
	store.SetDomain(&pb.DomainConfig{
		Domain:       "nocache.com",
		CacheEnabled: false,
	})

	adapter := &storeCacheChecker{store: store}
	if !adapter.IsCacheEnabled("cached.com") {
		t.Error("expected cache enabled for cached.com")
	}
	if adapter.IsCacheEnabled("nocache.com") {
		t.Error("expected cache disabled for nocache.com")
	}
	if adapter.IsCacheEnabled("unknown.com") {
		t.Error("expected cache disabled for unknown domain")
	}
}

func TestStoreProbeConfig(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{
		Domain:                     "probe.com",
		ProbeInject:                true,
		ProbeInjectExcludePrefixes: []string{"/api/", "/admin/"},
	})
	store.SetDomain(&pb.DomainConfig{
		Domain:      "noprobe.com",
		ProbeInject: false,
	})

	adapter := &storeProbeConfig{store: store}
	if !adapter.ProbeInjectEnabled("probe.com") {
		t.Error("expected probe enabled for probe.com")
	}
	if adapter.ProbeInjectEnabled("noprobe.com") {
		t.Error("expected probe disabled for noprobe.com")
	}
	if adapter.ProbeInjectEnabled("unknown.com") {
		t.Error("expected probe disabled for unknown domain")
	}

	prefixes := adapter.ProbeExcludePrefixes("probe.com")
	if len(prefixes) != 2 {
		t.Fatalf("expected 2 prefixes, got %d", len(prefixes))
	}
	if prefixes[0] != "/api/" || prefixes[1] != "/admin/" {
		t.Errorf("unexpected prefixes: %v", prefixes)
	}

	if prefixes := adapter.ProbeExcludePrefixes("unknown.com"); prefixes != nil {
		t.Errorf("expected nil for unknown domain, got %v", prefixes)
	}
}

func TestHealthCheckerUpstream(t *testing.T) {
	hc := proxy.NewHealthChecker(proxy.HealthCheckConfig{})
	hc.AddOrigin("web1", "http://10.0.0.1:8080/health")
	hc.AddOrigin("web2", "http://10.0.0.2:8080/health")

	adapter := &healthCheckerUpstream{checker: hc}
	statuses := adapter.UpstreamStatuses()
	if len(statuses) != 2 {
		t.Fatalf("expected 2 statuses, got %d", len(statuses))
	}
	if !statuses["web1"] || !statuses["web2"] {
		t.Errorf("expected both healthy by default, got %v", statuses)
	}
}

func TestSlogAuditLogger(t *testing.T) {
	logger := &slogAuditLogger{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	logger.Log(waf.AuditEntry{
		Domain:   "test.com",
		RuleID:   942100,
		Action:   "deny",
		Severity: "CRITICAL",
	})
}

func TestMiddlewareChain_WAFBlocksBeforeProxy(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{
		Domain:     "chain.com",
		WafEnabled: true,
	})

	wafMW, err := waf.NewMiddleware(waf.Config{
		DomainConfig: &storeWAFConfig{store: store},
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("create waf: %v", err)
	}

	backendCalled := false
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalled = true
		w.WriteHeader(http.StatusOK)
	})

	handler := wafMW.Wrap(backend)

	attackURI := "/search?" + url.Values{"q": {"' UNION SELECT * FROM users--"}}.Encode()
	req := httptest.NewRequest(http.MethodGet, attackURI, nil)
	req.Host = "chain.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatalf("expected WAF to block, got %d", rec.Code)
	}
	if backendCalled {
		t.Error("expected backend NOT to be called when WAF blocks")
	}
}

func TestMiddlewareChain_CacheServesHit(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{
		Domain:       "cache-chain.com",
		CacheEnabled: true,
	})

	responseCache := cache.New(cache.DefaultConfig())
	cacheChecker := &storeCacheChecker{store: store}

	callCount := 0
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fake-image-data"))
	})

	p := pipeline.New([]pipeline.Stage{{
		Name: "cache",
		Wrap: func(next http.Handler) http.Handler {
			return responseCache.Middleware(cacheChecker, next)
		},
	}})
	handler := p.Handler(backend)

	req := httptest.NewRequest(http.MethodGet, "/img/logo.png", nil)
	req.Host = "cache-chain.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("first request: expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Cache-Status") != "MISS" {
		t.Errorf("first request: expected MISS, got %q", rec.Header().Get("X-Cache-Status"))
	}

	req = httptest.NewRequest(http.MethodGet, "/img/logo.png", nil)
	req.Host = "cache-chain.com"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("second request: expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Cache-Status") != "HIT" {
		t.Errorf("second request: expected HIT, got %q", rec.Header().Get("X-Cache-Status"))
	}
	if callCount != 1 {
		t.Errorf("expected backend called once, got %d", callCount)
	}
}

func TestMiddlewareChain_ProbeInjectsScript(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{
		Domain:      "probe-chain.com",
		ProbeInject: true,
	})

	probeInjector := probe.NewInjector(&storeProbeConfig{store: store}, "speed.probe.test")

	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><head></head><body>Hello</body></html>"))
	})

	handler := probeInjector.Wrap(backend)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "probe-chain.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body := rec.Body.String()
	if !contains(body, "probe.js") {
		t.Error("expected probe.js script tag in response body")
	}
	if !contains(body, "</head>") {
		t.Error("expected </head> to still be present")
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// --- Phase 3 adapter tests ---

func TestRumGeoAdapter(t *testing.T) {
	tests := []struct {
		name        string
		ip          net.IP
		results     map[string]*dns.GeoResult
		wantCountry string
		wantCity    string
	}{
		{
			name: "known IP returns country and city",
			ip:   net.ParseIP("1.2.3.4"),
			results: map[string]*dns.GeoResult{
				"1.2.3.4": {CountryCode: "AU", CityName: "Brisbane"},
			},
			wantCountry: "AU",
			wantCity:    "Brisbane",
		},
		{
			name:        "unknown IP returns fallbacks",
			ip:          net.ParseIP("10.0.0.1"),
			results:     map[string]*dns.GeoResult{},
			wantCountry: "XX",
			wantCity:    "",
		},
		{
			name: "empty city returns empty string",
			ip:   net.ParseIP("8.8.8.8"),
			results: map[string]*dns.GeoResult{
				"8.8.8.8": {CountryCode: "US", CityName: ""},
			},
			wantCountry: "US",
			wantCity:    "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			geo := dns.NewStaticGeo(tc.results)
			adapter := &rumGeoAdapter{geo: geo}
			country, city := adapter.Lookup(tc.ip)
			if country != tc.wantCountry {
				t.Errorf("country: got %q, want %q", country, tc.wantCountry)
			}
			if city != tc.wantCity {
				t.Errorf("city: got %q, want %q", city, tc.wantCity)
			}
		})
	}
}

func TestRumGeoAdapter_Interface(t *testing.T) {
	var _ rum.GeoResolver = (*rumGeoAdapter)(nil)
}

func TestProxyGeoAdapter(t *testing.T) {
	tests := []struct {
		name    string
		ip      net.IP
		results map[string]*dns.GeoResult
		wantNil bool
		want    *proxy.GeoResult
	}{
		{
			name: "known IP returns full result",
			ip:   net.ParseIP("1.2.3.4"),
			results: map[string]*dns.GeoResult{
				"1.2.3.4": {CountryCode: "AU", CityName: "Brisbane", Latitude: -27.47, Longitude: 153.03},
			},
			want: &proxy.GeoResult{CountryCode: "AU", CityName: "Brisbane", Latitude: -27.47, Longitude: 153.03},
		},
		{
			name:    "unknown IP returns nil",
			ip:      net.ParseIP("10.0.0.1"),
			results: map[string]*dns.GeoResult{},
			wantNil: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			geo := dns.NewStaticGeo(tc.results)
			adapter := &proxyGeoAdapter{geo: geo}
			got := adapter.Lookup(tc.ip)
			if tc.wantNil {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatal("expected non-nil result")
			}
			if got.CountryCode != tc.want.CountryCode || got.CityName != tc.want.CityName {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestProxyGeoAdapter_Interface(t *testing.T) {
	var _ proxy.GeoResolver = (*proxyGeoAdapter)(nil)
}

func TestRumRecorderAdapter_NoOp(t *testing.T) {
	adapter := &rumRecorderAdapter{}
	// Should not panic; RUM data goes to Prometheus only.
	adapter.RecordRUM("syd-1", "AU", "Sydney", 42.5, 100.0)
}

func TestRumRecorderAdapter_Interface(t *testing.T) {
	var _ rum.Recorder = (*rumRecorderAdapter)(nil)
}

func TestFetchProxyKeyValidator_ValidKey(t *testing.T) {
	store := config.NewStore()

	hash, err := bcrypt.GenerateFromPassword([]byte("test-secret-value"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("bcrypt hash: %v", err)
	}
	store.SetAPIKey(&pb.APIKey{
		KeyId:   "key1",
		KeyHash: hash,
		Owner:   "admin",
	})
	store.SetUser(&pb.User{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	})

	svc := admin.NewService(store, store, admin.ServiceConfig{
		LockoutThreshold: 5,
		LockoutDuration:  15 * time.Minute,
	})
	adapter := &fetchProxyKeyValidator{auth: svc}

	if !adapter.ValidateKey("key1.test-secret-value") {
		t.Error("expected valid key to pass")
	}
}

func TestFetchProxyKeyValidator_InvalidKey(t *testing.T) {
	store := config.NewStore()
	svc := admin.NewService(store, store, admin.ServiceConfig{
		LockoutThreshold: 5,
		LockoutDuration:  15 * time.Minute,
	})
	adapter := &fetchProxyKeyValidator{auth: svc}

	tests := []struct {
		name string
		key  string
	}{
		{"empty key", ""},
		{"no dot separator", "nodot"},
		{"unknown key ID", "unknown.secret"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if adapter.ValidateKey(tc.key) {
				t.Errorf("expected key %q to be invalid", tc.key)
			}
		})
	}
}

func TestFetchProxyKeyValidator_Interface(t *testing.T) {
	var _ fetchproxy.KeyValidator = (*fetchProxyKeyValidator)(nil)
}

func TestSelectOriginAddr(t *testing.T) {
	tests := []struct {
		name       string
		origin     *pb.OriginServer
		preferIPv6 bool
		want       string
	}{
		{
			name:       "legacy address only",
			origin:     &pb.OriginServer{Address: "10.0.0.1"},
			preferIPv6: false,
			want:       "10.0.0.1",
		},
		{
			name:       "ipv4 list preferred over legacy",
			origin:     &pb.OriginServer{Address: "10.0.0.1", Ipv4Addresses: []string{"10.0.0.2"}},
			preferIPv6: false,
			want:       "10.0.0.2",
		},
		{
			name:       "ipv6 preferred when flag set",
			origin:     &pb.OriginServer{Address: "10.0.0.1", Ipv4Addresses: []string{"10.0.0.2"}, Ipv6Addresses: []string{"2001:db8::1"}},
			preferIPv6: true,
			want:       "2001:db8::1",
		},
		{
			name:       "ipv6 not used when flag unset",
			origin:     &pb.OriginServer{Address: "10.0.0.1", Ipv4Addresses: []string{"10.0.0.2"}, Ipv6Addresses: []string{"2001:db8::1"}},
			preferIPv6: false,
			want:       "10.0.0.2",
		},
		{
			name:       "ipv6 fallback when no ipv4",
			origin:     &pb.OriginServer{Ipv6Addresses: []string{"2001:db8::1"}},
			preferIPv6: false,
			want:       "2001:db8::1",
		},
		{
			name:       "ipv4 fallback when prefer ipv6 but no ipv6",
			origin:     &pb.OriginServer{Ipv4Addresses: []string{"10.0.0.1"}},
			preferIPv6: true,
			want:       "10.0.0.1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := selectOriginAddr(tc.origin, tc.preferIPv6)
			if got != tc.want {
				t.Errorf("selectOriginAddr() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestProxyDomainStore_LookupDomain_IPv6Preferred(t *testing.T) {
	store := config.NewStore()
	store.SetOrigin(&pb.OriginServer{
		Name:          "web-dual",
		Address:       "10.0.0.1",
		Port:          443,
		Tls:           true,
		Ipv4Addresses: []string{"10.0.0.1", "10.0.0.2"},
		Ipv6Addresses: []string{"2001:db8::1"},
	})
	store.SetDomain(&pb.DomainConfig{
		Domain:        "v6.example.com",
		Origin:        "web-dual",
		Ipv6Preferred: true,
	})

	adapter := &proxyDomainStore{store: store}
	info, ok := adapter.LookupDomain("v6.example.com")
	if !ok {
		t.Fatal("expected domain found")
	}
	if info.OriginAddr != "2001:db8::1" {
		t.Errorf("origin addr: got %q, want %q (should prefer IPv6)", info.OriginAddr, "2001:db8::1")
	}
}

func TestCoronaEdgeRegistry_PrefersIPv4(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{
		Id:         "edge-sgp",
		PublicIp:   "203.0.113.10",
		PublicIpv6: "2001:db8::10",
	})

	reg := &coronaEdgeRegistry{store: store}
	addr, ok := reg.GetEdgeNodeAddr("edge-sgp")
	if !ok {
		t.Fatal("expected node to be found")
	}
	if addr != "203.0.113.10:443" {
		t.Errorf("addr: got %q, want %q", addr, "203.0.113.10:443")
	}
}

func TestCoronaEdgeRegistry_FallsBackToIPv6(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{
		Id:         "edge-v6only",
		PublicIp:   "",
		PublicIpv6: "2001:db8::20",
	})

	reg := &coronaEdgeRegistry{store: store}
	addr, ok := reg.GetEdgeNodeAddr("edge-v6only")
	if !ok {
		t.Fatal("expected node to be found")
	}
	if addr != "[2001:db8::20]:443" {
		t.Errorf("addr: got %q, want %q", addr, "[2001:db8::20]:443")
	}
}

func TestCoronaEdgeRegistry_NotFound(t *testing.T) {
	store := config.NewStore()
	reg := &coronaEdgeRegistry{store: store}
	if _, ok := reg.GetEdgeNodeAddr("missing"); ok {
		t.Fatal("expected not found")
	}
}

func TestCoronaEdgeRegistry_NoAddresses(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{
		Id: "edge-empty",
	})

	reg := &coronaEdgeRegistry{store: store}
	if _, ok := reg.GetEdgeNodeAddr("edge-empty"); ok {
		t.Fatal("expected not found when no addresses configured")
	}
}
