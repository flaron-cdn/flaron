package main

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/cache"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/fetchproxy"
	"github.com/flaron-cdn/flaron/internal/proxy"
	"github.com/flaron-cdn/flaron/internal/waf"
)

func TestProxyDomainStore_OriginTLSIPv6AndBodyInheritance(t *testing.T) {
	store := config.NewStore()
	store.SetOrigin(&pb.OriginServer{
		Name:                         "backend-a",
		Ipv4Addresses:                []string{"198.51.100.10"},
		Ipv6Addresses:                []string{"2001:db8::10"},
		Port:                         8443,
		Tls:                          true,
		SniHostname:                  "backend-a.internal.example",
		TlsVerifyMode:                pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
		CaTrustPolicy:                pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY,
		TrustedCaIds:                 []string{"ca-1"},
		DialTimeoutSeconds:           7,
		TlsHandshakeTimeoutSeconds:   5,
		ResponseHeaderTimeoutSeconds: 15,
		IdleConnTimeoutSeconds:       60,
		MaxIdleConnsPerHost:          48,
		HttpProtocol:                 pb.OriginHTTPProtocol_ORIGIN_HTTP_1_1,
		Ipv6Preferred:                pb.TriState_TRI_STATE_ENABLED,
		MaxBodyBytes:                 20 << 20,
	})
	store.SetDomain(&pb.DomainConfig{
		Domain:              "app.example.com",
		Origin:              "backend-a",
		ProxyTimeoutSeconds: 25,
		MaxBodyBytes:        5 << 20,
		WafMaxBodyBytes:     128 << 10,
		SecurityHeaders: &pb.SecurityHeadersConfig{
			Enabled: pb.TriState_TRI_STATE_DISABLED,
		},
	})

	ipv6Capable := &atomic.Bool{}
	ipv6Capable.Store(true)
	ds := &proxyDomainStore{
		store:             store,
		ipv6EgressCapable: ipv6Capable,
	}

	info, ok := ds.LookupDomain("app.example.com")
	if !ok {
		t.Fatalf("expected LookupDomain to succeed")
	}
	if info.OriginAddr != "2001:db8::10" {
		t.Errorf("expected IPv6 origin addr when node is IPv6-capable and origin prefers IPv6, got %q", info.OriginAddr)
	}
	if info.OriginTLSVerifyMode != pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT ||
		info.OriginCATrustPolicy != pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY ||
		len(info.OriginTrustedCAIDs) != 1 || info.OriginTrustedCAIDs[0] != "ca-1" {
		t.Errorf("unexpected origin TLS policy on DomainInfo: %+v", info)
	}
	if info.OriginDialTimeout != 7*time.Second || info.OriginTLSHandshakeTimeout != 5*time.Second ||
		info.OriginResponseHeaderTimeout != 15*time.Second || info.OriginIdleConnTimeout != 60*time.Second ||
		info.OriginMaxIdleConnsPerHost != 48 || info.OriginHTTPProtocol != pb.OriginHTTPProtocol_ORIGIN_HTTP_1_1 ||
		info.OriginMaxBodyBytes != 20<<20 || info.ProxyTimeout != 25*time.Second {
		t.Errorf("unexpected timeouts/body/protocol on DomainInfo: %+v", info)
	}
	if info.SecurityHeaders == nil || info.SecurityHeaders.Enabled != pb.TriState_TRI_STATE_DISABLED {
		t.Errorf("expected SecurityHeaders propagated on DomainInfo")
	}

	// Aurora origin://<name> lookup must honor IPv6Preferred too.
	origInfo, ok := ds.LookupOrigin("backend-a")
	if !ok || origInfo.Addr != "2001:db8::10" {
		t.Fatalf("expected LookupOrigin to pick IPv6 address, got ok=%v addr=%q", ok, origInfo.Addr)
	}

	// Disabling node IPv6 egress forces IPv4 across both LookupDomain and LookupOrigin.
	ipv6Capable.Store(false)
	infoV4, _ := ds.LookupDomain("app.example.com")
	if infoV4.OriginAddr != "198.51.100.10" {
		t.Errorf("expected IPv4 fallback when node ipv6_egress_capable=false, got %q", infoV4.OriginAddr)
	}
	origInfoV4, _ := ds.LookupOrigin("backend-a")
	if origInfoV4.Addr != "198.51.100.10" {
		t.Errorf("expected LookupOrigin IPv4 fallback when node ipv6_egress_capable=false, got %q", origInfoV4.Addr)
	}

	// storeWAFConfig propagates per-domain waf_max_body_bytes.
	wafCfg, ok := (&storeWAFConfig{store: store}).WAFConfigForDomain("app.example.com")
	if !ok || wafCfg.MaxBodyBytes != 128<<10 {
		t.Errorf("expected storeWAFConfig MaxBodyBytes=128KiB, got ok=%v cfg=%+v", ok, wafCfg)
	}
}

func TestRuntimeReloader_DecoupledWAFAndLiveNodeConfig(t *testing.T) {
	store := config.NewStore()
	domainStore := &proxyDomainStore{store: store}
	proxySrv, err := proxy.New(proxy.Config{Store: domainStore})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	wafMW, err := waf.NewMiddleware(waf.Config{
		DomainConfig:     &storeWAFConfig{store: store},
		RequestBodyLimit: 512 << 10,
	})
	if err != nil {
		t.Fatalf("waf.NewMiddleware: %v", err)
	}
	respCache := cache.New(cache.DefaultConfig())
	defer respCache.Close()

	fetchH := fetchproxy.NewHandler(fetchproxy.Config{
		AllowedHosts: fetchproxy.ParseAllowedHosts([]string{"*"}),
	})
	hr := &hostRouter{
		adminHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusAccepted) }),
		proxyHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
	}
	probeInj := newDynamicProbeInjector(&storeProbeConfig{store: store}, true, "old-probe.example.com")
	geoHCEnabled := &atomic.Bool{}
	geoHCEnabled.Store(true)
	defaultTLSMode := &atomic.Int32{}
	defaultTLSMode.Store(int32(pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT))
	ipv6Capable := &atomic.Bool{}
	ipv6Capable.Store(true)
	lvlVar := new(slog.LevelVar)
	lvlVar.Set(slog.LevelInfo)
	speedGate := &atomic.Bool{}
	speedGate.Store(true)
	webrtcGate := &atomic.Bool{}
	webrtcGate.Store(true)
	rumGate := &atomic.Bool{}
	rumGate.Store(true)

	reloader := &runtimeReloader{
		nodeID:                  "edge-1",
		hostRouter:              hr,
		proxySrv:                proxySrv,
		wafMW:                   wafMW,
		responseCache:           respCache,
		probeInjector:           probeInj,
		geoDNSHealthEnabled:     geoHCEnabled,
		defaultOriginTLSMode:    defaultTLSMode,
		ipv6EgressCapable:       ipv6Capable,
		logLevelVar:             lvlVar,
		envLogLevel:             slog.LevelInfo,
		envCacheEnabled:         true,
		envCacheMaxBytes:        256 << 20,
		envCacheMaxEntryBytes:   10 << 20,
		envSpeedProbesEnabled:   true,
		envWebrtcProbesEnabled:  true,
		envRumCollectionEnabled: true,
		envFetchProxyEnabled:    true,
		envProbeInjectEnabled:   true,
		envGeoDNSHealthEnabled:  true,
		optional: &optionalServices{
			speedGate:    speedGate,
			webrtcGate:   webrtcGate,
			rumGate:      rumGate,
			fetchHandler: fetchH,
		},
		logger: slog.Default(),
	}

	// GlobalSettings updates proxy body cap, default TLS mode, admin host, GeoDNS toggle, probe toggle.
	reloader.Apply(&pb.GlobalSettings{
		DefaultMaxBodyBytes:        100 << 20,
		DefaultOriginTlsVerifyMode: pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN,
		AdminHost:                  "panel.example.com",
		ProbeHost:                  "probe.example.com",
		ProbeInjectEnabled:         pb.TriState_TRI_STATE_DISABLED,
		GeodnsHealthCheckEnabled:   pb.TriState_TRI_STATE_DISABLED,
		ProxyCacheEnabled:          pb.TriState_TRI_STATE_ENABLED,
		FetchProxyAllowedHosts:     []string{"api.example.com"},
		FetchProxyMaxResponseBytes: 8 << 20,
	})

	if hr.AdminHost() != "panel.example.com" {
		t.Errorf("expected hot-reloaded adminHost=panel.example.com, got %q", hr.AdminHost())
	}
	reqAdmin := httptest.NewRequest(http.MethodGet, "https://panel.example.com/", nil)
	recAdmin := httptest.NewRecorder()
	hr.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusAccepted {
		t.Errorf("expected panel.example.com routed to admin handler (202), got %d", recAdmin.Code)
	}
	if pb.OriginTLSVerifyMode(defaultTLSMode.Load()) != pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN {
		t.Errorf("expected defaultOriginTLSMode updated to PERMISSIVE_WARN")
	}
	if geoHCEnabled.Load() {
		t.Errorf("expected geoDNSHealthEnabled=false after GlobalSettings update")
	}
	if probeInj.enabled.Load() {
		t.Errorf("expected probeInjector disabled after GlobalSettings update")
	}

	// ApplyEdgeNode applies per-node drain, log_level, cache limits/disable, IPv6 egress, and capability gates.
	reloader.ApplyEdgeNode(&pb.EdgeNode{
		Id:                   "edge-1",
		Draining:             true,
		LogLevel:             "debug",
		CacheEnabled:         pb.TriState_TRI_STATE_DISABLED,
		CacheMaxBytes:        64 << 20,
		CacheMaxEntryBytes:   2 << 20,
		Ipv6EgressCapable:    pb.TriState_TRI_STATE_DISABLED,
		SpeedProbesEnabled:   pb.TriState_TRI_STATE_DISABLED,
		WebrtcProbesEnabled:  pb.TriState_TRI_STATE_DISABLED,
		RumCollectionEnabled: pb.TriState_TRI_STATE_DISABLED,
		FetchProxyEnabled:    pb.TriState_TRI_STATE_DISABLED,
	})

	if !proxySrv.IsDraining() {
		t.Errorf("expected proxySrv.IsDraining()=true")
	}
	if lvlVar.Level() != slog.LevelDebug {
		t.Errorf("expected live logLevelVar=debug, got %v", lvlVar.Level())
	}
	if respCache.GlobalEnabled() {
		t.Errorf("expected per-node CacheEnabled=DISABLED to disable responseCache")
	}
	gotTotal, gotEntry := respCache.Limits()
	if gotTotal != 64<<20 || gotEntry != 2<<20 {
		t.Errorf("expected per-node cache limits (64MiB, 2MiB), got (%d, %d)", gotTotal, gotEntry)
	}
	if ipv6Capable.Load() {
		t.Errorf("expected ipv6EgressCapable=false")
	}
	if speedGate.Load() || webrtcGate.Load() || rumGate.Load() || fetchH.Enabled() {
		t.Errorf("expected all per-node optional service gates disabled")
	}
}

func TestRebuildHealthChecker_OriginPrecedence(t *testing.T) {
	store := config.NewStore()
	store.SetOrigin(&pb.OriginServer{
		Name:          "origin-with-hc",
		Ipv4Addresses: []string{"198.51.100.1"},
		Port:          8080,
		HealthCheck: &pb.HealthCheckConfig{
			Path:             "/origin-health",
			IntervalSeconds:  10,
			TimeoutSeconds:   2,
			FailureThreshold: 2,
		},
	})
	store.SetOrigin(&pb.OriginServer{
		Name:          "origin-domain-fallback",
		Ipv4Addresses: []string{"198.51.100.2"},
		Port:          8080,
	})
	store.SetDomain(&pb.DomainConfig{
		Domain: "a.example.com",
		Origin: "origin-with-hc",
		HealthCheck: &pb.HealthCheckConfig{
			Path: "/domain-override-ignored",
		},
	})
	store.SetDomain(&pb.DomainConfig{
		Domain: "b.example.com",
		Origin: "origin-domain-fallback",
		HealthCheck: &pb.HealthCheckConfig{
			Path: "/legacy-health",
		},
	})

	hc := proxy.NewHealthChecker(proxy.HealthCheckConfig{})
	rebuildHealthChecker(store, hc, nil, nil)

	statuses := hc.Statuses()
	if _, ok := statuses["origin-with-hc"]; !ok {
		t.Errorf("expected origin-with-hc registered in HealthChecker")
	}
	if _, ok := statuses["origin-domain-fallback"]; !ok {
		t.Errorf("expected origin-domain-fallback registered via legacy domain fallback")
	}
}
