package main

import (
	"testing"

	"github.com/flaron-cdn/flaron/internal/cache"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestWildcardMiddlewareFallback_WAF_Cache_Probe_Shield_AndExactOverride(t *testing.T) {
	store := config.NewStore()
	store.SetOrigin(&pb.OriginServer{
		Name:          "wild-origin",
		Ipv4Addresses: []string{"198.51.100.55"},
		Port:          443,
		Tls:           true,
	})
	store.SetDomain(&pb.DomainConfig{
		Domain:                     "*.example.test",
		Origin:                     "wild-origin",
		Wildcard:                   true,
		WafEnabled:                 true,
		WafParanoiaLevel:           2,
		WafMaxBodyBytes:            64 << 10,
		CacheEnabled:               true,
		ProbeInject:                true,
		ProbeInjectExcludePrefixes: []string{"/admin"},
	})
	store.SetDomain(&pb.DomainConfig{
		Domain:       "exact.example.test",
		Origin:       "wild-origin",
		WafEnabled:   false,
		CacheEnabled: false,
		ProbeInject:  false,
	})

	// 1. WAF config falls back to *.example.test while exact.example.test overrides.
	wafAdapter := &storeWAFConfig{store: store}
	if cfg, ok := wafAdapter.WAFConfigForDomain("sub.example.test"); !ok || !cfg.Enabled || cfg.ParanoiaLevel != 2 || cfg.MaxBodyBytes != 64<<10 {
		t.Fatalf("sub.example.test WAF fallback = (%+v, %v), want wildcard config", cfg, ok)
	}
	if cfg, ok := wafAdapter.WAFConfigForDomain("exact.example.test"); !ok || cfg.Enabled {
		t.Fatalf("exact.example.test WAF override = (%+v, %v), want Enabled=false", cfg, ok)
	}
	if _, ok := wafAdapter.WAFConfigForDomain("a.b.example.test"); ok {
		t.Fatalf("multi-label a.b.example.test must NOT match single-label *.example.test")
	}

	// 2. RAM Cache domain checker + PolicyStore fall back to *.example.test while exact overrides.
	cacheChecker := &storeCacheChecker{store: store}
	if !cacheChecker.IsCacheEnabled("sub.example.test") {
		t.Errorf("expected sub.example.test to inherit CacheEnabled=true from *.example.test")
	}
	if cacheChecker.IsCacheEnabled("exact.example.test") {
		t.Errorf("expected exact.example.test to override CacheEnabled=false")
	}

	ps := cache.NewPolicyStore()
	ps.Sync("*.example.test", &cache.Policy{CacheUnauthHTML: true})
	ps.Sync("exact.example.test", &cache.Policy{CacheUnauthHTML: false})
	if pol, ok := ps.Get("sub.example.test"); !ok || !pol.CacheUnauthHTML {
		t.Errorf("expected PolicyStore to match *.example.test for sub.example.test, got (%+v, %v)", pol, ok)
	}
	if pol, ok := ps.Get("exact.example.test"); !ok || pol.CacheUnauthHTML {
		t.Errorf("expected PolicyStore exact override for exact.example.test, got (%+v, %v)", pol, ok)
	}
	if _, ok := ps.Get("a.b.example.test"); ok {
		t.Errorf("expected PolicyStore NOT to match multi-label a.b.example.test")
	}

	// 3. Probe injection adapter falls back to *.example.test while exact overrides.
	probeAdapter := &storeProbeConfig{store: store}
	if !probeAdapter.ProbeInjectEnabled("sub.example.test") {
		t.Errorf("expected sub.example.test to inherit ProbeInject=true")
	}
	if ex := probeAdapter.ProbeExcludePrefixes("sub.example.test"); len(ex) != 1 || ex[0] != "/admin" {
		t.Errorf("expected sub.example.test to inherit ProbeExcludePrefixes=[/admin], got %v", ex)
	}
	if probeAdapter.ProbeInjectEnabled("exact.example.test") {
		t.Errorf("expected exact.example.test to override ProbeInject=false")
	}

	// 4. Shield origin resolver uses validated request hostname as SNI for wildcard domains.
	shieldRes := &shieldOriginResolver{store: store}
	target, ok := shieldRes.ResolveOrigin("sub.example.test")
	if !ok || target.SNI != "sub.example.test" {
		t.Errorf("shieldOriginResolver wildcard SNI = (%+v, %v), want SNI=sub.example.test", target, ok)
	}
}
