package cluster_test

import (
	"bytes"
	"io"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestFSM_ShieldAndCachePolicyCallbacks(t *testing.T) {
	fsm := newTestFSM(t)

	var lastShieldDomain string
	var lastShield *pb.ShieldConfig
	var shieldCalls int
	fsm.SetShieldChangeFunc(func(domain string, sc *pb.ShieldConfig) {
		shieldCalls++
		lastShieldDomain = domain
		lastShield = sc
	})

	var lastCacheDomain string
	var lastCache *pb.CachePolicyConfig
	var cacheCalls int
	fsm.SetCachePolicyChangeFunc(func(domain string, cp *pb.CachePolicyConfig) {
		cacheCalls++
		lastCacheDomain = domain
		lastCache = cp
	})

	// 1. Apply domain with Shield + CachePolicy enabled.
	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "app.example.com",
		Origin: "origin-1",
		Shield: &pb.ShieldConfig{
			Enabled: true,
			Mode:    "enforce",
			Theme: &pb.ShieldThemeConfig{
				Title:    "Checking browser",
				LoginUrl: "/login",
			},
		},
		CachePolicy: &pb.CachePolicyConfig{
			CacheUnauthHtml:         true,
			DefaultUnauthTtlSeconds: 30,
		},
	}, 1)

	if shieldCalls != 1 || lastShieldDomain != "app.example.com" || lastShield == nil || lastShield.Theme.GetTitle() != "Checking browser" {
		t.Fatalf("unexpected shield callback: calls=%d domain=%q cfg=%+v", shieldCalls, lastShieldDomain, lastShield)
	}
	if cacheCalls != 1 || lastCacheDomain != "app.example.com" || lastCache == nil || !lastCache.CacheUnauthHtml {
		t.Fatalf("unexpected cache policy callback: calls=%d domain=%q cfg=%+v", cacheCalls, lastCacheDomain, lastCache)
	}

	// 2. Snapshot & Restore on a fresh FSM fires both callbacks.
	snap, err := fsm.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	var buf bytes.Buffer
	if err := snap.Persist(&mockSnapshotSink{buf: &buf}); err != nil {
		t.Fatalf("persist snapshot: %v", err)
	}

	fsm2 := newTestFSM(t)
	var restoredShield *pb.ShieldConfig
	var restoredCache *pb.CachePolicyConfig
	fsm2.SetShieldChangeFunc(func(domain string, sc *pb.ShieldConfig) {
		if domain == "app.example.com" {
			restoredShield = sc
		}
	})
	fsm2.SetCachePolicyChangeFunc(func(domain string, cp *pb.CachePolicyConfig) {
		if domain == "app.example.com" {
			restoredCache = cp
		}
	})
	if err := fsm2.Restore(io.NopCloser(&buf)); err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	if restoredShield == nil || restoredShield.Theme.GetLoginUrl() != "/login" {
		t.Fatalf("expected restored shield callback with login_url=/login, got %+v", restoredShield)
	}
	if restoredCache == nil || restoredCache.DefaultUnauthTtlSeconds != 30 {
		t.Fatalf("expected restored cache policy callback with ttl 30, got %+v", restoredCache)
	}

	// 3. Removing Shield & CachePolicy from domain fires nil cleanup callbacks.
	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "app.example.com",
		Origin: "origin-1",
	}, 2)
	if shieldCalls != 2 || lastShield != nil {
		t.Fatalf("expected nil shield callback on clear, calls=%d cfg=%+v", shieldCalls, lastShield)
	}
	if cacheCalls != 2 || lastCache != nil {
		t.Fatalf("expected nil cache policy callback on clear, calls=%d cfg=%+v", cacheCalls, lastCache)
	}

	// 4. Re-add then delete domain fires nil cleanup callbacks.
	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain:      "app.example.com",
		Origin:      "origin-1",
		Shield:      &pb.ShieldConfig{Enabled: true, Theme: &pb.ShieldThemeConfig{Title: "Check"}},
		CachePolicy: &pb.CachePolicyConfig{CacheUnauthHtml: true},
	}, 3)
	applyEntry(t, fsm, pb.EntryType_DOMAIN_DELETE, &pb.DomainConfig{
		Domain: "app.example.com",
	}, 4)
	if shieldCalls != 4 || lastShield != nil {
		t.Fatalf("expected nil shield callback on domain delete, calls=%d cfg=%+v", shieldCalls, lastShield)
	}
	if cacheCalls != 4 || lastCache != nil {
		t.Fatalf("expected nil cache policy callback on domain delete, calls=%d cfg=%+v", cacheCalls, lastCache)
	}
}
