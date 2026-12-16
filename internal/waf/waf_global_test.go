package waf

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
)

type mapDomainProvider map[string]DomainWAFConfig

func (m mapDomainProvider) WAFConfigForDomain(domain string) (DomainWAFConfig, bool) {
	c, ok := m[domain]
	return c, ok
}

func TestGlobalWAFConfigLiveReload(t *testing.T) {
	domains := mapDomainProvider{
		"protected.example.com": {Enabled: true, ParanoiaLevel: 1},
		"excluded.example.com":  {Enabled: true, ParanoiaLevel: 1},
	}

	mw, err := NewMiddleware(Config{DomainConfig: domains})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	doReq := func(host, path string) int {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+path, nil)
		req.Host = host
		req.RemoteAddr = "203.0.113.10:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// Baseline: SQLi blocked on both domains.
	if code := doReq("protected.example.com", "/?q=1+UNION+SELECT+password"); code != http.StatusForbidden {
		t.Fatalf("expected 403 baseline on protected, got %d", code)
	}
	if code := doReq("excluded.example.com", "/?q=1+UNION+SELECT+password"); code != http.StatusForbidden {
		t.Fatalf("expected 403 baseline on excluded, got %d", code)
	}

	// 1. Apply global config with per-domain exclusion + custom rule.
	err = mw.ApplyGlobalConfig(GlobalConfig{
		Configured:           true,
		GlobalEnabled:        true,
		DefaultParanoiaLevel: 2,
		Exclusions: []Exclusion{
			{Domain: "excluded.example.com", RuleIDs: []int{942100}, Reason: "SQL editor endpoint"},
		},
		CustomRules: []string{
			`SecRule REQUEST_URI "@contains /blocked-by-custom" "id:299001,phase:1,deny,status:403,nolog"`,
		},
	})
	if err != nil {
		t.Fatalf("ApplyGlobalConfig: %v", err)
	}

	// SQLi now allowed on excluded.example.com, still blocked on protected.example.com.
	if code := doReq("excluded.example.com", "/?q=1+UNION+SELECT+password"); code != http.StatusOK {
		t.Fatalf("expected 200 on excluded domain after rule 942100 exclusion, got %d", code)
	}
	if code := doReq("protected.example.com", "/?q=1+UNION+SELECT+password"); code != http.StatusForbidden {
		t.Fatalf("expected 403 on protected domain, got %d", code)
	}
	// Custom rule blocks matching path.
	if code := doReq("protected.example.com", "/blocked-by-custom"); code != http.StatusForbidden {
		t.Fatalf("expected 403 from custom SecRule, got %d", code)
	}

	// 2. Invalid custom rule returns error and preserves previous working engine.
	if err := mw.ApplyGlobalConfig(GlobalConfig{
		Configured:    true,
		GlobalEnabled: true,
		CustomRules:   []string{"SecRule INVALID_SYNTAX"},
	}); err == nil {
		t.Fatal("expected error on invalid custom rule")
	}
	if code := doReq("protected.example.com", "/blocked-by-custom"); code != http.StatusForbidden {
		t.Fatalf("expected previous engine preserved on failed reload, got %d", code)
	}

	// 3. Global master switch disabled -> bypasses WAF everywhere.
	if err := mw.ApplyGlobalConfig(GlobalConfig{
		Configured:    true,
		GlobalEnabled: false,
	}); err != nil {
		t.Fatalf("ApplyGlobalConfig disable: %v", err)
	}
	if code := doReq("protected.example.com", "/?q=1+UNION+SELECT+password"); code != http.StatusOK {
		t.Fatalf("expected 200 when GlobalEnabled=false, got %d", code)
	}
}

func TestWAFBlockedMarksAnalyticsSignal(t *testing.T) {
	domains := mapDomainProvider{
		"protected.example.com": {Enabled: true, ParanoiaLevel: 1},
	}
	mw, err := NewMiddleware(Config{DomainConfig: domains})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}
	eng := analytics.New(analytics.Config{NodeID: "edge-test"})
	handler := analytics.Middleware(eng, mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/origin-403" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	})))

	// 1. Origin 403 must NOT be attributed to WAF.
	reqOrigin := httptest.NewRequest(http.MethodGet, "https://protected.example.com/origin-403", nil)
	reqOrigin.Host = "protected.example.com"
	reqOrigin.RemoteAddr = "203.0.113.10:12345"
	recOrigin := httptest.NewRecorder()
	handler.ServeHTTP(recOrigin, reqOrigin)
	if recOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected origin 403, got %d", recOrigin.Code)
	}

	// 2. Real WAF SQLi block MUST mark analytics WAFBlocked + RuleID.
	reqSQLi := httptest.NewRequest(http.MethodGet, "https://protected.example.com/?q=1+UNION+SELECT+password", nil)
	reqSQLi.Host = "protected.example.com"
	reqSQLi.RemoteAddr = "203.0.113.11:12345"
	recSQLi := httptest.NewRecorder()
	handler.ServeHTTP(recSQLi, reqSQLi)
	if recSQLi.Code != http.StatusForbidden {
		t.Fatalf("expected WAF 403, got %d", recSQLi.Code)
	}

	eng.Flush()
	buckets := eng.QueryFiltered(time.Now().Add(-time.Hour), time.Now().Add(time.Hour), analytics.Tier1Min, "protected.example.com")
	var totalWAFBlocks int64
	for _, b := range buckets {
		totalWAFBlocks += b.WAFBlocks
	}
	if totalWAFBlocks != 1 {
		t.Fatalf("expected exactly 1 WAF block (excluding origin 403), got %d", totalWAFBlocks)
	}

	events := eng.QuerySecurityEvents(analytics.SecurityEventFilter{Domain: "protected.example.com", Action: "waf_block"})
	if len(events) != 1 {
		t.Fatalf("expected 1 waf_block security event, got %d (%+v)", len(events), events)
	}
	if events[0].RuleID == "" {
		t.Fatalf("expected non-empty WAF rule ID on security event, got %+v", events[0])
	}
}

func TestWAF_NilGlobalConfigDefaultsEnabled(t *testing.T) {
	domains := mapDomainProvider{
		"protected.example.com": {Enabled: true, ParanoiaLevel: 1},
	}
	mw, err := NewMiddleware(Config{DomainConfig: domains, GlobalConfig: nil})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "https://protected.example.com/?q=1+UNION+SELECT+password", nil)
	req.Host = "protected.example.com"
	req.RemoteAddr = "203.0.113.12:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when GlobalConfig is nil (default enabled), got %d", rec.Code)
	}
}
