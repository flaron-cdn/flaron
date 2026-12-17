package waf

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type stubDomainWAFProvider struct {
	configs map[string]DomainWAFConfig
}

func (s *stubDomainWAFProvider) WAFConfigForDomain(domain string) (DomainWAFConfig, bool) {
	cfg, ok := s.configs[strings.ToLower(domain)]
	return cfg, ok
}

func TestWAF_PerDomainCustomRulesIsolation(t *testing.T) {
	provider := &stubDomainWAFProvider{
		configs: map[string]DomainWAFConfig{
			"strict.example.com": {Enabled: true, ParanoiaLevel: 1},
			"open.example.com":   {Enabled: true, ParanoiaLevel: 1},
		},
	}

	mw, err := NewMiddleware(Config{
		DomainConfig: provider,
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	err = mw.ApplyGlobalConfig(GlobalConfig{
		Configured:           true,
		GlobalEnabled:        true,
		DefaultParanoiaLevel: 1,
		DomainCustomRules: map[string][]string{
			"strict.example.com": {
				`SecRule REQUEST_HEADERS:X-Block-Token "@streq forbidden" "id:900421,phase:1,deny,status:403,msg:'domain rule'"`,
			},
		},
	})
	if err != nil {
		t.Fatalf("ApplyGlobalConfig: %v", err)
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := mw.Wrap(next)

	// strict.example.com should block requests matching its custom rule.
	reqStrict := httptest.NewRequest(http.MethodGet, "https://strict.example.com/api", nil)
	reqStrict.Host = "strict.example.com"
	reqStrict.Header.Set("X-Block-Token", "forbidden")
	recStrict := httptest.NewRecorder()
	handler.ServeHTTP(recStrict, reqStrict)
	if recStrict.Code != http.StatusForbidden {
		t.Fatalf("strict.example.com: expected 403, got %d", recStrict.Code)
	}

	// open.example.com must NOT be affected by strict.example.com's custom rule.
	reqOpen := httptest.NewRequest(http.MethodGet, "https://open.example.com/api", nil)
	reqOpen.Host = "open.example.com"
	reqOpen.Header.Set("X-Block-Token", "forbidden")
	recOpen := httptest.NewRecorder()
	handler.ServeHTTP(recOpen, reqOpen)
	if recOpen.Code != http.StatusOK {
		t.Fatalf("open.example.com: expected 200 (isolated from strict.example.com rules), got %d", recOpen.Code)
	}
}

func TestWAF_DefaultAndPerDomainMaxBodyBytes(t *testing.T) {
	provider := &stubDomainWAFProvider{
		configs: map[string]DomainWAFConfig{
			"small.example.com": {Enabled: true, ParanoiaLevel: 1, MaxBodyBytes: 64},
			"large.example.com": {Enabled: true, ParanoiaLevel: 1, MaxBodyBytes: 4096},
		},
	}

	mw, err := NewMiddleware(Config{
		DomainConfig: provider,
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}
	if err := mw.ApplyGlobalConfig(GlobalConfig{
		Configured:           true,
		GlobalEnabled:        true,
		DefaultParanoiaLevel: 1,
		DefaultMaxBodyBytes:  256,
	}); err != nil {
		t.Fatalf("ApplyGlobalConfig: %v", err)
	}

	// Confirm the global default max body limit took effect.
	mw.mu.RLock()
	gotLimit := mw.bodyLimit
	mw.mu.RUnlock()
	if gotLimit != 256 {
		t.Fatalf("expected global bodyLimit=256, got %d", gotLimit)
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := mw.Wrap(next)

	// small.example.com has MaxBodyBytes=64 so a 120-byte body is rejected with 413.
	reqSmall := httptest.NewRequest(http.MethodPost, "https://small.example.com/submit", strings.NewReader(strings.Repeat("a", 120)))
	reqSmall.Host = "small.example.com"
	reqSmall.Header.Set("Content-Type", "text/plain")
	recSmall := httptest.NewRecorder()
	handler.ServeHTTP(recSmall, reqSmall)
	if recSmall.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("small.example.com: expected 413 when exceeding per-domain 64-byte WAF limit, got %d", recSmall.Code)
	}

	// large.example.com has MaxBodyBytes=4096 so the same 120-byte body passes with 200.
	reqLarge := httptest.NewRequest(http.MethodPost, "https://large.example.com/submit", strings.NewReader(strings.Repeat("a", 120)))
	reqLarge.Host = "large.example.com"
	reqLarge.Header.Set("Content-Type", "text/plain")
	recLarge := httptest.NewRecorder()
	handler.ServeHTTP(recLarge, reqLarge)
	if recLarge.Code != http.StatusOK {
		t.Fatalf("large.example.com: expected 200 within per-domain 4096-byte WAF limit, got %d", recLarge.Code)
	}
}
