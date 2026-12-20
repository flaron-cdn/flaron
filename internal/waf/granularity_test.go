package waf

import (
	"bytes"
	"io"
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

func TestWAF_BodyBypassPrefixesAndPhase1Protection(t *testing.T) {
	provider := &stubDomainWAFProvider{
		configs: map[string]DomainWAFConfig{
			"chat.example.com": {
				Enabled:            true,
				ParanoiaLevel:      1,
				BodyBypassPrefixes: []string{"/_matrix/media", "/_matrix/client/v1/media"},
			},
		},
	}

	mw, err := NewMiddleware(Config{
		DomainConfig: provider,
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	payload := bytes.Repeat([]byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}, 256*1024) // 2 MiB binary PNG header pattern
	var gotBody []byte
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rErr error
		gotBody, rErr = io.ReadAll(r.Body)
		if rErr != nil {
			t.Errorf("read streamed body: %v", rErr)
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := mw.Wrap(next)

	// 1. Oversized raw binary upload on bypassed prefix streams through untouched.
	req := httptest.NewRequest(http.MethodPost, "https://chat.example.com/_matrix/media/v3/upload", bytes.NewReader(payload))
	req.Host = "chat.example.com"
	req.Header.Set("Content-Type", "image/png")
	req.Header.Set("Origin", "https://element.example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for bypassed >1MiB upload, got %d", rec.Code)
	}
	if !bytes.Equal(gotBody, payload) {
		t.Fatalf("streamed body mismatch: got %d bytes, want %d bytes", len(gotBody), len(payload))
	}

	// 2. Path traversal attempt must NOT bypass body limit.
	reqTrav := httptest.NewRequest(http.MethodPost, "https://chat.example.com/_matrix/media/../other", bytes.NewReader(payload))
	reqTrav.Host = "chat.example.com"
	reqTrav.Header.Set("Content-Type", "image/png")
	reqTrav.Header.Set("Origin", "https://element.example.com")
	recTrav := httptest.NewRecorder()
	handler.ServeHTTP(recTrav, reqTrav)
	if recTrav.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for traversal path, got %d", recTrav.Code)
	}
	if recTrav.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected ACAO: * on 413 with Origin, got %q", recTrav.Header().Get("Access-Control-Allow-Origin"))
	}

	// 3. Phase-1 rule (header/URI) still runs on bypassed paths with CORS on 403.
	if err := mw.ApplyGlobalConfig(GlobalConfig{
		Configured:           true,
		GlobalEnabled:        true,
		DefaultParanoiaLevel: 1,
		CustomRules:          []string{`SecRule ARGS:q "@contains evil" "id:100999,phase:1,deny,status:403,msg:'test phase1 block'"`},
	}); err != nil {
		t.Fatalf("ApplyGlobalConfig: %v", err)
	}
	reqP1 := httptest.NewRequest(http.MethodPost, "https://chat.example.com/_matrix/media/v3/upload?q=evil", bytes.NewReader(payload[:64]))
	reqP1.Host = "chat.example.com"
	reqP1.Header.Set("Content-Type", "image/png")
	reqP1.Header.Set("Origin", "https://element.example.com")
	recP1 := httptest.NewRecorder()
	handler.ServeHTTP(recP1, reqP1)
	if recP1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for phase-1 match on bypassed prefix, got %d", recP1.Code)
	}
	if recP1.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected ACAO: * on 403 with Origin, got %q", recP1.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestWAF_BodyLimitActionSkip_KnownAndChunked(t *testing.T) {
	provider := &stubDomainWAFProvider{
		configs: map[string]DomainWAFConfig{
			"skip.example.com": {
				Enabled:         true,
				ParanoiaLevel:   1,
				MaxBodyBytes:    64,
				BodyLimitAction: BodyLimitActionSkip,
			},
			"reject.example.com": {
				Enabled:         true,
				ParanoiaLevel:   1,
				MaxBodyBytes:    64,
				BodyLimitAction: BodyLimitActionReject,
			},
		},
	}

	mw, err := NewMiddleware(Config{DomainConfig: provider})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	var gotBody []byte
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rErr error
		gotBody, rErr = io.ReadAll(r.Body)
		if rErr != nil {
			t.Errorf("read streamed body: %v", rErr)
		}
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Known Content-Length > limit streams untouched on skip mode.
	big := bytes.Repeat([]byte("Z"), 256)
	reqKnown := httptest.NewRequest(http.MethodPost, "https://skip.example.com/upload", bytes.NewReader(big))
	reqKnown.Host = "skip.example.com"
	reqKnown.Header.Set("Content-Type", "application/octet-stream")
	recKnown := httptest.NewRecorder()
	handler.ServeHTTP(recKnown, reqKnown)
	if recKnown.Code != http.StatusOK || !bytes.Equal(gotBody, big) {
		t.Fatalf("known >limit skip: code=%d len=%d (want 200, %d)", recKnown.Code, len(gotBody), len(big))
	}

	// 2. Chunked (ContentLength == -1) > limit streams losslessly on skip mode.
	reqChunked := httptest.NewRequest(http.MethodPost, "https://skip.example.com/upload", io.NopCloser(bytes.NewReader(big)))
	reqChunked.Host = "skip.example.com"
	reqChunked.ContentLength = -1
	reqChunked.Header.Set("Content-Type", "application/octet-stream")
	recChunked := httptest.NewRecorder()
	handler.ServeHTTP(recChunked, reqChunked)
	if recChunked.Code != http.StatusOK || !bytes.Equal(gotBody, big) {
		t.Fatalf("chunked >limit skip: code=%d len=%d (want 200, %d)", recChunked.Code, len(gotBody), len(big))
	}

	// 3. Body <= limit still inspected and blocked by Phase 2 rules.
	reqSQLi := httptest.NewRequest(http.MethodPost, "https://skip.example.com/form", strings.NewReader("q=1 union select 1"))
	reqSQLi.Host = "skip.example.com"
	reqSQLi.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recSQLi := httptest.NewRecorder()
	handler.ServeHTTP(recSQLi, reqSQLi)
	if recSQLi.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SQLi within limit on skip mode, got %d", recSQLi.Code)
	}
	if recSQLi.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected no ACAO header when Origin absent, got %q", recSQLi.Header().Get("Access-Control-Allow-Origin"))
	}

	// 4. Reject mode still returns 413 (with CORS only when Origin is present).
	reqReject := httptest.NewRequest(http.MethodPost, "https://reject.example.com/upload", bytes.NewReader(big))
	reqReject.Host = "reject.example.com"
	reqReject.Header.Set("Content-Type", "application/octet-stream")
	reqReject.Header.Set("Origin", "https://web.example.com")
	recReject := httptest.NewRecorder()
	handler.ServeHTTP(recReject, reqReject)
	if recReject.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on reject mode, got %d", recReject.Code)
	}
	if recReject.Header().Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(recReject.Header().Get("Vary"), "Origin") {
		t.Fatalf("expected ACAO: * and Vary: Origin on 413, got ACAO=%q Vary=%q",
			recReject.Header().Get("Access-Control-Allow-Origin"), recReject.Header().Get("Vary"))
	}
}
