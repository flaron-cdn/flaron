package waf_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/flaron-cdn/flaron/internal/waf"
)

func attackPath(path, key, value string) string {
	return path + "?" + url.Values{key: {value}}.Encode()
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})
}

type staticDomainConfig struct {
	mu      sync.RWMutex
	configs map[string]waf.DomainWAFConfig
}

func (s *staticDomainConfig) WAFConfigForDomain(domain string) (waf.DomainWAFConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.configs[domain]
	return c, ok
}

func newStaticConfig(configs map[string]waf.DomainWAFConfig) *staticDomainConfig {
	return &staticDomainConfig{configs: configs}
}

type auditEntry struct {
	Timestamp   string `json:"timestamp"`
	Domain      string `json:"domain"`
	ClientIP    string `json:"client_ip"`
	RuleID      int    `json:"rule_id"`
	Severity    string `json:"severity"`
	Action      string `json:"action"`
	URI         string `json:"uri"`
	MatchedData string `json:"matched_data"`
}

type collectingAuditLogger struct {
	mu      sync.Mutex
	entries []auditEntry
}

func (c *collectingAuditLogger) Log(entry waf.AuditEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append(c.entries, auditEntry{
		Domain:   entry.Domain,
		ClientIP: entry.ClientIP,
		RuleID:   entry.RuleID,
		Severity: entry.Severity,
		Action:   entry.Action,
		URI:      entry.URI,
	})
}

func (c *collectingAuditLogger) getEntries() []auditEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]auditEntry, len(c.entries))
	copy(cp, c.entries)
	return cp
}

func newTestMiddleware(t *testing.T, configs map[string]waf.DomainWAFConfig) (*waf.Middleware, *collectingAuditLogger) {
	t.Helper()
	audit := &collectingAuditLogger{}
	mw, err := waf.NewMiddleware(waf.Config{
		DomainConfig: newStaticConfig(configs),
		AuditLogger:  audit,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("create middleware: %v", err)
	}
	return mw, audit
}

func TestMiddleware_SQLInjection_Blocked(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"example.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	payloads := []struct {
		name  string
		path  string
		key   string
		value string
	}{
		{"union select", "/search", "q", "' UNION SELECT * FROM users--"},
		{"or 1=1", "/login", "user", "admin' OR 1=1--"},
		{"drop table", "/api", "id", "1; DROP TABLE users;--"},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, attackPath(tc.path, tc.key, tc.value), nil)
			req.Host = "example.com"
			req.RemoteAddr = "1.2.3.4:12345"
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code == http.StatusOK {
				t.Fatalf("expected SQL injection to be blocked, got %d", rec.Code)
			}
		})
	}
}

func TestMiddleware_XSS_Blocked(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"example.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	payloads := []struct {
		name  string
		path  string
		key   string
		value string
	}{
		{"script tag", "/search", "q", "<script>alert('xss')</script>"},
		{"img onerror", "/page", "name", "<img src=x onerror=alert(1)>"},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, attackPath(tc.path, tc.key, tc.value), nil)
			req.Host = "example.com"
			req.RemoteAddr = "1.2.3.4:12345"
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code == http.StatusOK {
				t.Fatalf("expected XSS to be blocked, got %d", rec.Code)
			}
		})
	}
}

func TestMiddleware_CleanRequest_Passes(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"example.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	requests := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"simple GET", http.MethodGet, "/", ""},
		{"GET with query", http.MethodGet, "/search?q=golang+testing", ""},
		{"POST form", http.MethodPost, "/api/submit", "name=test&value=123"},
		{"GET with path", http.MethodGet, "/users/42/profile", ""},
	}

	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, tc.path, body)
			req.Host = "example.com"
			req.RemoteAddr = "10.0.0.1:54321"
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 for clean request, got %d", rec.Code)
			}
			if rec.Body.String() != "OK" {
				t.Fatalf("expected body 'OK', got %q", rec.Body.String())
			}
		})
	}
}

func TestMiddleware_DomainDisabled_Passes(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"nowaf.com": {Enabled: false},
	})

	handler := mw.Wrap(okHandler())

	req := httptest.NewRequest(http.MethodGet, attackPath("/search", "q", "' UNION SELECT * FROM users--"), nil)
	req.Host = "nowaf.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for disabled WAF domain, got %d", rec.Code)
	}
}

func TestMiddleware_UnknownDomain_Passes(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"example.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	req := httptest.NewRequest(http.MethodGet, attackPath("/search", "q", "' OR 1=1--"), nil)
	req.Host = "unknown.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for unknown domain (WAF bypass), got %d", rec.Code)
	}
}

func TestMiddleware_DetectionOnly_LogsButPasses(t *testing.T) {
	mw, audit := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"detect.com": {Enabled: true, ParanoiaLevel: 1, DetectionOnly: true},
	})

	handler := mw.Wrap(okHandler())

	req := httptest.NewRequest(http.MethodGet, attackPath("/search", "q", "' UNION SELECT * FROM users--"), nil)
	req.Host = "detect.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 in detection-only mode, got %d", rec.Code)
	}

	entries := audit.getEntries()
	if len(entries) == 0 {
		t.Fatal("expected audit log entries in detection-only mode")
	}

	found := false
	for _, e := range entries {
		if e.Domain == "detect.com" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected audit entry for detect.com")
	}
}

func TestMiddleware_WebSocketInspection(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"ws.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	// Legitimate RFC 6455 WebSocket upgrade passes WAF.
	cleanReq := httptest.NewRequest(http.MethodGet, "/ws/events", nil)
	cleanReq.Host = "ws.com"
	cleanReq.RemoteAddr = "1.2.3.4:12345"
	cleanReq.Header.Set("Upgrade", "websocket")
	cleanReq.Header.Set("Connection", "keep-alive, Upgrade")
	cleanReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	cleanReq.Header.Set("Sec-WebSocket-Version", "13")
	cleanRec := httptest.NewRecorder()
	handler.ServeHTTP(cleanRec, cleanReq)
	if cleanRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for clean WebSocket upgrade, got %d", cleanRec.Code)
	}

	// SQLi in WebSocket upgrade query MUST be blocked (CRIT-01).
	req := httptest.NewRequest(http.MethodGet, attackPath("/search", "q", "' UNION SELECT * FROM users--"), nil)
	req.Host = "ws.com"
	req.RemoteAddr = "1.2.3.4:12345"
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Version", "13")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SQLi on WebSocket upgrade, got %d", rec.Code)
	}
}

func TestMiddleware_AuditLog_BlockedRequest(t *testing.T) {
	mw, audit := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"audit.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	attackURI := attackPath("/api", "id", "' OR 1=1--")
	req := httptest.NewRequest(http.MethodGet, attackURI, nil)
	req.Host = "audit.com"
	req.RemoteAddr = "5.6.7.8:9999"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	entries := audit.getEntries()
	if len(entries) == 0 {
		t.Fatal("expected audit log entry for blocked request")
	}

	var found bool
	for _, e := range entries {
		if e.Domain == "audit.com" && e.ClientIP == "5.6.7.8" && e.URI == attackURI {
			found = true
			if e.Action == "" {
				t.Error("expected action to be set")
			}
		}
	}
	if !found {
		t.Fatalf("expected audit entry for audit.com with correct fields, got %+v", entries)
	}
}

func TestMiddleware_HotReload(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"example.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	sqliURL := attackPath("/search", "q", "' UNION SELECT * FROM users--")

	// Verify blocking works before reload
	req := httptest.NewRequest(http.MethodGet, sqliURL, nil)
	req.Host = "example.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("expected block before reload")
	}

	// Reload
	if err := mw.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}

	// Verify blocking still works after reload
	req = httptest.NewRequest(http.MethodGet, sqliURL, nil)
	req.Host = "example.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("expected block after reload")
	}
}

func TestMiddleware_ConcurrentRequests(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"example.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	sqliURL := attackPath("/search", "q", "' OR 1=1--")

	var wg sync.WaitGroup
	var blocked atomic.Int64
	var passed atomic.Int64

	for i := 0; i < 50; i++ {
		wg.Add(2)

		// Clean request
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/page", nil)
			req.Host = "example.com"
			req.RemoteAddr = "10.0.0.1:12345"
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code == http.StatusOK {
				passed.Add(1)
			}
		}()

		// Attack request
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, sqliURL, nil)
			req.Host = "example.com"
			req.RemoteAddr = "1.2.3.4:12345"
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				blocked.Add(1)
			}
		}()
	}

	wg.Wait()

	if passed.Load() != 50 {
		t.Errorf("expected 50 clean requests to pass, got %d", passed.Load())
	}
	if blocked.Load() != 50 {
		t.Errorf("expected 50 attack requests to be blocked, got %d", blocked.Load())
	}
}

func TestMiddleware_SQLInjection_PostBody_Blocked(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"example.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	payloads := []struct {
		name string
		body string
		ct   string
	}{
		{"form urlencoded sqli", "user=admin' OR 1=1--&pass=x", "application/x-www-form-urlencoded"},
		{"json body sqli", `{"q":"' UNION SELECT * FROM users--"}`, "application/json"},
		{"form xss", "name=<script>alert(1)</script>&age=5", "application/x-www-form-urlencoded"},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/submit", strings.NewReader(tc.body))
			req.Host = "example.com"
			req.RemoteAddr = "1.2.3.4:12345"
			req.Header.Set("Content-Type", tc.ct)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code == http.StatusOK {
				t.Fatalf("expected POST body attack to be blocked, got %d", rec.Code)
			}
		})
	}
}

func TestMiddleware_CRSFromFile(t *testing.T) {
	tmpDir := t.TempDir()
	crsFile := tmpDir + "/custom.conf"
	rules := strings.Join([]string{
		"SecRuleEngine On",
		"SecRequestBodyAccess On",
		`SecRule ARGS "@rx test-crs-rule" "id:999999,phase:2,deny,status:403,msg:'Custom CRS rule'"`,
	}, "\n")
	if err := os.WriteFile(crsFile, []byte(rules), 0644); err != nil {
		t.Fatalf("write crs file: %v", err)
	}

	audit := &collectingAuditLogger{}
	mw, err := waf.NewMiddleware(waf.Config{
		DomainConfig: newStaticConfig(map[string]waf.DomainWAFConfig{
			"crs.com": {Enabled: true, ParanoiaLevel: 1},
		}),
		AuditLogger: audit,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		CRSPath:     crsFile,
	})
	if err != nil {
		t.Fatalf("create middleware with CRS: %v", err)
	}

	handler := mw.Wrap(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/search?q=test-crs-rule", nil)
	req.Host = "crs.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatal("expected custom CRS rule to block, got 200")
	}
}

func TestMiddleware_CRSFromFile_InvalidPath_Errors(t *testing.T) {
	_, err := waf.NewMiddleware(waf.Config{
		DomainConfig: newStaticConfig(map[string]waf.DomainWAFConfig{}),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		CRSPath:      "/nonexistent/path/crs.conf",
	})
	if err == nil {
		t.Fatal("expected error for invalid CRS path")
	}
}

func TestMiddleware_CRSFromDirectory(t *testing.T) {
	tmpDir := t.TempDir()

	// Write two .conf files — rules should be loaded from both
	rules1 := strings.Join([]string{
		"SecRuleEngine On",
		"SecRequestBodyAccess On",
		`SecRule ARGS "@rx dir-rule-one" "id:888001,phase:2,deny,status:403,msg:'Dir rule 1'"`,
	}, "\n")
	rules2 := `SecRule ARGS "@rx dir-rule-two" "id:888002,phase:2,deny,status:403,msg:'Dir rule 2'"` + "\n"

	if err := os.WriteFile(tmpDir+"/01-base.conf", []byte(rules1), 0644); err != nil {
		t.Fatalf("write conf 1: %v", err)
	}
	if err := os.WriteFile(tmpDir+"/02-extra.conf", []byte(rules2), 0644); err != nil {
		t.Fatalf("write conf 2: %v", err)
	}
	// Non-.conf file should be ignored
	if err := os.WriteFile(tmpDir+"/readme.txt", []byte("not a rule"), 0644); err != nil {
		t.Fatalf("write txt: %v", err)
	}

	mw, err := waf.NewMiddleware(waf.Config{
		DomainConfig: newStaticConfig(map[string]waf.DomainWAFConfig{
			"dir.com": {Enabled: true, ParanoiaLevel: 1},
		}),
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		CRSPath: tmpDir,
	})
	if err != nil {
		t.Fatalf("create middleware with CRS dir: %v", err)
	}

	handler := mw.Wrap(okHandler())

	// Rule from first file
	t.Run("rule_from_first_file", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/search?q=dir-rule-one", nil)
		req.Host = "dir.com"
		req.RemoteAddr = "1.2.3.4:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatal("expected dir-rule-one to block")
		}
	})

	// Rule from second file
	t.Run("rule_from_second_file", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/search?q=dir-rule-two", nil)
		req.Host = "dir.com"
		req.RemoteAddr = "1.2.3.4:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatal("expected dir-rule-two to block")
		}
	})
}

func TestMiddleware_CRSEmptyDirectory_FallsBackToInline(t *testing.T) {
	tmpDir := t.TempDir()
	// Empty dir — no .conf files

	mw, err := waf.NewMiddleware(waf.Config{
		DomainConfig: newStaticConfig(map[string]waf.DomainWAFConfig{
			"empty.com": {Enabled: true, ParanoiaLevel: 1},
		}),
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		CRSPath: tmpDir,
	})
	if err != nil {
		t.Fatalf("empty CRS dir should not error: %v", err)
	}

	handler := mw.Wrap(okHandler())

	// Inline SQLi rule should still work
	req := httptest.NewRequest(http.MethodGet, attackPath("/search", "q", "' UNION SELECT * FROM users--"), nil)
	req.Host = "empty.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatal("empty CRS dir should fall back to inline rules")
	}
}

func TestMiddleware_NoCRSPath_UsesInlineRules(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"inline.com": {Enabled: true, ParanoiaLevel: 1},
	})

	handler := mw.Wrap(okHandler())

	req := httptest.NewRequest(http.MethodGet, attackPath("/search", "q", "' UNION SELECT * FROM users--"), nil)
	req.Host = "inline.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatal("inline rules should still block SQLi when no CRS path set")
	}
}

func TestAuditEntry_JSON(t *testing.T) {
	entry := waf.AuditEntry{
		Domain:      "test.com",
		ClientIP:    "1.2.3.4",
		RuleID:      942100,
		Severity:    "CRITICAL",
		Action:      "deny",
		URI:         "/api?q=test",
		MatchedData: "' OR 1=1",
	}

	data, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded waf.AuditEntry
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if decoded.Domain != "test.com" || decoded.RuleID != 942100 || decoded.Action != "deny" {
		t.Fatalf("round-trip failed: %+v", decoded)
	}
}
