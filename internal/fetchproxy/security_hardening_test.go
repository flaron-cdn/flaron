package fetchproxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

type allowAllKeys struct{}

func (allowAllKeys) ValidateKey(string) bool { return true }

func TestIsBlockedSSRFAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",      // CGNAT
		"100.100.100.200", // Alibaba IMDS in CGNAT
		"0.0.0.0",
		"0.1.2.3",    // 0.0.0.0/8
		"198.18.0.1", // benchmarking
		"224.0.0.1",  // multicast
		"240.0.0.1",  // reserved
		"255.255.255.255",
		"::1",
		"fe80::1",
		"fc00::1",
		"ff02::1",
		"64:ff9b::127.0.0.1",  // NAT64
		"64:ff9b:1::10.0.0.1", // local NAT64
		"::ffff:100.64.0.1",   // v4-mapped CGNAT
		"::ffff:169.254.169.254",
		"fe80::1%eth0", // scoped IPv6
	}
	for _, s := range blocked {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		if !isBlockedSSRFAddr(addr) {
			t.Errorf("expected %s to be blocked by SSRF check", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if isBlockedSSRFAddr(addr) {
			t.Errorf("expected public IP %s to be allowed", s)
		}
	}
}

func TestCheckRedirect_EnforcesAllowedHosts(t *testing.T) {
	disallowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret-from-disallowed-host"))
	}))
	defer disallowedSrv.Close()

	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.invalid/steal", http.StatusFound)
	}))
	defer allowedSrv.Close()

	h := NewHandler(Config{
		Validator:        allowAllKeys{},
		AllowedHosts:     map[string]struct{}{"127.0.0.1": {}},
		DisableSSRFCheck: true,
	})

	body, _ := json.Marshal(FetchRequest{URL: allowedSrv.URL})
	req := httptest.NewRequest(http.MethodPost, "/fetch", bytes.NewReader(body))
	req.Header.Set("X-Proxy-Key", "valid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when redirect targets disallowed host, got %d (%s)", rec.Code, rec.Body.String())
	}
}

type policyValidator struct {
	policies map[string]KeyPolicy
}

func (p *policyValidator) ValidateKey(key string) bool {
	_, ok := p.policies[key]
	return ok
}

func (p *policyValidator) ValidateKeyWithPolicy(key string) (bool, KeyPolicy) {
	pol, ok := p.policies[key]
	return ok, pol
}

func TestFetchProxy_LiveToggleAllowedHostsAndPerKeyPolicy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("X"), 64))
	}))
	defer srv.Close()

	val := &policyValidator{
		policies: map[string]KeyPolicy{
			"key-narrow-host": {AllowedHosts: []string{"other.example.com"}, MaxResponseBytes: 1024},
			"key-narrow-size": {AllowedHosts: []string{"127.0.0.1"}, MaxResponseBytes: 16},
			"key-try-widen":   {AllowedHosts: []string{"*"}, MaxResponseBytes: 10 << 20},
		},
	}

	h := NewHandler(Config{
		Validator:        val,
		AllowedHosts:     ParseAllowedHosts([]string{"*"}),
		MaxResponseBytes: 1024,
		DisableSSRFCheck: true,
	})

	doPost := func(key, target string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(FetchRequest{URL: target})
		req := httptest.NewRequest(http.MethodPost, "/fetch", bytes.NewReader(body))
		req.Header.Set("X-Proxy-Key", key)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. SetEnabled(false) returns 503.
	h.SetEnabled(false)
	if rec := doPost("key-try-widen", srv.URL); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled handler: want 503, got %d", rec.Code)
	}
	h.SetEnabled(true)

	// 2. Per-key AllowedHosts narrows global "*".
	if rec := doPost("key-narrow-host", srv.URL); rec.Code != http.StatusForbidden {
		t.Fatalf("narrow host key: want 403, got %d", rec.Code)
	}

	// 3. Per-key MaxResponseBytes narrows global 1024 -> 16 rejects 64-byte response with 413.
	if rec := doPost("key-narrow-size", srv.URL); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("narrow size key: want 413, got %d", rec.Code)
	}

	// 4. Key cannot widen handler ceilings: live SetAllowedHosts & SetMaxResponseBytes always win.
	h.SetAllowedHosts([]string{"only.example.com"})
	if rec := doPost("key-try-widen", srv.URL); rec.Code != http.StatusForbidden {
		t.Fatalf("key widened handler allowed hosts: want 403, got %d", rec.Code)
	}
	h.SetAllowedHosts([]string{"127.0.0.1"})
	h.SetMaxResponseBytes(32)
	if rec := doPost("key-try-widen", srv.URL); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("key widened handler max bytes: want 413, got %d", rec.Code)
	}

	// 5. Restoring ceiling to 128 succeeds with 200.
	h.SetMaxResponseBytes(128)
	if rec := doPost("key-try-widen", srv.URL); rec.Code != http.StatusOK || rec.Body.Len() != 64 {
		t.Fatalf("valid request after ceiling raise: code=%d len=%d", rec.Code, rec.Body.Len())
	}
}
