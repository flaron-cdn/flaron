package corona

import (
	"context"
	"net/http"
	"testing"
)

func TestSanitizeRequestHeaders_RequiresRawAuth(t *testing.T) {
	src := http.Header{
		"Authorization":  {"Bearer secret"},
		"Cookie":         {"session=abc"},
		"X-Flaron-User":  {"alice"},
		"X-Halo-Session": {"tok"},
		"X-Custom-Safe":  {"ok"},
	}

	stripped := sanitizeRequestHeaders(src, &FlareConfig{RequiresRawAuth: false})
	for _, forbidden := range []string{"Authorization", "Cookie", "X-Flaron-User", "X-Halo-Session"} {
		if got := stripped.Get(forbidden); got != "" {
			t.Errorf("expected %s to be stripped when RequiresRawAuth=false, got %q", forbidden, got)
		}
	}
	if got := stripped.Get("X-Custom-Safe"); got != "ok" {
		t.Errorf("expected X-Custom-Safe preserved, got %q", got)
	}

	preserved := sanitizeRequestHeaders(src, &FlareConfig{RequiresRawAuth: true})
	if got := preserved.Get("Authorization"); got != "Bearer secret" {
		t.Errorf("expected Authorization preserved when RequiresRawAuth=true, got %q", got)
	}
}

func TestIsReservedHeaderName(t *testing.T) {
	for _, h := range []string{"X-Flaron-Auth", "x-flaron-score", "X-Halo-User", "x-halo-role"} {
		if !isReservedHeaderName(h) {
			t.Errorf("expected %q to be reserved", h)
		}
	}
	for _, h := range []string{"Content-Type", "X-Custom", "Cache-Control"} {
		if isReservedHeaderName(h) {
			t.Errorf("expected %q to be allowed", h)
		}
	}
}

func TestCappedBuffer(t *testing.T) {
	cb := &cappedBuffer{max: 16}
	n, err := cb.Write([]byte("0123456789abcdefZZZZ"))
	if err != nil || n != 20 {
		t.Fatalf("Write returned (%d, %v), want (20, nil)", n, err)
	}
	if cb.buf.Len() != 16 {
		t.Fatalf("cappedBuffer retained %d bytes, want 16", cb.buf.Len())
	}
}

func TestResolveSecret_EnforcesAllowlist(t *testing.T) {
	store := &mockSecretsReader{
		data: map[string]map[string]string{
			"example.test": {
				"allowed-key": "ok",
				"admin-key":   "top-secret",
			},
		},
	}
	cfg := HostAPIConfig{Secrets: store}
	ic := &InvocationContext{
		FlareConfig: &FlareConfig{
			Domain:         "example.test",
			AllowedSecrets: []string{"allowed-key"},
		},
	}

	if v, err := resolveSecret(cfg, ic, "allowed-key"); err != nil || v != "ok" {
		t.Fatalf("allowed secret failed: v=%q err=%v", v, err)
	}
	if _, err := resolveSecret(cfg, ic, "admin-key"); err == nil {
		t.Fatal("expected unallowlisted secret to be denied")
	}
	if _, err := resolveSecret(cfg, nil, "allowed-key"); err == nil {
		t.Fatal("expected nil InvocationContext to be denied")
	}
}

func TestStorageOpBudget(t *testing.T) {
	ic := &InvocationContext{}
	for i := 0; i < storageMaxOpsPerInvocation; i++ {
		if !chargeStorageOp(ic) {
			t.Fatalf("op %d unexpectedly rejected", i)
		}
	}
	if chargeStorageOp(ic) {
		t.Fatal("expected op beyond cap to be rate-limited")
	}
	_ = context.Background()
}
