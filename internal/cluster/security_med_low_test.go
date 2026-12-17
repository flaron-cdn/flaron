package cluster

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurity_ClusterPeerCNValidation(t *testing.T) {
	valid := []string{"edge-syd", "node_1", "edge-01.region"}
	for _, cn := range valid {
		if !isValidClusterPeerCN(cn) {
			t.Errorf("isValidClusterPeerCN(%q) = false, want true", cn)
		}
	}
	invalid := []string{"", "*.flaron.internal", "bad cn", "bad\ncn", strings.Repeat("a", 65)}
	for _, cn := range invalid {
		if isValidClusterPeerCN(cn) {
			t.Errorf("isValidClusterPeerCN(%q) = true, want false", cn)
		}
	}
}

func TestSecurity_JoinAuditMiddlewareRejectsOversizedBodyWith413(t *testing.T) {
	var called bool
	h := JoinAuditMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}), NoopJoinAuditor{})

	oversized := strings.NewReader(strings.Repeat("x", maxJoinAuditBodyBytes+10))
	req := httptest.NewRequest(http.MethodPost, "/internal/join", oversized)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if called {
		t.Fatal("oversized join request must not reach next handler")
	}
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large, got %d", rec.Code)
	}
}
