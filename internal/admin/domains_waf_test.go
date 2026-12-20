package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
)

func TestDomainWAFBodyBypassAndLimitAction(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)
	routes := h.Routes()

	// Valid create with bypass prefixes (deduplicated/trimmed) and skip action.
	w := doRequest(t, routes, http.MethodPost, "/api/v1/domains", `{
		"domain": "chat.example.com",
		"origin": "198.51.100.10:8008",
		"waf_enabled": true,
		"waf_body_bypass_prefixes": ["/_matrix/media/", "/_matrix/client/v1/media", "/_matrix/media"],
		"waf_body_limit_action": "SKIP",
		"max_body_bytes": 262144000
	}`, adminAuth())
	if w.Code != http.StatusCreated {
		t.Fatalf("create domain: got %d (%s)", w.Code, w.Body.String())
	}
	var created admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if created.WafBodyLimitAction != "skip" {
		t.Fatalf("waf_body_limit_action: got %q, want skip", created.WafBodyLimitAction)
	}
	if len(created.WafBodyBypassPrefixes) != 2 || created.WafBodyBypassPrefixes[0] != "/_matrix/media" {
		t.Fatalf("waf_body_bypass_prefixes: got %v", created.WafBodyBypassPrefixes)
	}

	// Reject invalid bypass prefixes and invalid limit action.
	badBodies := []struct {
		name string
		body string
	}{
		{
			name: "missing leading slash",
			body: `{"domain":"bad1.example.com","origin":"198.51.100.10:8008","waf_body_bypass_prefixes":["matrix/media"]}`,
		},
		{
			name: "dot-dot traversal",
			body: `{"domain":"bad2.example.com","origin":"198.51.100.10:8008","waf_body_bypass_prefixes":["/_matrix/../admin"]}`,
		},
		{
			name: "invalid limit action",
			body: `{"domain":"bad3.example.com","origin":"198.51.100.10:8008","waf_body_limit_action":"ignore"}`,
		},
	}
	for _, tc := range badBodies {
		res := doRequest(t, routes, http.MethodPost, "/api/v1/domains", tc.body, adminAuth())
		if res.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d (%s)", tc.name, res.Code, res.Body.String())
		}
	}
}
