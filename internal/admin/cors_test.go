package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/cors"
	"google.golang.org/protobuf/proto"
)

type mockCORSFanout struct {
	obs      []cors.LearnedObservation
	peerErrs []admin.CORSPeerError
	cleared  []string
}

func (m *mockCORSFanout) ListLearnedCORS(_ context.Context, _ string) ([]cors.LearnedObservation, []admin.CORSPeerError) {
	return m.obs, m.peerErrs
}

func (m *mockCORSFanout) ClearLearnedCORS(_ context.Context, domain string) {
	m.cleared = append(m.cleared, domain)
	m.obs = nil
}

func TestDomainCORS_CRUD_Validation_RBAC_AndPreservation(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "app-origin"})
	store.SetDomain(&pb.DomainConfig{Domain: "other.example.org", Origin: "app-origin"})
	proposer := &mockRaftProposer{isLeader: true}
	fanout := &mockCORSFanout{
		obs: []cors.LearnedObservation{
			{
				PathPrefix:       "/api/v3/",
				AllowOrigins:     []string{"https://app.example.com"},
				AllowMethods:     []string{"GET", "POST"},
				AllowHeaders:     []string{"Authorization"},
				AllowCredentials: true,
				MaxAgeSeconds:    600,
				Hits:             12,
				NodeIDs:          []string{"edge-a", "edge-b"},
			},
			{
				PathPrefix:   "/public/",
				AllowOrigins: []string{"*"},
				AllowMethods: []string{"GET"},
				Hits:         3,
				NodeIDs:      []string{"edge-a"},
			},
		},
		peerErrs: []admin.CORSPeerError{{NodeID: "edge-c", Error: "timeout"}},
	}

	h := admin.NewHandler(store, proposer, admin.WithCORSFanout(fanout))
	mux := h.Routes()

	// Empty GET
	w := doRequest(t, mux, "GET", "/api/v1/domains/example.com/cors", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("GET empty cors: status=%d body=%s", w.Code, w.Body.String())
	}
	var empty admin.DomainCORSPolicyDTO
	if err := json.Unmarshal(w.Body.Bytes(), &empty); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if empty.Enabled || empty.LearningMode || len(empty.Rules) != 0 {
		t.Fatalf("unexpected empty cors: %+v", empty)
	}

	// Reject wildcard origin + allow_credentials
	wBadWC := doRequest(t, mux, "PUT", "/api/v1/domains/example.com/cors", `{
		"enabled": true,
		"rules": [{"path_prefix":"/","allow_origins":["*"],"allow_methods":["GET"],"allow_credentials":true}]
	}`, adminAuth())
	if wBadWC.Code != http.StatusBadRequest {
		t.Fatalf("wildcard+creds: status=%d want 400 (body=%s)", wBadWC.Code, wBadWC.Body.String())
	}

	// Reject null origin
	wBadNull := doRequest(t, mux, "PUT", "/api/v1/domains/example.com/cors", `{
		"enabled": true,
		"rules": [{"path_prefix":"/","allow_origins":["null"],"allow_methods":["GET"]}]
	}`, adminAuth())
	if wBadNull.Code != http.StatusBadRequest {
		t.Fatalf("null origin: status=%d want 400 (body=%s)", wBadNull.Code, wBadNull.Body.String())
	}

	// PUT valid policy
	validBody := `{
		"enabled": true,
		"learning_mode": true,
		"rules": [{
			"path_prefix": "/api/v1/",
			"allow_origins": ["https://APP.example.com", "https://app.example.com"],
			"allow_methods": ["get", "post"],
			"allow_headers": ["Authorization"],
			"allow_credentials": true,
			"max_age_seconds": 3600,
			"handle_preflight": true,
			"inject_on_edge_errors": true
		}]
	}`
	wPut := doRequest(t, mux, "PUT", "/api/v1/domains/example.com/cors", validBody, adminAuth())
	if wPut.Code != http.StatusOK {
		t.Fatalf("PUT cors: status=%d body=%s", wPut.Code, wPut.Body.String())
	}
	var applied pb.DomainConfig
	if err := proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &applied); err != nil {
		t.Fatalf("unmarshal proto: %v", err)
	}
	store.SetDomain(&applied)

	// DomainResponse exposes cors_enabled and cors_learning
	wDom := doRequest(t, mux, "GET", "/api/v1/domains/example.com", "", adminAuth())
	if wDom.Code != http.StatusOK {
		t.Fatalf("GET domain: status=%d", wDom.Code)
	}
	var domResp admin.DomainResponse
	_ = json.Unmarshal(wDom.Body.Bytes(), &domResp)
	if !domResp.CORSEnabled || !domResp.CORSLearning {
		t.Fatalf("expected cors_enabled=true cors_learning=true, got %+v", domResp)
	}

	// PUT /api/v1/domains/{domain} preserves CorsPolicy
	wUpd := doRequest(t, mux, "PUT", "/api/v1/domains/example.com", `{"origin":"app-origin-2","cache_enabled":true}`, adminAuth())
	if wUpd.Code != http.StatusOK {
		t.Fatalf("PUT domain: status=%d body=%s", wUpd.Code, wUpd.Body.String())
	}
	var updated pb.DomainConfig
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &updated)
	if updated.CorsPolicy == nil || !updated.CorsPolicy.Enabled || len(updated.CorsPolicy.Rules) != 1 {
		t.Fatalf("PUT domain wiped CorsPolicy: %+v", updated.CorsPolicy)
	}
	store.SetDomain(&updated)

	// Scoped operator RBAC across all 5 routes
	scoped := operatorAuth("example.com")
	for _, tc := range []struct {
		method, path, body string
	}{
		{"GET", "/api/v1/domains/other.example.org/cors", ""},
		{"PUT", "/api/v1/domains/other.example.org/cors", `{"enabled":false,"rules":[]}`},
		{"GET", "/api/v1/domains/other.example.org/cors/learned", ""},
		{"POST", "/api/v1/domains/other.example.org/cors/bake", `{}`},
		{"DELETE", "/api/v1/domains/other.example.org/cors/learned", ""},
	} {
		wR := doRequest(t, mux, tc.method, tc.path, tc.body, scoped)
		if wR.Code != http.StatusForbidden {
			t.Fatalf("%s %s scoped operator: status=%d want 403", tc.method, tc.path, wR.Code)
		}
	}

	// GET learned fan-out
	wLearned := doRequest(t, mux, "GET", "/api/v1/domains/example.com/cors/learned", "", scoped)
	if wLearned.Code != http.StatusOK {
		t.Fatalf("GET learned: status=%d body=%s", wLearned.Code, wLearned.Body.String())
	}
	var learned admin.LearnedCORSResponse
	_ = json.Unmarshal(wLearned.Body.Bytes(), &learned)
	if len(learned.Observations) != 2 || len(learned.PeerErrors) != 1 {
		t.Fatalf("unexpected learned response: %+v", learned)
	}

	// POST bake (defaults disable_learning=true, filters prefix)
	wBake := doRequest(t, mux, "POST", "/api/v1/domains/example.com/cors/bake", `{"prefixes":["/api/v3/"]}`, scoped)
	if wBake.Code != http.StatusOK {
		t.Fatalf("POST bake: status=%d body=%s", wBake.Code, wBake.Body.String())
	}
	var bakeResp admin.CORSBakeResponse
	_ = json.Unmarshal(wBake.Body.Bytes(), &bakeResp)
	if bakeResp.BakedCount != 1 || !bakeResp.Policy.Enabled || bakeResp.Policy.LearningMode || len(bakeResp.Policy.Rules) != 2 {
		t.Fatalf("unexpected bake response: %+v", bakeResp)
	}
	if len(fanout.cleared) != 1 || fanout.cleared[0] != "example.com" {
		t.Fatalf("expected learned cleared after bake, got %v", fanout.cleared)
	}

	// DELETE learned clears across cluster
	wClear := doRequest(t, mux, "DELETE", "/api/v1/domains/example.com/cors/learned", "", scoped)
	if wClear.Code != http.StatusOK {
		t.Fatalf("DELETE learned: status=%d body=%s", wClear.Code, wClear.Body.String())
	}
	if len(fanout.cleared) != 2 {
		t.Fatalf("expected second clear call, got %v", fanout.cleared)
	}
}

func TestShieldTheme_LegacyPrefixNormalizationAndRejection(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "app-origin"})
	mux := h.Routes()

	// Legacy logo URLs are normalized to /.edge/assets/
	w := doRequest(t, mux, "PUT", "/api/v1/domains/example.com/shield", `{
		"enabled": true,
		"theme": {
			"logo_url": "/_edge/shield/assets/logo.svg",
			"done_logo_url": "/_edge/shield/assets/done.svg"
		}
	}`, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("PUT legacy logo URL: status=%d body=%s", w.Code, w.Body.String())
	}
	var applied pb.DomainConfig
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &applied)
	if applied.GetShield().GetTheme().GetLogoUrl() != "/.edge/assets/logo.svg" {
		t.Fatalf("logo_url = %q, want /.edge/assets/logo.svg", applied.GetShield().GetTheme().GetLogoUrl())
	}
	if applied.GetShield().GetTheme().GetDoneLogoUrl() != "/.edge/assets/done.svg" {
		t.Fatalf("done_logo_url = %q, want /.edge/assets/done.svg", applied.GetShield().GetTheme().GetDoneLogoUrl())
	}

	// Custom challenge / 429 HTML referencing /_edge/shield/ rejected with 400
	for _, field := range []string{"custom_challenge_html", "custom_429_html"} {
		body := `{"enabled":true,"theme":{"` + field + `":"<img src=\"/_edge/shield/assets/logo.svg\">"}}`
		wBad := doRequest(t, mux, "PUT", "/api/v1/domains/example.com/shield", body, adminAuth())
		if wBad.Code != http.StatusBadRequest {
			t.Fatalf("%s: status=%d want 400 (body=%s)", field, wBad.Code, wBad.Body.String())
		}
		if !strings.Contains(wBad.Body.String(), "/.edge/assets/") {
			t.Fatalf("%s error should direct operator to /.edge/assets/, got: %s", field, wBad.Body.String())
		}
	}
}
