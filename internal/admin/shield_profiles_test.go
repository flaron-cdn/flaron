package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestShieldProfiles_CRUD_Slug_AndInUseDeleteGuard(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	mux := h.Routes()

	// Empty list
	w := doRequest(t, mux, "GET", "/api/v1/shield/profiles", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("GET empty profiles: status=%d body=%s", w.Code, w.Body.String())
	}
	var empty []admin.ShieldProfileResponse
	if err := json.Unmarshal(w.Body.Bytes(), &empty); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected 0 profiles, got %d", len(empty))
	}

	// Create with blank ID -> auto-slugified from name
	createBody := `{
		"name": "Shared Feed Allowlist!",
		"description": "Reusable allow rules for RSS relays",
		"allow_cidrs": ["198.51.100.0/24", "2001:db8::/48"],
		"allow_user_agents": ["ExampleRelay/1.0"],
		"allow_path_prefixes": ["/feeds/"],
		"allow_path_regexes": ["^/feeds/.*/rss$"],
		"exempt_accept_headers": ["application/rss+xml"],
		"extra_drop_user_agents": ["BadBot/1.0"],
		"rate_limit_tiers": [{
			"name": "relay-asn",
			"asns": ["64496", "AS64496"],
			"ua_classes": ["cli_library"],
			"pow_verified": "unverified",
			"exempt_reasons": ["allow_path_regex"],
			"isolated": true,
			"per_ip_rps": 2,
			"per_ip_burst": 5
		}]
	}`
	w = doRequest(t, mux, "POST", "/api/v1/shield/profiles", createBody, adminAuth())
	if w.Code != http.StatusCreated {
		t.Fatalf("POST create profile: status=%d body=%s", w.Code, w.Body.String())
	}
	var created admin.ShieldProfileResponse
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.ID != "shared-feed-allowlist" {
		t.Fatalf("id = %q, want %q", created.ID, "shared-feed-allowlist")
	}
	if len(created.Domains) != 0 {
		t.Fatalf("expected empty domains, got %v", created.Domains)
	}
	if len(created.RateLimitTiers) != 1 || len(created.RateLimitTiers[0].ASNs) != 1 || created.RateLimitTiers[0].ASNs[0] != "AS64496" {
		t.Fatalf("unexpected tiers: %+v", created.RateLimitTiers)
	}

	var applied pb.ShieldProfile
	if err := proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &applied); err != nil {
		t.Fatalf("unmarshal applied: %v", err)
	}
	if proposer.entries[len(proposer.entries)-1].Type != pb.EntryType_SHIELD_PROFILE_UPSERT {
		t.Fatalf("entry type = %v, want SHIELD_PROFILE_UPSERT", proposer.entries[len(proposer.entries)-1].Type)
	}
	store.SetShieldProfile(&applied)

	// Duplicate ID returns 409 Conflict
	wDup := doRequest(t, mux, "POST", "/api/v1/shield/profiles", `{"id":"shared-feed-allowlist","name":"Duplicate"}`, adminAuth())
	if wDup.Code != http.StatusConflict {
		t.Fatalf("duplicate create: status=%d want 409 (body=%s)", wDup.Code, wDup.Body.String())
	}

	// Attach to two domains and verify computed domains list
	store.SetDomain(&pb.DomainConfig{
		Domain: "b.example.com",
		Origin: "origin-a",
		Shield: &pb.ShieldConfig{Enabled: true, ProfileIds: []string{"shared-feed-allowlist"}},
	})
	store.SetDomain(&pb.DomainConfig{
		Domain: "a.example.com",
		Origin: "origin-a",
		Shield: &pb.ShieldConfig{Enabled: true, ProfileIds: []string{"shared-feed-allowlist"}},
	})

	wGet := doRequest(t, mux, "GET", "/api/v1/shield/profiles/shared-feed-allowlist", "", adminAuth())
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET profile: status=%d body=%s", wGet.Code, wGet.Body.String())
	}
	var fetched admin.ShieldProfileResponse
	_ = json.Unmarshal(wGet.Body.Bytes(), &fetched)
	if len(fetched.Domains) != 2 || fetched.Domains[0] != "a.example.com" || fetched.Domains[1] != "b.example.com" {
		t.Fatalf("domains = %v, want [a.example.com b.example.com]", fetched.Domains)
	}

	wList := doRequest(t, mux, "GET", "/api/v1/shield/profiles", "", adminAuth())
	if wList.Code != http.StatusOK {
		t.Fatalf("LIST profiles: status=%d", wList.Code)
	}
	var listed []admin.ShieldProfileResponse
	_ = json.Unmarshal(wList.Body.Bytes(), &listed)
	if len(listed) != 1 || len(listed[0].Domains) != 2 {
		t.Fatalf("unexpected listed profiles: %+v", listed)
	}

	// Update preserves CreatedAt and updates fields
	updateBody := `{
		"name": "Shared Feed Allowlist v2",
		"description": "Updated",
		"allow_cidrs": ["198.51.100.10"],
		"allow_path_regexes": ["^/rss$"]
	}`
	wUpd := doRequest(t, mux, "PUT", "/api/v1/shield/profiles/shared-feed-allowlist", updateBody, adminAuth())
	if wUpd.Code != http.StatusOK {
		t.Fatalf("PUT profile: status=%d body=%s", wUpd.Code, wUpd.Body.String())
	}
	var updated admin.ShieldProfileResponse
	_ = json.Unmarshal(wUpd.Body.Bytes(), &updated)
	if updated.Name != "Shared Feed Allowlist v2" || updated.CreatedAt != created.CreatedAt || len(updated.Domains) != 2 {
		t.Fatalf("unexpected updated profile: %+v", updated)
	}
	var updPB pb.ShieldProfile
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &updPB)
	store.SetShieldProfile(&updPB)

	// DELETE while attached returns 409 Conflict with domains list
	wDelBusy := doRequest(t, mux, "DELETE", "/api/v1/shield/profiles/shared-feed-allowlist", "", adminAuth())
	if wDelBusy.Code != http.StatusConflict {
		t.Fatalf("DELETE in-use profile: status=%d want 409 (body=%s)", wDelBusy.Code, wDelBusy.Body.String())
	}
	var conflictBody map[string]any
	_ = json.Unmarshal(wDelBusy.Body.Bytes(), &conflictBody)
	domsAny, ok := conflictBody["domains"].([]any)
	if !ok || len(domsAny) != 2 {
		t.Fatalf("expected 2 domains in 409 body, got %+v", conflictBody)
	}

	// Detach domains and DELETE succeeds
	store.SetDomain(&pb.DomainConfig{Domain: "a.example.com", Origin: "origin-a"})
	store.SetDomain(&pb.DomainConfig{Domain: "b.example.com", Origin: "origin-a"})
	wDel := doRequest(t, mux, "DELETE", "/api/v1/shield/profiles/shared-feed-allowlist", "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE detached profile: status=%d body=%s", wDel.Code, wDel.Body.String())
	}
	last := proposer.entries[len(proposer.entries)-1]
	if last.Type != pb.EntryType_SHIELD_PROFILE_DELETE {
		t.Fatalf("entry type = %v, want SHIELD_PROFILE_DELETE", last.Type)
	}
	store.DeleteShieldProfile("shared-feed-allowlist")

	// Missing profile returns 404
	if w404 := doRequest(t, mux, "GET", "/api/v1/shield/profiles/shared-feed-allowlist", "", adminAuth()); w404.Code != http.StatusNotFound {
		t.Fatalf("GET deleted profile: status=%d want 404", w404.Code)
	}
	if w404 := doRequest(t, mux, "PUT", "/api/v1/shield/profiles/missing", `{"name":"Missing"}`, adminAuth()); w404.Code != http.StatusNotFound {
		t.Fatalf("PUT missing profile: status=%d want 404", w404.Code)
	}
	if w404 := doRequest(t, mux, "DELETE", "/api/v1/shield/profiles/missing", "", adminAuth()); w404.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing profile: status=%d want 404", w404.Code)
	}
}

func TestShieldProfiles_ValidationAndRBAC(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetShieldProfile(&pb.ShieldProfile{Id: "existing", Name: "Existing"})
	mux := h.Routes()

	// Validation errors
	badCases := []struct {
		name string
		body string
	}{
		{"missing name", `{"description":"no name"}`},
		{"invalid id chars", `{"id":"Bad_ID","name":"Bad"}`},
		{"invalid cidr", `{"name":"Bad CIDR","allow_cidrs":["999.999.999.999"]}`},
		{"invalid path prefix", `{"name":"Bad Prefix","allow_path_prefixes":["no-slash"]}`},
		{"invalid path regex", `{"name":"Bad Regex","allow_path_regexes":["(unclosed"]}`},
		{"empty tier matcher", `{"name":"Bad Tier","rate_limit_tiers":[{"name":"x","per_ip_rps":1}]}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			w := doRequest(t, mux, "POST", "/api/v1/shield/profiles", tc.body, adminAuth())
			if w.Code != http.StatusBadRequest {
				t.Fatalf("case %q: status=%d want 400 (body=%s)", tc.name, w.Code, w.Body.String())
			}
		})
	}

	// Unauthenticated -> 401
	if w := doRequest(t, mux, "GET", "/api/v1/shield/profiles", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET list: status=%d want 401", w.Code)
	}
	if w := doRequest(t, mux, "POST", "/api/v1/shield/profiles", `{"name":"Test"}`, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauth POST: status=%d want 401", w.Code)
	}

	// Operator (non-manager) can GET, cannot POST/PUT/DELETE, and only sees allowed domains
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "origin-a",
		Shield: &pb.ShieldConfig{Enabled: true, ProfileIds: []string{"existing"}},
	})
	store.SetDomain(&pb.DomainConfig{
		Domain: "secret.example.org",
		Origin: "origin-a",
		Shield: &pb.ShieldConfig{Enabled: true, ProfileIds: []string{"existing"}},
	})
	op := operatorAuth("example.com")
	if w := doRequest(t, mux, "GET", "/api/v1/shield/profiles", "", op); w.Code != http.StatusOK {
		t.Fatalf("operator GET list: status=%d want 200", w.Code)
	} else {
		var list []admin.ShieldProfileResponse
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
			t.Fatalf("unmarshal operator list: %v", err)
		}
		if len(list) != 1 || len(list[0].Domains) != 1 || list[0].Domains[0] != "example.com" {
			t.Fatalf("operator GET list leaked domains: %+v", list)
		}
	}
	if w := doRequest(t, mux, "GET", "/api/v1/shield/profiles/existing", "", op); w.Code != http.StatusOK {
		t.Fatalf("operator GET one: status=%d want 200", w.Code)
	} else {
		var one admin.ShieldProfileResponse
		if err := json.Unmarshal(w.Body.Bytes(), &one); err != nil {
			t.Fatalf("unmarshal operator get: %v", err)
		}
		if len(one.Domains) != 1 || one.Domains[0] != "example.com" {
			t.Fatalf("operator GET one leaked domains: %+v", one.Domains)
		}
	}
	if w := doRequest(t, mux, "GET", "/api/v1/shield/profiles/existing", "", adminAuth()); w.Code != http.StatusOK {
		t.Fatalf("admin GET one: status=%d want 200", w.Code)
	} else {
		var one admin.ShieldProfileResponse
		_ = json.Unmarshal(w.Body.Bytes(), &one)
		if len(one.Domains) != 2 {
			t.Fatalf("admin GET one domains = %v, want 2 domains", one.Domains)
		}
	}
	if w := doRequest(t, mux, "POST", "/api/v1/shield/profiles", `{"name":"Nope"}`, op); w.Code != http.StatusForbidden {
		t.Fatalf("operator POST: status=%d want 403", w.Code)
	}
	if w := doRequest(t, mux, "PUT", "/api/v1/shield/profiles/existing", `{"name":"Nope"}`, op); w.Code != http.StatusForbidden {
		t.Fatalf("operator PUT: status=%d want 403", w.Code)
	}
	if w := doRequest(t, mux, "DELETE", "/api/v1/shield/profiles/existing", "", op); w.Code != http.StatusForbidden {
		t.Fatalf("operator DELETE: status=%d want 403", w.Code)
	}
}
