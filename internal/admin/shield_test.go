package admin_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestShieldConfig_CRUD_AndPreservation(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "app-origin"})
	mux := h.Routes()

	// Default empty GET
	w := doRequest(t, mux, "GET", "/api/v1/domains/example.com/shield", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("GET empty shield: status = %d, body = %s", w.Code, w.Body.String())
	}
	var emptyResp admin.ShieldConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &emptyResp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if emptyResp.Enabled || emptyResp.Mode != "enforce" {
		t.Fatalf("unexpected default shield: %+v", emptyResp)
	}

	// PUT full generic Shield config
	payload := `{
		"enabled": true,
		"mode": "monitor",
		"drop_ai_scrapers": true,
		"extra_drop_user_agents": ["EvilScraper"],
		"allow_path_prefixes": ["/health", "/webhooks/"],
		"allow_user_agents": ["UptimeCheck"],
		"exempt_api_from_pow": true,
		"exempt_static_assets": true,
		"exempt_well_known": true,
		"exempt_machine_metadata": true,
		"exempt_non_get_from_pow": true,
		"exempt_accept_headers": ["application/activity+json"],
		"theme": {
			"title": "Security Check",
			"subtitle": "Please wait",
			"challenge_message": "Verifying browser",
			"rate_limit_title": "Slow down",
			"rate_limit_message": "Please sign in or retry",
			"contact_url": "https://example.com/contact",
			"login_url": "/login",
			"login_label": "Sign in",
			"logo_url": "/_edge/shield/assets/logo.svg",
			"custom_css": ":root { --accent: #2563eb; }"
		},
		"auth": {
			"enabled": true,
			"cookie_name": "__Host-flaron-auth",
			"session_ttl_seconds": 86400,
			"cache_ttl_seconds": 600,
			"negative_cache_ttl_seconds": 30,
			"inject_spa_bridge": true,
			"rules": [{
				"name": "spa-token",
				"local_storage_key": "session",
				"local_storage_json_path": "auth.token",
				"header_bearer": true,
				"verify_method": "POST",
				"verify_path": "/api/me",
				"credential_placement": "json_body",
				"json_body_field": "token",
				"valid_status_codes": [200],
				"valid_json_field": "id",
				"min_token_length": 16
			}]
		},
		"rate_limit": {
			"enabled": true,
			"global_rps": 20,
			"global_burst": 40,
			"per_ip_rps": 2,
			"per_ip_burst": 10,
			"retry_after_seconds": 30,
			"tiers": [{
				"name": "deep-page",
				"path_regex": "^/posts",
				"query_regex": "page=[0-9]{2,}",
				"global_rps": 5,
				"global_burst": 10,
				"per_ip_rps": 0.5,
				"per_ip_burst": 2
			}]
		},
		"pow": {
			"enabled": true,
			"difficulty": 20,
			"max_difficulty": 24,
			"clearance_ttl_hours": 168,
			"challenge_http_code": 418,
			"challenge_before_cache": false,
			"bind_ip_prefix": true
		}
	}`
	w = doRequest(t, mux, "PUT", "/api/v1/domains/example.com/shield", payload, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("PUT shield: status = %d, body = %s", w.Code, w.Body.String())
	}
	if len(proposer.entries) != 1 || proposer.entries[0].Type != pb.EntryType_CONFIG_UPDATE {
		t.Fatalf("expected 1 CONFIG_UPDATE entry, got %d", len(proposer.entries))
	}

	var applied pb.DomainConfig
	if err := proto.Unmarshal(proposer.entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal applied domain: %v", err)
	}
	if applied.Shield == nil || !applied.Shield.Enabled || applied.Shield.Mode != "monitor" {
		t.Fatalf("unexpected applied Shield: %+v", applied.Shield)
	}
	if len(applied.Shield.Auth.Rules) != 1 || applied.Shield.Auth.Rules[0].VerifyPath != "/api/me" {
		t.Fatalf("unexpected auth rules: %+v", applied.Shield.Auth.Rules)
	}
	store.SetDomain(&applied)

	// Updating the domain via PUT /api/v1/domains/{domain} must preserve Shield!
	w = doRequest(t, mux, "PUT", "/api/v1/domains/example.com", `{"origin":"app-origin-2","cache_enabled":true}`, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("PUT domain: status = %d, body = %s", w.Code, w.Body.String())
	}
	var updatedDomain pb.DomainConfig
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &updatedDomain)
	if updatedDomain.Shield == nil || !updatedDomain.Shield.Enabled {
		t.Fatal("PUT /api/v1/domains/{domain} wiped Shield config")
	}
	store.SetDomain(&updatedDomain)

	// DELETE clears Shield config
	w = doRequest(t, mux, "DELETE", "/api/v1/domains/example.com/shield", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE shield: status = %d, body = %s", w.Code, w.Body.String())
	}
	var cleared pb.DomainConfig
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &cleared)
	if cleared.Shield != nil {
		t.Fatalf("expected Shield=nil after DELETE, got %+v", cleared.Shield)
	}
}

func TestShieldConfig_ValidationErrors(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "app-origin"})
	mux := h.Routes()

	cases := []struct {
		name string
		body string
	}{
		{"invalid mode", `{"enabled":true,"mode":"bogus"}`},
		{"bad tier path_regex", `{"enabled":true,"rate_limit":{"enabled":true,"tiers":[{"path_regex":"[unclosed"}]}}`},
		{"bad tier query_regex", `{"enabled":true,"rate_limit":{"enabled":true,"tiers":[{"query_regex":"(?P<bad"}]}}`},
		{"negative rate", `{"enabled":true,"rate_limit":{"enabled":true,"global_rps":-1}}`},
		{"invalid auth verify_method", `{"enabled":true,"auth":{"enabled":true,"rules":[{"verify_method":"DELETE","verify_path":"/me"}]}}`},
		{"auth verify_path missing slash", `{"enabled":true,"auth":{"enabled":true,"rules":[{"verify_path":"api/me"}]}}`},
		{"auth json_body missing field", `{"enabled":true,"auth":{"enabled":true,"rules":[{"verify_path":"/me","credential_placement":"json_body"}]}}`},
		{"auth invalid status code", `{"enabled":true,"auth":{"enabled":true,"rules":[{"verify_path":"/me","valid_status_codes":[999]}]}}`},
		{"pow difficulty out of bounds", `{"enabled":true,"pow":{"enabled":true,"difficulty":4}}`},
		{"pow max < difficulty", `{"enabled":true,"pow":{"enabled":true,"difficulty":22,"max_difficulty":18}}`},
		{"theme javascript url", `{"enabled":true,"theme":{"login_url":"javascript:alert(1)"}}`},
		{"theme style breakout", `{"enabled":true,"theme":{"custom_css":"</style><script>alert(1)</script>"}}`},
		{"allow prefix traversal", `{"enabled":true,"allow_path_prefixes":["/../etc"]}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := doRequest(t, mux, "PUT", "/api/v1/domains/example.com/shield", tc.body, adminAuth())
			if w.Code != http.StatusBadRequest {
				t.Fatalf("case %q: status = %d, want 400 (body=%s)", tc.name, w.Code, w.Body.String())
			}
		})
	}
}

func TestShieldAssets_UploadDeleteAndLimits(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "app-origin"})
	mux := h.Routes()

	// 1. Raw SVG upload
	svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/domains/example.com/shield/assets/logo.svg", strings.NewReader(svg))
	req.Header.Set("Content-Type", "image/svg+xml")
	req = req.WithContext(admin.SetAuthInfo(req.Context(), *adminAuth()))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("raw SVG upload: status = %d, body = %s", w.Code, w.Body.String())
	}

	var applied pb.DomainConfig
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &applied)
	asset := applied.GetShield().GetTheme().GetAssets()["logo.svg"]
	if asset == nil || asset.ContentType != "image/svg+xml" || string(asset.Data) != svg {
		t.Fatalf("unexpected stored asset: %+v", asset)
	}
	store.SetDomain(&applied)

	// 2. JSON base64 CSS upload
	css := ":root { --bg: #111; }"
	jsonBody, _ := json.Marshal(admin.ShieldAssetPayload{
		ContentType: "text/css",
		Data:        base64.StdEncoding.EncodeToString([]byte(css)),
	})
	w = doRequest(t, mux, "PUT", "/api/v1/domains/example.com/shield/assets/theme.css", string(jsonBody), adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("JSON CSS upload: status = %d, body = %s", w.Code, w.Body.String())
	}
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &applied)
	store.SetDomain(&applied)

	// 3. PUT /shield without assets preserves previously uploaded assets
	w = doRequest(t, mux, "PUT", "/api/v1/domains/example.com/shield", `{"enabled":true,"mode":"enforce","theme":{"title":"Updated"}}`, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("PUT shield preserving assets: status = %d, body = %s", w.Code, w.Body.String())
	}
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &applied)
	if len(applied.GetShield().GetTheme().GetAssets()) != 2 {
		t.Fatalf("expected 2 preserved assets, got %d", len(applied.GetShield().GetTheme().GetAssets()))
	}
	store.SetDomain(&applied)

	// 4. Reject disallowed content type (XSS vector: text/html)
	reqHTML := httptest.NewRequest(http.MethodPut, "/api/v1/domains/example.com/shield/assets/evil.html", strings.NewReader("<h1>x</h1>"))
	reqHTML.Header.Set("Content-Type", "text/html")
	reqHTML = reqHTML.WithContext(admin.SetAuthInfo(reqHTML.Context(), *adminAuth()))
	wHTML := httptest.NewRecorder()
	mux.ServeHTTP(wHTML, reqHTML)
	if wHTML.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for text/html asset, got %d", wHTML.Code)
	}

	// 5. Reject unsafe filename
	wBadName := doRequest(t, mux, "PUT", "/api/v1/domains/example.com/shield/assets/..bad", string(jsonBody), adminAuth())
	if wBadName.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsafe asset name, got %d", wBadName.Code)
	}

	// 6. Reject oversized asset (>512 KiB)
	oversized := bytes.Repeat([]byte("A"), admin.MaxShieldAssetBytes+1)
	reqBig := httptest.NewRequest(http.MethodPut, "/api/v1/domains/example.com/shield/assets/huge.png", bytes.NewReader(oversized))
	reqBig.Header.Set("Content-Type", "image/png")
	reqBig = reqBig.WithContext(admin.SetAuthInfo(reqBig.Context(), *adminAuth()))
	wBig := httptest.NewRecorder()
	mux.ServeHTTP(wBig, reqBig)
	if wBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >512KiB asset, got %d: %s", wBig.Code, wBig.Body.String())
	}

	// 7. DELETE asset
	wDel := doRequest(t, mux, "DELETE", "/api/v1/domains/example.com/shield/assets/logo.svg", "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE asset: status = %d, body = %s", wDel.Code, wDel.Body.String())
	}
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &applied)
	if _, exists := applied.GetShield().GetTheme().GetAssets()["logo.svg"]; exists {
		t.Fatal("logo.svg still present after DELETE")
	}
}

func TestCachePolicy_CRUD_AndPurgeAndDrainCallbacks(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "app-origin"})
	proposer := &mockRaftProposer{isLeader: true}

	var drained bool
	var purgedDomain string

	h := admin.NewHandler(
		store,
		proposer,
		admin.WithDrainFunc(func(v bool) { drained = v }),
		admin.WithCachePurgeFunc(func(d string) { purgedDomain = d }),
	)
	mux := h.Routes()

	// PUT cache-policy
	body := `{
		"cache_unauth_html": true,
		"cache_unauth_json": true,
		"default_unauth_ttl_seconds": 45,
		"stale_while_revalidate_seconds": 120,
		"bypass_path_prefixes": ["/admin/", "/private/"],
		"path_rules": [
			{"path_prefix": "/feeds/", "ttl_seconds": 60, "bypass": false},
			{"path_prefix": "/live/", "bypass": true}
		]
	}`
	w := doRequest(t, mux, "PUT", "/api/v1/domains/example.com/cache-policy", body, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("PUT cache-policy: status = %d, body = %s", w.Code, w.Body.String())
	}
	var applied pb.DomainConfig
	_ = proto.Unmarshal(proposer.entries[0].Payload, &applied)
	if applied.CachePolicy == nil || !applied.CachePolicy.CacheUnauthHtml || applied.CachePolicy.DefaultUnauthTtlSeconds != 45 {
		t.Fatalf("unexpected CachePolicy: %+v", applied.CachePolicy)
	}
	store.SetDomain(&applied)

	// GET cache-policy
	w = doRequest(t, mux, "GET", "/api/v1/domains/example.com/cache-policy", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("GET cache-policy: status = %d", w.Code)
	}
	var got admin.CachePolicyDTO
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if !got.CacheUnauthHTML || !got.CacheUnauthJSON || len(got.PathRules) != 2 {
		t.Fatalf("unexpected GET cache-policy response: %+v", got)
	}

	// Bad cache-policy path_prefix rejected
	wBad := doRequest(t, mux, "PUT", "/api/v1/domains/example.com/cache-policy", `{"path_rules":[{"path_prefix":"no-slash"}]}`, adminAuth())
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid cache path_prefix, got %d", wBad.Code)
	}

	// POST cache purge invokes callback
	wPurge := doRequest(t, mux, "POST", "/api/v1/domains/example.com/cache/purge", "", adminAuth())
	if wPurge.Code != http.StatusOK || purgedDomain != "example.com" {
		t.Fatalf("cache purge: status=%d purged=%q", wPurge.Code, purgedDomain)
	}

	// POST node drain toggles callback
	wDrain := doRequest(t, mux, "POST", "/api/v1/node/drain", `{"draining":true}`, adminAuth())
	if wDrain.Code != http.StatusOK || !drained {
		t.Fatalf("node drain on: status=%d drained=%v", wDrain.Code, drained)
	}
	wUndrain := doRequest(t, mux, "POST", "/api/v1/node/drain", `{"draining":false}`, adminAuth())
	if wUndrain.Code != http.StatusOK || drained {
		t.Fatalf("node drain off: status=%d drained=%v", wUndrain.Code, drained)
	}

	// DELETE cache-policy
	wDel := doRequest(t, mux, "DELETE", "/api/v1/domains/example.com/cache-policy", "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE cache-policy: status = %d", wDel.Code)
	}
	_ = proto.Unmarshal(proposer.entries[len(proposer.entries)-1].Payload, &applied)
	if applied.CachePolicy != nil {
		t.Fatalf("expected CachePolicy=nil after DELETE, got %+v", applied.CachePolicy)
	}
}
