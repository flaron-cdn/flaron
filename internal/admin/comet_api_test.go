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
	"google.golang.org/protobuf/proto"
)

type mockCometFanout struct {
	nodes       []admin.CometNodeStats
	peerErrors  []admin.CometPeerError
	lastNode    string
	lastProfile string
	lastPrefix  string
	purgeCount  int64
	purgeEdges  map[string]string
	purgeErr    error
}

func (m *mockCometFanout) QueryCometStats(_ context.Context, node string) ([]admin.CometNodeStats, []admin.CometPeerError) {
	m.lastNode = node
	return m.nodes, m.peerErrors
}

func (m *mockCometFanout) PurgeComet(_ context.Context, profile, pathPrefix string) (int64, map[string]string, error) {
	m.lastProfile = profile
	m.lastPrefix = pathPrefix
	return m.purgeCount, m.purgeEdges, m.purgeErr
}

func TestComet_ProfileCRUD_Validation_And_RBAC(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()

	store.SetOrigin(&pb.OriginServer{Name: "media-origin", Address: "192.0.2.50", Port: 443, Tls: true})

	// Operator cannot create a Comet profile (SSRF boundary)
	wOp := doRequest(t, routes, "POST", "/api/v1/comet/profiles", `{
		"name": "media-main",
		"enabled": true,
		"upstream_urls": ["https://storage.example.com/media"]
	}`, operatorAuth("media.example.com"))
	if wOp.Code != http.StatusForbidden {
		t.Fatalf("operator POST comet profile: want 403, got %d (%s)", wOp.Code, wOp.Body.String())
	}

	// Admin creates profile with origin://, quasar://, https:// upstreams & custom error bodies
	createBody := `{
		"name": "media-main",
		"description": "Primary media cache",
		"enabled": true,
		"upstream_urls": [
			"origin://media-origin/uploads",
			"quasar://bucket-media/archive",
			"https://fallback.example.com/media"
		],
		"path_prefix": "media",
		"strip_query": true,
		"max_object_bytes": 268435456,
		"max_age_seconds": 604800,
		"client_cache_ttl_seconds": 86400,
		"negative_cache_ttl_seconds": -1,
		"peer_shield_enabled": true,
		"shield_node_ids": ["edge-1", "edge-1", "edge-2"],
		"allowed_content_types": ["image/", "VIDEO/", "image/"],
		"custom_error_bodies": {"404": "Not found", "403": "Denied"},
		"upstream_timeout_seconds": 25
	}`
	w := doRequest(t, routes, "POST", "/api/v1/comet/profiles", createBody, adminAuth())
	if w.Code != http.StatusCreated {
		t.Fatalf("POST comet profile: status=%d body=%s", w.Code, w.Body.String())
	}
	var created admin.CometProfileResponse
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if created.Name != "media-main" || created.PathPrefix != "/media" || created.NegativeCacheTTLSeconds != -1 {
		t.Errorf("created mismatch: %+v", created)
	}
	if len(created.ShieldNodeIDs) != 2 || len(created.AllowedContentTypes) != 2 || created.AllowedContentTypes[1] != "video/" {
		t.Errorf("dedup/normalization mismatch: shield=%v ct=%v", created.ShieldNodeIDs, created.AllowedContentTypes)
	}
	if created.CustomErrorBodies["404"] != "Not found" || created.CustomErrorBodies["403"] != "Denied" {
		t.Errorf("custom_error_bodies mismatch: %+v", created.CustomErrorBodies)
	}

	// Verify Raft ADD payload and store it
	entries := proposer.appliedEntries()
	if len(entries) != 1 || entries[0].Type != pb.EntryType_COMET_PROFILE_ADD {
		t.Fatalf("expected COMET_PROFILE_ADD, got %+v", entries)
	}
	var pbProf pb.CometProfile
	if err := proto.Unmarshal(entries[0].Payload, &pbProf); err != nil {
		t.Fatalf("unmarshal proto: %v", err)
	}
	store.SetCometProfile(&pbProf)

	// Duplicate POST returns 409
	wDup := doRequest(t, routes, "POST", "/api/v1/comet/profiles", createBody, adminAuth())
	if wDup.Code != http.StatusConflict {
		t.Errorf("duplicate profile: want 409, got %d", wDup.Code)
	}

	// Bind a domain to the profile so GET reflects domains and DELETE returns 409
	store.SetDomain(&pb.DomainConfig{
		Domain:            "media.example.com",
		CometProfile:      "media-main",
		CometPathPrefixes: []string{"/uploads"},
	})

	// Operator CAN read profiles (for domain CachingTab selector)
	wListOp := doRequest(t, routes, "GET", "/api/v1/comet/profiles", "", operatorAuth("media.example.com"))
	if wListOp.Code != http.StatusOK {
		t.Fatalf("operator GET profiles: want 200, got %d", wListOp.Code)
	}
	var listed []admin.CometProfileResponse
	_ = json.Unmarshal(wListOp.Body.Bytes(), &listed)
	if len(listed) != 1 || len(listed[0].Domains) != 1 || listed[0].Domains[0] != "media.example.com" {
		t.Errorf("listed profiles mismatch: %+v", listed)
	}

	// DELETE fails with 409 Conflict + domains list while bound
	wDelBusy := doRequest(t, routes, "DELETE", "/api/v1/comet/profiles/media-main", "", adminAuth())
	if wDelBusy.Code != http.StatusConflict {
		t.Fatalf("DELETE bound profile: want 409, got %d (%s)", wDelBusy.Code, wDelBusy.Body.String())
	}
	var conflictBody struct {
		Error   string   `json:"error"`
		Domains []string `json:"domains"`
	}
	_ = json.Unmarshal(wDelBusy.Body.Bytes(), &conflictBody)
	if len(conflictBody.Domains) != 1 || conflictBody.Domains[0] != "media.example.com" {
		t.Errorf("409 conflict domains mismatch: %+v", conflictBody)
	}

	// PUT updates profile and proposes COMET_PROFILE_UPDATE
	wUpd := doRequest(t, routes, "PUT", "/api/v1/comet/profiles/media-main", `{
		"enabled": false,
		"upstream_urls": ["https://new.example.com/media"],
		"negative_cache_ttl_seconds": 60
	}`, adminAuth())
	if wUpd.Code != http.StatusOK {
		t.Fatalf("PUT profile: status=%d body=%s", wUpd.Code, wUpd.Body.String())
	}
	entries = proposer.appliedEntries()
	if len(entries) != 2 || entries[1].Type != pb.EntryType_COMET_PROFILE_UPDATE {
		t.Fatalf("expected COMET_PROFILE_UPDATE, got %+v", entries)
	}

	// Unbind domain then DELETE succeeds with COMET_PROFILE_DELETE
	store.DeleteDomain("media.example.com")
	wDelOK := doRequest(t, routes, "DELETE", "/api/v1/comet/profiles/media-main", "", adminAuth())
	if wDelOK.Code != http.StatusOK {
		t.Fatalf("DELETE unbound profile: status=%d body=%s", wDelOK.Code, wDelOK.Body.String())
	}
	entries = proposer.appliedEntries()
	if len(entries) != 3 || entries[2].Type != pb.EntryType_COMET_PROFILE_DELETE {
		t.Fatalf("expected COMET_PROFILE_DELETE, got %+v", entries)
	}

	// Validation rejection cases
	badCases := []struct {
		name string
		body string
	}{
		{"bad name", `{"name":"../evil","upstream_urls":["https://a.example.com"]}`},
		{"no upstreams", `{"name":"p1","upstream_urls":[]}`},
		{"bad scheme", `{"name":"p2","upstream_urls":["file:///etc/passwd"]}`},
		{"unknown origin", `{"name":"p3","upstream_urls":["origin://does-not-exist/a"]}`},
		{"empty quasar bucket", `{"name":"p4","upstream_urls":["quasar:///prefix"]}`},
		{"dotdot prefix", `{"name":"p5","upstream_urls":["https://a.example.com"],"path_prefix":"/a/../b"}`},
		{"neg ttl < -1", `{"name":"p6","upstream_urls":["https://a.example.com"],"negative_cache_ttl_seconds":-2}`},
		{"bad error code", `{"name":"p7","upstream_urls":["https://a.example.com"],"custom_error_bodies":{"200":"nope"}}`},
	}
	for _, tc := range badCases {
		wBad := doRequest(t, routes, "POST", "/api/v1/comet/profiles", tc.body, adminAuth())
		if wBad.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d (%s)", tc.name, wBad.Code, wBad.Body.String())
		}
	}
}

func TestComet_StatsAndPurgeFanout(t *testing.T) {
	store := config.NewStore()
	store.SetCometProfile(&pb.CometProfile{Name: "media-main", Enabled: true, UpstreamUrls: []string{"https://a.example.com"}})
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	fanout := &mockCometFanout{
		nodes: []admin.CometNodeStats{
			{
				NodeID: "edge-2", Enabled: true,
				Hits: 80, PeerHits: 10, NegHits: 10, Misses: 25,
				BytesServed: 1000, BytesSaved: 800, CachedFiles: 12, CachedBytes: 50000, MaxBytes: 100000, Evictions: 2,
			},
			{
				NodeID: "edge-1", Enabled: true,
				Hits: 120, PeerHits: 0, NegHits: 0, Misses: 5,
				BytesServed: 2000, BytesSaved: 1900, CachedFiles: 20, CachedBytes: 60000, MaxBytes: 100000, Evictions: 1,
			},
		},
		peerErrors: []admin.CometPeerError{{NodeID: "edge-3", Error: "timeout"}},
		purgeCount: 17,
		purgeEdges: map[string]string{"edge-1": "ok (10)", "edge-2": "ok (7)"},
	}

	h := admin.NewHandler(store, proposer, admin.WithCometFanout(fanout))
	routes := h.Routes()

	// GET /api/v1/comet/stats?node=all aggregates & sorts nodes
	wStats := doRequest(t, routes, "GET", "/api/v1/comet/stats?node=all", "", adminAuth())
	if wStats.Code != http.StatusOK {
		t.Fatalf("GET stats: status=%d body=%s", wStats.Code, wStats.Body.String())
	}
	var statsResp admin.CometStatsResponse
	if err := json.Unmarshal(wStats.Body.Bytes(), &statsResp); err != nil {
		t.Fatalf("unmarshal stats: %v", err)
	}
	if fanout.lastNode != "all" || statsResp.Node != "all" {
		t.Errorf("node param mismatch: got %q / %q", fanout.lastNode, statsResp.Node)
	}
	if statsResp.Totals.Hits != 200 || statsResp.Totals.PeerHits != 10 || statsResp.Totals.NegHits != 10 ||
		statsResp.Totals.Misses != 30 || statsResp.Totals.BytesSaved != 2700 || statsResp.Totals.CachedFiles != 32 {
		t.Errorf("aggregated totals mismatch: %+v", statsResp.Totals)
	}
	// (200+10+10)/(200+10+10+30) = 220/250 = 88.0%
	if statsResp.Totals.HitRate != 88.0 {
		t.Errorf("hit_rate = %v, want 88.0", statsResp.Totals.HitRate)
	}
	if len(statsResp.Nodes) != 2 || statsResp.Nodes[0].NodeID != "edge-1" {
		t.Errorf("nodes not sorted: %+v", statsResp.Nodes)
	}
	if len(statsResp.PeerErrors) != 1 || statsResp.PeerErrors[0].NodeID != "edge-3" {
		t.Errorf("peer_errors mismatch: %+v", statsResp.PeerErrors)
	}

	// POST /api/v1/comet/purge normalizes prefix and fans out
	wPurge := doRequest(t, routes, "POST", "/api/v1/comet/purge", `{"profile":"media-main","path_prefix":"uploads/img"}`, adminAuth())
	if wPurge.Code != http.StatusOK {
		t.Fatalf("POST purge: status=%d body=%s", wPurge.Code, wPurge.Body.String())
	}
	var purgeResp admin.CometPurgeResponse
	_ = json.Unmarshal(wPurge.Body.Bytes(), &purgeResp)
	if purgeResp.PurgedEntries != 17 || fanout.lastProfile != "media-main" || fanout.lastPrefix != "/uploads/img" {
		t.Errorf("purge mismatch: resp=%+v last=(%q,%q)", purgeResp, fanout.lastProfile, fanout.lastPrefix)
	}

	// Unknown profile returns 404
	if wMissing := doRequest(t, routes, "POST", "/api/v1/comet/purge", `{"profile":"nope"}`, adminAuth()); wMissing.Code != http.StatusNotFound {
		t.Errorf("purge missing profile: want 404, got %d", wMissing.Code)
	}
	// Operator denied
	if wOp := doRequest(t, routes, "POST", "/api/v1/comet/purge", `{"profile":"media-main"}`, operatorAuth("*")); wOp.Code != http.StatusForbidden {
		t.Errorf("operator purge: want 403, got %d", wOp.Code)
	}
}

func TestComet_Domain_Edge_Settings_Bindings(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	routes := h.Routes()

	store.SetCometProfile(&pb.CometProfile{Name: "media-main", Enabled: true, UpstreamUrls: []string{"https://a.example.com"}})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-1", Location: "Node 1", PublicIp: "198.51.100.1"})

	// Domain create with comet_profile & normalized comet_path_prefixes
	wDom := doRequest(t, routes, "POST", "/api/v1/domains", `{
		"domain": "cdn.example.com",
		"comet_profile": "MEDIA-MAIN",
		"comet_path_prefixes": ["uploads", "/media", "/uploads"]
	}`, adminAuth())
	if wDom.Code != http.StatusCreated {
		t.Fatalf("POST domain with comet: status=%d body=%s", wDom.Code, wDom.Body.String())
	}
	var domResp admin.DomainResponse
	_ = json.Unmarshal(wDom.Body.Bytes(), &domResp)
	if domResp.CometProfile != "media-main" || len(domResp.CometPathPrefixes) != 2 ||
		domResp.CometPathPrefixes[0] != "/uploads" || domResp.CometPathPrefixes[1] != "/media" {
		t.Errorf("domain comet fields mismatch: %+v", domResp)
	}

	// Unknown comet_profile rejected with 400
	if wBad := doRequest(t, routes, "POST", "/api/v1/domains", `{"domain":"bad.example.com","comet_profile":"unknown"}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("unknown comet_profile: want 400, got %d", wBad.Code)
	}

	// EdgeNode Comet fields
	wEdge := doRequest(t, routes, "PUT", "/api/v1/edges/edge-1", `{
		"comet_cache_max_bytes": 10737418240,
		"comet_cache_max_files": 50000,
		"comet_enabled": "enabled",
		"comet_shield_eligible": "disabled"
	}`, adminAuth())
	if wEdge.Code != http.StatusOK {
		t.Fatalf("PUT edge comet: status=%d body=%s", wEdge.Code, wEdge.Body.String())
	}
	var edgeResp admin.EdgeResponse
	_ = json.Unmarshal(wEdge.Body.Bytes(), &edgeResp)
	if edgeResp.CometCacheMaxBytes != 10737418240 || edgeResp.CometCacheMaxFiles != 50000 ||
		edgeResp.CometEnabled != "enabled" || edgeResp.CometShieldEligible != "disabled" {
		t.Errorf("edge comet fields mismatch: %+v", edgeResp)
	}
	if wBad := doRequest(t, routes, "PUT", "/api/v1/edges/edge-1", `{"comet_cache_max_bytes":-1}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("negative comet_cache_max_bytes: want 400, got %d", wBad.Code)
	}
	if wBad := doRequest(t, routes, "PUT", "/api/v1/edges/edge-1", `{"comet_shield_eligible":"maybe"}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("invalid comet_shield_eligible: want 400, got %d", wBad.Code)
	}

	// GlobalSettings default_comet_cache_max_bytes
	wSet := doRequest(t, routes, "PUT", "/api/v1/settings", `{
		"admin_email": "ops@example.com",
		"default_comet_cache_max_bytes": 5368709120
	}`, adminAuth())
	if wSet.Code != http.StatusOK {
		t.Fatalf("PUT settings comet: status=%d body=%s", wSet.Code, wSet.Body.String())
	}
	var setResp admin.SettingsResponse
	_ = json.Unmarshal(wSet.Body.Bytes(), &setResp)
	if setResp.DefaultCometCacheMaxBytes != 5368709120 {
		t.Errorf("default_comet_cache_max_bytes = %d, want 5368709120", setResp.DefaultCometCacheMaxBytes)
	}
	if wBad := doRequest(t, routes, "PUT", "/api/v1/settings", `{"default_comet_cache_max_bytes":-5}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("negative default_comet_cache_max_bytes: want 400, got %d", wBad.Code)
	}
}

func TestComet_UpstreamSecret_And_CORSAllowOrigins(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()

	// Create profile with write-only secret and CORS allowlist
	const secretVal = "s3cr3t-origin-token-123"
	wCreate := doRequest(t, routes, "POST", "/api/v1/comet/profiles", `{
		"name": "private-media",
		"enabled": true,
		"upstream_urls": ["https://origin.example.com/media"],
		"upstream_origin_secret": "`+secretVal+`",
		"cors_allow_origins": ["https://App.Example.com", "https://*.example.org:8443", "*", "https://app.example.com"]
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST profile: status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}
	if strings.Contains(wCreate.Body.String(), secretVal) {
		t.Fatalf("POST response leaked upstream_origin_secret: %s", wCreate.Body.String())
	}
	var created admin.CometProfileResponse
	if err := json.Unmarshal(wCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !created.HasUpstreamSecret {
		t.Error("expected has_upstream_secret=true")
	}
	if len(created.CORSAllowOrigins) != 3 ||
		created.CORSAllowOrigins[0] != "https://app.example.com" ||
		created.CORSAllowOrigins[1] != "https://*.example.org:8443" ||
		created.CORSAllowOrigins[2] != "*" {
		t.Errorf("cors_allow_origins normalization mismatch: %+v", created.CORSAllowOrigins)
	}

	// Verify Raft stored the raw secret, then store it for GET & PUT tests
	entries := proposer.appliedEntries()
	var pbProf pb.CometProfile
	if err := proto.Unmarshal(entries[0].Payload, &pbProf); err != nil {
		t.Fatalf("unmarshal proto: %v", err)
	}
	if pbProf.UpstreamOriginSecret != secretVal {
		t.Fatalf("raft payload missing upstream_origin_secret: got %q", pbProf.UpstreamOriginSecret)
	}
	store.SetCometProfile(&pbProf)

	// GET must NEVER leak raw secret, only has_upstream_secret=true
	wGet := doRequest(t, routes, "GET", "/api/v1/comet/profiles/private-media", "", adminAuth())
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET profile: status=%d", wGet.Code)
	}
	if strings.Contains(wGet.Body.String(), secretVal) {
		t.Fatalf("GET response leaked upstream_origin_secret: %s", wGet.Body.String())
	}
	if !strings.Contains(wGet.Body.String(), `"has_upstream_secret":true`) {
		t.Errorf("GET response missing has_upstream_secret:true: %s", wGet.Body.String())
	}

	// PUT omitting upstream_origin_secret preserves existing secret
	wKeep := doRequest(t, routes, "PUT", "/api/v1/comet/profiles/private-media", `{
		"enabled": true,
		"upstream_urls": ["https://origin.example.com/media"],
		"cors_allow_origins": ["https://app.example.com"]
	}`, adminAuth())
	if wKeep.Code != http.StatusOK {
		t.Fatalf("PUT preserve secret: status=%d body=%s", wKeep.Code, wKeep.Body.String())
	}
	if strings.Contains(wKeep.Body.String(), secretVal) {
		t.Fatalf("PUT preserve leaked raw secret")
	}
	var pbKept pb.CometProfile
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &pbKept)
	if pbKept.UpstreamOriginSecret != secretVal {
		t.Fatalf("PUT omitted secret did not preserve existing secret: got %q", pbKept.UpstreamOriginSecret)
	}
	store.SetCometProfile(&pbKept)

	// PUT with both secret and clear_upstream_secret rejected with 400
	wAmb := doRequest(t, routes, "PUT", "/api/v1/comet/profiles/private-media", `{
		"enabled": true,
		"upstream_urls": ["https://origin.example.com/media"],
		"upstream_origin_secret": "new-val",
		"clear_upstream_secret": true
	}`, adminAuth())
	if wAmb.Code != http.StatusBadRequest {
		t.Errorf("ambiguous clear + secret: want 400, got %d", wAmb.Code)
	}

	// PUT with clear_upstream_secret: true clears secret
	wClear := doRequest(t, routes, "PUT", "/api/v1/comet/profiles/private-media", `{
		"enabled": true,
		"upstream_urls": ["https://origin.example.com/media"],
		"clear_upstream_secret": true
	}`, adminAuth())
	if wClear.Code != http.StatusOK {
		t.Fatalf("PUT clear secret: status=%d body=%s", wClear.Code, wClear.Body.String())
	}
	var cleared admin.CometProfileResponse
	_ = json.Unmarshal(wClear.Body.Bytes(), &cleared)
	if cleared.HasUpstreamSecret {
		t.Error("expected has_upstream_secret=false after clear")
	}
	var pbCleared pb.CometProfile
	_ = proto.Unmarshal(proposer.appliedEntries()[2].Payload, &pbCleared)
	if pbCleared.UpstreamOriginSecret != "" {
		t.Fatalf("expected cleared secret in Raft, got %q", pbCleared.UpstreamOriginSecret)
	}

	// Validation rejections for bad CORS origins & bad secret
	badCases := []struct {
		name string
		body string
	}{
		{"bad scheme", `{"name":"c1","upstream_urls":["https://a.example.com"],"cors_allow_origins":["ftp://a.example.com"]}`},
		{"with path", `{"name":"c2","upstream_urls":["https://a.example.com"],"cors_allow_origins":["https://a.example.com/path"]}`},
		{"bad wildcard tld", `{"name":"c3","upstream_urls":["https://a.example.com"],"cors_allow_origins":["https://*.com"]}`},
		{"mid wildcard", `{"name":"c4","upstream_urls":["https://a.example.com"],"cors_allow_origins":["https://a.*.example.com"]}`},
		{"secret control char", `{"name":"c5","upstream_urls":["https://a.example.com"],"upstream_origin_secret":"abc\ndef"}`},
	}
	for _, tc := range badCases {
		wBad := doRequest(t, routes, "POST", "/api/v1/comet/profiles", tc.body, adminAuth())
		if wBad.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d (%s)", tc.name, wBad.Code, wBad.Body.String())
		}
	}
}
