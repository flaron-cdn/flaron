package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

type mockAnalyticsFanout struct {
	buckets    []analytics.Bucket
	summary    analytics.SecuritySummary
	events     []analytics.SecurityEvent
	peerErrors []analytics.PeerError
	lastNode   string
	lastDomain string
	lastFilter analytics.SecurityEventFilter
}

func (m *mockAnalyticsFanout) QueryAnalytics(_ context.Context, node, domain string, _, _ time.Time, _ analytics.Tier) ([]analytics.Bucket, []analytics.PeerError) {
	m.lastNode = node
	m.lastDomain = domain
	return m.buckets, m.peerErrors
}

func (m *mockAnalyticsFanout) QuerySecurityEvents(_ context.Context, node string, filter analytics.SecurityEventFilter) ([]analytics.SecurityEvent, []analytics.PeerError) {
	m.lastNode = node
	m.lastFilter = filter
	return m.events, m.peerErrors
}

func (m *mockAnalyticsFanout) QuerySecuritySummary(_ context.Context, node, domain string, _, _ time.Time, _ analytics.Tier) (analytics.SecuritySummary, []analytics.PeerError) {
	m.lastNode = node
	m.lastDomain = domain
	s := m.summary
	s.Node = node
	s.Domain = domain
	return s, m.peerErrors
}

// --- Dynamic Mitigations CRUD ---

func TestSecurityMitigations_CRUDAndValidation(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	auditLog := admin.NewAuditLog(100)
	h := admin.NewHandler(store, proposer, admin.WithAuditStore(auditLog))
	routes := h.Routes()

	// Create ASN mitigation with TTL (normalizes "15169" -> "AS15169", "*" -> "")
	w := doRequest(t, routes, "POST", "/api/v1/security/mitigations",
		`{"domain":"*","match_type":"asn","match_value":"15169","action":"bump_pow","ttl_seconds":3600,"reason":"scraper wave"}`,
		adminAuth())
	if w.Code != http.StatusCreated {
		t.Fatalf("POST mitigation: status=%d body=%s", w.Code, w.Body.String())
	}
	var created admin.MitigationRuleResponse
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.ID == "" || created.MatchValue != "AS15169" || created.PoWBonus != 4 || created.Domain != "" || created.ExpiresAt == "" {
		t.Errorf("unexpected created mitigation: %+v", created)
	}
	if created.CreatedBy != "admin" {
		t.Errorf("created_by = %q, want admin", created.CreatedBy)
	}

	// Verify MITIGATION_SET Raft entry and audit record
	entries := proposer.appliedEntries()
	if len(entries) != 1 || entries[0].Type != pb.EntryType_MITIGATION_SET {
		t.Fatalf("expected 1 MITIGATION_SET entry, got %d", len(entries))
	}

	// Seed active + expired + domain-scoped rules in store to test GET filtering
	now := time.Now().Unix()
	store.SetMitigation(&pb.MitigationRule{
		Id:         created.ID,
		Domain:     "",
		MatchType:  "asn",
		MatchValue: "AS15169",
		Action:     "bump_pow",
		PowBonus:   4,
		ExpiresAt:  now + 3600,
		CreatedAt:  now,
		CreatedBy:  "admin",
	})
	store.SetMitigation(&pb.MitigationRule{
		Id:         "mit_expired",
		Domain:     "example.com",
		MatchType:  "ip",
		MatchValue: "198.51.100.5",
		Action:     "drop",
		ExpiresAt:  now - 60,
		CreatedAt:  now - 120,
	})
	store.SetMitigation(&pb.MitigationRule{
		Id:         "mit_subnet",
		Domain:     "example.com",
		MatchType:  "subnet",
		MatchValue: "198.51.100.0/24",
		Action:     "ratelimit",
		CreatedAt:  now - 10,
	})

	// Default list excludes expired
	wList := doRequest(t, routes, "GET", "/api/v1/security/mitigations", "", adminAuth())
	if wList.Code != http.StatusOK {
		t.Fatalf("GET mitigations: status=%d", wList.Code)
	}
	var list []admin.MitigationRuleResponse
	_ = json.Unmarshal(wList.Body.Bytes(), &list)
	if len(list) != 2 {
		t.Fatalf("expected 2 active mitigations, got %d: %+v", len(list), list)
	}

	// ?include_expired=true returns all 3
	wAll := doRequest(t, routes, "GET", "/api/v1/security/mitigations?include_expired=true", "", adminAuth())
	var all []admin.MitigationRuleResponse
	_ = json.Unmarshal(wAll.Body.Bytes(), &all)
	if len(all) != 3 {
		t.Fatalf("expected 3 mitigations with include_expired=true, got %d", len(all))
	}

	// Validation errors
	badPayloads := []string{
		`{"match_type":"bogus","match_value":"x","action":"drop"}`,
		`{"match_type":"asn","match_value":"notanasn","action":"drop"}`,
		`{"match_type":"ip","match_value":"not-an-ip","action":"drop"}`,
		`{"match_type":"subnet","match_value":"198.51.100.1","action":"drop"}`,
		`{"match_type":"country","match_value":"USA","action":"drop"}`,
		`{"match_type":"ua_class","match_value":"alien","action":"drop"}`,
		`{"match_type":"ja4","match_value":"t13d1516h2_abc_def","action":"explode"}`,
		`{"match_type":"ja4","match_value":"t13d1516h2_abc_def","action":"drop","pow_bonus":99}`,
		`{"match_type":"ja4","match_value":"t13d1516h2_abc_def","action":"drop","expires_at":"2020-01-01T00:00:00Z"}`,
	}
	for _, body := range badPayloads {
		wBad := doRequest(t, routes, "POST", "/api/v1/security/mitigations", body, adminAuth())
		if wBad.Code != http.StatusBadRequest {
			t.Errorf("payload %s: expected 400, got %d (%s)", body, wBad.Code, wBad.Body.String())
		}
	}

	// Operator forbidden
	if wOp := doRequest(t, routes, "GET", "/api/v1/security/mitigations", "", operatorAuth("example.com")); wOp.Code != http.StatusForbidden {
		t.Errorf("operator GET mitigations: expected 403, got %d", wOp.Code)
	}

	// Delete mitigation
	wDel := doRequest(t, routes, "DELETE", "/api/v1/security/mitigations/"+created.ID, "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE mitigation: status=%d body=%s", wDel.Code, wDel.Body.String())
	}
	entries = proposer.appliedEntries()
	if entries[len(entries)-1].Type != pb.EntryType_MITIGATION_DELETE {
		t.Fatalf("expected MITIGATION_DELETE, got %v", entries[len(entries)-1].Type)
	}

	// Delete missing returns 404
	if w404 := doRequest(t, routes, "DELETE", "/api/v1/security/mitigations/missing", "", adminAuth()); w404.Code != http.StatusNotFound {
		t.Errorf("DELETE missing: expected 404, got %d", w404.Code)
	}
}

// --- Fleet-Wide Analytics, Security Summary & Security Events ---

func TestSecurityAnalyticsAndEvents_FanoutAndScoping(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	now := time.Now().UTC()

	fanout := &mockAnalyticsFanout{
		buckets: []analytics.Bucket{
			{
				Timestamp:        now.Truncate(time.Minute),
				Requests:         [4]int64{40, 2, 0, 0},
				WAFBlocks:        3,
				ShieldDrops:      5,
				ShieldRateLimits: 2,
				ShieldChallenges: 4,
				Domains:          map[string]int64{"example.com": 30, "other.org": 12},
				Protocols:        map[string]int64{"h2": 40, "http11": 2},
			},
		},
		summary: analytics.SecuritySummary{
			From:             now.Add(-time.Hour),
			To:               now,
			TotalRequests:    42,
			WAFBlocks:        3,
			ShieldDrops:      5,
			ShieldRateLimits: 2,
			PoWSolveMsP50:    180,
			TopASNs:          []analytics.ASNStat{{ASN: "AS15169", Requests: 20, Blocked: 3}},
		},
		events: []analytics.SecurityEvent{
			{Timestamp: now, NodeID: "syd", Domain: "example.com", Action: "shield_drop", ASN: "AS15169", HeadlessScore: 80},
			{Timestamp: now, NodeID: "yyz", Domain: "other.org", Action: "waf_block", ASN: "AS13335", HeadlessScore: 0},
		},
		peerErrors: []analytics.PeerError{{NodeID: "fra", Error: "timeout"}},
	}

	h := admin.NewHandler(store, proposer, admin.WithAnalyticsFanout(fanout))
	routes := h.Routes()

	fromQ := now.Add(-time.Hour).Format(time.RFC3339)
	toQ := now.Format(time.RFC3339)

	// GET /api/v1/analytics with node=syd&domain=example.com
	wA := doRequest(t, routes, "GET", "/api/v1/analytics?from="+fromQ+"&to="+toQ+"&node=syd&domain=example.com", "", adminAuth())
	if wA.Code != http.StatusOK {
		t.Fatalf("GET analytics: status=%d body=%s", wA.Code, wA.Body.String())
	}
	if fanout.lastNode != "syd" || fanout.lastDomain != "example.com" {
		t.Errorf("fanout args = (%q, %q), want (syd, example.com)", fanout.lastNode, fanout.lastDomain)
	}
	if hdr := wA.Header().Get("X-Flaron-Peer-Errors"); hdr != "fra" {
		t.Errorf("X-Flaron-Peer-Errors = %q, want fra", hdr)
	}

	// GET /api/v1/security/summary (default 24h range when from/to omitted)
	wSum := doRequest(t, routes, "GET", "/api/v1/security/summary?node=all", "", adminAuth())
	if wSum.Code != http.StatusOK {
		t.Fatalf("GET security summary: status=%d body=%s", wSum.Code, wSum.Body.String())
	}
	var sumResp admin.SecuritySummaryResponse
	if err := json.Unmarshal(wSum.Body.Bytes(), &sumResp); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if sumResp.ShieldDrops != 5 || len(sumResp.TopASNs) != 1 || len(sumResp.PeerErrors) != 1 {
		t.Errorf("unexpected summary response: %+v", sumResp)
	}

	// Operator without explicit domain on security summary -> 403
	if wOpNoDom := doRequest(t, routes, "GET", "/api/v1/security/summary", "", operatorAuth("example.com")); wOpNoDom.Code != http.StatusForbidden {
		t.Errorf("operator summary without domain: expected 403, got %d", wOpNoDom.Code)
	}
	// Operator with permitted domain -> 200
	if wOpDom := doRequest(t, routes, "GET", "/api/v1/security/summary?domain=example.com", "", operatorAuth("example.com")); wOpDom.Code != http.StatusOK {
		t.Errorf("operator summary with permitted domain: expected 200, got %d", wOpDom.Code)
	}

	// GET /api/v1/security/events with filters
	wEv := doRequest(t, routes, "GET",
		"/api/v1/security/events?node=all&action=shield_drop&asn=AS15169&min_headless=60&q=drop&limit=50",
		"", adminAuth())
	if wEv.Code != http.StatusOK {
		t.Fatalf("GET security events: status=%d body=%s", wEv.Code, wEv.Body.String())
	}
	if fanout.lastFilter.Action != "shield_drop" || fanout.lastFilter.ASN != "AS15169" || fanout.lastFilter.MinHeadlessScore != 60 || fanout.lastFilter.Limit != 50 {
		t.Errorf("unexpected filter forwarded: %+v", fanout.lastFilter)
	}

	// GET /api/v1/analytics with Unix epoch seconds (as used by Svelte UI)
	fromUnix := strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)
	toUnix := strconv.FormatInt(now.Unix(), 10)
	if wUnix := doRequest(t, routes, "GET", "/api/v1/analytics?from="+fromUnix+"&to="+toUnix+"&tier=0&node=all", "", adminAuth()); wUnix.Code != http.StatusOK {
		t.Fatalf("GET analytics unix timestamps: status=%d body=%s", wUnix.Code, wUnix.Body.String())
	}
	if wSumUnix := doRequest(t, routes, "GET", "/api/v1/security/summary?from="+fromUnix+"&to="+toUnix+"&node=all", "", adminAuth()); wSumUnix.Code != http.StatusOK {
		t.Fatalf("GET security summary unix timestamps: status=%d body=%s", wSumUnix.Code, wSumUnix.Body.String())
	}
	if wEvUnix := doRequest(t, routes, "GET", "/api/v1/security/events?from="+fromUnix+"&to="+toUnix+"&node=all", "", adminAuth()); wEvUnix.Code != http.StatusOK {
		t.Fatalf("GET security events unix timestamps: status=%d body=%s", wEvUnix.Code, wEvUnix.Body.String())
	}

	// Operator on security events only sees permitted domains
	wOpEv := doRequest(t, routes, "GET", "/api/v1/security/events", "", operatorAuth("example.com"))
	if wOpEv.Code != http.StatusOK {
		t.Fatalf("operator GET events: status=%d", wOpEv.Code)
	}
	var evResp admin.SecurityEventsResponse
	_ = json.Unmarshal(wOpEv.Body.Bytes(), &evResp)
	if len(evResp.Events) != 1 || evResp.Events[0].Domain != "example.com" {
		t.Errorf("expected operator to see only example.com event, got %+v", evResp.Events)
	}
}

// --- Shield Extended Fields & Under-Attack Toggle ---

func TestShield_ExtendedFieldsAndUnderAttackToggle(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})
	routes := h.Routes()

	// PUT full extended Shield config
	body := `{
		"enabled": true,
		"mode": "enforce",
		"under_attack": true,
		"under_attack_pow_bonus": 6,
		"under_attack_rps_factor": 0.25,
		"pow": {
			"enabled": true,
			"difficulty": 18,
			"cookie_binding": "subnet",
			"headless_threshold": 65,
			"headless_action": "bump_pow",
			"headless_pow_bonus": 4
		},
		"rate_limit": {
			"enabled": true,
			"global_rps": 100,
			"per_ip_rps": 10,
			"scope": "cluster",
			"key_by": "asn",
			"strict_factor": 0.3,
			"tiers": [
				{"name": "search", "path_regex": "^/search", "per_ip_rps": 2, "scope": "cluster", "key_by": "ja4"}
			]
		}
	}`
	wPut := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/shield", body, adminAuth())
	if wPut.Code != http.StatusOK {
		t.Fatalf("PUT shield: status=%d body=%s", wPut.Code, wPut.Body.String())
	}
	var resp admin.ShieldConfigResponse
	if err := json.Unmarshal(wPut.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal shield resp: %v", err)
	}
	if !resp.UnderAttack || resp.UnderAttackPoWBonus != 6 || resp.UnderAttackRPSFactor != 0.25 {
		t.Errorf("under_attack fields mismatch: %+v", resp)
	}
	if resp.PoW == nil || resp.PoW.CookieBinding != "subnet" || resp.PoW.HeadlessThreshold != 65 || resp.PoW.HeadlessAction != "bump_pow" || resp.PoW.HeadlessPoWBonus != 4 {
		t.Errorf("pow fields mismatch: %+v", resp.PoW)
	}
	if resp.RateLimit == nil || resp.RateLimit.Scope != "cluster" || resp.RateLimit.KeyBy != "asn" || resp.RateLimit.StrictFactor != 0.3 || len(resp.RateLimit.Tiers) != 1 || resp.RateLimit.Tiers[0].KeyBy != "ja4" {
		t.Errorf("rate_limit fields mismatch: %+v", resp.RateLimit)
	}

	// Validation rejection on invalid cookie_binding / headless_action / scope / key_by
	for _, invalid := range []string{
		`{"enabled":true,"pow":{"enabled":true,"cookie_binding":"mac"}}`,
		`{"enabled":true,"pow":{"enabled":true,"headless_action":"ban_forever"}}`,
		`{"enabled":true,"rate_limit":{"enabled":true,"scope":"galaxy"}}`,
		`{"enabled":true,"rate_limit":{"enabled":true,"key_by":"fingerprint"}}`,
	} {
		wBad := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/shield", invalid, adminAuth())
		if wBad.Code != http.StatusBadRequest {
			t.Errorf("invalid shield payload %s: expected 400, got %d", invalid, wBad.Code)
		}
	}

	// POST /api/v1/domains/example.com/shield/under-attack toggles under_attack cleanly
	wToggle := doRequest(t, routes, "POST", "/api/v1/domains/example.com/shield/under-attack",
		`{"under_attack":true,"under_attack_pow_bonus":5,"under_attack_rps_factor":0.2}`, adminAuth())
	if wToggle.Code != http.StatusOK {
		t.Fatalf("POST under-attack: status=%d body=%s", wToggle.Code, wToggle.Body.String())
	}
	var toggleResp admin.ShieldConfigResponse
	_ = json.Unmarshal(wToggle.Body.Bytes(), &toggleResp)
	if !toggleResp.UnderAttack || !toggleResp.Enabled || toggleResp.UnderAttackPoWBonus != 5 || toggleResp.UnderAttackRPSFactor != 0.2 {
		t.Errorf("unexpected toggle response: %+v", toggleResp)
	}
	if len(proposer.appliedEntries()) < 2 {
		t.Errorf("expected CONFIG_UPDATE proposals, got %d", len(proposer.appliedEntries()))
	}
	if !strings.Contains(wToggle.Body.String(), `"under_attack":true`) {
		t.Errorf("expected under_attack:true in JSON")
	}
}
