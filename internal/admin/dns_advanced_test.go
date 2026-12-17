package admin_test

import (
	"context"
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

type mockDNSSecondarySyncer struct {
	serial uint32
	count  int
	err    error
	called string
}

func (m *mockDNSSecondarySyncer) SyncZone(_ context.Context, zone string) (uint32, int, error) {
	m.called = zone
	return m.serial, m.count, m.err
}

type mockDNSPoolHealthProvider struct {
	byPool map[string]admin.DNSPoolHealthDTO
}

func (m *mockDNSPoolHealthProvider) PoolHealth(name string) admin.DNSPoolHealthDTO {
	return m.byPool[name]
}

type mockDNSRRLFanout struct {
	nodes      []admin.DNSRRLNodeStats
	peerErrors []admin.DNSRRLPeerError
	lastNode   string
}

func (m *mockDNSRRLFanout) QueryDNSRRLStats(_ context.Context, node string) ([]admin.DNSRRLNodeStats, []admin.DNSRRLPeerError) {
	m.lastNode = node
	return m.nodes, m.peerErrors
}

func TestDNSAdvanced_NewRecordTypes(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	routes := h.Routes()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com.", Serial: 1})
	store.SetDNSPool(&pb.DNSPool{
		Name:     "web-pool",
		Strategy: pb.DNSPoolStrategy_DNS_POOL_FAILOVER,
		Endpoints: []*pb.DNSPoolEndpoint{
			{Id: "ep-1", Address: "198.51.100.10", Priority: 1, Enabled: true},
		},
	})

	cases := []struct {
		name     string
		body     string
		wantType string
		wantSub  string
	}{
		{"ALIAS", `{"name":"@","type":"ALIAS","ttl":300,"value":"target.example.net."}`, "ALIAS", "target.example.net."},
		{"PTR", `{"name":"10","type":"PTR","ttl":300,"value":"host.example.com."}`, "PTR", "host.example.com."},
		{"POOL", `{"name":"app","type":"POOL","ttl":60,"value":"web-pool"}`, "POOL", "web-pool"},
		{"CAA", `{"name":"@","type":"CAA","ttl":300,"caa":{"flags":0,"tag":"issue","value":"letsencrypt.org"}}`, "CAA", `0 issue "letsencrypt.org"`},
		{"HTTPS", `{"name":"@","type":"HTTPS","ttl":300,"svcb":{"priority":1,"target":".","params":{"alpn":"h3,h2"}}}`, "HTTPS", "1 . alpn=h3,h2"},
		{"SVCB", `{"name":"_svc","type":"SVCB","ttl":300,"svcb":{"priority":1,"target":"svc.example.com.","params":{"port":"8443"}}}`, "SVCB", "1 svc.example.com. port=8443"},
		{"TLSA", `{"name":"_443._tcp","type":"TLSA","ttl":300,"tlsa":{"usage":3,"selector":1,"matching_type":1,"certificate":"aabbccdd"}}`, "TLSA", "3 1 1 aabbccdd"},
		{"SSHFP", `{"name":"host","type":"SSHFP","ttl":300,"sshfp":{"algorithm":4,"fp_type":2,"fingerprint":"deadbeef"}}`, "SSHFP", "4 2 deadbeef"},
	}

	for _, tc := range cases {
		w := doRequest(t, routes, "POST", "/api/v1/dns/zones/example.com/records", tc.body, adminAuth())
		if w.Code != http.StatusCreated {
			t.Fatalf("%s: status=%d body=%s", tc.name, w.Code, w.Body.String())
		}
		var resp admin.RecordResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s unmarshal: %v", tc.name, err)
		}
		if resp.Type != tc.wantType || resp.Value != tc.wantSub {
			t.Errorf("%s mismatch: got type=%s value=%q, want type=%s value=%q", tc.name, resp.Type, resp.Value, tc.wantType, tc.wantSub)
		}
	}

	// Validation rejections
	bad := []struct {
		name string
		body string
	}{
		{"unknown pool", `{"name":"x","type":"POOL","ttl":60,"value":"missing-pool"}`},
		{"bad caa tag", `{"name":"@","type":"CAA","ttl":300,"caa":{"flags":0,"tag":"bogus","value":"x"}}`},
		{"bad tlsa hex", `{"name":"_443._tcp","type":"TLSA","ttl":300,"tlsa":{"usage":3,"selector":1,"matching_type":1,"certificate":"zzzz"}}`},
		{"bad sshfp alg", `{"name":"host","type":"SSHFP","ttl":300,"sshfp":{"algorithm":9,"fp_type":2,"fingerprint":"abcd"}}`},
	}
	for _, tc := range bad {
		w := doRequest(t, routes, "POST", "/api/v1/dns/zones/example.com/records", tc.body, adminAuth())
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d (%s)", tc.name, w.Code, w.Body.String())
		}
	}
}

func TestDNSAdvanced_ZoneForwardSecondaryTransferRRL_And_Sync(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	syncer := &mockDNSSecondarySyncer{serial: 2026121701, count: 42}
	h := admin.NewHandler(store, proposer, admin.WithDNSSecondarySyncer(syncer))
	routes := h.Routes()

	tsigSecret := base64.StdEncoding.EncodeToString([]byte("super-secret-tsig-key-material"))

	// Create zone with flattening, forward rules, secondary (write-only TSIG), transfer (write-only TSIG), and RRL override
	w := doRequest(t, routes, "POST", "/api/v1/dns/zones", `{
		"zone": "example.net",
		"cname_flattening": true,
		"forward_rules": [{"subzone": "corp", "upstream_servers": ["192.0.2.53:53"], "max_cache_ttl_seconds": 60, "enabled": true}],
		"secondary": {
			"enabled": true,
			"primary_servers": ["192.0.2.10:53"],
			"tsig_name": "sync.example.net.",
			"tsig_algorithm": "hmac-sha256",
			"tsig_secret": "`+tsigSecret+`",
			"refresh_interval_seconds": 300
		},
		"transfer": {
			"enabled": true,
			"allowed_cidrs": ["192.0.2.20/32"],
			"tsig_name": "axfr.example.net.",
			"tsig_secret": "`+tsigSecret+`"
		},
		"rrl_override": {
			"enabled": "enabled",
			"responses_per_second": 25,
			"slip_ratio": 2,
			"ipv4_prefix_len": 24,
			"exempt_cidrs": ["198.51.100.0/24"]
		}
	}`, adminAuth())
	if w.Code != http.StatusCreated {
		t.Fatalf("POST zone: status=%d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), tsigSecret) {
		t.Fatalf("POST zone leaked TSIG secret: %s", w.Body.String())
	}
	var zResp admin.ZoneResponse
	_ = json.Unmarshal(w.Body.Bytes(), &zResp)
	if !zResp.CnameFlattening || len(zResp.ForwardRules) != 1 || zResp.Secondary == nil || !zResp.Secondary.HasTSIGSecret ||
		zResp.Transfer == nil || !zResp.Transfer.HasTSIGSecret || zResp.RRLOverride == nil || zResp.RRLOverride.ResponsesPerSecond != 25 {
		t.Errorf("zone response mismatch: %+v", zResp)
	}

	var pbZone pb.ZoneConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbZone)
	if pbZone.Secondary.TsigSecret != tsigSecret || pbZone.Transfer.TsigSecret != tsigSecret {
		t.Fatal("raft payload missing TSIG secrets")
	}
	store.SetDNSZone(&pbZone)

	// Operator cannot patch forwarding/transfers/RRL
	wOp := doRequest(t, routes, "PATCH", "/api/v1/dns/zones/example.net", `{"rrl_override":{"enabled":"disabled"}}`, operatorAuth("example.net"))
	if wOp.Code != http.StatusForbidden {
		t.Errorf("operator patch rrl_override: want 403, got %d", wOp.Code)
	}

	// Admin PATCH omitting tsig_secret preserves existing secret; clear_tsig_secret clears transfer secret
	wPatch := doRequest(t, routes, "PATCH", "/api/v1/dns/zones/example.net", `{
		"secondary": {"enabled": true, "primary_servers": ["192.0.2.10:53"], "tsig_name": "sync.example.net.", "tsig_algorithm": "hmac-sha256"},
		"transfer": {"enabled": true, "allowed_cidrs": ["192.0.2.20/32"], "clear_tsig_secret": true},
		"rrl_override": null
	}`, adminAuth())
	if wPatch.Code != http.StatusOK {
		t.Fatalf("PATCH zone: status=%d body=%s", wPatch.Code, wPatch.Body.String())
	}
	if strings.Contains(wPatch.Body.String(), tsigSecret) {
		t.Fatal("PATCH zone leaked TSIG secret")
	}
	var pbPatched pb.ZoneConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &pbPatched)
	if pbPatched.Secondary.TsigSecret != tsigSecret {
		t.Errorf("secondary TSIG secret was not preserved")
	}
	if pbPatched.Transfer.TsigSecret != "" {
		t.Errorf("transfer TSIG secret was not cleared")
	}
	if pbPatched.RrlOverride != nil {
		t.Errorf("rrl_override was not cleared by null")
	}

	// POST /api/v1/dns/zones/{zone}/sync calls syncer
	wSync := doRequest(t, routes, "POST", "/api/v1/dns/zones/example.net/sync", "", adminAuth())
	if wSync.Code != http.StatusOK || syncer.called != "example.net" || !strings.Contains(wSync.Body.String(), `"record_count":42`) {
		t.Fatalf("POST sync failed: status=%d body=%s called=%q", wSync.Code, wSync.Body.String(), syncer.called)
	}
}

func TestDNSAdvanced_DNSSEC_GenerateAndRollover(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.org", PrimaryNs: "ns1.example.org.", Serial: 1})

	// Enable DNSSEC (ECDSAP256SHA256)
	wEn := doRequest(t, routes, "PUT", "/api/v1/dns/zones/example.org/dnssec", `{"enabled":true,"algorithm":"ECDSAP256SHA256","nsec3_enabled":true}`, adminAuth())
	if wEn.Code != http.StatusOK {
		t.Fatalf("PUT dnssec: status=%d body=%s", wEn.Code, wEn.Body.String())
	}
	if strings.Contains(wEn.Body.String(), "PRIVATE KEY") {
		t.Fatal("DNSSEC response leaked private key PEM")
	}
	var resp admin.ZoneDNSSECResponse
	_ = json.Unmarshal(wEn.Body.Bytes(), &resp)
	if !resp.Enabled || resp.Algorithm != "ECDSAP256SHA256" || resp.KSKKeyTag == 0 || resp.ZSKKeyTag == 0 || len(resp.DSRecords) != 1 {
		t.Fatalf("DNSSEC enable mismatch: %+v", resp)
	}

	var pbZone pb.ZoneConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbZone)
	if len(pbZone.Dnssec.KskPrivatePem) == 0 || len(pbZone.Dnssec.ZskPrivatePem) == 0 {
		t.Fatal("Raft ZoneDNSSECConfig missing generated PEM private keys")
	}
	store.SetDNSZone(&pbZone)

	// GET never leaks private key
	wGet := doRequest(t, routes, "GET", "/api/v1/dns/zones/example.org/dnssec", "", adminAuth())
	if wGet.Code != http.StatusOK || strings.Contains(wGet.Body.String(), "PRIVATE KEY") {
		t.Fatalf("GET dnssec failed or leaked private key: code=%d", wGet.Code)
	}

	// Rollover to ED25519 rotates both KSK and ZSK
	wRoll := doRequest(t, routes, "POST", "/api/v1/dns/zones/example.org/dnssec/rollover", `{"key_type":"both","algorithm":"ED25519"}`, adminAuth())
	if wRoll.Code != http.StatusOK {
		t.Fatalf("POST rollover: status=%d body=%s", wRoll.Code, wRoll.Body.String())
	}
	if strings.Contains(wRoll.Body.String(), "PRIVATE KEY") {
		t.Fatal("rollover response leaked private key")
	}
	var rolled admin.ZoneDNSSECResponse
	_ = json.Unmarshal(wRoll.Body.Bytes(), &rolled)
	if rolled.Algorithm != "ED25519" || len(rolled.DSRecords) != 1 || rolled.DSRecords[0].Algorithm != 15 {
		t.Errorf("rollover ED25519 mismatch: %+v", rolled)
	}
}

func TestDNSAdvanced_Pools_CRUD_Health_And_409Guard(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	healthProv := &mockDNSPoolHealthProvider{
		byPool: map[string]admin.DNSPoolHealthDTO{
			"api-pool": {
				HealthyCount: 1, TotalCount: 2,
				Endpoints: []admin.DNSPoolEndpointHealthDTO{
					{ID: "ep-1", Address: "198.51.100.1", Healthy: true, LatencyMS: 12},
					{ID: "ep-2", Address: "198.51.100.2", Healthy: false, LastError: "connection refused"},
				},
			},
		},
	}
	h := admin.NewHandler(store, proposer, admin.WithDNSPoolHealthProvider(healthProv))
	routes := h.Routes()

	wCreate := doRequest(t, routes, "POST", "/api/v1/dns/pools", `{
		"name": "api-pool",
		"description": "API failover pool",
		"strategy": "FAILOVER",
		"endpoints": [
			{"id": "ep-1", "address": "198.51.100.1", "priority": 1, "weight": 100, "enabled": true},
			{"id": "ep-2", "address": "198.51.100.2", "priority": 2, "weight": 100, "enabled": true}
		],
		"health_check": {"protocol": "https", "path": "/healthz", "port": 443, "expected_status": 200, "interval_seconds": 15, "timeout_seconds": 4, "failure_threshold": 3, "tls_verify_mode": "strict"},
		"fallback_addresses": ["198.51.100.99"]
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST pool: status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}
	var pbPool pb.DNSPool
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbPool)
	store.SetDNSPool(&pbPool)

	// GET /api/v1/dns/pools/api-pool/health
	wHealth := doRequest(t, routes, "GET", "/api/v1/dns/pools/api-pool/health", "", adminAuth())
	if wHealth.Code != http.StatusOK || !strings.Contains(wHealth.Body.String(), `"healthy_count":1`) {
		t.Fatalf("GET pool health: status=%d body=%s", wHealth.Code, wHealth.Body.String())
	}

	// Bind POOL record -> DELETE must return 409 Conflict with records list
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com.", Serial: 1})
	store.SetDNSRecord(&pb.DNSRecord{Zone: "example.com", Name: "api", Type: pb.DNSRecordType_POOL, Ttl: 60, Rdata: &pb.DNSRecord_Value{Value: "api-pool"}})

	wDelBusy := doRequest(t, routes, "DELETE", "/api/v1/dns/pools/api-pool", "", adminAuth())
	if wDelBusy.Code != http.StatusConflict || !strings.Contains(wDelBusy.Body.String(), "example.com:api") {
		t.Fatalf("DELETE in-use pool: want 409 with example.com:api, got %d (%s)", wDelBusy.Code, wDelBusy.Body.String())
	}
}

func TestDNSAdvanced_Tokens_DDNS_ACME_And_RRLStats(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	rrlFanout := &mockDNSRRLFanout{
		nodes: []admin.DNSRRLNodeStats{
			{NodeID: "edge-1", Enabled: true, Dropped: 12, Slipped: 4, Allowed: 500},
			{NodeID: "edge-2", Enabled: true, Dropped: 8, Slipped: 2, Allowed: 300},
		},
	}
	h := admin.NewHandler(store, proposer, admin.WithDNSRRLFanout(rrlFanout))
	routes := h.Routes()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com.", Serial: 1})

	// Create scoped DDNS + ACME token with TSIG
	wTok := doRequest(t, routes, "POST", "/api/v1/dns/zones/example.com/tokens", `{
		"name": "home-ddns-and-acme",
		"allowed_names": ["home", "_acme-challenge", "*.dyn"],
		"allowed_types": ["A", "AAAA", "TXT"],
		"enable_tsig": true
	}`, adminAuth())
	if wTok.Code != http.StatusCreated {
		t.Fatalf("POST token: status=%d body=%s", wTok.Code, wTok.Body.String())
	}
	var tokResp admin.CreateDNSTokenResponse
	_ = json.Unmarshal(wTok.Body.Bytes(), &tokResp)
	if tokResp.PlaintextToken == "" || tokResp.PlaintextTSIGSecret == "" || !tokResp.HasTSIG {
		t.Fatalf("expected plaintext token and TSIG secret on create: %+v", tokResp)
	}

	var pbTok pb.DNSToken
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbTok)
	store.SetDNSToken(&pbTok)

	// GET tokens never leaks plaintext token or TSIG secret
	wList := doRequest(t, routes, "GET", "/api/v1/dns/zones/example.com/tokens", "", adminAuth())
	if strings.Contains(wList.Body.String(), tokResp.PlaintextToken) || strings.Contains(wList.Body.String(), tokResp.PlaintextTSIGSecret) {
		t.Fatal("GET tokens leaked secrets")
	}

	// Public GET /api/v1/ddns/update?hostname=home.example.com&ip=auto (no admin auth, Bearer token only!)
	reqDDNS := httptest.NewRequest("GET", "/api/v1/ddns/update?hostname=home.example.com&ip=auto", nil)
	reqDDNS.Header.Set("Authorization", "Bearer "+tokResp.PlaintextToken)
	reqDDNS.Header.Set("X-Real-IP", "198.51.100.77")
	wDDNS := httptest.NewRecorder()
	routes.ServeHTTP(wDDNS, reqDDNS)
	if wDDNS.Code != http.StatusOK || !strings.Contains(wDDNS.Body.String(), `"198.51.100.77"`) {
		t.Fatalf("DDNS update failed: status=%d body=%s", wDDNS.Code, wDDNS.Body.String())
	}

	// Out-of-scope hostname rejected with 403
	reqBadHost := httptest.NewRequest("GET", "/api/v1/ddns/update?hostname=forbidden.example.com&ip=198.51.100.77", nil)
	reqBadHost.Header.Set("Authorization", "Bearer "+tokResp.PlaintextToken)
	wBadHost := httptest.NewRecorder()
	routes.ServeHTTP(wBadHost, reqBadHost)
	if wBadHost.Code != http.StatusForbidden {
		t.Errorf("out-of-scope DDNS host: want 403, got %d", wBadHost.Code)
	}

	// Wildcard allowed_names (*.dyn) succeeds
	reqWild := httptest.NewRequest("POST", "/api/v1/ddns/update", strings.NewReader(`{"hostname":"box1.dyn.example.com","ip":"198.51.100.88"}`))
	reqWild.Header.Set("Authorization", "Bearer "+tokResp.PlaintextToken)
	wWild := httptest.NewRecorder()
	routes.ServeHTTP(wWild, reqWild)
	if wWild.Code != http.StatusOK {
		t.Fatalf("wildcard DDNS update failed: status=%d body=%s", wWild.Code, wWild.Body.String())
	}

	// Public ACME present & cleanup
	reqPres := httptest.NewRequest("POST", "/api/v1/ddns/acme/present", strings.NewReader(`{"fqdn":"_acme-challenge.example.com.","value":"challenge-token-xyz"}`))
	reqPres.Header.Set("Authorization", "Bearer "+tokResp.PlaintextToken)
	wPres := httptest.NewRecorder()
	routes.ServeHTTP(wPres, reqPres)
	if wPres.Code != http.StatusOK {
		t.Fatalf("ACME present failed: status=%d body=%s", wPres.Code, wPres.Body.String())
	}

	reqClean := httptest.NewRequest("POST", "/api/v1/ddns/acme/cleanup", strings.NewReader(`{"fqdn":"_acme-challenge.example.com.","value":"challenge-token-xyz"}`))
	reqClean.Header.Set("Authorization", "Bearer "+tokResp.PlaintextToken)
	wClean := httptest.NewRecorder()
	routes.ServeHTTP(wClean, reqClean)
	if wClean.Code != http.StatusOK {
		t.Fatalf("ACME cleanup failed: status=%d body=%s", wClean.Code, wClean.Body.String())
	}

	// Settings dns_rrl + GET /api/v1/dns/rrl/stats?node=all
	wSet := doRequest(t, routes, "PUT", "/api/v1/settings", `{
		"admin_email": "ops@example.com",
		"dns_rrl": {"enabled":"enabled","responses_per_second":50,"errors_per_second":10,"window_seconds":5,"slip_ratio":2,"ipv4_prefix_len":24,"ipv6_prefix_len":56}
	}`, adminAuth())
	if wSet.Code != http.StatusOK || !strings.Contains(wSet.Body.String(), `"responses_per_second":50`) {
		t.Fatalf("PUT settings dns_rrl: status=%d body=%s", wSet.Code, wSet.Body.String())
	}

	wRRL := doRequest(t, routes, "GET", "/api/v1/dns/rrl/stats?node=all", "", adminAuth())
	if wRRL.Code != http.StatusOK {
		t.Fatalf("GET rrl stats: status=%d body=%s", wRRL.Code, wRRL.Body.String())
	}
	var rrlResp admin.DNSRRLStatsResponse
	_ = json.Unmarshal(wRRL.Body.Bytes(), &rrlResp)
	if rrlResp.Totals.Dropped != 20 || rrlResp.Totals.Slipped != 6 || rrlResp.Totals.Allowed != 800 || rrlFanout.lastNode != "all" {
		t.Errorf("rrl stats aggregation mismatch: %+v", rrlResp)
	}
}
