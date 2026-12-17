package admin_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func mustGenerateTestOriginCA(t *testing.T, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	sum := sha256.Sum256(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(pemBytes), hex.EncodeToString(sum[:])
}

type granularityOriginCAFanout struct {
	rejected []admin.RejectedOriginCAEntry
	cleared  []string
}

func (m *granularityOriginCAFanout) QueryRejectedOriginCAs(_ context.Context) ([]admin.RejectedOriginCAEntry, []admin.OriginCAPeerError) {
	out := make([]admin.RejectedOriginCAEntry, len(m.rejected))
	copy(out, m.rejected)
	return out, nil
}

func (m *granularityOriginCAFanout) ClearRejectedOriginCA(_ context.Context, fp string) {
	m.cleared = append(m.cleared, fp)
}

func TestGranularity_Origins_AllFieldsAndValidation(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()

	store.SetTrustedOriginCA(&pb.TrustedOriginCA{
		Id:                "ca_test001",
		Name:              "Internal Test CA",
		Sha256Fingerprint: strings.Repeat("a", 64),
	})

	createBody := `{
		"name": "app-origin",
		"address": "origin.example.com",
		"port": 8443,
		"tls": true,
		"sni_hostname": "origin.example.com",
		"tls_verify_mode": "permissive_warn",
		"ca_trust_policy": "pinned_only",
		"trusted_ca_ids": ["ca_test001", "ca_test001"],
		"dial_timeout_seconds": 8,
		"tls_handshake_timeout_seconds": 12,
		"response_header_timeout_seconds": 45,
		"idle_conn_timeout_seconds": 90,
		"max_idle_conns_per_host": 32,
		"http_protocol": "http2",
		"ipv6_preferred": "enabled",
		"max_body_bytes": 52428800,
		"health_check": {"path": "/healthz", "interval_seconds": 15, "timeout_seconds": 4, "failure_threshold": 3}
	}`
	w := doRequest(t, routes, "POST", "/api/v1/origins", createBody, adminAuth())
	if w.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/origins: status=%d body=%s", w.Code, w.Body.String())
	}

	var created admin.OriginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if created.TLSVerifyMode != "permissive_warn" || created.CATrustPolicy != "pinned_only" {
		t.Errorf("tls policy mismatch: %+v", created)
	}
	if len(created.TrustedCAIDs) != 1 || created.TrustedCAIDs[0] != "ca_test001" {
		t.Errorf("trusted_ca_ids not deduplicated: %+v", created.TrustedCAIDs)
	}
	if created.DialTimeoutSeconds != 8 || created.TLSHandshakeTimeoutSeconds != 12 ||
		created.ResponseHeaderTimeoutSeconds != 45 || created.IdleConnTimeoutSeconds != 90 ||
		created.MaxIdleConnsPerHost != 32 || created.HTTPProtocol != "http2" ||
		created.IPv6Preferred != "enabled" || created.MaxBodyBytes != 52428800 {
		t.Errorf("transport fields mismatch: %+v", created)
	}
	if created.HealthCheck == nil || created.HealthCheck.Path != "/healthz" || created.HealthCheck.IntervalSeconds != 15 {
		t.Errorf("health_check mismatch: %+v", created.HealthCheck)
	}

	// Verify Raft payload and round-trip GET detail
	entries := proposer.appliedEntries()
	if len(entries) != 1 || entries[0].Type != pb.EntryType_ORIGIN_UPDATE {
		t.Fatalf("expected 1 ORIGIN_UPDATE, got %d", len(entries))
	}
	var pbOrigin pb.OriginServer
	if err := proto.Unmarshal(entries[0].Payload, &pbOrigin); err != nil {
		t.Fatalf("unmarshal proto: %v", err)
	}
	store.SetOrigin(&pbOrigin)

	wGet := doRequest(t, routes, "GET", "/api/v1/origins/app-origin", "", adminAuth())
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET detail: status=%d body=%s", wGet.Code, wGet.Body.String())
	}
	var detail admin.OriginDetailResponse
	if err := json.Unmarshal(wGet.Body.Bytes(), &detail); err != nil {
		t.Fatalf("unmarshal detail: %v", err)
	}
	if detail.TLSVerifyMode != "permissive_warn" || detail.HTTPProtocol != "http2" || detail.IPv6Preferred != "enabled" {
		t.Errorf("GET detail fields mismatch: %+v", detail)
	}

	// Validation rejections
	badCases := []struct {
		name string
		body string
	}{
		{"invalid tls_verify_mode", `{"name":"b1","address":"1.2.3.4","tls_verify_mode":"bogus"}`},
		{"invalid ca_trust_policy", `{"name":"b2","address":"1.2.3.4","ca_trust_policy":"bogus"}`},
		{"pinned_only without ca ids", `{"name":"b3","address":"1.2.3.4","ca_trust_policy":"pinned_only"}`},
		{"unknown trusted_ca_id", `{"name":"b4","address":"1.2.3.4","trusted_ca_ids":["ca_missing"]}`},
		{"invalid http_protocol", `{"name":"b5","address":"1.2.3.4","http_protocol":"http3"}`},
		{"invalid ipv6_preferred", `{"name":"b6","address":"1.2.3.4","ipv6_preferred":"maybe"}`},
		{"negative timeout", `{"name":"b7","address":"1.2.3.4","dial_timeout_seconds":-1}`},
		{"negative max_body_bytes", `{"name":"b8","address":"1.2.3.4","max_body_bytes":-5}`},
		{"bad health_check path", `{"name":"b9","address":"1.2.3.4","health_check":{"path":"no-slash"}}`},
	}
	for _, tc := range badCases {
		wBad := doRequest(t, routes, "POST", "/api/v1/origins", tc.body, adminAuth())
		if wBad.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d (%s)", tc.name, wBad.Code, wBad.Body.String())
		}
	}
}

func TestGranularity_OriginCAs_SummaryAndPinOrigins(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "127.0.0.1:4647"}
	pemStr, fp := mustGenerateTestOriginCA(t, "Private Staging CA")
	fanout := &granularityOriginCAFanout{
		rejected: []admin.RejectedOriginCAEntry{
			{
				SHA256Fingerprint: fp,
				Subject:           "CN=Private Staging CA",
				Issuer:            "CN=Private Staging CA",
				IsCA:              true,
				PEM:               pemStr,
				OriginHost:        "staging.example.com",
				Mode:              "permissive_warning",
				HitCount:          3,
				NodeIDs:           []string{"edge-1"},
			},
		},
	}

	store.SetGlobalSettings(&pb.GlobalSettings{
		DefaultOriginTlsVerifyMode: pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN,
	})
	store.SetOrigin(&pb.OriginServer{
		Name:          "origin-perm",
		Address:       "192.0.2.10",
		Tls:           true,
		TlsVerifyMode: pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN,
	})
	store.SetOrigin(&pb.OriginServer{
		Name:          "origin-insec",
		Address:       "192.0.2.11",
		Tls:           true,
		TlsVerifyMode: pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_INSECURE,
	})

	h := admin.NewHandler(store, proposer,
		admin.WithOriginCAFanout(fanout),
		admin.WithOriginTLSInsecure(true),
	)
	routes := h.Routes()

	// GET /api/v1/origin-cas includes origin_tls_summary
	wList := doRequest(t, routes, "GET", "/api/v1/origin-cas", "", adminAuth())
	if wList.Code != http.StatusOK {
		t.Fatalf("GET origin-cas: status=%d body=%s", wList.Code, wList.Body.String())
	}
	var listResp admin.ListTrustedOriginCAsResponse
	if err := json.Unmarshal(wList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if listResp.OriginTLSSummary == nil {
		t.Fatal("expected origin_tls_summary to be populated")
	}
	if listResp.OriginTLSSummary.DefaultMode != "permissive_warn" || !listResp.OriginTLSSummary.EnvInsecureFallback {
		t.Errorf("unexpected summary: %+v", listResp.OriginTLSSummary)
	}
	if len(listResp.OriginTLSSummary.PermissiveOrigins) != 1 || listResp.OriginTLSSummary.PermissiveOrigins[0] != "origin-perm" {
		t.Errorf("permissive_origins mismatch: %+v", listResp.OriginTLSSummary.PermissiveOrigins)
	}
	if len(listResp.OriginTLSSummary.InsecureOrigins) != 1 || listResp.OriginTLSSummary.InsecureOrigins[0] != "origin-insec" {
		t.Errorf("insecure_origins mismatch: %+v", listResp.OriginTLSSummary.InsecureOrigins)
	}

	// GET /api/v1/origin-cas/rejected also includes origin_tls_summary
	wRej := doRequest(t, routes, "GET", "/api/v1/origin-cas/rejected", "", adminAuth())
	if wRej.Code != http.StatusOK {
		t.Fatalf("GET rejected: status=%d body=%s", wRej.Code, wRej.Body.String())
	}
	var rejResp admin.ListRejectedOriginCAsResponse
	if err := json.Unmarshal(wRej.Body.Bytes(), &rejResp); err != nil {
		t.Fatalf("unmarshal rejected: %v", err)
	}
	if rejResp.OriginTLSSummary == nil || rejResp.OriginTLSSummary.DefaultMode != "permissive_warn" {
		t.Errorf("rejected origin_tls_summary mismatch: %+v", rejResp.OriginTLSSummary)
	}

	// Reject unknown pin_origin_names before mutating Raft
	wBadPin := doRequest(t, routes, "POST", "/api/v1/origin-cas/rejected/"+fp+"/trust",
		`{"name":"Staging CA","pin_origin_names":["nonexistent"]}`, adminAuth())
	if wBadPin.Code != http.StatusBadRequest {
		t.Fatalf("unknown pin origin: want 400, got %d (%s)", wBadPin.Code, wBadPin.Body.String())
	}
	if len(proposer.appliedEntries()) != 0 {
		t.Fatalf("expected 0 raft proposals after rejected pin validation, got %d", len(proposer.appliedEntries()))
	}

	// Trust and pin to origin-perm
	wTrust := doRequest(t, routes, "POST", "/api/v1/origin-cas/rejected/"+fp+"/trust",
		`{"name":"Staging CA","pin_origin_names":["origin-perm"]}`, adminAuth())
	if wTrust.Code != http.StatusCreated {
		t.Fatalf("POST trust: status=%d body=%s", wTrust.Code, wTrust.Body.String())
	}
	var trustResp admin.TrustedOriginCAResponse
	if err := json.Unmarshal(wTrust.Body.Bytes(), &trustResp); err != nil {
		t.Fatalf("unmarshal trust: %v", err)
	}
	if len(trustResp.PinnedOrigins) != 1 || trustResp.PinnedOrigins[0] != "origin-perm" {
		t.Errorf("pinned_origins mismatch: %+v", trustResp.PinnedOrigins)
	}

	entries := proposer.appliedEntries()
	if len(entries) != 2 || entries[0].Type != pb.EntryType_TRUSTED_CA_ADD || entries[1].Type != pb.EntryType_ORIGIN_UPDATE {
		t.Fatalf("expected [TRUSTED_CA_ADD, ORIGIN_UPDATE], got %+v", entries)
	}
	var pinnedOrigin pb.OriginServer
	if err := proto.Unmarshal(entries[1].Payload, &pinnedOrigin); err != nil {
		t.Fatalf("unmarshal pinned origin: %v", err)
	}
	if len(pinnedOrigin.TrustedCaIds) != 1 || pinnedOrigin.TrustedCaIds[0] != trustResp.ID {
		t.Errorf("origin trusted_ca_ids not updated: %+v", pinnedOrigin.TrustedCaIds)
	}
}

func TestGranularity_Domains_FieldsValidationAndRBAC(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()
	store.SetOrigin(&pb.OriginServer{Name: "web", Address: "192.0.2.1"})

	// Admin creates domain with all new fields
	createBody := `{
		"domain": "app.example.com",
		"origin": "web",
		"waf_enabled": true,
		"waf_paranoia_level": 0,
		"waf_max_body_bytes": 2097152,
		"waf_custom_rules": ["SecRule ARGS \"@contains bad\" \"id:10001,phase:2,deny,status:403\""],
		"proxy_timeout_seconds": 120,
		"acme_staging": "enabled",
		"security_headers": {
			"enabled": "enabled",
			"hsts_max_age_seconds": 31536000,
			"hsts_include_subdomains": "enabled",
			"hsts_preload": "disabled",
			"x_frame_options": "SAMEORIGIN",
			"referrer_policy": "strict-origin-when-cross-origin",
			"nosniff": "enabled"
		}
	}`
	w := doRequest(t, routes, "POST", "/api/v1/domains", createBody, adminAuth())
	if w.Code != http.StatusCreated {
		t.Fatalf("POST domain: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.AcmeStaging != "enabled" || resp.WafMaxBodyBytes != 2097152 || resp.ProxyTimeoutSeconds != 120 {
		t.Errorf("new domain fields mismatch: %+v", resp)
	}
	if len(resp.WafCustomRules) != 1 || resp.SecurityHeaders == nil || resp.SecurityHeaders.XFrameOptions != "SAMEORIGIN" {
		t.Errorf("waf_custom_rules / security_headers mismatch: %+v", resp)
	}

	// Store created domain so we can test operator RBAC on update
	var pbDom pb.DomainConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbDom)
	store.SetDomain(&pbDom)

	// Operator cannot create a domain with waf_custom_rules
	wOpCreate := doRequest(t, routes, "POST", "/api/v1/domains", `{
		"domain": "op.example.com",
		"origin": "web",
		"waf_custom_rules": ["SecRule REQUEST_URI \"@contains x\" \"id:10002,phase:1,deny\""]
	}`, operatorAuth("op.example.com"))
	if wOpCreate.Code != http.StatusForbidden {
		t.Errorf("operator create with waf_custom_rules: want 403, got %d (%s)", wOpCreate.Code, wOpCreate.Body.String())
	}

	// Operator cannot modify waf_custom_rules on existing domain
	wOpMod := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com", `{
		"origin": "web",
		"waf_custom_rules": ["SecRule REQUEST_URI \"@contains y\" \"id:10003,phase:1,deny\""]
	}`, operatorAuth("app.example.com"))
	if wOpMod.Code != http.StatusForbidden {
		t.Errorf("operator modify waf_custom_rules: want 403, got %d (%s)", wOpMod.Code, wOpMod.Body.String())
	}

	// Operator CAN update other fields (e.g. proxy_timeout_seconds) while echoing unchanged waf_custom_rules
	wOpOK := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com", `{
		"origin": "web",
		"proxy_timeout_seconds": 60,
		"waf_custom_rules": ["SecRule ARGS \"@contains bad\" \"id:10001,phase:2,deny,status:403\""]
	}`, operatorAuth("app.example.com"))
	if wOpOK.Code != http.StatusOK {
		t.Fatalf("operator update with unchanged waf_custom_rules: want 200, got %d (%s)", wOpOK.Code, wOpOK.Body.String())
	}

	// Forbidden SecLang directive rejected
	wBadSecLang := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com", `{
		"origin": "web",
		"waf_custom_rules": ["Include /etc/passwd"]
	}`, adminAuth())
	if wBadSecLang.Code != http.StatusBadRequest {
		t.Errorf("forbidden SecLang directive: want 400, got %d (%s)", wBadSecLang.Code, wBadSecLang.Body.String())
	}

	// Invalid security_headers rejected
	wBadSH := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.com", `{
		"origin": "web",
		"security_headers": {"x_frame_options": "ALLOW-ALL"}
	}`, adminAuth())
	if wBadSH.Code != http.StatusBadRequest {
		t.Errorf("invalid x_frame_options: want 400, got %d (%s)", wBadSH.Code, wBadSH.Body.String())
	}
}

func TestGranularity_Edges_PartialUpdateAndPersistedDrain(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()

	store.SetEdgeNode(&pb.EdgeNode{
		Id:                   "edge-1",
		Location:             "Test City",
		PublicIp:             "198.51.100.10",
		CacheMaxBytes:        1073741824,
		CacheEnabled:         pb.TriState_TRI_STATE_ENABLED,
		LogLevel:             "info",
		SpeedProbesEnabled:   pb.TriState_TRI_STATE_ENABLED,
		RumCollectionEnabled: pb.TriState_TRI_STATE_DISABLED,
	})

	// Partial update changes only log_level & cache_max_entry_bytes, preserving all other fields
	w := doRequest(t, routes, "PUT", "/api/v1/edges/edge-1", `{
		"log_level": "DEBUG",
		"cache_max_entry_bytes": 10485760,
		"ipv6_egress_capable": "disabled",
		"webrtc_probes_enabled": "enabled",
		"fetch_proxy_enabled": "disabled"
	}`, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("PUT edge: status=%d body=%s", w.Code, w.Body.String())
	}
	var edge admin.EdgeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &edge); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if edge.LogLevel != "debug" || edge.CacheMaxEntryBytes != 10485760 || edge.CacheMaxBytes != 1073741824 {
		t.Errorf("edge partial update mismatch: %+v", edge)
	}
	if edge.CacheEnabled != "enabled" || edge.SpeedProbesEnabled != "enabled" || edge.RUMCollectionEnabled != "disabled" ||
		edge.IPv6EgressCapable != "disabled" || edge.WebRTCProbesEnabled != "enabled" || edge.FetchProxyEnabled != "disabled" {
		t.Errorf("edge tristate fields mismatch: %+v", edge)
	}

	// POST /api/v1/nodes/edge-1/drain persists Draining=true in Raft even without a live drain controller
	wDrain := doRequest(t, routes, "POST", "/api/v1/nodes/edge-1/drain", `{"draining":true}`, adminAuth())
	if wDrain.Code != http.StatusOK {
		t.Fatalf("POST drain: status=%d body=%s", wDrain.Code, wDrain.Body.String())
	}
	entries := proposer.appliedEntries()
	if len(entries) != 2 || entries[1].Type != pb.EntryType_NODE_JOIN {
		t.Fatalf("expected 2nd entry NODE_JOIN for drain, got %+v", entries)
	}
	var drainedNode pb.EdgeNode
	_ = proto.Unmarshal(entries[1].Payload, &drainedNode)
	if !drainedNode.Draining {
		t.Error("expected persisted EdgeNode.Draining=true")
	}

	// Invalid values rejected
	if wBad := doRequest(t, routes, "PUT", "/api/v1/edges/edge-1", `{"log_level":"trace"}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("invalid log_level: want 400, got %d", wBad.Code)
	}
	if wBad := doRequest(t, routes, "PUT", "/api/v1/edges/edge-1", `{"cache_max_bytes":-1}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("negative cache_max_bytes: want 400, got %d", wBad.Code)
	}
	if wBad := doRequest(t, routes, "PUT", "/api/v1/edges/edge-1", `{"cache_enabled":"sometimes"}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("invalid cache_enabled: want 400, got %d", wBad.Code)
	}
}

func TestGranularity_Settings_WAF_DNS_Keys_Flares(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()

	// 1. Settings
	wSet := doRequest(t, routes, "PUT", "/api/v1/settings", `{
		"admin_email": "ops@example.com",
		"default_ttl": 300,
		"default_origin_tls_verify_mode": "permissive_warn",
		"admin_host": "admin.example.com",
		"ns_domain": "ns.example.com",
		"probe_host": "probe.example.com",
		"fetch_proxy_allowed_hosts": ["api.example.com", "API.EXAMPLE.COM"],
		"geodns_health_check_enabled": "enabled",
		"proxy_cache_enabled": "enabled",
		"probe_inject_enabled": "disabled"
	}`, adminAuth())
	if wSet.Code != http.StatusOK {
		t.Fatalf("PUT settings: status=%d body=%s", wSet.Code, wSet.Body.String())
	}
	var setResp admin.SettingsResponse
	_ = json.Unmarshal(wSet.Body.Bytes(), &setResp)
	if setResp.DefaultOriginTLSVerifyMode != "permissive_warn" || setResp.AdminHost != "admin.example.com" ||
		setResp.NSDomain != "ns.example.com" || setResp.ProbeHost != "probe.example.com" ||
		len(setResp.FetchProxyAllowedHosts) != 1 || setResp.FetchProxyAllowedHosts[0] != "api.example.com" ||
		setResp.GeoDNSHealthCheckEnabled != "enabled" || setResp.ProxyCacheEnabled != "enabled" ||
		setResp.ProbeInjectEnabled != "disabled" {
		t.Errorf("settings mismatch: %+v", setResp)
	}
	if wBad := doRequest(t, routes, "PUT", "/api/v1/settings", `{"default_origin_tls_verify_mode":"bad"}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("bad settings enum: want 400, got %d", wBad.Code)
	}

	// 2. WAF default_max_body_bytes + ValidateCustomRules
	wWaf := doRequest(t, routes, "PUT", "/api/v1/waf", `{
		"global_enabled": true,
		"default_paranoia_level": 2,
		"default_max_body_bytes": 1048576,
		"custom_rules": ["SecRule ARGS \"@contains sql\" \"id:9001,phase:2,deny\""]
	}`, adminAuth())
	if wWaf.Code != http.StatusOK {
		t.Fatalf("PUT waf: status=%d body=%s", wWaf.Code, wWaf.Body.String())
	}
	var wafResp admin.WAFConfigResponse
	_ = json.Unmarshal(wWaf.Body.Bytes(), &wafResp)
	if wafResp.DefaultMaxBodyBytes != 1048576 {
		t.Errorf("waf default_max_body_bytes = %d, want 1048576", wafResp.DefaultMaxBodyBytes)
	}
	if wBad := doRequest(t, routes, "PUT", "/api/v1/waf", `{"default_max_body_bytes":-1}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("negative waf default_max_body_bytes: want 400, got %d", wBad.Code)
	}
	if wBad := doRequest(t, routes, "PUT", "/api/v1/waf", `{"custom_rules":["SecRuleEngine Off"]}`, adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("forbidden SecRuleEngine directive: want 400, got %d", wBad.Code)
	}

	// 3. DNS Zone create + patch with default_ttl, default_datacenter, geo_routing_override + null clear
	wZone := doRequest(t, routes, "POST", "/api/v1/dns/zones", `{
		"zone": "example.org",
		"default_ttl": 120,
		"default_datacenter": "dc-1",
		"geo_routing_override": {
			"default_datacenter": "dc-1",
			"rules": [{"continent": "eu", "datacenter": "dc-eu", "priority": 10}]
		}
	}`, adminAuth())
	if wZone.Code != http.StatusCreated {
		t.Fatalf("POST zone: status=%d body=%s", wZone.Code, wZone.Body.String())
	}
	var zoneResp admin.ZoneResponse
	_ = json.Unmarshal(wZone.Body.Bytes(), &zoneResp)
	if zoneResp.DefaultTTL != 120 || zoneResp.DefaultDatacenter != "dc-1" ||
		zoneResp.GeoRoutingOverride == nil || len(zoneResp.GeoRoutingOverride.Rules) != 1 ||
		zoneResp.GeoRoutingOverride.Rules[0].Continent != "EU" {
		t.Errorf("zone create mismatch: %+v", zoneResp)
	}
	var pbZone pb.ZoneConfig
	entries := proposer.appliedEntries()
	_ = proto.Unmarshal(entries[len(entries)-1].Payload, &pbZone)
	store.SetDNSZone(&pbZone)

	// PATCH zone clears geo_routing_override via null and updates default_ttl
	wPatch := doRequest(t, routes, "PATCH", "/api/v1/dns/zones/example.org", `{
		"default_ttl": 60,
		"geo_routing_override": null
	}`, adminAuth())
	if wPatch.Code != http.StatusOK {
		t.Fatalf("PATCH zone: status=%d body=%s", wPatch.Code, wPatch.Body.String())
	}
	var patched admin.ZoneResponse
	_ = json.Unmarshal(wPatch.Body.Bytes(), &patched)
	if patched.DefaultTTL != 60 || patched.DefaultDatacenter != "dc-1" || patched.GeoRoutingOverride != nil {
		t.Errorf("zone patch mismatch: %+v", patched)
	}

	// 4. API Key fetch_allowed_hosts + fetch_max_response_bytes + RBAC
	wKey := doRequest(t, routes, "POST", "/api/v1/keys", `{
		"description": "fetch key",
		"scopes": ["read"],
		"fetch_allowed_hosts": ["cdn.example.org"],
		"fetch_max_response_bytes": 524288
	}`, adminAuth())
	if wKey.Code != http.StatusCreated {
		t.Fatalf("POST key: status=%d body=%s", wKey.Code, wKey.Body.String())
	}
	var keyResp admin.CreateAPIKeyResponse
	_ = json.Unmarshal(wKey.Body.Bytes(), &keyResp)
	if len(keyResp.FetchAllowedHosts) != 1 || keyResp.FetchAllowedHosts[0] != "cdn.example.org" || keyResp.FetchMaxResponseBytes != 524288 {
		t.Errorf("key fetch limits mismatch: %+v", keyResp)
	}
	wOpKey := doRequest(t, routes, "POST", "/api/v1/keys", `{
		"description": "op key",
		"scopes": ["read"],
		"fetch_allowed_hosts": ["evil.example.net"]
	}`, operatorAuth("example.org"))
	if wOpKey.Code != http.StatusForbidden {
		t.Errorf("operator setting fetch_allowed_hosts on key: want 403, got %d", wOpKey.Code)
	}

	// 5. Flare deploy with limits.fetch_allowed_hosts + limits.fetch_max_response_bytes
	store.SetDomain(&pb.DomainConfig{Domain: "example.org", Origin: "web"})
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("config", `{
		"id": "worker-1",
		"name": "Worker One",
		"domain": "example.org",
		"enabled": true,
		"routes": [{"path": "/api/*", "method": "GET", "priority": 1}],
		"limits": {
			"max_memory_bytes": 16777216,
			"fetch_allowed_hosts": ["api.example.org"],
			"fetch_max_response_bytes": 262144
		}
	}`)
	part, _ := mw.CreateFormFile("wasm", "worker.wasm")
	_, _ = part.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	_ = mw.Close()

	req := httptest.NewRequest("POST", "/api/v1/flares", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req = req.WithContext(admin.SetAuthInfo(req.Context(), *adminAuth()))
	wFlare := httptest.NewRecorder()
	routes.ServeHTTP(wFlare, req)
	if wFlare.Code != http.StatusCreated {
		t.Fatalf("POST flare: status=%d body=%s", wFlare.Code, wFlare.Body.String())
	}
	if !strings.Contains(wFlare.Body.String(), `"fetch_allowed_hosts":["api.example.org"]`) ||
		!strings.Contains(wFlare.Body.String(), `"fetch_max_response_bytes":262144`) {
		t.Errorf("flare response missing fetch limits: %s", wFlare.Body.String())
	}
}
