package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestCreateDomain_AllFields(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{
		"domain": "example.com",
		"origin": "web1",
		"websocket": true,
		"waf_enabled": true,
		"waf_paranoia_level": 3,
		"waf_detection_only": true,
		"cache_enabled": true,
		"probe_inject": true,
		"probe_inject_exclude_prefixes": ["/api", "/health"],
		"max_body_bytes": 5242880,
		"ipv6_preferred": true,
		"redirect_to": "https://www.example.com",
		"extra_ports": [{"port": 8443, "protocol": "https"}, {"port": 8080}],
		"health_check": {"path": "/health", "interval_seconds": 30, "timeout_seconds": 5, "failure_threshold": 3},
		"allowed_edges": ["node-1"]
	}`

	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if resp.Domain != "example.com" {
		t.Errorf("domain = %q", resp.Domain)
	}
	if resp.WafParanoiaLevel != 3 {
		t.Errorf("waf_paranoia_level = %d, want 3", resp.WafParanoiaLevel)
	}
	if !resp.WafDetectionOnly {
		t.Error("waf_detection_only should be true")
	}
	if resp.MaxBodyBytes != 5242880 {
		t.Errorf("max_body_bytes = %d, want 5242880", resp.MaxBodyBytes)
	}
	if !resp.Ipv6Preferred {
		t.Error("ipv6_preferred should be true")
	}
	if resp.RedirectTo != "https://www.example.com" {
		t.Errorf("redirect_to = %q", resp.RedirectTo)
	}
	if len(resp.ProbeInjectExcludePrefixes) != 2 {
		t.Fatalf("probe_inject_exclude_prefixes len = %d, want 2", len(resp.ProbeInjectExcludePrefixes))
	}
	if resp.ProbeInjectExcludePrefixes[0] != "/api" || resp.ProbeInjectExcludePrefixes[1] != "/health" {
		t.Errorf("probe_inject_exclude_prefixes = %v", resp.ProbeInjectExcludePrefixes)
	}
	if len(resp.ExtraPorts) != 2 {
		t.Fatalf("extra_ports len = %d, want 2", len(resp.ExtraPorts))
	}
	if resp.ExtraPorts[0].Port != 8443 || resp.ExtraPorts[0].Protocol != "https" {
		t.Errorf("extra_ports[0] = %+v", resp.ExtraPorts[0])
	}
	if resp.ExtraPorts[1].Port != 8080 {
		t.Errorf("extra_ports[1] = %+v", resp.ExtraPorts[1])
	}
	if resp.HealthCheck == nil {
		t.Fatal("health_check should not be nil")
	}
	if resp.HealthCheck.Path != "/health" || resp.HealthCheck.IntervalSeconds != 30 ||
		resp.HealthCheck.TimeoutSeconds != 5 || resp.HealthCheck.FailureThreshold != 3 {
		t.Errorf("health_check = %+v", resp.HealthCheck)
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_CONFIG_UPDATE {
		t.Fatalf("expected CONFIG_UPDATE, got %v", entries[0].Type)
	}

	var applied pb.DomainConfig
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal raft payload: %v", err)
	}
	if applied.WafParanoiaLevel != 3 {
		t.Errorf("raft payload waf_paranoia_level = %d", applied.WafParanoiaLevel)
	}
	if applied.MaxBodyBytes != 5242880 {
		t.Errorf("raft payload max_body_bytes = %d", applied.MaxBodyBytes)
	}
	if applied.RedirectTo != "https://www.example.com" {
		t.Errorf("raft payload redirect_to = %q", applied.RedirectTo)
	}
	if !applied.Ipv6Preferred {
		t.Error("raft payload ipv6_preferred should be true")
	}
	if len(applied.ExtraPorts) != 2 {
		t.Fatalf("raft payload extra_ports len = %d", len(applied.ExtraPorts))
	}
	if applied.HealthCheck == nil || applied.HealthCheck.Path != "/health" {
		t.Errorf("raft payload health_check = %+v", applied.HealthCheck)
	}
}

func TestCreateDomain_WildcardAutoDetected(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"domain": "*.example.com", "origin": "web1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.Wildcard {
		t.Error("wildcard should be true for *.example.com")
	}

	entries := proposer.appliedEntries()
	var applied pb.DomainConfig
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if !applied.Wildcard {
		t.Error("raft payload wildcard should be true")
	}
}

func TestCreateDomain_NonWildcard(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"domain": "example.com", "origin": "web1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Wildcard {
		t.Error("wildcard should be false for example.com")
	}
}

func TestGetDomain_ReturnsAllFields(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain:                     "example.com",
		Origin:                     "web1",
		WafParanoiaLevel:           2,
		WafDetectionOnly:           true,
		MaxBodyBytes:               1048576,
		Ipv6Preferred:              true,
		RedirectTo:                 "https://www.example.com",
		Wildcard:                   false,
		ProbeInjectExcludePrefixes: []string{"/static"},
		ExtraPorts:                 []*pb.ExtraPort{{Port: 8443, Protocol: "https"}},
		HealthCheck:                &pb.HealthCheckConfig{Path: "/hz", IntervalSeconds: 10, TimeoutSeconds: 3, FailureThreshold: 2},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.WafParanoiaLevel != 2 {
		t.Errorf("waf_paranoia_level = %d", resp.WafParanoiaLevel)
	}
	if resp.RedirectTo != "https://www.example.com" {
		t.Errorf("redirect_to = %q", resp.RedirectTo)
	}
	if resp.MaxBodyBytes != 1048576 {
		t.Errorf("max_body_bytes = %d", resp.MaxBodyBytes)
	}
	if len(resp.ExtraPorts) != 1 || resp.ExtraPorts[0].Port != 8443 {
		t.Errorf("extra_ports = %+v", resp.ExtraPorts)
	}
	if resp.HealthCheck == nil || resp.HealthCheck.Path != "/hz" {
		t.Errorf("health_check = %+v", resp.HealthCheck)
	}
}

func TestCreateDomain_RedirectStatus(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{
		"domain": "www.example.com",
		"redirect_to": "example.com",
		"redirect_status": 302
	}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.RedirectStatus != 302 {
		t.Errorf("redirect_status = %d, want 302", resp.RedirectStatus)
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}

	var applied pb.DomainConfig
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal raft payload: %v", err)
	}
	if applied.RedirectStatus != 302 {
		t.Errorf("raft payload redirect_status = %d, want 302", applied.RedirectStatus)
	}
}

func TestGetDomain_RedirectStatus(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain:         "www.example.com",
		RedirectTo:     "example.com",
		RedirectStatus: 308,
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/www.example.com", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.RedirectStatus != 308 {
		t.Errorf("redirect_status = %d, want 308", resp.RedirectStatus)
	}
}

func TestCreateDomain_RedirectStatus_DefaultsZero(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{
		"domain": "www.example.com",
		"redirect_to": "example.com"
	}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.RedirectStatus != 0 {
		t.Errorf("redirect_status = %d, want 0 (omitted defaults to zero)", resp.RedirectStatus)
	}
}

func TestGetDomain_NotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/nonexistent.com", "", adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestGetDomain_OperatorAccessDenied(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "forbidden.com", Origin: "web1"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/forbidden.com", "", operatorAuth("example.com"))

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestUpdateDomain_Success(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "web1"})

	body := `{
		"origin": "web2",
		"waf_enabled": true,
		"waf_paranoia_level": 4,
		"max_body_bytes": 2097152,
		"health_check": {"path": "/ready", "interval_seconds": 15, "timeout_seconds": 3, "failure_threshold": 5}
	}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Origin != "web2" {
		t.Errorf("origin = %q, want web2", resp.Origin)
	}
	if resp.WafParanoiaLevel != 4 {
		t.Errorf("waf_paranoia_level = %d, want 4", resp.WafParanoiaLevel)
	}
	if resp.MaxBodyBytes != 2097152 {
		t.Errorf("max_body_bytes = %d", resp.MaxBodyBytes)
	}
	if resp.HealthCheck == nil || resp.HealthCheck.FailureThreshold != 5 {
		t.Errorf("health_check = %+v", resp.HealthCheck)
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 || entries[0].Type != pb.EntryType_CONFIG_UPDATE {
		t.Fatalf("expected 1 CONFIG_UPDATE, got %d entries", len(entries))
	}

	var applied pb.DomainConfig
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if applied.Domain != "example.com" {
		t.Errorf("raft payload domain = %q, want example.com (path takes precedence)", applied.Domain)
	}
}

func TestUpdateDomain_NotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	body := `{"origin": "web1"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/nonexistent.com", body, adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestUpdateDomain_NonLeader(t *testing.T) {
	h, store, _ := newTestAPIHandler(false)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "web1"})

	body := `{"origin": "web2"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestListDomains_ReturnsNewFields(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain:           "a.com",
		Origin:           "web1",
		WafParanoiaLevel: 2,
		MaxBodyBytes:     1024,
		Wildcard:         true,
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var domains []admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &domains); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(domains) != 1 {
		t.Fatalf("expected 1 domain, got %d", len(domains))
	}
	if domains[0].WafParanoiaLevel != 2 {
		t.Errorf("waf_paranoia_level = %d", domains[0].WafParanoiaLevel)
	}
	if domains[0].MaxBodyBytes != 1024 {
		t.Errorf("max_body_bytes = %d", domains[0].MaxBodyBytes)
	}
	if !domains[0].Wildcard {
		t.Error("wildcard should be true")
	}
}
