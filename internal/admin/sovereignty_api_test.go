package admin_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func seedSovereigntyFleet(store interface {
	SetEdgeNode(*pb.EdgeNode)
}) {
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu-1", Location: "Frankfurt", Country: "DE", Continent: "EU", PublicIp: "198.51.100.1"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu-2", Location: "Amsterdam", Country: "NL", Continent: "EU", PublicIp: "198.51.100.2"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-na-1", Location: "New York", Country: "US", Continent: "NA", PublicIp: "198.51.100.3"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-oc-1", Location: "Sydney", Country: "AU", Continent: "OC", PublicIp: "198.51.100.4"})
}

func TestSovereignty_Groups_CRUD_422_And_409(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()
	seedSovereigntyFleet(store)

	// Operator cannot create group
	wOp := doRequest(t, routes, "POST", "/api/v1/sovereignty/groups", `{
		"name": "No-US",
		"policy": {"mode": "deny", "countries": ["US"]}
	}`, operatorAuth("example.com"))
	if wOp.Code != http.StatusForbidden {
		t.Fatalf("operator create group: want 403, got %d", wOp.Code)
	}

	// Zero-compliant fleet blocked with 422 unless force_empty_fleet: true
	w422 := doRequest(t, routes, "POST", "/api/v1/sovereignty/groups", `{
		"name": "Antarctica Only",
		"policy": {"mode": "allow", "continents": ["AN"]}
	}`, adminAuth())
	if w422.Code != http.StatusUnprocessableEntity || !strings.Contains(w422.Body.String(), `"compliant_count":0`) {
		t.Fatalf("zero-compliant group: want 422, got %d (%s)", w422.Code, w422.Body.String())
	}

	// Admin creates valid group
	wCreate := doRequest(t, routes, "POST", "/api/v1/sovereignty/groups", `{
		"id": "eu-gdpr",
		"name": "EU Only (GDPR)",
		"description": "European PoPs only",
		"policy": {
			"mode": "allow",
			"continents": ["eu"],
			"strict_cert_residency": true,
			"strict_cache_residency": true,
			"blocked_http_status": 451,
			"fail_closed_unknown_geo": true
		}
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST group: status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}
	var created admin.SovereigntyPolicyGroupResponse
	_ = json.Unmarshal(wCreate.Body.Bytes(), &created)
	if created.ID != "eu-gdpr" || created.CompliantCount != 2 || created.ExcludedCount != 2 || created.TotalNodes != 4 {
		t.Errorf("created group summary mismatch: %+v", created)
	}

	var pbGrp pb.SovereigntyPolicyGroup
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbGrp)
	store.SetSovereigntyGroup(&pbGrp)

	// Bind to a zone & domain -> DELETE must return 409 Conflict with domains & zones
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.eu", PrimaryNs: "ns1.example.eu.", Serial: 1, SovereigntyGroupId: "eu-gdpr"})
	store.SetDomain(&pb.DomainConfig{Domain: "app.example.eu", Origin: "web", SovereigntyGroupId: "eu-gdpr"})

	wDelBusy := doRequest(t, routes, "DELETE", "/api/v1/sovereignty/groups/eu-gdpr", "", adminAuth())
	if wDelBusy.Code != http.StatusConflict || !strings.Contains(wDelBusy.Body.String(), "app.example.eu") || !strings.Contains(wDelBusy.Body.String(), "example.eu") {
		t.Fatalf("DELETE in-use group: want 409 with domains+zones, got %d (%s)", wDelBusy.Code, wDelBusy.Body.String())
	}

	// Unbind and DELETE succeeds
	store.DeleteDomain("app.example.eu")
	store.DeleteDNSZone("example.eu")
	wDelOK := doRequest(t, routes, "DELETE", "/api/v1/sovereignty/groups/eu-gdpr", "", adminAuth())
	if wDelOK.Code != http.StatusOK {
		t.Fatalf("DELETE unbound group: status=%d body=%s", wDelOK.Code, wDelOK.Body.String())
	}
}

func TestSovereignty_Preview_Warnings_And_WildcardOverlap(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	routes := h.Routes()
	seedSovereigntyFleet(store)
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-unknown", Location: "Lab", PublicIp: "198.51.100.9"})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com.", Serial: 1})
	store.SetDomain(&pb.DomainConfig{Domain: "*.example.com", Origin: "web", Wildcard: true})
	store.SetCertMeta(&pb.CertMetadata{Domain: "*.example.com", Sha256Fingerprint: []byte{1, 2, 3}})
	store.SetDomain(&pb.DomainConfig{Domain: "priv.example.com", Origin: "web"})

	// Preview single-node policy (SPOF warning) + wildcard overlap warning
	wPrev := doRequest(t, routes, "POST", "/api/v1/sovereignty/preview", `{
		"domain": "priv.example.com",
		"policy": {
			"mode": "allow",
			"countries": ["AU"],
			"strict_cert_residency": true,
			"strict_cache_residency": true,
			"fail_closed_unknown_geo": true
		}
	}`, adminAuth())
	if wPrev.Code != http.StatusOK {
		t.Fatalf("POST preview: status=%d body=%s", wPrev.Code, wPrev.Body.String())
	}
	var resp admin.SovereigntyPreviewResponse
	_ = json.Unmarshal(wPrev.Body.Bytes(), &resp)
	if resp.CompliantCount != 1 || resp.ExcludedCount != 4 || resp.HealthyCompliantCount != 1 {
		t.Errorf("preview counts mismatch: %+v", resp)
	}
	if resp.WildcardOverlapWarning == "" {
		t.Error("expected wildcard_overlap_warning for priv.example.com under unrestricted *.example.com")
	}
	if len(resp.Warnings) < 2 {
		t.Errorf("expected SPOF + unknown_geo warnings, got %+v", resp.Warnings)
	}

	// Preview zone inheritance lists affected_domains
	wZonePrev := doRequest(t, routes, "POST", "/api/v1/sovereignty/preview", `{
		"zone": "example.com",
		"policy": {"mode": "deny", "countries": ["US"], "fail_closed_unknown_geo": true}
	}`, adminAuth())
	if wZonePrev.Code != http.StatusOK {
		t.Fatalf("POST zone preview: status=%d body=%s", wZonePrev.Code, wZonePrev.Body.String())
	}
	var zResp admin.SovereigntyPreviewResponse
	_ = json.Unmarshal(wZonePrev.Body.Bytes(), &zResp)
	if zResp.CompliantCount != 3 || len(zResp.AffectedDomains) != 2 {
		t.Errorf("zone preview mismatch: compliant=%d affected=%v", zResp.CompliantCount, zResp.AffectedDomains)
	}
}

func TestSovereignty_Domain_Zone_Settings_Certs_And_RBAC(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()
	seedSovereigntyFleet(store)
	store.SetOrigin(&pb.OriginServer{Name: "web", Address: "192.0.2.10"})

	// 1. Zone PATCH with Deny US + strict cert residency
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.org", PrimaryNs: "ns1.example.org.", Serial: 1})
	wZone := doRequest(t, routes, "PATCH", "/api/v1/dns/zones/example.org", `{
		"sovereignty": {
			"mode": "deny",
			"countries": ["US"],
			"strict_cert_residency": true,
			"strict_cache_residency": true,
			"fail_closed_unknown_geo": true
		}
	}`, adminAuth())
	if wZone.Code != http.StatusOK {
		t.Fatalf("PATCH zone sovereignty: status=%d body=%s", wZone.Code, wZone.Body.String())
	}
	var zResp admin.ZoneResponse
	_ = json.Unmarshal(wZone.Body.Bytes(), &zResp)
	if zResp.EffectiveSovereignty == nil || zResp.EffectiveSovereignty.CompliantCount != 3 || zResp.EffectiveSovereignty.ExcludedCount != 1 {
		t.Errorf("zone effective_sovereignty mismatch: %+v", zResp.EffectiveSovereignty)
	}
	var pbZone pb.ZoneConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbZone)
	store.SetDNSZone(&pbZone)

	// 2. Domain inherits zone sovereignty automatically, and operator cannot override/opt-out!
	store.SetDomain(&pb.DomainConfig{Domain: "app.example.org", Origin: "web"})
	wGetDom := doRequest(t, routes, "GET", "/api/v1/domains/app.example.org", "", adminAuth())
	var dResp admin.DomainResponse
	_ = json.Unmarshal(wGetDom.Body.Bytes(), &dResp)
	if dResp.EffectiveSovereignty == nil || dResp.EffectiveSovereignty.Source != "zone" || dResp.EffectiveSovereignty.CompliantCount != 3 {
		t.Errorf("domain inherited effective_sovereignty mismatch: %+v", dResp.EffectiveSovereignty)
	}

	// Operator attempting to opt-out via unrestricted is blocked with 403
	wOpBypass := doRequest(t, routes, "PUT", "/api/v1/domains/app.example.org", `{
		"origin": "web",
		"sovereignty": {"mode": "unrestricted"}
	}`, operatorAuth("app.example.org"))
	if wOpBypass.Code != http.StatusForbidden {
		t.Errorf("operator sovereignty opt-out: want 403, got %d (%s)", wOpBypass.Code, wOpBypass.Body.String())
	}

	// 3. CertResponse includes key_residency badge for restricted domain
	store.SetCertMeta(&pb.CertMetadata{Domain: "app.example.org", Sha256Fingerprint: []byte{9, 8, 7}})
	wCert := doRequest(t, routes, "GET", "/api/v1/certs/app.example.org", "", adminAuth())
	if wCert.Code != http.StatusOK {
		t.Fatalf("GET cert: status=%d body=%s", wCert.Code, wCert.Body.String())
	}
	var cResp admin.CertResponse
	_ = json.Unmarshal(wCert.Body.Bytes(), &cResp)
	if cResp.KeyResidency == nil || !cResp.KeyResidency.Strict || cResp.KeyResidency.CompliantCount != 3 || cResp.KeyResidency.ExcludedCount != 1 {
		t.Errorf("cert key_residency mismatch: %+v", cResp.KeyResidency)
	}

	// 4. GlobalSettings default_sovereignty + 422 guard
	wSet422 := doRequest(t, routes, "PUT", "/api/v1/settings", `{
		"admin_email": "ops@example.org",
		"default_sovereignty": {"mode": "allow", "countries": ["AQ"]}
	}`, adminAuth())
	if wSet422.Code != http.StatusUnprocessableEntity {
		t.Errorf("settings zero-compliant guard: want 422, got %d", wSet422.Code)
	}
	wSetOK := doRequest(t, routes, "PUT", "/api/v1/settings", `{
		"admin_email": "ops@example.org",
		"default_sovereignty": {"mode": "deny", "countries": ["US"]}
	}`, adminAuth())
	if wSetOK.Code != http.StatusOK || !strings.Contains(wSetOK.Body.String(), `"default_sovereignty"`) {
		t.Fatalf("PUT settings default_sovereignty: status=%d body=%s", wSetOK.Code, wSetOK.Body.String())
	}
}
