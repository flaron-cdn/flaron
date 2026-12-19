package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

type mockTorController struct {
	mu           sync.Mutex
	keys         map[string]string // serviceID -> onionAddr
	activeNode   map[string]string
	obResolved   map[string][]string
	genSeq       int
	deleted      []string
	fleetStatus  admin.TorFleetStatus
	importErr    error
	fleetErr     error
	importSecret string
}

func newMockTorController() *mockTorController {
	return &mockTorController{
		keys:       make(map[string]string),
		activeNode: make(map[string]string),
		obResolved: make(map[string][]string),
	}
}

func (m *mockTorController) GenerateAndStoreKey(_ context.Context, svc *pb.OnionServiceConfig) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.genSeq++
	addr := fmt.Sprintf("examplegen%046d.onion", m.genSeq)
	m.keys[svc.Id] = addr
	m.activeNode[svc.Id] = "edge-eu-1"
	return addr, nil
}

func (m *mockTorController) ImportAndStoreKey(_ context.Context, svc *pb.OnionServiceConfig, rawOrB64 string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.importErr != nil {
		return "", m.importErr
	}
	if !strings.HasPrefix(rawOrB64, "ED25519-V3:") && len(rawOrB64) < 16 {
		return "", errors.New("malformed v3 secret key")
	}
	m.importSecret = rawOrB64
	addr := "examplevanity234567234567234567234567234567234567234567a.onion"
	m.keys[svc.Id] = addr
	m.activeNode[svc.Id] = "edge-eu-2"
	return addr, nil
}

func (m *mockTorController) HasKey(serviceID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.keys[serviceID]
	return ok
}

func (m *mockTorController) ActiveNodeID(serviceID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeNode[serviceID]
}

func (m *mockTorController) ResolveOnionBalanceNodes(svc *pb.OnionServiceConfig) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if svc == nil {
		return nil
	}
	if custom, ok := m.obResolved[svc.Id]; ok {
		cp := make([]string, len(custom))
		copy(cp, custom)
		return cp
	}
	if len(svc.OnionbalanceNodes) > 0 {
		cp := make([]string, len(svc.OnionbalanceNodes))
		copy(cp, svc.OnionbalanceNodes)
		return cp
	}
	return []string{"edge-eu-1", "edge-eu-2"}
}

func (m *mockTorController) DeleteKey(_ context.Context, serviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.keys, serviceID)
	delete(m.activeNode, serviceID)
	m.deleted = append(m.deleted, serviceID)
	return nil
}

func (m *mockTorController) FleetStatus(_ context.Context, _ string) (admin.TorFleetStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fleetErr != nil {
		return admin.TorFleetStatus{}, m.fleetErr
	}
	return m.fleetStatus, nil
}

func TestTor_Services_CRUD_KeySafety_And_Sovereignty422(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	mc := newMockTorController()
	h.SetTorController(mc)
	routes := h.Routes()
	seedSovereigntyFleet(store)

	// Operator cannot create an onion service (403)
	wOp := doRequest(t, routes, "POST", "/api/v1/tor/services", `{
		"id": "app-onion",
		"base_domain": "example.com",
		"key_mode": "generate"
	}`, operatorAuth("example.com"))
	if wOp.Code != http.StatusForbidden {
		t.Fatalf("operator POST /api/v1/tor/services: want 403, got %d", wOp.Code)
	}

	// Zero-compliant sovereignty policy returns 422 unless force_empty_fleet: true
	w422 := doRequest(t, routes, "POST", "/api/v1/tor/services", `{
		"id": "an-onion",
		"base_domain": "example.com",
		"key_mode": "generate",
		"sovereignty": {"mode": "allow", "continents": ["AN"]}
	}`, adminAuth())
	if w422.Code != http.StatusUnprocessableEntity || !strings.Contains(w422.Body.String(), `"compliant_count":0`) {
		t.Fatalf("zero-compliant onion service: want 422, got %d (%s)", w422.Code, w422.Body.String())
	}

	// Admin creates auto-generated v3 onion service
	wCreate := doRequest(t, routes, "POST", "/api/v1/tor/services", `{
		"id": "main-onion",
		"name": "Primary Example Onion",
		"base_domain": "example.com",
		"domain_aliases": {"media": "media.example.com"},
		"advertise_onion_location": true,
		"include_subdomains": true,
		"key_mode": "generate",
		"sovereignty": {"mode": "allow", "continents": ["EU"], "strict_cert_residency": true}
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/tor/services: status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}
	var created admin.OnionServiceDTO
	if err := json.Unmarshal(wCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.ID != "main-onion" || !created.HasKey || created.KeyVersion != 1 || created.ActiveNodeID != "edge-eu-1" {
		t.Fatalf("unexpected created DTO: %+v", created)
	}
	if created.EffectiveSovereignty == nil || created.EffectiveSovereignty.CompliantCount != 2 || created.EffectiveSovereignty.ExcludedCount != 2 {
		t.Fatalf("unexpected effective_sovereignty: %+v", created.EffectiveSovereignty)
	}

	// Apply Raft proposal into store
	var pbSvc pb.OnionServiceConfig
	if err := proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbSvc); err != nil {
		t.Fatalf("unmarshal proposed onion service: %v", err)
	}
	store.SetOnionService(&pbSvc)

	// Import vanity key: private_key_b64 is strictly write-only and NEVER leaked in responses
	const secretKey = "ED25519-V3:SUPERSECRETKEYMATERIALDOESNOTLEAK1234567890"
	wImport := doRequest(t, routes, "POST", "/api/v1/tor/services", fmt.Sprintf(`{
		"id": "vanity-onion",
		"name": "Vanity Example",
		"base_domain": "example.org",
		"key_mode": "import",
		"private_key_b64": %q
	}`, secretKey), adminAuth())
	if wImport.Code != http.StatusCreated {
		t.Fatalf("POST import: status=%d body=%s", wImport.Code, wImport.Body.String())
	}
	if strings.Contains(wImport.Body.String(), "SUPERSECRETKEYMATERIAL") || strings.Contains(wImport.Body.String(), "private_key") {
		t.Fatalf("private key material leaked in POST response: %s", wImport.Body.String())
	}
	var pbVanity pb.OnionServiceConfig
	_ = proto.Unmarshal(proposer.appliedEntries()[1].Payload, &pbVanity)
	store.SetOnionService(&pbVanity)

	// GET list & GET single never leak private key
	wList := doRequest(t, routes, "GET", "/api/v1/tor/services", "", operatorAuth("example.com"))
	if wList.Code != http.StatusOK {
		t.Fatalf("GET list: status=%d body=%s", wList.Code, wList.Body.String())
	}
	if strings.Contains(wList.Body.String(), "SUPERSECRETKEYMATERIAL") || strings.Contains(wList.Body.String(), "private_key") {
		t.Fatalf("private key leaked in GET list: %s", wList.Body.String())
	}
	var list []admin.OnionServiceDTO
	_ = json.Unmarshal(wList.Body.Bytes(), &list)
	if len(list) != 2 {
		t.Fatalf("want 2 services, got %d", len(list))
	}

	// Duplicate onion_address on import returns 409 Conflict and cleans up key
	wDupAddr := doRequest(t, routes, "POST", "/api/v1/tor/services", fmt.Sprintf(`{
		"id": "dup-vanity",
		"base_domain": "other.example.org",
		"key_mode": "import",
		"private_key_b64": %q
	}`, secretKey), adminAuth())
	if wDupAddr.Code != http.StatusConflict {
		t.Fatalf("duplicate onion_address: want 409, got %d (%s)", wDupAddr.Code, wDupAddr.Body.String())
	}
	if mc.HasKey("dup-vanity") {
		t.Fatalf("orphan key for dup-vanity was not cleaned up after 409")
	}

	// PUT metadata-only update preserves onion_address & key_version
	wUpdateMeta := doRequest(t, routes, "PUT", "/api/v1/tor/services/main-onion", `{
		"name": "Updated Primary Onion",
		"base_domain": "example.com",
		"rewrite_response_bodies": true
	}`, adminAuth())
	if wUpdateMeta.Code != http.StatusOK {
		t.Fatalf("PUT metadata: status=%d body=%s", wUpdateMeta.Code, wUpdateMeta.Body.String())
	}
	var updatedMeta admin.OnionServiceDTO
	_ = json.Unmarshal(wUpdateMeta.Body.Bytes(), &updatedMeta)
	if updatedMeta.OnionAddress != created.OnionAddress || updatedMeta.KeyVersion != 1 || !updatedMeta.RewriteResponseBodies {
		t.Fatalf("metadata PUT unexpectedly changed key: %+v", updatedMeta)
	}

	// PUT with key_mode: "generate" rotates key and increments key_version
	wRotate := doRequest(t, routes, "PUT", "/api/v1/tor/services/main-onion", `{
		"name": "Rotated Onion",
		"base_domain": "example.com",
		"key_mode": "generate"
	}`, adminAuth())
	if wRotate.Code != http.StatusOK {
		t.Fatalf("PUT rotate: status=%d body=%s", wRotate.Code, wRotate.Body.String())
	}
	var rotated admin.OnionServiceDTO
	_ = json.Unmarshal(wRotate.Body.Bytes(), &rotated)
	if rotated.KeyVersion != 2 || rotated.OnionAddress == created.OnionAddress {
		t.Fatalf("expected rotated address & key_version=2, got %+v", rotated)
	}

	// DELETE removes service and scrubs key
	wDel := doRequest(t, routes, "DELETE", "/api/v1/tor/services/main-onion", "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE: status=%d body=%s", wDel.Code, wDel.Body.String())
	}
	if mc.HasKey("main-onion") {
		t.Fatalf("key for main-onion was not scrubbed on DELETE")
	}
}

func TestTor_Status_Fanout_And_NilController(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	routes := h.Routes()
	seedSovereigntyFleet(store)
	store.SetEdgeNode(&pb.EdgeNode{
		Id:               "edge-eu-1",
		Location:         "Frankfurt",
		Country:          "DE",
		Continent:        "EU",
		TorOnionEligible: pb.TriState_TRI_STATE_ENABLED,
	})

	// Non-admin blocked on /api/v1/tor/status
	wOp := doRequest(t, routes, "GET", "/api/v1/tor/status", "", operatorAuth("example.com"))
	if wOp.Code != http.StatusForbidden {
		t.Fatalf("operator GET /api/v1/tor/status: want 403, got %d", wOp.Code)
	}

	// Nil TorController returns clean degraded status from store
	wNil := doRequest(t, routes, "GET", "/api/v1/tor/status?node=all", "", adminAuth())
	if wNil.Code != http.StatusOK {
		t.Fatalf("nil controller GET /api/v1/tor/status: status=%d body=%s", wNil.Code, wNil.Body.String())
	}
	var degraded admin.TorFleetStatus
	_ = json.Unmarshal(wNil.Body.Bytes(), &degraded)
	if !degraded.ExitListEnabled || degraded.TotalNodes != 4 || len(degraded.Nodes) != 4 {
		t.Fatalf("unexpected degraded fleet status: %+v", degraded)
	}

	// Wired TorController returns live status enriched with edge eligibility
	mc := newMockTorController()
	mc.fleetStatus = admin.TorFleetStatus{
		ExitListCount:    1250,
		ExitListUpdated:  "2026-12-18T10:00:00Z",
		ConnectedNodes:   1,
		TotalNodes:       1,
		ActiveOnionCount: 1,
		Nodes: []admin.TorNodeStatus{
			{
				NodeID:          "edge-eu-1",
				Connected:       true,
				TorVersion:      "0.4.8.12",
				SingleOnionMode: true,
				ExitListCount:   1250,
				ActiveServices: []admin.TorServiceStatus{
					{ID: "main-onion", OnionAddress: "example.onion", Active: true},
				},
			},
		},
	}
	h.SetTorController(mc)

	wLive := doRequest(t, routes, "GET", "/api/v1/tor/status?node=edge-eu-1", "", adminAuth())
	if wLive.Code != http.StatusOK {
		t.Fatalf("live GET /api/v1/tor/status: status=%d body=%s", wLive.Code, wLive.Body.String())
	}
	var live admin.TorFleetStatus
	_ = json.Unmarshal(wLive.Body.Bytes(), &live)
	if live.ConnectedNodes != 1 || len(live.Nodes) != 1 || live.Nodes[0].TorOnionEligible != "enabled" || !live.Nodes[0].SingleOnionMode {
		t.Fatalf("unexpected live TorFleetStatus: %+v", live)
	}
}

func TestTor_Shield_Edge_And_Settings_Fields(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	routes := h.Routes()
	seedSovereigntyFleet(store)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "web"})

	// 1. Shield Tor fields validation & round-trip
	wBadShield := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/shield", `{
		"enabled": true,
		"mode": "enforce",
		"tor_exit_policy": "explode"
	}`, adminAuth())
	if wBadShield.Code != http.StatusBadRequest {
		t.Fatalf("invalid tor_exit_policy: want 400, got %d", wBadShield.Code)
	}

	wBadDiff := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/shield", `{
		"enabled": true,
		"mode": "enforce",
		"tor_pow_difficulty": 40
	}`, adminAuth())
	if wBadDiff.Code != http.StatusBadRequest {
		t.Fatalf("invalid tor_pow_difficulty: want 400, got %d", wBadDiff.Code)
	}

	wShield := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/shield", `{
		"enabled": true,
		"mode": "enforce",
		"tor_exit_policy": "challenge",
		"tor_rfp_tolerance": true,
		"tor_pow_difficulty": 18,
		"tor_rate_limit_rpm": 60
	}`, adminAuth())
	if wShield.Code != http.StatusOK {
		t.Fatalf("PUT shield Tor fields: status=%d body=%s", wShield.Code, wShield.Body.String())
	}
	var sc admin.ShieldConfigResponse
	_ = json.Unmarshal(wShield.Body.Bytes(), &sc)
	if sc.TorExitPolicy != "challenge" || !sc.TorRFPTolerance || sc.TorPoWDifficulty != 18 || sc.TorRateLimitRPM != 60 {
		t.Fatalf("shield Tor fields mismatch: %+v", sc)
	}

	// 2. EdgeNode tor_onion_eligible round-trip
	wBadEdge := doRequest(t, routes, "PUT", "/api/v1/edges/edge-eu-1", `{"tor_onion_eligible":"maybe"}`, adminAuth())
	if wBadEdge.Code != http.StatusBadRequest {
		t.Fatalf("invalid tor_onion_eligible: want 400, got %d", wBadEdge.Code)
	}

	wEdge := doRequest(t, routes, "PUT", "/api/v1/edges/edge-eu-1", `{"tor_onion_eligible":"enabled"}`, adminAuth())
	if wEdge.Code != http.StatusOK {
		t.Fatalf("PUT edge tor_onion_eligible: status=%d body=%s", wEdge.Code, wEdge.Body.String())
	}
	var edge admin.EdgeResponse
	_ = json.Unmarshal(wEdge.Body.Bytes(), &edge)
	if edge.TorOnionEligible != "enabled" {
		t.Fatalf("edge tor_onion_eligible mismatch: %+v", edge)
	}

	// 3. GlobalSettings tor_exit_list_enabled & tor_exit_list_url round-trip
	wBadSet := doRequest(t, routes, "PUT", "/api/v1/settings", `{
		"tor_exit_list_enabled": "enabled",
		"tor_exit_list_url": "ftp://invalid.example.com/list"
	}`, adminAuth())
	if wBadSet.Code != http.StatusBadRequest {
		t.Fatalf("invalid tor_exit_list_url: want 400, got %d", wBadSet.Code)
	}

	wSet := doRequest(t, routes, "PUT", "/api/v1/settings", `{
		"tor_exit_list_enabled": "enabled",
		"tor_exit_list_url": "https://check.torproject.org/torbulkexitlist"
	}`, adminAuth())
	if wSet.Code != http.StatusOK {
		t.Fatalf("PUT settings Tor fields: status=%d body=%s", wSet.Code, wSet.Body.String())
	}
	var sr admin.SettingsResponse
	_ = json.Unmarshal(wSet.Body.Bytes(), &sr)
	if sr.TorExitListEnabled != "enabled" || sr.TorExitListURL != "https://check.torproject.org/torbulkexitlist" {
		t.Fatalf("settings Tor fields mismatch: %+v", sr)
	}
	if len(proposer.appliedEntries()) < 3 {
		t.Fatalf("expected >= 3 Raft proposals, got %d", len(proposer.appliedEntries()))
	}
}

func TestTor_OnionBalance_Validation_Persistence_And_Status(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	mc := newMockTorController()
	h.SetTorController(mc)
	routes := h.Routes()
	seedSovereigntyFleet(store)

	// Mark edge-ap-1 as tor_onion_eligible = disabled
	store.SetEdgeNode(&pb.EdgeNode{
		Id:               "edge-ap-1",
		Location:         "Tokyo",
		Country:          "JP",
		Continent:        "AS",
		TorOnionEligible: pb.TriState_TRI_STATE_DISABLED,
	})

	// 1. Unknown node -> 400
	wUnknown := doRequest(t, routes, "POST", "/api/v1/tor/services", `{
		"id": "ob-unknown",
		"base_domain": "example.com",
		"onionbalance_enabled": true,
		"onionbalance_nodes": ["edge-eu-1", "edge-ghost-9"]
	}`, adminAuth())
	if wUnknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown node in onionbalance_nodes: want 400, got %d (%s)", wUnknown.Code, wUnknown.Body.String())
	}

	// 2. More than 10 distinct nodes -> 400
	wTooMany := doRequest(t, routes, "POST", "/api/v1/tor/services", `{
		"id": "ob-toomany",
		"base_domain": "example.com",
		"onionbalance_enabled": true,
		"onionbalance_nodes": ["n1","n2","n3","n4","n5","n6","n7","n8","n9","n10","n11"]
	}`, adminAuth())
	if wTooMany.Code != http.StatusBadRequest {
		t.Fatalf(">10 nodes in onionbalance_nodes: want 400, got %d (%s)", wTooMany.Code, wTooMany.Body.String())
	}

	// 3. Ineligible node (tor_onion_eligible=disabled) -> 422
	wInelig := doRequest(t, routes, "POST", "/api/v1/tor/services", `{
		"id": "ob-inelig",
		"base_domain": "example.com",
		"onionbalance_enabled": true,
		"onionbalance_nodes": ["edge-eu-1", "edge-ap-1"]
	}`, adminAuth())
	if wInelig.Code != http.StatusUnprocessableEntity {
		t.Fatalf("ineligible node in onionbalance_nodes: want 422, got %d (%s)", wInelig.Code, wInelig.Body.String())
	}

	// 4. Sovereignty-excluded node -> 422
	wSov := doRequest(t, routes, "POST", "/api/v1/tor/services", `{
		"id": "ob-sov",
		"base_domain": "example.com",
		"sovereignty": {"mode": "allow", "continents": ["EU"]},
		"onionbalance_enabled": true,
		"onionbalance_nodes": ["edge-eu-1", "edge-na-1"]
	}`, adminAuth())
	if wSov.Code != http.StatusUnprocessableEntity {
		t.Fatalf("sovereignty-excluded node in onionbalance_nodes: want 422, got %d (%s)", wSov.Code, wSov.Body.String())
	}

	// 5. Valid create with duplicates -> deduplicated, persisted to Raft, effective_backend_nodes populated
	wCreate := doRequest(t, routes, "POST", "/api/v1/tor/services", `{
		"id": "ob-main",
		"base_domain": "example.com",
		"sovereignty": {"mode": "allow", "continents": ["EU"]},
		"onionbalance_enabled": true,
		"onionbalance_nodes": ["edge-eu-2", "edge-eu-1", "edge-eu-2"]
	}`, adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST ob-main: status=%d body=%s", wCreate.Code, wCreate.Body.String())
	}
	var created admin.OnionServiceDTO
	if err := json.Unmarshal(wCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal ob-main: %v", err)
	}
	if !created.OnionbalanceEnabled {
		t.Fatalf("expected onionbalance_enabled=true")
	}
	if len(created.OnionbalanceNodes) != 2 || created.OnionbalanceNodes[0] != "edge-eu-2" || created.OnionbalanceNodes[1] != "edge-eu-1" {
		t.Fatalf("expected deduplicated [edge-eu-2 edge-eu-1], got %v", created.OnionbalanceNodes)
	}
	if len(created.EffectiveBackendNodes) != 2 || created.EffectiveBackendNodes[0] != "edge-eu-2" {
		t.Fatalf("expected effective_backend_nodes populated, got %v", created.EffectiveBackendNodes)
	}

	var pbSvc pb.OnionServiceConfig
	if err := proto.Unmarshal(proposer.appliedEntries()[0].Payload, &pbSvc); err != nil {
		t.Fatalf("unmarshal Raft payload: %v", err)
	}
	if !pbSvc.OnionbalanceEnabled || len(pbSvc.OnionbalanceNodes) != 2 || pbSvc.OnionbalanceNodes[0] != "edge-eu-2" {
		t.Fatalf("Raft proto missing OnionBalance fields: %+v", &pbSvc)
	}
	store.SetOnionService(&pbSvc)

	// 6. PUT metadata-only preserves onionbalance_enabled and onionbalance_nodes
	wKeep := doRequest(t, routes, "PUT", "/api/v1/tor/services/ob-main", `{
		"name": "Renamed OB",
		"base_domain": "example.com",
		"sovereignty": {"mode": "allow", "continents": ["EU"]}
	}`, adminAuth())
	if wKeep.Code != http.StatusOK {
		t.Fatalf("PUT metadata-only: status=%d body=%s", wKeep.Code, wKeep.Body.String())
	}
	var kept admin.OnionServiceDTO
	_ = json.Unmarshal(wKeep.Body.Bytes(), &kept)
	if !kept.OnionbalanceEnabled || len(kept.OnionbalanceNodes) != 2 {
		t.Fatalf("expected PUT metadata-only to preserve OB config, got %+v", kept)
	}

	// 7. PUT with explicit empty onionbalance_nodes switches to auto-select top 4
	wAuto := doRequest(t, routes, "PUT", "/api/v1/tor/services/ob-main", `{
		"base_domain": "example.com",
		"sovereignty": {"mode": "allow", "continents": ["EU"]},
		"onionbalance_enabled": true,
		"onionbalance_nodes": []
	}`, adminAuth())
	if wAuto.Code != http.StatusOK {
		t.Fatalf("PUT auto backends: status=%d body=%s", wAuto.Code, wAuto.Body.String())
	}
	var autoDTO admin.OnionServiceDTO
	_ = json.Unmarshal(wAuto.Body.Bytes(), &autoDTO)
	if !autoDTO.OnionbalanceEnabled || len(autoDTO.OnionbalanceNodes) != 0 || len(autoDTO.EffectiveBackendNodes) != 2 {
		t.Fatalf("expected auto-selected effective_backend_nodes with empty onionbalance_nodes, got %+v", autoDTO)
	}

	// 8. PUT tightening sovereignty so retained pinned node becomes excluded -> 422
	wTight := doRequest(t, routes, "PUT", "/api/v1/tor/services/ob-main", `{
		"base_domain": "example.com",
		"sovereignty": {"mode": "allow", "countries": ["DE"]}
	}`, adminAuth())
	if wTight.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tightening sovereignty over retained pinned node: want 422, got %d (%s)", wTight.Code, wTight.Body.String())
	}

	// 9. GET /api/v1/tor/status surfaces ob_backend_address and onionbalance status
	mc.fleetStatus = admin.TorFleetStatus{
		ConnectedNodes:   1,
		TotalNodes:       1,
		ActiveOnionCount: 1,
		Nodes: []admin.TorNodeStatus{
			{
				NodeID:           "edge-eu-1",
				Connected:        true,
				OBBackendAddress: "backendexample234567234567234567234567234567234567234567.onion",
				ActiveServices: []admin.TorServiceStatus{
					{
						ID:           "ob-main",
						OnionAddress: created.OnionAddress,
						Active:       true,
						OnionBalance: &admin.TorOnionBalanceStatus{
							Mode:              "onionbalance",
							CoordinatorNodeID: "edge-eu-1",
							BackendCount:      2,
							HealthyBackends:   2,
							IntroPointCount:   6,
							LastPublishedAt:   "2026-12-19T00:00:00Z",
							Backends: []admin.TorOnionBalanceBackendStatus{
								{
									NodeID:         "edge-eu-1",
									BackendAddress: "backendexample234567234567234567234567234567234567234567.onion",
									Healthy:        true,
									IntroPoints:    3,
									LastFetchedAt:  "2026-12-19T00:00:00Z",
								},
							},
						},
					},
				},
			},
		},
	}
	wStatus := doRequest(t, routes, "GET", "/api/v1/tor/status?node=edge-eu-1", "", adminAuth())
	if wStatus.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/tor/status: status=%d body=%s", wStatus.Code, wStatus.Body.String())
	}
	var st admin.TorFleetStatus
	if err := json.Unmarshal(wStatus.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal fleet status: %v", err)
	}
	if len(st.Nodes) != 1 || st.Nodes[0].OBBackendAddress == "" || st.Nodes[0].ActiveServices[0].OnionBalance == nil {
		t.Fatalf("missing OnionBalance status fields: %+v", st)
	}
	obSt := st.Nodes[0].ActiveServices[0].OnionBalance
	if obSt.Mode != "onionbalance" || obSt.HealthyBackends != 2 || obSt.IntroPointCount != 6 || len(obSt.Backends) != 1 {
		t.Fatalf("unexpected OnionBalance status: %+v", obSt)
	}
}
