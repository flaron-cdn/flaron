package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestGetGeoRouting_Empty(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/georouting", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.GeoRoutingResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Rules) != 0 {
		t.Errorf("rules should be empty, got %d", len(resp.Rules))
	}
}

func TestGetGeoRouting_Populated(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetGeoRouting(&pb.GeoRoutingConfig{
		DefaultDatacenter: "us-east-1",
		Rules: []*pb.GeoRoutingRule{
			{Continent: "EU", Datacenter: "eu-west-1", Priority: 10},
			{Country: "AU", Datacenter: "ap-southeast-2", Priority: 20},
		},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/georouting", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp admin.GeoRoutingResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.DefaultDatacenter != "us-east-1" {
		t.Errorf("default_datacenter = %q", resp.DefaultDatacenter)
	}
	if len(resp.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(resp.Rules))
	}
	if resp.Rules[0].Continent != "EU" || resp.Rules[0].Datacenter != "eu-west-1" {
		t.Errorf("rule[0] = %+v", resp.Rules[0])
	}
	if resp.Rules[1].Country != "AU" || resp.Rules[1].Priority != 20 {
		t.Errorf("rule[1] = %+v", resp.Rules[1])
	}
}

func TestUpdateGeoRouting_Success(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{
		"default_datacenter": "us-west-2",
		"rules": [
			{"continent": "AS", "datacenter": "ap-northeast-1", "priority": 10},
			{"country": "NZ", "datacenter": "ap-southeast-2", "priority": 5}
		]
	}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/georouting", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.GeoRoutingResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.DefaultDatacenter != "us-west-2" {
		t.Errorf("default_datacenter = %q", resp.DefaultDatacenter)
	}
	if len(resp.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(resp.Rules))
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != admin.GeoRoutingEntryType {
		t.Fatalf("expected entry type %d, got %v", admin.GeoRoutingEntryType, entries[0].Type)
	}

	var applied pb.GeoRoutingConfig
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if applied.DefaultDatacenter != "us-west-2" || len(applied.Rules) != 2 {
		t.Errorf("raft payload: dc=%q rules=%d", applied.DefaultDatacenter, len(applied.Rules))
	}
}

func TestUpdateGeoRouting_OperatorDenied(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	body := `{"default_datacenter":"us-east-1"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/georouting", body, operatorAuth("*"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestUpdateGeoRouting_NonLeader(t *testing.T) {
	h, _, _ := newTestAPIHandler(false)
	body := `{"default_datacenter":"us-east-1"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/georouting", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestGetGeoRouting_OperatorDenied(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	w := doRequest(t, h.Routes(), "GET", "/api/v1/georouting", "", operatorAuth("*"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}
