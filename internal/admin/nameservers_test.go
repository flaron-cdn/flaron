package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestListNameserverGroups_Empty(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/nameservers", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var groups []admin.NameserverGroupResponse
	if err := json.Unmarshal(w.Body.Bytes(), &groups); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(groups) != 0 {
		t.Fatalf("expected 0 groups, got %d", len(groups))
	}
}

func TestCreateNameserverGroup_Success(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"name":"primary","nameservers":["ns1.example.net.","ns2.example.net."]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/nameservers", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.NameserverGroupResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Name != "primary" {
		t.Errorf("name = %q, want %q", resp.Name, "primary")
	}
	if len(resp.Nameservers) != 2 {
		t.Errorf("nameservers count = %d, want 2", len(resp.Nameservers))
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_NAMESERVER_GROUP_CHANGE {
		t.Fatalf("expected NAMESERVER_GROUP_CHANGE, got %v", entries[0].Type)
	}
}

func TestCreateNameserverGroup_MissingName(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"nameservers":["ns1.example.com."]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/nameservers", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateNameserverGroup_EmptyNameservers(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"name":"empty","nameservers":[]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/nameservers", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateNameserverGroup_Duplicate(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetNameserverGroup(&pb.NameserverGroup{Name: "existing", Nameservers: []string{"ns1.example.com."}})

	body := `{"name":"existing","nameservers":["ns1.other.com."]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/nameservers", body, adminAuth())

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateNameserverGroup_OperatorForbidden(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"name":"test","nameservers":["ns1.example.com."]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/nameservers", body, operatorAuth("example.com"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestGetNameserverGroup_Found(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetNameserverGroup(&pb.NameserverGroup{
		Name:        "primary",
		Nameservers: []string{"ns1.example.net.", "ns2.example.net."},
	})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", NameserverGroup: "primary", Serial: 1, PrimaryNs: "ns1.example.net."})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "other.net", Serial: 1, PrimaryNs: "ns1.other.net."})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/nameservers/primary", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.NameserverGroupDetailResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Name != "primary" {
		t.Errorf("name = %q, want %q", resp.Name, "primary")
	}
	if len(resp.Zones) != 1 || resp.Zones[0] != "example.com" {
		t.Errorf("zones = %v, want [example.com]", resp.Zones)
	}
}

func TestGetNameserverGroup_NotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/nameservers/nonexistent", "", adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateNameserverGroup_PropagatesNSToZones(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetNameserverGroup(&pb.NameserverGroup{
		Name:        "myns",
		Nameservers: []string{"ns1.old.com."},
	})
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:            "example.com",
		NameserverGroup: "myns",
		Serial:          5,
		PrimaryNs:       "ns1.old.com.",
		Nameservers:     []string{"ns1.old.com."},
	})

	body := `{"nameservers":["ns1.new.com.","ns2.new.com."]}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/nameservers/myns", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Should have 2 raft entries: group update + zone propagation
	entries := proposer.appliedEntries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 raft entries (group + zone), got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_NAMESERVER_GROUP_CHANGE {
		t.Errorf("entry[0] type = %v, want NAMESERVER_GROUP_CHANGE", entries[0].Type)
	}
	if entries[1].Type != pb.EntryType_DNS_ZONE_CHANGE {
		t.Errorf("entry[1] type = %v, want DNS_ZONE_CHANGE", entries[1].Type)
	}
}

func TestUpdateNameserverGroup_NotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"nameservers":["ns1.example.com."]}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/nameservers/nonexistent", body, adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateNameserverGroup_EmptyNameservers(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetNameserverGroup(&pb.NameserverGroup{Name: "test", Nameservers: []string{"ns1.example.com."}})

	body := `{"nameservers":[]}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/nameservers/test", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteNameserverGroup_Success(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetNameserverGroup(&pb.NameserverGroup{Name: "unused", Nameservers: []string{"ns1.example.com."}})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/nameservers/unused", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_NAMESERVER_GROUP_CHANGE {
		t.Fatalf("expected NAMESERVER_GROUP_CHANGE, got %v", entries[0].Type)
	}
}

func TestDeleteNameserverGroup_InUse(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetNameserverGroup(&pb.NameserverGroup{Name: "active", Nameservers: []string{"ns1.example.com."}})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", NameserverGroup: "active", Serial: 1, PrimaryNs: "ns1.example.com."})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/nameservers/active", "", adminAuth())

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteNameserverGroup_NotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/nameservers/ghost", "", adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateNameserverGroup_NonLeader_Returns307(t *testing.T) {
	h, _, _ := newTestAPIHandler(false)

	body := `{"name":"test","nameservers":["ns1.example.com."]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/nameservers", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d: %s", w.Code, w.Body.String())
	}
}

func TestListNameserverGroups_NoAuth_Returns401(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/nameservers", "", nil)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}
