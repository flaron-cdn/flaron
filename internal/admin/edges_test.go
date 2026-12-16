package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestListEdges_ReturnsAllNodes(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-syd", Location: "Sydney", PublicIp: "1.2.3.4", Continent: "OC", Country: "AU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-nyc", Location: "New York", PublicIp: "5.6.7.8", PublicIpv6: "2001:db8::1", Continent: "NA", Country: "US"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/edges", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var edges []admin.EdgeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &edges); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(edges) != 2 {
		t.Fatalf("expected 2 edges, got %d", len(edges))
	}
}

func TestListEdges_EmptyReturnsEmptyArray(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/edges", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var edges []admin.EdgeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &edges); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(edges) != 0 {
		t.Fatalf("expected 0 edges, got %d", len(edges))
	}
}

func TestListEdges_OperatorCanView(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-1", PublicIp: "1.2.3.4"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/edges", "", operatorAuth("*"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestListEdges_IncludesRaftAddress(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-syd", PublicIp: "1.2.3.4", RaftAddress: "10.0.0.1:4647"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/edges", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var edges []admin.EdgeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &edges); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(edges) != 1 {
		t.Fatalf("expected 1 edge, got %d", len(edges))
	}
	if edges[0].RaftAddress != "10.0.0.1:4647" {
		t.Errorf("raft_address = %q, want 10.0.0.1:4647", edges[0].RaftAddress)
	}
}

func TestListEdges_NoAuth_Returns401(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/edges", "", nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}
