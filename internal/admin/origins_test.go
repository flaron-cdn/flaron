package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestListOrigins_Empty(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	w := doRequest(t, h.Routes(), "GET", "/api/v1/origins", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var origins []admin.OriginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &origins); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(origins) != 0 {
		t.Fatalf("expected 0 origins, got %d", len(origins))
	}
}

func TestCreateOrigin_Success(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"name":"web1","address":"10.0.0.1","port":8080,"tls":true}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/origins", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.OriginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Name != "web1" || resp.Address != "10.0.0.1" || resp.Port != 8080 || !resp.TLS {
		t.Errorf("unexpected response: %+v", resp)
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_ORIGIN_UPDATE {
		t.Fatalf("expected ORIGIN_UPDATE, got %v", entries[0].Type)
	}

	var applied pb.OriginServer
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if applied.Name != "web1" || applied.Address != "10.0.0.1" || applied.Port != 8080 {
		t.Errorf("unexpected raft payload: name=%q addr=%q port=%d", applied.Name, applied.Address, applied.Port)
	}
}

func TestCreateOrigin_MissingName(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	body := `{"address":"10.0.0.1","port":80}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/origins", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestCreateOrigin_MissingAddress(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	body := `{"name":"web1","port":80}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/origins", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestCreateOrigin_Duplicate(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web1", Address: "10.0.0.1"})

	body := `{"name":"web1","address":"10.0.0.2"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/origins", body, adminAuth())

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d", w.Code)
	}
}

func TestCreateOrigin_OperatorForbidden(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	body := `{"name":"web1","address":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/origins", body, operatorAuth("example.com"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestGetOrigin_Found(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web1", Address: "10.0.0.1", Port: 443, Tls: true})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/origins/web1", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp admin.OriginDetailResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Name != "web1" || resp.Address != "10.0.0.1" || resp.Port != 443 || !resp.TLS {
		t.Errorf("unexpected response: %+v", resp)
	}
}

func TestGetOrigin_NotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	w := doRequest(t, h.Routes(), "GET", "/api/v1/origins/nonexistent", "", adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestGetOrigin_ShowsReferencingDomains(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web1", Address: "10.0.0.1", Port: 80})
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "web1"})
	store.SetDomain(&pb.DomainConfig{Domain: "other.com", Origin: "web2"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/origins/web1", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp admin.OriginDetailResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Domains) != 1 || resp.Domains[0] != "example.com" {
		t.Errorf("expected domains [example.com], got %v", resp.Domains)
	}
}

func TestUpdateOrigin_Success(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web1", Address: "10.0.0.1", Port: 80})

	body := `{"address":"10.0.0.2","port":443,"tls":true}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/origins/web1", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}

	var applied pb.OriginServer
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if applied.Name != "web1" || applied.Address != "10.0.0.2" || applied.Port != 443 || !applied.Tls {
		t.Errorf("unexpected payload: name=%q addr=%q port=%d tls=%v", applied.Name, applied.Address, applied.Port, applied.Tls)
	}
}

func TestUpdateOrigin_NotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	body := `{"address":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/origins/nonexistent", body, adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestUpdateOrigin_MissingAddress(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web1", Address: "10.0.0.1"})

	body := `{"port":443}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/origins/web1", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestDeleteOrigin_Success(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web1", Address: "10.0.0.1"})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/origins/web1", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}

	var applied pb.OriginServer
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if applied.Name != "web1" || applied.Address != "" {
		t.Errorf("expected empty address for delete, got name=%q addr=%q", applied.Name, applied.Address)
	}
}

func TestDeleteOrigin_InUse(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web1", Address: "10.0.0.1"})
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "web1"})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/origins/web1", "", adminAuth())

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteOrigin_NotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/origins/nonexistent", "", adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestCreateOrigin_NonLeader_Returns307(t *testing.T) {
	h, _, _ := newTestAPIHandler(false)
	body := `{"name":"web1","address":"10.0.0.1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/origins", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestCreateOrigin_WithSNIHostname(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"name":"web-sni","address":"10.0.0.1","port":443,"tls":true,"sni_hostname":"backend.internal"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/origins", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.OriginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.SNIHostname != "backend.internal" {
		t.Errorf("sni_hostname = %q, want backend.internal", resp.SNIHostname)
	}

	entries := proposer.appliedEntries()
	var applied pb.OriginServer
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if applied.SniHostname != "backend.internal" {
		t.Errorf("raft payload sni_hostname = %q", applied.SniHostname)
	}
}

func TestGetOrigin_IncludesSNIHostname(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web-sni", Address: "10.0.0.1", Port: 443, Tls: true, SniHostname: "origin.internal"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/origins/web-sni", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp admin.OriginDetailResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.SNIHostname != "origin.internal" {
		t.Errorf("sni_hostname = %q, want origin.internal", resp.SNIHostname)
	}
}

func TestUpdateOrigin_WithSNIHostname(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web1", Address: "10.0.0.1", Port: 80})

	body := `{"address":"10.0.0.2","port":443,"tls":true,"sni_hostname":"new.internal"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/origins/web1", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.OriginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.SNIHostname != "new.internal" {
		t.Errorf("sni_hostname = %q", resp.SNIHostname)
	}

	entries := proposer.appliedEntries()
	var applied pb.OriginServer
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if applied.SniHostname != "new.internal" {
		t.Errorf("raft payload sni_hostname = %q", applied.SniHostname)
	}
}

func TestCreateOrigin_WithMultipleAddresses(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{
		"name":"web-multi",
		"address":"10.0.0.1",
		"port":443,
		"tls":true,
		"ipv4_addresses":["10.0.0.1","10.0.0.2"],
		"ipv6_addresses":["2001:db8::1","2001:db8::2"]
	}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/origins", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.OriginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.IPv4Addresses) != 2 {
		t.Errorf("ipv4_addresses len = %d, want 2", len(resp.IPv4Addresses))
	}
	if len(resp.IPv6Addresses) != 2 {
		t.Errorf("ipv6_addresses len = %d, want 2", len(resp.IPv6Addresses))
	}

	entries := proposer.appliedEntries()
	var applied pb.OriginServer
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if len(applied.Ipv4Addresses) != 2 || applied.Ipv4Addresses[0] != "10.0.0.1" {
		t.Errorf("raft payload ipv4_addresses = %v", applied.Ipv4Addresses)
	}
	if len(applied.Ipv6Addresses) != 2 || applied.Ipv6Addresses[0] != "2001:db8::1" {
		t.Errorf("raft payload ipv6_addresses = %v", applied.Ipv6Addresses)
	}
}

func TestGetOrigin_ReturnsMultipleAddresses(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{
		Name:          "web-multi",
		Address:       "10.0.0.1",
		Port:          443,
		Tls:           true,
		Ipv4Addresses: []string{"10.0.0.1", "10.0.0.2"},
		Ipv6Addresses: []string{"2001:db8::1"},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/origins/web-multi", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp admin.OriginDetailResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.IPv4Addresses) != 2 {
		t.Errorf("ipv4_addresses len = %d, want 2", len(resp.IPv4Addresses))
	}
	if len(resp.IPv6Addresses) != 1 || resp.IPv6Addresses[0] != "2001:db8::1" {
		t.Errorf("ipv6_addresses = %v", resp.IPv6Addresses)
	}
}

func TestListOrigins_NoAuth_Returns401(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	w := doRequest(t, h.Routes(), "GET", "/api/v1/origins", "", nil)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}
