package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

func TestGetHaloConfig_Empty(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/halo", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.HaloConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Enabled {
		t.Error("expected disabled by default")
	}
	if len(resp.Users) != 0 {
		t.Errorf("expected 0 users, got %d", len(resp.Users))
	}
}

func TestGetHaloConfig_DomainNotFound(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/missing.com/halo", "", adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestGetHaloConfig_WithUsers_NoPasswordHash(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Enabled: true,
			Users: []*pb.HaloUser{
				{Username: "alice", PasswordHash: []byte("$2a$12$fakehash")},
				{Username: "bob", PasswordHash: []byte("$2a$12$fakehash2")},
			},
			ExcludePathPrefixes: []string{"/health"},
			CookieName:          "my_cookie",
			SessionTtlDays:      7,
		},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/halo", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.HaloConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.Enabled {
		t.Error("expected enabled")
	}
	if len(resp.Users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(resp.Users))
	}
	if resp.Users[0] != "alice" || resp.Users[1] != "bob" {
		t.Errorf("unexpected users: %v", resp.Users)
	}

	body := w.Body.String()
	if containsAny(body, "password_hash", "PasswordHash", "$2a$") {
		t.Error("response must not contain password hashes")
	}
}

func TestUpdateHaloConfig_EnableRequiresUsers(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	body := `{"enabled":true}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateHaloConfig_SetExcludePaths(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	body := `{"exclude_path_prefixes":["/health","/status"],"cookie_name":"__Host-halo-session","session_ttl_days":14}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.HaloConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.ExcludePathPrefixes) != 2 {
		t.Errorf("expected 2 paths, got %d", len(resp.ExcludePathPrefixes))
	}
	if resp.CookieName != "__Host-halo-session" {
		t.Errorf("cookie_name = %q, want __Host-halo-session", resp.CookieName)
	}
	if resp.SessionTTLDays != 14 {
		t.Errorf("session_ttl_days = %d, want 14", resp.SessionTTLDays)
	}
}

func TestUpdateHaloConfig_InvalidPathPrefix(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	tests := []struct {
		name string
		body string
	}{
		{"no slash prefix", `{"exclude_path_prefixes":["health"]}`},
		{"dot dot traversal", `{"exclude_path_prefixes":["/foo/../bar"]}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo", tc.body, adminAuth())
			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestUpdateHaloConfig_InvalidCookieName(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	body := `{"cookie_name":"bad-name"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo", body, adminAuth())
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateHaloConfig_EnableGeneratesSigningKey(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Users: []*pb.HaloUser{{Username: "alice", PasswordHash: []byte("hash")}},
		},
	})

	body := `{"enabled":true}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) == 0 {
		t.Fatal("no raft entries applied")
	}

	var dc pb.DomainConfig
	if err := proto.Unmarshal(entries[len(entries)-1].Payload, &dc); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if dc.Halo == nil || len(dc.Halo.CookieSigningKey) != 32 {
		t.Errorf("expected 32-byte signing key, got %d bytes", len(dc.Halo.GetCookieSigningKey()))
	}
}

func TestUpdateHaloConfig_ProxiesToLeader(t *testing.T) {
	h, store, _ := newTestAPIHandler(false)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo", `{}`, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestCreateHaloUser_Success(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	body := `{"username":"alice","password":"securepassword1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains/example.com/halo/users", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) == 0 {
		t.Fatal("no raft entries applied")
	}

	var dc pb.DomainConfig
	if err := proto.Unmarshal(entries[len(entries)-1].Payload, &dc); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if dc.Halo == nil || len(dc.Halo.Users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(dc.Halo.GetUsers()))
	}
	if dc.Halo.Users[0].Username != "alice" {
		t.Errorf("username = %q, want alice", dc.Halo.Users[0].Username)
	}
	if err := bcrypt.CompareHashAndPassword(dc.Halo.Users[0].PasswordHash, []byte("securepassword1")); err != nil {
		t.Errorf("bcrypt verify failed: %v", err)
	}
}

func TestCreateHaloUser_DuplicateUsername(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Users: []*pb.HaloUser{{Username: "alice", PasswordHash: []byte("hash")}},
		},
	})

	body := `{"username":"alice","password":"securepassword1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains/example.com/halo/users", body, adminAuth())

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateHaloUser_PasswordTooShort(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	body := `{"username":"alice","password":"short"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains/example.com/halo/users", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateHaloUser_MissingUsername(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	body := `{"password":"securepassword1"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains/example.com/halo/users", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteHaloUser_Success(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Users: []*pb.HaloUser{
				{Username: "alice", PasswordHash: []byte("hash1")},
				{Username: "bob", PasswordHash: []byte("hash2")},
			},
		},
	})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/domains/example.com/halo/users/alice", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	var dc pb.DomainConfig
	if err := proto.Unmarshal(entries[len(entries)-1].Payload, &dc); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if len(dc.Halo.Users) != 1 || dc.Halo.Users[0].Username != "bob" {
		t.Errorf("expected only bob remaining, got %+v", dc.Halo.Users)
	}
}

func TestDeleteHaloUser_NotFound(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo:   &pb.HaloConfig{},
	})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/domains/example.com/halo/users/ghost", "", adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateHaloUserPassword_Success(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	oldHash, _ := bcrypt.GenerateFromPassword([]byte("oldpassword12"), bcrypt.DefaultCost)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Users: []*pb.HaloUser{{Username: "alice", PasswordHash: oldHash}},
		},
	})

	body := `{"password":"newpassword123"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo/users/alice/password", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	var dc pb.DomainConfig
	if err := proto.Unmarshal(entries[len(entries)-1].Payload, &dc); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}

	if err := bcrypt.CompareHashAndPassword(dc.Halo.Users[0].PasswordHash, []byte("newpassword123")); err != nil {
		t.Errorf("new password bcrypt verify failed: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword(dc.Halo.Users[0].PasswordHash, []byte("oldpassword12")); err == nil {
		t.Error("old password should no longer match")
	}
}

func TestUpdateHaloUserPassword_UserNotFound(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo:   &pb.HaloConfig{},
	})

	body := `{"password":"newpassword123"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo/users/ghost/password", body, adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUpdateHaloUserPassword_TooShort(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Users: []*pb.HaloUser{{Username: "alice", PasswordHash: []byte("hash")}},
		},
	})

	body := `{"password":"short"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo/users/alice/password", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHaloEndpoints_RequireAuth(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})

	endpoints := []struct {
		method string
		path   string
	}{
		{"GET", "/api/v1/domains/example.com/halo"},
		{"PUT", "/api/v1/domains/example.com/halo"},
		{"POST", "/api/v1/domains/example.com/halo/users"},
		{"DELETE", "/api/v1/domains/example.com/halo/users/alice"},
		{"PUT", "/api/v1/domains/example.com/halo/users/alice/password"},
	}

	for _, ep := range endpoints {
		t.Run(ep.method+" "+ep.path, func(t *testing.T) {
			w := doRequest(t, h.Routes(), ep.method, ep.path, "", nil)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("expected 401, got %d", w.Code)
			}
		})
	}
}

func TestHaloEndpoints_RequireAdmin(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "10.0.0.1"})
	opAuth := operatorAuth("example.com")

	endpoints := []struct {
		method string
		path   string
		body   string
	}{
		{"GET", "/api/v1/domains/example.com/halo", ""},
		{"PUT", "/api/v1/domains/example.com/halo", `{}`},
		{"POST", "/api/v1/domains/example.com/halo/users", `{"username":"x","password":"securepassword1"}`},
		{"DELETE", "/api/v1/domains/example.com/halo/users/alice", ""},
		{"PUT", "/api/v1/domains/example.com/halo/users/alice/password", `{"password":"securepassword1"}`},
	}

	for _, ep := range endpoints {
		t.Run(ep.method+" "+ep.path, func(t *testing.T) {
			w := doRequest(t, h.Routes(), ep.method, ep.path, ep.body, opAuth)
			if w.Code != http.StatusForbidden {
				t.Errorf("expected 403, got %d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestUpdateHaloConfig_DisableThenEnable(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{
		Domain: "example.com",
		Origin: "10.0.0.1",
		Halo: &pb.HaloConfig{
			Enabled:          true,
			Users:            []*pb.HaloUser{{Username: "alice", PasswordHash: []byte("hash")}},
			CookieSigningKey: make([]byte, 32),
		},
	})

	w := doRequest(t, h.Routes(), "PUT", "/api/v1/domains/example.com/halo", `{"enabled":false}`, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("disable: expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.HaloConfigResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Enabled {
		t.Error("expected disabled after update")
	}
}
