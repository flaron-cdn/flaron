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

func TestListKeys_AdminSeesAll(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret1234567890"), bcrypt.MinCost)
	store.SetAPIKey(&pb.APIKey{KeyId: "key1", KeyHash: hash, Owner: "admin"})
	store.SetAPIKey(&pb.APIKey{KeyId: "key2", KeyHash: hash, Owner: "bob"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/keys", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var keys []admin.APIKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keys))
	}
}

func TestListKeys_OperatorSeesOwnOnly(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret1234567890"), bcrypt.MinCost)
	store.SetAPIKey(&pb.APIKey{KeyId: "key1", KeyHash: hash, Owner: "admin"})
	store.SetAPIKey(&pb.APIKey{KeyId: "key2", KeyHash: hash, Owner: "operator"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/keys", "", operatorAuth("example.com"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var keys []admin.APIKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Owner != "operator" {
		t.Errorf("expected owner 'operator', got %q", keys[0].Owner)
	}
}

func TestCreateKey_ReturnsPlaintextOnce(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"description":"CI deploy key"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/keys", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.CreateAPIKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.PlaintextKey == "" {
		t.Fatal("expected non-empty plaintext key")
	}
	if resp.KeyID == "" {
		t.Fatal("expected non-empty key_id")
	}
	if resp.Owner != "admin" {
		t.Errorf("expected owner 'admin', got %q", resp.Owner)
	}
	if resp.Description != "CI deploy key" {
		t.Errorf("expected description 'CI deploy key', got %q", resp.Description)
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_API_KEY_CHANGE {
		t.Fatalf("expected API_KEY_CHANGE, got %v", entries[0].Type)
	}
}

func TestCreateKey_NoAuth_Returns401(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "POST", "/api/v1/keys", `{"description":"test"}`, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestDeleteKey_OwnerCanRevoke(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret1234567890"), bcrypt.MinCost)
	store.SetAPIKey(&pb.APIKey{KeyId: "mykey", KeyHash: hash, Owner: "operator"})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/keys/mykey", "", operatorAuth("example.com"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
}

func TestDeleteKey_AdminCanRevokeAnyone(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret1234567890"), bcrypt.MinCost)
	store.SetAPIKey(&pb.APIKey{KeyId: "bobkey", KeyHash: hash, Owner: "bob"})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/keys/bobkey", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteKey_OperatorCannotRevokeOthers(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret1234567890"), bcrypt.MinCost)
	store.SetAPIKey(&pb.APIKey{KeyId: "adminkey", KeyHash: hash, Owner: "admin"})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/keys/adminkey", "", operatorAuth("example.com"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteKey_NotFound_Returns404(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/keys/nonexistent", "", adminAuth())
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestCreateKey_WithScopes(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"description":"CI key","scopes":["read","write"]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/keys", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.CreateAPIKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Scopes) != 2 {
		t.Fatalf("expected 2 scopes, got %d", len(resp.Scopes))
	}
	if resp.Scopes[0] != "read" || resp.Scopes[1] != "write" {
		t.Errorf("scopes = %v, want [read write]", resp.Scopes)
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}

	var applied pb.APIKey
	if err := proto.Unmarshal(entries[0].Payload, &applied); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if len(applied.Scopes) != 2 {
		t.Fatalf("raft payload scopes len = %d", len(applied.Scopes))
	}
	if applied.Scopes[0] != pb.APIKeyScope_SCOPE_READ || applied.Scopes[1] != pb.APIKeyScope_SCOPE_WRITE {
		t.Errorf("raft payload scopes = %v", applied.Scopes)
	}
}

func TestCreateKey_InvalidScope(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"description":"bad","scopes":["read","superadmin"]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/keys", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestListKeys_ShowsScopes(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret1234567890"), bcrypt.MinCost)
	store.SetAPIKey(&pb.APIKey{
		KeyId:   "key1",
		KeyHash: hash,
		Owner:   "admin",
		Scopes:  []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_ADMIN},
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/keys", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var keys []admin.APIKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if len(keys[0].Scopes) != 2 {
		t.Fatalf("expected 2 scopes, got %d", len(keys[0].Scopes))
	}
	if keys[0].Scopes[0] != "read" || keys[0].Scopes[1] != "admin" {
		t.Errorf("scopes = %v, want [read admin]", keys[0].Scopes)
	}
}

func TestKeyResponse_DoesNotLeakHash(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret1234567890"), bcrypt.MinCost)
	store.SetAPIKey(&pb.APIKey{KeyId: "key1", KeyHash: hash, Owner: "admin"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/keys", "", adminAuth())

	body := w.Body.String()
	if containsAny(body, "key_hash", "KeyHash") {
		t.Fatal("response must not contain key hash")
	}
}
