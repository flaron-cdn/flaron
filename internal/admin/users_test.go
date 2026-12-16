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

func TestListUsers_AdminOnly(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("longpassword123"), bcrypt.MinCost)
	store.SetUser(&pb.User{Username: "alice", PasswordHash: hash, Role: pb.UserRole_ADMIN, AllowedDomains: []string{"*"}})
	store.SetUser(&pb.User{Username: "bob", PasswordHash: hash, Role: pb.UserRole_OPERATOR, AllowedDomains: []string{"example.com"}})

	t.Run("admin sees all users", func(t *testing.T) {
		w := doRequest(t, h.Routes(), "GET", "/api/v1/users", "", adminAuth())
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		var users []admin.UserResponse
		if err := json.Unmarshal(w.Body.Bytes(), &users); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(users) != 2 {
			t.Fatalf("expected 2 users, got %d", len(users))
		}
	})

	t.Run("operator denied", func(t *testing.T) {
		w := doRequest(t, h.Routes(), "GET", "/api/v1/users", "", operatorAuth("*"))
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", w.Code)
		}
	})

	t.Run("no auth returns 401", func(t *testing.T) {
		w := doRequest(t, h.Routes(), "GET", "/api/v1/users", "", nil)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})
}

func TestCreateUser_ProposesToRaft(t *testing.T) {
	h, _, proposer := newTestAPIHandler(true)

	body := `{"username":"newuser","password":"supersecretpassword","role":"OPERATOR","allowed_domains":["example.com"]}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/users", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_USER_CREATE {
		t.Fatalf("expected USER_CREATE, got %v", entries[0].Type)
	}

	var user pb.User
	if err := proto.Unmarshal(entries[0].Payload, &user); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if user.Username != "newuser" {
		t.Errorf("expected username newuser, got %q", user.Username)
	}
	if user.Role != pb.UserRole_OPERATOR {
		t.Errorf("expected OPERATOR role, got %v", user.Role)
	}
	if len(user.PasswordHash) == 0 {
		t.Error("expected non-empty password hash")
	}
}

func TestCreateUser_ShortPassword_Returns400(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"username":"newuser","password":"short","role":"OPERATOR"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/users", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateUser_DuplicateUsername_Returns409(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("longpassword123"), bcrypt.MinCost)
	store.SetUser(&pb.User{Username: "existing", PasswordHash: hash, Role: pb.UserRole_ADMIN})

	body := `{"username":"existing","password":"supersecretpassword","role":"ADMIN"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/users", body, adminAuth())

	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateUser_InvalidRole_Returns400(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"username":"newuser","password":"supersecretpassword","role":"SUPERADMIN"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/users", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateUser_OperatorDenied(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"username":"newuser","password":"supersecretpassword","role":"OPERATOR"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/users", body, operatorAuth("*"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestCreateUser_NonLeader_Returns307(t *testing.T) {
	h, _, _ := newTestAPIHandler(false)

	body := `{"username":"newuser","password":"supersecretpassword","role":"OPERATOR"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/users", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

func TestUpdateUser_ChangesPasswordAndRole(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("oldpassword1234"), bcrypt.MinCost)
	store.SetUser(&pb.User{Username: "bob", PasswordHash: hash, Role: pb.UserRole_OPERATOR, AllowedDomains: []string{"example.com"}})

	newPassword := "newpassword12345"
	newRole := "ADMIN"
	body := `{"password":"` + newPassword + `","role":"` + newRole + `","allowed_domains":["*"]}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/users/bob", body, adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_USER_UPDATE {
		t.Fatalf("expected USER_UPDATE, got %v", entries[0].Type)
	}

	var user pb.User
	if err := proto.Unmarshal(entries[0].Payload, &user); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if user.Role != pb.UserRole_ADMIN {
		t.Errorf("expected ADMIN role, got %v", user.Role)
	}
	if err := bcrypt.CompareHashAndPassword(user.PasswordHash, []byte(newPassword)); err != nil {
		t.Error("new password hash doesn't match")
	}
}

func TestUpdateUser_NotFound_Returns404(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"role":"ADMIN"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/users/nonexistent", body, adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestDeleteUser_ProposesToRaft(t *testing.T) {
	h, store, proposer := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("longpassword123"), bcrypt.MinCost)
	store.SetUser(&pb.User{Username: "doomed", PasswordHash: hash, Role: pb.UserRole_OPERATOR})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/users/doomed", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	entries := proposer.appliedEntries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 raft entry, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_USER_DELETE {
		t.Fatalf("expected USER_DELETE, got %v", entries[0].Type)
	}
}

func TestDeleteUser_CannotDeleteSelf(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("longpassword123"), bcrypt.MinCost)
	store.SetUser(&pb.User{Username: "admin", PasswordHash: hash, Role: pb.UserRole_ADMIN})

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/users/admin", "", adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDeleteUser_NotFound_Returns404(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/users/nonexistent", "", adminAuth())

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestUserResponse_DoesNotLeakPasswordHash(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("longpassword123"), bcrypt.MinCost)
	store.SetUser(&pb.User{Username: "alice", PasswordHash: hash, Role: pb.UserRole_ADMIN, AllowedDomains: []string{"*"}})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/users", "", adminAuth())

	body := w.Body.String()
	if containsAny(body, "password_hash", "PasswordHash") {
		t.Fatal("response must not contain password hash")
	}
}

func TestCreateUser_BreachedPassword_Returns400(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	body := `{"username":"newuser","password":"password12345","role":"OPERATOR"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/users", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	if !containsAny(w.Body.String(), "breach") {
		t.Error("expected breach-related error message")
	}
}

func TestUpdateUser_BreachedPassword_Returns400(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	hash, _ := bcrypt.GenerateFromPassword([]byte("oldpassword1234"), bcrypt.MinCost)
	store.SetUser(&pb.User{Username: "bob", PasswordHash: hash, Role: pb.UserRole_OPERATOR})

	body := `{"password":"password12345"}`
	w := doRequest(t, h.Routes(), "PUT", "/api/v1/users/bob", body, adminAuth())

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
	if !containsAny(w.Body.String(), "breach") {
		t.Error("expected breach-related error message")
	}
}

func containsAny(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if len(s) > 0 && len(sub) > 0 {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}
