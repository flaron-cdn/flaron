package admin_test

import (
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type mockUserReader struct {
	users map[string]*pb.User
}

func (m *mockUserReader) GetUser(username string) (*pb.User, bool) {
	u, ok := m.users[username]
	return u, ok
}

func (m *mockUserReader) ListUsers() []*pb.User {
	result := make([]*pb.User, 0, len(m.users))
	for _, u := range m.users {
		result = append(result, u)
	}
	return result
}

type mockAPIKeyReader struct {
	keys map[string]*pb.APIKey
}

func (m *mockAPIKeyReader) GetAPIKey(keyID string) (*pb.APIKey, bool) {
	k, ok := m.keys[keyID]
	return k, ok
}

type mockSettingsReader struct {
	settings *pb.GlobalSettings
}

func (m *mockSettingsReader) GetGlobalSettings() *pb.GlobalSettings {
	return m.settings
}

func hashPassword(t *testing.T, password string) []byte {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt hash: %v", err)
	}
	return h
}

func newTestService(t *testing.T) (*admin.Service, *mockUserReader, *mockAPIKeyReader) {
	t.Helper()

	users := &mockUserReader{users: map[string]*pb.User{
		"alice": {
			Username:       "alice",
			PasswordHash:   hashPassword(t, "correct-password-12"),
			Role:           pb.UserRole_ADMIN,
			AllowedDomains: []string{"*"},
			CreatedAt:      timestamppb.Now(),
		},
		"bob": {
			Username:       "bob",
			PasswordHash:   hashPassword(t, "bobs-password-1234"),
			Role:           pb.UserRole_OPERATOR,
			AllowedDomains: []string{"example.com", "test.org"},
			CreatedAt:      timestamppb.Now(),
		},
	}}

	apiKeySecret := "super-secret-key-value"
	apiKeyHash, err := bcrypt.GenerateFromPassword([]byte(apiKeySecret), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt api key: %v", err)
	}

	keys := &mockAPIKeyReader{keys: map[string]*pb.APIKey{
		"k1": {
			KeyId:       "k1",
			KeyHash:     apiKeyHash,
			Owner:       "bob",
			Scopes:      []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE},
			Description: "test key",
			CreatedAt:   timestamppb.Now(),
		},
	}}

	svc := admin.NewService(users, keys, admin.ServiceConfig{
		LockoutThreshold: 10,
		LockoutDuration:  15 * time.Minute,
	})

	return svc, users, keys
}

func TestService_Login_ValidCredentials(t *testing.T) {
	svc, _, _ := newTestService(t)

	info, err := svc.Login("alice", "correct-password-12")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if info.Username != "alice" {
		t.Errorf("Username = %q, want alice", info.Username)
	}
	if info.Role != pb.UserRole_ADMIN {
		t.Errorf("Role = %v, want ADMIN", info.Role)
	}
	if len(info.AllowedDomains) != 1 || info.AllowedDomains[0] != "*" {
		t.Errorf("AllowedDomains = %v, want [*]", info.AllowedDomains)
	}
}

func TestService_Login_InvalidPassword(t *testing.T) {
	svc, _, _ := newTestService(t)

	_, err := svc.Login("alice", "wrong-password-1234")
	if err == nil {
		t.Fatal("Login should fail with wrong password")
	}
}

func TestService_Login_UnknownUser(t *testing.T) {
	svc, _, _ := newTestService(t)

	_, err := svc.Login("unknown", "any-password-12345")
	if err == nil {
		t.Fatal("Login should fail for unknown user")
	}
}

func TestService_Login_NoUserEnumeration(t *testing.T) {
	svc, _, _ := newTestService(t)

	_, err1 := svc.Login("unknown", "wrong-password-1234")
	_, err2 := svc.Login("alice", "wrong-password-1234")

	// Both should fail with the same generic error — no user enumeration
	if err1 == nil || err2 == nil {
		t.Fatal("both logins should fail")
	}
	if err1.Error() != err2.Error() {
		t.Errorf("error messages differ: %q vs %q — may leak user existence", err1.Error(), err2.Error())
	}
}

func TestService_Login_Lockout(t *testing.T) {
	svc, _, _ := newTestService(t)

	for i := 0; i < 10; i++ {
		_, _ = svc.Login("alice", "wrong-password-1234")
	}

	// 11th attempt should be locked out even with correct password
	_, err := svc.Login("alice", "correct-password-12")
	if err == nil {
		t.Fatal("Login should fail after 10 consecutive failures")
	}
}

func TestService_Login_LockoutResetsOnSuccess(t *testing.T) {
	svc, _, _ := newTestService(t)

	// 9 failures
	for i := 0; i < 9; i++ {
		_, _ = svc.Login("alice", "wrong-password-1234")
	}

	// Success resets counter
	_, err := svc.Login("alice", "correct-password-12")
	if err != nil {
		t.Fatalf("Login should succeed before lockout threshold: %v", err)
	}

	// 9 more failures — should still not lock out
	for i := 0; i < 9; i++ {
		_, _ = svc.Login("alice", "wrong-password-1234")
	}

	_, err = svc.Login("alice", "correct-password-12")
	if err != nil {
		t.Fatalf("Login should succeed — counter was reset: %v", err)
	}
}

func TestService_Login_PasswordTooShort(t *testing.T) {
	svc, _, _ := newTestService(t)

	// Password must be >= 12 chars (NIST 800-63B)
	_, err := svc.Login("alice", "short")
	if err == nil {
		t.Fatal("Login should reject passwords shorter than 12 characters")
	}
}

func TestService_Login_ShortPasswordCountsAsFailure(t *testing.T) {
	svc := admin.NewService(
		&mockUserReader{users: map[string]*pb.User{
			"alice": {
				Username:       "alice",
				PasswordHash:   hashPassword(t, "correct-password-12"),
				Role:           pb.UserRole_ADMIN,
				AllowedDomains: []string{"*"},
			},
		}},
		&mockAPIKeyReader{keys: map[string]*pb.APIKey{}},
		admin.ServiceConfig{
			LockoutThreshold: 3,
			LockoutDuration:  15 * time.Minute,
		},
	)

	// 3 short-password attempts should trigger lockout
	for i := 0; i < 3; i++ {
		_, _ = svc.Login("alice", "short")
	}

	// Correct password should be locked out
	_, err := svc.Login("alice", "correct-password-12")
	if err == nil {
		t.Fatal("expected lockout after short-password brute force")
	}
}

func TestService_VerifyAPIKey_Valid(t *testing.T) {
	svc, users, _ := newTestService(t)
	_ = users

	info, err := svc.VerifyAPIKey("k1.super-secret-key-value")
	if err != nil {
		t.Fatalf("VerifyAPIKey: %v", err)
	}
	if info.Username != "bob" {
		t.Errorf("Username = %q, want bob", info.Username)
	}
	if info.KeyID != "k1" {
		t.Errorf("KeyID = %q, want k1", info.KeyID)
	}
	// Key should inherit owner's domain permissions
	if len(info.AllowedDomains) != 2 {
		t.Fatalf("AllowedDomains len = %d, want 2", len(info.AllowedDomains))
	}
}

func TestService_VerifyAPIKey_InvalidSecret(t *testing.T) {
	svc, _, _ := newTestService(t)

	_, err := svc.VerifyAPIKey("k1.wrong-secret-value-xx")
	if err == nil {
		t.Fatal("VerifyAPIKey should fail with wrong secret")
	}
}

func TestService_VerifyAPIKey_UnknownKeyID(t *testing.T) {
	svc, _, _ := newTestService(t)

	_, err := svc.VerifyAPIKey("unknown.some-secret-value")
	if err == nil {
		t.Fatal("VerifyAPIKey should fail for unknown key ID")
	}
}

func TestService_VerifyAPIKey_MalformedKey(t *testing.T) {
	svc, _, _ := newTestService(t)

	tests := []struct {
		name string
		key  string
	}{
		{"empty", ""},
		{"no separator", "noseparator"},
		{"empty id", ".secret"},
		{"empty secret", "keyid."},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.VerifyAPIKey(tc.key)
			if err == nil {
				t.Error("VerifyAPIKey should fail for malformed key")
			}
		})
	}
}

func TestService_VerifyAPIKey_DeletedOwner(t *testing.T) {
	svc, users, _ := newTestService(t)

	// Remove the key owner
	delete(users.users, "bob")

	_, err := svc.VerifyAPIKey("k1.super-secret-key-value")
	if err == nil {
		t.Fatal("VerifyAPIKey should fail when owner user is deleted")
	}
}
