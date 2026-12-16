package admin_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func testSigningKey() []byte {
	return []byte("test-signing-key-must-be-32-byte!")
}

func TestSessionManager_CreateAndVerify(t *testing.T) {
	sm := admin.NewSessionManager(testSigningKey(), 4*time.Hour)

	info := admin.AuthInfo{
		Username:       "alice",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}

	cookie, err := sm.Create(info)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if cookie.Name != admin.SessionCookieName {
		t.Errorf("cookie name = %q, want __Host-session", cookie.Name)
	}
	if !cookie.Secure {
		t.Error("cookie Secure = false, want true")
	}
	if !cookie.HttpOnly {
		t.Error("cookie HttpOnly = false, want true")
	}
	if cookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie SameSite = %d, want Strict (%d)", cookie.SameSite, http.SameSiteStrictMode)
	}
	if cookie.Path != "/" {
		t.Errorf("cookie Path = %q, want /", cookie.Path)
	}

	got, err := sm.Verify(cookie.Value)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Username != "alice" {
		t.Errorf("Username = %q, want alice", got.Username)
	}
	if got.Role != pb.UserRole_ADMIN {
		t.Errorf("Role = %v, want ADMIN", got.Role)
	}
}

func TestSessionManager_ExpiredCookie(t *testing.T) {
	sm := admin.NewSessionManager(testSigningKey(), 10*time.Millisecond)

	info := admin.AuthInfo{
		Username:       "alice",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}

	cookie, err := sm.Create(info)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	time.Sleep(50 * time.Millisecond)

	_, err = sm.Verify(cookie.Value)
	if err == nil {
		t.Fatal("Verify should fail for expired cookie")
	}
}

func TestSessionManager_TamperedCookie(t *testing.T) {
	sm := admin.NewSessionManager(testSigningKey(), 4*time.Hour)

	info := admin.AuthInfo{
		Username:       "alice",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}

	cookie, err := sm.Create(info)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	tests := []struct {
		name  string
		value string
	}{
		{"modified payload", cookie.Value[:10] + "TAMPERED" + cookie.Value[18:]},
		{"empty", ""},
		{"no separator", "invalidcookievalue"},
		{"wrong signature", cookie.Value[:len(cookie.Value)-5] + "AAAAA"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sm.Verify(tc.value)
			if err == nil {
				t.Error("Verify should fail for tampered cookie")
			}
		})
	}
}

func TestSessionManager_DifferentKeyRejects(t *testing.T) {
	key1 := []byte("key-one-must-be-at-least-32-byte")
	key2 := []byte("key-two-must-be-at-least-32-byte")

	sm1 := admin.NewSessionManager(key1, 4*time.Hour)
	sm2 := admin.NewSessionManager(key2, 4*time.Hour)

	info := admin.AuthInfo{Username: "alice", Role: pb.UserRole_ADMIN}

	cookie, err := sm1.Create(info)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	_, err = sm2.Verify(cookie.Value)
	if err == nil {
		t.Fatal("Verify should fail with different signing key")
	}
}

func TestSessionManager_PreservesAllowedDomains(t *testing.T) {
	sm := admin.NewSessionManager(testSigningKey(), 4*time.Hour)

	info := admin.AuthInfo{
		Username:       "bob",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com", "test.org"},
	}

	cookie, err := sm.Create(info)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	got, err := sm.Verify(cookie.Value)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if len(got.AllowedDomains) != 2 {
		t.Fatalf("AllowedDomains len = %d, want 2", len(got.AllowedDomains))
	}
	if got.AllowedDomains[0] != "example.com" || got.AllowedDomains[1] != "test.org" {
		t.Errorf("AllowedDomains = %v, want [example.com test.org]", got.AllowedDomains)
	}
}
