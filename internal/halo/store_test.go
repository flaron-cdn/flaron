package halo

import (
	"fmt"
	"sync"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestStore_GetEmpty(t *testing.T) {
	s := NewStore()
	if _, ok := s.Get("example.com"); ok {
		t.Error("expected no config for empty store")
	}
}

func TestStore_SyncAndGet(t *testing.T) {
	s := NewStore()
	cfg := &pb.HaloConfig{
		Enabled:    true,
		CookieName: "__Host-halo",
		Users: []*pb.HaloUser{
			{Username: "admin", PasswordHash: []byte("hash")},
		},
	}

	s.Sync("example.com", cfg)

	got, ok := s.Get("example.com")
	if !ok {
		t.Fatal("expected config after sync")
	}
	if !got.Enabled {
		t.Error("expected enabled")
	}
	if len(got.Users) != 1 {
		t.Errorf("users = %d, want 1", len(got.Users))
	}
}

func TestStore_SyncNilRemoves(t *testing.T) {
	s := NewStore()
	s.Sync("example.com", &pb.HaloConfig{Enabled: true})

	if _, ok := s.Get("example.com"); !ok {
		t.Fatal("expected config before nil sync")
	}

	s.Sync("example.com", nil)

	if _, ok := s.Get("example.com"); ok {
		t.Error("expected config removed after nil sync")
	}
}

func TestStore_SyncNilNonexistent(t *testing.T) {
	s := NewStore()
	s.Sync("nonexistent.com", nil)
}

func TestStore_SyncOverwrite(t *testing.T) {
	s := NewStore()
	s.Sync("example.com", &pb.HaloConfig{Enabled: true, CookieName: "old"})
	s.Sync("example.com", &pb.HaloConfig{Enabled: false, CookieName: "new"})

	got, ok := s.Get("example.com")
	if !ok {
		t.Fatal("expected config after overwrite")
	}
	if got.Enabled {
		t.Error("expected disabled after overwrite")
	}
	if got.CookieName != "new" {
		t.Errorf("cookie name = %q, want new", got.CookieName)
	}
}

func TestStore_ConcurrentAccess(t *testing.T) {
	s := NewStore()
	var wg sync.WaitGroup

	for i := range 100 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			domain := fmt.Sprintf("domain-%d.com", i%10)
			s.Sync(domain, &pb.HaloConfig{Enabled: true})
		}(i)
	}

	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Get("domain-5.com")
		}()
	}

	wg.Wait()
}

func BenchmarkStoreGet(b *testing.B) {
	s := NewStore()
	for i := range 100 {
		s.Sync(fmt.Sprintf("domain-%d.com", i), &pb.HaloConfig{Enabled: true})
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Get("domain-50.com")
	}
}

func TestStore_AAAIndicesAndJWTCacheInvalidation(t *testing.T) {
	s := NewStore()
	s.Sync("app.example.com", &pb.HaloConfig{Enabled: true, RealmId: "r1"})
	s.SyncRealm(&pb.HaloRealm{Id: "r1", DisplayName: "Realm 1"})
	s.SyncUser(&pb.HaloUserRecord{
		Id:       "u1",
		RealmId:  "r1",
		Username: "Alice",
		Email:    "Alice@Example.com",
		Passkeys: []*pb.HaloPasskeyCredential{{Id: "cred-1"}},
	})
	s.SyncToken(&pb.HaloTokenRecord{RealmId: "r1", TokenHash: "h1", Purpose: "invite"})
	s.SyncEmailProvider(&pb.HaloEmailProvider{Id: "p1", ProviderType: "resend"})

	if r, ok := s.GetRealmForDomain("app.example.com"); !ok || r.Id != "r1" {
		t.Fatalf("GetRealmForDomain failed: ok=%v r=%+v", ok, r)
	}
	if u, ok := s.GetUserByUsername("r1", "alice"); !ok || u.Id != "u1" {
		t.Fatalf("GetUserByUsername failed: ok=%v u=%+v", ok, u)
	}
	if u, ok := s.GetUserByEmail("r1", "alice@example.com"); !ok || u.Id != "u1" {
		t.Fatalf("GetUserByEmail failed: ok=%v u=%+v", ok, u)
	}
	if u, ok := s.GetUserByPasskeyID("r1", "cred-1"); !ok || u.Id != "u1" {
		t.Fatalf("GetUserByPasskeyID failed: ok=%v u=%+v", ok, u)
	}
	if _, ok := s.GetToken("r1", "h1"); !ok {
		t.Fatal("GetToken failed")
	}
	if _, ok := s.GetEmailProvider("p1"); !ok {
		t.Fatal("GetEmailProvider failed")
	}

	// Verify JWT cache invalidation on user sync
	k, err := GenerateSigningKey(JWTAlgES256)
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	realm := &pb.HaloRealm{Id: "r1", SigningKeys: []*pb.HaloSigningKey{k}}
	s.SyncRealm(realm)
	u1, _ := s.GetUserByID("r1", "u1")
	now := s.ListRealms()[0].CreatedAtUnix
	_ = now
	tok1, err := MintJWT(s, realm, u1, []string{"pwd"}, testFixedTime())
	if err != nil {
		t.Fatalf("MintJWT: %v", err)
	}
	tok2, err := MintJWT(s, realm, u1, []string{"pwd"}, testFixedTime().Add(5*1e9))
	if err != nil || tok1 != tok2 {
		t.Fatalf("expected cached JWT hit, err=%v same=%v", err, tok1 == tok2)
	}
	// Syncing user invalidates cache so next MintJWT mints a fresh jti
	s.SyncUser(u1)
	tok3, err := MintJWT(s, realm, u1, []string{"pwd"}, testFixedTime().Add(5*1e9))
	if err != nil || tok3 == tok1 {
		t.Fatalf("expected cache miss after SyncUser, err=%v same=%v", err, tok3 == tok1)
	}

	s.DeleteToken("r1", "h1")
	s.DeleteUser("r1", "u1")
	s.DeleteRealm("r1")
	s.DeleteEmailProvider("p1")
	if len(s.ListTokensByRealm("r1")) != 0 || len(s.ListUsersByRealm("r1")) != 0 || len(s.ListRealms()) != 0 || len(s.ListEmailProviders()) != 0 {
		t.Fatal("expected deleted entries removed from Halo store")
	}
}
