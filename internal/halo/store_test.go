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
