package secrets

import (
	"crypto/rand"
	"sync"
	"testing"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestNewStoreInvalidKey(t *testing.T) {
	tests := []struct {
		name string
		key  []byte
	}{
		{name: "nil", key: nil},
		{name: "too short", key: make([]byte, 16)},
		{name: "too long", key: make([]byte, 64)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewStore(tc.key)
			if err == nil {
				t.Error("expected error for invalid key")
			}
		})
	}
}

func TestSetGetDelete(t *testing.T) {
	s, err := NewStore(testKey(t))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("get from empty store", func(t *testing.T) {
		_, ok := s.GetSecret("example.com", "jwt_key")
		if ok {
			t.Error("expected not found")
		}
	})

	t.Run("set and get", func(t *testing.T) {
		s.Set("example.com", "jwt_key", "super-secret-key")
		v, ok := s.GetSecret("example.com", "jwt_key")
		if !ok {
			t.Fatal("expected found")
		}
		if v != "super-secret-key" {
			t.Errorf("got %q, want %q", v, "super-secret-key")
		}
	})

	t.Run("overwrite", func(t *testing.T) {
		s.Set("example.com", "jwt_key", "new-key")
		v, ok := s.GetSecret("example.com", "jwt_key")
		if !ok {
			t.Fatal("expected found")
		}
		if v != "new-key" {
			t.Errorf("got %q, want %q", v, "new-key")
		}
	})

	t.Run("list keys", func(t *testing.T) {
		s.Set("example.com", "hmac_salt", "salt-value")
		keys := s.ListSecretKeys("example.com")
		if len(keys) != 2 {
			t.Errorf("got %d keys, want 2", len(keys))
		}
		found := make(map[string]bool)
		for _, k := range keys {
			found[k] = true
		}
		if !found["jwt_key"] || !found["hmac_salt"] {
			t.Errorf("missing expected keys: %v", keys)
		}
	})

	t.Run("list keys empty domain", func(t *testing.T) {
		keys := s.ListSecretKeys("nonexistent.com")
		if keys != nil {
			t.Errorf("expected nil, got %v", keys)
		}
	})

	t.Run("delete", func(t *testing.T) {
		s.Delete("example.com", "jwt_key")
		_, ok := s.GetSecret("example.com", "jwt_key")
		if ok {
			t.Error("expected not found after delete")
		}
		// hmac_salt should still exist
		_, ok = s.GetSecret("example.com", "hmac_salt")
		if !ok {
			t.Error("expected hmac_salt to still exist")
		}
	})

	t.Run("delete last key removes domain", func(t *testing.T) {
		s.Delete("example.com", "hmac_salt")
		keys := s.ListSecretKeys("example.com")
		if keys != nil {
			t.Errorf("expected nil keys after deleting all, got %v", keys)
		}
	})

	t.Run("delete nonexistent", func(t *testing.T) {
		s.Delete("nonexistent.com", "key")
	})
}

func TestDeleteAllForDomain(t *testing.T) {
	s, err := NewStore(testKey(t))
	if err != nil {
		t.Fatal(err)
	}

	s.Set("example.com", "key1", "v1")
	s.Set("example.com", "key2", "v2")
	s.Set("other.com", "key1", "v1")

	s.DeleteAllForDomain("example.com")

	if keys := s.ListSecretKeys("example.com"); keys != nil {
		t.Errorf("expected nil, got %v", keys)
	}
	if _, ok := s.GetSecret("other.com", "key1"); !ok {
		t.Error("other.com secrets should be untouched")
	}
}

func TestSnapshotRestore(t *testing.T) {
	key := testKey(t)
	s, err := NewStore(key)
	if err != nil {
		t.Fatal(err)
	}

	s.Set("example.com", "jwt_key", "jwt-secret")
	s.Set("example.com", "hmac_salt", "salt-123")
	s.Set("other.com", "api_token", "tok-456")

	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	if len(snap) != 2 {
		t.Fatalf("expected 2 domains in snapshot, got %d", len(snap))
	}

	// Verify encrypted values are not plaintext
	for _, dm := range snap {
		for _, enc := range dm {
			if len(enc) < nonceSize {
				t.Error("encrypted value too short")
			}
		}
	}

	// Restore into a new store with same key
	s2, err := NewStore(key)
	if err != nil {
		t.Fatal(err)
	}

	if err := s2.Restore(snap); err != nil {
		t.Fatalf("restore: %v", err)
	}

	tests := []struct {
		domain, key, want string
	}{
		{"example.com", "jwt_key", "jwt-secret"},
		{"example.com", "hmac_salt", "salt-123"},
		{"other.com", "api_token", "tok-456"},
	}
	for _, tc := range tests {
		v, ok := s2.GetSecret(tc.domain, tc.key)
		if !ok {
			t.Errorf("GetSecret(%q, %q) not found", tc.domain, tc.key)
			continue
		}
		if v != tc.want {
			t.Errorf("GetSecret(%q, %q) = %q, want %q", tc.domain, tc.key, v, tc.want)
		}
	}
}

func TestSnapshotRestoreWrongKey(t *testing.T) {
	s, err := NewStore(testKey(t))
	if err != nil {
		t.Fatal(err)
	}

	s.Set("example.com", "key", "value")
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}

	s2, err := NewStore(testKey(t)) // different key
	if err != nil {
		t.Fatal(err)
	}

	if err := s2.Restore(snap); err == nil {
		t.Error("expected decrypt error with wrong key")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	s, err := NewStore(testKey(t))
	if err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("sensitive-api-key-12345")
	encrypted, err := s.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	if string(encrypted) == string(plaintext) {
		t.Error("encrypted should differ from plaintext")
	}

	decrypted, err := s.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Errorf("decrypted = %q, want %q", decrypted, plaintext)
	}
}

func TestDecryptInvalid(t *testing.T) {
	s, err := NewStore(testKey(t))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		data []byte
	}{
		{name: "too short", data: make([]byte, 10)},
		{name: "garbage", data: make([]byte, 100)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Decrypt(tc.data)
			if err == nil {
				t.Error("expected error")
			}
		})
	}
}

func TestConcurrentAccess(t *testing.T) {
	s, err := NewStore(testKey(t))
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			domain := "example.com"
			key := "key"
			s.Set(domain, key, "value")
			s.GetSecret(domain, key)
			s.ListSecretKeys(domain)
			if i%10 == 0 {
				s.Delete(domain, key)
			}
		}(i)
	}
	wg.Wait()
}

func BenchmarkGetSecret(b *testing.B) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	s, _ := NewStore(key)
	s.Set("example.com", "jwt_key", "some-secret-value")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.GetSecret("example.com", "jwt_key")
	}
}
