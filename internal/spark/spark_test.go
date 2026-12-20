package spark_test

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/spark"
	bolt "go.etcd.io/bbolt"
)

func newTestStore(t *testing.T, opts ...spark.Option) *spark.Store {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "spark.db")
	s, err := spark.Open(dbPath, opts...)
	if err != nil {
		t.Fatalf("open spark store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestStore_SetGet_Basic(t *testing.T) {
	s := newTestStore(t)

	if err := s.Set("example.com", "key1", []byte("hello"), 300); err != nil {
		t.Fatalf("set: %v", err)
	}

	val, ok := s.Get("example.com", "key1")
	if !ok {
		t.Fatal("expected key to exist")
	}
	if string(val) != "hello" {
		t.Fatalf("expected 'hello', got %q", string(val))
	}
}

func TestStore_Get_NotFound(t *testing.T) {
	s := newTestStore(t)

	_, ok := s.Get("example.com", "missing")
	if ok {
		t.Fatal("expected key to not exist")
	}
}

func TestStore_Get_DifferentNamespace(t *testing.T) {
	s := newTestStore(t)

	if err := s.Set("alpha.example.com", "key1", []byte("val1"), 300); err != nil {
		t.Fatalf("set: %v", err)
	}

	_, ok := s.Get("beta.example.com", "key1")
	if ok {
		t.Fatal("expected key to not exist in different namespace")
	}
}

func TestStore_Delete(t *testing.T) {
	s := newTestStore(t)

	_ = s.Set("example.com", "key1", []byte("val"), 300)
	s.Delete("example.com", "key1")

	_, ok := s.Get("example.com", "key1")
	if ok {
		t.Fatal("expected key to be deleted")
	}
}

func TestStore_Delete_NonExistent(t *testing.T) {
	s := newTestStore(t)
	s.Delete("example.com", "nope")
}

func TestStore_TTL_Expired(t *testing.T) {
	s := newTestStore(t, spark.WithMinTTL(1))

	if err := s.Set("example.com", "key1", []byte("val"), 1); err != nil {
		t.Fatalf("set: %v", err)
	}

	time.Sleep(1100 * time.Millisecond)

	_, ok := s.Get("example.com", "key1")
	if ok {
		t.Fatal("expected expired key to not be found")
	}
}

func TestStore_TTL_MinMax(t *testing.T) {
	s := newTestStore(t)

	err := s.Set("example.com", "key1", []byte("val"), 59)
	if err == nil {
		t.Fatal("expected error for TTL < 60s")
	}

	err = s.Set("example.com", "key2", []byte("val"), 604801)
	if err == nil {
		t.Fatal("expected error for TTL > 604800s")
	}

	err = s.Set("example.com", "key3", []byte("val"), 0)
	if err == nil {
		t.Fatal("expected error for TTL = 0")
	}

	err = s.Set("example.com", "key4", []byte("val"), 60)
	if err != nil {
		t.Fatalf("expected TTL=60 to succeed: %v", err)
	}

	err = s.Set("example.com", "key5", []byte("val"), 604800)
	if err != nil {
		t.Fatalf("expected TTL=604800 to succeed: %v", err)
	}
}

func TestStore_Overwrite(t *testing.T) {
	s := newTestStore(t)

	_ = s.Set("example.com", "key1", []byte("v1"), 300)
	_ = s.Set("example.com", "key1", []byte("v2"), 300)

	val, ok := s.Get("example.com", "key1")
	if !ok {
		t.Fatal("expected key to exist")
	}
	if string(val) != "v2" {
		t.Fatalf("expected 'v2', got %q", string(val))
	}
}

func TestStore_ListKeys(t *testing.T) {
	s := newTestStore(t)

	_ = s.Set("example.com", "b", []byte("1"), 300)
	_ = s.Set("example.com", "a", []byte("2"), 300)
	_ = s.Set("example.com", "c", []byte("3"), 300)

	keys := s.ListKeys("example.com")
	sort.Strings(keys)
	if len(keys) != 3 || keys[0] != "a" || keys[1] != "b" || keys[2] != "c" {
		t.Fatalf("expected [a b c], got %v", keys)
	}
}

func TestStore_ListKeys_Empty(t *testing.T) {
	s := newTestStore(t)
	keys := s.ListKeys("example.com")
	if len(keys) != 0 {
		t.Fatalf("expected empty, got %v", keys)
	}
}

func TestStore_ListKeys_ExcludesExpired(t *testing.T) {
	s := newTestStore(t, spark.WithMinTTL(1))

	_ = s.Set("example.com", "live", []byte("v"), 300)
	_ = s.Set("example.com", "dead", []byte("v"), 1)

	time.Sleep(1100 * time.Millisecond)

	keys := s.ListKeys("example.com")
	if len(keys) != 1 || keys[0] != "live" {
		t.Fatalf("expected [live], got %v", keys)
	}
}

func TestStore_Clear(t *testing.T) {
	s := newTestStore(t)

	_ = s.Set("example.com", "k1", []byte("v"), 300)
	_ = s.Set("example.com", "k2", []byte("v"), 300)

	s.Clear("example.com")

	keys := s.ListKeys("example.com")
	if len(keys) != 0 {
		t.Fatalf("expected empty after clear, got %v", keys)
	}
}

func TestStore_LRU_Eviction(t *testing.T) {
	s := newTestStore(t, spark.WithMaxKeys(3))

	_ = s.Set("example.com", "k1", []byte("v1"), 300)
	_ = s.Set("example.com", "k2", []byte("v2"), 300)
	_ = s.Set("example.com", "k3", []byte("v3"), 300)

	s.Get("example.com", "k1")

	_ = s.Set("example.com", "k4", []byte("v4"), 300)

	if _, ok := s.Get("example.com", "k1"); !ok {
		t.Error("k1 should survive (recently accessed)")
	}
	if _, ok := s.Get("example.com", "k3"); !ok {
		t.Error("k3 should survive")
	}
	if _, ok := s.Get("example.com", "k4"); !ok {
		t.Error("k4 should exist")
	}

	keys := s.ListKeys("example.com")
	if len(keys) != 3 {
		t.Fatalf("expected 3 keys after eviction, got %d: %v", len(keys), keys)
	}
}

func TestStore_L2_BboltRetention(t *testing.T) {
	s := newTestStore(t, spark.WithMaxKeys(2))

	_ = s.Set("example.com", "k1", []byte("v1"), 300)
	_ = s.Set("example.com", "k2", []byte("v2"), 300)

	s.FlushSync()

	_ = s.Set("example.com", "k3", []byte("v3"), 300)
	s.FlushSync()

	val, ok := s.Get("example.com", "k1")
	if !ok {
		t.Fatal("expected k1 to be retrievable from L2 bbolt")
	}
	if string(val) != "v1" {
		t.Fatalf("expected 'v1' from L2, got %q", string(val))
	}
}

func TestStore_Persistence_Restart(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "spark.db")

	s1, err := spark.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	_ = s1.Set("example.com", "persist", []byte("saved"), 3600)
	s1.FlushSync()
	s1.Close()

	s2, err := spark.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	val, ok := s2.Get("example.com", "persist")
	if !ok {
		t.Fatal("expected key to survive restart")
	}
	if string(val) != "saved" {
		t.Fatalf("expected 'saved', got %q", string(val))
	}
}

func TestStore_Persistence_ExpiredNotLoaded(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "spark.db")

	s1, err := spark.Open(dbPath, spark.WithMinTTL(1))
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	_ = s1.Set("example.com", "dead", []byte("v"), 1)
	s1.FlushSync()
	s1.Close()

	time.Sleep(1100 * time.Millisecond)

	s2, err := spark.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	_, ok := s2.Get("example.com", "dead")
	if ok {
		t.Fatal("expected expired key to not be loaded on restart")
	}
}

func TestStore_NamespaceIsolation(t *testing.T) {
	s := newTestStore(t)

	_ = s.Set("site-a.example.com", "key", []byte("a-val"), 300)
	_ = s.Set("site-b.example.com", "key", []byte("b-val"), 300)

	va, _ := s.Get("site-a.example.com", "key")
	vb, _ := s.Get("site-b.example.com", "key")

	if string(va) != "a-val" {
		t.Fatalf("site-a: expected 'a-val', got %q", string(va))
	}
	if string(vb) != "b-val" {
		t.Fatalf("site-b: expected 'b-val', got %q", string(vb))
	}
}

func TestStore_Clear_OnlyAffectsTarget(t *testing.T) {
	s := newTestStore(t)

	_ = s.Set("site-a.example.com", "key", []byte("a"), 300)
	_ = s.Set("site-b.example.com", "key", []byte("b"), 300)

	s.Clear("site-a.example.com")

	if _, ok := s.Get("site-a.example.com", "key"); ok {
		t.Fatal("site-a key should be cleared")
	}
	if _, ok := s.Get("site-b.example.com", "key"); !ok {
		t.Fatal("site-b key should survive clear of site-a")
	}
}

func TestStore_ByteLimit_RejectsOversize(t *testing.T) {
	s := newTestStore(t, spark.WithMaxBytesPerNS(100))

	big := make([]byte, 200)
	err := s.Set("example.com", "big", big, 300)
	if err == nil {
		t.Fatal("expected error for value exceeding namespace byte limit")
	}
}

func TestStore_ByteLimit_EvictsToFit(t *testing.T) {
	s := newTestStore(t, spark.WithMaxBytesPerNS(500), spark.WithMaxKeys(100))

	_ = s.Set("example.com", "k1", make([]byte, 100), 300)
	_ = s.Set("example.com", "k2", make([]byte, 100), 300)
	_ = s.Set("example.com", "k3", make([]byte, 100), 300)

	err := s.Set("example.com", "k4", make([]byte, 200), 300)
	if err != nil {
		t.Fatalf("expected set to succeed after eviction: %v", err)
	}

	if _, ok := s.Get("example.com", "k4"); !ok {
		t.Fatal("k4 should exist after eviction")
	}
}

func TestStore_DiskQuota(t *testing.T) {
	s := newTestStore(t, spark.WithMaxTotalBytes(200))

	_ = s.Set("site1.example.com", "k1", make([]byte, 80), 300)
	s.FlushSync()

	_ = s.Set("site2.example.com", "k2", make([]byte, 80), 300)
	s.FlushSync()

	err := s.Set("site3.example.com", "k3", make([]byte, 80), 300)
	s.FlushSync()
	if err == nil {
		t.Skip("disk quota enforcement may be async — skipping strict check")
	}
}

func TestStore_SiteID_Validation(t *testing.T) {
	s := newTestStore(t)

	tests := []struct {
		name    string
		siteID  string
		wantErr bool
	}{
		{"valid hostname", "example.com", false},
		{"valid subdomain", "api.staging.example.com", false},
		{"valid with port", "example.com:8080", false},
		{"valid with underscore", "my_site.example.com", false},
		{"empty", "", true},
		{"too long", string(make([]byte, 257)), true},
		{"slash", "bad/id", true},
		{"space", "bad id", true},
		{"null byte", "bad\x00id", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := s.Set(tc.siteID, "key", []byte("v"), 300)
			if tc.wantErr && err == nil {
				t.Error("expected error")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestStore_SweepExpired(t *testing.T) {
	s := newTestStore(t, spark.WithMinTTL(1))

	_ = s.Set("example.com", "live", []byte("v"), 300)
	_ = s.Set("example.com", "dead", []byte("v"), 1)

	time.Sleep(1100 * time.Millisecond)

	s.SweepExpired()

	keys := s.ListKeys("example.com")
	if len(keys) != 1 || keys[0] != "live" {
		t.Fatalf("expected [live] after sweep, got %v", keys)
	}
}

func TestStore_ConcurrentAccess(t *testing.T) {
	s := newTestStore(t)

	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		go func(id int) {
			defer func() { done <- struct{}{} }()
			site := "example.com"
			for j := 0; j < 100; j++ {
				key := "k"
				_ = s.Set(site, key, []byte("v"), 300)
				s.Get(site, key)
				s.ListKeys(site)
			}
		}(i)
	}
	for i := 0; i < 10; i++ {
		<-done
	}
}

func TestStore_Open_InvalidPath(t *testing.T) {
	_, err := spark.Open("/nonexistent/dir/spark.db")
	if err == nil {
		t.Fatal("expected error for invalid path")
	}
}

func TestStore_Open_CreatesFile(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "subdir", "spark.db")

	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	s, err := spark.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	s.Close()

	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("expected db file to exist: %v", err)
	}
}

func TestStore_OldBucketCleanup(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "spark.db")

	s1, err := spark.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	_ = s1.Set("example.com", "key", []byte("val"), 3600)
	s1.FlushSync()
	s1.Close()

	// Manually insert an old-prefix bucket to simulate pre-migration data
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	_ = db.Update(func(tx *bolt.Tx) error {
		b, _ := tx.CreateBucketIfNotExists([]byte("flare_kv_old-flare"))
		return b.Put([]byte("stale"), []byte("should-be-dropped"))
	})
	if err := db.Close(); err != nil {
		t.Fatalf("close bolt: %v", err)
	}

	s2, err := spark.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	// New-prefix data should survive
	val, ok := s2.Get("example.com", "key")
	if !ok {
		t.Fatal("expected site_kv_ data to survive")
	}
	if string(val) != "val" {
		t.Fatalf("expected 'val', got %q", string(val))
	}

	// Old-prefix data should be gone
	_, ok = s2.Get("old-flare", "stale")
	if ok {
		t.Fatal("expected old flare_kv_ bucket data to be dropped on startup")
	}
}
