package spark

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSecurity_ClearDoesNotDriveTotalBytesNegativeAndPromotePreservesTTL(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "spark.db")
	st, err := Open(dbPath,
		WithMaxTotalBytes(1<<20),
		WithMaxBytesPerNS(256<<10),
		WithMaxKeys(100),
		WithMinTTL(1),
	)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()

	// Write several keys, flush to bbolt, then Clear — totalBytes must never go negative!
	for i := 0; i < 10; i++ {
		if err := st.Set("site1", "k"+string(rune('a'+i)), make([]byte, 512), 60); err != nil {
			t.Fatalf("Set: %v", err)
		}
	}
	st.FlushSync()
	st.Clear("site1")
	if got := st.totalBytes.Load(); got < 0 {
		t.Fatalf("Clear drove totalBytes negative: %d", got)
	}

	// Verify promoteToMemory preserves expiresAt TTL from disk.
	if err := st.Set("site2", "ttlkey", []byte("hello"), 2); err != nil {
		t.Fatalf("Set site2: %v", err)
	}
	st.FlushSync()

	// Evict from L1 memory manually so Get must promote from bbolt.
	ns := st.getNamespace("site2")
	ns.mu.Lock()
	delete(ns.entries, "ttlkey")
	ns.order.Init()
	ns.size = 0
	ns.mu.Unlock()

	val, ttl, ok := st.GetWithTTL("site2", "ttlkey")
	if !ok || string(val) != "hello" {
		t.Fatalf("GetWithTTL from disk failed: ok=%v val=%q", ok, val)
	}
	if ttl <= 0 || ttl > 2 {
		t.Fatalf("promoted entry lost TTL: got %ds", ttl)
	}

	// Confirm the promoted L1 entry actually carries non-zero expiresAt and expires!
	ns.mu.Lock()
	elem := ns.entries["ttlkey"]
	var promotedExp int64
	if elem != nil {
		promotedExp = elem.Value.(*lruEntry).entry.expiresAt
	}
	ns.mu.Unlock()
	if promotedExp <= time.Now().UnixNano()-int64(time.Second) {
		t.Fatalf("expected promoted L1 entry to preserve expiresAt, got %d", promotedExp)
	}
}
