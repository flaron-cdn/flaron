package plasma

import (
	"bytes"
	"sort"
	"sync"
	"testing"
)

type mockRegistry struct {
	known map[string]bool
}

func (m *mockRegistry) IsSiteKnown(id string) bool {
	return m.known[id]
}

func newTestStore(nodeID string) *Store {
	return NewStore(StoreConfig{NodeID: nodeID})
}

func TestStore_SetGet(t *testing.T) {
	s := newTestStore("node-a")

	if err := s.Set("site-1", "key1", []byte("hello")); err != nil {
		t.Fatalf("Set: %v", err)
	}

	val, ok := s.Get("site-1", "key1")
	if !ok {
		t.Fatal("expected key to exist")
	}
	if !bytes.Equal(val, []byte("hello")) {
		t.Errorf("got %q, want %q", val, "hello")
	}
}

func TestStore_GetMissing(t *testing.T) {
	s := newTestStore("node-a")

	_, ok := s.Get("no-ns", "no-key")
	if ok {
		t.Error("expected not found for missing namespace")
	}

	_ = s.Set("site-1", "key1", []byte("val"))
	_, ok = s.Get("site-1", "missing")
	if ok {
		t.Error("expected not found for missing key")
	}
}

func TestStore_SetOverwrite(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "k", []byte("v1"))
	_ = s.Set("f", "k", []byte("v2"))

	val, ok := s.Get("f", "k")
	if !ok {
		t.Fatal("key not found")
	}
	if !bytes.Equal(val, []byte("v2")) {
		t.Errorf("got %q, want %q", val, "v2")
	}
}

func TestStore_Delete(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "k", []byte("alive"))
	if err := s.Delete("f", "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	_, ok := s.Get("f", "k")
	if ok {
		t.Error("expected tombstoned key to be not found")
	}
}

func TestStore_DeleteNonExistent(t *testing.T) {
	s := newTestStore("node-a")

	if err := s.Delete("f", "k"); err != nil {
		t.Fatalf("Delete nonexistent: %v", err)
	}

	_, ok := s.Get("f", "k")
	if ok {
		t.Error("expected tombstoned key to be not found")
	}
}

func TestStore_Increment(t *testing.T) {
	s := newTestStore("node-a")

	val, err := s.Increment("f", "counter", 5)
	if err != nil {
		t.Fatalf("Increment: %v", err)
	}
	if val != 5 {
		t.Errorf("got %d, want 5", val)
	}

	val, err = s.Increment("f", "counter", 3)
	if err != nil {
		t.Fatalf("Increment: %v", err)
	}
	if val != 8 {
		t.Errorf("got %d, want 8", val)
	}
}

func TestStore_Decrement(t *testing.T) {
	s := newTestStore("node-a")

	_, _ = s.Increment("f", "counter", 10)

	val, err := s.Decrement("f", "counter", 3)
	if err != nil {
		t.Fatalf("Decrement: %v", err)
	}
	if val != 7 {
		t.Errorf("got %d, want 7", val)
	}
}

func TestStore_IncrementDecrement_NegativeDelta(t *testing.T) {
	s := newTestStore("node-a")

	_, err := s.Increment("f", "k", -1)
	if err == nil {
		t.Error("expected error for negative increment delta")
	}

	_, err = s.Decrement("f", "k", 0)
	if err == nil {
		t.Error("expected error for zero decrement delta")
	}
}

func TestStore_Reset(t *testing.T) {
	s := newTestStore("node-a")

	_, _ = s.Increment("f", "counter", 10)
	_, _ = s.Decrement("f", "counter", 3)

	if err := s.Reset("f", "counter", encodeInt64(0)); err != nil {
		t.Fatalf("Reset: %v", err)
	}

	val, ok := s.GetCounter("f", "counter")
	if !ok {
		t.Fatal("expected counter to exist after reset")
	}
	if val != 0 {
		t.Errorf("got %d, want 0 after reset", val)
	}
}

func TestStore_CompareAndSwap_Success(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "k", []byte("old"))

	swapped, err := s.CompareAndSwap("f", "k", []byte("old"), []byte("new"))
	if err != nil {
		t.Fatalf("CAS: %v", err)
	}
	if !swapped {
		t.Error("expected swap to succeed")
	}

	val, _ := s.Get("f", "k")
	if !bytes.Equal(val, []byte("new")) {
		t.Errorf("got %q, want %q", val, "new")
	}
}

func TestStore_CompareAndSwap_Failure(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "k", []byte("actual"))

	swapped, err := s.CompareAndSwap("f", "k", []byte("wrong"), []byte("new"))
	if err != nil {
		t.Fatalf("CAS: %v", err)
	}
	if swapped {
		t.Error("expected swap to fail on mismatch")
	}

	val, _ := s.Get("f", "k")
	if !bytes.Equal(val, []byte("actual")) {
		t.Errorf("got %q, want %q (unchanged)", val, "actual")
	}
}

func TestStore_CompareAndSwap_NilToValue(t *testing.T) {
	s := newTestStore("node-a")

	swapped, err := s.CompareAndSwap("f", "k", nil, []byte("created"))
	if err != nil {
		t.Fatalf("CAS: %v", err)
	}
	if !swapped {
		t.Error("expected swap from nil to succeed")
	}

	val, _ := s.Get("f", "k")
	if !bytes.Equal(val, []byte("created")) {
		t.Errorf("got %q, want %q", val, "created")
	}
}

func TestStore_ListKeys(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "a", []byte("1"))
	_ = s.Set("f", "b", []byte("2"))
	_ = s.Set("f", "c", []byte("3"))
	_ = s.Delete("f", "b")

	keys := s.ListKeys("f")
	sort.Strings(keys)

	if len(keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(keys))
	}
	if keys[0] != "a" || keys[1] != "c" {
		t.Errorf("got %v, want [a c]", keys)
	}
}

func TestStore_ListKeys_EmptyNamespace(t *testing.T) {
	s := newTestStore("node-a")

	keys := s.ListKeys("nonexistent")
	if keys != nil {
		t.Errorf("expected nil for empty namespace, got %v", keys)
	}
}

func TestStore_MergeDelta(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "k", []byte("local"))

	remoteTS := s.hlc.Now() + (1 << 30)
	d := &Delta{
		SiteID: "f",
		Key:    "k",
		Value: &Value{
			Base:      []byte("remote"),
			BaseTime:  remoteTS,
			BaseNode:  "node-b",
			UpdatedAt: remoteTS,
		},
	}

	if err := s.MergeDelta(d); err != nil {
		t.Fatalf("MergeDelta: %v", err)
	}

	val, ok := s.Get("f", "k")
	if !ok {
		t.Fatal("expected key to exist")
	}
	if !bytes.Equal(val, []byte("remote")) {
		t.Errorf("got %q, want %q (remote wins by timestamp)", val, "remote")
	}
}

func TestStore_MergeDelta_NewKey(t *testing.T) {
	s := newTestStore("node-a")

	d := &Delta{
		SiteID: "f",
		Key:    "new-key",
		Value: &Value{
			Base:      []byte("fresh"),
			BaseTime:  1000,
			BaseNode:  "node-b",
			UpdatedAt: 1000,
		},
	}

	if err := s.MergeDelta(d); err != nil {
		t.Fatalf("MergeDelta: %v", err)
	}

	val, ok := s.Get("f", "new-key")
	if !ok {
		t.Fatal("expected merged key to exist")
	}
	if !bytes.Equal(val, []byte("fresh")) {
		t.Errorf("got %q, want %q", val, "fresh")
	}
}

func TestStore_MergeDelta_InvalidKey(t *testing.T) {
	s := newTestStore("node-a")

	d := &Delta{
		SiteID: "f",
		Key:    "bad key with spaces",
		Value:  &Value{Base: []byte("x"), UpdatedAt: 1},
	}

	err := s.MergeDelta(d)
	if err == nil {
		t.Error("expected validation error for invalid key")
	}
}

func TestStore_MergeDelta_WithRegistry(t *testing.T) {
	reg := &mockRegistry{known: map[string]bool{"allowed.example.com": true}}
	s := NewStore(StoreConfig{NodeID: "node-a", Registry: reg})

	d := &Delta{
		SiteID: "unknown.example.com",
		Key:    "k",
		Value:  &Value{Base: []byte("x"), UpdatedAt: 1},
	}

	err := s.MergeDelta(d)
	if err == nil {
		t.Error("expected error for unknown site ID")
	}
}

func TestStore_DeleteNamespace(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "k1", []byte("v1"))
	_ = s.Set("f", "k2", []byte("v2"))

	s.DeleteNamespace("f")

	_, ok := s.Get("f", "k1")
	if ok {
		t.Error("expected k1 to be gone after namespace delete")
	}

	keys := s.ListKeys("f")
	if keys != nil {
		t.Errorf("expected nil keys after namespace delete, got %v", keys)
	}
}

func TestStore_Snapshot(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f1", "k1", []byte("v1"))
	_ = s.Set("f2", "k2", []byte("v2"))

	snap := s.Snapshot()

	if len(snap) != 2 {
		t.Fatalf("got %d namespaces, want 2", len(snap))
	}
	if !bytes.Equal(snap["f1"]["k1"].Base, []byte("v1")) {
		t.Error("snapshot f1.k1 mismatch")
	}
	if !bytes.Equal(snap["f2"]["k2"].Base, []byte("v2")) {
		t.Error("snapshot f2.k2 mismatch")
	}

	snap["f1"]["k1"].Base[0] = 'X'
	val, _ := s.Get("f1", "k1")
	if val[0] == 'X' {
		t.Error("snapshot mutation leaked into store")
	}
}

func TestStore_MergeFullState(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "k", []byte("local"))

	remoteTS := s.hlc.Now() + (1 << 30)
	remote := map[string]map[string]*Value{
		"f": {
			"k": {
				Base:      []byte("remote"),
				BaseTime:  remoteTS,
				BaseNode:  "node-b",
				UpdatedAt: remoteTS,
			},
			"k2": {
				Base:      []byte("new"),
				BaseTime:  remoteTS,
				BaseNode:  "node-b",
				UpdatedAt: remoteTS,
			},
		},
	}

	s.MergeFullState(remote)

	val, ok := s.Get("f", "k")
	if !ok || !bytes.Equal(val, []byte("remote")) {
		t.Errorf("k: got %q, want %q", val, "remote")
	}

	val, ok = s.Get("f", "k2")
	if !ok || !bytes.Equal(val, []byte("new")) {
		t.Errorf("k2: got %q, want %q", val, "new")
	}
}

func TestStore_GCTombstones(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "k1", []byte("v1"))
	_ = s.Set("f", "k2", []byte("v2"))
	_ = s.Delete("f", "k1")

	cutoff := s.hlc.Now() + (1 << 30)
	removed := s.GCTombstones(cutoff)

	if removed != 1 {
		t.Errorf("removed %d, want 1", removed)
	}

	_, ok := s.Get("f", "k2")
	if !ok {
		t.Error("live key k2 should survive GC")
	}
}

func TestStore_NamespaceSize(t *testing.T) {
	s := newTestStore("node-a")

	if s.NamespaceSize("empty") != 0 {
		t.Error("expected 0 for empty namespace")
	}

	_ = s.Set("f", "key1", []byte("value1"))
	size := s.NamespaceSize("f")
	if size <= 0 {
		t.Errorf("expected positive size, got %d", size)
	}
}

func TestStore_TotalKeys(t *testing.T) {
	s := newTestStore("node-a")

	if s.TotalKeys() != 0 {
		t.Errorf("expected 0, got %d", s.TotalKeys())
	}

	_ = s.Set("f1", "k1", []byte("v"))
	_ = s.Set("f2", "k2", []byte("v"))

	if s.TotalKeys() != 2 {
		t.Errorf("expected 2, got %d", s.TotalKeys())
	}
}

func TestStore_ConcurrentReadWrite(t *testing.T) {
	s := newTestStore("node-a")

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		key := "k"
		go func() {
			defer wg.Done()
			_ = s.Set("f", key, []byte("value"))
		}()
		go func() {
			defer wg.Done()
			s.Get("f", key)
		}()
	}
	wg.Wait()
}

func TestStore_ConcurrentIncrements(t *testing.T) {
	s := newTestStore("node-a")

	var wg sync.WaitGroup
	n := 100
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.Increment("f", "counter", 1)
		}()
	}
	wg.Wait()

	val, ok := s.GetCounter("f", "counter")
	if !ok {
		t.Fatal("counter not found")
	}
	if val != int64(n) {
		t.Errorf("got %d, want %d", val, n)
	}
}

func TestStore_SetInvalidKey(t *testing.T) {
	s := newTestStore("node-a")

	err := s.Set("f", "bad key!", []byte("v"))
	if err == nil {
		t.Error("expected error for invalid key")
	}
}

func TestStore_SetOversizeValue(t *testing.T) {
	s := newTestStore("node-a")

	big := make([]byte, MaxValueSize+1)
	err := s.Set("f", "k", big)
	if err == nil {
		t.Error("expected error for oversize value")
	}
}

func TestStore_ResurrectAfterDelete(t *testing.T) {
	s := newTestStore("node-a")

	_ = s.Set("f", "k", []byte("alive"))
	_ = s.Delete("f", "k")

	_, ok := s.Get("f", "k")
	if ok {
		t.Fatal("expected not found after delete")
	}

	_ = s.Set("f", "k", []byte("back"))

	val, ok := s.Get("f", "k")
	if !ok {
		t.Fatal("expected key to exist after resurrection")
	}
	if !bytes.Equal(val, []byte("back")) {
		t.Errorf("got %q, want %q", val, "back")
	}
}

func TestStore_MultiNodeMerge(t *testing.T) {
	a := newTestStore("node-a")
	b := newTestStore("node-b")

	_, _ = a.Increment("f", "counter", 5)
	_, _ = b.Increment("f", "counter", 3)

	snapA := a.Snapshot()
	snapB := b.Snapshot()

	a.MergeFullState(snapB)
	b.MergeFullState(snapA)

	valA, _ := a.GetCounter("f", "counter")
	valB, _ := b.GetCounter("f", "counter")

	if valA != valB {
		t.Errorf("stores diverged: a=%d, b=%d", valA, valB)
	}
	if valA != 8 {
		t.Errorf("got %d, want 8 (5 from node-a + 3 from node-b)", valA)
	}
}
