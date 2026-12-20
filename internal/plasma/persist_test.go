package plasma

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func testDB(t *testing.T) *bolt.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plasma_test.db")
	db, err := bolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		_ = os.Remove(path)
	})
	return db
}

func TestFlushAndLoad_RoundTrip(t *testing.T) {
	db := testDB(t)
	s := newTestStore("node-a")

	_ = s.Set("site-1", "key1", []byte("val1"))
	_ = s.Set("site-1", "key2", []byte("val2"))
	_ = s.Set("site-2", "keyA", []byte("valA"))
	_, _ = s.Increment("site-1", "counter", 5)
	_ = s.Delete("site-1", "key2")

	if err := s.FlushToDB(db); err != nil {
		t.Fatalf("FlushToDB: %v", err)
	}

	s2 := newTestStore("node-a")
	if err := s2.LoadFromDB(db); err != nil {
		t.Fatalf("LoadFromDB: %v", err)
	}

	val, ok := s2.Get("site-1", "key1")
	if !ok || !bytes.Equal(val, []byte("val1")) {
		t.Errorf("key1: got %q/%v, want val1/true", val, ok)
	}

	_, ok = s2.Get("site-1", "key2")
	if ok {
		t.Error("key2 should be tombstoned")
	}

	val, ok = s2.Get("site-2", "keyA")
	if !ok || !bytes.Equal(val, []byte("valA")) {
		t.Errorf("keyA: got %q/%v, want valA/true", val, ok)
	}

	cv, cok := s2.GetCounter("site-1", "counter")
	if !cok {
		t.Fatal("counter not found after load")
	}
	if cv != 5 {
		t.Errorf("counter: got %d, want 5", cv)
	}
}

func TestFlushAndLoad_HLCRestored(t *testing.T) {
	db := testDB(t)
	s := newTestStore("node-a")

	ts1 := s.hlc.Now()
	ts2 := s.hlc.Now()
	_ = ts1
	_ = ts2

	if err := s.FlushToDB(db); err != nil {
		t.Fatalf("FlushToDB: %v", err)
	}

	s2 := newTestStore("node-b")
	if err := s2.LoadFromDB(db); err != nil {
		t.Fatalf("LoadFromDB: %v", err)
	}

	ts3 := s2.hlc.Now()
	if ts3 <= ts2 {
		t.Errorf("restored HLC should advance: ts3=%d, ts2=%d", ts3, ts2)
	}
}

func TestFlushAndLoad_EmptyStore(t *testing.T) {
	db := testDB(t)
	s := newTestStore("node-a")

	if err := s.FlushToDB(db); err != nil {
		t.Fatalf("FlushToDB: %v", err)
	}

	s2 := newTestStore("node-a")
	if err := s2.LoadFromDB(db); err != nil {
		t.Fatalf("LoadFromDB: %v", err)
	}

	if s2.TotalKeys() != 0 {
		t.Errorf("expected 0 keys, got %d", s2.TotalKeys())
	}
}

func TestLoadFromDB_NoBuckets(t *testing.T) {
	db := testDB(t)
	s := newTestStore("node-a")

	if err := s.LoadFromDB(db); err != nil {
		t.Fatalf("LoadFromDB on empty DB: %v", err)
	}
}

func TestFlushOverwritesPrevious(t *testing.T) {
	db := testDB(t)
	s := newTestStore("node-a")

	_ = s.Set("f", "k", []byte("v1"))
	_ = s.FlushToDB(db)

	_ = s.Set("f", "k", []byte("v2"))
	_ = s.FlushToDB(db)

	s2 := newTestStore("node-a")
	_ = s2.LoadFromDB(db)

	val, ok := s2.Get("f", "k")
	if !ok || !bytes.Equal(val, []byte("v2")) {
		t.Errorf("got %q, want v2 (second flush should overwrite)", val)
	}
}
