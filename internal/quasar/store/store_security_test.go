package store

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func openTestStore(t *testing.T) *LocalStore {
	t.Helper()
	dir := t.TempDir()
	db, err := bolt.Open(filepath.Join(dir, "quasar.db"), 0o600, nil)
	if err != nil {
		t.Fatalf("bolt.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := New(db, dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	return s
}

func TestLocalStore_DeletePreservesCrossBucketDeduplicatedBlob(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	payload := []byte("shared deduplicated content across buckets")

	metaA, err := s.Put(ctx, "bucket-a", "obj1", bytes.NewReader(payload), int64(len(payload)), "text/plain")
	if err != nil {
		t.Fatalf("put bucket-a: %v", err)
	}
	metaB, err := s.Put(ctx, "bucket-b", "obj2", bytes.NewReader(payload), int64(len(payload)), "text/plain")
	if err != nil {
		t.Fatalf("put bucket-b: %v", err)
	}
	if metaA.ContentHash != metaB.ContentHash {
		t.Fatalf("expected identical content hash")
	}

	// Deleting from bucket-a must NOT unlink the blob while bucket-b still references it.
	if err := s.Delete(ctx, "bucket-a", "obj1"); err != nil {
		t.Fatalf("delete bucket-a: %v", err)
	}
	if !s.HasBlob(metaB.ContentHash) {
		t.Fatal("blob was unlinked while still referenced by bucket-b")
	}
	rc, _, err := s.Get(ctx, "bucket-b", "obj2")
	if err != nil {
		t.Fatalf("get bucket-b after bucket-a delete: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("bucket-b payload corrupted: got %q", got)
	}

	// Deleting the final reference removes the blob.
	if err := s.Delete(ctx, "bucket-b", "obj2"); err != nil {
		t.Fatalf("delete bucket-b: %v", err)
	}
	if s.HasBlob(metaB.ContentHash) {
		t.Fatal("expected blob to be removed after last reference deleted")
	}
}

func TestLocalStore_RejectsInvalidContentHash(t *testing.T) {
	s := openTestStore(t)
	badHashes := []string{
		"",
		"abc",
		"../../../../etc/passwd",
		"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde/",
	}
	for _, h := range badHashes {
		if s.HasBlob(h) {
			t.Errorf("HasBlob(%q) returned true", h)
		}
		if _, err := s.OpenBlob(h); err == nil {
			t.Errorf("OpenBlob(%q) unexpectedly succeeded", h)
		}
	}
}
