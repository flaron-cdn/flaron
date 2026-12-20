package audit

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestStorePersistenceAndRingPruning(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit.db")

	store, err := Open(dbPath, 5)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= 8; i++ {
		res := "success"
		if i%2 == 0 {
			res = "failure" // should normalize to "failed"
		}
		err := store.Record(Entry{
			Timestamp: base.Add(time.Duration(i) * time.Minute),
			Actor:     fmt.Sprintf("user-%d", i%3),
			Action:    fmt.Sprintf("domain.update.%d", i),
			Resource:  "example.com",
			Result:    res,
			SourceIP:  "203.0.113.10",
		})
		if err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen and verify only latest 5 persisted.
	reopened, err := Open(dbPath, 5)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	entries := reopened.Entries()
	if len(entries) != 5 {
		t.Fatalf("expected 5 retained entries, got %d", len(entries))
	}
	if entries[0].ID != 4 || entries[4].ID != 8 {
		t.Fatalf("expected IDs 4..8, got %d..%d", entries[0].ID, entries[4].ID)
	}
	if entries[0].Result != "failed" {
		t.Fatalf("expected normalized result 'failed', got %q", entries[0].Result)
	}

	// Verify pagination & filters (newest first).
	q := reopened.Query(QueryFilter{
		Result:   "failure", // normalizes to "failed"
		Page:     1,
		PageSize: 2,
	})
	if q.Total != 3 {
		t.Fatalf("expected 3 failed entries (IDs 8,6,4), got %d", q.Total)
	}
	if len(q.Entries) != 2 || q.Entries[0].ID != 8 || q.Entries[1].ID != 6 {
		t.Fatalf("unexpected page 1 entries: %+v", q.Entries)
	}

	// Verify time range & search filter.
	q2 := reopened.Query(QueryFilter{
		From:   base.Add(6 * time.Minute),
		To:     base.Add(7 * time.Minute),
		Search: "domain.update.7",
	})
	if q2.Total != 1 || q2.Entries[0].ID != 7 {
		t.Fatalf("unexpected time/search query result: %+v", q2)
	}
}
