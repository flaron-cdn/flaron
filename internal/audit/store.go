package audit

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	// DefaultMaxEntries bounds the persistent audit ring to 50,000 events.
	DefaultMaxEntries = 50_000
	defaultPageSize   = 50
	maxPageSize       = 500
)

var auditBucket = []byte("audit_entries")

// Entry represents a single recorded security or administrative event.
type Entry struct {
	ID        uint64    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Actor     string    `json:"actor"`
	KeyID     string    `json:"key_id,omitempty"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Result    string    `json:"result"`
	SourceIP  string    `json:"source_ip,omitempty"`
}

// QueryFilter controls filtering and pagination for Store.Query.
type QueryFilter struct {
	Actor    string
	Action   string
	Resource string
	Result   string
	Search   string
	From     time.Time
	To       time.Time
	Page     int
	PageSize int
}

// QueryResult is the paginated response returned by Store.Query (newest first).
type QueryResult struct {
	Entries  []Entry `json:"entries"`
	Total    int     `json:"total"`
	Page     int     `json:"page"`
	PageSize int     `json:"page_size"`
}

// Store is a thread-safe, bounded persistent (bbolt) or in-memory audit log.
type Store struct {
	mu         sync.RWMutex
	db         *bolt.DB
	maxEntries int
	nextID     uint64
	entries    []Entry // oldest -> newest in-memory mirror
}

// Open opens a persistent bbolt audit store at path. If path is empty,
// the store operates in memory only (useful for tests).
func Open(path string, maxEntries int) (*Store, error) {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	s := &Store{
		maxEntries: maxEntries,
		entries:    make([]Entry, 0, min(maxEntries, 1024)),
	}
	if path == "" {
		return s, nil
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: mkdir %s: %w", filepath.Dir(path), err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("audit: open bbolt %s: %w", path, err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(auditBucket)
		return err
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("audit: init bucket: %w", err)
	}
	s.db = db

	if err := s.loadFromDB(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) loadFromDB() error {
	return s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(auditBucket)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var e Entry
			if err := json.Unmarshal(v, &e); err != nil {
				continue
			}
			if e.ID > s.nextID {
				s.nextID = e.ID
			}
			s.entries = append(s.entries, e)
		}
		if len(s.entries) > s.maxEntries {
			s.entries = append([]Entry(nil), s.entries[len(s.entries)-s.maxEntries:]...)
		}
		return nil
	})
}

// NormalizeResult canonicalizes audit result strings to "success" or "failed".
func NormalizeResult(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "success", "ok", "allowed":
		return "success"
	case "failed", "failure", "error", "denied", "rejected":
		return "failed"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// Record persists an audit event, pruning oldest entries if the store exceeds maxEntries.
func (s *Store) Record(e Entry) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	} else {
		e.Timestamp = e.Timestamp.UTC()
	}
	e.Result = NormalizeResult(e.Result)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.nextID++
	e.ID = s.nextID

	if s.db != nil {
		data, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("audit: marshal entry: %w", err)
		}
		if err := s.db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(auditBucket)
			if err := b.Put(encodeID(e.ID), data); err != nil {
				return err
			}
			// Prune oldest entries exceeding maxEntries.
			excess := b.Stats().KeyN - s.maxEntries
			if excess > 0 {
				c := b.Cursor()
				for k, _ := c.First(); k != nil && excess > 0; k, _ = c.Next() {
					if err := b.Delete(k); err != nil {
						return err
					}
					excess--
				}
			}
			return nil
		}); err != nil {
			return fmt.Errorf("audit: persist entry: %w", err)
		}
	}

	if len(s.entries) >= s.maxEntries {
		copy(s.entries, s.entries[1:])
		s.entries[len(s.entries)-1] = e
	} else {
		s.entries = append(s.entries, e)
	}
	return nil
}

// Entries returns a copy of all retained entries oldest-first.
func (s *Store) Entries() []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Entry, len(s.entries))
	copy(out, s.entries)
	return out
}

// Query filters and paginates audit entries newest-first.
func (s *Store) Query(f QueryFilter) QueryResult {
	page := f.Page
	if page < 1 {
		page = 1
	}
	pageSize := f.PageSize
	if pageSize <= 0 {
		pageSize = defaultPageSize
	}
	if pageSize > maxPageSize {
		pageSize = maxPageSize
	}

	actor := strings.ToLower(strings.TrimSpace(f.Actor))
	action := strings.ToLower(strings.TrimSpace(f.Action))
	resource := strings.ToLower(strings.TrimSpace(f.Resource))
	result := ""
	if strings.TrimSpace(f.Result) != "" {
		result = NormalizeResult(f.Result)
	}
	search := strings.ToLower(strings.TrimSpace(f.Search))

	s.mu.RLock()
	defer s.mu.RUnlock()

	matched := make([]Entry, 0)
	for i := len(s.entries) - 1; i >= 0; i-- {
		e := s.entries[i]
		if !f.From.IsZero() && e.Timestamp.Before(f.From) {
			continue
		}
		if !f.To.IsZero() && e.Timestamp.After(f.To) {
			continue
		}
		if actor != "" && !strings.Contains(strings.ToLower(e.Actor), actor) {
			continue
		}
		if action != "" && !strings.Contains(strings.ToLower(e.Action), action) {
			continue
		}
		if resource != "" && !strings.Contains(strings.ToLower(e.Resource), resource) {
			continue
		}
		if result != "" && e.Result != result {
			continue
		}
		if search != "" {
			if !strings.Contains(strings.ToLower(e.Actor), search) &&
				!strings.Contains(strings.ToLower(e.Action), search) &&
				!strings.Contains(strings.ToLower(e.Resource), search) &&
				!strings.Contains(strings.ToLower(e.Detail), search) &&
				!strings.Contains(strings.ToLower(e.SourceIP), search) &&
				!strings.Contains(strings.ToLower(e.KeyID), search) {
				continue
			}
		}
		matched = append(matched, e)
	}

	total := len(matched)
	start := (page - 1) * pageSize
	if start >= total {
		return QueryResult{
			Entries:  []Entry{},
			Total:    total,
			Page:     page,
			PageSize: pageSize,
		}
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return QueryResult{
		Entries:  matched[start:end],
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}
}

// Close closes the underlying bbolt database, if any.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		err := s.db.Close()
		s.db = nil
		return err
	}
	return nil
}

func encodeID(id uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], id)
	return buf[:]
}
