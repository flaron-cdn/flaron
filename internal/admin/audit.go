package admin

import (
	"sync"
	"time"
)

// AuditLog is an append-only, bounded in-memory log of security-relevant events.
type AuditLog struct {
	mu      sync.Mutex
	entries []AuditEntry
	maxSize int
}

func NewAuditLog(maxSize int) *AuditLog {
	return &AuditLog{
		entries: make([]AuditEntry, 0, maxSize),
		maxSize: maxSize,
	}
}

// Record appends an audit entry. Timestamp is set automatically if zero.
func (a *AuditLog) Record(entry AuditEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}

	if len(a.entries) >= a.maxSize {
		// Ring buffer: drop oldest entry
		copy(a.entries, a.entries[1:])
		a.entries[len(a.entries)-1] = entry
		return
	}

	a.entries = append(a.entries, entry)
}

// Entries returns a copy of all audit entries.
func (a *AuditLog) Entries() []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()

	result := make([]AuditEntry, len(a.entries))
	copy(result, a.entries)
	return result
}
