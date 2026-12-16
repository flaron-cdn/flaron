package admin

import (
	"strconv"

	"github.com/flaron-cdn/flaron/internal/audit"
)

type persistentAuditAdapter struct {
	store *audit.Store
}

// NewPersistentAuditStore wraps a persistent bbolt *audit.Store as an admin.AuditStore.
func NewPersistentAuditStore(s *audit.Store) AuditStore {
	if s == nil {
		return nil
	}
	return &persistentAuditAdapter{store: s}
}

func (a *persistentAuditAdapter) Record(e AuditEntry) {
	_ = a.store.Record(audit.Entry{
		Timestamp: e.Timestamp,
		Actor:     e.User,
		KeyID:     e.KeyID,
		Action:    e.Action,
		Resource:  e.Resource,
		Detail:    e.Detail,
		Result:    e.Result,
		SourceIP:  e.SourceIP,
	})
}

func (a *persistentAuditAdapter) Entries() []AuditEntry {
	src := a.store.Entries()
	out := make([]AuditEntry, len(src))
	for i, e := range src {
		out[i] = auditEntryFromStore(e)
	}
	return out
}

func (a *persistentAuditAdapter) Query(f AuditFilter) AuditQueryResult {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	page := (offset / limit) + 1

	res := a.store.Query(audit.QueryFilter{
		Actor:    f.Actor,
		Action:   f.Action,
		Resource: f.Resource,
		Result:   f.Result,
		From:     f.From,
		To:       f.To,
		Page:     page,
		PageSize: limit,
	})
	entries := make([]AuditEntry, len(res.Entries))
	for i, e := range res.Entries {
		entries[i] = auditEntryFromStore(e)
	}
	return AuditQueryResult{
		Entries: entries,
		Total:   res.Total,
		Limit:   limit,
		Offset:  offset,
	}
}

func auditEntryFromStore(e audit.Entry) AuditEntry {
	return AuditEntry{
		ID:        strconv.FormatUint(e.ID, 10),
		Timestamp: e.Timestamp,
		User:      e.Actor,
		KeyID:     e.KeyID,
		Action:    e.Action,
		Resource:  e.Resource,
		SourceIP:  e.SourceIP,
		Result:    e.Result,
		Detail:    e.Detail,
	}
}
