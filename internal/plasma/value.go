package plasma

// Value is the CRDT state for a single Plasma key.
// It combines a last-writer-wins (LWW) register with a PN-Counter,
// plus a tombstone mechanism for deletes.
type Value struct {
	Base     []byte `json:"base,omitempty"`
	BaseTime int64  `json:"base_time"`
	BaseNode string `json:"base_node,omitempty"`

	PCounters map[string]int64 `json:"p_counters,omitempty"`
	NCounters map[string]int64 `json:"n_counters,omitempty"`

	Deleted     bool   `json:"deleted,omitempty"`
	DeletedTime int64  `json:"deleted_time,omitempty"`
	DeletedNode string `json:"deleted_node,omitempty"`

	UpdatedAt int64 `json:"updated_at"`
}

// IsDeleted returns true if this key is logically deleted.
// A Set with BaseTime > DeletedTime un-deletes (resurrects) the key.
func (v *Value) IsDeleted() bool {
	return v.Deleted && v.DeletedTime > v.BaseTime
}

// EffectiveBytes returns the raw LWW base value if the key is live.
// For counter reads, use EffectiveCounter instead.
func (v *Value) EffectiveBytes() ([]byte, bool) {
	if v.IsDeleted() {
		return nil, false
	}
	return v.Base, true
}

// EffectiveCounter returns the counter value: base interpreted as int64 + sum(PCounters) - sum(NCounters).
func (v *Value) EffectiveCounter() (int64, bool) {
	if v.IsDeleted() {
		return 0, false
	}

	var base int64
	if len(v.Base) == 8 {
		base = int64(v.Base[0]) | int64(v.Base[1])<<8 | int64(v.Base[2])<<16 | int64(v.Base[3])<<24 |
			int64(v.Base[4])<<32 | int64(v.Base[5])<<40 | int64(v.Base[6])<<48 | int64(v.Base[7])<<56
	}

	for _, p := range v.PCounters {
		base += p
	}
	for _, n := range v.NCounters {
		base -= n
	}
	return base, true
}

// Merge applies CRDT merge semantics. Commutative, associative, idempotent.
func (v *Value) Merge(remote *Value) {
	// 1. Merge LWW base register
	if remote.BaseTime > v.BaseTime ||
		(remote.BaseTime == v.BaseTime && remote.BaseNode > v.BaseNode) {
		v.Base = copyBytes(remote.Base)
		v.BaseTime = remote.BaseTime
		v.BaseNode = remote.BaseNode
	}

	// 2. Merge PN-Counter (take max per node)
	if remote.PCounters != nil {
		if v.PCounters == nil {
			v.PCounters = make(map[string]int64, len(remote.PCounters))
		}
		for nodeID, remoteVal := range remote.PCounters {
			if remoteVal > v.PCounters[nodeID] {
				v.PCounters[nodeID] = remoteVal
			}
		}
	}
	if remote.NCounters != nil {
		if v.NCounters == nil {
			v.NCounters = make(map[string]int64, len(remote.NCounters))
		}
		for nodeID, remoteVal := range remote.NCounters {
			if remoteVal > v.NCounters[nodeID] {
				v.NCounters[nodeID] = remoteVal
			}
		}
	}

	// 3. Merge tombstone
	if remote.DeletedTime > v.DeletedTime ||
		(remote.DeletedTime == v.DeletedTime && remote.DeletedNode > v.DeletedNode) {
		v.Deleted = remote.Deleted
		v.DeletedTime = remote.DeletedTime
		v.DeletedNode = remote.DeletedNode
	}

	// 4. Update metadata
	if remote.UpdatedAt > v.UpdatedAt {
		v.UpdatedAt = remote.UpdatedAt
	}
}

// Clone returns a deep copy of the value.
func (v *Value) Clone() *Value {
	c := &Value{
		Base:        copyBytes(v.Base),
		BaseTime:    v.BaseTime,
		BaseNode:    v.BaseNode,
		Deleted:     v.Deleted,
		DeletedTime: v.DeletedTime,
		DeletedNode: v.DeletedNode,
		UpdatedAt:   v.UpdatedAt,
	}
	if v.PCounters != nil {
		c.PCounters = make(map[string]int64, len(v.PCounters))
		for k, val := range v.PCounters {
			c.PCounters[k] = val
		}
	}
	if v.NCounters != nil {
		c.NCounters = make(map[string]int64, len(v.NCounters))
		for k, val := range v.NCounters {
			c.NCounters[k] = val
		}
	}
	return c
}

func copyBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	c := make([]byte, len(b))
	copy(c, b)
	return c
}

// encodeInt64 encodes an int64 as 8 little-endian bytes.
func encodeInt64(v int64) []byte {
	b := make([]byte, 8)
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
	b[4] = byte(v >> 32)
	b[5] = byte(v >> 40)
	b[6] = byte(v >> 48)
	b[7] = byte(v >> 56)
	return b
}
