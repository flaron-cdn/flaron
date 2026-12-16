package plasma

import (
	"bytes"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
)

// perEntryOverheadBytes is the estimated per-key overhead (struct headers,
// map entry, HLC metadata) used when accounting namespace size.
const perEntryOverheadBytes = 200

// Broadcaster queues deltas for gossip transmission.
// Implemented by the memberlist delegate layer.
type Broadcaster interface {
	QueueBroadcast(msg []byte)
}

// namespace holds all CRDT values for a single site.
type namespace struct {
	mu      sync.RWMutex
	entries map[string]*Value
}

// Store is the Plasma cross-edge K/V store.
// Per-namespace CRDT state with gossip broadcast integration.
type Store struct {
	mu         sync.RWMutex
	namespaces map[string]*namespace
	nodeID     string
	hlc        *HLC
	registry   SiteRegistry
	broadcast  Broadcaster

	totalKeys atomic.Int64
}

// StoreConfig configures a new Plasma store.
type StoreConfig struct {
	NodeID   string
	Registry SiteRegistry
}

// NewStore creates a Plasma store.
func NewStore(cfg StoreConfig) *Store {
	return &Store{
		namespaces: make(map[string]*namespace),
		nodeID:     cfg.NodeID,
		hlc:        NewHLC(),
		registry:   cfg.Registry,
	}
}

// SetBroadcaster attaches a broadcast queue for gossip delta transmission.
func (s *Store) SetBroadcaster(b Broadcaster) {
	s.broadcast = b
}

// HLC returns the store's hybrid logical clock.
func (s *Store) HLC() *HLC {
	return s.hlc
}

func (s *Store) getOrCreateNS(siteID string) *namespace {
	s.mu.RLock()
	ns, ok := s.namespaces[siteID]
	s.mu.RUnlock()
	if ok {
		return ns
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	ns, ok = s.namespaces[siteID]
	if ok {
		return ns
	}
	ns = &namespace{entries: make(map[string]*Value)}
	s.namespaces[siteID] = ns
	return ns
}

func (s *Store) getNS(siteID string) *namespace {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.namespaces[siteID]
}

// Get returns the effective bytes for a key, or nil if not found/tombstoned.
func (s *Store) Get(siteID, key string) ([]byte, bool) {
	ns := s.getNS(siteID)
	if ns == nil {
		return nil, false
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()

	v, ok := ns.entries[key]
	if !ok {
		return nil, false
	}
	return v.EffectiveBytes()
}

// GetValue returns a deep copy of the full CRDT value for a key.
// Returns nil if the key doesn't exist or is tombstoned.
func (s *Store) GetValue(siteID, key string) (*Value, bool) {
	ns := s.getNS(siteID)
	if ns == nil {
		return nil, false
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()

	v, ok := ns.entries[key]
	if !ok || v.IsDeleted() {
		return nil, false
	}
	return v.Clone(), true
}

// GetCounter returns the effective counter value for a key.
func (s *Store) GetCounter(siteID, key string) (int64, bool) {
	ns := s.getNS(siteID)
	if ns == nil {
		return 0, false
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()

	v, ok := ns.entries[key]
	if !ok {
		return 0, false
	}
	return v.EffectiveCounter()
}

// Set performs an LWW write. Does NOT reset counters.
func (s *Store) Set(siteID, key string, value []byte) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	if len(value) > MaxValueSize {
		return fmt.Errorf("plasma: value size %d exceeds %d limit", len(value), MaxValueSize)
	}

	ts := s.hlc.Now()
	ns := s.getOrCreateNS(siteID)

	ns.mu.Lock()
	v, ok := ns.entries[key]
	if !ok {
		v = &Value{}
		ns.entries[key] = v
		s.totalKeys.Add(1)
	}
	v.Base = copyBytes(value)
	v.BaseTime = ts
	v.BaseNode = s.nodeID
	v.UpdatedAt = ts
	// Clone while still holding the lock so concurrent writers can't mutate
	// v mid-clone once we release it.
	vClone := v.Clone()
	ns.mu.Unlock()

	s.queueDeltaCloned(siteID, key, vClone)
	return nil
}

// Delete tombstones a key.
func (s *Store) Delete(siteID, key string) error {
	if err := ValidateKey(key); err != nil {
		return err
	}

	ts := s.hlc.Now()
	ns := s.getOrCreateNS(siteID)

	ns.mu.Lock()
	v, ok := ns.entries[key]
	if !ok {
		v = &Value{}
		ns.entries[key] = v
		s.totalKeys.Add(1)
	}
	v.Deleted = true
	v.DeletedTime = ts
	v.DeletedNode = s.nodeID
	v.UpdatedAt = ts
	vClone := v.Clone()
	ns.mu.Unlock()

	s.queueDeltaCloned(siteID, key, vClone)
	return nil
}

// Increment adds delta to the PN-Counter positive side.
// Returns the new effective counter value.
func (s *Store) Increment(siteID, key string, delta int64) (int64, error) {
	if err := ValidateKey(key); err != nil {
		return 0, err
	}
	if delta <= 0 {
		return 0, fmt.Errorf("plasma: increment delta must be positive, got %d", delta)
	}

	ns := s.getOrCreateNS(siteID)

	ns.mu.Lock()
	v, ok := ns.entries[key]
	if !ok {
		v = &Value{
			Base: encodeInt64(0),
		}
		ns.entries[key] = v
		s.totalKeys.Add(1)
	}
	if v.PCounters == nil {
		v.PCounters = make(map[string]int64, 1)
	}
	v.PCounters[s.nodeID] += delta
	v.UpdatedAt = s.hlc.Now()

	result, _ := v.EffectiveCounter()
	vClone := v.Clone()
	ns.mu.Unlock()

	s.queueDeltaCloned(siteID, key, vClone)
	return result, nil
}

// Decrement adds delta to the PN-Counter negative side.
// Returns the new effective counter value.
func (s *Store) Decrement(siteID, key string, delta int64) (int64, error) {
	if err := ValidateKey(key); err != nil {
		return 0, err
	}
	if delta <= 0 {
		return 0, fmt.Errorf("plasma: decrement delta must be positive, got %d", delta)
	}

	ns := s.getOrCreateNS(siteID)

	ns.mu.Lock()
	v, ok := ns.entries[key]
	if !ok {
		v = &Value{
			Base: encodeInt64(0),
		}
		ns.entries[key] = v
		s.totalKeys.Add(1)
	}
	if v.NCounters == nil {
		v.NCounters = make(map[string]int64, 1)
	}
	v.NCounters[s.nodeID] += delta
	v.UpdatedAt = s.hlc.Now()

	result, _ := v.EffectiveCounter()
	vClone := v.Clone()
	ns.mu.Unlock()

	s.queueDeltaCloned(siteID, key, vClone)
	return result, nil
}

// Reset performs an LWW write that also clears all PN-Counter state.
// Use for "zero counter at midnight" scenarios.
func (s *Store) Reset(siteID, key string, value []byte) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	if len(value) > MaxValueSize {
		return fmt.Errorf("plasma: value size %d exceeds %d limit", len(value), MaxValueSize)
	}

	ts := s.hlc.Now()
	ns := s.getOrCreateNS(siteID)

	ns.mu.Lock()
	v, ok := ns.entries[key]
	if !ok {
		v = &Value{}
		ns.entries[key] = v
		s.totalKeys.Add(1)
	}
	v.Base = copyBytes(value)
	v.BaseTime = ts
	v.BaseNode = s.nodeID
	v.PCounters = nil
	v.NCounters = nil
	v.UpdatedAt = ts
	vClone := v.Clone()
	ns.mu.Unlock()

	s.queueDeltaCloned(siteID, key, vClone)
	return nil
}

// CompareAndSwap performs a conditional LWW write.
// Compares the current effective bytes against expected; if equal, sets to newVal.
// Returns true if the swap succeeded. Local-only atomicity — not distributed CAS.
func (s *Store) CompareAndSwap(siteID, key string, expected, newVal []byte) (bool, error) {
	if err := ValidateKey(key); err != nil {
		return false, err
	}
	if len(newVal) > MaxValueSize {
		return false, fmt.Errorf("plasma: value size %d exceeds %d limit", len(newVal), MaxValueSize)
	}

	ts := s.hlc.Now()
	ns := s.getOrCreateNS(siteID)

	ns.mu.Lock()
	v, ok := ns.entries[key]

	var current []byte
	if ok {
		current, _ = v.EffectiveBytes()
	}

	if !bytes.Equal(current, expected) {
		ns.mu.Unlock()
		return false, nil
	}

	if !ok {
		v = &Value{}
		ns.entries[key] = v
		s.totalKeys.Add(1)
	}
	v.Base = copyBytes(newVal)
	v.BaseTime = ts
	v.BaseNode = s.nodeID
	v.UpdatedAt = ts
	vClone := v.Clone()
	ns.mu.Unlock()

	s.queueDeltaCloned(siteID, key, vClone)
	return true, nil
}

// ListKeys returns all non-tombstoned keys for a site namespace.
func (s *Store) ListKeys(siteID string) []string {
	ns := s.getNS(siteID)
	if ns == nil {
		return nil
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()

	keys := make([]string, 0, len(ns.entries))
	for k, v := range ns.entries {
		if !v.IsDeleted() {
			keys = append(keys, k)
		}
	}
	return keys
}

// MergeDelta applies a remote CRDT delta into the local store.
// Called by the gossip delegate on incoming messages.
func (s *Store) MergeDelta(d *Delta) error {
	nsSize := s.NamespaceSize(d.SiteID)
	if err := ValidateDelta(d, s.registry, nsSize); err != nil {
		return err
	}

	if d.Value != nil {
		s.hlc.Witness(d.Value.UpdatedAt)
	}

	ns := s.getOrCreateNS(d.SiteID)

	ns.mu.Lock()
	defer ns.mu.Unlock()

	existing, ok := ns.entries[d.Key]
	if !ok {
		ns.entries[d.Key] = d.Value.Clone()
		s.totalKeys.Add(1)
		return nil
	}
	existing.Merge(d.Value)
	return nil
}

// NamespaceSize returns the approximate byte size of a namespace.
func (s *Store) NamespaceSize(siteID string) int64 {
	ns := s.getNS(siteID)
	if ns == nil {
		return 0
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()

	return namespaceSizeLocked(ns)
}

// namespaceSizeLocked sums the approximate byte size of a namespace. The
// caller must hold ns.mu (read or write).
func namespaceSizeLocked(ns *namespace) int64 {
	var size int64
	for k, v := range ns.entries {
		size += int64(len(k)) + int64(len(v.Base)) + perEntryOverheadBytes
		for nodeID := range v.PCounters {
			size += int64(len(nodeID)) + 8
		}
		for nodeID := range v.NCounters {
			size += int64(len(nodeID)) + 8
		}
	}
	return size
}

// DeleteNamespace tombstones all keys in a namespace and removes it.
// Called when a site is deleted via Raft FSM.
func (s *Store) DeleteNamespace(siteID string) {
	ns := s.getNS(siteID)
	if ns == nil {
		return
	}

	ts := s.hlc.Now()

	ns.mu.Lock()
	for key, v := range ns.entries {
		v.Deleted = true
		v.DeletedTime = ts
		v.DeletedNode = s.nodeID
		v.UpdatedAt = ts
		s.queueDelta(siteID, key, v)
	}
	ns.mu.Unlock()

	s.mu.Lock()
	delete(s.namespaces, siteID)
	s.mu.Unlock()
}

// Snapshot returns a deep copy of all namespace state for full-sync gossip.
func (s *Store) Snapshot() map[string]map[string]*Value {
	s.mu.RLock()
	nsIDs := make([]string, 0, len(s.namespaces))
	nsList := make([]*namespace, 0, len(s.namespaces))
	for id, ns := range s.namespaces {
		nsIDs = append(nsIDs, id)
		nsList = append(nsList, ns)
	}
	s.mu.RUnlock()

	result := make(map[string]map[string]*Value, len(nsIDs))
	for i, ns := range nsList {
		ns.mu.RLock()
		entries := make(map[string]*Value, len(ns.entries))
		for k, v := range ns.entries {
			entries[k] = v.Clone()
		}
		ns.mu.RUnlock()
		result[nsIDs[i]] = entries
	}
	return result
}

// MergeFullState merges a full state snapshot from a remote node.
// Used during push/pull anti-entropy sync.
func (s *Store) MergeFullState(state map[string]map[string]*Value) {
	for siteID, entries := range state {
		if len(entries) == 0 {
			continue
		}

		ns := s.getOrCreateNS(siteID)

		// Compute the starting namespace size once under the lock and then
		// accumulate the incremental growth locally — NamespaceSize() is O(N)
		// so calling it per-key would make this loop O(N²).
		ns.mu.Lock()
		nsSize := namespaceSizeLocked(ns)

		for key, remote := range entries {
			d := &Delta{
				SiteID: siteID,
				Key:    key,
				Value:  remote,
			}
			if err := ValidateDelta(d, s.registry, nsSize); err != nil {
				continue
			}
			if remote != nil {
				s.hlc.Witness(remote.UpdatedAt)
			}

			existing, ok := ns.entries[key]
			if !ok {
				ns.entries[key] = remote.Clone()
				s.totalKeys.Add(1)
			} else {
				existing.Merge(remote)
			}

			// Accumulate the estimated growth (same formula ValidateDelta uses).
			var valueLen int64
			if remote != nil {
				valueLen = int64(len(remote.Base))
			}
			nsSize += int64(len(key)) + valueLen + perEntryOverheadBytes
		}
		ns.mu.Unlock()
	}
}

// GCTombstones removes tombstones older than the given HLC timestamp.
func (s *Store) GCTombstones(olderThan int64) int {
	s.mu.RLock()
	nsIDs := make([]string, 0, len(s.namespaces))
	nsList := make([]*namespace, 0, len(s.namespaces))
	for id, ns := range s.namespaces {
		nsIDs = append(nsIDs, id)
		nsList = append(nsList, ns)
	}
	s.mu.RUnlock()

	var removed int
	for _, ns := range nsList {
		ns.mu.Lock()
		for key, v := range ns.entries {
			if v.IsDeleted() && v.DeletedTime < olderThan {
				delete(ns.entries, key)
				s.totalKeys.Add(-1)
				removed++
			}
		}
		ns.mu.Unlock()
	}
	return removed
}

// TotalKeys returns the total key count across all namespaces.
func (s *Store) TotalKeys() int64 {
	return s.totalKeys.Load()
}

// IsSiteKnown implements SiteRegistry for self-referential checks.
// Returns true if the store has a namespace for the given site ID.
func (s *Store) IsSiteKnown(siteID string) bool {
	if s.registry != nil {
		return s.registry.IsSiteKnown(siteID)
	}
	s.mu.RLock()
	_, ok := s.namespaces[siteID]
	s.mu.RUnlock()
	return ok
}

// queueDelta encodes a mutation and hands it to the broadcaster. v is cloned
// defensively before encoding so callers that still hold a reference can
// mutate safely afterwards.
func (s *Store) queueDelta(siteID, key string, v *Value) {
	if s.broadcast == nil {
		return
	}
	s.queueDeltaCloned(siteID, key, v.Clone())
}

// queueDeltaCloned encodes a pre-cloned value into the gossip wire format and
// hands the bytes to the broadcaster. Callers must pass a value they no longer
// mutate — typically one cloned under ns.mu.
func (s *Store) queueDeltaCloned(siteID, key string, v *Value) {
	if s.broadcast == nil {
		return
	}
	msg, err := EncodeDelta(&Delta{
		SiteID: siteID,
		Key:    key,
		Value:  v,
	})
	if err != nil {
		log.Printf("[WARN] plasma: failed to encode delta for %s/%s: %v", siteID, key, err)
		return
	}
	s.broadcast.QueueBroadcast(msg)
}
