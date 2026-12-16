package spark

import (
	"container/list"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	MinTTLSecs     = 60
	MaxTTLSecs     = 604800
	DefaultMaxKeys = 1000

	defaultMaxBytesPerNS = 10 << 20  // 10 MB
	defaultMaxTotalBytes = 512 << 20 // 512 MB
	defaultFlushInterval = time.Second
	defaultFlushBatch    = 100
	defaultSweepInterval = 30 * time.Second

	bucketPrefix    = "site_kv_"
	oldBucketPrefix = "flare_kv_"
	entryOverhead   = 112 // map entry + list.Element + SparkEntry struct + slice headers
)

var siteIDRe = regexp.MustCompile(`^[a-zA-Z0-9:._\-]{1,256}$`)

var (
	ErrInvalidSiteID = errors.New("spark: invalid site ID")
	ErrInvalidTTL    = errors.New("spark: TTL must be between 60 and 604800 seconds")
	ErrValueTooLarge = errors.New("spark: entry exceeds namespace byte limit")
	ErrDiskQuota     = errors.New("spark: node disk quota exceeded")
)

type sparkEntry struct {
	value     []byte
	expiresAt int64 // unix nano
	accessAt  int64 // unix nano
	size      int64
}

type lruEntry struct {
	key   string
	entry *sparkEntry
}

type sparkNamespace struct {
	mu      sync.RWMutex
	entries map[string]*list.Element
	order   *list.List
	size    int64
}

type flushItem struct {
	siteID string
	key    string
	value  *diskEntry // nil = delete
}

type diskEntry struct {
	expiresAt int64
	value     []byte
}

type Store struct {
	mu         sync.RWMutex
	namespaces map[string]*sparkNamespace
	db         *bolt.DB
	maxKeys    int
	maxPerNS   int64
	maxTotal   int64
	minTTL     int64
	totalBytes atomic.Int64

	// writeFailures counts bbolt write errors surfaced by writeBatch /
	// Clear. Exported via WriteFailures() for metrics and health probes.
	writeFailures atomic.Int64

	flushCh   chan flushItem
	flushDone chan chan struct{} // send a channel, receive ack when flush completes
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

type Option func(*Store)

func WithMaxKeys(n int) Option {
	return func(s *Store) { s.maxKeys = n }
}

func WithMaxBytesPerNS(n int64) Option {
	return func(s *Store) { s.maxPerNS = n }
}

func WithMaxTotalBytes(n int64) Option {
	return func(s *Store) { s.maxTotal = n }
}

// WithMinTTL overrides the minimum TTL for testing.
func WithMinTTL(secs int64) Option {
	return func(s *Store) { s.minTTL = secs }
}

func Open(path string, opts ...Option) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("spark: open bbolt: %w", err)
	}

	s := &Store{
		namespaces: make(map[string]*sparkNamespace),
		db:         db,
		maxKeys:    DefaultMaxKeys,
		maxPerNS:   defaultMaxBytesPerNS,
		maxTotal:   defaultMaxTotalBytes,
		minTTL:     MinTTLSecs,
		flushCh:    make(chan flushItem, defaultFlushBatch*10),
		flushDone:  make(chan chan struct{}),
		stopCh:     make(chan struct{}),
	}
	for _, o := range opts {
		o(s)
	}

	if err := s.restore(); err != nil {
		db.Close()
		return nil, fmt.Errorf("spark: restore: %w", err)
	}

	s.wg.Add(2)
	go s.flushLoop()
	go s.sweepLoop()

	return s, nil
}

func (s *Store) Close() {
	close(s.stopCh)
	s.wg.Wait()
	s.db.Close()
}

func (s *Store) Get(siteID, key string) ([]byte, bool) {
	ns := s.getNamespace(siteID)
	if ns == nil {
		return s.getFromBbolt(siteID, key)
	}

	// Fast path: in-memory hit. Hold the lock exclusively because a hit
	// mutates accessAt and the LRU order.
	ns.mu.Lock()
	if elem, ok := ns.entries[key]; ok {
		le := elem.Value.(*lruEntry)
		now := time.Now().UnixNano()
		if le.entry.expiresAt > 0 && now >= le.entry.expiresAt {
			s.removeEntryLocked(ns, key, elem)
			ns.mu.Unlock()
			s.enqueueFlush(siteID, key, nil)
			return nil, false
		}
		le.entry.accessAt = now
		ns.order.MoveToFront(elem)
		val := make([]byte, len(le.entry.value))
		copy(val, le.entry.value)
		ns.mu.Unlock()
		return val, true
	}
	ns.mu.Unlock()

	// Slow path: read from bbolt, then promote into the cache under the
	// lock. promoteToMemory guards against concurrent writers inserting a
	// fresher value while we were reading disk.
	val, found := s.getFromBbolt(siteID, key)
	if !found {
		return nil, false
	}
	ns.mu.Lock()
	s.promoteToMemory(ns, siteID, key, val)
	ns.mu.Unlock()
	return val, true
}

// GetWithTTL returns the value, TTL remaining in seconds, and whether the key was found.
// A TTL of 0 means no expiry is set (e.g., entry promoted from disk without TTL tracking).
func (s *Store) GetWithTTL(siteID, key string) ([]byte, int64, bool) {
	ns := s.getNamespace(siteID)
	if ns == nil {
		return s.getFromBboltWithTTL(siteID, key)
	}

	ns.mu.Lock()
	if elem, ok := ns.entries[key]; ok {
		le := elem.Value.(*lruEntry)
		now := time.Now().UnixNano()
		if le.entry.expiresAt > 0 && now >= le.entry.expiresAt {
			s.removeEntryLocked(ns, key, elem)
			ns.mu.Unlock()
			s.enqueueFlush(siteID, key, nil)
			return nil, 0, false
		}
		le.entry.accessAt = now
		ns.order.MoveToFront(elem)

		var ttlSecs int64
		if le.entry.expiresAt > 0 {
			ttlSecs = (le.entry.expiresAt - now) / int64(time.Second)
			if ttlSecs <= 0 {
				ttlSecs = 1
			}
		}
		val := make([]byte, len(le.entry.value))
		copy(val, le.entry.value)
		ns.mu.Unlock()
		return val, ttlSecs, true
	}
	ns.mu.Unlock()

	val, ttl, found := s.getFromBboltWithTTL(siteID, key)
	if !found {
		return nil, 0, false
	}
	ns.mu.Lock()
	s.promoteToMemory(ns, siteID, key, val)
	ns.mu.Unlock()
	return val, ttl, true
}

func (s *Store) Set(siteID, key string, value []byte, ttlSecs int64) error {
	if !siteIDRe.MatchString(siteID) {
		return ErrInvalidSiteID
	}
	if ttlSecs < s.minTTL || ttlSecs > MaxTTLSecs {
		return ErrInvalidTTL
	}

	entrySize := int64(len(key)+len(value)) + entryOverhead

	if entrySize > s.maxPerNS {
		return ErrValueTooLarge
	}

	if s.totalBytes.Load()+entrySize > s.maxTotal {
		return ErrDiskQuota
	}

	ns := s.getOrCreateNamespace(siteID)
	ns.mu.Lock()
	defer ns.mu.Unlock()

	now := time.Now().UnixNano()
	expiresAt := now + ttlSecs*int64(time.Second)

	if existing, ok := ns.entries[key]; ok {
		s.removeEntryLocked(ns, key, existing)
	}

	s.evictExpiredLocked(ns, siteID, now)

	for ns.size+entrySize > s.maxPerNS && ns.order.Len() > 0 {
		s.evictLRULocked(ns, siteID)
	}
	for len(ns.entries) >= s.maxKeys && ns.order.Len() > 0 {
		s.evictLRULocked(ns, siteID)
	}

	if ns.size+entrySize > s.maxPerNS {
		return ErrValueTooLarge
	}

	e := &sparkEntry{
		value:     make([]byte, len(value)),
		expiresAt: expiresAt,
		accessAt:  now,
		size:      entrySize,
	}
	copy(e.value, value)

	le := &lruEntry{key: key, entry: e}
	elem := ns.order.PushFront(le)
	ns.entries[key] = elem
	ns.size += entrySize

	s.enqueueFlush(siteID, key, &diskEntry{
		expiresAt: expiresAt,
		value:     e.value,
	})

	return nil
}

func (s *Store) Delete(siteID, key string) {
	ns := s.getNamespace(siteID)
	if ns == nil {
		return
	}

	ns.mu.Lock()
	defer ns.mu.Unlock()

	if elem, ok := ns.entries[key]; ok {
		s.removeEntryLocked(ns, key, elem)
	}

	s.enqueueFlush(siteID, key, nil)
}

func (s *Store) ListKeys(siteID string) []string {
	ns := s.getNamespace(siteID)
	if ns == nil {
		return nil
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()

	now := time.Now().UnixNano()
	keys := make([]string, 0, len(ns.entries))
	for k, elem := range ns.entries {
		le := elem.Value.(*lruEntry)
		if le.entry.expiresAt > 0 && now >= le.entry.expiresAt {
			continue
		}
		keys = append(keys, k)
	}
	return keys
}

// KeyInfo holds metadata about a single Spark key.
type KeyInfo struct {
	Key          string
	ValueSize    int
	TTLRemaining time.Duration
}

// Has reports whether a live key exists in either the memory cache or the
// on-disk bbolt store. Cheaper than Get for existence-only checks because
// it doesn't copy the value. Used by the spark.Pull local-wins guard.
func (s *Store) Has(siteID, key string) bool {
	ns := s.getNamespace(siteID)
	if ns != nil {
		ns.mu.RLock()
		elem, ok := ns.entries[key]
		if ok {
			le := elem.Value.(*lruEntry)
			now := time.Now().UnixNano()
			if le.entry.expiresAt == 0 || now < le.entry.expiresAt {
				ns.mu.RUnlock()
				return true
			}
		}
		ns.mu.RUnlock()
	}

	var exists bool
	_ = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketPrefix + siteID))
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(key))
		if raw == nil {
			return nil
		}
		de := decodeDiskEntry(raw)
		if de == nil {
			return nil
		}
		// Honour the on-disk expiry stamp.
		if de.expiresAt > 0 && time.Now().UnixNano() >= de.expiresAt {
			return nil
		}
		exists = true
		return nil
	})
	return exists
}

// GetMeta returns metadata for a key without copying the value.
func (s *Store) GetMeta(siteID, key string) (KeyInfo, bool) {
	ns := s.getNamespace(siteID)
	if ns == nil {
		return KeyInfo{}, false
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()

	elem, ok := ns.entries[key]
	if !ok {
		return KeyInfo{}, false
	}

	le := elem.Value.(*lruEntry)
	now := time.Now().UnixNano()

	if le.entry.expiresAt > 0 && now >= le.entry.expiresAt {
		return KeyInfo{}, false
	}

	var ttl time.Duration
	if le.entry.expiresAt > 0 {
		ttl = time.Duration(le.entry.expiresAt - now)
	}

	return KeyInfo{
		Key:          key,
		ValueSize:    len(le.entry.value),
		TTLRemaining: ttl,
	}, true
}

// ListKeysWithMeta returns metadata for all live keys in a namespace.
func (s *Store) ListKeysWithMeta(siteID string) []KeyInfo {
	ns := s.getNamespace(siteID)
	if ns == nil {
		return nil
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()

	now := time.Now().UnixNano()
	result := make([]KeyInfo, 0, len(ns.entries))
	for k, elem := range ns.entries {
		le := elem.Value.(*lruEntry)
		if le.entry.expiresAt > 0 && now >= le.entry.expiresAt {
			continue
		}
		var ttl time.Duration
		if le.entry.expiresAt > 0 {
			ttl = time.Duration(le.entry.expiresAt - now)
		}
		result = append(result, KeyInfo{
			Key:          k,
			ValueSize:    len(le.entry.value),
			TTLRemaining: ttl,
		})
	}
	return result
}

func (s *Store) Clear(siteID string) {
	s.mu.Lock()
	ns, ok := s.namespaces[siteID]
	if ok {
		delete(s.namespaces, siteID)
	}
	s.mu.Unlock()

	// Reclaim the in-memory bytes from the global accounting. Without this
	// repeated Clear cycles leak the byte counter upward until the phantom
	// quota trips on an empty store.
	if ns != nil {
		ns.mu.Lock()
		freed := ns.size
		for _, elem := range ns.entries {
			if le, ok := elem.Value.(*lruEntry); ok && le.entry != nil {
				freed += le.entry.size
			}
		}
		ns.entries = nil
		ns.order = nil
		ns.size = 0
		ns.mu.Unlock()

		// Also tally the on-disk bytes for this site so the totalBytes
		// accounting lines up with the bucket we're about to drop below.
		var diskBytes int64
		if err := s.db.View(func(tx *bolt.Tx) error {
			b := tx.Bucket([]byte(bucketPrefix + siteID))
			if b == nil {
				return nil
			}
			return b.ForEach(func(k, v []byte) error {
				diskBytes += int64(len(k) + len(v))
				return nil
			})
		}); err != nil {
			log.Printf("[WARN] spark: failed to tally disk bytes for clear of %s: %v", siteID, err)
		}

		if total := freed + diskBytes; total > 0 {
			s.totalBytes.Add(-total)
		}
	}

	if err := s.db.Update(func(tx *bolt.Tx) error {
		bname := []byte(bucketPrefix + siteID)
		if tx.Bucket(bname) != nil {
			return tx.DeleteBucket(bname)
		}
		return nil
	}); err != nil {
		log.Printf("[ERROR] spark: failed to drop bucket for %s: %v", siteID, err)
	}
}

func (s *Store) FlushSync() {
	ack := make(chan struct{})
	s.flushDone <- ack
	<-ack
}

func (s *Store) SweepExpired() {
	s.mu.RLock()
	ids := make([]string, 0, len(s.namespaces))
	for id := range s.namespaces {
		ids = append(ids, id)
	}
	s.mu.RUnlock()

	now := time.Now().UnixNano()
	for _, id := range ids {
		ns := s.getNamespace(id)
		if ns == nil {
			continue
		}
		ns.mu.Lock()
		s.evictExpiredLocked(ns, id, now)
		ns.mu.Unlock()
	}
}

// --- Internal helpers ---

func (s *Store) getNamespace(siteID string) *sparkNamespace {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.namespaces[siteID]
}

func (s *Store) getOrCreateNamespace(siteID string) *sparkNamespace {
	s.mu.RLock()
	ns, ok := s.namespaces[siteID]
	s.mu.RUnlock()
	if ok {
		return ns
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if ns, ok = s.namespaces[siteID]; ok {
		return ns
	}

	ns = &sparkNamespace{
		entries: make(map[string]*list.Element),
		order:   list.New(),
	}
	s.namespaces[siteID] = ns
	return ns
}

func (s *Store) removeEntryLocked(ns *sparkNamespace, key string, elem *list.Element) {
	le := elem.Value.(*lruEntry)
	ns.size -= le.entry.size
	ns.order.Remove(elem)
	delete(ns.entries, key)
}

func (s *Store) evictLRULocked(ns *sparkNamespace, siteID string) {
	back := ns.order.Back()
	if back == nil {
		return
	}
	le := back.Value.(*lruEntry)
	key := le.key
	s.removeEntryLocked(ns, key, back)
	// Evicted from memory, but NOT flushed as delete — stays in bbolt as L2
}

func (s *Store) evictExpiredLocked(ns *sparkNamespace, siteID string, now int64) {
	var toRemove []*list.Element
	for _, elem := range ns.entries {
		le := elem.Value.(*lruEntry)
		if le.entry.expiresAt > 0 && now >= le.entry.expiresAt {
			toRemove = append(toRemove, elem)
		}
	}
	for _, elem := range toRemove {
		le := elem.Value.(*lruEntry)
		s.removeEntryLocked(ns, le.key, elem)
		s.enqueueFlush(siteID, le.key, nil)
	}
}

func (s *Store) promoteToMemory(ns *sparkNamespace, siteID, key string, value []byte) {
	// Guard against the unlock-read-relock race in Get / GetWithTTL: while we
	// were reading from bbolt, another goroutine may have Set a fresh entry
	// for this key. Skip the promotion so we don't clobber the newer value
	// with a stale L2 copy.
	if _, exists := ns.entries[key]; exists {
		return
	}

	entrySize := int64(len(key)+len(value)) + entryOverhead

	for len(ns.entries) >= s.maxKeys && ns.order.Len() > 0 {
		s.evictLRULocked(ns, siteID)
	}

	now := time.Now().UnixNano()
	e := &sparkEntry{
		value:     make([]byte, len(value)),
		expiresAt: 0, // will be set from disk entry if needed
		accessAt:  now,
		size:      entrySize,
	}
	copy(e.value, value)

	le := &lruEntry{key: key, entry: e}
	elem := ns.order.PushFront(le)
	ns.entries[key] = elem
	ns.size += entrySize
}

// --- bbolt L2 ---

func (s *Store) getFromBbolt(siteID, key string) ([]byte, bool) {
	var result []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketPrefix + siteID))
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(key))
		if raw == nil {
			return nil
		}
		de := decodeDiskEntry(raw)
		if de == nil {
			return nil
		}
		now := time.Now().UnixNano()
		if de.expiresAt > 0 && now >= de.expiresAt {
			return nil
		}
		result = make([]byte, len(de.value))
		copy(result, de.value)
		return nil
	})
	if err != nil || result == nil {
		return nil, false
	}
	return result, true
}

func (s *Store) getFromBboltWithTTL(siteID, key string) ([]byte, int64, bool) {
	var result []byte
	var ttlSecs int64
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketPrefix + siteID))
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(key))
		if raw == nil {
			return nil
		}
		de := decodeDiskEntry(raw)
		if de == nil {
			return nil
		}
		now := time.Now().UnixNano()
		if de.expiresAt > 0 && now >= de.expiresAt {
			return nil
		}
		result = make([]byte, len(de.value))
		copy(result, de.value)
		if de.expiresAt > 0 {
			ttlSecs = (de.expiresAt - now) / int64(time.Second)
			if ttlSecs <= 0 {
				ttlSecs = 1
			}
		}
		return nil
	})
	if err != nil || result == nil {
		return nil, 0, false
	}
	return result, ttlSecs, true
}

// --- Disk encoding ---

func encodeDiskEntry(de *diskEntry) []byte {
	buf := make([]byte, 8+len(de.value))
	binary.BigEndian.PutUint64(buf[:8], uint64(de.expiresAt))
	copy(buf[8:], de.value)
	return buf
}

func decodeDiskEntry(raw []byte) *diskEntry {
	if len(raw) < 8 {
		return nil
	}
	expiresAt := int64(binary.BigEndian.Uint64(raw[:8]))
	value := make([]byte, len(raw)-8)
	copy(value, raw[8:])
	return &diskEntry{
		expiresAt: expiresAt,
		value:     value,
	}
}

// --- Flush ---

func (s *Store) enqueueFlush(siteID, key string, de *diskEntry) {
	select {
	case s.flushCh <- flushItem{siteID: siteID, key: key, value: de}:
	default:
		// Channel full — drop oldest by draining one
		select {
		case <-s.flushCh:
		default:
		}
		select {
		case s.flushCh <- flushItem{siteID: siteID, key: key, value: de}:
		default:
		}
	}
}

func (s *Store) flushLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(defaultFlushInterval)
	defer ticker.Stop()

	batch := make([]flushItem, 0, defaultFlushBatch)

	drainCh := func() {
		for {
			select {
			case item := <-s.flushCh:
				batch = append(batch, item)
			default:
				return
			}
		}
	}

	for {
		select {
		case <-s.stopCh:
			drainCh()
			if len(batch) > 0 {
				s.writeBatch(batch)
			}
			return
		case item := <-s.flushCh:
			batch = append(batch, item)
			if len(batch) >= defaultFlushBatch {
				s.writeBatch(batch)
				batch = batch[:0]
			}
		case ack := <-s.flushDone:
			drainCh()
			if len(batch) > 0 {
				s.writeBatch(batch)
				batch = batch[:0]
			}
			close(ack)
		case <-ticker.C:
			drainCh()
			if len(batch) > 0 {
				s.writeBatch(batch)
				batch = batch[:0]
			}
		}
	}
}

func (s *Store) sweepLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(defaultSweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.SweepExpired()
		}
	}
}

func (s *Store) writeBatch(batch []flushItem) {
	if len(batch) == 0 {
		return
	}

	var byteDelta int64
	var firstPutErr, firstDeleteErr, firstBucketErr error
	err := s.db.Update(func(tx *bolt.Tx) error {
		for _, item := range batch {
			bname := []byte(bucketPrefix + item.siteID)
			if item.value == nil {
				b := tx.Bucket(bname)
				if b != nil {
					existing := b.Get([]byte(item.key))
					if existing != nil {
						byteDelta -= int64(len(existing) + len(item.key))
					}
					if err := b.Delete([]byte(item.key)); err != nil && firstDeleteErr == nil {
						firstDeleteErr = err
					}
				}
			} else {
				b, err := tx.CreateBucketIfNotExists(bname)
				if err != nil {
					if firstBucketErr == nil {
						firstBucketErr = err
					}
					s.writeFailures.Add(1)
					continue
				}
				existing := b.Get([]byte(item.key))
				if existing != nil {
					byteDelta -= int64(len(existing) + len(item.key))
				}
				encoded := encodeDiskEntry(item.value)
				byteDelta += int64(len(encoded) + len(item.key))
				if err := b.Put([]byte(item.key), encoded); err != nil {
					if firstPutErr == nil {
						firstPutErr = err
					}
					// Roll back the byte accounting for this failed put so the
					// totalBytes counter doesn't drift upward on write errors.
					byteDelta -= int64(len(encoded) + len(item.key))
					s.writeFailures.Add(1)
				}
			}
		}
		return nil
	})
	if err != nil {
		s.writeFailures.Add(1)
		log.Printf("[ERROR] spark: bbolt transaction failed: %v", err)
	}
	if firstBucketErr != nil {
		log.Printf("[ERROR] spark: bbolt CreateBucketIfNotExists failed: %v", firstBucketErr)
	}
	if firstPutErr != nil {
		log.Printf("[ERROR] spark: bbolt Put failed: %v", firstPutErr)
	}
	if firstDeleteErr != nil {
		log.Printf("[ERROR] spark: bbolt Delete failed: %v", firstDeleteErr)
	}

	s.totalBytes.Add(byteDelta)
}

// WriteFailures returns the cumulative count of bbolt write failures.
// Exposed for metrics / health reporting.
func (s *Store) WriteFailures() int64 {
	return s.writeFailures.Load()
}

// --- Restore ---

func (s *Store) restore() error {
	if err := s.dropOldBuckets(); err != nil {
		return fmt.Errorf("drop old buckets: %w", err)
	}

	now := time.Now().UnixNano()
	return s.db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			bname := string(name)
			if !strings.HasPrefix(bname, bucketPrefix) {
				return nil
			}
			siteID := bname[len(bucketPrefix):]

			ns := &sparkNamespace{
				entries: make(map[string]*list.Element),
				order:   list.New(),
			}

			loaded := 0
			return b.ForEach(func(k, v []byte) error {
				de := decodeDiskEntry(v)
				if de == nil {
					return nil
				}
				if de.expiresAt > 0 && now >= de.expiresAt {
					return nil
				}

				if loaded >= s.maxKeys {
					return nil
				}

				key := string(k)
				entrySize := int64(len(key)+len(de.value)) + entryOverhead

				e := &sparkEntry{
					value:     de.value,
					expiresAt: de.expiresAt,
					accessAt:  now,
					size:      entrySize,
				}
				le := &lruEntry{key: key, entry: e}
				elem := ns.order.PushBack(le)
				ns.entries[key] = elem
				ns.size += entrySize
				loaded++

				s.totalBytes.Add(int64(len(v) + len(k)))

				s.mu.Lock()
				s.namespaces[siteID] = ns
				s.mu.Unlock()

				return nil
			})
		})
	})
}

func (s *Store) dropOldBuckets() error {
	var stale [][]byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
			if strings.HasPrefix(string(name), oldBucketPrefix) {
				cp := make([]byte, len(name))
				copy(cp, name)
				stale = append(stale, cp)
			}
			return nil
		})
	}); err != nil {
		return fmt.Errorf("scan old buckets: %w", err)
	}

	if len(stale) == 0 {
		return nil
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		for _, name := range stale {
			if err := tx.DeleteBucket(name); err != nil {
				return fmt.Errorf("delete bucket %q: %w", name, err)
			}
		}
		return nil
	})
}
