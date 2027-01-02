package comet

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	entriesBucket = []byte("entries")

	ErrNotFound   = errors.New("comet store: entry not found")
	ErrInvalidKey = errors.New("comet store: invalid cache key")
)

const (
	blobsSubdir      = "blobs"
	tmpSubdir        = "tmp"
	indexFileName    = "index.db"
	touchQueueCap    = 4096
	touchMinInterval = time.Minute
)

type touchReq struct {
	key string
	at  time.Time
}

// diskStore manages Comet's sharded on-disk blobs and bbolt metadata index.
// Reads never take a global lock: Open reads metadata via a concurrent bbolt
// read transaction and opens the blob file directly so eviction/purge unlinks
// cannot disrupt in-flight readers.
type diskStore struct {
	db       *bolt.DB
	dataDir  string
	blobsDir string
	tmpDir   string
	logger   *slog.Logger

	cachedFiles atomic.Int64
	cachedBytes atomic.Int64
	indexReady  atomic.Bool

	touchCh chan touchReq
	stopCh  chan struct{}
	wg      sync.WaitGroup
	closeMu sync.Mutex
	closed  bool
}

func openDiskStore(dataDir string, logger *slog.Logger) (*diskStore, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("comet store: dataDir is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("comet store: resolve dataDir: %w", err)
	}
	blobsDir := filepath.Join(abs, blobsSubdir)
	tmpDir := filepath.Join(abs, tmpSubdir)
	for _, dir := range []string{abs, blobsDir, tmpDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("comet store: mkdir %q: %w", dir, err)
		}
	}

	// Best-effort cleanup of orphaned temp files left behind by a prior crash.
	if ents, err := os.ReadDir(tmpDir); err == nil {
		for _, ent := range ents {
			if !ent.IsDir() {
				_ = os.Remove(filepath.Join(tmpDir, ent.Name()))
			}
		}
	}

	dbPath := filepath.Join(abs, indexFileName)
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("comet store: open bbolt %q: %w", dbPath, err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(entriesBucket)
		return err
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("comet store: init bucket: %w", err)
	}

	s := &diskStore{
		db:       db,
		dataDir:  abs,
		blobsDir: blobsDir,
		tmpDir:   tmpDir,
		logger:   logger,
		touchCh:  make(chan touchReq, touchQueueCap),
		stopCh:   make(chan struct{}),
	}

	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		if err := s.reconcileOnStart(); err != nil {
			s.logger.Warn("comet store: background reconcile failed", "error", err)
		}
		s.indexReady.Store(true)
	}()
	go s.touchLoop()

	return s, nil
}

func (s *diskStore) reconcileOnStart() error {
	var (
		files      int64
		bytes      int64
		staleKeys  [][]byte
		validBlobs = make(map[string]struct{})
	)

	if err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(entriesBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			select {
			case <-s.stopCh:
				return errors.New("reconcile cancelled")
			default:
			}
			var e CacheEntry
			if err := json.Unmarshal(v, &e); err != nil || !isValidHexKey(e.Key) {
				staleKeys = append(staleKeys, append([]byte(nil), k...))
				return nil
			}
			fi, err := os.Stat(s.blobPath(e.Key))
			if err != nil || fi.IsDir() {
				staleKeys = append(staleKeys, append([]byte(nil), k...))
				return nil
			}
			files++
			bytes += e.Size
			validBlobs[e.Key] = struct{}{}
			return nil
		})
	}); err != nil {
		select {
		case <-s.stopCh:
			return nil
		default:
		}
		return fmt.Errorf("comet store: scan index: %w", err)
	}

	// Adjust totals by delta so concurrent CommitTempFile/Delete updates stay exact.
	s.cachedFiles.Add(files)
	s.cachedBytes.Add(bytes)

	if len(staleKeys) > 0 {
		_ = s.db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(entriesBucket)
			if b == nil {
				return nil
			}
			for _, k := range staleKeys {
				// Re-check blob absence before pruning stale key so concurrent re-writes survive.
				keyStr := string(k)
				if isValidHexKey(keyStr) {
					if fi, err := os.Stat(s.blobPath(keyStr)); err == nil && !fi.IsDir() {
						continue
					}
				}
				if raw := b.Get(k); raw != nil {
					var prev CacheEntry
					if json.Unmarshal(raw, &prev) == nil {
						s.cachedFiles.Add(-1)
						s.cachedBytes.Add(-prev.Size)
					}
					_ = b.Delete(k)
				}
			}
			return nil
		})
	}

	// Best-effort prune of orphan blob files absent from bbolt (re-checking bbolt
	// so blobs committed concurrently during the background scan are never removed).
	if shards, err := os.ReadDir(s.blobsDir); err == nil {
		for _, shard := range shards {
			select {
			case <-s.stopCh:
				return nil
			default:
			}
			if !shard.IsDir() {
				continue
			}
			shardPath := filepath.Join(s.blobsDir, shard.Name())
			blobs, err := os.ReadDir(shardPath)
			if err != nil {
				continue
			}
			for _, blob := range blobs {
				if blob.IsDir() {
					continue
				}
				name := blob.Name()
				if _, ok := validBlobs[name]; ok {
					continue
				}
				existsInDB := false
				_ = s.db.View(func(tx *bolt.Tx) error {
					b := tx.Bucket(entriesBucket)
					if b != nil && b.Get([]byte(name)) != nil {
						existsInDB = true
					}
					return nil
				})
				if !existsInDB {
					_ = os.Remove(filepath.Join(shardPath, name))
				}
			}
		}
	}

	return nil
}

func (s *diskStore) blobPath(key string) string {
	return filepath.Join(s.blobsDir, key[:2], key)
}

func (s *diskStore) BeginTempFile() (*os.File, error) {
	return os.CreateTemp(s.tmpDir, "comet-*")
}

// CommitTempFile atomically moves tmpPath into its sharded blob location and
// persists metadata into bbolt. The caller must have closed tmpPath first.
func (s *diskStore) CommitTempFile(tmpPath string, entry *CacheEntry) error {
	if entry == nil || !isValidHexKey(entry.Key) {
		_ = os.Remove(tmpPath)
		return ErrInvalidKey
	}

	dest := s.blobPath(entry.Key)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("comet store: mkdir shard: %w", err)
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("comet store: rename blob: %w", err)
	}

	raw, err := json.Marshal(entry)
	if err != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("comet store: marshal metadata: %w", err)
	}

	var (
		prevSize int64
		hadPrev  bool
	)
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(entriesBucket)
		if b == nil {
			var cerr error
			b, cerr = tx.CreateBucketIfNotExists(entriesBucket)
			if cerr != nil {
				return cerr
			}
		}
		if existing := b.Get([]byte(entry.Key)); existing != nil {
			var prev CacheEntry
			if json.Unmarshal(existing, &prev) == nil {
				prevSize = prev.Size
				hadPrev = true
			}
		}
		return b.Put([]byte(entry.Key), raw)
	}); err != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("comet store: index put: %w", err)
	}

	if hadPrev {
		s.cachedBytes.Add(entry.Size - prevSize)
	} else {
		s.cachedFiles.Add(1)
		s.cachedBytes.Add(entry.Size)
	}
	return nil
}

// Open opens a cached blob for reading alongside its metadata.
// Callers are responsible for closing the returned *os.File.
func (s *diskStore) Open(key string) (*os.File, *CacheEntry, error) {
	if !isValidHexKey(key) {
		return nil, nil, ErrInvalidKey
	}
	var entry CacheEntry
	var found bool
	if err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(entriesBucket)
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(key))
		if raw == nil {
			return nil
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return err
		}
		found = true
		return nil
	}); err != nil {
		return nil, nil, err
	}
	if !found {
		return nil, nil, ErrNotFound
	}

	f, err := os.Open(s.blobPath(key))
	if err != nil {
		if os.IsNotExist(err) {
			// Self-heal missing blob metadata asynchronously.
			_, _, _ = s.Delete(key)
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	return f, &entry, nil
}

// TouchAccess enqueues an asynchronous LastAccessAt update if enough time has
// elapsed since the entry's recorded LastAccessAt. Never blocks the caller.
func (s *diskStore) TouchAccess(key string, lastAccess, now time.Time) {
	if !lastAccess.IsZero() && now.Sub(lastAccess) < touchMinInterval {
		return
	}
	select {
	case s.touchCh <- touchReq{key: key, at: now}:
	default:
		// Drop touch update under extreme load rather than stalling readers.
	}
}

func (s *diskStore) touchLoop() {
	defer s.wg.Done()
	pending := make(map[string]time.Time)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	flush := func() {
		if len(pending) == 0 {
			return
		}
		batch := pending
		pending = make(map[string]time.Time)
		_ = s.db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(entriesBucket)
			if b == nil {
				return nil
			}
			for key, at := range batch {
				raw := b.Get([]byte(key))
				if raw == nil {
					continue
				}
				var e CacheEntry
				if json.Unmarshal(raw, &e) != nil {
					continue
				}
				if at.After(e.LastAccessAt) {
					e.LastAccessAt = at
					if updated, err := json.Marshal(&e); err == nil {
						_ = b.Put([]byte(key), updated)
					}
				}
			}
			return nil
		})
	}

	for {
		select {
		case req := <-s.touchCh:
			pending[req.key] = req.at
			if len(pending) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-s.stopCh:
			// Drain any remaining queued touches before exit.
			for {
				select {
				case req := <-s.touchCh:
					pending[req.key] = req.at
				default:
					flush()
					return
				}
			}
		}
	}
}

// Delete removes key from bbolt and unlinks its blob file. Safe while active
// readers hold an open descriptor to the old blob.
func (s *diskStore) Delete(key string) (freedBytes int64, removed bool, err error) {
	if !isValidHexKey(key) {
		return 0, false, ErrInvalidKey
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(entriesBucket)
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(key))
		if raw == nil {
			return nil
		}
		var e CacheEntry
		if json.Unmarshal(raw, &e) == nil {
			freedBytes = e.Size
		}
		removed = true
		return b.Delete([]byte(key))
	}); err != nil {
		return 0, false, err
	}
	if removed {
		if err := os.Remove(s.blobPath(key)); err != nil && !os.IsNotExist(err) {
			s.logger.Warn("comet store: unlink blob failed", "key", key, "err", err)
		}
		if s.cachedFiles.Add(-1) < 0 {
			s.cachedFiles.Store(0)
		}
		if s.cachedBytes.Add(-freedBytes) < 0 {
			s.cachedBytes.Store(0)
		}
	}
	return freedBytes, removed, nil
}

// Purge deletes all cached entries matching profile (empty = all profiles) and
// pathPrefix (empty = all paths in matched profiles). Returns number of entries removed.
func (s *diskStore) Purge(profile, pathPrefix string) (int64, error) {
	if pathPrefix != "" {
		pathPrefix = normalizePathPrefix(pathPrefix)
	}
	var toDelete []string
	if err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(entriesBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var e CacheEntry
			if json.Unmarshal(v, &e) != nil {
				return nil
			}
			if profile != "" && e.Profile != profile {
				return nil
			}
			if pathPrefix != "" && !matchesPathPrefix(e.Path, pathPrefix) && !strings.HasPrefix(e.Path, pathPrefix) {
				return nil
			}
			toDelete = append(toDelete, e.Key)
			return nil
		})
	}); err != nil {
		return 0, err
	}

	var purged int64
	for _, key := range toDelete {
		_, removed, err := s.Delete(key)
		if err != nil {
			return purged, err
		}
		if removed {
			purged++
		}
	}
	return purged, nil
}

// PurgeMatching deletes all cached entries for which match(entry) returns true.
func (s *diskStore) PurgeMatching(match func(*CacheEntry) bool) (int64, error) {
	if match == nil {
		return 0, nil
	}
	var toDelete []string
	if err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(entriesBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var e CacheEntry
			if json.Unmarshal(v, &e) != nil {
				return nil
			}
			if match(&e) {
				toDelete = append(toDelete, e.Key)
			}
			return nil
		})
	}); err != nil {
		return 0, err
	}

	var purged int64
	for _, key := range toDelete {
		_, removed, err := s.Delete(key)
		if err != nil {
			return purged, err
		}
		if removed {
			purged++
		}
	}
	return purged, nil
}

// ListEntries returns a snapshot of all metadata entries currently indexed.
func (s *diskStore) ListEntries() ([]*CacheEntry, error) {
	var entries []*CacheEntry
	if err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(entriesBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var e CacheEntry
			if json.Unmarshal(v, &e) != nil {
				return nil
			}
			entries = append(entries, &e)
			return nil
		})
	}); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *diskStore) Stats() (files, bytes int64) {
	return s.cachedFiles.Load(), s.cachedBytes.Load()
}

func (s *diskStore) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stopCh)
	s.closeMu.Unlock()

	s.wg.Wait()
	return s.db.Close()
}
