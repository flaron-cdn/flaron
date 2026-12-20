// Package store manages the per-node bbolt metadata index and blob layout for Quasar.
// Each node maintains its own independent copy; metadata is NOT Raft-replicated.
// Blobs live at blobs/<hash[0:2]>/<hash[2:4]>/<hash> — content-addressed, deduplicated
// across all buckets on the same node. All writes are atomic (tmp file, fsync, rename,
// fsync parent dir).
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

var (
	ErrNotFound            = errors.New("quasar store: object not found")
	ErrAlreadyExists       = errors.New("quasar store: object already exists")
	ErrHashMismatch        = errors.New("quasar store: content hash mismatch")
	ErrSizeMismatch        = errors.New("quasar store: size mismatch")
	ErrInsufficientStorage = errors.New("quasar store: insufficient storage")
)

var objectsBucket = []byte("objects")

const (
	blobsSubdir = "blobs"
	tmpSubdir   = "tmp"
)

// LocalStore manages per-node object metadata in bbolt and blobs on disk.
// Methods are safe for concurrent use; the filesystem provides the necessary
// atomicity guarantees for blob writes.
type LocalStore struct {
	db       *bolt.DB
	blobsDir string
	tmpDir   string
	logger   *slog.Logger
	blobMu   sync.RWMutex // RLock during Put/PutReplicated, Lock during Delete unlink check
}

// New creates a LocalStore rooted at dataDir. Creates blobs/ and tmp/
// subdirectories if they do not exist. Safe to call repeatedly.
func New(db *bolt.DB, dataDir string, logger *slog.Logger) (*LocalStore, error) {
	if db == nil {
		return nil, errors.New("quasar store: db is nil")
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("quasar store: resolve data dir: %w", err)
	}
	s := &LocalStore{
		db:       db,
		blobsDir: filepath.Join(abs, blobsSubdir),
		tmpDir:   filepath.Join(abs, tmpSubdir),
		logger:   logger,
	}
	for _, dir := range []string{s.blobsDir, s.tmpDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("quasar store: mkdir %q: %w", dir, err)
		}
	}
	return s, nil
}

// Put stores a blob under bucketID/key, streaming body through SHA-256 to derive
// the content hash. size > 0 enables byte-count validation. Upsert semantics:
// if the key already exists, created_at is preserved. Returns the stored metadata.
func (s *LocalStore) Put(ctx context.Context, bucketID, key string, body io.Reader, size int64, contentType string) (*pb.ObjectMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.blobMu.RLock()
	defer s.blobMu.RUnlock()

	contentHash, written, err := s.writeBlobChecked(body, size, "")
	if err != nil {
		return nil, err
	}

	now := timestamppb.Now()
	meta := &pb.ObjectMetadata{
		Key:         key,
		BucketId:    bucketID,
		Size:        written,
		ContentType: contentType,
		Etag:        `"` + contentHash + `"`,
		ContentHash: contentHash,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if err := s.db.Update(func(tx *bolt.Tx) error {
		top, err := tx.CreateBucketIfNotExists(objectsBucket)
		if err != nil {
			return fmt.Errorf("create objects bucket: %w", err)
		}
		sub, err := top.CreateBucketIfNotExists([]byte(bucketID))
		if err != nil {
			return fmt.Errorf("create sub-bucket %q: %w", bucketID, err)
		}
		if existing := sub.Get([]byte(key)); existing != nil {
			if prev, decErr := pb.UnmarshalObjectMetadata(existing); decErr == nil && prev.CreatedAt != nil {
				meta.CreatedAt = prev.CreatedAt
			}
		}
		metaBytes, err := pb.MarshalObjectMetadata(meta)
		if err != nil {
			return fmt.Errorf("marshal object metadata: %w", err)
		}
		return sub.Put([]byte(key), metaBytes)
	}); err != nil {
		return nil, fmt.Errorf("quasar store: put metadata: %w", err)
	}
	return meta, nil
}

// Get returns a reader for the blob and its metadata. Caller must close the reader.
// Returns ErrNotFound if the object is not in the metadata index or the blob is missing.
func (s *LocalStore) Get(ctx context.Context, bucketID, key string) (io.ReadCloser, *pb.ObjectMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	meta, err := s.Head(ctx, bucketID, key)
	if err != nil {
		return nil, nil, err
	}
	if !isValidContentHash(meta.ContentHash) {
		return nil, nil, fmt.Errorf("quasar store: invalid content hash %q", meta.ContentHash)
	}
	blobPath := s.blobPath(meta.ContentHash)
	f, err := os.Open(blobPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, fmt.Errorf("quasar store: open blob: %w", err)
	}
	return f, meta, nil
}

// Head returns object metadata without opening the blob.
// Returns ErrNotFound if the object does not exist in the index.
func (s *LocalStore) Head(ctx context.Context, bucketID, key string) (*pb.ObjectMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var meta *pb.ObjectMetadata
	if err := s.db.View(func(tx *bolt.Tx) error {
		top := tx.Bucket(objectsBucket)
		if top == nil {
			return ErrNotFound
		}
		sub := top.Bucket([]byte(bucketID))
		if sub == nil {
			return ErrNotFound
		}
		v := sub.Get([]byte(key))
		if v == nil {
			return ErrNotFound
		}
		m, err := pb.UnmarshalObjectMetadata(v)
		if err != nil {
			return fmt.Errorf("unmarshal metadata: %w", err)
		}
		meta = m
		return nil
	}); err != nil {
		return nil, err
	}
	return meta, nil
}

// Delete removes object metadata from the index and removes the backing blob file
// only when no remaining object in any bucket still references its content hash.
// Returns ErrNotFound if the object does not exist.
func (s *LocalStore) Delete(ctx context.Context, bucketID, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.blobMu.Lock()
	defer s.blobMu.Unlock()

	var contentHash string
	var stillReferenced bool
	if err := s.db.Update(func(tx *bolt.Tx) error {
		top := tx.Bucket(objectsBucket)
		if top == nil {
			return ErrNotFound
		}
		sub := top.Bucket([]byte(bucketID))
		if sub == nil {
			return ErrNotFound
		}
		v := sub.Get([]byte(key))
		if v == nil {
			return ErrNotFound
		}
		if m, err := pb.UnmarshalObjectMetadata(v); err == nil {
			contentHash = m.ContentHash
		}
		if err := sub.Delete([]byte(key)); err != nil {
			return err
		}
		if isValidContentHash(contentHash) {
			_ = top.ForEach(func(bName, bVal []byte) error {
				if stillReferenced || bVal != nil {
					return nil
				}
				other := top.Bucket(bName)
				if other == nil {
					return nil
				}
				return other.ForEach(func(_, mv []byte) error {
					if stillReferenced {
						return nil
					}
					if m, err := pb.UnmarshalObjectMetadata(mv); err == nil && m.ContentHash == contentHash {
						stillReferenced = true
					}
					return nil
				})
			})
		}
		return nil
	}); err != nil {
		return err
	}
	if isValidContentHash(contentHash) && !stillReferenced {
		blobPath := s.blobPath(contentHash)
		if err := os.Remove(blobPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.logger.Warn("quasar store: failed to remove blob", slog.String("path", blobPath), slog.Any("err", err))
		}
	}
	return nil
}

// List returns up to limit objects in bucketID whose keys have the given prefix,
// starting after cursor (exclusive). Returns nextCursor = "" when no more results exist.
func (s *LocalStore) List(ctx context.Context, bucketID, prefix, cursor string, limit int) ([]*pb.ObjectMetadata, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if limit <= 0 {
		limit = 100
	}

	var results []*pb.ObjectMetadata
	var nextCursor string

	if err := s.db.View(func(tx *bolt.Tx) error {
		top := tx.Bucket(objectsBucket)
		if top == nil {
			return nil
		}
		sub := top.Bucket([]byte(bucketID))
		if sub == nil {
			return nil
		}
		c := sub.Cursor()

		var k, v []byte
		switch {
		case cursor != "":
			k, v = c.Seek([]byte(cursor))
			if k != nil && string(k) == cursor {
				k, v = c.Next()
			}
		case prefix != "":
			k, v = c.Seek([]byte(prefix))
		default:
			k, v = c.First()
		}

		for ; k != nil; k, v = c.Next() {
			key := string(k)
			if prefix != "" && !strings.HasPrefix(key, prefix) {
				break
			}
			m, err := pb.UnmarshalObjectMetadata(v)
			if err != nil {
				s.logger.Warn("quasar store: skip corrupt metadata entry",
					slog.String("bucket", bucketID), slog.String("key", key), slog.Any("err", err))
				continue
			}
			results = append(results, m)
			if len(results) >= limit {
				if next, _ := c.Next(); next != nil {
					nextCursor = key
				}
				break
			}
		}
		return nil
	}); err != nil {
		return nil, "", err
	}
	return results, nextCursor, nil
}

// writeBlobChecked streams body to a temp file, computes its SHA-256, validates
// size (when expectedSize > 0) and content hash (when expectedHash != "") BEFORE
// renaming into the content-addressed blobs directory.
func (s *LocalStore) writeBlobChecked(body io.Reader, expectedSize int64, expectedHash string) (contentHash string, written int64, err error) {
	tmpName, err := randomTempName()
	if err != nil {
		return "", 0, fmt.Errorf("quasar store: random temp name: %w", err)
	}
	tmpPath := filepath.Join(s.tmpDir, tmpName)

	tmpFile, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, fmt.Errorf("quasar store: create temp blob: %w", err)
	}
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	defer func() {
		if err != nil {
			cleanup()
		}
	}()

	src := body
	if expectedSize > 0 {
		src = io.LimitReader(body, expectedSize+1)
	}

	hasher := sha256.New()
	written, err = io.Copy(io.MultiWriter(tmpFile, hasher), src)
	if err != nil {
		if isDiskFull(err) {
			return "", 0, ErrInsufficientStorage
		}
		return "", 0, fmt.Errorf("quasar store: copy temp blob: %w", err)
	}

	if expectedSize > 0 && written != expectedSize {
		err = fmt.Errorf("%w: declared %d, got %d", ErrSizeMismatch, expectedSize, written)
		return "", 0, err
	}

	contentHash = hex.EncodeToString(hasher.Sum(nil))
	if expectedHash != "" && contentHash != expectedHash {
		err = fmt.Errorf("%w: expected %s got %s", ErrHashMismatch, expectedHash, contentHash)
		return "", 0, err
	}
	finalPath := s.blobPath(contentHash)

	if err = os.MkdirAll(filepath.Dir(finalPath), 0o700); err != nil {
		return "", 0, fmt.Errorf("quasar store: mkdir blob shard: %w", err)
	}

	// Identical blob already on disk — discard temp file, return computed hash.
	if _, statErr := os.Stat(finalPath); statErr == nil {
		cleanup()
		err = nil
		return contentHash, written, nil
	}

	if err = tmpFile.Sync(); err != nil {
		return "", 0, fmt.Errorf("quasar store: fsync temp blob: %w", err)
	}
	if err = tmpFile.Close(); err != nil {
		return "", 0, fmt.Errorf("quasar store: close temp blob: %w", err)
	}

	if err = os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", 0, fmt.Errorf("quasar store: rename into place: %w", err)
	}
	if err = fsyncDir(filepath.Dir(finalPath)); err != nil {
		return "", 0, fmt.Errorf("quasar store: fsync parent dir: %w", err)
	}
	return contentHash, written, nil
}

// blobPath returns the on-disk path for a content hash using 2-level hex sharding.
func (s *LocalStore) blobPath(contentHash string) string {
	return filepath.Join(s.blobsDir, contentHash[0:2], contentHash[2:4], contentHash)
}

func randomTempName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

func isDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC)
}

// isValidContentHash verifies contentHash is a 64-character lowercase SHA-256 hex digest.
func isValidContentHash(contentHash string) bool {
	if len(contentHash) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := contentHash[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// OpenBlob opens the blob for the given content hash for streaming.
// Caller must close the returned ReadCloser.
// Returns ErrNotFound if the blob does not exist on disk.
func (s *LocalStore) OpenBlob(contentHash string) (io.ReadCloser, error) {
	if !isValidContentHash(contentHash) {
		return nil, fmt.Errorf("quasar store: invalid content hash %q", contentHash)
	}
	f, err := os.Open(s.blobPath(contentHash))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("quasar store: open blob: %w", err)
	}
	return f, nil
}

// HasBlob reports whether the blob for the given content hash exists on disk.
func (s *LocalStore) HasBlob(contentHash string) bool {
	if !isValidContentHash(contentHash) {
		return false
	}
	_, err := os.Stat(s.blobPath(contentHash))
	return err == nil
}

// PutReplicated stores a blob received from a peer, preserving the source
// metadata timestamps. Verifies the SHA-256 of received bytes against meta.ContentHash
// before renaming into the blobs directory.
func (s *LocalStore) PutReplicated(ctx context.Context, meta *pb.ObjectMetadata, body io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if meta == nil {
		return errors.New("quasar store: nil metadata")
	}
	if !isValidContentHash(meta.ContentHash) {
		return fmt.Errorf("quasar store: invalid content hash %q", meta.ContentHash)
	}
	s.blobMu.RLock()
	defer s.blobMu.RUnlock()

	if _, _, err := s.writeBlobChecked(body, meta.Size, meta.ContentHash); err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		top, err := tx.CreateBucketIfNotExists(objectsBucket)
		if err != nil {
			return fmt.Errorf("create objects bucket: %w", err)
		}
		sub, err := top.CreateBucketIfNotExists([]byte(meta.BucketId))
		if err != nil {
			return fmt.Errorf("create sub-bucket %q: %w", meta.BucketId, err)
		}
		metaBytes, err := pb.MarshalObjectMetadata(meta)
		if err != nil {
			return fmt.Errorf("marshal object metadata: %w", err)
		}
		return sub.Put([]byte(meta.Key), metaBytes)
	})
}
