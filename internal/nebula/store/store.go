// Package store implements the content-addressed blob store that backs
// Nebula's per-edge data plane. Blobs live under blobs/<aa>/<bb>/<hash>
// where <aa><bb> are the first two bytes of the lowercase hex SHA-256 of
// the file. All writes are atomic (tmp file, fsync, rename, fsync parent
// dir) and the receiver re-hashes the body on Put so a corrupted upload
// cannot land in the final path. The store is edge-global: two sites that
// share the same content hash share the same blob on disk.
//
// See working/design/nebula-storage.md sections 3 and 5 for the on-disk
// layout and identity rules this package enforces.
package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Errors returned by the store. Callers may use errors.Is to discriminate.
var (
	// ErrInvalidHash is returned when a content hash is not lowercase hex
	// of length 64. Catches typos and case-mismatches before they hit disk.
	ErrInvalidHash = errors.New("nebula store: invalid content hash")
	// ErrNotFound is returned by Open and Stat when the blob does not exist.
	ErrNotFound = errors.New("nebula store: blob not found")
	// ErrAlreadyExists is returned by Put when the blob is already present.
	// This is not a fatal condition: callers usually treat it as success.
	ErrAlreadyExists = errors.New("nebula store: blob already exists")
	// ErrHashMismatch is returned by Put when the SHA-256 of the body does
	// not match the declared content hash. The staged file is unlinked.
	ErrHashMismatch = errors.New("nebula store: content hash mismatch")
	// ErrInsufficientStorage is returned when the underlying disk is full.
	// Callers should surface this as HTTP 507 from public endpoints.
	ErrInsufficientStorage = errors.New("nebula store: insufficient storage")
	// ErrSizeMismatch is returned by Put when expectedSize is non-zero and
	// the actual byte count differs. Catches truncated uploads early.
	ErrSizeMismatch = errors.New("nebula store: size mismatch")
)

// Default subdirectory layout. Constants make tests cheap to write.
const (
	blobsSubdir = "blobs"
	sitesSubdir = "sites"
	tmpSubdir   = "tmp"
)

// Store is the on-disk content-addressed blob store. Construct with New.
// Methods are safe for concurrent use; the filesystem provides the only
// synchronization needed (rename is atomic, two writers racing on the same
// hash both succeed and produce identical bytes by definition).
type Store struct {
	root     string
	blobsDir string
	sitesDir string
	tmpDir   string
}

// New initialises a Store rooted at root. Creates the blobs, sites, and
// tmp subdirectories with 0o700 permissions if they do not yet exist.
// Safe to call repeatedly: existing directories are left alone.
func New(root string) (*Store, error) {
	if root == "" {
		return nil, errors.New("nebula store: root path is empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("nebula store: resolve root: %w", err)
	}
	s := &Store{
		root:     abs,
		blobsDir: filepath.Join(abs, blobsSubdir),
		sitesDir: filepath.Join(abs, sitesSubdir),
		tmpDir:   filepath.Join(abs, tmpSubdir),
	}
	for _, dir := range []string{s.root, s.blobsDir, s.sitesDir, s.tmpDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("nebula store: mkdir %q: %w", dir, err)
		}
	}
	return s, nil
}

// Root returns the absolute root directory of the store. Used by callers
// that need to render manifest cache paths under sites/.
func (s *Store) Root() string { return s.root }

// SitesDir returns the absolute path to the per-site state directory.
func (s *Store) SitesDir() string { return s.sitesDir }

// BlobPath returns the absolute on-disk path for a content hash. Does not
// touch the filesystem. Returns an error if the hash is malformed.
func (s *Store) BlobPath(contentHash string) (string, error) {
	if err := validateHash(contentHash); err != nil {
		return "", err
	}
	return filepath.Join(s.blobsDir, contentHash[0:2], contentHash[2:4], contentHash), nil
}

// Has reports whether the blob is present on local disk. Returns false on
// any stat error other than ENOENT, with the error wrapped.
func (s *Store) Has(contentHash string) (bool, error) {
	path, err := s.BlobPath(contentHash)
	if err != nil {
		return false, err
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("nebula store: stat %q: %w", path, err)
	}
	return !info.IsDir(), nil
}

// Stat returns the size of a blob on disk and a boolean for existence.
// Returns ErrNotFound when the blob is missing.
func (s *Store) Stat(contentHash string) (int64, error) {
	path, err := s.BlobPath(contentHash)
	if err != nil {
		return 0, err
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("nebula store: stat %q: %w", path, err)
	}
	if info.IsDir() {
		return 0, ErrNotFound
	}
	return info.Size(), nil
}

// Open opens a blob for reading. Caller is responsible for Close.
// Returns ErrNotFound if the blob is missing.
func (s *Store) Open(contentHash string) (io.ReadCloser, int64, error) {
	path, err := s.BlobPath(contentHash)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, fmt.Errorf("nebula store: open %q: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("nebula store: stat open file %q: %w", path, err)
	}
	return f, info.Size(), nil
}

// Put streams a blob into the store, verifying the SHA-256 of the body
// matches contentHash and (optionally) the byte count matches expectedSize.
// On success the blob is durably renamed into its final path. On any error
// the staged temp file is unlinked.
//
// Pass expectedSize = 0 to skip the size check (used when the caller does
// not yet know the length, e.g. ingestion from a streaming tarball).
//
// Returns ErrAlreadyExists if the blob is already present, in which case
// the body is fully drained but no write happens.
func (s *Store) Put(contentHash string, body io.Reader, expectedSize int64) (err error) {
	if err := validateHash(contentHash); err != nil {
		return err
	}
	if body == nil {
		return errors.New("nebula store: body is nil")
	}

	finalPath, err := s.BlobPath(contentHash)
	if err != nil {
		return err
	}

	if exists, err := s.Has(contentHash); err != nil {
		return err
	} else if exists {
		_, _ = io.Copy(io.Discard, body)
		return ErrAlreadyExists
	}

	if err := os.MkdirAll(filepath.Dir(finalPath), 0o700); err != nil {
		return fmt.Errorf("nebula store: mkdir blob shard: %w", err)
	}

	tmpName, err := randomTempName()
	if err != nil {
		return fmt.Errorf("nebula store: random temp name: %w", err)
	}
	tmpPath := filepath.Join(s.tmpDir, tmpName)

	tmpFile, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("nebula store: create temp blob: %w", err)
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

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), body)
	if err != nil {
		if isDiskFull(err) {
			return ErrInsufficientStorage
		}
		return fmt.Errorf("nebula store: copy temp blob: %w", err)
	}

	if expectedSize > 0 && written != expectedSize {
		return fmt.Errorf("%w: declared %d, got %d", ErrSizeMismatch, expectedSize, written)
	}

	gotHash := hex.EncodeToString(hasher.Sum(nil))
	if gotHash != contentHash {
		return fmt.Errorf("%w: declared %s, computed %s", ErrHashMismatch, contentHash, gotHash)
	}

	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("nebula store: fsync temp blob: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("nebula store: close temp blob: %w", err)
	}

	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("nebula store: rename into place: %w", err)
	}

	if err := fsyncDir(filepath.Dir(finalPath)); err != nil {
		return fmt.Errorf("nebula store: fsync parent dir: %w", err)
	}
	return nil
}

// PutBytes is a convenience wrapper for callers that already hold the full
// blob in memory. The hash is verified before any disk write happens, so
// callers do not need to round-trip through Put for small payloads.
func (s *Store) PutBytes(contentHash string, data []byte) error {
	if err := validateHash(contentHash); err != nil {
		return err
	}
	gotHash := sha256.Sum256(data)
	if hex.EncodeToString(gotHash[:]) != contentHash {
		return fmt.Errorf("%w: declared %s", ErrHashMismatch, contentHash)
	}
	return s.Put(contentHash, bytes.NewReader(data), int64(len(data)))
}

// Delete removes a blob from disk. Idempotent: a missing blob is not an
// error. Used by the retention reaper after the cross-site reference check.
func (s *Store) Delete(contentHash string) error {
	path, err := s.BlobPath(contentHash)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("nebula store: remove %q: %w", path, err)
	}
	return nil
}

// SiteStateDir returns the per-site state directory under sites/<site_id>,
// creating it if missing. Used to cache local manifest copies and edge state.
func (s *Store) SiteStateDir(siteID string) (string, error) {
	if err := validateSiteID(siteID); err != nil {
		return "", err
	}
	dir := filepath.Join(s.sitesDir, siteID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("nebula store: mkdir site dir: %w", err)
	}
	return dir, nil
}

// validateHash checks that h is a lowercase hex string of length 64
// (SHA-256 output). All store entry points use this; we never let an
// arbitrary string become a filesystem path.
func validateHash(h string) error {
	if len(h) != sha256.Size*2 {
		return fmt.Errorf("%w: length %d, want %d", ErrInvalidHash, len(h), sha256.Size*2)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("%w: non-hex character at %d", ErrInvalidHash, i)
		}
	}
	return nil
}

// validateSiteID enforces the same rules the admin API applies at the
// boundary: lowercase, dot/digit/hyphen, no path separators or traversal.
func validateSiteID(s string) error {
	if s == "" || len(s) > 253 {
		return fmt.Errorf("nebula store: invalid site id length %d", len(s))
	}
	if strings.ContainsAny(s, "/\\") || s == "." || s == ".." || strings.Contains(s, "..") {
		return fmt.Errorf("nebula store: invalid site id %q", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '.' || c == '-':
		default:
			return fmt.Errorf("nebula store: invalid site id %q", s)
		}
	}
	return nil
}

// randomTempName returns 32 hex chars from crypto/rand. Collisions are
// cryptographically negligible and we use O_EXCL anyway.
func randomTempName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// fsyncDir opens dir read-only and calls fsync on it so the rename of the
// new blob into the directory is durable across power loss.
func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// isDiskFull checks whether an error from a write syscall reflects ENOSPC.
// Wrapped errors from io.Copy are unwrapped via errors.Is.
func isDiskFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC)
}
