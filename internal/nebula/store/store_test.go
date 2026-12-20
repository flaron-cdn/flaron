package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestNew_CreatesSubdirs(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, sub := range []string{blobsSubdir, sitesSubdir, tmpSubdir} {
		path := filepath.Join(dir, sub)
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("expected %q to exist: %v", sub, err)
			continue
		}
		if !info.IsDir() {
			t.Errorf("expected %q to be a directory", sub)
		}
	}
	if s.Root() != dir {
		t.Errorf("Root = %q, want %q", s.Root(), dir)
	}
}

func TestNew_RejectsEmptyRoot(t *testing.T) {
	if _, err := New(""); err == nil {
		t.Fatal("expected error for empty root")
	}
}

func TestNew_Idempotent(t *testing.T) {
	dir := t.TempDir()
	if _, err := New(dir); err != nil {
		t.Fatalf("first New: %v", err)
	}
	if _, err := New(dir); err != nil {
		t.Fatalf("second New: %v", err)
	}
}

func TestBlobPath_Sharding(t *testing.T) {
	s := newTestStore(t)
	tests := []struct {
		name string
		hash string
		want string
	}{
		{
			name: "lowercase",
			hash: strings.Repeat("a", 64),
			want: filepath.Join(s.blobsDir, "aa", "aa", strings.Repeat("a", 64)),
		},
		{
			name: "mixed",
			hash: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			want: filepath.Join(s.blobsDir, "ab", "cd", "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.BlobPath(tc.hash)
			if err != nil {
				t.Fatalf("BlobPath: %v", err)
			}
			if got != tc.want {
				t.Errorf("BlobPath = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBlobPath_RejectsInvalidHash(t *testing.T) {
	s := newTestStore(t)
	tests := []struct {
		name string
		hash string
	}{
		{"empty", ""},
		{"too short", "abc"},
		{"too long", strings.Repeat("a", 65)},
		{"uppercase", strings.Repeat("A", 64)},
		{"non-hex", strings.Repeat("g", 64)},
		{"path traversal", "../../etc/passwd_dummy_padding_to_64_chars_aaaaaaaaaaaaaaaaaaaaa"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.BlobPath(tc.hash); err == nil {
				t.Error("expected ErrInvalidHash")
			} else if !errors.Is(err, ErrInvalidHash) {
				t.Errorf("expected ErrInvalidHash, got %v", err)
			}
		})
	}
}

func TestPut_RoundTrip(t *testing.T) {
	s := newTestStore(t)
	data := []byte("hello, nebula")
	hash := hashOf(data)

	if err := s.Put(hash, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatalf("Put: %v", err)
	}

	exists, err := s.Has(hash)
	if err != nil {
		t.Fatalf("Has: %v", err)
	}
	if !exists {
		t.Error("expected blob to exist after Put")
	}

	size, err := s.Stat(hash)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if size != int64(len(data)) {
		t.Errorf("Stat size = %d, want %d", size, len(data))
	}

	rc, openSize, err := s.Open(hash)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = rc.Close() }()
	if openSize != int64(len(data)) {
		t.Errorf("Open size = %d, want %d", openSize, len(data))
	}
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("read %q, want %q", got, data)
	}
}

func TestPut_VerifiesContentHash(t *testing.T) {
	s := newTestStore(t)
	data := []byte("real bytes")
	wrongHash := hashOf([]byte("not these bytes"))

	err := s.Put(wrongHash, bytes.NewReader(data), int64(len(data)))
	if err == nil {
		t.Fatal("expected ErrHashMismatch")
	}
	if !errors.Is(err, ErrHashMismatch) {
		t.Errorf("expected ErrHashMismatch, got %v", err)
	}

	// Staged tmp file should be cleaned up.
	entries, err := os.ReadDir(s.tmpDir)
	if err != nil {
		t.Fatalf("ReadDir tmp: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("tmp dir not cleaned, has %d entries", len(entries))
	}
}

func TestPut_VerifiesSize(t *testing.T) {
	s := newTestStore(t)
	data := []byte("hello")
	hash := hashOf(data)

	err := s.Put(hash, bytes.NewReader(data), 99)
	if err == nil {
		t.Fatal("expected ErrSizeMismatch")
	}
	if !errors.Is(err, ErrSizeMismatch) {
		t.Errorf("expected ErrSizeMismatch, got %v", err)
	}
}

func TestPut_SizeZeroSkipsCheck(t *testing.T) {
	s := newTestStore(t)
	data := []byte("variable length")
	hash := hashOf(data)

	if err := s.Put(hash, bytes.NewReader(data), 0); err != nil {
		t.Fatalf("Put with size=0: %v", err)
	}
}

func TestPut_AlreadyExists(t *testing.T) {
	s := newTestStore(t)
	data := []byte("dedup me")
	hash := hashOf(data)

	if err := s.Put(hash, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatalf("first Put: %v", err)
	}

	err := s.Put(hash, bytes.NewReader(data), int64(len(data)))
	if !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("expected ErrAlreadyExists, got %v", err)
	}
}

func TestPut_RejectsInvalidHash(t *testing.T) {
	s := newTestStore(t)
	if err := s.Put("nope", bytes.NewReader([]byte("x")), 1); !errors.Is(err, ErrInvalidHash) {
		t.Errorf("expected ErrInvalidHash, got %v", err)
	}
}

func TestPut_RejectsNilBody(t *testing.T) {
	s := newTestStore(t)
	hash := hashOf(nil)
	if err := s.Put(hash, nil, 0); err == nil {
		t.Error("expected error for nil body")
	}
}

func TestPutBytes_RoundTrip(t *testing.T) {
	s := newTestStore(t)
	data := []byte("byte slice path")
	hash := hashOf(data)

	if err := s.PutBytes(hash, data); err != nil {
		t.Fatalf("PutBytes: %v", err)
	}
	exists, err := s.Has(hash)
	if err != nil || !exists {
		t.Errorf("blob missing after PutBytes (exists=%v err=%v)", exists, err)
	}
}

func TestPutBytes_VerifiesHash(t *testing.T) {
	s := newTestStore(t)
	wrong := hashOf([]byte("a"))
	if err := s.PutBytes(wrong, []byte("b")); !errors.Is(err, ErrHashMismatch) {
		t.Errorf("expected ErrHashMismatch, got %v", err)
	}
}

func TestStat_NotFound(t *testing.T) {
	s := newTestStore(t)
	hash := hashOf([]byte("missing"))
	_, err := s.Stat(hash)
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestOpen_NotFound(t *testing.T) {
	s := newTestStore(t)
	hash := hashOf([]byte("missing"))
	_, _, err := s.Open(hash)
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestHas_Missing(t *testing.T) {
	s := newTestStore(t)
	exists, err := s.Has(hashOf([]byte("nothing")))
	if err != nil {
		t.Fatalf("Has: %v", err)
	}
	if exists {
		t.Error("expected Has to return false")
	}
}

func TestDelete_Idempotent(t *testing.T) {
	s := newTestStore(t)
	data := []byte("about to delete")
	hash := hashOf(data)

	if err := s.PutBytes(hash, data); err != nil {
		t.Fatalf("PutBytes: %v", err)
	}
	if err := s.Delete(hash); err != nil {
		t.Fatalf("first Delete: %v", err)
	}
	if err := s.Delete(hash); err != nil {
		t.Fatalf("second Delete (should be no-op): %v", err)
	}
	exists, err := s.Has(hash)
	if err != nil {
		t.Fatalf("Has: %v", err)
	}
	if exists {
		t.Error("expected blob to be gone")
	}
}

func TestPut_FinalPathOnDisk(t *testing.T) {
	s := newTestStore(t)
	data := []byte("on disk")
	hash := hashOf(data)
	if err := s.PutBytes(hash, data); err != nil {
		t.Fatalf("PutBytes: %v", err)
	}
	wantPath := filepath.Join(s.blobsDir, hash[0:2], hash[2:4], hash)
	got, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatalf("ReadFile %q: %v", wantPath, err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("on-disk bytes %q, want %q", got, data)
	}
}

func TestSiteStateDir_CreatesAndValidates(t *testing.T) {
	s := newTestStore(t)
	dir, err := s.SiteStateDir("site.example.com")
	if err != nil {
		t.Fatalf("SiteStateDir: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Errorf("expected site dir to exist: %v", err)
	}

	bad := []string{"", "../etc", "FRIENDS.example", "site/with/slash", strings.Repeat("a", 254)}
	for _, b := range bad {
		if _, err := s.SiteStateDir(b); err == nil {
			t.Errorf("SiteStateDir(%q) expected error", b)
		}
	}
}

func TestPut_ConcurrentWritesSameBlob(t *testing.T) {
	s := newTestStore(t)
	data := []byte("hot blob racing through put")
	hash := hashOf(data)

	const writers = 16
	var wg sync.WaitGroup
	wg.Add(writers)
	results := make([]error, writers)
	for i := 0; i < writers; i++ {
		go func(idx int) {
			defer wg.Done()
			results[idx] = s.Put(hash, bytes.NewReader(data), int64(len(data)))
		}(i)
	}
	wg.Wait()

	successes, dupes := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrAlreadyExists):
			dupes++
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if successes < 1 {
		t.Errorf("at least one writer should succeed, got %d", successes)
	}
	if successes+dupes != writers {
		t.Errorf("missing results: successes=%d dupes=%d total=%d", successes, dupes, writers)
	}

	exists, err := s.Has(hash)
	if err != nil || !exists {
		t.Errorf("blob missing after concurrent Put (exists=%v err=%v)", exists, err)
	}
}

func TestPut_ConcurrentDifferentBlobs(t *testing.T) {
	s := newTestStore(t)
	const n = 32

	var wg sync.WaitGroup
	wg.Add(n)
	hashes := make([]string, n)
	for i := 0; i < n; i++ {
		go func(idx int) {
			defer wg.Done()
			data := []byte("blob-" + string(rune('a'+idx%26)) + string(rune('0'+idx/10)))
			hash := hashOf(data)
			hashes[idx] = hash
			if err := s.Put(hash, bytes.NewReader(data), int64(len(data))); err != nil && !errors.Is(err, ErrAlreadyExists) {
				t.Errorf("Put[%d]: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
	for _, h := range hashes {
		exists, err := s.Has(h)
		if err != nil || !exists {
			t.Errorf("blob %s missing", h)
		}
	}
}

func TestValidateSiteID(t *testing.T) {
	cases := []struct {
		in   string
		good bool
	}{
		{"site.example.com", true},
		{"a", true},
		{"site-with-dash.example", true},
		{"123.example", true},
		{"", false},
		{"UPPER.example", false},
		{"contains space.example", false},
		{"path/with/slash", false},
		{"backslash\\nope", false},
		{"..", false},
		{"a..b", false},
		{strings.Repeat("a", 254), false},
	}
	for _, tc := range cases {
		err := validateSiteID(tc.in)
		if tc.good && err != nil {
			t.Errorf("validateSiteID(%q) = %v, want nil", tc.in, err)
		}
		if !tc.good && err == nil {
			t.Errorf("validateSiteID(%q) = nil, want error", tc.in)
		}
	}
}
