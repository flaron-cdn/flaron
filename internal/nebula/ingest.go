package nebula

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
)

const (
	// DefaultMaxTarballSize limits total uncompressed tarball upload bytes (256 MiB).
	DefaultMaxTarballSize int64 = 256 << 20
	// DefaultMaxTarFileSize limits any single file within a deploy tarball (64 MiB).
	DefaultMaxTarFileSize int64 = 64 << 20
	// DefaultMaxTarFiles limits the number of regular files per deployment.
	DefaultMaxTarFiles = 10_000
)

var (
	// ErrPathTraversal is returned when a tarball entry escapes the site root.
	ErrPathTraversal = errors.New("nebula ingest: path traversal detected")
	// ErrTooManyFiles is returned when a tarball exceeds MaxFiles.
	ErrTooManyFiles = errors.New("nebula ingest: too many files")
	// ErrFileTooLarge is returned when a single tar entry exceeds MaxFileSize.
	ErrFileTooLarge = errors.New("nebula ingest: file too large")
	// ErrTarballTooLarge is returned when total uncompressed bytes exceed MaxTarballSize.
	ErrTarballTooLarge = errors.New("nebula ingest: tarball too large")
	// ErrEmptyTarball is returned when a tarball contains no regular files.
	ErrEmptyTarball = errors.New("nebula ingest: tarball contains no files")
)

// IngestOptions configures tarball ingestion limits. Zero values use defaults.
type IngestOptions struct {
	MaxTarballSize int64
	MaxFileSize    int64
	MaxFiles       int
}

func (o IngestOptions) withDefaults() IngestOptions {
	if o.MaxTarballSize <= 0 {
		o.MaxTarballSize = DefaultMaxTarballSize
	}
	if o.MaxFileSize <= 0 {
		o.MaxFileSize = DefaultMaxTarFileSize
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = DefaultMaxTarFiles
	}
	return o
}

// IngestResult holds the deterministic manifest and stats from ingesting a tarball.
type IngestResult struct {
	Files             []*pb.NebulaFile
	ManifestHash      string
	TotalBytes        int64
	DeduplicatedBytes int64
}

// IngestTarball streams a tar archive into blobStore, verifying size/file
// limits, rejecting path traversal, computing SHA-256 content hashes, and
// populating NebulaFile.Etag and NebulaFile.ContentEncoding.
func IngestTarball(body io.Reader, blobStore *nebulastore.Store, opts IngestOptions) (*IngestResult, error) {
	if blobStore == nil {
		return nil, errors.New("nebula ingest: blob store is nil")
	}
	opts = opts.withDefaults()

	const maxSkippedHeaders = 4096

	// Bound total wire bytes read from the tar stream to prevent header-flood DoS.
	maxWireBytes := opts.MaxTarballSize*2 + (16 << 20)
	tr := tar.NewReader(io.LimitReader(body, maxWireBytes))

	var (
		files          []*pb.NebulaFile
		writtenHashes  []string
		totalBytes     int64
		dedupBytes     int64
		skippedHeaders int
	)

	// Roll back any newly written blobs if ingestion fails partway through
	// so failed uploads never leave permanent orphaned blobs on disk.
	committed := false
	defer func() {
		if !committed {
			for _, h := range writtenHashes {
				_ = blobStore.Delete(h)
			}
		}
	}()

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading tar header: %w", err)
		}

		if hdr.Typeflag != tar.TypeReg {
			skippedHeaders++
			if skippedHeaders > maxSkippedHeaders {
				return nil, ErrTooManyFiles
			}
			continue
		}

		if len(files) >= opts.MaxFiles {
			return nil, ErrTooManyFiles
		}

		if hdr.Size > opts.MaxFileSize {
			return nil, fmt.Errorf("%w: %s is %d bytes", ErrFileTooLarge, hdr.Name, hdr.Size)
		}

		reqPath := CleanTarPath(hdr.Name)
		if reqPath == "" || strings.Contains(reqPath, "..") {
			return nil, fmt.Errorf("%w: %q", ErrPathTraversal, hdr.Name)
		}

		hasher := sha256.New()
		tmp, err := os.CreateTemp("", "flaron-nebula-*")
		if err != nil {
			return nil, fmt.Errorf("creating temp file for %q: %w", hdr.Name, err)
		}

		var headBuf [2]byte
		headCapture := &prefixCaptureWriter{buf: headBuf[:0], max: len(headBuf)}
		limited := io.LimitReader(tr, opts.MaxFileSize+1)
		n, err := io.Copy(io.MultiWriter(hasher, tmp, headCapture), limited)
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, fmt.Errorf("reading tar entry %q: %w", hdr.Name, err)
		}
		if n > opts.MaxFileSize {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrFileTooLarge, hdr.Name, opts.MaxFileSize)
		}

		totalBytes += n
		if totalBytes > opts.MaxTarballSize {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, ErrTarballTooLarge
		}

		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, fmt.Errorf("seeking temp file for %q: %w", hdr.Name, err)
		}

		contentHash := hex.EncodeToString(hasher.Sum(nil))
		putErr := blobStore.Put(contentHash, tmp, n)
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		if putErr != nil {
			if errors.Is(putErr, nebulastore.ErrAlreadyExists) {
				dedupBytes += n
			} else {
				return nil, fmt.Errorf("storing blob %s: %w", contentHash, putErr)
			}
		} else {
			writtenHashes = append(writtenHashes, contentHash)
		}

		contentType, contentEncoding := detectContentTypeAndEncoding(reqPath, headCapture.buf)

		files = append(files, &pb.NebulaFile{
			RequestPath:     reqPath,
			ContentHash:     contentHash,
			Size:            n,
			ContentType:     contentType,
			ContentEncoding: contentEncoding,
			Etag:            FormatETag(contentHash),
		})
	}

	if len(files) == 0 {
		return nil, ErrEmptyTarball
	}

	nebulastore.SortFiles(files)
	manifestHash := nebulastore.ComputeManifestHash(files)

	committed = true
	return &IngestResult{
		Files:             files,
		ManifestHash:      manifestHash,
		TotalBytes:        totalBytes,
		DeduplicatedBytes: dedupBytes,
	}, nil
}

// FormatETag returns a strong quoted RFC 9110 ETag derived from contentHash.
func FormatETag(contentHash string) string {
	if contentHash == "" {
		return ""
	}
	return `"` + contentHash + `"`
}

// CleanTarPath normalizes a tar member path to a clean site-relative path
// starting with "/". Returns "" if the path is empty or contains traversal segments.
func CleanTarPath(name string) string {
	name = filepath.ToSlash(name)
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimPrefix(name, "/")

	if name == "" || name == "." {
		return ""
	}

	parts := strings.Split(name, "/")
	for _, p := range parts {
		if p == "" || p == ".." || p == "." {
			return ""
		}
	}

	return "/" + name
}

type prefixCaptureWriter struct {
	buf []byte
	max int
}

func (w *prefixCaptureWriter) Write(p []byte) (int, error) {
	if rem := w.max - len(w.buf); rem > 0 {
		take := len(p)
		if take > rem {
			take = rem
		}
		w.buf = append(w.buf, p[:take]...)
	}
	return len(p), nil
}

// precompressibleWebExts lists web asset extensions whose pre-compressed
// variants (.br / .gz or in-place gzip magic bytes) should carry a
// Content-Encoding header when served by Nebula.
var precompressibleWebExts = map[string]bool{
	".html": true,
	".htm":  true,
	".css":  true,
	".js":   true,
	".mjs":  true,
	".json": true,
	".svg":  true,
	".xml":  true,
	".txt":  true,
	".wasm": true,
	".map":  true,
	".csv":  true,
	".ico":  true,
	".ttf":  true,
	".otf":  true,
}

func detectContentTypeAndEncoding(reqPath string, head []byte) (contentType, contentEncoding string) {
	lower := strings.ToLower(reqPath)

	// 1. Pre-compressed .br assets (e.g. /app.js.br, /index.html.br).
	if strings.HasSuffix(lower, ".br") {
		base := reqPath[:len(reqPath)-len(".br")]
		baseExt := strings.ToLower(filepath.Ext(base))
		if precompressibleWebExts[baseExt] {
			return contentTypeForExt(baseExt), "br"
		}
	}

	// 2. Pre-compressed .gz web assets (excluding .tar.gz archives).
	if strings.HasSuffix(lower, ".gz") && !strings.HasSuffix(lower, ".tar.gz") {
		base := reqPath[:len(reqPath)-len(".gz")]
		baseExt := strings.ToLower(filepath.Ext(base))
		if precompressibleWebExts[baseExt] {
			return contentTypeForExt(baseExt), "gzip"
		}
	}

	ext := strings.ToLower(filepath.Ext(lower))
	ct := contentTypeForExt(ext)

	// 3. Pre-gzipped in-place web assets (gzip magic 0x1f 0x8b on a text/web ext).
	if precompressibleWebExts[ext] && len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b {
		return ct, "gzip"
	}

	return ct, ""
}

var fallbackMIMETypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".htm":   "text/html; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".json":  "application/json",
	".svg":   "image/svg+xml",
	".wasm":  "application/wasm",
	".webp":  "image/webp",
	".avif":  "image/avif",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".ttf":   "font/ttf",
	".otf":   "font/otf",
	".ico":   "image/x-icon",
	".txt":   "text/plain; charset=utf-8",
	".xml":   "application/xml",
}

func contentTypeForExt(ext string) string {
	if ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
		if ct, ok := fallbackMIMETypes[ext]; ok {
			return ct
		}
	}
	return "application/octet-stream"
}
