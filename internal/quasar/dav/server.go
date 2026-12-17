// Package dav provides a WebDAV server over Quasar backends.
// Each bucket is exposed as a flat WebDAV collection; object keys map
// directly to WebDAV resource names. Security hardening: LOCK/UNLOCK
// return 501, COPY/MOVE return 405, PROPFIND Depth:infinity is rejected,
// PROPFIND bodies are capped at 64 KiB, and path traversal is blocked.
package dav

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/net/webdav"

	"github.com/flaron-cdn/flaron/internal/quasar/backend"
)

type contextKey int

const (
	ctxContentType   contextKey = iota
	ctxContentLength contextKey = iota
)

// Authenticator verifies HTTP request credentials for WebDAV access.
type Authenticator interface {
	Authenticate(r *http.Request) bool
}

// Server creates per-bucket WebDAV handlers backed by a Dispatcher.
type Server struct {
	dispatcher *backend.Dispatcher
	auth       Authenticator
	logger     *slog.Logger
}

// New returns a Server.
func New(dispatcher *backend.Dispatcher, auth Authenticator, logger *slog.Logger) *Server {
	return &Server{dispatcher: dispatcher, auth: auth, logger: logger}
}

// Handler returns an http.Handler providing WebDAV access to bucketID.
func (s *Server) Handler(bucketID string) http.Handler {
	fs := &quasarFS{dispatcher: s.dispatcher, bucketID: bucketID, logger: s.logger}
	dav := &webdav.Handler{
		FileSystem: fs,
		LockSystem: webdav.NewMemLS(),
		Logger: func(r *http.Request, err error) {
			if err != nil {
				s.logger.Warn("quasar dav",
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Any("err", err))
			}
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.auth.Authenticate(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="quasar"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case "LOCK", "UNLOCK":
			http.Error(w, "locking not supported", http.StatusNotImplemented)
			return
		case "COPY", "MOVE":
			http.Error(w, "copy and move not supported", http.StatusMethodNotAllowed)
			return
		}
		if r.Method == "PROPFIND" {
			depth := r.Header.Get("Depth")
			if depth != "0" && depth != "1" {
				http.Error(w, "only Depth 0 or 1 allowed", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		}
		if r.Method == "PROPPATCH" {
			r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		}
		if r.Method == http.MethodPut {
			r.Body = http.MaxBytesReader(w, r.Body, 256<<20)
		}
		if strings.Contains(r.URL.Path, "..") {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		ctx := r.Context()
		if ct := r.Header.Get("Content-Type"); ct != "" {
			ctx = context.WithValue(ctx, ctxContentType, ct)
		}
		ctx = context.WithValue(ctx, ctxContentLength, r.ContentLength)
		dav.ServeHTTP(w, r.WithContext(ctx))
	})
}

// quasarFS implements webdav.FileSystem over a backend.Backend.
type quasarFS struct {
	dispatcher *backend.Dispatcher
	bucketID   string
	logger     *slog.Logger
}

func (fs *quasarFS) resolve(ctx context.Context) (backend.Backend, error) {
	b, err := fs.dispatcher.ForBucket(ctx, fs.bucketID)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func (fs *quasarFS) Mkdir(_ context.Context, _ string, _ os.FileMode) error {
	return os.ErrPermission
}

func (fs *quasarFS) Rename(_ context.Context, _, _ string) error {
	return os.ErrPermission
}

func (fs *quasarFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	key := nameToKey(name)
	if key == "" {
		return &quasarDirInfo{}, nil
	}
	b, err := fs.resolve(ctx)
	if err != nil {
		return nil, err
	}
	info, err := b.Head(ctx, key)
	if err != nil {
		if errors.Is(err, backend.ErrObjectNotFound) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	return objectInfoToFileInfo(key, info), nil
}

func (fs *quasarFS) RemoveAll(ctx context.Context, name string) error {
	key := nameToKey(name)
	if key == "" {
		return os.ErrPermission
	}
	b, err := fs.resolve(ctx)
	if err != nil {
		return err
	}
	err = b.Delete(ctx, key)
	if errors.Is(err, backend.ErrObjectNotFound) {
		return os.ErrNotExist
	}
	return err
}

func (fs *quasarFS) OpenFile(ctx context.Context, name string, flag int, _ os.FileMode) (webdav.File, error) {
	key := nameToKey(name)

	if flag&(os.O_WRONLY|os.O_RDWR) != 0 {
		if key == "" {
			return nil, os.ErrPermission
		}
		b, err := fs.resolve(ctx)
		if err != nil {
			return nil, err
		}
		contentType, _ := ctx.Value(ctxContentType).(string)
		size, _ := ctx.Value(ctxContentLength).(int64)
		return newQuasarWriteFile(ctx, b, key, contentType, size), nil
	}

	b, err := fs.resolve(ctx)
	if err != nil {
		return nil, err
	}

	if key == "" {
		return newQuasarRootFile(ctx, b)
	}

	rc, info, err := b.Get(ctx, key)
	if err != nil {
		if errors.Is(err, backend.ErrObjectNotFound) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	return &quasarReadFile{rc: rc, info: objectInfoToFileInfo(key, info)}, nil
}

// quasarReadFile wraps a streaming blob reader.
type quasarReadFile struct {
	rc   io.ReadCloser
	info os.FileInfo
}

func (f *quasarReadFile) Close() error                         { return f.rc.Close() }
func (f *quasarReadFile) Read(p []byte) (int, error)           { return f.rc.Read(p) }
func (f *quasarReadFile) Write(p []byte) (int, error)          { return 0, os.ErrPermission }
func (f *quasarReadFile) Readdir(_ int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (f *quasarReadFile) Stat() (os.FileInfo, error)           { return f.info, nil }
func (f *quasarReadFile) Seek(offset int64, whence int) (int64, error) {
	if offset == 0 && whence == io.SeekStart {
		return 0, nil
	}
	return 0, errors.New("quasar dav: seek not supported")
}

// quasarWriteFile streams PUT body to the backend via an io.Pipe.
type quasarWriteFile struct {
	pw   *io.PipeWriter
	done chan struct{}
	err  error
	key  string
}

func newQuasarWriteFile(ctx context.Context, b backend.Backend, key, contentType string, size int64) *quasarWriteFile {
	pr, pw := io.Pipe()
	wf := &quasarWriteFile{pw: pw, done: make(chan struct{}), key: key}
	go func() {
		defer close(wf.done)
		_, err := b.Put(ctx, key, pr, size, contentType)
		_ = pr.Close()
		wf.err = err
	}()
	return wf
}

func (f *quasarWriteFile) Write(p []byte) (int, error)          { return f.pw.Write(p) }
func (f *quasarWriteFile) Read(_ []byte) (int, error)           { return 0, os.ErrPermission }
func (f *quasarWriteFile) Seek(_ int64, _ int) (int64, error)   { return 0, os.ErrPermission }
func (f *quasarWriteFile) Readdir(_ int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (f *quasarWriteFile) Stat() (os.FileInfo, error) {
	return &quasarFileInfo{name: path.Base(f.key)}, nil
}
func (f *quasarWriteFile) Close() error {
	_ = f.pw.Close()
	<-f.done
	return f.err
}

// quasarRootFile represents the virtual root directory listing.
type quasarRootFile struct {
	entries []os.FileInfo
	pos     int
}

func newQuasarRootFile(ctx context.Context, b backend.Backend) (*quasarRootFile, error) {
	const maxRootEntries = 10000
	var entries []os.FileInfo
	cursor := ""
	for len(entries) < maxRootEntries {
		infos, next, err := b.List(ctx, "", cursor, 1000)
		if err != nil {
			return nil, err
		}
		for _, info := range infos {
			entries = append(entries, objectInfoToFileInfo(info.Key, info))
			if len(entries) >= maxRootEntries {
				break
			}
		}
		if next == "" {
			break
		}
		cursor = next
	}
	return &quasarRootFile{entries: entries}, nil
}

func (f *quasarRootFile) Close() error                       { return nil }
func (f *quasarRootFile) Read(_ []byte) (int, error)         { return 0, io.EOF }
func (f *quasarRootFile) Write(_ []byte) (int, error)        { return 0, os.ErrPermission }
func (f *quasarRootFile) Seek(_ int64, _ int) (int64, error) { return 0, nil }
func (f *quasarRootFile) Stat() (os.FileInfo, error)         { return &quasarDirInfo{}, nil }
func (f *quasarRootFile) Readdir(count int) ([]os.FileInfo, error) {
	if count <= 0 {
		result := f.entries[f.pos:]
		f.pos = len(f.entries)
		return result, nil
	}
	if f.pos >= len(f.entries) {
		return nil, io.EOF
	}
	end := f.pos + count
	if end > len(f.entries) {
		end = len(f.entries)
	}
	result := f.entries[f.pos:end]
	f.pos = end
	return result, nil
}

// quasarFileInfo implements os.FileInfo for a stored object.
type quasarFileInfo struct {
	name    string
	size    int64
	modTime time.Time
}

func (fi *quasarFileInfo) Name() string       { return fi.name }
func (fi *quasarFileInfo) Size() int64        { return fi.size }
func (fi *quasarFileInfo) Mode() os.FileMode  { return 0o444 }
func (fi *quasarFileInfo) ModTime() time.Time { return fi.modTime }
func (fi *quasarFileInfo) IsDir() bool        { return false }
func (fi *quasarFileInfo) Sys() any           { return nil }

// quasarDirInfo implements os.FileInfo for the virtual root collection.
type quasarDirInfo struct{}

func (di *quasarDirInfo) Name() string       { return "/" }
func (di *quasarDirInfo) Size() int64        { return 0 }
func (di *quasarDirInfo) Mode() os.FileMode  { return os.ModeDir | 0o555 }
func (di *quasarDirInfo) ModTime() time.Time { return time.Time{} }
func (di *quasarDirInfo) IsDir() bool        { return true }
func (di *quasarDirInfo) Sys() any           { return nil }

func objectInfoToFileInfo(key string, info *backend.ObjectInfo) *quasarFileInfo {
	return &quasarFileInfo{
		name:    path.Base(key),
		size:    info.Size,
		modTime: info.UpdatedAt,
	}
}

func nameToKey(name string) string {
	return strings.TrimPrefix(name, "/")
}
