package proxy

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

var gzipPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		return w
	},
}

var compressibleTypes = map[string]bool{
	"text/html":              true,
	"text/css":               true,
	"text/plain":             true,
	"text/javascript":        true,
	"text/xml":               true,
	"application/json":       true,
	"application/javascript": true,
	"application/xml":        true,
	"application/xhtml+xml":  true,
	"application/atom+xml":   true,
	"application/rss+xml":    true,
	"image/svg+xml":          true,
}

func isCompressibleMediaType(ct string) bool {
	mediaType := ct
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		mediaType = strings.TrimSpace(ct[:i])
	}
	return compressibleTypes[strings.ToLower(mediaType)]
}

type compressResponseWriter struct {
	http.ResponseWriter
	request      *http.Request
	minSize      int
	gzWriter     *gzip.Writer
	buf          []byte
	wroteHeader  bool
	bypass       bool
	isSSERequest bool
	statusCode   int
	encoding     string
}

func newCompressWriter(w http.ResponseWriter, r *http.Request, minSize int) *compressResponseWriter {
	accept := strings.ToLower(r.Header.Get("Accept"))
	return &compressResponseWriter{
		ResponseWriter: w,
		request:        r,
		minSize:        minSize,
		isSSERequest:   strings.Contains(accept, "text/event-stream"),
	}
}

// Unwrap exposes the underlying ResponseWriter so http.ResponseController can
// reach SetWriteDeadline and other optional interfaces (e.g. for SSE/streaming).
func (c *compressResponseWriter) Unwrap() http.ResponseWriter {
	return c.ResponseWriter
}

func (c *compressResponseWriter) shouldBypassAtHeader() bool {
	if c.isSSERequest {
		return true
	}
	ct := c.Header().Get("Content-Type")
	if myhttp.IsSSEContentType(ct) {
		return true
	}
	if c.Header().Get("Content-Encoding") != "" {
		return true
	}
	if !strings.Contains(c.request.Header.Get("Accept-Encoding"), "gzip") {
		return true
	}
	if ct != "" && !isCompressibleMediaType(ct) {
		return true
	}
	return false
}

func (c *compressResponseWriter) WriteHeader(code int) {
	if c.wroteHeader {
		return
	}
	c.statusCode = code
	c.wroteHeader = true

	if c.shouldBypassAtHeader() {
		c.bypass = true
		c.ResponseWriter.WriteHeader(code)
	}
}

func (c *compressResponseWriter) Write(b []byte) (int, error) {
	if !c.wroteHeader {
		c.WriteHeader(http.StatusOK)
	}

	if c.bypass {
		return c.ResponseWriter.Write(b)
	}

	if c.gzWriter != nil {
		return c.gzWriter.Write(b)
	}

	c.buf = append(c.buf, b...)

	if len(c.buf) >= c.minSize {
		c.chooseEncoding()
		return len(b), c.flushBuffer()
	}

	return len(b), nil
}

func (c *compressResponseWriter) chooseEncoding() {
	ct := c.Header().Get("Content-Type")
	if ct == "" {
		ct = http.DetectContentType(c.buf)
	}

	if myhttp.IsSSEContentType(ct) || !isCompressibleMediaType(ct) {
		return
	}

	if c.Header().Get("Content-Encoding") != "" {
		return
	}

	accept := c.request.Header.Get("Accept-Encoding")
	if strings.Contains(accept, "gzip") {
		c.encoding = "gzip"
	}
}

func (c *compressResponseWriter) flushBuffer() error {
	if c.encoding == "gzip" {
		c.Header().Set("Content-Encoding", "gzip")
		c.Header().Set("Vary", "Accept-Encoding")
		c.Header().Del("Content-Length")
		c.ResponseWriter.WriteHeader(c.statusCode)

		gz := gzipPool.Get().(*gzip.Writer)
		gz.Reset(c.ResponseWriter)
		c.gzWriter = gz

		_, err := c.gzWriter.Write(c.buf)
		c.buf = nil
		return err
	}

	c.bypass = true
	c.ResponseWriter.WriteHeader(c.statusCode)
	_, err := c.ResponseWriter.Write(c.buf)
	c.buf = nil
	return err
}

func (c *compressResponseWriter) Close() {
	if c.bypass {
		return
	}

	if c.gzWriter != nil {
		c.gzWriter.Close()
		gzipPool.Put(c.gzWriter)
		c.gzWriter = nil
		return
	}

	if len(c.buf) > 0 {
		c.ResponseWriter.WriteHeader(c.statusCode)
		_, _ = c.ResponseWriter.Write(c.buf)
		c.buf = nil
		return
	}

	if c.wroteHeader {
		c.ResponseWriter.WriteHeader(c.statusCode)
	}
}

func (c *compressResponseWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		if c.gzWriter != nil {
			c.gzWriter.Flush()
		}
		f.Flush()
	}
}
