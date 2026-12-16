package proxy

import (
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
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

// acceptsGzip reports whether Accept-Encoding allows gzip per RFC 9110 §12.5.3,
// honoring explicit quality values such as "gzip;q=0".
func acceptsGzip(headerVal string) bool {
	if headerVal == "" {
		return false
	}
	for _, part := range strings.Split(headerVal, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		coding := part
		q := 1.0
		if semi := strings.IndexByte(part, ';'); semi >= 0 {
			coding = strings.TrimSpace(part[:semi])
			params := part[semi+1:]
			for _, p := range strings.Split(params, ";") {
				p = strings.TrimSpace(p)
				if len(p) >= 2 && (p[0] == 'q' || p[0] == 'Q') && p[1] == '=' {
					parsed, err := strconv.ParseFloat(strings.TrimSpace(p[2:]), 64)
					if err != nil || parsed < 0 {
						q = 0
					} else {
						q = parsed
					}
				}
			}
		}
		if strings.EqualFold(coding, "gzip") {
			return q > 0
		}
	}
	return false
}

// appendVary adds token to the Vary header if not already present (case-insensitive)
// without clobbering existing tokens such as "Origin".
func appendVary(h http.Header, token string) {
	var existing []string
	for _, v := range h.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if strings.EqualFold(p, token) || p == "*" {
				return
			}
			existing = append(existing, p)
		}
	}
	existing = append(existing, token)
	h.Set("Vary", strings.Join(existing, ", "))
}

type compressResponseWriter struct {
	http.ResponseWriter
	request      *http.Request
	minSize      int
	gzWriter     *gzip.Writer
	buf          []byte
	wroteHeader  bool
	committed    bool
	bypass       bool
	isSSERequest bool
	statusCode   int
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

func (c *compressResponseWriter) shouldBypassAtHeader(code int) bool {
	if c.request != nil && c.request.Method == http.MethodHead {
		return true
	}
	if code < 200 || code == http.StatusNoContent || code == http.StatusNotModified {
		return true
	}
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
	if c.request == nil || !acceptsGzip(c.request.Header.Get("Accept-Encoding")) {
		return true
	}
	if ct != "" && !isCompressibleMediaType(ct) {
		return true
	}
	return false
}

func (c *compressResponseWriter) commitBypass() {
	if c.committed {
		return
	}
	c.bypass = true
	c.committed = true
	c.ResponseWriter.WriteHeader(c.statusCode)
}

func (c *compressResponseWriter) commitGzip() {
	if c.committed {
		return
	}
	c.Header().Set("Content-Encoding", "gzip")
	appendVary(c.Header(), "Accept-Encoding")
	c.Header().Del("Content-Length")
	c.committed = true
	c.ResponseWriter.WriteHeader(c.statusCode)

	gz := gzipPool.Get().(*gzip.Writer)
	gz.Reset(c.ResponseWriter)
	c.gzWriter = gz
}

func (c *compressResponseWriter) WriteHeader(code int) {
	if c.wroteHeader {
		return
	}
	c.statusCode = code
	c.wroteHeader = true

	if c.shouldBypassAtHeader(code) {
		c.commitBypass()
		return
	}

	// Fast-path when Content-Length is known upfront: decide immediately so
	// subsequent Flush() calls (e.g. ReverseProxy FlushInterval: -1) stream
	// cleanly with the right headers already committed.
	if clStr := strings.TrimSpace(c.Header().Get("Content-Length")); clStr != "" {
		if cl, err := strconv.ParseInt(clStr, 10, 64); err == nil && cl >= 0 {
			if cl < int64(c.minSize) {
				c.commitBypass()
				return
			}
			if ct := c.Header().Get("Content-Type"); ct != "" && isCompressibleMediaType(ct) {
				c.commitGzip()
				return
			}
		}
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
		return len(b), c.commitBuffered()
	}

	return len(b), nil
}

func (c *compressResponseWriter) commitBuffered() error {
	ct := c.Header().Get("Content-Type")
	if ct == "" {
		ct = http.DetectContentType(c.buf)
	}

	canGzip := !c.committed &&
		!myhttp.IsSSEContentType(ct) &&
		isCompressibleMediaType(ct) &&
		c.Header().Get("Content-Encoding") == "" &&
		c.request != nil &&
		acceptsGzip(c.request.Header.Get("Accept-Encoding"))

	if canGzip {
		c.commitGzip()
		_, err := c.gzWriter.Write(c.buf)
		c.buf = nil
		return err
	}

	c.commitBypass()
	_, err := c.ResponseWriter.Write(c.buf)
	c.buf = nil
	return err
}

func (c *compressResponseWriter) Close() {
	if c.gzWriter != nil {
		_ = c.gzWriter.Close()
		gzipPool.Put(c.gzWriter)
		c.gzWriter = nil
		return
	}

	if c.committed {
		return
	}

	if len(c.buf) > 0 {
		c.commitBypass()
		_, _ = c.ResponseWriter.Write(c.buf)
		c.buf = nil
		return
	}

	if c.wroteHeader {
		c.commitBypass()
	}
}

func (c *compressResponseWriter) Flush() {
	// Never flush the underlying ResponseWriter while headers are uncommitted;
	// doing so would flush uncompressed headers early and corrupt later gzip
	// writes. If no body bytes have arrived yet (e.g. ReverseProxy flushing
	// right after WriteHeader), defer commitment until the first Write or Close.
	// Once small body bytes (< minSize) are buffered and Flush is called, commit
	// cleanly as uncompressed bypass so streaming responses flush immediately.
	if !c.committed {
		if len(c.buf) == 0 {
			return
		}
		if !c.wroteHeader {
			c.statusCode = http.StatusOK
			c.wroteHeader = true
		}
		c.commitBypass()
		_, _ = c.ResponseWriter.Write(c.buf)
		c.buf = nil
	}

	if c.gzWriter != nil {
		_ = c.gzWriter.Flush()
	}
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
