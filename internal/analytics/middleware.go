package analytics

import (
	"net"
	"net/http"
	"strings"
	"time"
)

// Middleware wraps an http.Handler and records request events to the Engine.
func Middleware(engine *Engine, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw := &responseCapture{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(rw, r)

		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}

		cacheStatus := parseCacheHeader(rw.Header().Get("X-Cache-Status"))

		engine.Record(RequestEvent{
			Timestamp:   time.Now(),
			Domain:      host,
			StatusCode:  rw.statusCode,
			BytesIn:     r.ContentLength,
			BytesOut:    rw.bytesWritten,
			CacheStatus: cacheStatus,
			Country:     r.Header.Get("X-Geo-Country"),
			WAFBlocked:  rw.statusCode == http.StatusForbidden,
		})
	})
}

type responseCapture struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int64
	wroteHeader  bool
}

func (r *responseCapture) WriteHeader(code int) {
	if !r.wroteHeader {
		r.statusCode = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *responseCapture) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.wroteHeader = true
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytesWritten += int64(n)
	return n, err
}

// Unwrap returns the underlying ResponseWriter for http.ResponseController.
func (r *responseCapture) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func parseCacheHeader(s string) CacheStatus {
	switch strings.ToUpper(s) {
	case "HIT":
		return CacheHit
	case "MISS":
		return CacheMiss
	default:
		return CacheBypass
	}
}
