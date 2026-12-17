package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

const traceIDHeader = "X-Trace-ID"

// randReader is the entropy source for trace IDs. Package-level var for testing.
var randReader io.Reader = rand.Reader

// TraceID is HTTP middleware that ensures every request carries an X-Trace-ID.
// If the client already set one, it is preserved. Otherwise a 16-byte random
// hex string is generated. If crypto/rand fails, a timestamp-based fallback is
// used and a warning is logged. The trace ID is echoed on the response so the
// client can correlate.
func TraceID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(traceIDHeader)
		if !isValidTraceID(id) {
			id = generateTraceID()
			r.Header.Set(traceIDHeader, id)
		}
		w.Header().Set(traceIDHeader, id)
		next.ServeHTTP(w, r)
	})
}

func isValidTraceID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func generateTraceID() string {
	var buf [16]byte
	if _, err := io.ReadFull(randReader, buf[:]); err != nil {
		slog.Warn("crypto/rand failed for trace ID, using timestamp fallback", "error", err)
		return fmt.Sprintf("t-%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}
