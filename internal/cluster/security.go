package cluster

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// NodeIDLister returns the set of cluster node IDs trusted for internal
// inter-node calls. Implementations MUST be safe for concurrent use.
type NodeIDLister interface {
	// ContainsNodeID reports whether the given node ID is a known cluster
	// member. The CN passed in is the peer certificate's CommonName with
	// the .flaron.internal suffix already stripped.
	ContainsNodeID(nodeID string) bool
}

// NodeIDListerFunc adapts a plain function to the NodeIDLister interface.
type NodeIDListerFunc func(string) bool

// ContainsNodeID implements NodeIDLister.
func (f NodeIDListerFunc) ContainsNodeID(id string) bool { return f(id) }

// JoinAuditEntry is a single structured record of a cluster join attempt.
// All fields are plain values suitable for storage in any audit sink.
type JoinAuditEntry struct {
	Timestamp time.Time
	SourceIP  string
	NodeID    string
	PeerCN    string
	Outcome   string
}

// JoinAuditor is the sink for cluster-join audit entries. Implementations
// MUST be safe for concurrent use.
type JoinAuditor interface {
	RecordJoin(entry JoinAuditEntry)
}

// JoinAuditorFunc adapts a plain function to the JoinAuditor interface.
type JoinAuditorFunc func(JoinAuditEntry)

// RecordJoin implements JoinAuditor.
func (f JoinAuditorFunc) RecordJoin(e JoinAuditEntry) { f(e) }

// NoopJoinAuditor discards every entry. Used when no audit sink is wired.
type NoopJoinAuditor struct{}

// RecordJoin implements JoinAuditor.
func (NoopJoinAuditor) RecordJoin(JoinAuditEntry) {}

// RequireClusterPeerCN wraps next with a middleware that verifies the
// client peer certificate's CommonName (with .flaron.internal stripped)
// is a known cluster node ID. It returns 403 on a missing TLS peer cert
// or an unknown CN. This is the CR-B2 defence for cert-store routes:
// even a valid cluster-CA-signed cert with an arbitrary CN is rejected
// unless it identifies a current cluster member.
func RequireClusterPeerCN(next http.Handler, known NodeIDLister) http.Handler {
	if known == nil {
		known = NodeIDListerFunc(func(string) bool { return false })
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusForbidden)
			return
		}
		cn := StripFlaronCN(r.TLS.PeerCertificates[0].Subject.CommonName)
		if !known.ContainsNodeID(cn) {
			http.Error(w, "peer cert CN is not a known cluster node", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimiterPruneThreshold is the per-IP bucket count at which Allow
// sweeps expired entries. Bounded work per call, amortised against the
// limiter's natural churn.
const rateLimiterPruneThreshold = 4096

// IPRateLimiter is a fixed-window per-source-IP counter. Simple, bounded
// in memory by the pruning threshold, and safe for concurrent use. It is
// not distributed: each node enforces its own quota.
type IPRateLimiter struct {
	mu        sync.Mutex
	buckets   map[string]*ipBucket
	limit     int
	window    time.Duration
	now       func() time.Time
	lastPrune time.Time
}

type ipBucket struct {
	count   int
	expires time.Time
}

// NewIPRateLimiter returns an IPRateLimiter permitting limit requests per
// window per source IP. Both limit and window must be positive.
func NewIPRateLimiter(limit int, window time.Duration) *IPRateLimiter {
	if limit < 1 {
		limit = 1
	}
	if window <= 0 {
		window = time.Minute
	}
	return &IPRateLimiter{
		buckets: make(map[string]*ipBucket),
		limit:   limit,
		window:  window,
		now:     time.Now,
	}
}

// Allow reports whether a request from the given IP may proceed. It
// returns false once the IP has exceeded limit within the current window.
func (l *IPRateLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	if len(l.buckets) >= rateLimiterPruneThreshold && now.Sub(l.lastPrune) >= l.window/2 {
		l.pruneLocked(now)
		l.lastPrune = now
	}

	b, ok := l.buckets[ip]
	if !ok || now.After(b.expires) {
		if !ok && len(l.buckets) >= rateLimiterPruneThreshold {
			// Hard cap reached under active flood — evict expired entries once
			// if not recently swept, otherwise fail closed to bound heap size.
			if now.Sub(l.lastPrune) > 0 {
				l.pruneLocked(now)
				l.lastPrune = now
			}
			if len(l.buckets) >= rateLimiterPruneThreshold {
				return false
			}
		}
		l.buckets[ip] = &ipBucket{count: 1, expires: now.Add(l.window)}
		return true
	}
	if b.count >= l.limit {
		return false
	}
	b.count++
	return true
}

// RetryAfter returns the duration a rejected caller should wait before
// retrying. Returns the full window for unknown IPs.
func (l *IPRateLimiter) RetryAfter(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[ip]
	if !ok {
		return l.window
	}
	remaining := b.expires.Sub(l.now())
	if remaining < 0 {
		return 0
	}
	return remaining
}

func (l *IPRateLimiter) pruneLocked(now time.Time) {
	for ip, b := range l.buckets {
		if now.After(b.expires) {
			delete(l.buckets, ip)
		}
	}
}

// Middleware wraps next with per-IP rate limiting. Rejected requests
// receive 429 with a Retry-After header expressed in whole seconds.
func (l *IPRateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := SourceIP(r)
		if !l.Allow(ip) {
			retry := l.RetryAfter(ip)
			seconds := int(retry / time.Second)
			if retry%time.Second != 0 {
				seconds++
			}
			if seconds < 1 {
				seconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SourceIP returns the caller's IP address from an HTTP request. It
// consults RemoteAddr only: the internal listener is not behind a
// proxy, so X-Forwarded-For is deliberately ignored.
func SourceIP(r *http.Request) string {
	if r.RemoteAddr == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// maxJoinAuditBodyBytes caps the amount of join request body the audit
// middleware buffers to extract the claimed node_id. The join handler
// imposes its own stricter cap via http.MaxBytesReader; this value only
// exists to bound memory the audit layer holds per request.
const maxJoinAuditBodyBytes = 4096

// JoinAuditMiddleware wraps next (the join handler chain) with an audit
// recorder that emits one entry per request, regardless of outcome. The
// claimed node_id is extracted by peeking at the JSON body without
// consuming it from the downstream handler. Buffering is bounded.
func JoinAuditMiddleware(next http.Handler, auditor JoinAuditor) http.Handler {
	if auditor == nil {
		auditor = NoopJoinAuditor{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entry := JoinAuditEntry{
			Timestamp: time.Now(),
			SourceIP:  SourceIP(r),
		}
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			entry.PeerCN = StripFlaronCN(r.TLS.PeerCertificates[0].Subject.CommonName)
		}

		if r.Body != nil && r.Method == http.MethodPost {
			body, err := io.ReadAll(io.LimitReader(r.Body, maxJoinAuditBodyBytes+1))
			_ = r.Body.Close()
			if err == nil && len(body) > maxJoinAuditBodyBytes {
				entry.Outcome = "rejected:body_too_large"
				auditor.RecordJoin(entry)
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			if err == nil {
				var parsed JoinRequest
				if jsonErr := json.Unmarshal(body, &parsed); jsonErr == nil {
					entry.NodeID = parsed.NodeID
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
			} else {
				r.Body = io.NopCloser(bytes.NewReader(nil))
			}
		}

		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)

		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		entry.Outcome = joinOutcome(rec.status)
		auditor.RecordJoin(entry)
	})
}

func joinOutcome(status int) string {
	switch status {
	case http.StatusOK:
		return "admitted"
	case http.StatusForbidden:
		return "rejected:forbidden"
	case http.StatusTooManyRequests:
		return "rejected:rate_limited"
	case http.StatusBadRequest:
		return "rejected:bad_request"
	case http.StatusMethodNotAllowed:
		return "rejected:method_not_allowed"
	case http.StatusInternalServerError:
		return "rejected:apply_failed"
	default:
		if status >= 200 && status < 300 {
			return "admitted"
		}
		return "rejected:status_" + strconv.Itoa(status)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.status = http.StatusOK
		s.wroteHeader = true
	}
	return s.ResponseWriter.Write(b)
}
