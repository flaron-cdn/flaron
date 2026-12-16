package cluster_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/cluster"
)

func TestIPRateLimiterAllowUnderLimit(t *testing.T) {
	l := cluster.NewIPRateLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !l.Allow("1.2.3.4") {
			t.Fatalf("request %d: Allow returned false, want true", i+1)
		}
	}
}

func TestIPRateLimiterBlocksOverLimit(t *testing.T) {
	l := cluster.NewIPRateLimiter(2, time.Minute)
	if !l.Allow("1.2.3.4") {
		t.Fatal("first Allow returned false")
	}
	if !l.Allow("1.2.3.4") {
		t.Fatal("second Allow returned false")
	}
	if l.Allow("1.2.3.4") {
		t.Fatal("third Allow returned true, want false (limit exceeded)")
	}
}

func TestIPRateLimiterIsolatesIPs(t *testing.T) {
	l := cluster.NewIPRateLimiter(1, time.Minute)
	if !l.Allow("1.2.3.4") {
		t.Fatal("1.2.3.4 first Allow returned false")
	}
	if l.Allow("1.2.3.4") {
		t.Fatal("1.2.3.4 second Allow returned true, want false")
	}
	if !l.Allow("5.6.7.8") {
		t.Fatal("5.6.7.8 first Allow returned false; IPs should be isolated")
	}
}

func TestIPRateLimiterWindowReset(t *testing.T) {
	l := cluster.NewIPRateLimiter(2, 50*time.Millisecond)
	if !l.Allow("1.2.3.4") {
		t.Fatal("first Allow returned false")
	}
	if !l.Allow("1.2.3.4") {
		t.Fatal("second Allow returned false")
	}
	if l.Allow("1.2.3.4") {
		t.Fatal("third Allow returned true, want false before window reset")
	}
	time.Sleep(75 * time.Millisecond)
	if !l.Allow("1.2.3.4") {
		t.Fatal("Allow after window reset returned false, want true")
	}
}

func TestIPRateLimiterRetryAfter(t *testing.T) {
	l := cluster.NewIPRateLimiter(1, time.Minute)
	if !l.Allow("1.2.3.4") {
		t.Fatal("first Allow returned false")
	}
	retry := l.RetryAfter("1.2.3.4")
	if retry <= 0 || retry > time.Minute {
		t.Fatalf("RetryAfter = %v, want (0, 1m]", retry)
	}
}

func TestIPRateLimiterRetryAfterUnknownIP(t *testing.T) {
	l := cluster.NewIPRateLimiter(1, time.Minute)
	if got := l.RetryAfter("9.9.9.9"); got != time.Minute {
		t.Fatalf("RetryAfter(unknown) = %v, want %v", got, time.Minute)
	}
}

func TestIPRateLimiterConcurrentAccess(t *testing.T) {
	l := cluster.NewIPRateLimiter(1000, time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := "10.0.0." + strconv.Itoa(id%10)
			for j := 0; j < 10; j++ {
				l.Allow(ip)
			}
		}(i)
	}
	wg.Wait()
}

func TestIPRateLimiterMiddlewareAllows(t *testing.T) {
	l := cluster.NewIPRateLimiter(5, time.Minute)
	var called atomic.Int32
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/internal/join", nil)
	req.RemoteAddr = "1.2.3.4:56789"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if called.Load() != 1 {
		t.Fatal("downstream handler not called")
	}
}

func TestIPRateLimiterMiddlewareReturns429WithRetryAfter(t *testing.T) {
	l := cluster.NewIPRateLimiter(1, time.Minute)
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req1 := httptest.NewRequest(http.MethodPost, "/internal/join", nil)
	req1.RemoteAddr = "1.2.3.4:56789"
	h.ServeHTTP(httptest.NewRecorder(), req1)

	req2 := httptest.NewRequest(http.MethodPost, "/internal/join", nil)
	req2.RemoteAddr = "1.2.3.4:56790"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req2)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusTooManyRequests)
	}
	retryAfter := rec.Header().Get("Retry-After")
	if retryAfter == "" {
		t.Fatal("missing Retry-After header")
	}
	secs, err := strconv.Atoi(retryAfter)
	if err != nil {
		t.Fatalf("Retry-After %q not an integer: %v", retryAfter, err)
	}
	if secs < 1 {
		t.Fatalf("Retry-After = %d, want >= 1", secs)
	}
}

func TestSourceIPFromRemoteAddr(t *testing.T) {
	cases := []struct {
		name       string
		remoteAddr string
		want       string
	}{
		{"ipv4 with port", "1.2.3.4:56789", "1.2.3.4"},
		{"ipv6 with port", "[::1]:56789", "::1"},
		{"empty", "", ""},
		{"malformed falls back to full", "not-an-addr", "not-an-addr"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.remoteAddr
			if got := cluster.SourceIP(r); got != tc.want {
				t.Errorf("SourceIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSourceIPIgnoresXForwardedFor(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "127.0.0.1:56789"
	r.Header.Set("X-Forwarded-For", "99.99.99.99")
	if got := cluster.SourceIP(r); got != "127.0.0.1" {
		t.Fatalf("SourceIP() = %q, want 127.0.0.1 (X-Forwarded-For must be ignored)", got)
	}
}

func TestRequireClusterPeerCNRejectsMissingTLS(t *testing.T) {
	known := cluster.NodeIDListerFunc(func(id string) bool { return id == "edge-syd" })
	h := cluster.RequireClusterPeerCN(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("downstream handler called with missing TLS")
	}), known)

	req := httptest.NewRequest(http.MethodGet, "/certs/example.com", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestRequireClusterPeerCNRejectsNoPeerCerts(t *testing.T) {
	known := cluster.NodeIDListerFunc(func(id string) bool { return true })
	var downstreamCalled bool
	h := cluster.RequireClusterPeerCN(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamCalled = true
	}), known)

	req := httptest.NewRequest(http.MethodGet, "/certs/example.com", nil)
	req.TLS = fakeTLSState("")
	req.TLS.PeerCertificates = nil
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if downstreamCalled {
		t.Fatal("downstream handler must not be called when peer certs missing")
	}
}

func TestRequireClusterPeerCNRejectsUnknownCN(t *testing.T) {
	known := cluster.NodeIDListerFunc(func(id string) bool { return id == "edge-syd" })
	h := cluster.RequireClusterPeerCN(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("downstream handler called with unknown CN")
	}), known)

	req := httptest.NewRequest(http.MethodGet, "/certs/example.com", nil)
	req.TLS = fakeTLSState("attacker.flaron.internal")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestRequireClusterPeerCNAllowsKnownCN(t *testing.T) {
	known := cluster.NodeIDListerFunc(func(id string) bool { return id == "edge-syd" })
	var downstreamCalled bool
	h := cluster.RequireClusterPeerCN(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamCalled = true
		w.WriteHeader(http.StatusOK)
	}), known)

	req := httptest.NewRequest(http.MethodGet, "/certs/example.com", nil)
	req.TLS = fakeTLSState("edge-syd.flaron.internal")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !downstreamCalled {
		t.Fatal("downstream handler was not called for known CN")
	}
}

func TestRequireClusterPeerCNStripsFlaronSuffixBeforeLookup(t *testing.T) {
	var got string
	known := cluster.NodeIDListerFunc(func(id string) bool {
		got = id
		return true
	})
	h := cluster.RequireClusterPeerCN(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), known)

	req := httptest.NewRequest(http.MethodGet, "/certs/example.com", nil)
	req.TLS = fakeTLSState("edge-lax.flaron.internal")
	h.ServeHTTP(httptest.NewRecorder(), req)

	if got != "edge-lax" {
		t.Fatalf("NodeIDLister received %q, want %q (suffix must be stripped)", got, "edge-lax")
	}
}

func TestRequireClusterPeerCNNilListerRejects(t *testing.T) {
	h := cluster.RequireClusterPeerCN(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("downstream handler called with nil lister")
	}), nil)

	req := httptest.NewRequest(http.MethodGet, "/certs/example.com", nil)
	req.TLS = fakeTLSState("edge-syd.flaron.internal")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

type recordingAuditor struct {
	mu      sync.Mutex
	entries []cluster.JoinAuditEntry
}

func (r *recordingAuditor) RecordJoin(e cluster.JoinAuditEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, e)
}

func (r *recordingAuditor) snapshot() []cluster.JoinAuditEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]cluster.JoinAuditEntry, len(r.entries))
	copy(out, r.entries)
	return out
}

func TestJoinAuditMiddlewareRecordsAdmitted(t *testing.T) {
	auditor := &recordingAuditor{}
	h := cluster.JoinAuditMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), auditor)

	body, _ := json.Marshal(cluster.JoinRequest{NodeID: "edge-syd", Address: "10.0.0.1:4648"})
	req := httptest.NewRequest(http.MethodPost, "/internal/join", bytes.NewReader(body))
	req.RemoteAddr = "1.2.3.4:56789"
	req.TLS = fakeTLSState("edge-syd.flaron.internal")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	entries := auditor.snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	e := entries[0]
	if e.Outcome != "admitted" {
		t.Errorf("Outcome = %q, want %q", e.Outcome, "admitted")
	}
	if e.NodeID != "edge-syd" {
		t.Errorf("NodeID = %q, want %q", e.NodeID, "edge-syd")
	}
	if e.PeerCN != "edge-syd" {
		t.Errorf("PeerCN = %q, want %q", e.PeerCN, "edge-syd")
	}
	if e.SourceIP != "1.2.3.4" {
		t.Errorf("SourceIP = %q, want %q", e.SourceIP, "1.2.3.4")
	}
	if e.Timestamp.IsZero() {
		t.Error("Timestamp is zero")
	}
}

func TestJoinAuditMiddlewareRecordsForbidden(t *testing.T) {
	auditor := &recordingAuditor{}
	h := cluster.JoinAuditMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}), auditor)

	body, _ := json.Marshal(cluster.JoinRequest{NodeID: "edge-syd"})
	req := httptest.NewRequest(http.MethodPost, "/internal/join", bytes.NewReader(body))
	req.RemoteAddr = "1.2.3.4:56789"
	h.ServeHTTP(httptest.NewRecorder(), req)

	entries := auditor.snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Outcome != "rejected:forbidden" {
		t.Errorf("Outcome = %q, want %q", entries[0].Outcome, "rejected:forbidden")
	}
}

func TestJoinAuditMiddlewareRecordsRateLimited(t *testing.T) {
	auditor := &recordingAuditor{}
	h := cluster.JoinAuditMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}), auditor)

	body, _ := json.Marshal(cluster.JoinRequest{NodeID: "edge-syd"})
	req := httptest.NewRequest(http.MethodPost, "/internal/join", bytes.NewReader(body))
	req.RemoteAddr = "1.2.3.4:56789"
	h.ServeHTTP(httptest.NewRecorder(), req)

	entries := auditor.snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Outcome != "rejected:rate_limited" {
		t.Errorf("Outcome = %q, want %q", entries[0].Outcome, "rejected:rate_limited")
	}
}

func TestJoinAuditMiddlewareRecordsBadRequest(t *testing.T) {
	auditor := &recordingAuditor{}
	h := cluster.JoinAuditMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad", http.StatusBadRequest)
	}), auditor)

	req := httptest.NewRequest(http.MethodPost, "/internal/join", strings.NewReader("{not json"))
	req.RemoteAddr = "1.2.3.4:56789"
	h.ServeHTTP(httptest.NewRecorder(), req)

	entries := auditor.snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Outcome != "rejected:bad_request" {
		t.Errorf("Outcome = %q, want %q", entries[0].Outcome, "rejected:bad_request")
	}
}

func TestJoinAuditMiddlewareExposesBodyToDownstream(t *testing.T) {
	auditor := &recordingAuditor{}
	var downstreamBody []byte
	h := cluster.JoinAuditMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("downstream ReadAll: %v", err)
		}
		downstreamBody = b
		w.WriteHeader(http.StatusOK)
	}), auditor)

	body, _ := json.Marshal(cluster.JoinRequest{NodeID: "edge-syd", Address: "10.0.0.1:4648"})
	req := httptest.NewRequest(http.MethodPost, "/internal/join", bytes.NewReader(body))
	req.RemoteAddr = "1.2.3.4:56789"
	h.ServeHTTP(httptest.NewRecorder(), req)

	if !bytes.Equal(downstreamBody, body) {
		t.Fatalf("downstream body = %q, want %q", downstreamBody, body)
	}
}

func TestJoinAuditMiddlewareBoundsBodyRead(t *testing.T) {
	auditor := &recordingAuditor{}
	h := cluster.JoinAuditMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}), auditor)

	oversized := bytes.Repeat([]byte("A"), 64*1024)
	req := httptest.NewRequest(http.MethodPost, "/internal/join", bytes.NewReader(oversized))
	req.RemoteAddr = "1.2.3.4:56789"
	h.ServeHTTP(httptest.NewRecorder(), req)

	entries := auditor.snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].NodeID != "" {
		t.Errorf("NodeID = %q, want empty (oversized non-JSON body)", entries[0].NodeID)
	}
}

func TestJoinAuditMiddlewareNilAuditorIsNoop(t *testing.T) {
	h := cluster.JoinAuditMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), nil)

	body, _ := json.Marshal(cluster.JoinRequest{NodeID: "edge-syd"})
	req := httptest.NewRequest(http.MethodPost, "/internal/join", bytes.NewReader(body))
	req.RemoteAddr = "1.2.3.4:56789"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestJoinAuditMiddlewareUnknownStatus(t *testing.T) {
	auditor := &recordingAuditor{}
	h := cluster.JoinAuditMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}), auditor)

	req := httptest.NewRequest(http.MethodPost, "/internal/join", bytes.NewReader(nil))
	req.RemoteAddr = "1.2.3.4:56789"
	h.ServeHTTP(httptest.NewRecorder(), req)

	entries := auditor.snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Outcome != "rejected:status_418" {
		t.Errorf("Outcome = %q, want %q", entries[0].Outcome, "rejected:status_418")
	}
}

func TestNoopJoinAuditor(t *testing.T) {
	var a cluster.NoopJoinAuditor
	a.RecordJoin(cluster.JoinAuditEntry{NodeID: "edge-syd"})
}
