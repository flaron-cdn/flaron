package analytics

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAnalytics_TorExitAndOnionCounters(t *testing.T) {
	eng := New(Config{
		NodeID:    "edge-1",
		HLLSecret: []byte("test-secret-0123456789abcdef"),
	})
	ts := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	eng.SetNow(ts)

	mw := Middleware(eng, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// 2 Tor exit requests, 1 Tor onion request, 1 clearnet request.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://site.example.com/", nil)
		req.Header.Set("X-Flaron-Tor", "exit")
		mw.ServeHTTP(httptest.NewRecorder(), req)
	}
	reqOnion := httptest.NewRequest(http.MethodGet, "https://site.example.com/post", nil)
	reqOnion.Header.Set("X-Flaron-Tor", "onion")
	mw.ServeHTTP(httptest.NewRecorder(), reqOnion)

	mw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://site.example.com/clear", nil))

	eng.Flush()

	from := ts.Add(-5 * time.Minute)
	to := ts.Add(5 * time.Minute)
	buckets := eng.QueryFiltered(from, to, Tier1Min, "site.example.com")
	if len(buckets) == 0 {
		t.Fatalf("QueryFiltered returned 0 buckets")
	}

	report := BuildReport(buckets, nil, from, to, Tier1Min, "edge-1", "site.example.com", 1, nil)
	if report.Summary.TorExitRequests != 2 || report.Summary.TorOnionRequests != 1 {
		t.Fatalf("unexpected Tor analytics summary: exit=%d onion=%d (want 2, 1)",
			report.Summary.TorExitRequests, report.Summary.TorOnionRequests)
	}
}
