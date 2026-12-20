package analytics_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
)

func TestMiddleware_RecordsEvent(t *testing.T) {
	engine := analytics.New(analytics.Config{})

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Cache-Status", "HIT")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	})

	handler := analytics.Middleware(engine, inner)

	req := httptest.NewRequest("GET", "https://example.com/page", nil)
	req.Host = "example.com"
	req.Header.Set("X-Geo-Country", "AU")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	engine.Flush()
	now := time.Now()
	buckets := engine.Query(now.Add(-time.Minute), now.Add(time.Minute), analytics.Tier1Min)

	var total int64
	var cacheHits int64
	for _, b := range buckets {
		total += b.Requests[analytics.Status2xx]
		cacheHits += b.CacheHits
	}
	if total != 1 {
		t.Fatalf("expected 1 recorded 2xx request, got %d", total)
	}
	if cacheHits != 1 {
		t.Errorf("expected 1 cache hit, got %d", cacheHits)
	}
}

func TestMiddleware_Records5xx(t *testing.T) {
	engine := analytics.New(analytics.Config{})

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("bad gateway"))
	})

	handler := analytics.Middleware(engine, inner)
	req := httptest.NewRequest("GET", "https://api.test/health", nil)
	req.Host = "api.test"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	engine.Flush()
	now := time.Now()
	buckets := engine.Query(now.Add(-time.Minute), now.Add(time.Minute), analytics.Tier1Min)

	var count5xx int64
	for _, b := range buckets {
		count5xx += b.Requests[analytics.Status5xx]
	}
	if count5xx != 1 {
		t.Fatalf("expected 1 recorded 5xx request, got %d", count5xx)
	}
}

func TestMiddleware_CacheMiss(t *testing.T) {
	engine := analytics.New(analytics.Config{})

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Cache-Status", "MISS")
		w.WriteHeader(http.StatusOK)
	})

	handler := analytics.Middleware(engine, inner)
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	engine.Flush()
	now := time.Now()
	buckets := engine.Query(now.Add(-time.Minute), now.Add(time.Minute), analytics.Tier1Min)

	var misses int64
	for _, b := range buckets {
		misses += b.CacheMisses
	}
	if misses != 1 {
		t.Fatalf("expected 1 cache miss, got %d", misses)
	}
}
