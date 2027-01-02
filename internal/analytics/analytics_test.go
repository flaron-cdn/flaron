package analytics_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/flaron-cdn/flaron/internal/analytics"
)

func newTestEngine(t *testing.T) *analytics.Engine {
	t.Helper()
	return analytics.New(analytics.Config{})
}

func TestRecord_QueryReturnsCounts(t *testing.T) {
	e := newTestEngine(t)

	events := []analytics.RequestEvent{
		{Domain: "a.com", StatusCode: 200, BytesIn: 100, BytesOut: 500, CacheStatus: analytics.CacheHit, Country: "AU"},
		{Domain: "a.com", StatusCode: 200, BytesIn: 200, BytesOut: 600, CacheStatus: analytics.CacheMiss, Country: "US"},
		{Domain: "b.com", StatusCode: 404, BytesIn: 50, BytesOut: 100, CacheStatus: analytics.CacheBypass, Country: "AU"},
		{Domain: "a.com", StatusCode: 503, BytesIn: 10, BytesOut: 0, CacheStatus: analytics.CacheBypass, WAFBlocked: true},
		{Domain: "c.com", StatusCode: 301, BytesIn: 30, BytesOut: 200, CacheStatus: analytics.CacheHit, Country: "GB"},
	}

	for _, ev := range events {
		e.Record(ev)
	}

	e.Flush()

	now := time.Now().UTC()
	buckets := e.Query(now.Add(-time.Hour), now.Add(time.Hour), analytics.Tier1Min)
	if len(buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d", len(buckets))
	}

	b := buckets[0]

	if b.Requests[analytics.Status2xx] != 2 {
		t.Errorf("2xx: want 2, got %d", b.Requests[analytics.Status2xx])
	}
	if b.Requests[analytics.Status3xx] != 1 {
		t.Errorf("3xx: want 1, got %d", b.Requests[analytics.Status3xx])
	}
	if b.Requests[analytics.Status4xx] != 1 {
		t.Errorf("4xx: want 1, got %d", b.Requests[analytics.Status4xx])
	}
	if b.Requests[analytics.Status5xx] != 1 {
		t.Errorf("5xx: want 1, got %d", b.Requests[analytics.Status5xx])
	}

	if b.BytesIn != 390 {
		t.Errorf("bytes_in: want 390, got %d", b.BytesIn)
	}
	if b.BytesOut != 1400 {
		t.Errorf("bytes_out: want 1400, got %d", b.BytesOut)
	}
	if b.CacheHits != 2 {
		t.Errorf("cache hits: want 2, got %d", b.CacheHits)
	}
	if b.CacheMisses != 1 {
		t.Errorf("cache misses: want 1, got %d", b.CacheMisses)
	}
	if b.CacheBypasses != 2 {
		t.Errorf("cache bypasses: want 2, got %d", b.CacheBypasses)
	}
	if b.WAFBlocks != 1 {
		t.Errorf("waf blocks: want 1, got %d", b.WAFBlocks)
	}

	if b.Domains["a.com"] != 3 {
		t.Errorf("domain a.com: want 3, got %d", b.Domains["a.com"])
	}
	if b.Domains["b.com"] != 1 {
		t.Errorf("domain b.com: want 1, got %d", b.Domains["b.com"])
	}
	if b.Domains["c.com"] != 1 {
		t.Errorf("domain c.com: want 1, got %d", b.Domains["c.com"])
	}

	if b.Countries["AU"] != 2 {
		t.Errorf("country AU: want 2, got %d", b.Countries["AU"])
	}
	if b.Countries["US"] != 1 {
		t.Errorf("country US: want 1, got %d", b.Countries["US"])
	}
	if b.Countries["GB"] != 1 {
		t.Errorf("country GB: want 1, got %d", b.Countries["GB"])
	}
}

func TestRollUp_1MinTo5Min(t *testing.T) {
	e := newTestEngine(t)

	base := time.Date(2026, 4, 3, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		e.SetNow(base.Add(time.Duration(i) * time.Minute))
		e.Record(analytics.RequestEvent{
			Domain:     "test.com",
			StatusCode: 200,
			BytesIn:    100,
			BytesOut:   200,
		})
		e.Flush()
	}

	buckets := e.Query(base.Add(-time.Hour), base.Add(time.Hour), analytics.Tier2Five)
	if len(buckets) == 0 {
		t.Fatal("expected tier 2 buckets after roll-up, got 0")
	}

	var total int64
	for _, b := range buckets {
		total += b.Requests[analytics.Status2xx]
	}
	if total != 5 {
		t.Errorf("tier 2 total 2xx requests: want 5, got %d", total)
	}

	var totalBytes int64
	for _, b := range buckets {
		totalBytes += b.BytesIn
	}
	if totalBytes != 500 {
		t.Errorf("tier 2 total bytes_in: want 500, got %d", totalBytes)
	}
}

func TestRollUp_Cascade_HourToDay(t *testing.T) {
	e := newTestEngine(t)

	base := time.Date(2026, 4, 3, 0, 0, 0, 0, time.UTC)
	for h := 0; h < 3; h++ {
		for m := 0; m < 60; m += 5 {
			e.SetNow(base.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute))
			e.Record(analytics.RequestEvent{
				Domain:     "cascade.com",
				StatusCode: 200,
				BytesOut:   10,
			})
			e.Flush()
		}
	}

	hourBuckets := e.Query(base.Add(-time.Hour), base.Add(24*time.Hour), analytics.Tier3Hour)
	if len(hourBuckets) == 0 {
		t.Fatal("expected tier 3 (hour) buckets, got 0")
	}

	dayBuckets := e.Query(base.Add(-24*time.Hour), base.Add(48*time.Hour), analytics.Tier4Day)
	if len(dayBuckets) == 0 {
		t.Fatal("expected tier 4 (day) buckets, got 0")
	}
}

func TestRingBuffer_OverwritesOldest(t *testing.T) {
	e := newTestEngine(t)

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	for i := 0; i < 1450; i++ {
		e.SetNow(base.Add(time.Duration(i) * time.Minute))
		e.Record(analytics.RequestEvent{
			Domain:     "ring.com",
			StatusCode: 200,
			BytesIn:    int64(i),
		})
		e.Flush()
	}

	buckets := e.Query(time.Time{}, base.Add(48*time.Hour), analytics.Tier1Min)

	if len(buckets) != 1440 {
		t.Fatalf("ring buffer: want 1440 buckets, got %d", len(buckets))
	}

	sort.Slice(buckets, func(i, j int) bool {
		return buckets[i].Timestamp.Before(buckets[j].Timestamp)
	})
	if buckets[0].BytesIn != 10 {
		t.Errorf("oldest bucket BytesIn: want 10 (minute 10), got %d", buckets[0].BytesIn)
	}
}

func TestQuery_TimeRangeFiltering(t *testing.T) {
	e := newTestEngine(t)

	base := time.Date(2026, 4, 3, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 10; i++ {
		e.SetNow(base.Add(time.Duration(i) * time.Minute))
		e.Record(analytics.RequestEvent{Domain: "range.com", StatusCode: 200})
		e.Flush()
	}

	tests := []struct {
		name     string
		from, to time.Time
		want     int
	}{
		{"all", base.Add(-time.Hour), base.Add(time.Hour), 10},
		{"first 5", base, base.Add(5 * time.Minute), 5},
		{"last 3", base.Add(7 * time.Minute), base.Add(11 * time.Minute), 3},
		{"none", base.Add(time.Hour), base.Add(2 * time.Hour), 0},
		{"exact boundaries", base, base.Add(time.Minute), 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buckets := e.Query(tc.from, tc.to, analytics.Tier1Min)
			if len(buckets) != tc.want {
				t.Errorf("want %d buckets, got %d", tc.want, len(buckets))
			}
		})
	}
}

func TestPersistence_FlushAndRestore(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metrics.db")

	db, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}

	e := newTestEngine(t)

	for i := 0; i < 5; i++ {
		e.Record(analytics.RequestEvent{
			Domain:     "persist.com",
			StatusCode: 200,
			BytesIn:    100,
			BytesOut:   200,
			Country:    "AU",
		})
	}
	e.Flush()

	if err := e.FlushToDB(db); err != nil {
		t.Fatalf("flush to db: %v", err)
	}

	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	db2, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen bolt: %v", err)
	}
	defer func() { _ = db2.Close() }()

	e2 := newTestEngine(t)

	if err := e2.LoadFromDB(db2); err != nil {
		t.Fatalf("load from db: %v", err)
	}

	now := time.Now().UTC()
	buckets := e2.Query(now.Add(-time.Hour), now.Add(time.Hour), analytics.Tier1Min)
	if len(buckets) != 1 {
		t.Fatalf("restored: want 1 bucket, got %d", len(buckets))
	}

	b := buckets[0]
	if b.Requests[analytics.Status2xx] != 5 {
		t.Errorf("restored 2xx: want 5, got %d", b.Requests[analytics.Status2xx])
	}
	if b.BytesIn != 500 {
		t.Errorf("restored bytes_in: want 500, got %d", b.BytesIn)
	}
	if b.Countries["AU"] != 5 {
		t.Errorf("restored country AU: want 5, got %d", b.Countries["AU"])
	}
}

func TestPersistence_EmptyDB(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "empty.db")

	db, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	defer func() { _ = db.Close() }()

	e := newTestEngine(t)
	if err := e.LoadFromDB(db); err != nil {
		t.Fatalf("load from empty db should not error: %v", err)
	}

	buckets := e.Query(time.Time{}, time.Now().Add(time.Hour), analytics.Tier1Min)
	if len(buckets) != 0 {
		t.Errorf("empty db: want 0 buckets, got %d", len(buckets))
	}
}

func TestMergeBuckets_CrossNode(t *testing.T) {
	ts1 := time.Date(2026, 4, 3, 12, 0, 0, 0, time.UTC)
	ts2 := time.Date(2026, 4, 3, 12, 1, 0, 0, time.UTC)

	node1 := []analytics.Bucket{
		{
			Timestamp:   ts1,
			Requests:    [4]int64{10, 0, 2, 0},
			BytesIn:     1000,
			BytesOut:    5000,
			CacheHits:   5,
			CacheMisses: 5,
			WAFBlocks:   1,
			Domains:     map[string]int64{"a.com": 8, "b.com": 4},
			Countries:   map[string]int64{"AU": 7, "US": 5},
		},
		{
			Timestamp: ts2,
			Requests:  [4]int64{5, 0, 0, 0},
			BytesIn:   500,
			Domains:   map[string]int64{"a.com": 5},
		},
	}

	node2 := []analytics.Bucket{
		{
			Timestamp:   ts1,
			Requests:    [4]int64{20, 1, 3, 1},
			BytesIn:     2000,
			BytesOut:    8000,
			CacheHits:   10,
			CacheMisses: 10,
			WAFBlocks:   3,
			Domains:     map[string]int64{"a.com": 15, "c.com": 10},
			Countries:   map[string]int64{"AU": 10, "GB": 15},
		},
	}

	merged := analytics.MergeBuckets(node1, node2)

	byTime := make(map[time.Time]analytics.Bucket, len(merged))
	for _, b := range merged {
		byTime[b.Timestamp] = b
	}

	if len(merged) != 2 {
		t.Fatalf("merged: want 2 buckets, got %d", len(merged))
	}

	b := byTime[ts1]
	if b.Requests[analytics.Status2xx] != 30 {
		t.Errorf("merged 2xx: want 30, got %d", b.Requests[analytics.Status2xx])
	}
	if b.Requests[analytics.Status4xx] != 5 {
		t.Errorf("merged 4xx: want 5, got %d", b.Requests[analytics.Status4xx])
	}
	if b.BytesIn != 3000 {
		t.Errorf("merged bytes_in: want 3000, got %d", b.BytesIn)
	}
	if b.BytesOut != 13000 {
		t.Errorf("merged bytes_out: want 13000, got %d", b.BytesOut)
	}
	if b.CacheHits != 15 {
		t.Errorf("merged cache hits: want 15, got %d", b.CacheHits)
	}
	if b.WAFBlocks != 4 {
		t.Errorf("merged waf blocks: want 4, got %d", b.WAFBlocks)
	}
	if b.Domains["a.com"] != 23 {
		t.Errorf("merged domain a.com: want 23, got %d", b.Domains["a.com"])
	}
	if b.Domains["b.com"] != 4 {
		t.Errorf("merged domain b.com: want 4, got %d", b.Domains["b.com"])
	}
	if b.Domains["c.com"] != 10 {
		t.Errorf("merged domain c.com: want 10, got %d", b.Domains["c.com"])
	}
	if b.Countries["AU"] != 17 {
		t.Errorf("merged country AU: want 17, got %d", b.Countries["AU"])
	}
	if b.Countries["GB"] != 15 {
		t.Errorf("merged country GB: want 15, got %d", b.Countries["GB"])
	}

	b2 := byTime[ts2]
	if b2.Requests[analytics.Status2xx] != 5 {
		t.Errorf("ts2 2xx: want 5, got %d", b2.Requests[analytics.Status2xx])
	}
}

func TestMergeBuckets_EmptyInputs(t *testing.T) {
	ts := time.Date(2026, 4, 3, 12, 0, 0, 0, time.UTC)
	single := []analytics.Bucket{{Timestamp: ts, Requests: [4]int64{1, 0, 0, 0}}}

	t.Run("both empty", func(t *testing.T) {
		result := analytics.MergeBuckets(nil, nil)
		if len(result) != 0 {
			t.Errorf("want 0, got %d", len(result))
		}
	})
	t.Run("first empty", func(t *testing.T) {
		result := analytics.MergeBuckets(nil, single)
		if len(result) != 1 {
			t.Errorf("want 1, got %d", len(result))
		}
	})
	t.Run("second empty", func(t *testing.T) {
		result := analytics.MergeBuckets(single, nil)
		if len(result) != 1 {
			t.Errorf("want 1, got %d", len(result))
		}
	})
}

func TestStatusGroupFromCode(t *testing.T) {
	tests := []struct {
		code int
		want analytics.StatusGroup
	}{
		{200, analytics.Status2xx},
		{201, analytics.Status2xx},
		{299, analytics.Status2xx},
		{301, analytics.Status3xx},
		{404, analytics.Status4xx},
		{500, analytics.Status5xx},
		{503, analytics.Status5xx},
		{100, analytics.Status5xx},
	}
	for _, tc := range tests {
		got := analytics.StatusGroupFromCode(tc.code)
		if got != tc.want {
			t.Errorf("StatusGroupFromCode(%d) = %d, want %d", tc.code, got, tc.want)
		}
	}
}

func TestQueryHandler_ServeHTTP(t *testing.T) {
	e := newTestEngine(t)

	for i := 0; i < 3; i++ {
		e.Record(analytics.RequestEvent{Domain: "api.com", StatusCode: 200, BytesOut: 100})
	}
	e.Flush()

	handler := analytics.NewQueryHandler(e)

	now := time.Now().UTC()
	from := now.Add(-time.Hour).Format(time.RFC3339)
	to := now.Add(time.Hour).Format(time.RFC3339)

	t.Run("valid query", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/analytics?from="+from+"&to="+to+"&tier=0", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status: want 200, got %d", rec.Code)
		}

		var buckets []analytics.Bucket
		if err := json.NewDecoder(rec.Body).Decode(&buckets); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(buckets) != 1 {
			t.Fatalf("want 1 bucket, got %d", len(buckets))
		}
		if buckets[0].Requests[analytics.Status2xx] != 3 {
			t.Errorf("2xx: want 3, got %d", buckets[0].Requests[analytics.Status2xx])
		}
	})

	t.Run("missing params", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/analytics", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("want 400, got %d", rec.Code)
		}
	})

	t.Run("invalid tier", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/analytics?from="+from+"&to="+to+"&tier=9", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("want 400, got %d", rec.Code)
		}
	})

	t.Run("no results returns empty array", func(t *testing.T) {
		past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		req := httptest.NewRequest(http.MethodGet,
			"/analytics?from="+past.Format(time.RFC3339)+"&to="+past.Add(time.Hour).Format(time.RFC3339),
			nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status: want 200, got %d", rec.Code)
		}
		var buckets []analytics.Bucket
		if err := json.NewDecoder(rec.Body).Decode(&buckets); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(buckets) != 0 {
			t.Errorf("want 0, got %d", len(buckets))
		}
	})
}

func TestFlush_ResetsAccumulator(t *testing.T) {
	e := newTestEngine(t)

	e.Record(analytics.RequestEvent{Domain: "first.com", StatusCode: 200, BytesIn: 100})
	e.Flush()

	e.Record(analytics.RequestEvent{Domain: "second.com", StatusCode: 404, BytesIn: 50})
	e.Flush()

	now := time.Now().UTC()
	buckets := e.Query(now.Add(-time.Hour), now.Add(time.Hour), analytics.Tier1Min)

	var total2xx, total4xx int64
	for _, b := range buckets {
		total2xx += b.Requests[analytics.Status2xx]
		total4xx += b.Requests[analytics.Status4xx]
	}

	if total2xx != 1 {
		t.Errorf("total 2xx: want 1, got %d", total2xx)
	}
	if total4xx != 1 {
		t.Errorf("total 4xx: want 1, got %d", total4xx)
	}
}

func TestPersistence_MultiTier(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "multi.db")

	db, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}

	e := newTestEngine(t)

	base := time.Date(2026, 4, 3, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 10; i++ {
		e.SetNow(base.Add(time.Duration(i) * time.Minute))
		e.Record(analytics.RequestEvent{Domain: "multi.com", StatusCode: 200, BytesIn: 100})
		e.Flush()
	}

	tier1Before := e.Query(base.Add(-time.Hour), base.Add(time.Hour), analytics.Tier1Min)
	tier2Before := e.Query(base.Add(-time.Hour), base.Add(time.Hour), analytics.Tier2Five)

	if err := e.FlushToDB(db); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	db2, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = db2.Close() }()

	e2 := newTestEngine(t)
	if err := e2.LoadFromDB(db2); err != nil {
		t.Fatalf("load: %v", err)
	}

	tier1After := e2.Query(base.Add(-time.Hour), base.Add(time.Hour), analytics.Tier1Min)
	tier2After := e2.Query(base.Add(-time.Hour), base.Add(time.Hour), analytics.Tier2Five)

	if len(tier1After) != len(tier1Before) {
		t.Errorf("tier1: want %d buckets, got %d", len(tier1Before), len(tier1After))
	}
	if len(tier2After) != len(tier2Before) {
		t.Errorf("tier2: want %d buckets, got %d", len(tier2Before), len(tier2After))
	}
}

func TestPersistence_DBPathDoesNotExist(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sub", "metrics.db")

	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	db, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = db.Close() }()

	e := newTestEngine(t)
	e.Record(analytics.RequestEvent{StatusCode: 200})
	e.Flush()

	if err := e.FlushToDB(db); err != nil {
		t.Fatalf("flush: %v", err)
	}
}

func TestConcurrentRecords(t *testing.T) {
	e := newTestEngine(t)

	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		go func(n int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 100; j++ {
				e.Record(analytics.RequestEvent{
					Domain:     "concurrent.com",
					StatusCode: 200,
					BytesIn:    1,
				})
			}
		}(i)
	}
	for i := 0; i < 10; i++ {
		<-done
	}

	e.Flush()

	now := time.Now().UTC()
	buckets := e.Query(now.Add(-time.Hour), now.Add(time.Hour), analytics.Tier1Min)
	if len(buckets) != 1 {
		t.Fatalf("want 1 bucket, got %d", len(buckets))
	}
	if buckets[0].Requests[analytics.Status2xx] != 1000 {
		t.Errorf("concurrent 2xx: want 1000, got %d", buckets[0].Requests[analytics.Status2xx])
	}
}

func TestLoadFromDB_MergesLiveBucketsAndAsync(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "analytics.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	defer func() { _ = db.Close() }()

	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	seed := newTestEngine(t)
	seed.SetNow(base)
	seed.Record(analytics.RequestEvent{Domain: "example.com", StatusCode: 200, BytesOut: 100})
	seed.Flush()
	if err := seed.FlushToDB(db); err != nil {
		t.Fatalf("seed FlushToDB: %v", err)
	}

	// Record live traffic in BOTH the same minute bucket and a newer minute bucket
	// before merging persisted history via LoadFromDB / StartLoadFromDB.
	dst := newTestEngine(t)
	dst.SetNow(base)
	dst.Record(analytics.RequestEvent{Domain: "example.com", StatusCode: 200, BytesOut: 50})
	dst.Flush()
	dst.SetNow(base.Add(time.Minute))
	dst.Record(analytics.RequestEvent{Domain: "example.com", StatusCode: 200, BytesOut: 25})
	dst.Flush()

	var loadErr error
	dst.StartLoadFromDB(db, func(err error) { loadErr = err })
	dst.WaitLoad()
	if loadErr != nil {
		t.Fatalf("StartLoadFromDB: %v", loadErr)
	}

	buckets := dst.Query(base.Add(-time.Minute), base.Add(2*time.Minute), analytics.Tier1Min)
	if len(buckets) != 2 {
		t.Fatalf("want 2 merged buckets, got %d", len(buckets))
	}
	if buckets[0].Requests[analytics.Status2xx] != 2 || buckets[0].BytesOut != 150 {
		t.Fatalf("same-timestamp bucket not merged: req=%d bytes=%d", buckets[0].Requests[analytics.Status2xx], buckets[0].BytesOut)
	}
	if buckets[1].Requests[analytics.Status2xx] != 1 || buckets[1].BytesOut != 25 {
		t.Fatalf("newer live bucket lost: req=%d bytes=%d", buckets[1].Requests[analytics.Status2xx], buckets[1].BytesOut)
	}
}
