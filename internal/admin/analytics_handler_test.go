package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/config"
)

type mockAnalyticsQuerier struct {
	buckets []analytics.Bucket
}

func (m *mockAnalyticsQuerier) Query(_, _ time.Time, _ analytics.Tier) []analytics.Bucket {
	return m.buckets
}

func TestAnalytics_AdminSeesAll(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	now := time.Now().UTC().Truncate(time.Minute)
	aq := &mockAnalyticsQuerier{
		buckets: []analytics.Bucket{
			{
				Timestamp: now,
				Requests:  [4]int64{100, 5, 10, 2},
				BytesIn:   1024,
				BytesOut:  2048,
				Domains:   map[string]int64{"example.com": 80, "other.net": 37},
				Countries: map[string]int64{"AU": 50, "US": 67},
			},
		},
	}
	h := admin.NewHandler(store, proposer, admin.WithAnalytics(aq))

	from := now.Add(-time.Hour).Format(time.RFC3339)
	to := now.Add(time.Hour).Format(time.RFC3339)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/analytics?from="+from+"&to="+to+"&tier=0", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var buckets []analytics.Bucket
	if err := json.Unmarshal(w.Body.Bytes(), &buckets); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d", len(buckets))
	}
	if len(buckets[0].Domains) != 2 {
		t.Errorf("admin should see all domains, got %d", len(buckets[0].Domains))
	}
}

func TestAnalytics_OperatorFilteredByDomain(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	now := time.Now().UTC().Truncate(time.Minute)
	aq := &mockAnalyticsQuerier{
		buckets: []analytics.Bucket{
			{
				Timestamp: now,
				Requests:  [4]int64{100, 5, 10, 2},
				BytesIn:   1024,
				BytesOut:  2048,
				Domains:   map[string]int64{"allowed.com": 80, "forbidden.com": 37},
			},
		},
	}
	h := admin.NewHandler(store, proposer, admin.WithAnalytics(aq))

	from := now.Add(-time.Hour).Format(time.RFC3339)
	to := now.Add(time.Hour).Format(time.RFC3339)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/analytics?from="+from+"&to="+to, "", operatorAuth("allowed.com"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var buckets []analytics.Bucket
	if err := json.Unmarshal(w.Body.Bytes(), &buckets); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d", len(buckets))
	}
	if _, ok := buckets[0].Domains["forbidden.com"]; ok {
		t.Error("operator should not see forbidden.com")
	}
	if _, ok := buckets[0].Domains["allowed.com"]; !ok {
		t.Error("operator should see allowed.com")
	}
}

func TestAnalytics_OperatorAggregatesNotDoubled(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	now := time.Now().UTC().Truncate(time.Minute)
	aq := &mockAnalyticsQuerier{
		buckets: []analytics.Bucket{
			{
				Timestamp:     now,
				Requests:      [4]int64{100, 5, 10, 2},
				BytesIn:       1024,
				BytesOut:      2048,
				CacheHits:     50,
				CacheMisses:   30,
				CacheBypasses: 10,
				WAFBlocks:     5,
				Domains:       map[string]int64{"a.com": 40, "b.com": 60, "hidden.com": 17},
			},
		},
	}
	h := admin.NewHandler(store, proposer, admin.WithAnalytics(aq))

	from := now.Add(-time.Hour).Format(time.RFC3339)
	to := now.Add(time.Hour).Format(time.RFC3339)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/analytics?from="+from+"&to="+to, "", operatorAuth("a.com", "b.com"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var buckets []analytics.Bucket
	if err := json.Unmarshal(w.Body.Bytes(), &buckets); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d", len(buckets))
	}
	b := buckets[0]
	if b.BytesIn != 0 {
		t.Errorf("BytesIn should be 0 for operator, got %d", b.BytesIn)
	}
	if b.BytesOut != 0 {
		t.Errorf("BytesOut should be 0 for operator, got %d", b.BytesOut)
	}
	if b.CacheHits != 0 {
		t.Errorf("CacheHits should be 0 for operator, got %d", b.CacheHits)
	}
	if b.CacheMisses != 0 {
		t.Errorf("CacheMisses should be 0 for operator, got %d", b.CacheMisses)
	}
	if b.CacheBypasses != 0 {
		t.Errorf("CacheBypasses should be 0 for operator, got %d", b.CacheBypasses)
	}
	if b.WAFBlocks != 0 {
		t.Errorf("WAFBlocks should be 0 for operator, got %d", b.WAFBlocks)
	}
	if b.Requests != [4]int64{} {
		t.Errorf("Requests should be zeroed for operator, got %v", b.Requests)
	}
}

func TestAnalytics_OperatorDoesNotSeeCountries(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	now := time.Now().UTC().Truncate(time.Minute)
	aq := &mockAnalyticsQuerier{
		buckets: []analytics.Bucket{
			{
				Timestamp: now,
				Requests:  [4]int64{100, 5, 10, 2},
				BytesIn:   1024,
				BytesOut:  2048,
				Domains:   map[string]int64{"allowed.com": 80, "other.com": 37},
				Countries: map[string]int64{"AU": 50, "US": 67},
			},
		},
	}
	h := admin.NewHandler(store, proposer, admin.WithAnalytics(aq))

	from := now.Add(-time.Hour).Format(time.RFC3339)
	to := now.Add(time.Hour).Format(time.RFC3339)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/analytics?from="+from+"&to="+to, "", operatorAuth("allowed.com"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var buckets []analytics.Bucket
	if err := json.Unmarshal(w.Body.Bytes(), &buckets); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d", len(buckets))
	}
	if buckets[0].Countries != nil && len(buckets[0].Countries) > 0 {
		t.Errorf("operator should not see country breakdown, got %v", buckets[0].Countries)
	}
}

func TestAnalytics_MissingParams_Returns400(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer, admin.WithAnalytics(&mockAnalyticsQuerier{}))

	t.Run("missing from", func(t *testing.T) {
		w := doRequest(t, h.Routes(), "GET", "/api/v1/analytics?to=2026-01-01T00:00:00Z", "", adminAuth())
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", w.Code)
		}
	})

	t.Run("missing to", func(t *testing.T) {
		w := doRequest(t, h.Routes(), "GET", "/api/v1/analytics?from=2026-01-01T00:00:00Z", "", adminAuth())
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", w.Code)
		}
	})

	t.Run("invalid tier", func(t *testing.T) {
		w := doRequest(t, h.Routes(), "GET", "/api/v1/analytics?from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z&tier=5", "", adminAuth())
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", w.Code)
		}
	})
}

func TestAnalytics_NotConfigured_Returns501(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/analytics?from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z", "", adminAuth())
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501, got %d", w.Code)
	}
}
