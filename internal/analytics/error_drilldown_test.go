package analytics_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
	bolt "go.etcd.io/bbolt"
)

func TestErrorDrillDown_StatusCodesDomainErrorsAndErrorSources(t *testing.T) {
	eng := analytics.New(analytics.Config{NodeID: "edge-01"})
	now := time.Date(2026, 4, 16, 10, 0, 0, 0, time.UTC)
	eng.SetNow(now)

	// Healthy traffic on good.example.com
	for i := 0; i < 10; i++ {
		eng.Record(analytics.RequestEvent{
			Timestamp:  now,
			Domain:     "good.example.com",
			Path:       "/ok",
			StatusCode: 200,
		})
	}
	// Mixed traffic on api.example.com: 5x 200, 3x 502 on /v1/feed, 2x 404 on /missing
	for i := 0; i < 5; i++ {
		eng.Record(analytics.RequestEvent{
			Timestamp:  now,
			Domain:     "api.example.com",
			Path:       "/v1/feed",
			StatusCode: 200,
		})
	}
	for i := 0; i < 3; i++ {
		eng.Record(analytics.RequestEvent{
			Timestamp:  now,
			Domain:     "api.example.com",
			Path:       "/v1/feed?page=1", // query stripped cleanly
			StatusCode: 502,
		})
	}
	for i := 0; i < 2; i++ {
		eng.Record(analytics.RequestEvent{
			Timestamp:  now,
			Domain:     "api.example.com",
			Path:       "/missing",
			StatusCode: 404,
		})
	}

	eng.Flush()

	from, to := now.Add(-time.Minute), now.Add(time.Minute)
	buckets := eng.Query(from, to, analytics.Tier1Min)
	if len(buckets) != 1 {
		t.Fatalf("want 1 bucket, got %d", len(buckets))
	}
	b := buckets[0]

	if b.StatusCodes["200"] != 15 || b.StatusCodes["502"] != 3 || b.StatusCodes["404"] != 2 {
		t.Fatalf("unexpected StatusCodes: %+v", b.StatusCodes)
	}
	if _, hasGood := b.DomainErrors["good.example.com"]; hasGood {
		t.Fatalf("healthy domain should not appear in DomainErrors: %+v", b.DomainErrors)
	}
	apiErr, ok := b.DomainErrors["api.example.com"]
	if !ok {
		t.Fatalf("missing api.example.com in DomainErrors: %+v", b.DomainErrors)
	}
	if apiErr.Requests != 10 || apiErr.Err5xx != 3 || apiErr.Err4xx != 2 || apiErr.StatusCodes["502"] != 3 || apiErr.StatusCodes["404"] != 2 {
		t.Fatalf("unexpected api DomainErrorStat: %+v", apiErr)
	}
	if len(b.ErrorSources) != 2 {
		t.Fatalf("want 2 ErrorSources, got %+v", b.ErrorSources)
	}
	if b.ErrorSources[0].Domain != "api.example.com" || b.ErrorSources[0].Path != "/v1/feed" || b.ErrorSources[0].StatusCode != 502 || b.ErrorSources[0].Count != 3 {
		t.Fatalf("unexpected top ErrorSource: %+v", b.ErrorSources[0])
	}
	if len(b.ErrorSources[0].Nodes) != 1 || b.ErrorSources[0].Nodes[0] != "edge-01" {
		t.Fatalf("unexpected Nodes on ErrorSource: %+v", b.ErrorSources[0].Nodes)
	}

	// Domain-filtered query on healthy domain MUST NOT leak api.example.com's 502s!
	goodBuckets := eng.QueryFiltered(from, to, analytics.Tier1Min, "good.example.com")
	if len(goodBuckets) != 1 {
		t.Fatalf("want 1 bucket for good.example.com, got %d", len(goodBuckets))
	}
	if len(goodBuckets[0].DomainErrors) != 0 || len(goodBuckets[0].ErrorSources) != 0 || len(goodBuckets[0].StatusCodes) != 0 {
		t.Fatalf("healthy domain filter leaked error data: %+v", goodBuckets[0])
	}

	// Domain-filtered query on api.example.com scopes strictly to api.example.com.
	apiBuckets := eng.QueryFiltered(from, to, analytics.Tier1Min, "api.example.com")
	if len(apiBuckets) != 1 {
		t.Fatalf("want 1 bucket for api.example.com, got %d", len(apiBuckets))
	}
	if apiBuckets[0].StatusCodes["502"] != 3 || apiBuckets[0].StatusCodes["404"] != 2 || apiBuckets[0].StatusCodes["200"] != 0 {
		t.Fatalf("unexpected scoped StatusCodes for api.example.com: %+v", apiBuckets[0].StatusCodes)
	}
	if len(apiBuckets[0].ErrorSources) != 2 {
		t.Fatalf("unexpected scoped ErrorSources: %+v", apiBuckets[0].ErrorSources)
	}
}

func TestErrorDrillDown_BoundedTop50Caps(t *testing.T) {
	eng := analytics.New(analytics.Config{NodeID: "edge-01"})
	now := time.Date(2026, 4, 16, 11, 0, 0, 0, time.UTC)
	eng.SetNow(now)

	for i := 0; i < 80; i++ {
		eng.Record(analytics.RequestEvent{
			Timestamp:  now,
			Domain:     fmt.Sprintf("site-%03d.example.com", i),
			Path:       fmt.Sprintf("/err/%03d", i),
			StatusCode: 503,
		})
	}
	eng.Flush()

	b := eng.Query(now.Add(-time.Minute), now.Add(time.Minute), analytics.Tier1Min)[0]
	if len(b.DomainErrors) > analytics.MaxTopErrorDomains {
		t.Fatalf("DomainErrors exceeded cap: %d > %d", len(b.DomainErrors), analytics.MaxTopErrorDomains)
	}
	if len(b.ErrorSources) > analytics.MaxTopErrorSources {
		t.Fatalf("ErrorSources exceeded cap: %d > %d", len(b.ErrorSources), analytics.MaxTopErrorSources)
	}
}

func TestErrorDrillDown_ClusterFanoutMergesNodesAndCounts(t *testing.T) {
	now := time.Date(2026, 4, 16, 12, 0, 0, 0, time.UTC)

	localEng := analytics.New(analytics.Config{NodeID: "edge-01"})
	localEng.SetNow(now)
	for i := 0; i < 4; i++ {
		localEng.Record(analytics.RequestEvent{Timestamp: now, Domain: "api.example.com", Path: "/rpc", StatusCode: 502})
	}
	localEng.Flush()

	// Peer engine with empty NodeID tests tagBucketsErrorSourceNode fallback in fanout!
	peerEng := analytics.New(analytics.Config{})
	peerEng.SetNow(now)
	for i := 0; i < 6; i++ {
		peerEng.Record(analytics.RequestEvent{Timestamp: now, Domain: "api.example.com", Path: "/rpc", StatusCode: 502})
	}
	for i := 0; i < 10; i++ {
		peerEng.Record(analytics.RequestEvent{Timestamp: now, Domain: "api.example.com", Path: "/health", StatusCode: 200})
	}
	peerEng.Flush()

	peerMux := http.NewServeMux()
	peerMux.Handle(analytics.InternalAnalyticsPath, analytics.NewInternalAnalyticsHandler(peerEng))
	peerSrv := httptest.NewServer(peerMux)
	defer peerSrv.Close()

	fanout := analytics.NewClusterAnalyticsFanout(analytics.FanoutConfig{
		LocalNodeID: "edge-01",
		Engine:      localEng,
		Scheme:      "http",
		Timeout:     2 * time.Second,
		Peers: func() []analytics.AnalyticsPeer {
			return []analytics.AnalyticsPeer{
				{NodeID: "edge-01", InternalAddr: "127.0.0.1:4648"},
				{NodeID: "edge-02", InternalAddr: strings.TrimPrefix(peerSrv.URL, "http://")},
			}
		},
	})

	from, to := now.Add(-time.Minute), now.Add(time.Minute)
	merged, errs := fanout.QueryAnalytics(context.Background(), "all", "", from, to, analytics.Tier1Min)
	if len(errs) != 0 || len(merged) != 1 {
		t.Fatalf("unexpected merged result: len=%d errs=%v", len(merged), errs)
	}
	b := merged[0]
	if b.StatusCodes["502"] != 10 || b.StatusCodes["200"] != 10 {
		t.Fatalf("unexpected merged StatusCodes: %+v", b.StatusCodes)
	}
	de := b.DomainErrors["api.example.com"]
	if de.Requests != 20 || de.Err5xx != 10 || de.StatusCodes["502"] != 10 {
		t.Fatalf("unexpected merged DomainErrors: %+v", de)
	}
	if len(b.ErrorSources) != 1 || b.ErrorSources[0].Count != 10 {
		t.Fatalf("unexpected merged ErrorSources: %+v", b.ErrorSources)
	}
	gotNodes := strings.Join(b.ErrorSources[0].Nodes, ",")
	if gotNodes != "edge-01,edge-02" {
		t.Fatalf("expected merged nodes edge-01,edge-02, got %q", gotNodes)
	}
}

func TestErrorDrillDown_BboltBackwardsCompatibility(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "analytics.db")
	db, err := bolt.Open(dbPath, 0o600, nil)
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	defer func() { _ = db.Close() }()

	ts := time.Date(2026, 4, 16, 13, 0, 0, 0, time.UTC)

	// Seed a legacy bucket JSON without any new fields (status_codes/domain_errors/error_sources).
	legacyJSON, _ := json.Marshal([]map[string]any{{
		"timestamp": ts.Format(time.RFC3339),
		"requests":  []int64{10, 0, 2, 1},
		"bytes_in":  100,
		"bytes_out": 500,
		"domains":   map[string]int64{"legacy.example.com": 13},
	}})
	if err := db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("analytics"))
		if err != nil {
			return err
		}
		return b.Put([]byte("tier_0"), legacyJSON)
	}); err != nil {
		t.Fatalf("seed legacy db: %v", err)
	}

	// Load legacy DB cleanly into new Engine.
	eng := analytics.New(analytics.Config{NodeID: "edge-01"})
	if err := eng.LoadFromDB(db); err != nil {
		t.Fatalf("LoadFromDB legacy failed: %v", err)
	}
	loaded := eng.Query(ts.Add(-time.Minute), ts.Add(time.Minute), analytics.Tier1Min)
	if len(loaded) != 1 || loaded[0].Domains["legacy.example.com"] != 13 {
		t.Fatalf("unexpected legacy load: %+v", loaded)
	}

	// Now flush a new bucket with error drill-down fields and reload.
	ts2 := ts.Add(time.Minute)
	eng.SetNow(ts2)
	eng.Record(analytics.RequestEvent{Timestamp: ts2, Domain: "app.example.com", Path: "/checkout", StatusCode: 504})
	eng.Flush()
	if err := eng.FlushToDB(db); err != nil {
		t.Fatalf("FlushToDB: %v", err)
	}

	eng2 := analytics.New(analytics.Config{NodeID: "edge-01"})
	if err := eng2.LoadFromDB(db); err != nil {
		t.Fatalf("LoadFromDB roundtrip: %v", err)
	}
	reloaded := eng2.Query(ts2.Add(-time.Second), ts2.Add(time.Minute), analytics.Tier1Min)
	if len(reloaded) != 1 || reloaded[0].StatusCodes["504"] != 1 || reloaded[0].DomainErrors["app.example.com"].Err5xx != 1 || len(reloaded[0].ErrorSources) != 1 {
		t.Fatalf("roundtrip missing error drill-down fields: %+v", reloaded)
	}
}
