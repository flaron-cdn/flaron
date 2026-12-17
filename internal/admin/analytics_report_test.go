package admin_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

type recordingTierAnalyticsQuerier struct {
	lastTier analytics.Tier
	buckets  []analytics.Bucket
}

func (r *recordingTierAnalyticsQuerier) Query(_, _ time.Time, tier analytics.Tier) []analytics.Bucket {
	r.lastTier = tier
	return r.buckets
}

type mockAnalyticsReportFanout struct {
	report   analytics.Report
	peerErrs []analytics.PeerError
	lastNode string
	lastDom  string
	lastTier analytics.Tier
}

func (m *mockAnalyticsReportFanout) QueryAnalytics(_ context.Context, _, _ string, _, _ time.Time, _ analytics.Tier) ([]analytics.Bucket, []analytics.PeerError) {
	return m.report.Buckets, m.peerErrs
}

func (m *mockAnalyticsReportFanout) QuerySecurityEvents(_ context.Context, _ string, _ analytics.SecurityEventFilter) ([]analytics.SecurityEvent, []analytics.PeerError) {
	return nil, nil
}

func (m *mockAnalyticsReportFanout) QuerySecuritySummary(_ context.Context, _, _ string, _, _ time.Time, _ analytics.Tier) (analytics.SecuritySummary, []analytics.PeerError) {
	return analytics.SecuritySummary{}, nil
}

func (m *mockAnalyticsReportFanout) QueryReport(_ context.Context, node, domain string, _, _ time.Time, tier analytics.Tier) (analytics.Report, []analytics.PeerError) {
	m.lastNode = node
	m.lastDom = domain
	m.lastTier = tier
	return m.report, m.peerErrs
}

func TestAnalytics_AutoSelectTierBugFixed(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	aq := &recordingTierAnalyticsQuerier{}
	h := admin.NewHandler(store, proposer, admin.WithAnalytics(aq))
	routes := h.Routes()

	now := time.Now().UTC().Truncate(time.Minute)
	cases := []struct {
		name     string
		duration time.Duration
		wantTier analytics.Tier
	}{
		{"1h selects Tier1Min", time.Hour, analytics.Tier1Min},
		{"24h selects Tier2Five", 24 * time.Hour, analytics.Tier2Five},
		{"7d selects Tier3Hour", 7 * 24 * time.Hour, analytics.Tier3Hour},
		{"60d selects Tier4Day", 60 * 24 * time.Hour, analytics.Tier4Day},
	}

	for _, tc := range cases {
		from := now.Add(-tc.duration).Format(time.RFC3339)
		to := now.Format(time.RFC3339)
		w := doRequest(t, routes, "GET", "/api/v1/analytics?from="+from+"&to="+to, "", adminAuth())
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", tc.name, w.Code, w.Body.String())
		}
		if aq.lastTier != tc.wantTier {
			t.Errorf("%s: got tier %d, want %d", tc.name, aq.lastTier, tc.wantTier)
		}
	}
}

func TestAnalyticsReport_SingleNode_RealEngine_NoHLLLeak(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-1", Location: "Frankfurt", Country: "DE", Continent: "EU"})
	proposer := &mockRaftProposer{isLeader: true}

	eng := analytics.New(analytics.Config{
		NodeID:    "edge-1",
		HLLSecret: []byte("test-cluster-hll-secret-key-32b!"),
	})

	eng.Record(analytics.RequestEvent{
		Domain:      "media.example.com",
		Path:        "/img/a.webp",
		StatusCode:  200,
		BytesIn:     200,
		BytesOut:    50000,
		CometStatus: analytics.CometHit,
		Country:     "DE",
		Protocol:    "h3",
		TLSVersion:  "tls13",
		ClientIP:    "198.51.100.10",
		DurationMs:  12,
	})
	eng.Record(analytics.RequestEvent{
		Domain:      "app.example.com",
		Path:        "/api/v1/items",
		StatusCode:  502,
		BytesIn:     150,
		BytesOut:    400,
		CacheStatus: analytics.CacheMiss,
		Country:     "AU",
		Protocol:    "h2",
		TLSVersion:  "tls13",
		ClientIP:    "198.51.100.11",
		DurationMs:  180,
	})

	h := admin.NewHandler(store, proposer, admin.WithAnalytics(eng), admin.WithNodeID("edge-1"))
	routes := h.Routes()

	w := doRequest(t, routes, "GET", "/api/v1/analytics/report?from=1h&to=now&node=all", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/analytics/report: status=%d body=%s", w.Code, w.Body.String())
	}
	bodyStr := w.Body.String()
	if strings.Contains(bodyStr, `"unique_hll"`) || strings.Contains(bodyStr, `"domain_stats"`) {
		t.Fatalf("report leaked internal sketch fields: %s", bodyStr)
	}

	var rep analytics.Report
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	for _, b := range rep.Buckets {
		if !b.LatencyHist.IsEmpty() {
			t.Fatalf("bucket latency_hist was not cleared: %+v", b.LatencyHist)
		}
	}
	if rep.Summary.TotalRequests != 2 || rep.Summary.CometHits != 1 || rep.Summary.BytesSavedComet != 50000 || rep.Summary.Err5xx != 1 {
		t.Errorf("summary mismatch: %+v", rep.Summary)
	}
	if rep.Summary.UniqueVisitors < 1 {
		t.Errorf("expected unique_visitors >= 1, got %d", rep.Summary.UniqueVisitors)
	}
	if len(rep.Nodes) != 1 || rep.Nodes[0].NodeID != "edge-1" || rep.Nodes[0].Country != "DE" {
		t.Errorf("nodes mismatch: %+v", rep.Nodes)
	}
	if len(rep.Domains) != 2 || len(rep.Continents) != 2 {
		t.Errorf("domains/continents mismatch: domains=%d continents=%d", len(rep.Domains), len(rep.Continents))
	}

	// Operator only sees permitted domains on unscoped report and gets 404 for forbidden domain
	wOp := doRequest(t, routes, "GET", "/api/v1/analytics/report?tier=0", "", operatorAuth("media.example.com"))
	if wOp.Code != http.StatusOK {
		t.Fatalf("operator report: status=%d body=%s", wOp.Code, wOp.Body.String())
	}
	var opRep analytics.Report
	_ = json.Unmarshal(wOp.Body.Bytes(), &opRep)
	if len(opRep.Domains) != 1 || opRep.Domains[0].Domain != "media.example.com" {
		t.Errorf("operator unscoped report leaked domains: %+v", opRep.Domains)
	}
	if wForb := doRequest(t, routes, "GET", "/api/v1/analytics/report?domain=app.example.com", "", operatorAuth("media.example.com")); wForb.Code != http.StatusNotFound {
		t.Errorf("operator forbidden domain: want 404, got %d", wForb.Code)
	}
}

func TestAnalyticsExport_CSV_JSON_And_FormulaGuard(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	now := time.Now().UTC().Truncate(time.Minute)

	fanout := &mockAnalyticsReportFanout{
		report: analytics.Report{
			From:    now.Add(-time.Hour),
			To:      now,
			Tier:    analytics.Tier1Min,
			Node:    "all",
			Summary: analytics.ReportSummary{TotalRequests: 100},
			Buckets: []analytics.Bucket{{Timestamp: now, Requests: [4]int64{90, 2, 5, 3}, UniqueVisitors: 40}},
			Nodes: []analytics.NodeSummary{
				{NodeID: "edge-1", Location: "Sydney", Country: "AU", Continent: "OC", Requests: 100, SharePct: 100.0},
			},
			Domains: []analytics.DomainReportStat{
				{Domain: "app.example.com", Requests: 100, UniqueVisitors: 40, BytesOut: 10000, BytesSaved: 8000, CacheHitPct: 80.0, SharePct: 100.0},
			},
			Countries: []analytics.CountrySummary{{Country: "AU", Continent: "OC", Requests: 100, SharePct: 100.0}},
			ASNs:      []analytics.ASNStat{{ASN: "AS13335", Org: "=HYPERLINK(\"bad\")", Requests: 50}},
			Paths:     []analytics.PathStat{{Path: "/=evil", Requests: 20, CacheHits: 10}},
			ErrorSources: []analytics.ErrorSourceStat{
				{Domain: "app.example.com", Path: "=cmd|' /C calc'!A0", StatusCode: 502, Count: 3, Nodes: []string{"edge-1"}},
			},
		},
		peerErrs: []analytics.PeerError{{NodeID: "edge-offline", Error: "timeout"}},
	}

	h := admin.NewHandler(store, proposer, admin.WithAnalyticsFanout(fanout))
	routes := h.Routes()

	for _, sec := range []string{"summary", "domains", "nodes", "countries", "asns", "paths", "errors"} {
		w := doRequest(t, routes, "GET", "/api/v1/analytics/export?format=csv&section="+sec, "", adminAuth())
		if w.Code != http.StatusOK {
			t.Fatalf("export csv %s: status=%d body=%s", sec, w.Code, w.Body.String())
		}
		if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") {
			t.Errorf("export csv %s content-type = %q", sec, w.Header().Get("Content-Type"))
		}
		if w.Header().Get("X-Flaron-Peer-Errors") != "edge-offline" {
			t.Errorf("export csv %s missing X-Flaron-Peer-Errors header", sec)
		}
		rows, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
		if err != nil || len(rows) < 2 {
			t.Fatalf("export csv %s parse failed: rows=%d err=%v", sec, len(rows), err)
		}
		if sec == "errors" && !strings.HasPrefix(rows[1][1], "'=cmd") {
			t.Errorf("CSV formula injection not neutralized in errors export: %q", rows[1][1])
		}
		if sec == "asns" && !strings.HasPrefix(rows[1][1], "'=HYPERLINK") {
			t.Errorf("CSV formula injection not neutralized in asns export: %q", rows[1][1])
		}
	}

	// JSON export
	wJSON := doRequest(t, routes, "GET", "/api/v1/analytics/export?format=json&section=domains", "", adminAuth())
	if wJSON.Code != http.StatusOK || !strings.HasPrefix(wJSON.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("export json: status=%d ct=%q", wJSON.Code, wJSON.Header().Get("Content-Type"))
	}
	var exported analytics.Report
	if err := json.Unmarshal(wJSON.Body.Bytes(), &exported); err != nil || exported.Summary.TotalRequests != 100 {
		t.Fatalf("export json decode mismatch: err=%v rep=%+v", err, exported.Summary)
	}

	// Bad format & section rejected
	if wBad := doRequest(t, routes, "GET", "/api/v1/analytics/export?format=xlsx", "", adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("bad format: want 400, got %d", wBad.Code)
	}
	if wBad := doRequest(t, routes, "GET", "/api/v1/analytics/export?section=bogus", "", adminAuth()); wBad.Code != http.StatusBadRequest {
		t.Errorf("bad section: want 400, got %d", wBad.Code)
	}
}
