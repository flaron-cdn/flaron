package analytics

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestMiddleware_CometTLSAndLatencyTelemetry(t *testing.T) {
	eng := New(Config{
		NodeID:    "edge-1",
		HLLSecret: []byte("test-cluster-secret-xyz"),
	})
	ts := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	eng.SetNow(ts)

	handler := Middleware(eng, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/media.webp":
			w.Header().Set("X-Comet-Status", "HIT")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("a", 4096)))
		case "/peer.webp":
			w.Header().Set("X-Comet-Status", "PEER-HIT")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("b", 2048)))
		case "/ram.css":
			w.Header().Set("X-Cache-Status", "HIT")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("c", 1024)))
		default:
			w.Header().Set("X-Cache-Status", "MISS")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		}
	}))

	send := func(host, path, ip string, tlsVer uint16) {
		scheme := "https"
		if tlsVer == 0 {
			scheme = "http"
		}
		req := httptest.NewRequest(http.MethodGet, scheme+"://"+host+path, nil)
		req.Host = host
		req.RemoteAddr = ip + ":54321"
		if tlsVer != 0 {
			req.TLS = &tls.ConnectionState{Version: tlsVer}
		} else {
			req.TLS = nil
		}
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	send("media.example.com", "/media.webp", "198.51.100.1", tls.VersionTLS13)
	send("media.example.com", "/peer.webp", "198.51.100.2", tls.VersionTLS13)
	send("app.example.com", "/ram.css", "198.51.100.1", tls.VersionTLS12)
	send("app.example.com", "/missing", "198.51.100.3", 0)

	eng.Flush()
	buckets := eng.Query(ts.Add(-time.Minute), ts.Add(time.Minute), Tier1Min)
	if len(buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d", len(buckets))
	}
	b := buckets[0]
	if b.CometHits != 1 || b.CometPeerHits != 1 || b.CacheHits != 1 || b.CacheMisses != 1 {
		t.Fatalf("unexpected cache/comet counts: cometHit=%d peerHit=%d ramHit=%d ramMiss=%d",
			b.CometHits, b.CometPeerHits, b.CacheHits, b.CacheMisses)
	}
	if b.BytesSavedComet != 6144 || b.BytesSavedRAM != 1024 || b.BytesSaved != 7168 {
		t.Fatalf("unexpected bytes saved: ram=%d comet=%d total=%d", b.BytesSavedRAM, b.BytesSavedComet, b.BytesSaved)
	}
	if b.TLSVersions["tls13"] != 2 || b.TLSVersions["tls12"] != 1 || b.TLSVersions["plain"] != 1 {
		t.Fatalf("unexpected TLS versions: %+v", b.TLSVersions)
	}
	if b.LatencyHist.Total() != 4 {
		t.Fatalf("expected 4 latency histogram samples, got %d", b.LatencyHist.Total())
	}
	if b.UniqueVisitors < 2 || b.UniqueVisitors > 4 {
		t.Fatalf("expected ~3 unique visitors, got %d", b.UniqueVisitors)
	}

	// Single-domain QueryFiltered scopes BytesOut, BytesSaved, and CometHits strictly to media.example.com!
	filtered := eng.QueryFiltered(ts.Add(-time.Minute), ts.Add(time.Minute), Tier1Min, "media.example.com")
	if len(filtered) != 1 {
		t.Fatalf("expected 1 filtered bucket, got %d", len(filtered))
	}
	fb := filtered[0]
	if fb.BytesOut != 6144 || fb.BytesSavedComet != 6144 || fb.CacheHits != 0 || fb.CometHits != 1 || fb.CometPeerHits != 1 {
		t.Fatalf("QueryFiltered leaked cross-domain metrics: %+v", fb)
	}
}

func TestBboltPersistence_GzipAndLegacyUncompressedBackwardCompat(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "analytics.db")
	db, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	defer func() { _ = db.Close() }()

	ts := time.Date(2026, 6, 20, 14, 0, 0, 0, time.UTC)

	// 1. Seed a legacy UNCOMPRESSED JSON tier_0 blob (simulating live ce28622 analytics.db).
	legacyBuckets := []Bucket{{
		Timestamp: ts,
		Requests:  [4]int64{42, 0, 2, 1},
		BytesOut:  123456,
		Domains:   map[string]int64{"legacy.example.org": 45},
	}}
	legacyJSON, err := json.Marshal(legacyBuckets)
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(boltBucketName)
		if err != nil {
			return err
		}
		return b.Put([]byte("tier_0"), legacyJSON)
	}); err != nil {
		t.Fatalf("seed legacy db: %v", err)
	}

	// LoadFromDB transparently reads legacy uncompressed JSON!
	eng1 := New(Config{NodeID: "edge-1"})
	if err := eng1.LoadFromDB(db); err != nil {
		t.Fatalf("LoadFromDB legacy: %v", err)
	}
	gotLegacy := eng1.Query(ts.Add(-time.Minute), ts.Add(time.Minute), Tier1Min)
	if len(gotLegacy) != 1 || gotLegacy[0].BytesOut != 123456 {
		t.Fatalf("legacy load mismatch: %+v", gotLegacy)
	}

	// 2. FlushToDB writes gzip-compressed blobs (magic 0x1f 0x8b) and LoadFromDB reads them back identically!
	eng1.SetNow(ts.Add(time.Minute))
	eng1.Record(RequestEvent{
		Timestamp:   ts.Add(time.Minute),
		Domain:      "new.example.org",
		StatusCode:  200,
		BytesOut:    9999,
		CometStatus: CometHit,
		DurationMs:  12,
		TLSVersion:  "tls13",
		ClientIP:    "198.51.100.77",
	})
	eng1.Flush()
	if err := eng1.FlushToDB(db); err != nil {
		t.Fatalf("FlushToDB: %v", err)
	}

	var rawStored []byte
	_ = db.View(func(tx *bolt.Tx) error {
		rawStored = append([]byte(nil), tx.Bucket(boltBucketName).Get([]byte("tier_0"))...)
		return nil
	})
	if len(rawStored) < 2 || rawStored[0] != 0x1f || rawStored[1] != 0x8b {
		t.Fatalf("expected gzip magic 0x1f 0x8b in tier_0, got %x", rawStored[:min(len(rawStored), 4)])
	}

	eng2 := New(Config{NodeID: "edge-1"})
	if err := eng2.LoadFromDB(db); err != nil {
		t.Fatalf("LoadFromDB gzip: %v", err)
	}
	gotNew := eng2.Query(ts.Add(-time.Minute), ts.Add(5*time.Minute), Tier1Min)
	if len(gotNew) != 2 || gotNew[1].CometHits != 1 || gotNew[1].BytesSavedComet != 9999 {
		t.Fatalf("gzip reload mismatch: %+v", gotNew)
	}
}

func TestFanout_QueryReport_DeduplicatesHLLAndPreservesNodeSummaries(t *testing.T) {
	secret := []byte("shared-cluster-hll-secret-999")
	ts := time.Date(2026, 6, 21, 10, 0, 0, 0, time.UTC)

	// Local node: edge-au-1 (Sydney, AU, OC) sees visitors 0..29 (30 uniques)
	localEng := New(Config{NodeID: "edge-au-1", HLLSecret: secret})
	localEng.SetNow(ts)
	for i := 0; i < 30; i++ {
		localEng.Record(RequestEvent{
			Timestamp:   ts,
			Domain:      "site-a.example.com",
			StatusCode:  200,
			BytesOut:    2000,
			CometStatus: CometHit,
			DurationMs:  15,
			Country:     "AU",
			Protocol:    "h2",
			TLSVersion:  "tls13",
			ClientIP:    fmt.Sprintf("198.51.100.%d", i),
			Path:        "/img.webp",
		})
	}
	localEng.Flush()

	// Remote peer: edge-de-1 (Frankfurt, DE, EU) sees visitors 15..44 (30 uniques, 15 overlapping -> true union = 45!)
	peerEng := New(Config{NodeID: "edge-de-1", HLLSecret: secret})
	peerEng.SetNow(ts)
	for i := 15; i < 45; i++ {
		status := 200
		if i == 44 {
			status = 502
		}
		peerEng.Record(RequestEvent{
			Timestamp:   ts,
			Domain:      "site-b.example.com",
			StatusCode:  status,
			BytesOut:    1000,
			CacheStatus: CacheHit,
			DurationMs:  80,
			Country:     "DE",
			Protocol:    "h3",
			TLSVersion:  "tls13",
			ClientIP:    fmt.Sprintf("198.51.100.%d", i),
			Path:        "/api/feed",
		})
	}
	peerEng.Flush()

	peerSrv := httptest.NewServer(NewInternalAnalyticsHandler(peerEng))
	defer peerSrv.Close()
	peerAddr := strings.TrimPrefix(peerSrv.URL, "http://")

	fanout := NewClusterAnalyticsFanout(FanoutConfig{
		LocalNodeID: "edge-au-1",
		LocalMeta:   NodeMeta{Location: "Sydney", Country: "AU", Continent: "OC"},
		Engine:      localEng,
		Scheme:      "http",
		HTTPClient:  peerSrv.Client(),
		Peers: func() []AnalyticsPeer {
			return []AnalyticsPeer{
				{NodeID: "edge-au-1", InternalAddr: "127.0.0.1:4648", Location: "Sydney", Country: "AU", Continent: "OC"},
				{NodeID: "edge-de-1", InternalAddr: peerAddr, Location: "Frankfurt", Country: "DE", Continent: "EU"},
			}
		},
	})

	rep, errs := fanout.QueryReport(context.Background(), "all", "", ts.Add(-time.Hour), ts.Add(time.Hour), Tier1Min)
	if len(errs) != 0 {
		t.Fatalf("unexpected peer errors: %+v", errs)
	}
	if rep.Summary.TotalRequests != 60 {
		t.Fatalf("expected 60 total requests, got %d", rep.Summary.TotalRequests)
	}
	if rep.Summary.ActiveNodes != 2 || rep.Summary.TotalNodes != 2 {
		t.Fatalf("expected 2/2 active nodes, got %d/%d", rep.Summary.ActiveNodes, rep.Summary.TotalNodes)
	}
	// Deduplicated fleet unique visitors should be ~45 (not 60!).
	if rep.Summary.UniqueVisitors < 38 || rep.Summary.UniqueVisitors > 52 {
		t.Fatalf("expected deduplicated fleet unique visitors ~45, got %d", rep.Summary.UniqueVisitors)
	}
	if len(rep.Nodes) != 2 {
		t.Fatalf("expected 2 node summaries, got %d", len(rep.Nodes))
	}
	if rep.Nodes[0].SharePct != 50.0 || rep.Nodes[1].SharePct != 50.0 {
		t.Fatalf("expected 50%%/50%% node shares, got %+v", rep.Nodes)
	}
	if len(rep.Domains) != 2 || len(rep.Countries) != 2 || len(rep.Continents) != 2 {
		t.Fatalf("expected 2 domains/countries/continents, got dom=%d cc=%d cont=%d",
			len(rep.Domains), len(rep.Countries), len(rep.Continents))
	}
	// External buckets MUST strip raw HLL base64 strings, DomainStats, and zeroed LatencyHist from JSON.
	for _, b := range rep.Buckets {
		if b.UniqueHLL != "" || len(b.DomainStats) != 0 {
			t.Fatalf("external report bucket leaked internal HLL/DomainStats: %+v", b)
		}
	}
	rawJSON, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	for _, forbidden := range []string{`"unique_hll"`, `"latency_hist"`, `"domain_stats"`} {
		if strings.Contains(string(rawJSON), forbidden) {
			t.Fatalf("external report JSON leaked internal field %s", forbidden)
		}
	}
}
