package analytics

import (
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestAnalytics_CountryLatencyAndRUM_MergeFilterAndPersist(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	e1 := New(Config{NodeID: "edge-syd"})
	e1.SetNow(now)
	e1.Record(RequestEvent{Timestamp: now, Domain: "example.com", StatusCode: 200, Country: "AU", DurationMs: 18})
	e1.Record(RequestEvent{Timestamp: now, Domain: "example.com", StatusCode: 200, Country: "AU", DurationMs: 24})
	e1.Record(RequestEvent{Timestamp: now, Domain: "other.example.org", StatusCode: 200, Country: "DE", DurationMs: 90})
	e1.RecordRUM(RUMEvent{Timestamp: now, Domain: "example.com", Edge: "edge-syd", Country: "au", RTTMs: 14, TTFBMs: 65, PageLoadMs: 420})
	e1.RecordRUM(RUMEvent{Timestamp: now, Domain: "example.com", Edge: "edge-syd", Country: "NZ", RTTMs: 32, TTFBMs: 110, PageLoadMs: 680})
	e1.Flush()

	e2 := New(Config{NodeID: "edge-fra"})
	e2.SetNow(now)
	e2.Record(RequestEvent{Timestamp: now, Domain: "example.com", StatusCode: 200, Country: "DE", DurationMs: 12})
	e2.RecordRUM(RUMEvent{Timestamp: now, Domain: "example.com", Edge: "edge-fra", Country: "DE", RTTMs: 10, TTFBMs: 48, PageLoadMs: 310})
	e2.Flush()

	from := now.Add(-time.Minute)
	to := now.Add(time.Minute)

	// 1. Multi-node merge
	b1 := e1.QueryFiltered(from, to, Tier1Min, "")
	b2 := e2.QueryFiltered(from, to, Tier1Min, "")
	merged := MergeBuckets(b1, b2)

	nodes := []NodeSummary{
		BuildNodeSummary("edge-syd", NodeMeta{Country: "AU", Continent: "OC"}, b1, ""),
		BuildNodeSummary("edge-fra", NodeMeta{Country: "DE", Continent: "EU"}, b2, ""),
	}
	rep := BuildReport(merged, nodes, from, to, Tier1Min, "all", "", 2, nil)

	if rep.Summary.RUMSamples != 3 {
		t.Fatalf("Summary.RUMSamples = %d, want 3", rep.Summary.RUMSamples)
	}
	if rep.Summary.RUMRTTP50Ms == 0 || rep.Summary.RUMTTFBP50Ms == 0 || rep.Summary.RUMLoadP50Ms == 0 {
		t.Fatalf("expected non-zero RUM summary percentiles: %+v", rep.Summary)
	}

	byCountry := make(map[string]CountrySummary, len(rep.Countries))
	for _, cs := range rep.Countries {
		byCountry[cs.Country] = cs
	}
	for _, cc := range []string{"AU", "DE", "NZ"} {
		if _, ok := byCountry[cc]; !ok {
			t.Fatalf("expected country %s in report countries: %+v", cc, rep.Countries)
		}
	}
	if byCountry["AU"].LatencyP50Ms == 0 || byCountry["AU"].RUMSamples != 1 || byCountry["AU"].RTTP50Ms == 0 {
		t.Fatalf("unexpected AU summary: %+v", byCountry["AU"])
	}
	if byCountry["NZ"].Requests != 0 || byCountry["NZ"].RUMSamples != 1 {
		t.Fatalf("expected NZ RUM-only country entry, got %+v", byCountry["NZ"])
	}

	// Verify node summaries include RUM metrics
	if nodes[0].RUMSamples != 2 || nodes[0].RTTP50Ms == 0 || nodes[0].LoadP50Ms == 0 {
		t.Fatalf("unexpected edge-syd NodeSummary: %+v", nodes[0])
	}
	if nodes[1].RUMSamples != 1 {
		t.Fatalf("unexpected edge-fra NodeSummary: %+v", nodes[1])
	}

	// 2. Domain-filtered query isolates per-domain latency & RUM
	domBuckets := e1.QueryFiltered(from, to, Tier1Min, "example.com")
	domRep := BuildReport(domBuckets, nil, from, to, Tier1Min, "edge-syd", "example.com", 1, nil)
	if domRep.Summary.RUMSamples != 2 {
		t.Fatalf("domain-filtered RUMSamples = %d, want 2", domRep.Summary.RUMSamples)
	}
	for _, cs := range domRep.Countries {
		if cs.Country == "DE" {
			t.Fatalf("domain-filtered report leaked DE from other.example.org: %+v", domRep.Countries)
		}
	}

	// 3. StripInternalSketches removes raw histograms and RUM maps
	for i, b := range rep.Buckets {
		if len(b.CountryLatency) != 0 || len(b.CountryRUM) != 0 || len(b.DomainStats) != 0 {
			t.Fatalf("bucket %d retained internal sketches: lat=%d rum=%d dom=%d",
				i, len(b.CountryLatency), len(b.CountryRUM), len(b.DomainStats))
		}
	}

	// 4. bbolt save/load round-trip preserves CountryLatency & CountryRUM
	dbPath := filepath.Join(t.TempDir(), "analytics.db")
	db, err := bolt.Open(dbPath, 0o600, nil)
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := e1.FlushToDB(db); err != nil {
		t.Fatalf("FlushToDB: %v", err)
	}
	eReload := New(Config{NodeID: "edge-syd"})
	eReload.SetNow(now)
	if err := eReload.LoadFromDB(db); err != nil {
		t.Fatalf("LoadFromDB: %v", err)
	}
	reloaded := eReload.QueryFiltered(from, to, Tier1Min, "")
	relRep := BuildReport(reloaded, nil, from, to, Tier1Min, "edge-syd", "", 1, nil)
	if relRep.Summary.RUMSamples != 2 {
		t.Fatalf("reloaded RUMSamples = %d, want 2", relRep.Summary.RUMSamples)
	}
	foundAU := false
	for _, cs := range relRep.Countries {
		if cs.Country == "AU" && cs.LatencyP50Ms > 0 && cs.RUMSamples == 1 {
			foundAU = true
		}
	}
	if !foundAU {
		t.Fatalf("reloaded report missing AU latency/RUM: %+v", relRep.Countries)
	}
}

func TestQueryFiltered_MultiDomainMissingDomainStatsClearsGeoAndRUM(t *testing.T) {
	now := time.Date(2027, 1, 2, 14, 0, 0, 0, time.UTC)
	var latHist LatencyHistogram
	latHist.ObserveMs(25)
	var rumStat RUMStat
	rumStat.Observe(15, 60, 400)

	cases := []struct {
		name        string
		domainStats map[string]DomainStat
	}{
		{
			name:        "nil DomainStats",
			domainStats: nil,
		},
		{
			name: "domain pruned from DomainStats",
			domainStats: map[string]DomainStat{
				"other.example.org": {Requests: 10},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := New(Config{NodeID: "edge-a"})
			e.SetNow(now)
			e.tiers[Tier1Min].Put(Bucket{
				Timestamp:      now,
				Requests:       [4]int64{12},
				Domains:        map[string]int64{"example.com": 2, "other.example.org": 10},
				DomainStats:    tc.domainStats,
				Countries:      map[string]int64{"AU": 2, "DE": 10},
				CountryLatency: map[string]LatencyHistogram{"AU": latHist, "DE": latHist},
				CountryRUM:     map[string]RUMStat{"AU": rumStat, "DE": rumStat},
			})

			res := e.QueryFiltered(now.Add(-time.Minute), now.Add(time.Minute), Tier1Min, "example.com")
			if len(res) != 1 {
				t.Fatalf("expected 1 bucket, got %d", len(res))
			}
			b := res[0]
			if b.DomainStats != nil || b.CountryLatency != nil || b.CountryRUM != nil || b.Countries != nil {
				t.Fatalf("expected nil DomainStats/CountryLatency/CountryRUM/Countries, got ds=%v lat=%v rum=%v countries=%v",
					b.DomainStats, b.CountryLatency, b.CountryRUM, b.Countries)
			}
		})
	}
}
