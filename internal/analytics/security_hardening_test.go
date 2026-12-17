package analytics

import (
	"fmt"
	"testing"
	"time"
)

func TestSecurity_CardinalityFloodDoesNotBlindHeavyHittersAndClampsPoW(t *testing.T) {
	eng := New(Config{NodeID: "edge-01"})
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	eng.SetNow(now)

	// 1. Flood 2,500 single-hit random paths + 421 random hosts at minute start.
	for i := 0; i < 2500; i++ {
		eng.Record(RequestEvent{
			Timestamp:  now,
			Domain:     fmt.Sprintf("junk-%d.invalid", i),
			Path:       fmt.Sprintf("/junk/%d", i),
			JA4:        fmt.Sprintf("t13d0000_%06d", i),
			Subnet:     fmt.Sprintf("198.51.%d.0/24", i%256),
			StatusCode: 421,
		})
	}

	// 2. Now emit a real heavy-hitter path & JA4 (15 hits) + extreme PoW timing.
	for i := 0; i < 15; i++ {
		eng.Record(RequestEvent{
			Timestamp:    now,
			Domain:       "app.example.com",
			Path:         "/api/login",
			JA4:          "t13d1516h2_heavyhitter",
			Subnet:       "203.0.113.0/24",
			StatusCode:   403,
			ShieldAction: "pow_passed",
			PoWSolveMs:   999_999_999,
		})
	}

	eng.Flush()
	snap := eng.SecuritySummary(now.Add(-time.Minute), now.Add(time.Minute), Tier1Min, "")

	foundPath := false
	for _, p := range snap.TopPaths {
		if p.Path == "/api/login" && p.Requests == 15 {
			foundPath = true
			break
		}
	}
	if !foundPath {
		t.Fatalf("heavy-hitter path blinded by cardinality flood: top paths=%+v", snap.TopPaths)
	}

	foundJA4 := false
	for _, j := range snap.TopJA4s {
		if j.Fingerprint == "t13d1516h2_heavyhitter" && j.Requests == 15 {
			foundJA4 = true
			break
		}
	}
	if !foundJA4 {
		t.Fatalf("heavy-hitter JA4 blinded by cardinality flood: top ja4s=%+v", snap.TopJA4s)
	}

	if snap.PoWSolveMsP95 > maxPoWSolveMs {
		t.Fatalf("PoW timing not clamped: p95=%d > max=%d", snap.PoWSolveMsP95, maxPoWSolveMs)
	}

	// Verify 421 random hosts were collapsed under "_unknown".
	if _, hasJunk := snap.DomainErrors["junk-0.invalid"]; hasJunk {
		t.Fatalf("421 random host leaked into DomainErrors instead of _unknown")
	}
	if unk, ok := snap.DomainErrors["_unknown"]; !ok || unk.Err4xx < 2500 {
		t.Fatalf("expected 421 errors bucketed under _unknown, got %+v", snap.DomainErrors["_unknown"])
	}
}

func TestLiveAccumulatorVisibleInQueryBeforeFlush(t *testing.T) {
	eng := New(Config{NodeID: "edge-live"})
	now := time.Date(2026, 6, 1, 12, 0, 30, 0, time.UTC)
	eng.SetNow(now)

	eng.Record(RequestEvent{
		Timestamp:  now,
		Domain:     "live.example.test",
		Path:       "/search",
		StatusCode: 403,
		WAFBlocked: true,
	})

	from := now.Add(-5 * time.Minute)
	to := now.Add(5 * time.Minute)

	// Immediately visible BEFORE Flush() in Query, QueryFiltered, and SecuritySummary.
	buckets := eng.Query(from, to, Tier1Min)
	if len(buckets) != 1 || buckets[0].WAFBlocks != 1 {
		t.Fatalf("expected live bucket with 1 WAFBlock before Flush, got %+v", buckets)
	}

	filtered := eng.QueryFiltered(from, to, Tier1Min, "live.example.test")
	if len(filtered) != 1 || filtered[0].WAFBlocks != 1 {
		t.Fatalf("expected live filtered bucket with 1 WAFBlock before Flush, got %+v", filtered)
	}

	summary := eng.SecuritySummary(from, to, Tier1Min, "live.example.test")
	if summary.WAFBlocks != 1 || summary.TotalRequests != 1 || len(summary.ErrorSources) != 1 {
		t.Fatalf("expected live SecuritySummary before Flush, got %+v", summary)
	}

	// After Flush(), count must remain exactly 1 (no double-counting).
	eng.Flush()
	after := eng.Query(from, to, Tier1Min)
	if len(after) != 1 || after[0].WAFBlocks != 1 {
		t.Fatalf("expected 1 WAFBlock after Flush (no double count), got %+v", after)
	}
}
