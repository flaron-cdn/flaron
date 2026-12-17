package analytics

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func TestHLL_SparseDenseMergeAndWireRoundTrip(t *testing.T) {
	secret := []byte("unit-test-cluster-secret-0123456789")
	vh := NewVisitorHasher(secret)
	day1 := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 6, 16, 10, 0, 0, 0, time.UTC)

	// Same IP on same UTC day produces identical hash across independent hashers (PoPs).
	vh2 := NewVisitorHasher(secret)
	h1, ok1 := vh.HashVisitor(day1, "198.51.100.42")
	h2, ok2 := vh2.HashVisitor(day1, "198.51.100.42")
	if !ok1 || !ok2 || h1 != h2 {
		t.Fatalf("expected identical cross-PoP visitor hash on same day, got %d vs %d", h1, h2)
	}
	// Daily salt rotation produces different hash on next UTC day.
	hNext, _ := vh.HashVisitor(day2, "198.51.100.42")
	if h1 == hNext {
		t.Fatalf("expected daily salt rotation to change hash on next day")
	}

	// Small sparse cardinality (15 unique visitors) remains sparse and exact.
	s1 := NewHLL(HLLPrecisionBucket)
	for i := 0; i < 15; i++ {
		h, _ := vh.HashVisitor(day1, fmt.Sprintf("198.51.100.%d", i))
		s1.AddHash(h)
	}
	if s1.dense {
		t.Fatalf("expected 15 visitors to remain sparse")
	}
	if est := s1.Estimate(); est < 13 || est > 17 {
		t.Fatalf("sparse estimate out of range: got %d, want ~15", est)
	}
	// Base64 round-trip preserves sparse sketch cleanly.
	b64 := s1.EncodeBase64()
	dec, err := DecodeHLLBase64(b64)
	if err != nil || dec.Estimate() != s1.Estimate() {
		t.Fatalf("sparse base64 round-trip failed: err=%v est=%d vs %d", err, dec.Estimate(), s1.Estimate())
	}

	// Fleet deduplication: PoP A sees visitors 0..2999, PoP B sees visitors 1500..4499 (true union = 4500).
	popA := NewHLL(HLLPrecisionBucket)
	popB := NewHLL(HLLPrecisionBucket)
	for i := 0; i < 3000; i++ {
		h, _ := vh.HashVisitor(day1, fmt.Sprintf("192.0.%d.%d", i/256, i%256))
		popA.AddHash(h)
	}
	for i := 1500; i < 4500; i++ {
		h, _ := vh2.HashVisitor(day1, fmt.Sprintf("192.0.%d.%d", i/256, i%256))
		popB.AddHash(h)
	}
	if !popA.dense || !popB.dense {
		t.Fatalf("expected 3000 uniques to promote to dense")
	}
	if len(popA.Encode()) != 1+768 {
		t.Fatalf("expected p=10 dense wire size 769 bytes, got %d", len(popA.Encode()))
	}

	mergedB64 := MergeHLLBase64(popA.EncodeBase64(), popB.EncodeBase64())
	est := EstimateHLLBase64(mergedB64)
	relErr := math.Abs(float64(est)-4500.0) / 4500.0
	if relErr > 0.12 {
		t.Fatalf("merged fleet HLL estimate=%d (relErr=%.3f), expected ~4500", est, relErr)
	}

	// Domain-level p=8 sketch wire size is 1 + 192 bytes when dense.
	domHLL := NewHLL(HLLPrecisionDomain)
	for i := 0; i < 500; i++ {
		h, _ := vh.HashVisitor(day1, fmt.Sprintf("203.0.%d.%d", i/256, i%256))
		domHLL.AddHash(h)
	}
	if !domHLL.dense || len(domHLL.Encode()) != 1+192 {
		t.Fatalf("expected p=8 dense wire size 193 bytes, got dense=%v len=%d", domHLL.dense, len(domHLL.Encode()))
	}
}

func TestLatencyHistogram_MergeAndPercentiles(t *testing.T) {
	var a, b LatencyHistogram
	for i := 0; i < 50; i++ {
		a.ObserveMs(8) // 5-10ms bin
	}
	for i := 0; i < 45; i++ {
		b.ObserveMs(40) // 35-50ms bin
	}
	for i := 0; i < 5; i++ {
		b.ObserveMs(400) // 300-500ms bin
	}
	a.Merge(b)
	if a.Total() != 100 {
		t.Fatalf("expected total 100, got %d", a.Total())
	}
	p := a.Percentiles()
	if p.P50Ms < 5 || p.P50Ms > 15 {
		t.Fatalf("unexpected p50: %d ms", p.P50Ms)
	}
	if p.P95Ms < 35 || p.P95Ms > 60 {
		t.Fatalf("unexpected p95: %d ms", p.P95Ms)
	}
	if p.P99Ms < 300 || p.P99Ms > 500 {
		t.Fatalf("unexpected p99: %d ms", p.P99Ms)
	}
}
