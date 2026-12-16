package nebula

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockPlasma struct {
	mu     sync.Mutex
	counts map[string]int64 // "siteID:key" -> total
	errs   map[string]error
}

func newMockPlasma() *mockPlasma {
	return &mockPlasma{
		counts: make(map[string]int64),
		errs:   make(map[string]error),
	}
}

func (m *mockPlasma) Increment(siteID, key string, delta int64) (int64, error) {
	k := siteID + ":" + key
	m.mu.Lock()
	defer m.mu.Unlock()
	if err, ok := m.errs[k]; ok {
		return 0, err
	}
	m.counts[k] += delta
	return m.counts[k], nil
}

func (m *mockPlasma) get(siteID, key string) int64 {
	k := siteID + ":" + key
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counts[k]
}

func TestHitCounter_Record_SinglePath(t *testing.T) {
	plasma := newMockPlasma()
	hc := NewHitCounter(plasma, nil)

	for i := 0; i < 100; i++ {
		hc.Record("site-a", "/index.html")
	}

	hc.rollup()

	got := plasma.get("nebula:site-a", "hits:"+EncodePlasmaPath("/index.html"))
	if got != 100 {
		t.Fatalf("expected 100 hits, got %d", got)
	}
}

func TestHitCounter_Record_MultiplePaths(t *testing.T) {
	plasma := newMockPlasma()
	hc := NewHitCounter(plasma, nil)

	hc.Record("site-a", "/a")
	hc.Record("site-a", "/b")
	hc.Record("site-a", "/a")
	hc.Record("site-b", "/a")

	hc.rollup()

	tests := []struct {
		siteID string
		key    string
		want   int64
	}{
		{"nebula:site-a", "hits:" + EncodePlasmaPath("/a"), 2},
		{"nebula:site-a", "hits:" + EncodePlasmaPath("/b"), 1},
		{"nebula:site-b", "hits:" + EncodePlasmaPath("/a"), 1},
	}

	for _, tc := range tests {
		t.Run(tc.siteID+"/"+tc.key, func(t *testing.T) {
			got := plasma.get(tc.siteID, tc.key)
			if got != tc.want {
				t.Fatalf("expected %d, got %d", tc.want, got)
			}
		})
	}
}

func TestHitCounter_Rollup_RequeuesOnError(t *testing.T) {
	plasma := newMockPlasma()
	plasma.errs["nebula:site-a:hits:"+EncodePlasmaPath("/fail")] = fmt.Errorf("plasma down")

	hc := NewHitCounter(plasma, nil)

	hc.Record("site-a", "/fail")
	hc.Record("site-a", "/fail")
	hc.Record("site-a", "/fail")

	hc.rollup()

	encodedKey := "hits:" + EncodePlasmaPath("/fail")

	// Should still be zero because error prevented increment
	got := plasma.get("nebula:site-a", encodedKey)
	if got != 0 {
		t.Fatalf("expected 0 (error path), got %d", got)
	}

	// Clear the error and rollup again
	plasma.mu.Lock()
	delete(plasma.errs, "nebula:site-a:"+encodedKey)
	plasma.mu.Unlock()

	hc.rollup()

	got = plasma.get("nebula:site-a", encodedKey)
	if got != 3 {
		t.Fatalf("expected 3 after retry, got %d", got)
	}
}

func TestHitCounter_Rollup_ZeroCountSkipped(t *testing.T) {
	plasma := newMockPlasma()
	hc := NewHitCounter(plasma, nil)

	hc.Record("site-a", "/once")
	hc.rollup()

	// Second rollup with no new records should not call Increment again
	before := plasma.get("nebula:site-a", "hits:"+EncodePlasmaPath("/once"))
	hc.rollup()
	after := plasma.get("nebula:site-a", "hits:"+EncodePlasmaPath("/once"))

	if before != after {
		t.Fatalf("expected no change on zero-count rollup, before=%d after=%d", before, after)
	}
}

func TestHitCounter_ConcurrentRecords(t *testing.T) {
	plasma := newMockPlasma()
	hc := NewHitCounter(plasma, nil)

	const goroutines = 50
	const recordsEach = 1000

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < recordsEach; i++ {
				hc.Record("site-race", "/path")
			}
		}()
	}
	wg.Wait()

	hc.rollup()

	got := plasma.get("nebula:site-race", "hits:"+EncodePlasmaPath("/path"))
	want := int64(goroutines * recordsEach)
	if got != want {
		t.Fatalf("expected %d, got %d", want, got)
	}
}

func TestHitCounter_Start_FinalRollup(t *testing.T) {
	plasma := newMockPlasma()
	hc := NewHitCounter(plasma, nil)

	hc.Record("site-a", "/final")

	ctx, cancel := context.WithCancel(context.Background())

	var done atomic.Bool
	go func() {
		hc.Start(ctx)
		done.Store(true)
	}()

	// Cancel immediately to trigger final rollup
	cancel()

	deadline := time.After(2 * time.Second)
	for !done.Load() {
		select {
		case <-deadline:
			t.Fatal("Start did not return after cancel")
		default:
			time.Sleep(time.Millisecond)
		}
	}

	got := plasma.get("nebula:site-a", "hits:"+EncodePlasmaPath("/final"))
	if got != 1 {
		t.Fatalf("expected 1 from final rollup, got %d", got)
	}
}
