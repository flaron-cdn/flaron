package plasma

import (
	"sync"
	"testing"
)

func TestHLC_Monotonic(t *testing.T) {
	h := NewHLC()

	prev := h.Now()
	for i := 0; i < 1000; i++ {
		cur := h.Now()
		if cur <= prev {
			t.Fatalf("HLC not monotonic: %d <= %d at iteration %d", cur, prev, i)
		}
		prev = cur
	}
}

func TestHLC_WitnessAdvances(t *testing.T) {
	h := NewHLC()

	local := h.Now()

	// Simulate a remote timestamp far in the future
	futureTS := local + (1 << 30)
	h.Witness(futureTS)

	after := h.Now()
	if after <= futureTS {
		t.Errorf("after Witness, Now() = %d should be > witnessed %d", after, futureTS)
	}
}

func TestHLC_ConcurrentSafety(t *testing.T) {
	h := NewHLC()
	var wg sync.WaitGroup
	timestamps := make([]int64, 100)

	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			timestamps[idx] = h.Now()
		}(i)
	}
	wg.Wait()

	// All timestamps must be unique
	seen := make(map[int64]bool, len(timestamps))
	for _, ts := range timestamps {
		if seen[ts] {
			t.Fatalf("duplicate HLC timestamp: %d", ts)
		}
		seen[ts] = true
	}
}

func TestHLC_StateRestore(t *testing.T) {
	h := NewHLC()
	_ = h.Now()
	_ = h.Now()
	pt, lc := h.State()

	h2 := NewHLC()
	h2.Restore(pt, lc)
	ts := h2.Now()

	if ts <= h.encode(pt, lc) {
		t.Errorf("restored HLC should advance beyond saved state")
	}
}

func TestHLC_EncodeDecode(t *testing.T) {
	h := NewHLC()
	ts := h.Now()
	pt, lc := h.decode(ts)
	reencoded := h.encode(pt, lc)
	if reencoded != ts {
		t.Errorf("encode(decode(%d)) = %d, roundtrip failed", ts, reencoded)
	}
}
