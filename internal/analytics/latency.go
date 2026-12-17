package analytics

import (
	"math"
	"time"
)

// LatencyBinCount is the fixed number of bins in the mergeable latency histogram.
const LatencyBinCount = 24

// LatencyBinUpperMs defines the upper bound (in milliseconds, exclusive except the
// final overflow bin) for each of the 24 latency histogram bins.
var LatencyBinUpperMs = [LatencyBinCount]int64{
	1, 2, 5, 10, 20, 35, 50, 75,
	100, 150, 200, 300, 500, 750, 1000, 1500,
	2500, 5000, 10000, 20000, 30000, 60000, 120000, 0, // 0 = +Inf overflow
}

// LatencyBinLabels provides human-readable labels matching LatencyBinUpperMs.
var LatencyBinLabels = [LatencyBinCount]string{
	"<1ms", "1-2ms", "2-5ms", "5-10ms", "10-20ms", "20-35ms", "35-50ms", "50-75ms",
	"75-100ms", "100-150ms", "150-200ms", "200-300ms", "300-500ms", "500-750ms", "750ms-1s", "1-1.5s",
	"1.5-2.5s", "2.5-5s", "5-10s", "10-20s", "20-30s", "30-60s", "60-120s", ">120s",
}

// LatencyHistogram is a fixed 24-bin mergeable latency histogram (96 bytes).
type LatencyHistogram [LatencyBinCount]uint32

// LatencyPercentiles summarizes p50/p95/p99 latency in milliseconds.
type LatencyPercentiles struct {
	P50Ms int64 `json:"p50_ms"`
	P95Ms int64 `json:"p95_ms"`
	P99Ms int64 `json:"p99_ms"`
}

// LatencyBin describes one bucket in a latency distribution chart.
type LatencyBin struct {
	Label string `json:"label"`
	LeMs  int64  `json:"le_ms"`
	Count int64  `json:"count"`
}

// ObserveMs increments the bin corresponding to durationMs.
func (h *LatencyHistogram) ObserveMs(durationMs float64) {
	if h == nil || durationMs < 0 {
		return
	}
	idx := latencyBinIndex(durationMs)
	if h[idx] < math.MaxUint32 {
		h[idx]++
	}
}

// ObserveDuration records a time.Duration observation into h.
func (h *LatencyHistogram) ObserveDuration(d time.Duration) {
	if d < 0 {
		d = 0
	}
	h.ObserveMs(float64(d) / float64(time.Millisecond))
}

// Merge adds all bin counts from other into h.
func (h *LatencyHistogram) Merge(other LatencyHistogram) {
	if h == nil {
		return
	}
	for i := range h {
		sum := uint64(h[i]) + uint64(other[i])
		if sum > math.MaxUint32 {
			h[i] = math.MaxUint32
		} else {
			h[i] = uint32(sum)
		}
	}
}

// Total returns the total number of latency observations recorded in h.
func (h LatencyHistogram) Total() int64 {
	var total int64
	for _, c := range h {
		total += int64(c)
	}
	return total
}

// IsEmpty reports whether h has zero observations.
func (h LatencyHistogram) IsEmpty() bool {
	for _, c := range h {
		if c > 0 {
			return false
		}
	}
	return true
}

// Percentile computes the q-th percentile (0.0 <= q <= 1.0) in milliseconds
// via linear interpolation within the target histogram bin.
func (h LatencyHistogram) Percentile(q float64) int64 {
	total := h.Total()
	if total == 0 {
		return 0
	}
	if q <= 0 {
		q = 0
	} else if q > 1 {
		q = 1
	}
	target := q * float64(total)
	var cum float64
	for i, c := range h {
		if c == 0 {
			continue
		}
		prev := cum
		cum += float64(c)
		if cum >= target {
			lower := float64(0)
			if i > 0 {
				lower = float64(LatencyBinUpperMs[i-1])
			}
			upper := float64(LatencyBinUpperMs[i])
			if upper <= 0 {
				// Final overflow bin (>120s).
				return LatencyBinUpperMs[LatencyBinCount-2]
			}
			frac := (target - prev) / float64(c)
			if frac < 0 {
				frac = 0
			} else if frac > 1 {
				frac = 1
			}
			return int64(math.Round(lower + frac*(upper-lower)))
		}
	}
	return LatencyBinUpperMs[LatencyBinCount-2]
}

// Percentiles returns p50, p95, and p99 latency in milliseconds.
func (h LatencyHistogram) Percentiles() LatencyPercentiles {
	if h.IsEmpty() {
		return LatencyPercentiles{}
	}
	return LatencyPercentiles{
		P50Ms: h.Percentile(0.50),
		P95Ms: h.Percentile(0.95),
		P99Ms: h.Percentile(0.99),
	}
}

// Distribution returns the labeled bin counts for UI histogram visualization.
func (h LatencyHistogram) Distribution() []LatencyBin {
	out := make([]LatencyBin, LatencyBinCount)
	for i := range LatencyBinCount {
		out[i] = LatencyBin{
			Label: LatencyBinLabels[i],
			LeMs:  LatencyBinUpperMs[i],
			Count: int64(h[i]),
		}
	}
	return out
}

func latencyBinIndex(ms float64) int {
	for i := 0; i < LatencyBinCount-1; i++ {
		if ms < float64(LatencyBinUpperMs[i]) {
			return i
		}
	}
	return LatencyBinCount - 1
}
