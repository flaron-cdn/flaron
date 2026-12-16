package plasma

import (
	"sync"
	"time"
)

// HLC is a Hybrid Logical Clock that combines wall-clock time with a logical
// counter. It guarantees:
//   - Operations on the same node are totally ordered
//   - Operations across nodes have consistent ordering even with clock skew
//   - No two operations share the same HLC timestamp
type HLC struct {
	mu      sync.Mutex
	wallNow func() int64 // injectable for testing; returns unix millis
	lastPT  int64        // physical time component (milliseconds)
	lastLC  int64        // logical counter component
}

// NewHLC creates a new Hybrid Logical Clock.
func NewHLC() *HLC {
	return &HLC{
		wallNow: func() int64 { return time.Now().UnixMilli() },
	}
}

// Now returns a new HLC timestamp that is guaranteed to be greater than
// any previously returned timestamp on this node, and greater than any
// timestamp observed via Witness.
func (h *HLC) Now() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()

	pt := h.wallNow()

	if pt > h.lastPT {
		h.lastPT = pt
		h.lastLC = 0
	} else {
		h.lastLC++
	}

	return h.encode(h.lastPT, h.lastLC)
}

// Witness updates the HLC after observing a remote timestamp.
// The next call to Now() will return a timestamp greater than both the
// local clock and the witnessed remote timestamp.
func (h *HLC) Witness(remote int64) {
	h.mu.Lock()
	defer h.mu.Unlock()

	remotePT, remoteLC := h.decode(remote)
	pt := h.wallNow()

	if pt > h.lastPT && pt > remotePT {
		h.lastPT = pt
		h.lastLC = 0
	} else if remotePT > h.lastPT {
		h.lastPT = remotePT
		h.lastLC = remoteLC + 1
	} else if h.lastPT > remotePT {
		h.lastLC++
	} else {
		if remoteLC > h.lastLC {
			h.lastLC = remoteLC + 1
		} else {
			h.lastLC++
		}
	}
}

// State returns the current HLC state for persistence.
func (h *HLC) State() (physicalTime int64, logicalCounter int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastPT, h.lastLC
}

// Restore sets the HLC state from persisted values, advancing to at least
// the current wall clock.
func (h *HLC) Restore(physicalTime, logicalCounter int64) {
	h.mu.Lock()
	defer h.mu.Unlock()

	pt := h.wallNow()
	if physicalTime > pt {
		h.lastPT = physicalTime
		h.lastLC = logicalCounter
	} else if pt > physicalTime {
		h.lastPT = pt
		h.lastLC = 0
	} else {
		h.lastPT = pt
		h.lastLC = logicalCounter
	}
}

// encode packs physical time and logical counter into a single int64.
// Physical time uses the upper 44 bits (millisecond precision, good until ~2527).
// Logical counter uses the lower 20 bits (max 1,048,575 ops per millisecond).
func (h *HLC) encode(pt, lc int64) int64 {
	return (pt << 20) | (lc & 0xFFFFF)
}

func (h *HLC) decode(ts int64) (int64, int64) {
	pt := ts >> 20
	lc := ts & 0xFFFFF
	return pt, lc
}
