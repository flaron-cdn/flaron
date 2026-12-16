package pipeline

import "sync"

// bodyCaptureBuffer is an opt-in capped buffer that collects a copy of the
// response body as it is written to the downstream writer. It is allocated
// only when WithBodyCapture is called for the current request.
type bodyCaptureBuffer struct {
	mu     sync.Mutex
	buf    []byte
	limit  int
	capped bool
}

func newBodyCaptureBuffer(limit int) *bodyCaptureBuffer {
	if limit < 0 {
		limit = 0
	}
	return &bodyCaptureBuffer{
		buf:   make([]byte, 0, initialCapacity(limit)),
		limit: limit,
	}
}

func initialCapacity(limit int) int {
	const maxInitial = 64 * 1024
	if limit < maxInitial {
		return limit
	}
	return maxInitial
}

// tee appends bytes from p to the internal buffer, up to the configured
// limit. Once the limit is reached, further bytes are discarded and capped
// is set to true. tee never fails and never blocks the caller.
func (b *bodyCaptureBuffer) tee(p []byte) {
	if b == nil || len(p) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.capped {
		return
	}
	remaining := b.limit - len(b.buf)
	if remaining <= 0 {
		b.capped = true
		return
	}
	if len(p) <= remaining {
		b.buf = append(b.buf, p...)
		return
	}
	b.buf = append(b.buf, p[:remaining]...)
	b.capped = true
}

// snapshot returns a copy of the captured bytes and the capped flag.
func (b *bodyCaptureBuffer) snapshot() ([]byte, bool) {
	if b == nil {
		return nil, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.buf) == 0 {
		return nil, b.capped
	}
	out := make([]byte, len(b.buf))
	copy(out, b.buf)
	return out, b.capped
}

// WithBodyCapture enables response body capture for the given state, up to
// maxBytes. Subsequent calls increase the limit if the new limit is larger.
// When maxBytes <= 0, capture is disabled. Calling after the response body
// has begun streaming has no retroactive effect but subsequent writes will
// be captured.
func WithBodyCapture(state *State, maxBytes int) {
	if state == nil || maxBytes <= 0 {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.bodyCapture == nil {
		state.bodyCapture = newBodyCaptureBuffer(maxBytes)
		return
	}
	if maxBytes > state.bodyCapture.limit {
		state.bodyCapture.limit = maxBytes
	}
}
