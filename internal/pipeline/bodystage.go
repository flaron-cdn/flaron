package pipeline

// bodyStage is the per-request staging buffer that holds response bytes in
// buffering mode. Unlike bodyCaptureBuffer (which caps silently), bodyStage
// reports overflow explicitly so the router can fall back to streaming and
// the hook system can skip body hooks rather than hand them truncated input.
type bodyStage struct {
	buf       []byte
	limit     int
	overflown bool
}

// newBodyStage allocates a staging buffer with the given hard cap. The
// initial capacity is bounded so small responses do not pay for a large
// allocation that never gets used.
func newBodyStage(limit int) *bodyStage {
	if limit <= 0 {
		limit = DefaultBodyBufferLimit
	}
	return &bodyStage{
		buf:   make([]byte, 0, bodyStageInitialCap(limit)),
		limit: limit,
	}
}

func bodyStageInitialCap(limit int) int {
	const maxInitial = 64 * 1024
	if limit < maxInitial {
		return limit
	}
	return maxInitial
}

// append copies the supplied bytes into the buffer. It returns the number
// of bytes accepted and a flag indicating whether the buffer overflowed on
// this call (true means the write would have exceeded the cap; no bytes
// from p are appended on overflow). Once overflown, subsequent appends are
// rejected without copying.
func (b *bodyStage) append(p []byte) (int, bool) {
	if b == nil {
		return 0, false
	}
	if b.overflown {
		return 0, true
	}
	if len(p) == 0 {
		return 0, false
	}
	if len(b.buf)+len(p) > b.limit {
		b.overflown = true
		return 0, true
	}
	b.buf = append(b.buf, p...)
	return len(p), false
}

// set replaces the buffered bytes in place, rejecting the mutation if the
// replacement exceeds the cap. Used by snapshot.SetBody. Returns true when
// the replacement was accepted, false on oversize.
func (b *bodyStage) set(p []byte) bool {
	if b == nil {
		return false
	}
	if len(p) > b.limit {
		return false
	}
	if cap(b.buf) >= len(p) {
		b.buf = b.buf[:len(p)]
		copy(b.buf, p)
		return true
	}
	b.buf = append([]byte(nil), p...)
	return true
}

// bytes returns the staged body. Callers must not mutate the returned slice
// after drain completes; hooks running during drain may freely overwrite
// via set.
func (b *bodyStage) bytes() []byte {
	if b == nil {
		return nil
	}
	return b.buf
}

// len returns the current buffered byte count.
func (b *bodyStage) len() int {
	if b == nil {
		return 0
	}
	return len(b.buf)
}

// overflowed reports whether any write or set exceeded the cap.
func (b *bodyStage) overflowed() bool {
	if b == nil {
		return false
	}
	return b.overflown
}
