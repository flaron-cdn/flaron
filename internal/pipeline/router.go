package pipeline

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"strconv"

	"github.com/flaron-cdn/flaron/internal/httputil"
)

// responseRouter wraps an http.ResponseWriter and drains PhaseResponseHeaders
// on the first write. In streaming mode it tees body bytes into the state's
// body capture buffer and flushes directly to the inner writer. In
// buffering mode (when at least one PhaseResponseBody hook is registered)
// it holds the status, headers, and body in a per-request staging buffer
// until the wrapped handler returns, then drains the body phase and
// flushes the (possibly mutated) response in one sealed sequence.
type responseRouter struct {
	inner       http.ResponseWriter
	state       *State
	wroteHeader bool

	// buffering is set at WriteHeader time when state.bodyHookCount > 0.
	// Once committed, the router stays in buffering mode until finish()
	// flushes the staged response (or an overflow switches it back to
	// streaming mid-response).
	buffering bool

	// heldStatus is the status code captured at WriteHeader time in
	// buffering mode. It is flushed to the inner writer at finish() time
	// after body hooks have had a chance to mutate state.snap.status.
	heldStatus int

	// overflowed is set to true once the staging buffer rejected a write
	// because the incoming bytes would have exceeded the cap. After
	// overflow, subsequent Write calls bypass the stage and stream
	// directly through the inner writer. Body hooks are skipped because
	// they would have seen a truncated body.
	overflowed bool

	// headerFlushed records whether the inner WriteHeader has been called.
	// In streaming mode this is set on the first WriteHeader. In buffering
	// mode it is set during finish() (or during the overflow flush).
	headerFlushed bool
}

func newResponseRouter(w http.ResponseWriter, s *State) *responseRouter {
	return &responseRouter{inner: w, state: s}
}

// Header exposes the inner header map. Hooks at PhaseResponseHeaders can
// mutate this map via snap.Headers() since the snapshot is initialised
// from the same map before drain.
func (r *responseRouter) Header() http.Header {
	return r.inner.Header()
}

func (r *responseRouter) WriteHeader(code int) {
	if r.wroteHeader {
		return
	}
	r.wroteHeader = true

	// Promote the inner header map into the snapshot so hooks can mutate
	// it. The snapshot and the writer share the same map, so any mutation
	// during drain is reflected on the wire.
	r.state.snap.headers = r.inner.Header()
	r.state.snap.status = code

	r.state.mu.Lock()
	bodyHookCount := r.state.bodyHookCount
	r.state.mu.Unlock()

	ct := r.state.snap.headers.Get("Content-Type")
	isSSE := httputil.IsSSEContentType(ct)

	if bodyHookCount > 0 && !isSSE {
		r.buffering = true
		r.heldStatus = code
		r.state.mu.Lock()
		if r.state.bodyStage == nil {
			r.state.bodyStage = newBodyStage(r.state.bodyBufferLimit)
		}
		r.state.mu.Unlock()
	}

	r.state.drainPhase(PhaseResponseHeaders)

	if !r.buffering {
		// Streaming mode: flush status and headers immediately, exactly as
		// the v1 P1 path. Hooks may have rewritten the status.
		r.inner.WriteHeader(r.state.snap.status)
		r.headerFlushed = true
	}
}

func (r *responseRouter) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}

	if !r.buffering || r.overflowed {
		return r.streamWrite(p)
	}

	// Buffering mode: stage the bytes. On overflow, flush everything we
	// have and degrade to streaming for the remainder of the response.
	// bodyCapture is NOT teed during staging: the source of truth for
	// Body() is the staging buffer, and finish() tees the post-transform
	// final bytes so bodyCapture reflects what the client ultimately sees.
	n, overflow := r.state.bodyStage.append(p)
	if overflow {
		r.overflowed = true
		if err := r.flushOverflow(); err != nil {
			return 0, err
		}
		return r.streamWrite(p)
	}

	if n > 0 {
		r.state.snap.bodyWritten += int64(n)
	}
	return n, nil
}

// streamWrite writes directly to the inner writer, teeing into body
// capture when enabled. Used in streaming mode and for post-overflow
// fallback in buffering mode.
func (r *responseRouter) streamWrite(p []byte) (int, error) {
	n, err := r.inner.Write(p)
	if n > 0 {
		r.state.snap.bodyWritten += int64(n)
		if r.state.bodyCapture != nil {
			r.state.bodyCapture.tee(p[:n])
			r.state.snap.bodyCapture = r.state.bodyCapture
		}
	}
	return n, err
}

// flushOverflow releases the held status, headers, and already-staged
// bytes to the inner writer before the overflow write proceeds. Records
// the overflow on the pipeline metrics and emits a WARN log so operators
// can see the hook skip.
func (r *responseRouter) flushOverflow() error {
	if r.headerFlushed {
		return nil
	}
	if r.state.metrics != nil && r.state.metrics.BodyBufferOverflow != nil {
		label := "unknown"
		if r.state.snap.generator != "" {
			label = r.state.snap.generator
		}
		r.state.metrics.BodyBufferOverflow.WithLabelValues(label).Inc()
	}
	r.state.logger.Warn("pipeline: body buffer overflow, body hooks skipped",
		"limit", r.state.bodyBufferLimit,
		"generator", r.state.snap.generator,
	)

	r.inner.WriteHeader(r.heldStatus)
	r.headerFlushed = true
	staged := r.state.bodyStage.bytes()
	if len(staged) > 0 {
		n, err := r.inner.Write(staged)
		if n > 0 && r.state.bodyCapture != nil {
			r.state.bodyCapture.tee(staged[:n])
			r.state.snap.bodyCapture = r.state.bodyCapture
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// finish completes the response for buffering mode by draining the body
// phase, recomputing Content-Length, and flushing the final status, headers,
// and body to the inner writer. Invoked from the pipeline handler's defer
// just before PhaseResponseDone drains. In streaming mode it is a no-op.
// Safe to call more than once; subsequent calls are ignored.
func (r *responseRouter) finish() {
	if !r.buffering || r.headerFlushed {
		return
	}

	if !r.overflowed {
		r.state.drainPhase(PhaseResponseBody)

		final := r.state.bodyStage.bytes()
		r.state.snap.headers.Set("Content-Length", strconv.Itoa(len(final)))
		r.inner.WriteHeader(r.state.snap.status)
		r.headerFlushed = true
		if len(final) > 0 {
			n, _ := r.inner.Write(final)
			r.state.snap.bodyWritten = int64(n)
			if r.state.bodyCapture != nil && n > 0 {
				r.state.bodyCapture.tee(final[:n])
				r.state.snap.bodyCapture = r.state.bodyCapture
			}
		} else {
			r.state.snap.bodyWritten = 0
		}
		return
	}

	// Overflow drain: hooks are skipped but we still mark the body phase
	// as drained so Done hooks see consistent state.
	r.state.drainPhase(PhaseResponseBody)
}

// Flush implements http.Flusher. In streaming mode the request flushes
// through to the inner writer. In buffering mode a flush is suppressed
// because the staged response has not yet been sealed; draining mid-write
// would defeat body mutation.
func (r *responseRouter) Flush() {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	if r.buffering && !r.overflowed {
		return
	}
	if f, ok := r.inner.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack implements http.Hijacker for WebSocket/upgrade paths. When a
// handler hijacks, the pipeline considers the request to have bypassed
// the response drain: hooks relying on body capture or snap metadata must
// handle the absence of a completed drain. Hijack is incompatible with
// buffering mode and falls through only when the inner writer supports it.
func (r *responseRouter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := r.inner.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("pipeline: inner ResponseWriter is not an http.Hijacker")
	}
	return h.Hijack()
}

// Push implements http.Pusher when supported by the inner writer.
func (r *responseRouter) Push(target string, opts *http.PushOptions) error {
	if p, ok := r.inner.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

// Unwrap lets net/http's ResponseController reach the underlying writer
// for methods we do not explicitly forward.
func (r *responseRouter) Unwrap() http.ResponseWriter {
	return r.inner
}
