package pipeline

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// ErrBodyTooLarge is returned by SetBody when the replacement body exceeds
// the per-request staging buffer cap. Hooks that attempt oversize mutation
// should treat the error as non-fatal and either fall back to a smaller
// transform or leave the body untouched; the router will still deliver the
// pre-mutation body in that case.
var ErrBodyTooLarge = errors.New("pipeline: body exceeds staging buffer limit")

// ErrBodyNotMutable is returned by SetBody when called outside the
// PhaseResponseBody drain window. Only body-phase hooks may mutate the body.
var ErrBodyNotMutable = errors.New("pipeline: body is not mutable outside PhaseResponseBody")

// ResponseSnapshot is the read/write surface hooks use to observe and mutate
// the response at a phase boundary. Instances are created per request and
// reused across phases within that request.
type ResponseSnapshot struct {
	request     *http.Request
	headers     http.Header
	status      int
	bodyWritten int64
	bodyCapture *bodyCaptureBuffer
	generator   string
	startTime   time.Time
	failedHooks []string

	// state is the owning pipeline state. Set by newState so snapshot methods
	// can reach bodyStage, bodyMutable, and bodyBufferLimit without
	// duplicating the fields. Unset snapshots (constructed for tests outside
	// the pipeline) fall back to legacy behaviour.
	state *State
}

// Request returns the inbound request. Mutation is not supported; hooks
// should treat the returned value as read-only.
func (s *ResponseSnapshot) Request() *http.Request {
	return s.request
}

// Headers returns the response header map. At PhaseResponseHeaders hooks
// may mutate this map; at PhaseResponseDone mutation has no effect on the
// client because headers are already flushed.
func (s *ResponseSnapshot) Headers() http.Header {
	return s.headers
}

// Status returns the HTTP status code that will be (or was) written.
func (s *ResponseSnapshot) Status() int {
	return s.status
}

// SetStatus overrides the status code. Only effective at PhaseResponseHeaders
// before the header has been flushed to the client.
func (s *ResponseSnapshot) SetStatus(code int) {
	s.status = code
}

// BodyBytesWritten returns the number of body bytes written so far. At
// PhaseResponseHeaders this is always zero. At PhaseResponseDone this is
// the final body length as seen by the writer.
func (s *ResponseSnapshot) BodyBytesWritten() int64 {
	return s.bodyWritten
}

// Body returns the response body visible to hooks. In buffering mode (at
// least one PhaseResponseBody hook registered) the returned slice is the
// current staging buffer contents, reflecting any prior SetBody mutations
// in the same drain. In streaming mode (no body hooks) the returned slice
// is the bodyCapture contents when WithBodyCapture was enabled, else nil.
// The second return is true when the returned bytes are known to be
// truncated relative to the bytes the client saw (only possible via the
// bodyCapture path or after a staging overflow).
func (s *ResponseSnapshot) Body() ([]byte, bool) {
	if s.state != nil {
		s.state.mu.Lock()
		stage := s.state.bodyStage
		s.state.mu.Unlock()
		if stage != nil {
			return stage.bytes(), stage.overflowed()
		}
	}
	if s.bodyCapture == nil {
		return nil, false
	}
	return s.bodyCapture.snapshot()
}

// SetBody replaces the response body with b. Valid only during the
// PhaseResponseBody drain window; calls outside that window return
// ErrBodyNotMutable. Replacements larger than the staging buffer cap
// return ErrBodyTooLarge, and the body is left unchanged. On success
// bodyWritten is reset to the new length so PhaseResponseDone hooks see
// the final size. The Content-Length header is recomputed by the router
// at flush time; hooks do not need to update it.
func (s *ResponseSnapshot) SetBody(b []byte) error {
	if s.state == nil {
		return ErrBodyNotMutable
	}
	s.state.mu.Lock()
	mutable := s.state.bodyMutable
	stage := s.state.bodyStage
	s.state.mu.Unlock()
	if !mutable {
		return ErrBodyNotMutable
	}
	if stage == nil {
		return ErrBodyNotMutable
	}
	if !stage.set(b) {
		return ErrBodyTooLarge
	}
	s.bodyWritten = int64(len(b))
	return nil
}

// BodyLimit returns the per-request staging buffer cap in bytes. Returns
// zero when no staging buffer is allocated (streaming mode or no state).
func (s *ResponseSnapshot) BodyLimit() int {
	if s.state == nil {
		return 0
	}
	return s.state.bodyBufferLimit
}

// BodyMutable reports whether SetBody is accepted right now. True only
// during the PhaseResponseBody drain window.
func (s *ResponseSnapshot) BodyMutable() bool {
	if s.state == nil {
		return false
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	return s.state.bodyMutable
}

// BodyCapped reports whether the captured body reached the capture limit.
// Useful for hooks that want to reject cache writes of truncated bodies.
func (s *ResponseSnapshot) BodyCapped() bool {
	if s.bodyCapture == nil {
		return false
	}
	s.bodyCapture.mu.Lock()
	defer s.bodyCapture.mu.Unlock()
	return s.bodyCapture.capped
}

// Generator returns the name of the middleware that produced the response.
// The generator is identified by the last middleware to call MarkCurrent
// before WriteHeader, or "proxy" when the request fell through to the
// origin proxy. Returns an empty string if no generator was recorded.
func (s *ResponseSnapshot) Generator() string {
	return s.generator
}

// FailedHooks returns the names of hooks that panicked or returned errors
// during the current drain. Cleared at the start of each phase drain.
func (s *ResponseSnapshot) FailedHooks() []string {
	return s.failedHooks
}

// ContentType returns the response content type, stripped of charset and
// other parameters. Returns empty string when the header is absent.
func (s *ResponseSnapshot) ContentType() string {
	v := s.headers.Get("Content-Type")
	if v == "" {
		return ""
	}
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// Elapsed returns the time since the request entered the pipeline.
func (s *ResponseSnapshot) Elapsed() time.Duration {
	if s.startTime.IsZero() {
		return 0
	}
	return time.Since(s.startTime)
}
