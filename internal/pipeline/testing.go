package pipeline

import (
	"context"
	"log/slog"
	"net/http"
)

// WithStateForTest attaches a *State to ctx using the package-private
// context key. Tests in sibling packages (corona, nebula) use this to
// simulate a request carrying a pipeline state without going through
// Pipeline.Handler.
//
// Test-only: never call from production code.
func WithStateForTest(ctx context.Context, s *State) context.Context {
	return withState(ctx, s)
}

// NewStateForTest constructs a *State suitable for unit tests in other
// packages that need to register hooks, drive drains, or inspect the
// response snapshot without going through a full Pipeline.Handler.
//
// The returned state uses a quiet logger, no metrics, and the default
// body buffer limit. The embedded snapshot is wired to the state so
// Snapshot.Body() / SetBody() work under buffering mode. The staging
// buffer is pre-allocated so body-phase mutation can run without the
// router committing buffering mode first.
//
// This helper is intentionally exported so it can be used from tests in
// sibling packages (for example internal/corona tests that drive the
// register_response_body_hook host function). It must not be used from
// non-test code.
func NewStateForTest(r *http.Request) *State {
	s := newState(r, slog.Default(), nil, DefaultBodyBufferLimit)
	s.bodyStage = newBodyStage(s.bodyBufferLimit)
	return s
}

// NewBodySnapshotForTest constructs a *ResponseSnapshot backed by a
// minimal state with a pre-populated staging buffer. Useful for tests
// that want to exercise body-phase hook logic without running the full
// pipeline drain.
//
// The resulting snapshot accepts SetBody and reports BodyMutable() true
// so hook closures under test see the same contract as they would at
// drain time. Test-only: never call from production code.
func NewBodySnapshotForTest(headers http.Header, status int, body []byte, limit int) *ResponseSnapshot {
	if headers == nil {
		headers = make(http.Header)
	}
	if limit <= 0 {
		limit = DefaultBodyBufferLimit
	}
	s := &State{
		logger:          slog.Default(),
		bodyBufferLimit: limit,
		bodyMutable:     true,
		bodyStage:       newBodyStage(limit),
	}
	s.bodyStage.append(body)
	snap := &ResponseSnapshot{
		headers: headers,
		status:  status,
		state:   s,
	}
	s.snap = snap
	return snap
}

// HooksForTest returns a copy of the registered hooks as public Hook
// structs. The copy is detached from the internal registry so callers
// may inspect or invoke the Fn field without holding the state lock.
// Intended for tests in other packages that want to assert which hooks
// were registered.
func (s *State) HooksForTest() []Hook {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Hook, 0, len(s.hooks))
	for _, h := range s.hooks {
		out = append(out, Hook{
			Name:     h.name,
			Owner:    h.owner,
			Phase:    h.phase,
			Priority: h.priority,
			Cond:     h.cond,
			Fn:       h.fn,
		})
	}
	return out
}

// DrainPhaseForTest exposes drainPhase to tests in other packages so they
// can trigger a phase drain without constructing a full Pipeline.Handler.
func (s *State) DrainPhaseForTest(phase Phase) {
	s.drainPhase(phase)
}

// SnapshotForTest returns the internal ResponseSnapshot so tests can
// observe or seed state between drains.
func (s *State) SnapshotForTest() *ResponseSnapshot {
	if s == nil {
		return nil
	}
	return s.snap
}
