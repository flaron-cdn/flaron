package pipeline

import (
	"context"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

// stateKey is the unexported context key type for attaching a *State.
type stateKey struct{}

// State is the per-request pipeline state. It holds the hook registry,
// tracks which phases have drained, and owns the response snapshot. A
// zero State is not valid. Construct one via newState().
type State struct {
	mu sync.Mutex

	// hooks is the unsorted list of hooks registered for the request.
	// Both static and dynamic hooks live here. The list is sorted fresh
	// at the start of each phase drain.
	hooks []hookEntry

	// seq is the next dynamic hook sequence number. Incremented under mu.
	// Starts at 1 so that static hooks with seq 0..staticCount compare
	// strictly earlier in FIFO ordering.
	seq int

	// phasesDrained is the bitmask of phases that have drained. Hooks
	// cannot be registered against a phase that has already drained.
	phasesDrained Phase

	// currentGenerator is updated by MarkCurrent as middleware enter their
	// serving paths. On WriteHeader, the value at that instant is the
	// generator.
	currentGenerator string

	// bodyCapture, if non-nil, receives a copy of body bytes as they are
	// written. Allocated lazily by WithBodyCapture.
	bodyCapture *bodyCaptureBuffer

	// snap is the response snapshot shared with all hooks and the writer.
	snap *ResponseSnapshot

	// logger is inherited from the pipeline.
	logger *slog.Logger

	// metrics is inherited from the pipeline. Nil metrics is a no-op.
	metrics *Metrics

	// cleanupsDrained guards against double-running cleanups.
	cleanupsDrained bool

	// cleanups is the list of cleanup callbacks to run after PhaseResponseDone
	// has drained. Cleanups run in LIFO order so resources allocated last are
	// released first. Used by the corona middleware to defer wasm instance
	// teardown until any wasm-callback hooks have finished executing — the
	// instance must outlive the drain so hook closures can call into it.
	cleanups []func()

	// bodyHookCount is the number of PhaseResponseBody hooks registered for
	// this request. The response router reads it at WriteHeader time to
	// decide between streaming mode (zero body hooks, fast path) and
	// buffering mode (one or more body hooks, hold-and-release).
	bodyHookCount int

	// bodyBufferLimit is the hard cap for the body staging buffer in bytes,
	// inherited from the Pipeline at request start.
	bodyBufferLimit int

	// bodyMutable is true only while PhaseResponseBody drain is running.
	// Snapshot.SetBody checks this to reject late or early mutations.
	bodyMutable bool

	// bodyRegClosed becomes true when PhaseResponseHeaders starts draining.
	// After this point, new PhaseResponseBody hooks are rejected with
	// ErrHookPhaseDrained: the router has already committed to a buffering
	// or streaming mode and a late registration would never influence it.
	bodyRegClosed bool

	// bodyStage holds the response body while buffering mode is active.
	// Nil in streaming mode. Written by the router on body writes and read
	// by PhaseResponseBody hooks via snap.Body() and snap.SetBody.
	bodyStage *bodyStage
}

// hookEntry is the internal registry entry. It wraps the public Hook with
// bookkeeping fields needed for ordering and static/dynamic distinction.
type hookEntry struct {
	name     string
	owner    string
	phase    Phase
	priority int
	cond     Condition
	fn       HookFn
	seq      int
	isStatic bool
}

// newState constructs a State for a new request.
func newState(r *http.Request, logger *slog.Logger, metrics *Metrics, bodyBufferLimit int) *State {
	snap := &ResponseSnapshot{
		request:   r,
		headers:   make(http.Header),
		status:    http.StatusOK,
		startTime: time.Now(),
	}
	s := &State{
		snap:            snap,
		seq:             1,
		logger:          logger,
		metrics:         metrics,
		bodyBufferLimit: bodyBufferLimit,
	}
	snap.state = s
	return s
}

// FromContext returns the pipeline state attached to ctx, or nil if none.
func FromContext(ctx context.Context) *State {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(stateKey{}).(*State)
	return s
}

// withState returns a context carrying the state value.
func withState(ctx context.Context, s *State) context.Context {
	return context.WithValue(ctx, stateKey{}, s)
}

// MarkCurrent records that the named middleware is handling the request.
// Called by each generating middleware (Corona, Nebula, Cache hit, Proxy)
// just before it writes status or delegates to the next layer. The value
// captured at the moment of WriteHeader becomes the generator label.
func (s *State) MarkCurrent(name string) {
	if s == nil || name == "" {
		return
	}
	s.mu.Lock()
	s.currentGenerator = name
	s.mu.Unlock()
}

// RegisterHook adds a hook to the registry for this request. It validates
// the hook definition and rejects registration against phases that have
// already drained.
//
// Concurrency: hooks may be registered from within a running hook for a
// phase that has not yet drained. The registry is guarded by a mutex so
// callers do not need to synchronise externally.
func (s *State) RegisterHook(h Hook) error {
	if s == nil {
		return ErrStateNil
	}
	if h.Name == "" {
		return ErrHookNameEmpty
	}
	if h.Owner == "" {
		return ErrHookOwnerEmpty
	}
	if h.Fn == nil {
		return ErrHookFnNil
	}
	if h.Phase != PhaseResponseHeaders && h.Phase != PhaseResponseBody && h.Phase != PhaseResponseDone {
		return ErrHookPhaseInvalid
	}
	if h.Priority < 0 || h.Priority > 99 {
		return ErrHookPriorityOutOfRange
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.phasesDrained&h.Phase != 0 {
		return ErrHookPhaseDrained
	}
	if h.Phase == PhaseResponseBody && s.bodyRegClosed {
		return ErrHookPhaseDrained
	}

	entry := hookEntry{
		name:     h.Name,
		owner:    h.Owner,
		phase:    h.Phase,
		priority: h.Priority,
		cond:     h.Cond,
		fn:       h.Fn,
		seq:      s.seq,
		isStatic: false,
	}
	s.seq++
	s.hooks = append(s.hooks, entry)
	if h.Phase == PhaseResponseBody {
		s.bodyHookCount++
	}

	if s.metrics != nil {
		s.metrics.Registered.WithLabelValues(
			h.Owner, h.Name, h.Phase.String(), strconv.Itoa(h.Priority),
		).Inc()
	}
	return nil
}

// AddCleanup registers a callback that runs after PhaseResponseDone has
// drained for this request. Cleanups run in LIFO order under panic
// recovery so a faulty cleanup cannot abort sibling teardown. Used by
// resource owners (such as the corona middleware) that need to defer
// teardown of resources hooks may still be holding references to.
//
// Cleanups never run twice. Calling AddCleanup after cleanups have
// already run is a no-op — the callback is dropped on the floor.
func (s *State) AddCleanup(fn func()) {
	if s == nil || fn == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleanupsDrained {
		return
	}
	s.cleanups = append(s.cleanups, fn)
}

// runCleanups executes registered cleanup callbacks in LIFO order under
// panic containment. Called by Pipeline.Handler after PhaseResponseDone
// has drained. Marks the state as drained so subsequent AddCleanup calls
// become no-ops rather than leaking callbacks past the request lifetime.
func (s *State) runCleanups() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.cleanupsDrained {
		s.mu.Unlock()
		return
	}
	s.cleanupsDrained = true
	cleanups := s.cleanups
	s.cleanups = nil
	s.mu.Unlock()

	for i := len(cleanups) - 1; i >= 0; i-- {
		fn := cleanups[i]
		func() {
			defer func() {
				if p := recover(); p != nil {
					s.logger.Error("pipeline cleanup panic", "panic", p)
				}
			}()
			fn()
		}()
	}
}

// addStatic inserts a static hook entry (reserved for Pipeline chain setup).
// Static hooks have deterministic insertion sequence assigned by the
// pipeline so that they sort earlier than dynamic hooks at the same
// priority.
func (s *State) addStatic(e hookEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hooks = append(s.hooks, e)
	if e.phase == PhaseResponseBody {
		s.bodyHookCount++
	}
	if s.metrics != nil {
		s.metrics.Registered.WithLabelValues(
			e.owner, e.name, e.phase.String(), strconv.Itoa(e.priority),
		).Inc()
	}
}

// drainPhase runs every hook registered for phase in sorted order. Hooks
// are taken under lock (lock released before executing), so new hooks
// registered by a running hook for a different phase land in the list but
// do not affect the current drain. After drain, the phase is marked as
// drained to prevent further registration.
func (s *State) drainPhase(phase Phase) {
	if s == nil {
		return
	}
	start := time.Now()

	s.mu.Lock()
	if s.phasesDrained&phase != 0 {
		s.mu.Unlock()
		return
	}

	if phase == PhaseResponseHeaders && s.snap.generator == "" {
		s.snap.generator = s.currentGenerator
	}

	if phase == PhaseResponseHeaders {
		s.bodyRegClosed = true
	}

	if phase == PhaseResponseBody {
		s.bodyMutable = true
	}

	selected := make([]hookEntry, 0, len(s.hooks))
	for _, h := range s.hooks {
		if h.phase == phase {
			selected = append(selected, h)
		}
	}
	s.phasesDrained |= phase
	s.snap.failedHooks = s.snap.failedHooks[:0]
	s.mu.Unlock()

	sortHooks(selected)

	if phase == PhaseResponseHeaders && s.metrics != nil && s.snap.generator != "" {
		s.metrics.Generator.WithLabelValues(s.snap.generator).Inc()
	}

	for i := range selected {
		s.runHook(&selected[i])
	}

	if phase == PhaseResponseBody {
		s.mu.Lock()
		s.bodyMutable = false
		s.mu.Unlock()
	}

	if s.metrics != nil {
		s.metrics.DrainDuration.WithLabelValues(phase.String()).
			Observe(time.Since(start).Seconds())
	}
}

// runHook executes a single hook entry with panic containment. Panics are
// logged, counted, and recorded on the snapshot's failedHooks list. Errors
// are logged and counted. Neither panic nor error halts drain.
func (s *State) runHook(h *hookEntry) {
	defer func() {
		if p := recover(); p != nil {
			s.logger.Error("pipeline hook panic",
				"hook", h.name,
				"owner", h.owner,
				"phase", h.phase.String(),
				"panic", p,
			)
			if s.metrics != nil {
				s.metrics.Panics.WithLabelValues(h.owner, h.name, h.phase.String()).Inc()
			}
			s.mu.Lock()
			s.snap.failedHooks = append(s.snap.failedHooks, h.name)
			s.mu.Unlock()
		}
	}()

	if h.cond != nil && !h.cond(s.snap) {
		if s.metrics != nil {
			s.metrics.Skipped.WithLabelValues(h.owner, h.name, h.phase.String()).Inc()
		}
		return
	}

	start := time.Now()
	err := h.fn(s.snap)
	if s.metrics != nil {
		s.metrics.Duration.WithLabelValues(h.owner, h.name, h.phase.String()).
			Observe(time.Since(start).Seconds())
		s.metrics.Fired.WithLabelValues(h.owner, h.name, h.phase.String()).Inc()
	}
	if err != nil {
		s.logger.Warn("pipeline hook error",
			"hook", h.name,
			"owner", h.owner,
			"phase", h.phase.String(),
			"error", err,
		)
		if s.metrics != nil {
			s.metrics.Errors.WithLabelValues(h.owner, h.name, h.phase.String()).Inc()
		}
		s.mu.Lock()
		s.snap.failedHooks = append(s.snap.failedHooks, h.name)
		s.mu.Unlock()
	}
}

// sortHooks orders hooks by priority (lower first), then static-before-
// dynamic at the same priority, then by tie-breaking rule:
//
//	priority < 50: FIFO (lower seq first)
//	priority >= 50: FILO (higher seq first)
//
// Static hooks always tie-break FIFO among themselves regardless of the
// priority bucket, so that chain-build order is stable and deterministic.
func sortHooks(h []hookEntry) {
	sort.SliceStable(h, func(i, j int) bool {
		a, b := h[i], h[j]
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		if a.isStatic != b.isStatic {
			return a.isStatic
		}
		if a.isStatic && b.isStatic {
			return a.seq < b.seq
		}
		if a.priority < 50 {
			return a.seq < b.seq
		}
		return a.seq > b.seq
	})
}
