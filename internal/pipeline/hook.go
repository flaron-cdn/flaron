// Package pipeline implements the response hook pipeline that sequences
// post-response processing across middlewares (WAF, Halo, Aurora, Corona,
// Nebula, Cache, Proxy) behind a single drain point.
package pipeline

import "errors"

// Phase identifies a point in the response lifecycle at which hooks drain.
// Phases are bitmask values so hooks can subscribe to one phase at a time
// and the state can track drained phases with a single uint8.
type Phase uint8

const (
	// PhaseResponseHeaders fires once, immediately before the first byte of
	// status and headers are written to the wire.
	PhaseResponseHeaders Phase = 1 << 0

	// PhaseResponseDone fires once, after the response body has been fully
	// written (or generator terminated). Used for cache writeback, metrics
	// rollups, flare post-response processing.
	PhaseResponseDone Phase = 1 << 1

	// PhaseResponseBody fires once, after the wrapped handler returns and
	// before any body byte leaves the router. Body hooks see the full
	// staged body via snap.Body() and may replace it via snap.SetBody.
	// Only fires when at least one body hook is registered; otherwise the
	// router stays in streaming mode and the drain is a no-op marker.
	PhaseResponseBody Phase = 1 << 2
)

// String returns the canonical label used in metrics, logs, and errors.
func (p Phase) String() string {
	switch p {
	case PhaseResponseHeaders:
		return "response_headers"
	case PhaseResponseBody:
		return "response_body"
	case PhaseResponseDone:
		return "response_done"
	default:
		return "unknown"
	}
}

// HookFn runs against a ResponseSnapshot. Returning an error is logged and
// counted, but never interrupts pipeline drain of subsequent hooks.
type HookFn func(snap *ResponseSnapshot) error

// Condition returns true if the hook should fire for the given snapshot.
// Nil conditions are treated as "always fire".
type Condition func(snap *ResponseSnapshot) bool

// Hook describes a unit of work registered against a phase.
type Hook struct {
	// Name is a short identifier used in metrics and logs. Must be non-empty.
	Name string

	// Owner identifies the subsystem that registered the hook ("cache",
	// "corona", "flare:domain.example.com"). Used in metrics labels.
	Owner string

	// Phase the hook subscribes to. Exactly one phase per hook.
	Phase Phase

	// Priority orders hook execution within a phase. Lower priorities run
	// first. Below 50: ties broken FIFO. At or above 50: ties broken FILO.
	// Convention: 0-49 infrastructure, 50-98 user-space, 99 reserved for
	// security headers.
	Priority int

	// Cond is an optional predicate. When nil, the hook always fires.
	Cond Condition

	// Fn is the hook body. Required.
	Fn HookFn
}

// Registration errors returned by State.RegisterHook.
var (
	ErrHookNameEmpty          = errors.New("pipeline: hook name is empty")
	ErrHookOwnerEmpty         = errors.New("pipeline: hook owner is empty")
	ErrHookFnNil              = errors.New("pipeline: hook fn is nil")
	ErrHookPhaseInvalid       = errors.New("pipeline: hook phase is invalid")
	ErrHookPhaseDrained       = errors.New("pipeline: hook phase has already drained")
	ErrHookPriorityOutOfRange = errors.New("pipeline: hook priority out of range")
	ErrStateNil               = errors.New("pipeline: state is nil")
)
