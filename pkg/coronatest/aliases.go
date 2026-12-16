package coronatest

import (
	"github.com/flaron-cdn/flaron/internal/corona"
)

// Re-exported corona types so external test consumers can construct flare
// configs and dispatch WS events without reaching into internal/corona.
//
// All type aliases — they ARE the internal types, just re-exposed under a
// stable, importable path. Adding new alias here is safe and additive.

type (
	// FlareConfig describes a deployed flare. Mirrors corona.FlareConfig.
	FlareConfig = corona.FlareConfig
	// FlareRoute matches a request method+path to a flare.
	FlareRoute = corona.FlareRoute
	// FlareMode controls how a flare interacts with the request pipeline.
	FlareMode = corona.FlareMode
	// ResourceLimits configures per-flare execution constraints.
	ResourceLimits = corona.ResourceLimits
	// ExecutionResult is the output of a single flare invocation.
	ExecutionResult = corona.ExecutionResult
	// WSEvent describes a single WebSocket lifecycle event.
	WSEvent = corona.WSEvent
	// WSEventType identifies the WebSocket event kind.
	WSEventType = corona.WSEventType
)

// Re-exported flare mode constants.
const (
	FlareModeIntercept = corona.FlareModeIntercept
	FlareModeTransform = corona.FlareModeTransform
	FlareModeObserver  = corona.FlareModeObserver
)

// Re-exported WS event type constants.
const (
	WSEventOpen    = corona.WSEventOpen
	WSEventMessage = corona.WSEventMessage
	WSEventClose   = corona.WSEventClose
)

// DefaultResourceLimits returns the default per-flare execution limits.
func DefaultResourceLimits() ResourceLimits {
	return corona.DefaultResourceLimits()
}
