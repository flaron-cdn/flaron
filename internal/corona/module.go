package corona

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// CompiledFlare holds a pre-compiled Wasm module and its instance pool.
type CompiledFlare struct {
	config     *FlareConfig
	compiled   wazero.CompiledModule
	wazRuntime wazero.Runtime
	memPages   uint32
	pool       chan *flareInstance
	sem        chan struct{} // per-flare concurrency limiter
	logger     *slog.Logger
	active     atomic.Int64
	closed     atomic.Bool
}

// flareInstance is a single Wasm module instance ready for invocation.
type flareInstance struct {
	mod       api.Module
	createdAt time.Time
}

// Invoke executes handle_request on a pooled Wasm instance.
// The caller must have already acquired the global semaphore.
func (cf *CompiledFlare) Invoke(ctx context.Context, req *http.Request, invCtx *InvocationContext) (result *ExecutionResult, err error) {
	if cf.closed.Load() {
		return nil, fmt.Errorf("corona: flare %q is closed", cf.config.Name)
	}

	// Per-flare concurrency check — released inline unless ownership is handed
	// off to PipelineState.AddCleanup for drain-time hooks.
	select {
	case cf.sem <- struct{}{}:
	default:
		return nil, ErrConcurrencyLimit
	}

	cf.active.Add(1)
	semHeld := true
	defer func() {
		if semHeld {
			<-cf.sem
			cf.active.Add(-1)
		}
	}()

	// Panic isolation — defence in depth beyond wazero's trap handling
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("corona: wasm panic recovered in %q: %v", cf.config.Name, r)
			cf.logger.Error("wasm panic", "panic", r)
		}
	}()

	durationMS := cf.config.Limits.MaxDurationMS
	if durationMS <= 0 {
		durationMS = 50
	}
	if durationMS > hardCapDurationMS {
		durationMS = hardCapDurationMS
	}

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(durationMS)*time.Millisecond)

	// cleanupDeferred is set true when teardown of (instance, cancel) is
	// handed off to a pipeline.State cleanup callback. The deferred
	// fallback at the bottom only fires when teardown has not been
	// handed off — i.e. for transform-mode and test-fixture callers that
	// run without a pipeline State on the InvocationContext.
	cleanupDeferred := false
	defer func() {
		if !cleanupDeferred {
			cancel()
		}
	}()

	inst, err := cf.getInstance(execCtx, invCtx)
	if err != nil {
		return nil, fmt.Errorf("corona: instantiate %q: %w", cf.config.Name, err)
	}

	// Stash the instance and the budget context on invCtx so the
	// register_response_hook host function can capture them into the hook
	// closure. They are read by the closure at drain time.
	invCtx.hookMod = inst.mod
	invCtx.hookExecCtx = execCtx

	result, err = cf.callHandleRequest(execCtx, inst, invCtx)

	if invCtx.PipelineState != nil {
		// Pipeline-resident invocation: keep the wasm instance alive past
		// Invoke return so any wasm-callback hooks the flare registered can
		// re-enter the same instance during PhaseResponseHeaders /
		// PhaseResponseDone drain. The cleanup runs after drain finishes.
		cleanupDeferred = true
		semHeld = false
		capturedInst := inst
		capturedCancel := cancel
		flareName := cf.config.Name
		logger := cf.logger
		invCtx.PipelineState.AddCleanup(func() {
			defer func() {
				<-cf.sem
				cf.active.Add(-1)
			}()
			closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer closeCancel()
			if closeErr := capturedInst.mod.Close(closeCtx); closeErr != nil {
				logger.Warn("corona: instance close after drain failed",
					"flare", flareName, "error", closeErr)
			}
			capturedCancel()
		})
		return result, err
	}

	// Inline teardown — re-instantiation from compiled module ensures
	// memory zeroing between invocations (security requirement 1.4).
	_ = inst.mod.Close(execCtx)

	return result, err
}

// DispatchTransform prepares a flare for transform-mode execution. Unlike
// Invoke, DispatchTransform does not call handle_request. The compiled
// module is instantiated, stashed on the InvocationContext, and a
// PhaseResponseBody hook is registered against the pipeline state. At
// drain time the hook re-enters the same instance and calls the flare's
// handle_response export, which mutates the origin response through the
// resp_* host functions.
//
// Preconditions:
//   - The caller must have already acquired the global semaphore via
//     Runtime.AcquireGlobal.
//   - invCtx.PipelineState must be non-nil; without an active pipeline
//     there is nowhere to register the drain-time hook.
//
// Instance lifetime is handed off to state.AddCleanup so the wasm module
// stays alive past DispatchTransform return until drain has completed.
// On any error the instance is closed inline before returning.
func (cf *CompiledFlare) DispatchTransform(ctx context.Context, req *http.Request, invCtx *InvocationContext) (err error) {
	if cf.closed.Load() {
		return fmt.Errorf("corona: flare %q is closed", cf.config.Name)
	}
	if invCtx == nil || invCtx.PipelineState == nil {
		return fmt.Errorf("corona: transform dispatch requires an active pipeline state")
	}

	// Per-flare concurrency check — held through drain-time hook execution
	// via PipelineState.AddCleanup so MaxConcurrent is enforced end-to-end.
	select {
	case cf.sem <- struct{}{}:
	default:
		return ErrConcurrencyLimit
	}

	cf.active.Add(1)
	semHeld := true
	defer func() {
		if semHeld {
			<-cf.sem
			cf.active.Add(-1)
		}
	}()

	// Panic isolation — defence in depth beyond wazero's trap handling.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("corona: wasm panic recovered in transform %q: %v", cf.config.Name, r)
			cf.logger.Error("wasm panic", "panic", r)
		}
	}()

	budgetMS := cf.config.Limits.MaxDurationMS
	if budgetMS <= 0 {
		budgetMS = 50
	}
	if budgetMS > hardCapDurationMS {
		budgetMS = hardCapDurationMS
	}

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(budgetMS)*time.Millisecond)

	// cleanupDeferred is set true when teardown of (instance, cancel) is
	// handed off to state.AddCleanup. Until then the inline defer below
	// owns it so an early error path does not leak.
	cleanupDeferred := false
	defer func() {
		if !cleanupDeferred {
			cancel()
		}
	}()

	inst, err := cf.getInstance(execCtx, invCtx)
	if err != nil {
		return fmt.Errorf("corona: instantiate transform %q: %w", cf.config.Name, err)
	}

	// Validate the handle_response export up-front so typos fail loudly
	// at admission rather than silently no-op'ing on the drain path.
	if fn := inst.mod.ExportedFunction("handle_response"); fn == nil {
		_ = inst.mod.Close(execCtx)
		return fmt.Errorf("corona: transform flare %q does not export handle_response", cf.config.Name)
	}

	// Stash the instance and budget context on invCtx so host functions
	// that need the live module (e.g. register_response_body_hook called
	// reentrantly from within handle_response) can reach it.
	invCtx.hookMod = inst.mod
	invCtx.hookExecCtx = execCtx

	flareName := cf.config.Name
	logger := cf.logger
	capturedIC := invCtx
	capturedBudgetMS := budgetMS

	err = invCtx.PipelineState.RegisterHook(pipeline.Hook{
		Name:     "transform:" + flareName,
		Owner:    "flare:" + flareName,
		Phase:    pipeline.PhaseResponseBody,
		Priority: 60,
		Fn: func(snap *pipeline.ResponseSnapshot) error {
			if capturedIC.hookMod == nil {
				return nil
			}
			fn := capturedIC.hookMod.ExportedFunction("handle_response")
			if fn == nil {
				logger.Warn("corona: transform hook export missing at drain",
					"flare", flareName)
				return nil
			}

			// Fresh per-hook budget — sharing the original execCtx
			// would leave the hook dead on arrival because the
			// terminal handler has already burned most of the budget
			// buffering the origin response before the drain fires.
			cctx, ccancel := context.WithTimeout(
				WithInvocationContext(context.Background(), capturedIC),
				time.Duration(capturedBudgetMS)*time.Millisecond,
			)
			defer ccancel()

			capturedIC.InHook = true
			capturedIC.HookSnap = snap
			defer func() {
				capturedIC.InHook = false
				capturedIC.HookSnap = nil
			}()

			if _, callErr := fn.Call(cctx); callErr != nil {
				logger.Warn("corona: transform hook wasm call failed",
					"flare", flareName, "error", callErr)
				return callErr
			}
			return nil
		},
	})
	if err != nil {
		_ = inst.mod.Close(execCtx)
		return fmt.Errorf("corona: register transform hook for %q: %w", cf.config.Name, err)
	}

	// Hand off instance + context teardown to pipeline drain finalization.
	// The cleanup fires after PhaseResponseDone has drained, which is
	// guaranteed to be after PhaseResponseBody and therefore after the
	// hook has had its chance to run.
	cleanupDeferred = true
	semHeld = false
	capturedInst := inst
	capturedCancel := cancel
	invCtx.PipelineState.AddCleanup(func() {
		defer func() {
			<-cf.sem
			cf.active.Add(-1)
		}()
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer closeCancel()
		if closeErr := capturedInst.mod.Close(closeCtx); closeErr != nil {
			logger.Warn("corona: transform instance close after drain failed",
				"flare", flareName, "error", closeErr)
		}
		capturedCancel()
	})

	return nil
}

// getInstance creates a fresh module instance from the compiled module.
// Each invocation gets a clean instance — no pooled reuse of instances
// to guarantee memory zeroing between requests (security 1.4).
func (cf *CompiledFlare) getInstance(ctx context.Context, invCtx *InvocationContext) (*flareInstance, error) {
	modCfg := wazero.NewModuleConfig().
		WithName("").
		WithStartFunctions("_start", "_initialize").
		WithStdout(invCtx.stdout).
		WithStderr(invCtx.stderr)

	for k, v := range cf.config.Env {
		modCfg = modCfg.WithEnv(k, v)
	}

	mod, err := cf.wazRuntime.InstantiateModule(ctx, cf.compiled, modCfg)
	if err != nil {
		return nil, fmt.Errorf("instantiate: %w", err)
	}

	return &flareInstance{
		mod:       mod,
		createdAt: time.Now(),
	}, nil
}

func (cf *CompiledFlare) callHandleRequest(ctx context.Context, inst *flareInstance, invCtx *InvocationContext) (*ExecutionResult, error) {
	handleReq := inst.mod.ExportedFunction("handle_request")
	if handleReq == nil {
		return nil, fmt.Errorf("corona: flare %q does not export handle_request", cf.config.Name)
	}

	// Write request data into guest memory via the invocation context
	if err := invCtx.writeRequestToGuest(inst.mod); err != nil {
		return nil, fmt.Errorf("corona: write request to guest: %w", err)
	}

	results, err := handleReq.Call(ctx)
	if err != nil {
		return nil, fmt.Errorf("corona: handle_request call: %w", err)
	}

	return invCtx.readResponseFromGuest(inst.mod, results)
}

// Config returns the flare configuration.
func (cf *CompiledFlare) Config() *FlareConfig {
	return cf.config
}

// ActiveCount returns the number of currently executing instances.
func (cf *CompiledFlare) ActiveCount() int64 {
	return cf.active.Load()
}

// Close shuts down the compiled flare and all pooled instances.
func (cf *CompiledFlare) Close(ctx context.Context) {
	if !cf.closed.CompareAndSwap(false, true) {
		return
	}
	close(cf.pool)
	for inst := range cf.pool {
		_ = inst.mod.Close(ctx)
	}
	_ = cf.compiled.Close(ctx)
	_ = cf.wazRuntime.Close(ctx)
}
