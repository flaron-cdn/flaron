package corona

import (
	"context"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// Knox security envelope for register_response_hook (see threat model 11.1):
//   - priority is clamped to [hookMinPriority, hookMaxPriority]; priority 99 is
//     reserved for the proxy security-headers static hook so flares cannot
//     override edge security headers
//   - per-invocation cap of hookMaxPerInvocation, including any nested
//     registrations made from inside a hook body (re-entrant tracking)
//   - flares may not set X-Flaron-* headers; those are reserved for edge use
const (
	hookMinPriority      = 50
	hookMaxPriority      = 98
	hookMaxPerInvocation = 16
	hookFlaronPrefix     = "X-Flaron-"
)

// Return codes for register_response_hook. Negative values signal failure to
// the guest; the SDK side maps them to language-native errors.
const (
	hookOK              int32 = 0
	hookErrNoState      int32 = -1
	hookErrPriority     int32 = -2
	hookErrCap          int32 = -3
	hookErrName         int32 = -4
	hookErrHeaderName   int32 = -5
	hookErrHeaderValue  int32 = -6
	hookErrRegister     int32 = -7
	hookErrReadGuest    int32 = -8
	hookErrFlareReserve int32 = -9

	// Return codes specific to register_response_body_hook. Reuse the shared
	// positive code (hookOK) and the generic cap/name/register/readGuest
	// codes so SDKs can share error mapping between variants.
	hookErrCallbackMissing int32 = -10 // export name does not exist on the flare module
	hookErrNoModule        int32 = -11 // invocation has no stashed wasm instance (should not happen outside tests)
)

// registerResponseHookOp registers a flaron/v1::register_response_hook host
// function. The flare-facing contract sets a single response header at the
// requested priority during PhaseResponseHeaders. The hook closure captures
// only the (name, value) pair the flare provides; it does not re-enter the
// wasm module, which keeps the lifetime model trivial and side-steps fuel
// accounting for nested wasm execution in v1.
//
// Signature:
//
//	register_response_hook(
//	  name_ptr i32, name_len i32,            // hook identifier
//	  priority i32,                           // [50, 98]
//	  hname_ptr i32, hname_len i32,           // header name
//	  hval_ptr i32, hval_len i32              // header value
//	) -> i32                                  // 0 = ok, negative = error code
func registerResponseHookOp(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = api.EncodeI32(hookErrNoState)
				return
			}

			namePtr := api.DecodeU32(stack[0])
			nameLen := api.DecodeU32(stack[1])
			priority := api.DecodeI32(stack[2])
			hnamePtr := api.DecodeU32(stack[3])
			hnameLen := api.DecodeU32(stack[4])
			hvalPtr := api.DecodeU32(stack[5])
			hvalLen := api.DecodeU32(stack[6])

			if ic.PipelineState == nil {
				stack[0] = api.EncodeI32(hookErrNoState)
				return
			}

			// Re-entrant safe: HookCount is per-invocation, mutated only by
			// this single goroutine because corona invocations are
			// goroutine-pinned. Nested register_response_hook calls made
			// from inside a fired hook body would also bump this counter
			// (the cap covers them too).
			if ic.HookCount >= hookMaxPerInvocation {
				stack[0] = api.EncodeI32(hookErrCap)
				return
			}

			if priority < hookMinPriority || priority > hookMaxPriority {
				stack[0] = api.EncodeI32(hookErrPriority)
				return
			}

			nameBytes, err := readFromGuest(mod, namePtr, nameLen)
			if err != nil {
				cfg.Logger.Error("corona: register_response_hook read name failed", "error", err)
				stack[0] = api.EncodeI32(hookErrReadGuest)
				return
			}
			name := strings.TrimSpace(string(nameBytes))
			if name == "" {
				stack[0] = api.EncodeI32(hookErrName)
				return
			}

			hnameBytes, err := readFromGuest(mod, hnamePtr, hnameLen)
			if err != nil {
				cfg.Logger.Error("corona: register_response_hook read header name failed", "error", err)
				stack[0] = api.EncodeI32(hookErrReadGuest)
				return
			}
			headerName := strings.TrimSpace(string(hnameBytes))
			if headerName == "" || !isValidHeaderName(headerName) {
				stack[0] = api.EncodeI32(hookErrHeaderName)
				return
			}
			if isReservedHeaderName(headerName) {
				stack[0] = api.EncodeI32(hookErrFlareReserve)
				return
			}

			hvalBytes, err := readFromGuest(mod, hvalPtr, hvalLen)
			if err != nil {
				cfg.Logger.Error("corona: register_response_hook read header value failed", "error", err)
				stack[0] = api.EncodeI32(hookErrReadGuest)
				return
			}
			headerValue := string(hvalBytes)
			if !isValidHeaderValue(headerValue) {
				stack[0] = api.EncodeI32(hookErrHeaderValue)
				return
			}

			flareName := "unknown"
			if ic.FlareConfig != nil && ic.FlareConfig.Name != "" {
				flareName = ic.FlareConfig.Name
			}
			owner := "flare:" + flareName
			capturedName := headerName
			capturedValue := headerValue

			err = ic.PipelineState.RegisterHook(pipeline.Hook{
				Name:     name,
				Owner:    owner,
				Phase:    pipeline.PhaseResponseHeaders,
				Priority: int(priority),
				Fn: func(snap *pipeline.ResponseSnapshot) error {
					snap.Headers().Set(capturedName, capturedValue)
					return nil
				},
			})
			if err != nil {
				cfg.Logger.Warn("corona: flare hook registration rejected",
					"flare", flareName, "name", name, "error", err)
				stack[0] = api.EncodeI32(hookErrRegister)
				return
			}

			ic.HookCount++
			stack[0] = api.EncodeI32(hookOK)
		}),
			[]api.ValueType{
				api.ValueTypeI32, api.ValueTypeI32, // name
				api.ValueTypeI32,                   // priority
				api.ValueTypeI32, api.ValueTypeI32, // header name
				api.ValueTypeI32, api.ValueTypeI32, // header value
			},
			[]api.ValueType{api.ValueTypeI32}).
		Export("register_response_hook")
}

// registerResponseBodyHookOp registers a flaron/v1::register_response_body_hook
// host function. The flare-facing contract binds a named wasm export to a
// PhaseResponseBody hook; at drain time the pipeline re-enters the same
// wasm instance and calls the export with no arguments. The export reads
// and mutates the response through the regular resp_body_get/resp_body_set
// host functions, which route through the pipeline snapshot when InHook
// is set.
//
// Knox envelope (shared with register_response_hook):
//   - priority clamped to [hookMinPriority, hookMaxPriority]
//   - HookCount cap of hookMaxPerInvocation, SHARED with header hooks
//   - name validation (non-empty, trimmed)
//   - export name validated at registration (must resolve on the flare module)
//   - owner labelled "flare:<flare-name>" so operators can attribute misbehaviour
//
// Signature:
//
//	register_response_body_hook(
//	  name_ptr i32, name_len i32,           // hook identifier
//	  priority i32,                          // [50, 98]
//	  export_ptr i32, export_len i32         // wasm export function name
//	) -> i32                                 // 0 = ok, negative = error code
func registerResponseBodyHookOp(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = api.EncodeI32(hookErrNoState)
				return
			}

			namePtr := api.DecodeU32(stack[0])
			nameLen := api.DecodeU32(stack[1])
			priority := api.DecodeI32(stack[2])
			exportPtr := api.DecodeU32(stack[3])
			exportLen := api.DecodeU32(stack[4])

			if ic.PipelineState == nil {
				stack[0] = api.EncodeI32(hookErrNoState)
				return
			}
			if ic.hookMod == nil {
				stack[0] = api.EncodeI32(hookErrNoModule)
				return
			}

			if ic.HookCount >= hookMaxPerInvocation {
				stack[0] = api.EncodeI32(hookErrCap)
				return
			}

			if priority < hookMinPriority || priority > hookMaxPriority {
				stack[0] = api.EncodeI32(hookErrPriority)
				return
			}

			nameBytes, err := readFromGuest(mod, namePtr, nameLen)
			if err != nil {
				cfg.Logger.Error("corona: register_response_body_hook read name failed", "error", err)
				stack[0] = api.EncodeI32(hookErrReadGuest)
				return
			}
			name := strings.TrimSpace(string(nameBytes))
			if name == "" {
				stack[0] = api.EncodeI32(hookErrName)
				return
			}

			exportBytes, err := readFromGuest(mod, exportPtr, exportLen)
			if err != nil {
				cfg.Logger.Error("corona: register_response_body_hook read export failed", "error", err)
				stack[0] = api.EncodeI32(hookErrReadGuest)
				return
			}
			exportName := strings.TrimSpace(string(exportBytes))
			if exportName == "" || !isValidExportName(exportName) {
				stack[0] = api.EncodeI32(hookErrCallbackMissing)
				return
			}

			// Resolve the export against the live module instance. This
			// catches typos at registration time instead of silently
			// failing inside the drain, and avoids re-work for every
			// hook firing.
			if fn := ic.hookMod.ExportedFunction(exportName); fn == nil {
				cfg.Logger.Warn("corona: register_response_body_hook export not found",
					"flare", flareNameOf(ic), "export", exportName)
				stack[0] = api.EncodeI32(hookErrCallbackMissing)
				return
			}

			flareName := flareNameOf(ic)
			owner := "flare:" + flareName
			capturedExport := exportName
			capturedIC := ic
			capturedLogger := cfg.Logger
			// Capture the per-invocation wall-clock budget so each hook
			// call gets a fresh slice of the flare's configured
			// MaxDurationMS. Sharing the original execCtx deadline would
			// almost always leave hooks dead on arrival because the
			// terminal handler already burned most of the budget writing
			// the response before PhaseResponseBody fires.
			budgetMS := int64(0)
			if ic.FlareConfig != nil {
				budgetMS = ic.FlareConfig.Limits.MaxDurationMS
			}
			if budgetMS <= 0 {
				budgetMS = 50
			}
			if budgetMS > hardCapDurationMS {
				budgetMS = hardCapDurationMS
			}

			err = ic.PipelineState.RegisterHook(pipeline.Hook{
				Name:     name,
				Owner:    owner,
				Phase:    pipeline.PhaseResponseBody,
				Priority: int(priority),
				Fn: func(snap *pipeline.ResponseSnapshot) error {
					if capturedIC.hookMod == nil {
						return nil
					}
					fn := capturedIC.hookMod.ExportedFunction(capturedExport)
					if fn == nil {
						capturedLogger.Warn("corona: body hook export missing at drain",
							"flare", flareName, "export", capturedExport)
						return nil
					}

					cctx, cancel := context.WithTimeout(
						WithInvocationContext(context.Background(), capturedIC),
						time.Duration(budgetMS)*time.Millisecond,
					)
					defer cancel()

					capturedIC.InHook = true
					capturedIC.HookSnap = snap
					defer func() {
						capturedIC.InHook = false
						capturedIC.HookSnap = nil
					}()

					if _, callErr := fn.Call(cctx); callErr != nil {
						capturedLogger.Warn("corona: body hook wasm call failed",
							"flare", flareName, "export", capturedExport, "error", callErr)
						return callErr
					}
					return nil
				},
			})
			if err != nil {
				cfg.Logger.Warn("corona: flare body hook registration rejected",
					"flare", flareName, "name", name, "error", err)
				stack[0] = api.EncodeI32(hookErrRegister)
				return
			}

			ic.HookCount++
			stack[0] = api.EncodeI32(hookOK)
		}),
			[]api.ValueType{
				api.ValueTypeI32, api.ValueTypeI32, // name
				api.ValueTypeI32,                   // priority
				api.ValueTypeI32, api.ValueTypeI32, // export name
			},
			[]api.ValueType{api.ValueTypeI32}).
		Export("register_response_body_hook")
}

// isValidExportName accepts identifiers that are plausibly wasm exports.
// The primary purpose is to reject control characters and embedded NULs
// that would make log lines confusing. The real validation happens at
// registration time via ExportedFunction lookup.
func isValidExportName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// isValidHeaderName accepts only RFC 7230 token characters. This rejects
// CR/LF/NUL outright (preventing response splitting) and also rejects spaces
// and other separators that would otherwise produce malformed headers.
func isValidHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
			c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' ||
			c == '^' || c == '_' || c == '`' || c == '|' || c == '~':
		default:
			return false
		}
	}
	return true
}

// isReservedHeaderName reports whether s uses an edge-reserved header prefix
// (X-Flaron-* or X-Halo-*) that guest flares must not forge.
func isReservedHeaderName(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "x-flaron-") || strings.HasPrefix(lower, "x-halo-")
}

// isValidHeaderValue rejects any byte that would let a flare smuggle a CRLF
// into the response and split the headers from the body.
func isValidHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 {
			return false
		}
	}
	return true
}

// NOTE: when v2 adds flare-readable response header access, route it through
// a sanitizer that strips hookFlaronPrefix entries before they reach the
// guest. Edge-injected X-Flaron-* headers are reserved and must never be
// readable by flare code (knox threat 11.1, header bleed prevention).
