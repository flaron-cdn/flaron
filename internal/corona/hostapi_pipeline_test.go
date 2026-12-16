package corona

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// loadPipelineHookFixture reads the pipeline-hook WebAssembly fixture. The
// fixture imports register_response_hook, register_response_body_hook, and
// the response-mutating host functions so tests can exercise them end to
// end without needing the full Rust test flare.
//
// Source lives at testdata/pipeline_hook_fixture.wat. Rebuild with:
//
//	cd internal/corona/testdata && wat2wasm pipeline_hook_fixture.wat -o pipeline_hook_fixture.wasm
func loadPipelineHookFixture(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join("testdata", "pipeline_hook_fixture.wasm")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pipeline_hook_fixture.wasm: %v", err)
	}
	if len(data) < 8 || string(data[:4]) != "\x00asm" {
		t.Fatalf("pipeline_hook_fixture.wasm has invalid magic header")
	}
	return data
}

// instantiatePipelineHookFixture builds a wazero runtime, registers the
// flaron/v1 host module, and instantiates the pipeline-hook fixture
// against it. Returns the guest module, the ambient context carrying the
// invocation, and the underlying runtime for any manual lookups.
func instantiatePipelineHookFixture(t *testing.T, ic *InvocationContext) (api.Module, context.Context, wazero.Runtime) {
	t.Helper()

	r := wazero.NewRuntime(context.Background())
	t.Cleanup(func() { _ = r.Close(context.Background()) })

	if err := RegisterHostAPI(context.Background(), r, HostAPIConfig{}); err != nil {
		t.Fatalf("RegisterHostAPI: %v", err)
	}

	ctx := context.Background()
	if ic != nil {
		ctx = WithInvocationContext(ctx, ic)
	}

	mod, err := r.Instantiate(ctx, loadPipelineHookFixture(t))
	if err != nil {
		t.Fatalf("instantiate fixture: %v", err)
	}
	t.Cleanup(func() { _ = mod.Close(context.Background()) })

	// Stash the instantiated module on the invCtx so host functions that
	// validate exports (register_response_body_hook) can resolve callback
	// names against a live module.
	if ic != nil {
		ic.hookMod = mod
	}
	return mod, ctx, r
}

// newHookInvCtx constructs an InvocationContext wired up for hook-registration
// tests. Each test gets an isolated pipeline.State so assertions are
// deterministic.
func newHookInvCtx(t *testing.T, flareName string) (*InvocationContext, *pipeline.State) {
	t.Helper()

	req := httptest.NewRequest("GET", "http://flare.test/", nil)
	state := pipeline.NewStateForTest(req)

	cfg := &FlareConfig{
		Name:   flareName,
		Limits: DefaultResourceLimits(),
	}
	ic := &InvocationContext{
		Method:        "GET",
		URL:           "/",
		Headers:       http.Header{},
		RespStatus:    200,
		RespHeaders:   make(map[string]string),
		FlareConfig:   cfg,
		PipelineState: state,
	}
	return ic, state
}

// --- register_response_body_hook happy path --------------------------------

func TestRegisterResponseBodyHook_HappyPath(t *testing.T) {
	ic, state := newHookInvCtx(t, "body-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	fn := mod.ExportedFunction("drive_register_body_hook")
	if fn == nil {
		t.Fatal("fixture missing drive_register_body_hook")
	}
	results, err := fn.Call(ctx, 60)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookOK {
		t.Fatalf("return code: got %d, want %d (hookOK)", code, hookOK)
	}

	if ic.HookCount != 1 {
		t.Errorf("HookCount: got %d, want 1", ic.HookCount)
	}

	hooks := state.HooksForTest()
	if len(hooks) != 1 {
		t.Fatalf("registered hooks: got %d, want 1", len(hooks))
	}
	h := hooks[0]
	if h.Phase != pipeline.PhaseResponseBody {
		t.Errorf("hook phase: got %v, want PhaseResponseBody", h.Phase)
	}
	if h.Owner != "flare:body-flare" {
		t.Errorf("hook owner: got %q, want %q", h.Owner, "flare:body-flare")
	}
	if h.Name != "body-hook" {
		t.Errorf("hook name: got %q, want %q", h.Name, "body-hook")
	}
	if h.Priority != 60 {
		t.Errorf("hook priority: got %d, want 60", h.Priority)
	}
}

// --- register_response_body_hook error paths -------------------------------

func TestRegisterResponseBodyHook_PriorityOutOfRange(t *testing.T) {
	cases := []struct {
		name     string
		priority int32
	}{
		{"below-min", 49},
		{"above-max", 99},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ic, _ := newHookInvCtx(t, "prio-flare")
			mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

			fn := mod.ExportedFunction("drive_register_body_hook")
			results, err := fn.Call(ctx, uint64(uint32(tc.priority)))
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			if code := api.DecodeI32(results[0]); code != hookErrPriority {
				t.Fatalf("code: got %d, want %d (hookErrPriority)", code, hookErrPriority)
			}
			if ic.HookCount != 0 {
				t.Errorf("HookCount: got %d, want 0", ic.HookCount)
			}
		})
	}
}

func TestRegisterResponseBodyHook_CapReached(t *testing.T) {
	ic, _ := newHookInvCtx(t, "cap-flare")
	ic.HookCount = hookMaxPerInvocation
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	fn := mod.ExportedFunction("drive_register_body_hook")
	results, err := fn.Call(ctx, 60)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrCap {
		t.Fatalf("code: got %d, want %d (hookErrCap)", code, hookErrCap)
	}
}

func TestRegisterResponseBodyHook_EmptyName(t *testing.T) {
	ic, _ := newHookInvCtx(t, "empty-name-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	fn := mod.ExportedFunction("drive_register_body_hook_empty_name")
	results, err := fn.Call(ctx)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrName {
		t.Fatalf("code: got %d, want %d (hookErrName)", code, hookErrName)
	}
}

func TestRegisterResponseBodyHook_EmptyExport(t *testing.T) {
	ic, _ := newHookInvCtx(t, "empty-export-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	fn := mod.ExportedFunction("drive_register_body_hook_empty_export")
	results, err := fn.Call(ctx)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrCallbackMissing {
		t.Fatalf("code: got %d, want %d (hookErrCallbackMissing)", code, hookErrCallbackMissing)
	}
}

func TestRegisterResponseBodyHook_MissingExport(t *testing.T) {
	ic, _ := newHookInvCtx(t, "missing-export-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	fn := mod.ExportedFunction("drive_register_body_hook_missing_export")
	results, err := fn.Call(ctx)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrCallbackMissing {
		t.Fatalf("code: got %d, want %d (hookErrCallbackMissing)", code, hookErrCallbackMissing)
	}
}

func TestRegisterResponseBodyHook_NoPipelineState(t *testing.T) {
	ic, _ := newHookInvCtx(t, "no-state-flare")
	ic.PipelineState = nil
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	fn := mod.ExportedFunction("drive_register_body_hook")
	results, err := fn.Call(ctx, 60)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrNoState {
		t.Fatalf("code: got %d, want %d (hookErrNoState)", code, hookErrNoState)
	}
}

func TestRegisterResponseBodyHook_NoModule(t *testing.T) {
	ic, _ := newHookInvCtx(t, "no-mod-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	// Simulate the degenerate state where the invocation context has no
	// stashed wasm module. In production this should only happen for
	// non-pipeline call sites; the host function must refuse cleanly.
	ic.hookMod = nil

	fn := mod.ExportedFunction("drive_register_body_hook")
	results, err := fn.Call(ctx, 60)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrNoModule {
		t.Fatalf("code: got %d, want %d (hookErrNoModule)", code, hookErrNoModule)
	}
}

// --- Shared-cap behaviour (header + body hooks) ----------------------------

func TestRegisterResponseHook_SharedCapAcrossVariants(t *testing.T) {
	ic, _ := newHookInvCtx(t, "shared-cap-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	header := mod.ExportedFunction("drive_register_header_hook")
	body := mod.ExportedFunction("drive_register_body_hook")

	// Fill the per-invocation cap with a mix of header and body hooks.
	for i := 0; i < hookMaxPerInvocation; i++ {
		var results []uint64
		var err error
		if i%2 == 0 {
			results, err = header.Call(ctx, 60)
		} else {
			results, err = body.Call(ctx, 60)
		}
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if code := api.DecodeI32(results[0]); code != hookOK {
			t.Fatalf("call %d code: got %d, want hookOK", i, code)
		}
	}

	if ic.HookCount != hookMaxPerInvocation {
		t.Fatalf("HookCount: got %d, want %d", ic.HookCount, hookMaxPerInvocation)
	}

	// The next call of either variant must be rejected as cap-exceeded.
	results, err := body.Call(ctx, 60)
	if err != nil {
		t.Fatalf("over-cap body call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrCap {
		t.Errorf("over-cap body: got %d, want hookErrCap", code)
	}
	results, err = header.Call(ctx, 60)
	if err != nil {
		t.Fatalf("over-cap header call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrCap {
		t.Errorf("over-cap header: got %d, want hookErrCap", code)
	}
}

// --- register_response_hook validation branches ----------------------------

func TestRegisterResponseHook_ReservedFlaronPrefix(t *testing.T) {
	ic, _ := newHookInvCtx(t, "reserved-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	fn := mod.ExportedFunction("drive_register_header_hook_reserved")
	results, err := fn.Call(ctx)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrFlareReserve {
		t.Fatalf("code: got %d, want %d (hookErrFlareReserve)", code, hookErrFlareReserve)
	}
}

func TestRegisterResponseHook_BadHeaderValue(t *testing.T) {
	ic, _ := newHookInvCtx(t, "badval-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	fn := mod.ExportedFunction("drive_register_header_hook_bad_value")
	results, err := fn.Call(ctx)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrHeaderValue {
		t.Fatalf("code: got %d, want %d (hookErrHeaderValue)", code, hookErrHeaderValue)
	}
}

func TestRegisterResponseHook_BadHeaderName(t *testing.T) {
	ic, _ := newHookInvCtx(t, "badname-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	fn := mod.ExportedFunction("drive_register_header_hook_bad_name")
	results, err := fn.Call(ctx)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookErrHeaderName {
		t.Fatalf("code: got %d, want %d (hookErrHeaderName)", code, hookErrHeaderName)
	}
}

// --- Hook drain: wasm re-entry mutates the snapshot ------------------------

func TestBodyHookDrain_MutatesResponseThroughSnapshot(t *testing.T) {
	ic, state := newHookInvCtx(t, "drain-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	// Register a real body hook through the host function.
	regFn := mod.ExportedFunction("drive_register_body_hook")
	results, err := regFn.Call(ctx, 60)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if code := api.DecodeI32(results[0]); code != hookOK {
		t.Fatalf("register code: got %d, want hookOK", code)
	}

	// Drive the hook closure the same way the pipeline would. We build a
	// snapshot that mirrors what responseRouter would hand over at drain
	// time: a staging buffer primed with "original" body bytes and a
	// header map the hook can rewrite.
	headers := http.Header{}
	headers.Set("Content-Type", "text/plain")
	snap := pipeline.NewBodySnapshotForTest(headers, 200, []byte("original"), 8<<20)

	hooks := state.HooksForTest()
	if len(hooks) != 1 {
		t.Fatalf("hooks: got %d, want 1", len(hooks))
	}
	if err := hooks[0].Fn(snap); err != nil {
		t.Fatalf("hook fn: %v", err)
	}

	if snap.Status() != 204 {
		t.Errorf("status after hook: got %d, want 204", snap.Status())
	}
	if got := snap.Headers().Get("X-Test"); got != "present" {
		t.Errorf("X-Test header: got %q, want %q", got, "present")
	}
	body, _ := snap.Body()
	if string(body) != "replacement" {
		t.Errorf("body: got %q, want %q", string(body), "replacement")
	}

	// The closure must leave the IC clean so subsequent hooks or drain
	// stages see a consistent state.
	if ic.InHook {
		t.Error("InHook still true after hook returned")
	}
	if ic.HookSnap != nil {
		t.Error("HookSnap still set after hook returned")
	}
}

// TestBodyHookDrain_BodyGetReadsCurrentStaging verifies the resp_body_get
// host function returns the staging buffer contents when called from
// inside a body hook. This is the "read the current body" affordance
// transform-style hooks depend on.
func TestBodyHookDrain_BodyGetReadsCurrentStaging(t *testing.T) {
	ic, _ := newHookInvCtx(t, "reader-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	snap := pipeline.NewBodySnapshotForTest(http.Header{}, 200, []byte("staging"), 8<<20)

	ic.InHook = true
	ic.HookSnap = snap
	defer func() {
		ic.InHook = false
		ic.HookSnap = nil
	}()

	reader := mod.ExportedFunction("my_body_reader")
	if reader == nil {
		t.Fatal("fixture missing my_body_reader")
	}
	results, err := reader.Call(ctx)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	encoded := results[0]
	ptr := uint32(encoded >> 32)
	size := uint32(encoded & 0xffffffff)
	if size != 7 {
		t.Fatalf("size: got %d, want 7", size)
	}
	got, ok := mod.Memory().Read(ptr, size)
	if !ok {
		t.Fatalf("read guest memory: out of bounds")
	}
	if string(got) != "staging" {
		t.Errorf("body: got %q, want %q", string(got), "staging")
	}
}

// --- InHook routing of response-mutating host functions --------------------

func TestRespHostFunctions_InHookRouting(t *testing.T) {
	ic, _ := newHookInvCtx(t, "routing-flare")
	mod, ctx, _ := instantiatePipelineHookFixture(t, ic)

	snap := pipeline.NewBodySnapshotForTest(http.Header{}, 200, []byte("before"), 8<<20)
	ic.InHook = true
	ic.HookSnap = snap
	defer func() {
		ic.InHook = false
		ic.HookSnap = nil
	}()

	cb := mod.ExportedFunction("my_callback")
	if cb == nil {
		t.Fatal("fixture missing my_callback")
	}
	if _, err := cb.Call(ctx); err != nil {
		t.Fatalf("call: %v", err)
	}

	if snap.Status() != 204 {
		t.Errorf("status: got %d, want 204", snap.Status())
	}
	if v := snap.Headers().Get("X-Test"); v != "present" {
		t.Errorf("X-Test header: got %q, want %q", v, "present")
	}
	body, _ := snap.Body()
	if string(body) != "replacement" {
		t.Errorf("body: got %q, want %q", string(body), "replacement")
	}

	// IC fields must be untouched because InHook routed writes to the snap.
	if ic.RespStatusSet {
		t.Error("RespStatusSet true — writes leaked into IC")
	}
	if ic.RespBodySet {
		t.Error("RespBodySet true — writes leaked into IC")
	}
	if len(ic.RespHeaders) != 0 {
		t.Errorf("RespHeaders leaked: %v", ic.RespHeaders)
	}
}

// --- DispatchTransform (FlareModeTransform auto-wire) ----------------------

// loadTransformFlare loads pipeline_hook_fixture.wasm as a real CompiledFlare
// via Runtime.LoadModule. The fixture exports handle_response so
// DispatchTransform's registration path runs clean.
func loadTransformFlare(t *testing.T, flareName string) (*Runtime, *CompiledFlare, *FlareConfig) {
	t.Helper()

	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	rt.SetHostAPIConfig(HostAPIConfig{})

	cfg := &FlareConfig{
		Name:      flareName,
		Domain:    "flare.test",
		Mode:      FlareModeTransform,
		Enabled:   true,
		WasmBytes: loadPipelineHookFixture(t),
		Limits:    DefaultResourceLimits(),
		Routes:    []FlareRoute{{Path: "/*", Method: "*"}},
	}
	if err := rt.LoadModule(context.Background(), cfg); err != nil {
		t.Fatalf("LoadModule: %v", err)
	}

	cf, ok := rt.GetModule(flareName)
	if !ok {
		t.Fatalf("GetModule %q: not found", flareName)
	}
	return rt, cf, cfg
}

// newTransformIC builds an InvocationContext backed by a per-test pipeline
// state, wired to the given flare config. Returns the context, the IC,
// and the state for direct drain assertions.
func newTransformIC(t *testing.T, cfg *FlareConfig) (context.Context, *InvocationContext, *pipeline.State) {
	t.Helper()

	req := httptest.NewRequest("GET", "http://flare.test/", nil)
	state := pipeline.NewStateForTest(req)

	ic, err := NewInvocationContext(req, cfg)
	if err != nil {
		t.Fatalf("NewInvocationContext: %v", err)
	}
	ic.PipelineState = state

	ctx := WithInvocationContext(context.Background(), ic)
	return ctx, ic, state
}

func TestDispatchTransform_HappyPath(t *testing.T) {
	_, cf, cfg := loadTransformFlare(t, "transform-happy")
	ctx, ic, state := newTransformIC(t, cfg)

	req := httptest.NewRequest("GET", "http://flare.test/", nil)
	if err := cf.DispatchTransform(ctx, req, ic); err != nil {
		t.Fatalf("DispatchTransform: %v", err)
	}

	hooks := state.HooksForTest()
	if len(hooks) != 1 {
		t.Fatalf("registered hooks: got %d, want 1", len(hooks))
	}
	h := hooks[0]
	if h.Phase != pipeline.PhaseResponseBody {
		t.Errorf("hook phase: got %v, want PhaseResponseBody", h.Phase)
	}
	if h.Owner != "flare:transform-happy" {
		t.Errorf("hook owner: got %q, want %q", h.Owner, "flare:transform-happy")
	}
	if h.Name != "transform:transform-happy" {
		t.Errorf("hook name: got %q, want %q", h.Name, "transform:transform-happy")
	}
	if h.Priority != 60 {
		t.Errorf("hook priority: got %d, want 60", h.Priority)
	}

	// The instance must still be alive on the IC so the hook can re-enter
	// it during drain. A nil hookMod would mean teardown already ran.
	if ic.hookMod == nil {
		t.Error("ic.hookMod nil after DispatchTransform — instance lost")
	}

	// Fire the hook directly with a snapshot seeded with an origin body.
	// Confirms the closure routes handle_response through the snapshot.
	headers := http.Header{}
	headers.Set("Content-Type", "text/plain")
	snap := pipeline.NewBodySnapshotForTest(headers, 200, []byte("origin"), 8<<20)
	if err := h.Fn(snap); err != nil {
		t.Fatalf("hook fn: %v", err)
	}

	if snap.Status() != 203 {
		t.Errorf("status after hook: got %d, want 203", snap.Status())
	}
	if v := snap.Headers().Get("X-Test"); v != "present" {
		t.Errorf("X-Test header: got %q, want %q", v, "present")
	}
	body, _ := snap.Body()
	if string(body) != "replacement" {
		t.Errorf("body: got %q, want %q", string(body), "replacement")
	}

	// Cleanup is registered but has not fired yet. Drain PhaseResponseDone
	// then the cleanups so the instance is torn down before the runtime
	// t.Cleanup closes the wazero runtime.
	state.DrainPhaseForTest(pipeline.PhaseResponseDone)
}

func TestDispatchTransform_MissingHandleResponse(t *testing.T) {
	// Load the Rust test_flare which only exports handle_request. The
	// transform dispatcher must refuse it with a clear error so the
	// middleware can fall through rather than silently no-op at drain.
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })
	rt.SetHostAPIConfig(HostAPIConfig{})

	cfg := &FlareConfig{
		Name:      "transform-missing",
		Domain:    "flare.test",
		Mode:      FlareModeTransform,
		Enabled:   true,
		WasmBytes: loadTestFlare(t),
		Limits:    DefaultResourceLimits(),
		Routes:    []FlareRoute{{Path: "/*", Method: "*"}},
	}
	if err := rt.LoadModule(context.Background(), cfg); err != nil {
		t.Fatalf("LoadModule: %v", err)
	}
	cf, _ := rt.GetModule("transform-missing")

	ctx, ic, state := newTransformIC(t, cfg)
	req := httptest.NewRequest("GET", "http://flare.test/", nil)
	err = cf.DispatchTransform(ctx, req, ic)
	if err == nil {
		t.Fatal("expected error for missing handle_response export")
	}
	if !strings.Contains(err.Error(), "handle_response") {
		t.Errorf("error: %v, want mention of handle_response", err)
	}
	if len(state.HooksForTest()) != 0 {
		t.Errorf("hooks registered despite error: %d", len(state.HooksForTest()))
	}
}

func TestDispatchTransform_NoPipelineState(t *testing.T) {
	_, cf, cfg := loadTransformFlare(t, "transform-nostate")

	req := httptest.NewRequest("GET", "http://flare.test/", nil)
	ic, err := NewInvocationContext(req, cfg)
	if err != nil {
		t.Fatalf("NewInvocationContext: %v", err)
	}
	// Deliberately leave PipelineState nil.

	err = cf.DispatchTransform(context.Background(), req, ic)
	if err == nil {
		t.Fatal("expected error for nil pipeline state")
	}
	if !strings.Contains(err.Error(), "pipeline state") {
		t.Errorf("error: %v, want mention of pipeline state", err)
	}
}

func TestDispatchTransform_ConcurrencyLimit(t *testing.T) {
	_, cf, cfg := loadTransformFlare(t, "transform-cap")

	// Fill the per-flare sem so the next Dispatch fails fast.
	capN := cap(cf.sem)
	for i := 0; i < capN; i++ {
		cf.sem <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < capN; i++ {
			<-cf.sem
		}
	})

	_, ic, _ := newTransformIC(t, cfg)
	req := httptest.NewRequest("GET", "http://flare.test/", nil)
	err := cf.DispatchTransform(context.Background(), req, ic)
	if err == nil {
		t.Fatal("expected ErrConcurrencyLimit")
	}
	if !errors.Is(err, ErrConcurrencyLimit) {
		t.Errorf("error: %v, want ErrConcurrencyLimit", err)
	}
}
