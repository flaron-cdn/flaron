package corona

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// loadStorageFixture reads testdata/storage_fixture.wasm. The fixture is a
// hand-written WebAssembly module that imports each v1.0 Quasar storage
// host function and exports a drive_* wrapper for each. wazero v1.11.0
// forbids calling host module functions directly from Go, so the storage
// stubs must be exercised via a guest module like this one.
//
// Source lives at testdata/storage_fixture.wat. Rebuild with:
//
//	cd internal/corona/testdata && wat2wasm storage_fixture.wat -o storage_fixture.wasm
func loadStorageFixture(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join("testdata", "storage_fixture.wasm")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read storage_fixture.wasm: %v", err)
	}
	if len(data) < 8 || string(data[:4]) != "\x00asm" {
		t.Fatalf("storage_fixture.wasm has invalid magic header")
	}
	return data
}

// instantiateStorageFixture builds a wazero runtime, registers flaron/v1 with
// the storage stubs, and instantiates the test fixture against it. The
// returned guest module is closed via t.Cleanup so callers can focus on
// assertions.
func instantiateStorageFixture(t *testing.T, ic *InvocationContext) (api.Module, context.Context) {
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

	mod, err := r.Instantiate(ctx, loadStorageFixture(t))
	if err != nil {
		t.Fatalf("instantiate fixture: %v", err)
	}
	t.Cleanup(func() { _ = mod.Close(context.Background()) })
	return mod, ctx
}

// TestStorageFixture_InstantiationProvesAllExportsRegistered is the wiring
// test required by working/design/quasar-v1-stubs.md section 12.1: a guest
// module importing every storage function under flaron/v1 must instantiate
// successfully. If any storage_* import is missing or has the wrong
// signature, wazero refuses instantiation and this test fails — proving
// the v1.0 ABI is honored on the host side.
func TestStorageFixture_InstantiationProvesAllExportsRegistered(t *testing.T) {
	mod, _ := instantiateStorageFixture(t, &InvocationContext{})

	want := []string{
		"drive_storage_get",
		"drive_storage_put",
		"drive_storage_delete",
		"drive_storage_list",
		"drive_storage_head",
		"drive_storage_last_error",
	}
	for _, name := range want {
		if mod.ExportedFunction(name) == nil {
			t.Errorf("fixture missing export %q", name)
		}
	}
}

// TestStorageOps_DataReturning covers the three storage host functions whose
// return type is the (ptr, len) i64 encoding. With the zero-arg fixture and
// no configured Quasar dispatcher, get/head fail key validation with
// storageErrKeyInvalid and list fails backend resolution with storageErrInternal.
func TestStorageOps_DataReturning(t *testing.T) {
	cases := []struct {
		name     string
		wantCode int32
	}{
		{"drive_storage_get", storageErrKeyInvalid},
		{"drive_storage_list", storageErrInternal},
		{"drive_storage_head", storageErrKeyInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ic := &InvocationContext{StorageLastError: storageOK}
			mod, ctx := instantiateStorageFixture(t, ic)

			results, err := mod.ExportedFunction(tc.name).Call(ctx)
			if err != nil {
				t.Fatalf("call %s: %v", tc.name, err)
			}
			if len(results) != 1 {
				t.Fatalf("results = %v, want 1 value", results)
			}
			if results[0] != 0 {
				t.Errorf("%s result = %d, want 0 (no data)", tc.name, results[0])
			}
			if ic.StorageLastError != tc.wantCode {
				t.Errorf("StorageLastError = %d, want %d", ic.StorageLastError, tc.wantCode)
			}
		})
	}
}

// TestStorageOps_StatusReturning covers the two storage host functions whose
// return type is i32 status. With the zero-arg fixture (empty key), both
// return storageErrKeyInvalid and record it in StorageLastError.
func TestStorageOps_StatusReturning(t *testing.T) {
	cases := []string{
		"drive_storage_put",
		"drive_storage_delete",
	}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			ic := &InvocationContext{StorageLastError: storageOK}
			mod, ctx := instantiateStorageFixture(t, ic)

			results, err := mod.ExportedFunction(name).Call(ctx)
			if err != nil {
				t.Fatalf("call %s: %v", name, err)
			}
			if len(results) != 1 {
				t.Fatalf("results = %v, want 1 value", results)
			}
			got := api.DecodeI32(results[0])
			if got != storageErrKeyInvalid {
				t.Errorf("%s result = %d, want %d", name, got, storageErrKeyInvalid)
			}
			if ic.StorageLastError != storageErrKeyInvalid {
				t.Errorf("StorageLastError = %d, want %d", ic.StorageLastError, storageErrKeyInvalid)
			}
		})
	}
}

// TestStorageLastError_ReadsContextValue proves storage_last_error returns
// whatever int32 InvocationContext.StorageLastError currently holds. v1.0
// stubs always set this to storageErrNotImpl after a storage call, but the
// host function itself is dumb: it returns the live IC value, including the
// storageOK zero value when no storage call has happened yet. v1.1 will rely
// on this same contract for real error codes.
func TestStorageLastError_ReadsContextValue(t *testing.T) {
	cases := []struct {
		name string
		set  int32
	}{
		{"initial zero", storageOK},
		{"not impl", storageErrNotImpl},
		{"key not found", storageErrKeyNotFound},
		{"quota exceeded", storageErrQuotaExceeded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ic := &InvocationContext{StorageLastError: tc.set}
			mod, ctx := instantiateStorageFixture(t, ic)

			results, err := mod.ExportedFunction("drive_storage_last_error").Call(ctx)
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			got := api.DecodeI32(results[0])
			if got != tc.set {
				t.Errorf("storage_last_error = %d, want %d", got, tc.set)
			}
		})
	}
}

// TestStorageStubs_NilContextFallback covers the defensive branch in
// registerStorageStub: if a host call arrives without an InvocationContext
// on the Go context (a runtime programming error, not user code), data
// stubs return 0 and status stubs return storageErrInternal so the guest
// can distinguish runtime misuse from a normal v1.0 not-impl response.
func TestStorageStubs_NilContextFallback(t *testing.T) {
	dataCases := []string{"drive_storage_get", "drive_storage_list", "drive_storage_head"}
	for _, name := range dataCases {
		t.Run(name, func(t *testing.T) {
			mod, ctx := instantiateStorageFixture(t, nil)
			results, err := mod.ExportedFunction(name).Call(ctx)
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			if results[0] != 0 {
				t.Errorf("%s with nil ic: result = %d, want 0", name, results[0])
			}
		})
	}

	statusCases := []string{"drive_storage_put", "drive_storage_delete"}
	for _, name := range statusCases {
		t.Run(name, func(t *testing.T) {
			mod, ctx := instantiateStorageFixture(t, nil)
			results, err := mod.ExportedFunction(name).Call(ctx)
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			got := api.DecodeI32(results[0])
			if got != storageErrInternal {
				t.Errorf("%s with nil ic: result = %d, want %d (internal)", name, got, storageErrInternal)
			}
		})
	}

	t.Run("drive_storage_last_error", func(t *testing.T) {
		mod, ctx := instantiateStorageFixture(t, nil)
		results, err := mod.ExportedFunction("drive_storage_last_error").Call(ctx)
		if err != nil {
			t.Fatalf("call: %v", err)
		}
		got := api.DecodeI32(results[0])
		if got != storageErrInternal {
			t.Errorf("storage_last_error with nil ic = %d, want %d (internal)", got, storageErrInternal)
		}
	})
}

// TestStorageHelpers_DirectInvoke unit-tests key validation and backend
// resolution failure paths in isolation from wazero.
func TestStorageHelpers_DirectInvoke(t *testing.T) {
	t.Run("validateStorageKey", func(t *testing.T) {
		if got := validateStorageKey("valid/key.txt"); got != storageOK {
			t.Errorf("valid key = %d, want %d", got, storageOK)
		}
		for _, bad := range []string{"", "../escape", "a/../b", "__reserved", "nul\x00byte"} {
			if got := validateStorageKey(bad); got != storageErrKeyInvalid {
				t.Errorf("validateStorageKey(%q) = %d, want %d", bad, got, storageErrKeyInvalid)
			}
		}
	})

	t.Run("storageResolveBackend_unconfigured", func(t *testing.T) {
		be, code := storageResolveBackend(context.Background(), &InvocationContext{}, HostAPIConfig{}, "assets", capRead)
		if be != nil || code != storageErrInternal {
			t.Errorf("got (%v, %d), want (nil, %d)", be, code, storageErrInternal)
		}
	})
}

// TestStorageErrorCodeSpace pins the v1.0 frozen ABI: every error constant
// has the value documented in the design doc. SDKs are generated against
// these numbers; changing one is a breaking change. v1.1 may add codes in
// slots -12 through -31 but may not renumber existing codes.
func TestStorageErrorCodeSpace(t *testing.T) {
	cases := []struct {
		name string
		got  int32
		want int32
	}{
		{"storageOK", storageOK, 0},
		{"storageErrNotImpl", storageErrNotImpl, -1},
		{"storageErrBindingUnk", storageErrBindingUnk, -2},
		{"storageErrKeyNotFound", storageErrKeyNotFound, -3},
		{"storageErrKeyInvalid", storageErrKeyInvalid, -4},
		{"storageErrValueTooLarge", storageErrValueTooLarge, -5},
		{"storageErrQuotaExceeded", storageErrQuotaExceeded, -6},
		{"storageErrAccessDenied", storageErrAccessDenied, -7},
		{"storageErrRateLimited", storageErrRateLimited, -8},
		{"storageErrCursorInvalid", storageErrCursorInvalid, -9},
		{"storageErrListLimit", storageErrListLimit, -10},
		{"storageErrInternal", storageErrInternal, -11},
		{"storageErrBucketGone", storageErrBucketGone, -12},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Errorf("%s = %d, want %d (FROZEN v1.0 ABI)", tc.name, tc.got, tc.want)
			}
		})
	}
}
