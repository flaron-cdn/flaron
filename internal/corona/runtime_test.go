package corona

import (
	"context"
	"testing"
	"time"
)

func TestNewRuntime(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	if rt.globalMaxExec != defaultGlobalMaxExec {
		t.Errorf("globalMaxExec = %d, want %d", rt.globalMaxExec, defaultGlobalMaxExec)
	}
}

func TestRuntime_GlobalSemaphore(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{GlobalMaxExec: 2})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	if !rt.AcquireGlobal() {
		t.Error("first acquire should succeed")
	}
	if !rt.AcquireGlobal() {
		t.Error("second acquire should succeed")
	}
	if rt.AcquireGlobal() {
		t.Error("third acquire should fail (cap=2)")
	}

	rt.ReleaseGlobal()
	if !rt.AcquireGlobal() {
		t.Error("acquire after release should succeed")
	}
}

func TestMemoryPages(t *testing.T) {
	tests := []struct {
		name     string
		bytes    int64
		expected uint32
	}{
		{"default", 0, defaultMemoryPages},
		{"negative", -1, defaultMemoryPages},
		{"1MB", 1 << 20, 16},
		{"16MB", 16 << 20, 256},
		{"128MB cap", 128 << 20, 2048},
		{"over cap", 256 << 20, 2048},
		{"64KB min", 65536, 1},
		{"below page", 100, 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := memoryPages(tc.bytes)
			if got != tc.expected {
				t.Errorf("memoryPages(%d) = %d, want %d", tc.bytes, got, tc.expected)
			}
		})
	}
}

func TestDefaultResourceLimits(t *testing.T) {
	limits := DefaultResourceLimits()
	if limits.MaxMemoryBytes != 16<<20 {
		t.Errorf("MaxMemoryBytes = %d, want %d", limits.MaxMemoryBytes, 16<<20)
	}
	if limits.MaxDurationMS != 50 {
		t.Errorf("MaxDurationMS = %d, want 50", limits.MaxDurationMS)
	}
	if limits.MaxFetchRequests != 5 {
		t.Errorf("MaxFetchRequests = %d, want 5", limits.MaxFetchRequests)
	}
	if limits.MaxConcurrent != 64 {
		t.Errorf("MaxConcurrent = %d, want 64", limits.MaxConcurrent)
	}
}

func TestRuntime_LoadUnloadModule(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	// Minimal valid Wasm module (empty module: magic + version + no sections)
	wasmBytes := minimalWasmModule()

	cfg := &FlareConfig{
		Name:      "test-flare",
		Domain:    "example.com",
		Enabled:   true,
		WasmBytes: wasmBytes,
		CreatedAt: time.Now(),
		Limits:    DefaultResourceLimits(),
	}

	err = rt.LoadModule(context.Background(), cfg)
	if err != nil {
		t.Fatalf("LoadModule: %v", err)
	}

	cf, ok := rt.GetModule("test-flare")
	if !ok {
		t.Fatal("module not found after load")
	}
	if cf.Config().Name != "test-flare" {
		t.Errorf("module name = %q, want %q", cf.Config().Name, "test-flare")
	}

	rt.UnloadModule(context.Background(), "test-flare")
	_, ok = rt.GetModule("test-flare")
	if ok {
		t.Error("module found after unload")
	}
}

func TestRuntime_CloseIdempotent(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}

	if err := rt.Close(context.Background()); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := rt.Close(context.Background()); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestRuntime_LoadAfterClose(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	_ = rt.Close(context.Background())

	err = rt.LoadModule(context.Background(), &FlareConfig{
		Name:      "test",
		WasmBytes: minimalWasmModule(),
		Limits:    DefaultResourceLimits(),
	})
	if err == nil {
		t.Error("expected error loading module after close")
	}
}

// minimalWasmModule returns the smallest valid Wasm module binary.
func minimalWasmModule() []byte {
	return []byte{
		0x00, 0x61, 0x73, 0x6d, // magic: \0asm
		0x01, 0x00, 0x00, 0x00, // version: 1
	}
}
