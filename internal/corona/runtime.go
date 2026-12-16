package corona

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
)

const (
	wasmPageSize         = 65536 // 64KB per Wasm page
	defaultMemoryPages   = 256   // 16MB default
	hardCapMemoryPages   = 2048  // 128MB hard cap
	hardCapDurationMS    = 30000
	defaultIdleTimeout   = 60 * time.Second
	defaultGlobalMaxExec = 256
)

// Runtime manages the wazero engine, compiled modules, and instance pools.
type Runtime struct {
	engine   wazero.RuntimeConfig
	cache    wazero.CompilationCache
	logger   *slog.Logger
	cacheDir string

	mu      sync.RWMutex
	modules map[string]*CompiledFlare // keyed by flare name

	globalSem     chan struct{} // node-level concurrent execution cap
	globalMaxExec int

	hostAPICfg *HostAPIConfig

	closed atomic.Bool
}

// RuntimeConfig configures the corona runtime.
type RuntimeConfig struct {
	CacheDir      string // filesystem path for wazero compilation cache
	GlobalMaxExec int    // node-level concurrent Wasm execution cap; default 256
	Logger        *slog.Logger
}

// NewRuntime creates a Corona runtime with compilation caching.
func NewRuntime(cfg RuntimeConfig) (*Runtime, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.GlobalMaxExec <= 0 {
		cfg.GlobalMaxExec = defaultGlobalMaxExec
	}

	var cache wazero.CompilationCache
	var err error
	if cfg.CacheDir != "" {
		cache, err = wazero.NewCompilationCacheWithDir(cfg.CacheDir)
		if err != nil {
			return nil, fmt.Errorf("corona: create compilation cache: %w", err)
		}
	}

	return &Runtime{
		cache:         cache,
		logger:        cfg.Logger,
		cacheDir:      cfg.CacheDir,
		modules:       make(map[string]*CompiledFlare),
		globalSem:     make(chan struct{}, cfg.GlobalMaxExec),
		globalMaxExec: cfg.GlobalMaxExec,
	}, nil
}

// SetHostAPIConfig configures the host functions registered on each per-module
// wazero runtime. Must be called before LoadModule.
func (rt *Runtime) SetHostAPIConfig(cfg HostAPIConfig) {
	rt.hostAPICfg = &cfg
}

// LoadModule compiles a Wasm binary and registers it under the flare config.
// Replaces any previously loaded module with the same name.
func (rt *Runtime) LoadModule(ctx context.Context, cfg *FlareConfig) error {
	if rt.closed.Load() {
		return fmt.Errorf("corona: runtime closed")
	}

	memPages := memoryPages(cfg.Limits.MaxMemoryBytes)

	runtimeCfg := wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(memPages)

	if rt.cache != nil {
		runtimeCfg = runtimeCfg.WithCompilationCache(rt.cache)
	}

	r := wazero.NewRuntimeWithConfig(ctx, runtimeCfg)

	if rt.hostAPICfg != nil {
		if err := RegisterHostAPI(ctx, r, *rt.hostAPICfg); err != nil {
			_ = r.Close(ctx)
			return fmt.Errorf("corona: register host API for %q: %w", cfg.Name, err)
		}
	}

	compiled, err := r.CompileModule(ctx, cfg.WasmBytes)
	if err != nil {
		r.Close(ctx)
		return fmt.Errorf("corona: compile module %q: %w", cfg.Name, err)
	}

	maxConcurrent := int(cfg.Limits.MaxConcurrent)
	if maxConcurrent <= 0 {
		maxConcurrent = 64
	}
	if maxConcurrent > 128 {
		maxConcurrent = 128
	}

	cf := &CompiledFlare{
		config:     cfg,
		compiled:   compiled,
		wazRuntime: r,
		memPages:   memPages,
		pool:       make(chan *flareInstance, cfg.Limits.PoolMax),
		sem:        make(chan struct{}, maxConcurrent),
		logger:     rt.logger.With("flare", cfg.Name, "domain", cfg.Domain),
	}

	rt.mu.Lock()
	old, exists := rt.modules[cfg.Name]
	rt.modules[cfg.Name] = cf
	rt.mu.Unlock()

	if exists {
		old.Close(ctx)
	}

	rt.logger.Info("corona: module loaded", "flare", cfg.Name, "domain", cfg.Domain, "wasm_size", len(cfg.WasmBytes))
	return nil
}

// GetModule returns a compiled flare by name.
func (rt *Runtime) GetModule(name string) (*CompiledFlare, bool) {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	cf, ok := rt.modules[name]
	return cf, ok
}

// UnloadModule removes and closes a compiled flare.
func (rt *Runtime) UnloadModule(ctx context.Context, name string) {
	rt.mu.Lock()
	cf, ok := rt.modules[name]
	if ok {
		delete(rt.modules, name)
	}
	rt.mu.Unlock()

	if ok {
		cf.Close(ctx)
		rt.logger.Info("corona: module unloaded", "flare", name)
	}
}

// AcquireGlobal acquires a slot from the node-level execution semaphore.
// Returns false if the semaphore is full (503 should be returned).
func (rt *Runtime) AcquireGlobal() bool {
	select {
	case rt.globalSem <- struct{}{}:
		return true
	default:
		return false
	}
}

// ReleaseGlobal releases a slot back to the node-level semaphore.
func (rt *Runtime) ReleaseGlobal() {
	<-rt.globalSem
}

// Close shuts down the runtime and all loaded modules.
func (rt *Runtime) Close(ctx context.Context) error {
	if !rt.closed.CompareAndSwap(false, true) {
		return nil
	}

	rt.mu.Lock()
	modules := make(map[string]*CompiledFlare, len(rt.modules))
	for k, v := range rt.modules {
		modules[k] = v
	}
	rt.modules = make(map[string]*CompiledFlare)
	rt.mu.Unlock()

	for name, cf := range modules {
		cf.Close(ctx)
		rt.logger.Debug("corona: closed module", "flare", name)
	}

	if rt.cache != nil {
		if closer, ok := rt.cache.(interface{ Close(context.Context) error }); ok {
			return closer.Close(ctx)
		}
	}
	return nil
}

func memoryPages(maxBytes int64) uint32 {
	if maxBytes <= 0 {
		return defaultMemoryPages
	}
	pages := uint32(maxBytes / wasmPageSize)
	if pages == 0 {
		pages = 1
	}
	if pages > hardCapMemoryPages {
		pages = hardCapMemoryPages
	}
	return pages
}
