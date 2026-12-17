package corona

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/tetratelabs/wazero/api"
)

// HookCallback identifies a wasm function table entry to be invoked as a
// pipeline hook. Registered by register_response_body_hook and held by the
// hook closure until the drain phase re-enters the flare module.
type HookCallback struct {
	Name      string
	TableIdx  uint32
	Priority  int32
	FlareName string
}

const (
	maxRequestBodySize  = 10 << 20 // 10MB max request body read
	guestBaseOffset     = 4096     // start writing guest data after first page
	maxStdioBufferBytes = 64 << 10 // 64 KiB cap on captured WASM stdout/stderr
)

// cappedBuffer caps captured WASM stdout/stderr to prevent host heap OOM.
type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.max > 0 {
		rem := c.max - c.buf.Len()
		if rem > 0 {
			if len(p) > rem {
				_, _ = c.buf.Write(p[:rem])
			} else {
				_, _ = c.buf.Write(p)
			}
		}
	}
	return len(p), nil
}

// InvocationContext holds per-invocation state shared between host functions.
// Each HTTP request gets its own InvocationContext — never shared between goroutines.
type InvocationContext struct {
	// Request data (read by host functions)
	Method  string
	URL     string
	Headers http.Header
	Body    []byte

	// Response data (written by host functions)
	RespStatus  int
	RespHeaders map[string]string
	RespBody    []byte

	// RespStatusSet records whether the flare explicitly called
	// resp_set_status during the invocation. Transform-mode middleware
	// (and pkg/coronatest's InvokeTransform helper) consult this to
	// distinguish "flare set status to N" from "flare left the default
	// alone". Required because RespStatus defaults to 200 to keep Respond
	// mode happy when a flare returns without setting an explicit status.
	RespStatusSet bool

	// RespBodySet records whether the flare explicitly called
	// resp_body_set during the invocation. Transform-mode merge logic
	// uses this to distinguish "flare set body to empty" from "flare did
	// not touch the body".
	RespBodySet bool

	// Flare config for capability checks
	FlareConfig *FlareConfig

	// DomainConfig is the full domain configuration for this request, used
	// by Quasar storage host functions to resolve bucket bindings. Set by
	// the caller after NewInvocationContext. nil if Quasar is not wired up.
	DomainConfig *pb.DomainConfig

	// Per-invocation counters for rate limiting
	FetchCount       int32
	SparkWriteCount  int32
	SparkReadCount   int32
	SparkPullCount   int32
	PlasmaWriteCount int32
	PlasmaReadCount  int32
	SnowflakeCount   int32
	StorageOpCount   int32
	LogCount         int32
	// HookCount tracks register_response_hook calls per invocation,
	// including any nested registrations made from within a hook body.
	// Knox cap: 16 total per invocation.
	HookCount int32

	// StorageLastError is the int32 error code from the most recent Quasar
	// storage host call in this invocation. Zero = storageOK, negative =
	// error code from internal/corona/hostapi_storage.go. The storage_last_error
	// host function surfaces this to guest code so SDKs can wrap storage
	// results as Result<T, StorageError> without a side channel. In v1.0 the
	// stubs always set this to storageErrNotImpl on any call; v1.1 Quasar
	// will write real codes. Zero value (storageOK) is the correct initial
	// state — no explicit initialization needed in NewInvocationContext.
	StorageLastError int32

	// PipelineState is the per-request hook registry. nil when this flare
	// runs outside an active pipeline (e.g. tests). The host function
	// register_response_hook reads this to register hooks against the
	// in-flight request, never against process-global state.
	PipelineState *pipeline.State

	// InHook is set to true while a wasm-callback hook is executing on the
	// pipeline drain path. The response-mutating host functions
	// (resp_set_status, resp_header_set) check this flag and route writes
	// to HookSnap instead of the InvocationContext fields, since the main
	// invocation has already returned and its RespHeaders/RespStatus are
	// no longer load-bearing. Toggled per hook call by the closure that
	// pipeline.State.RegisterHook captured.
	InHook bool

	// HookSnap is the response snapshot the active wasm-callback hook is
	// allowed to read and mutate. Non-nil only when InHook is true.
	HookSnap *pipeline.ResponseSnapshot

	// hookMod is the wazero module instance that originally served the
	// request. Captured on Invoke so that wasm-callback hooks registered by
	// the flare can re-enter the same instance during pipeline drain. The
	// instance is kept alive past Invoke return via state.AddCleanup.
	hookMod api.Module

	// hookExecCtx is the flare's execution context (with MaxDurationMS
	// timeout). Wasm-callback hooks re-use this budget so an exhausted
	// flare cannot make useful progress on the drain path.
	hookExecCtx context.Context

	// SparkUsed is set true when any spark host function executes successfully.
	// Triggers X-Spark-Node response header so clients can detect site affinity.
	SparkUsed bool

	// WebSocket context (set for WS flare invocations)
	WsConnID    string
	WsEventType string
	WsEventData []byte
	WsCloseCode int
	WsSend      func([]byte) error
	WsClose     func(int) error

	// Captured stdout/stderr from Wasm (bounded)
	stdout io.Writer
	stderr io.Writer

	// Guest memory tracking for data exchange
	guestAllocPtr uint32
}

// NewInvocationContext creates a context from an HTTP request.
func NewInvocationContext(r *http.Request, cfg *FlareConfig) (*InvocationContext, error) {
	var body []byte
	if cfg.RequiresBody && r.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, maxRequestBodySize+1))
		if err != nil {
			return nil, fmt.Errorf("corona: read request body: %w", err)
		}
		if len(body) > maxRequestBodySize {
			body = body[:maxRequestBodySize]
		}
	}

	headers := sanitizeRequestHeaders(r.Header, cfg)

	return &InvocationContext{
		Method:      r.Method,
		URL:         r.URL.String(),
		Headers:     headers,
		Body:        body,
		FlareConfig: cfg,
		RespStatus:  200,
		RespHeaders: make(map[string]string),
		stdout:      &cappedBuffer{max: maxStdioBufferBytes},
		stderr:      &cappedBuffer{max: maxStdioBufferBytes},
	}, nil
}

// sanitizeRequestHeaders clones request headers and strips raw auth/edge
// headers unless the flare explicitly requests raw auth access.
func sanitizeRequestHeaders(src http.Header, cfg *FlareConfig) http.Header {
	headers := src.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	if cfg == nil || !cfg.RequiresRawAuth {
		headers.Del("Authorization")
		headers.Del("Cookie")
		for name := range headers {
			lower := strings.ToLower(name)
			if strings.HasPrefix(lower, "x-flaron-") || strings.HasPrefix(lower, "x-halo-") {
				headers.Del(name)
			}
		}
	}
	return headers
}

// writeRequestToGuest marshals request data into the guest module's linear memory.
// Uses a simple protocol: guest exports "alloc" to request memory blocks.
func (ic *InvocationContext) writeRequestToGuest(mod api.Module) error {
	allocFn := mod.ExportedFunction("alloc")
	if allocFn == nil {
		// Guest doesn't export alloc — it must read request via host functions only.
		// This is fine for the host-function-based API.
		return nil
	}
	return nil
}

// readResponseFromGuest reads the flare's response from the handle_request return value.
// Return convention: i64 where high 32 bits = action enum, low 32 bits = reserved.
func (ic *InvocationContext) readResponseFromGuest(mod api.Module, results []uint64) (*ExecutionResult, error) {
	action := FlareActionRespond
	if len(results) > 0 {
		actionCode := uint32(results[0] >> 32)
		switch actionCode {
		case 1:
			action = FlareActionRespond
		case 2:
			action = FlareActionTransform
		case 3:
			action = FlareActionPassThrough
		default:
			action = FlareActionRespond
		}
	}

	return &ExecutionResult{
		Action:  action,
		Status:  ic.RespStatus,
		Headers: ic.RespHeaders,
		Body:    ic.RespBody,
	}, nil
}

// writeToGuest allocates memory in the guest and writes data, honoring ctx
// cancellation so guest alloc cannot outlive MaxDurationMS.
// Returns (ptr, len) in the guest's address space.
func (ic *InvocationContext) writeToGuest(ctx context.Context, mod api.Module, data []byte) (uint32, uint32, error) {
	mem := mod.Memory()
	if mem == nil {
		return 0, 0, fmt.Errorf("corona: module has no memory export")
	}

	size := uint32(len(data))
	if size == 0 {
		return 0, 0, nil
	}

	if ctx == nil {
		ctx = context.Background()
	}

	allocFn := mod.ExportedFunction("alloc")
	if allocFn != nil {
		results, err := allocFn.Call(ctx, uint64(size))
		if err != nil {
			return 0, 0, fmt.Errorf("corona: guest alloc(%d) failed: %w", size, err)
		}
		ptr := uint32(results[0])
		if !mem.Write(ptr, data) {
			return 0, 0, fmt.Errorf("corona: write %d bytes at offset %d failed: out of bounds", size, ptr)
		}
		return ptr, size, nil
	}

	// Fallback: use tracked offset for simple linear allocation
	ptr := ic.guestAllocPtr
	if ptr < guestBaseOffset {
		ptr = guestBaseOffset
	}
	if !mem.Write(ptr, data) {
		return 0, 0, fmt.Errorf("corona: write %d bytes at offset %d failed: out of bounds", size, ptr)
	}
	ic.guestAllocPtr = ptr + size
	// Align to 8 bytes
	if ic.guestAllocPtr%8 != 0 {
		ic.guestAllocPtr += 8 - (ic.guestAllocPtr % 8)
	}
	return ptr, size, nil
}

// readFromGuest reads data from guest linear memory with bounds checking.
func readFromGuest(mod api.Module, ptr, size uint32) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	mem := mod.Memory()
	if mem == nil {
		return nil, fmt.Errorf("corona: module has no memory export")
	}

	memSize := mem.Size()
	if uint64(ptr)+uint64(size) > uint64(memSize) {
		return nil, fmt.Errorf("corona: read out of bounds: ptr=%d size=%d memSize=%d", ptr, size, memSize)
	}

	data, ok := mem.Read(ptr, size)
	if !ok {
		return nil, fmt.Errorf("corona: memory read failed at ptr=%d size=%d", ptr, size)
	}

	// Copy into Go-managed memory — never hold references to Wasm linear memory
	// after the host function returns (security requirement 1.2).
	result := make([]byte, len(data))
	copy(result, data)
	return result, nil
}

// writePtrLen encodes a (ptr, len) pair as a single i64 return value.
func writePtrLen(ptr, length uint32) uint64 {
	return uint64(ptr)<<32 | uint64(length)
}

// decodePtrLen decodes a (ptr, len) pair from two i32 stack values.
func decodePtrLen(stack []uint64) (uint32, uint32) {
	return api.DecodeU32(stack[0]), api.DecodeU32(stack[1])
}

// encodeI32 writes an int32 as little-endian bytes.
func encodeI32(v int32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(v))
	return b
}
