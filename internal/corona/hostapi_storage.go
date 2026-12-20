package corona

// Quasar storage host functions (v1.1 — real implementation).
//
// This file registers six storage host functions on the flaron/v1 module.
// Signatures, error codes, and return encoding are the frozen v1.0 ABI;
// bodies are replaced in-place by v1.1 Quasar without touching signatures.
//
// Error code space (int32, 0 = success, negative = error):
//
//	storageOK                =   0  operation succeeded
//	storageErrNotImpl        =  -1  kept for forward-compat; no longer returned
//	storageErrBindingUnk     =  -2  binding name not in DomainConfig.bucket_bindings
//	storageErrKeyNotFound    =  -3  key does not exist
//	storageErrKeyInvalid     =  -4  key fails validation
//	storageErrValueTooLarge  =  -5  value exceeds per-object size cap
//	storageErrQuotaExceeded  =  -6  bucket or site quota exhausted
//	storageErrAccessDenied   =  -7  flare lacks capability for binding
//	storageErrRateLimited    =  -8  per-request read/write budget exhausted
//	storageErrCursorInvalid  =  -9  list cursor malformed or expired
//	storageErrListLimit      = -10  list page size beyond cap
//	storageErrInternal       = -11  host error
//	storageErrBucketGone     = -12  binding references a deleted bucket

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/quasar/backend"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	storageOK               int32 = 0
	storageErrNotImpl       int32 = -1
	storageErrBindingUnk    int32 = -2
	storageErrKeyNotFound   int32 = -3
	storageErrKeyInvalid    int32 = -4
	storageErrValueTooLarge int32 = -5
	storageErrQuotaExceeded int32 = -6
	storageErrAccessDenied  int32 = -7
	storageErrRateLimited   int32 = -8
	storageErrCursorInvalid int32 = -9
	storageErrListLimit     int32 = -10
	storageErrInternal      int32 = -11
	storageErrBucketGone    int32 = -12
)

const (
	storageMaxKeyBytes         = 1024
	storageMaxListLimit        = 1000
	storageMaxOpsPerInvocation = 100
	storageDefaultMaxGetBytes  = 16 << 20 // 16 MiB default cap on host-side storage_get read
)

func storageGetMaxBytes(ic *InvocationContext) int64 {
	const hardCapBytes = int64(hardCapMemoryPages) << 16 // 128 MiB
	if ic != nil && ic.FlareConfig != nil && ic.FlareConfig.Limits.MaxMemoryBytes > 0 {
		m := ic.FlareConfig.Limits.MaxMemoryBytes
		if m > hardCapBytes {
			return hardCapBytes
		}
		return m
	}
	return storageDefaultMaxGetBytes
}

func chargeStorageOp(ic *InvocationContext) bool {
	if ic.StorageOpCount >= storageMaxOpsPerInvocation {
		return false
	}
	ic.StorageOpCount++
	return true
}

type storageCap int

const (
	capRead storageCap = iota
	capWrite
	capList
	capDelete
)

// registerStorageOps registers the six Quasar storage host functions on the
// flaron/v1 module.
func registerStorageOps(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerStorageGet(b, cfg)
	registerStoragePut(b, cfg)
	registerStorageDelete(b, cfg)
	registerStorageList(b, cfg)
	registerStorageHead(b, cfg)
	registerStorageLastError(b, cfg)
}

// storage_get(binding_ptr, binding_len, key_ptr, key_len) -> i64(ptr, len)
// Returns the raw object bytes on success; 0 on error. Check storage_last_error.
func registerStorageGet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			if !chargeStorageOp(ic) {
				ic.StorageLastError = storageErrRateLimited
				stack[0] = 0
				return
			}

			bindingPtr, bindingLen := decodePtrLen(stack)
			keyPtr := api.DecodeU32(stack[2])
			keyLen := api.DecodeU32(stack[3])

			bindingName, key, code := readStorageArgs(mod, bindingPtr, bindingLen, keyPtr, keyLen)
			if code != storageOK {
				ic.StorageLastError = code
				stack[0] = 0
				return
			}

			be, code := storageResolveBackend(ctx, ic, cfg, bindingName, capRead)
			if code != storageOK {
				ic.StorageLastError = code
				stack[0] = 0
				return
			}

			rc, info, err := be.Get(ctx, key)
			if err != nil {
				ic.StorageLastError = storageBackendErrCode(err)
				stack[0] = 0
				return
			}
			defer func() { _ = rc.Close() }()

			maxRead := storageGetMaxBytes(ic)
			if info != nil && info.Size > maxRead {
				ic.StorageLastError = storageErrValueTooLarge
				stack[0] = 0
				return
			}

			data, err := io.ReadAll(io.LimitReader(rc, maxRead+1))
			if err != nil {
				ic.StorageLastError = storageErrInternal
				stack[0] = 0
				return
			}
			if int64(len(data)) > maxRead {
				ic.StorageLastError = storageErrValueTooLarge
				stack[0] = 0
				return
			}

			ptr, size, err := ic.writeToGuest(ctx, mod, data)
			if err != nil {
				ic.StorageLastError = storageErrInternal
				stack[0] = 0
				return
			}

			ic.StorageLastError = storageOK
			stack[0] = writePtrLen(ptr, size)
		}), []api.ValueType{
			api.ValueTypeI32, api.ValueTypeI32,
			api.ValueTypeI32, api.ValueTypeI32,
		}, []api.ValueType{api.ValueTypeI64}).
		Export("storage_get")
}

// storage_put(binding_ptr, binding_len, key_ptr, key_len,
//
//	val_ptr, val_len, ct_ptr, ct_len) -> i32
//
// Returns storageOK or an error code.
func registerStoragePut(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = api.EncodeI32(storageErrInternal)
				return
			}

			if !chargeStorageOp(ic) {
				ic.StorageLastError = storageErrRateLimited
				stack[0] = api.EncodeI32(storageErrRateLimited)
				return
			}

			bindingPtr := api.DecodeU32(stack[0])
			bindingLen := api.DecodeU32(stack[1])
			keyPtr := api.DecodeU32(stack[2])
			keyLen := api.DecodeU32(stack[3])
			valPtr := api.DecodeU32(stack[4])
			valLen := api.DecodeU32(stack[5])
			ctPtr := api.DecodeU32(stack[6])
			ctLen := api.DecodeU32(stack[7])

			bindingName, key, code := readStorageArgs(mod, bindingPtr, bindingLen, keyPtr, keyLen)
			if code != storageOK {
				ic.StorageLastError = code
				stack[0] = api.EncodeI32(code)
				return
			}

			be, code := storageResolveBackend(ctx, ic, cfg, bindingName, capWrite)
			if code != storageOK {
				ic.StorageLastError = code
				stack[0] = api.EncodeI32(code)
				return
			}

			val, err := readFromGuest(mod, valPtr, valLen)
			if err != nil {
				ic.StorageLastError = storageErrInternal
				stack[0] = api.EncodeI32(storageErrInternal)
				return
			}

			ct := "application/octet-stream"
			if ctLen > 0 {
				ctBytes, err := readFromGuest(mod, ctPtr, ctLen)
				if err == nil && len(ctBytes) > 0 {
					ct = string(ctBytes)
				}
			}

			// Enforce per-binding max object size.
			var binding *pb.BucketBinding
			for _, bb := range ic.DomainConfig.BucketBindings {
				if bb.LogicalName == bindingName {
					binding = bb
					break
				}
			}
			if binding != nil && binding.MaxObjectSizeBytes > 0 && int64(len(val)) > int64(binding.MaxObjectSizeBytes) {
				ic.StorageLastError = storageErrValueTooLarge
				stack[0] = api.EncodeI32(storageErrValueTooLarge)
				return
			}

			if _, err := be.Put(ctx, key, bytes.NewReader(val), int64(len(val)), ct); err != nil {
				code := storageBackendErrCode(err)
				ic.StorageLastError = code
				stack[0] = api.EncodeI32(code)
				return
			}

			ic.StorageLastError = storageOK
			stack[0] = api.EncodeI32(storageOK)
		}), []api.ValueType{
			api.ValueTypeI32, api.ValueTypeI32,
			api.ValueTypeI32, api.ValueTypeI32,
			api.ValueTypeI32, api.ValueTypeI32,
			api.ValueTypeI32, api.ValueTypeI32,
		}, []api.ValueType{api.ValueTypeI32}).
		Export("storage_put")
}

// storage_delete(binding_ptr, binding_len, key_ptr, key_len) -> i32
// Returns storageOK or an error code.
func registerStorageDelete(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = api.EncodeI32(storageErrInternal)
				return
			}

			if !chargeStorageOp(ic) {
				ic.StorageLastError = storageErrRateLimited
				stack[0] = api.EncodeI32(storageErrRateLimited)
				return
			}

			bindingPtr, bindingLen := decodePtrLen(stack)
			keyPtr := api.DecodeU32(stack[2])
			keyLen := api.DecodeU32(stack[3])

			bindingName, key, code := readStorageArgs(mod, bindingPtr, bindingLen, keyPtr, keyLen)
			if code != storageOK {
				ic.StorageLastError = code
				stack[0] = api.EncodeI32(code)
				return
			}

			be, code := storageResolveBackend(ctx, ic, cfg, bindingName, capDelete)
			if code != storageOK {
				ic.StorageLastError = code
				stack[0] = api.EncodeI32(code)
				return
			}

			if err := be.Delete(ctx, key); err != nil {
				code := storageBackendErrCode(err)
				ic.StorageLastError = code
				stack[0] = api.EncodeI32(code)
				return
			}

			ic.StorageLastError = storageOK
			stack[0] = api.EncodeI32(storageOK)
		}), []api.ValueType{
			api.ValueTypeI32, api.ValueTypeI32,
			api.ValueTypeI32, api.ValueTypeI32,
		}, []api.ValueType{api.ValueTypeI32}).
		Export("storage_delete")
}

// storage_list(binding_ptr, binding_len, prefix_ptr, prefix_len,
//
//	cursor_ptr, cursor_len, limit) -> i64(ptr, len)
//
// Returns JSON {"items":[...],"next_cursor":"..."} on success; 0 on error.
func registerStorageList(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			if !chargeStorageOp(ic) {
				ic.StorageLastError = storageErrRateLimited
				stack[0] = 0
				return
			}

			bindingPtr, bindingLen := decodePtrLen(stack)
			prefixPtr := api.DecodeU32(stack[2])
			prefixLen := api.DecodeU32(stack[3])
			cursorPtr := api.DecodeU32(stack[4])
			cursorLen := api.DecodeU32(stack[5])
			limit := int(api.DecodeI32(stack[6]))

			bindingBytes, err := readFromGuest(mod, bindingPtr, bindingLen)
			if err != nil {
				ic.StorageLastError = storageErrInternal
				stack[0] = 0
				return
			}
			bindingName := string(bindingBytes)

			be, code := storageResolveBackend(ctx, ic, cfg, bindingName, capList)
			if code != storageOK {
				ic.StorageLastError = code
				stack[0] = 0
				return
			}

			if limit <= 0 {
				limit = 100
			}
			if limit > storageMaxListLimit {
				ic.StorageLastError = storageErrListLimit
				stack[0] = 0
				return
			}

			var prefix, cursor string
			if prefixLen > 0 {
				b, err := readFromGuest(mod, prefixPtr, prefixLen)
				if err != nil {
					ic.StorageLastError = storageErrInternal
					stack[0] = 0
					return
				}
				prefix = string(b)
			}
			if cursorLen > 0 {
				b, err := readFromGuest(mod, cursorPtr, cursorLen)
				if err != nil {
					ic.StorageLastError = storageErrInternal
					stack[0] = 0
					return
				}
				cursor = string(b)
			}

			items, nextCursor, err := be.List(ctx, prefix, cursor, limit)
			if err != nil {
				ic.StorageLastError = storageBackendErrCode(err)
				stack[0] = 0
				return
			}

			type listItem struct {
				Key         string `json:"key"`
				Size        int64  `json:"size"`
				ContentType string `json:"content_type"`
				ETag        string `json:"etag"`
			}
			type listResp struct {
				Items      []listItem `json:"items"`
				NextCursor string     `json:"next_cursor"`
			}
			resp := listResp{
				Items:      make([]listItem, len(items)),
				NextCursor: nextCursor,
			}
			for i, it := range items {
				resp.Items[i] = listItem{
					Key:         it.Key,
					Size:        it.Size,
					ContentType: it.ContentType,
					ETag:        it.ETag,
				}
			}

			respJSON, err := json.Marshal(resp)
			if err != nil {
				ic.StorageLastError = storageErrInternal
				stack[0] = 0
				return
			}

			ptr, size, err := ic.writeToGuest(ctx, mod, respJSON)
			if err != nil {
				ic.StorageLastError = storageErrInternal
				stack[0] = 0
				return
			}

			ic.StorageLastError = storageOK
			stack[0] = writePtrLen(ptr, size)
		}), []api.ValueType{
			api.ValueTypeI32, api.ValueTypeI32,
			api.ValueTypeI32, api.ValueTypeI32,
			api.ValueTypeI32, api.ValueTypeI32,
			api.ValueTypeI32,
		}, []api.ValueType{api.ValueTypeI64}).
		Export("storage_list")
}

// storage_head(binding_ptr, binding_len, key_ptr, key_len) -> i64(ptr, len)
// Returns JSON {"key":...,"size":...,"content_type":...,"etag":...} on success; 0 on error.
func registerStorageHead(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			if !chargeStorageOp(ic) {
				ic.StorageLastError = storageErrRateLimited
				stack[0] = 0
				return
			}

			bindingPtr, bindingLen := decodePtrLen(stack)
			keyPtr := api.DecodeU32(stack[2])
			keyLen := api.DecodeU32(stack[3])

			bindingName, key, code := readStorageArgs(mod, bindingPtr, bindingLen, keyPtr, keyLen)
			if code != storageOK {
				ic.StorageLastError = code
				stack[0] = 0
				return
			}

			be, code := storageResolveBackend(ctx, ic, cfg, bindingName, capRead)
			if code != storageOK {
				ic.StorageLastError = code
				stack[0] = 0
				return
			}

			info, err := be.Head(ctx, key)
			if err != nil {
				ic.StorageLastError = storageBackendErrCode(err)
				stack[0] = 0
				return
			}

			type headResp struct {
				Key         string `json:"key"`
				Size        int64  `json:"size"`
				ContentType string `json:"content_type"`
				ETag        string `json:"etag"`
			}
			respJSON, err := json.Marshal(headResp{
				Key:         info.Key,
				Size:        info.Size,
				ContentType: info.ContentType,
				ETag:        info.ETag,
			})
			if err != nil {
				ic.StorageLastError = storageErrInternal
				stack[0] = 0
				return
			}

			ptr, size, err := ic.writeToGuest(ctx, mod, respJSON)
			if err != nil {
				ic.StorageLastError = storageErrInternal
				stack[0] = 0
				return
			}

			ic.StorageLastError = storageOK
			stack[0] = writePtrLen(ptr, size)
		}), []api.ValueType{
			api.ValueTypeI32, api.ValueTypeI32,
			api.ValueTypeI32, api.ValueTypeI32,
		}, []api.ValueType{api.ValueTypeI64}).
		Export("storage_head")
}

// storage_last_error() -> i32
// Returns the error code from the most recent storage call in this invocation.
func registerStorageLastError(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = api.EncodeI32(storageErrInternal)
				return
			}
			stack[0] = api.EncodeI32(ic.StorageLastError)
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI32}).
		Export("storage_last_error")
}

// storageResolveBackend looks up the bucket binding by name, checks the
// required capability, and returns the configured Backend. Returns
// (nil, errorCode) on any failure.
func storageResolveBackend(ctx context.Context, ic *InvocationContext, cfg HostAPIConfig, bindingName string, requiredCap storageCap) (backend.Backend, int32) {
	if ic.DomainConfig == nil || cfg.QuasarDispatcher == nil {
		return nil, storageErrInternal
	}

	var binding *pb.BucketBinding
	for _, b := range ic.DomainConfig.BucketBindings {
		if b.LogicalName == bindingName {
			binding = b
			break
		}
	}
	if binding == nil {
		return nil, storageErrBindingUnk
	}

	caps := binding.Capabilities
	if caps == nil {
		return nil, storageErrAccessDenied
	}
	switch requiredCap {
	case capRead:
		if !caps.CanRead {
			return nil, storageErrAccessDenied
		}
	case capWrite:
		if !caps.CanWrite {
			return nil, storageErrAccessDenied
		}
	case capList:
		if !caps.CanList {
			return nil, storageErrAccessDenied
		}
	case capDelete:
		if !caps.CanDelete {
			return nil, storageErrAccessDenied
		}
	}

	be, err := cfg.QuasarDispatcher.ForBucket(ctx, binding.BucketId)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			return nil, storageErrBucketGone
		}
		return nil, storageErrInternal
	}
	return be, storageOK
}

// readStorageArgs reads and validates the common (binding_ptr, binding_len,
// key_ptr, key_len) parameter group from the stack. Returns the decoded
// strings and storageOK, or ("", "", errorCode) on failure.
func readStorageArgs(mod api.Module, bindingPtr, bindingLen, keyPtr, keyLen uint32) (bindingName, key string, code int32) {
	bindingBytes, err := readFromGuest(mod, bindingPtr, bindingLen)
	if err != nil {
		return "", "", storageErrInternal
	}
	keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
	if err != nil {
		return "", "", storageErrInternal
	}
	if code := validateStorageKey(string(keyBytes)); code != storageOK {
		return "", "", code
	}
	return string(bindingBytes), string(keyBytes), storageOK
}

// validateStorageKey enforces the v1.1 key rules:
// UTF-8 only, max 1024 bytes, no null bytes, no ".." path segments, no
// "__" prefix (reserved for internal use).
func validateStorageKey(key string) int32 {
	if len(key) == 0 || len(key) > storageMaxKeyBytes {
		return storageErrKeyInvalid
	}
	if !utf8.ValidString(key) {
		return storageErrKeyInvalid
	}
	if strings.ContainsRune(key, 0) {
		return storageErrKeyInvalid
	}
	if strings.HasPrefix(key, "__") {
		return storageErrKeyInvalid
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == ".." {
			return storageErrKeyInvalid
		}
	}
	return storageOK
}

// storageBackendErrCode maps backend errors to storage error codes.
func storageBackendErrCode(err error) int32 {
	if errors.Is(err, backend.ErrObjectNotFound) {
		return storageErrKeyNotFound
	}
	if errors.Is(err, backend.ErrBucketNotFound) {
		return storageErrBucketGone
	}
	return storageErrInternal
}
