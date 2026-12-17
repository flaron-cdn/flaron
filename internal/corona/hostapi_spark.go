package corona

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/flaron-cdn/flaron/internal/spark"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const maxSparkPullPerInvocation int32 = 1

const (
	sparkOK            int32 = 0
	sparkErrInvalidTTL int32 = 1
	sparkErrTooLarge   int32 = 2
	sparkErrWriteLimit int32 = 3
	sparkErrQuota      int32 = 4
	sparkErrNotAvail   int32 = 5
	sparkErrInternal   int32 = 6
	sparkErrReadLimit  int32 = 7
	sparkErrBadKey     int32 = 8
	sparkErrNoCapab    int32 = 9
)

var kvKeyRe = regexp.MustCompile(`^[a-zA-Z0-9:._\-]{1,256}$`)

func validKVKey(key string) bool {
	if !kvKeyRe.MatchString(key) {
		return false
	}
	if strings.HasPrefix(key, "__flaron:") || strings.HasPrefix(key, "__sys:") {
		return false
	}
	return true
}

func registerSparkOps(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerSparkGet(b, cfg)
	registerSparkSet(b, cfg)
	registerSparkDelete(b, cfg)
	registerSparkList(b, cfg)
	registerSparkPull(b, cfg)
}

func sparkSiteID(ic *InvocationContext) string {
	if ic.FlareConfig != nil {
		return ic.FlareConfig.Domain
	}
	return ""
}

func sparkWriteLimit(ic *InvocationContext) int32 {
	if ic.FlareConfig != nil && ic.FlareConfig.Limits.MaxSparkWritesPer > 0 {
		return ic.FlareConfig.Limits.MaxSparkWritesPer
	}
	return 100
}

func sparkReadLimit(ic *InvocationContext) int32 {
	if ic.FlareConfig != nil && ic.FlareConfig.Limits.MaxSparkReadsPer > 0 {
		return ic.FlareConfig.Limits.MaxSparkReadsPer
	}
	return 100
}

func kvValueLimit(ic *InvocationContext) int32 {
	if ic.FlareConfig != nil && ic.FlareConfig.Limits.MaxKVValueBytes > 0 {
		return ic.FlareConfig.Limits.MaxKVValueBytes
	}
	return 65536
}

// spark_get(key_ptr, key_len) -> i64(ptr, len)
// Returns 4-byte TTL (uint32 LE, seconds remaining) followed by value bytes.
// Returns 0 if key not found or Spark not configured.
func registerSparkGet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.SparkStore == nil {
				stack[0] = 0
				return
			}

			if ic.SparkReadCount >= sparkReadLimit(ic) {
				stack[0] = 0
				return
			}

			keyPtr, keyLen := decodePtrLen(stack)
			keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
			if err != nil {
				cfg.Logger.Error("corona: spark_get read key failed", "error", err)
				stack[0] = 0
				return
			}

			key := string(keyBytes)
			if !validKVKey(key) {
				stack[0] = 0
				return
			}

			ic.SparkReadCount++

			value, ttlSecs, found := cfg.SparkStore.GetWithTTL(sparkSiteID(ic), key)
			if !found {
				stack[0] = 0
				return
			}

			ic.SparkUsed = true

			result := make([]byte, 4, 4+len(value))
			binary.LittleEndian.PutUint32(result[:4], uint32(ttlSecs))
			result = append(result, value...)

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, result, "spark_get")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("spark_get")
}

// spark_set(key_ptr, key_len, val_ptr, val_len, ttl_secs: i32) -> i32
func registerSparkSet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.SparkStore == nil {
				stack[0] = api.EncodeI32(sparkErrNotAvail)
				return
			}

			if ic.FlareConfig != nil && !ic.FlareConfig.WritesSparkKV {
				stack[0] = api.EncodeI32(sparkErrNoCapab)
				return
			}

			if ic.SparkWriteCount >= sparkWriteLimit(ic) {
				stack[0] = api.EncodeI32(sparkErrWriteLimit)
				return
			}

			keyPtr := api.DecodeU32(stack[0])
			keyLen := api.DecodeU32(stack[1])
			valPtr := api.DecodeU32(stack[2])
			valLen := api.DecodeU32(stack[3])
			ttlSecs := api.DecodeI32(stack[4])

			keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
			if err != nil {
				cfg.Logger.Error("corona: spark_set read key failed", "error", err)
				stack[0] = api.EncodeI32(sparkErrInternal)
				return
			}

			key := string(keyBytes)
			if !validKVKey(key) {
				stack[0] = api.EncodeI32(sparkErrBadKey)
				return
			}

			valBytes, err := readFromGuest(mod, valPtr, valLen)
			if err != nil {
				cfg.Logger.Error("corona: spark_set read value failed", "error", err)
				stack[0] = api.EncodeI32(sparkErrInternal)
				return
			}

			if int32(len(valBytes)) > kvValueLimit(ic) {
				stack[0] = api.EncodeI32(sparkErrTooLarge)
				return
			}

			ic.SparkWriteCount++

			err = cfg.SparkStore.Set(sparkSiteID(ic), key, valBytes, int64(ttlSecs))
			if err != nil {
				switch {
				case errors.Is(err, spark.ErrInvalidTTL):
					stack[0] = api.EncodeI32(sparkErrInvalidTTL)
				case errors.Is(err, spark.ErrValueTooLarge):
					stack[0] = api.EncodeI32(sparkErrTooLarge)
				case errors.Is(err, spark.ErrDiskQuota):
					stack[0] = api.EncodeI32(sparkErrQuota)
				default:
					cfg.Logger.Warn("corona: spark_set failed", "error", err)
					stack[0] = api.EncodeI32(sparkErrInternal)
				}
				return
			}

			ic.SparkUsed = true
			stack[0] = api.EncodeI32(sparkOK)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI32}).
		Export("spark_set")
}

// spark_delete(key_ptr, key_len) — void, requires WritesSparkKV
func registerSparkDelete(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.SparkStore == nil {
				return
			}

			if ic.FlareConfig != nil && !ic.FlareConfig.WritesSparkKV {
				return
			}

			if ic.SparkWriteCount >= sparkWriteLimit(ic) {
				return
			}

			keyPtr, keyLen := decodePtrLen(stack)
			keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
			if err != nil {
				cfg.Logger.Error("corona: spark_delete read key failed", "error", err)
				return
			}

			key := string(keyBytes)
			if !validKVKey(key) {
				return
			}

			ic.SparkWriteCount++
			cfg.SparkStore.Delete(sparkSiteID(ic), key)
			ic.SparkUsed = true
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{}).
		Export("spark_delete")
}

// spark_list() -> i64(ptr, len) — JSON array of keys
func registerSparkList(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.SparkStore == nil {
				stack[0] = 0
				return
			}

			if ic.SparkReadCount >= sparkReadLimit(ic) {
				stack[0] = 0
				return
			}

			ic.SparkReadCount++

			keys := cfg.SparkStore.ListKeys(sparkSiteID(ic))
			if keys == nil {
				keys = make([]string, 0)
			}

			data, err := json.Marshal(keys)
			if err != nil {
				cfg.Logger.Error("corona: spark_list marshal failed", "error", err)
				stack[0] = 0
				return
			}

			ic.SparkUsed = true
			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, data, "spark_list")
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("spark_list")
}

// spark_pull(node_id_ptr, node_id_len, keys_json_ptr, keys_json_len) -> i32
// Pulls a list of keys from another node's Spark store into this node.
// Returns >=0 on success (count of keys migrated), or negative on error
// where -code is one of the sparkErr* constants. Rate limited to 1 pull
// per invocation.
func registerSparkPull(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.SparkStore == nil {
				stack[0] = api.EncodeI32(-sparkErrNotAvail)
				return
			}
			if cfg.EdgeRegistry == nil {
				stack[0] = api.EncodeI32(-sparkErrNotAvail)
				return
			}

			if ic.FlareConfig != nil && !ic.FlareConfig.WritesSparkKV {
				stack[0] = api.EncodeI32(-sparkErrNoCapab)
				return
			}

			if ic.SparkPullCount >= maxSparkPullPerInvocation {
				stack[0] = api.EncodeI32(-sparkErrWriteLimit)
				return
			}

			nodeIDPtr := api.DecodeU32(stack[0])
			nodeIDLen := api.DecodeU32(stack[1])
			keysPtr := api.DecodeU32(stack[2])
			keysLen := api.DecodeU32(stack[3])

			nodeIDBytes, err := readFromGuest(mod, nodeIDPtr, nodeIDLen)
			if err != nil {
				cfg.Logger.Error("corona: spark_pull read node id failed", "error", err)
				stack[0] = api.EncodeI32(-sparkErrInternal)
				return
			}
			originNodeID := strings.TrimSpace(string(nodeIDBytes))
			if originNodeID == "" || originNodeID == cfg.NodeID {
				stack[0] = api.EncodeI32(-sparkErrBadKey)
				return
			}

			keysBytes, err := readFromGuest(mod, keysPtr, keysLen)
			if err != nil {
				cfg.Logger.Error("corona: spark_pull read keys failed", "error", err)
				stack[0] = api.EncodeI32(-sparkErrInternal)
				return
			}
			var keys []string
			if err := json.Unmarshal(keysBytes, &keys); err != nil {
				stack[0] = api.EncodeI32(-sparkErrBadKey)
				return
			}
			if len(keys) == 0 {
				ic.SparkPullCount++
				ic.SparkUsed = true
				stack[0] = api.EncodeI32(0)
				return
			}
			for _, k := range keys {
				if !validKVKey(k) {
					stack[0] = api.EncodeI32(-sparkErrBadKey)
					return
				}
			}

			addr, ok := cfg.EdgeRegistry.GetEdgeNodeAddr(originNodeID)
			if !ok || addr == "" {
				stack[0] = api.EncodeI32(-sparkErrNotAvail)
				return
			}

			ic.SparkPullCount++

			written, err := spark.Pull(ctx, cfg.SparkStore, addr, sparkSiteID(ic), keys, cfg.PullTLSConfig)
			if err != nil {
				cfg.Logger.Warn("corona: spark_pull failed",
					"origin", originNodeID, "site", sparkSiteID(ic), "error", err)
				stack[0] = api.EncodeI32(-sparkErrInternal)
				return
			}

			ic.SparkUsed = true
			stack[0] = api.EncodeI32(int32(len(written)))
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI32}).
		Export("spark_pull")
}
