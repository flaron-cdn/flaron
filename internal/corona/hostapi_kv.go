package corona

import (
	"context"
	"encoding/binary"
	"encoding/json"

	"github.com/flaron-cdn/flaron/internal/edgeops"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	plasmaOK            int32 = 0
	plasmaErrNotAvail   int32 = 1
	plasmaErrWriteLimit int32 = 2
	plasmaErrTooLarge   int32 = 3
	plasmaErrBadKey     int32 = 4
	plasmaErrNoCapab    int32 = 5
	plasmaErrInternal   int32 = 6
)

func registerPlasmaOps(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerPlasmaGet(b, cfg)
	registerPlasmaSet(b, cfg)
	registerPlasmaDelete(b, cfg)
	registerPlasmaIncrement(b, cfg)
	registerPlasmaDecrement(b, cfg)
	registerPlasmaList(b, cfg)
}

func registerSecretOps(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerSecretGet(b, cfg)
}

func registerSnowflakeOp(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerSnowflakeID(b, cfg)
}

func plasmaWriteLimit(ic *InvocationContext) int32 {
	if ic.FlareConfig != nil && ic.FlareConfig.Limits.MaxPlasmaWritesPer > 0 {
		return ic.FlareConfig.Limits.MaxPlasmaWritesPer
	}
	return 20
}

func plasmaReadLimit(ic *InvocationContext) int32 {
	if ic.FlareConfig != nil && ic.FlareConfig.Limits.MaxPlasmaReadsPer > 0 {
		return ic.FlareConfig.Limits.MaxPlasmaReadsPer
	}
	return 50
}

func snowflakeLimit(ic *InvocationContext) int32 {
	if ic.FlareConfig != nil && ic.FlareConfig.Limits.MaxSnowflakePer > 0 {
		return ic.FlareConfig.Limits.MaxSnowflakePer
	}
	return 100
}

func plasmaSiteID(ic *InvocationContext) string {
	if ic.FlareConfig != nil {
		return ic.FlareConfig.Domain
	}
	return ""
}

// plasma_get(key_ptr, key_len) -> i64(ptr, len)
func registerPlasmaGet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.PlasmaStore == nil {
				stack[0] = 0
				return
			}

			if ic.PlasmaReadCount >= plasmaReadLimit(ic) {
				stack[0] = 0
				return
			}

			keyPtr, keyLen := decodePtrLen(stack)
			keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
			if err != nil {
				cfg.Logger.Error("corona: plasma_get read key failed", "error", err)
				stack[0] = 0
				return
			}

			key := string(keyBytes)
			if !validKVKey(key) {
				stack[0] = 0
				return
			}

			ic.PlasmaReadCount++

			value, found := cfg.PlasmaStore.Get(plasmaSiteID(ic), key)
			if !found {
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, value, "plasma_get")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("plasma_get")
}

// plasma_set(key_ptr, key_len, val_ptr, val_len) -> i32
func registerPlasmaSet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.PlasmaStore == nil {
				stack[0] = api.EncodeI32(plasmaErrNotAvail)
				return
			}

			if ic.FlareConfig != nil && !ic.FlareConfig.WritesPlasmaKV {
				stack[0] = api.EncodeI32(plasmaErrNoCapab)
				return
			}

			if ic.PlasmaWriteCount >= plasmaWriteLimit(ic) {
				stack[0] = api.EncodeI32(plasmaErrWriteLimit)
				return
			}

			keyPtr := api.DecodeU32(stack[0])
			keyLen := api.DecodeU32(stack[1])
			valPtr := api.DecodeU32(stack[2])
			valLen := api.DecodeU32(stack[3])

			keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
			if err != nil {
				cfg.Logger.Error("corona: plasma_set read key failed", "error", err)
				stack[0] = api.EncodeI32(plasmaErrInternal)
				return
			}

			key := string(keyBytes)
			if !validKVKey(key) {
				stack[0] = api.EncodeI32(plasmaErrBadKey)
				return
			}

			valBytes, err := readFromGuest(mod, valPtr, valLen)
			if err != nil {
				cfg.Logger.Error("corona: plasma_set read value failed", "error", err)
				stack[0] = api.EncodeI32(plasmaErrInternal)
				return
			}

			if int32(len(valBytes)) > kvValueLimit(ic) {
				stack[0] = api.EncodeI32(plasmaErrTooLarge)
				return
			}

			ic.PlasmaWriteCount++

			if err := cfg.PlasmaStore.Set(plasmaSiteID(ic), key, valBytes); err != nil {
				cfg.Logger.Warn("corona: plasma_set failed", "error", err)
				stack[0] = api.EncodeI32(plasmaErrInternal)
				return
			}

			stack[0] = api.EncodeI32(plasmaOK)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI32}).
		Export("plasma_set")
}

// plasma_delete(key_ptr, key_len) -> i32
func registerPlasmaDelete(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.PlasmaStore == nil {
				stack[0] = api.EncodeI32(plasmaErrNotAvail)
				return
			}

			if ic.FlareConfig != nil && !ic.FlareConfig.WritesPlasmaKV {
				stack[0] = api.EncodeI32(plasmaErrNoCapab)
				return
			}

			if ic.PlasmaWriteCount >= plasmaWriteLimit(ic) {
				stack[0] = api.EncodeI32(plasmaErrWriteLimit)
				return
			}

			keyPtr, keyLen := decodePtrLen(stack)
			keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
			if err != nil {
				cfg.Logger.Error("corona: plasma_delete read key failed", "error", err)
				stack[0] = api.EncodeI32(plasmaErrInternal)
				return
			}

			key := string(keyBytes)
			if !validKVKey(key) {
				stack[0] = api.EncodeI32(plasmaErrBadKey)
				return
			}

			ic.PlasmaWriteCount++

			if err := cfg.PlasmaStore.Delete(plasmaSiteID(ic), key); err != nil {
				cfg.Logger.Warn("corona: plasma_delete failed", "error", err)
				stack[0] = api.EncodeI32(plasmaErrInternal)
				return
			}

			stack[0] = api.EncodeI32(plasmaOK)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI32}).
		Export("plasma_delete")
}

// plasma_increment(key_ptr, key_len, delta: i64) -> i64(ptr, len)
// Returns JSON: {"value": <counter_value>}
func registerPlasmaIncrement(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.PlasmaStore == nil {
				stack[0] = 0
				return
			}

			if ic.FlareConfig != nil && !ic.FlareConfig.WritesPlasmaKV {
				stack[0] = 0
				return
			}

			if ic.PlasmaWriteCount >= plasmaWriteLimit(ic) {
				stack[0] = 0
				return
			}

			keyPtr := api.DecodeU32(stack[0])
			keyLen := api.DecodeU32(stack[1])
			delta := int64(stack[2])

			keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
			if err != nil {
				cfg.Logger.Error("corona: plasma_increment read key failed", "error", err)
				stack[0] = 0
				return
			}

			key := string(keyBytes)
			if !validKVKey(key) {
				stack[0] = 0
				return
			}

			ic.PlasmaWriteCount++

			newVal, err := cfg.PlasmaStore.Increment(plasmaSiteID(ic), key, delta)
			if err != nil {
				cfg.Logger.Warn("corona: plasma_increment failed", "error", err)
				stack[0] = 0
				return
			}

			result := make([]byte, 8)
			binary.LittleEndian.PutUint64(result, uint64(newVal))
			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, result, "plasma_increment")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI64}, []api.ValueType{api.ValueTypeI64}).
		Export("plasma_increment")
}

// plasma_decrement(key_ptr, key_len, delta: i64) -> i64(ptr, len)
func registerPlasmaDecrement(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.PlasmaStore == nil {
				stack[0] = 0
				return
			}

			if ic.FlareConfig != nil && !ic.FlareConfig.WritesPlasmaKV {
				stack[0] = 0
				return
			}

			if ic.PlasmaWriteCount >= plasmaWriteLimit(ic) {
				stack[0] = 0
				return
			}

			keyPtr := api.DecodeU32(stack[0])
			keyLen := api.DecodeU32(stack[1])
			delta := int64(stack[2])

			keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
			if err != nil {
				cfg.Logger.Error("corona: plasma_decrement read key failed", "error", err)
				stack[0] = 0
				return
			}

			key := string(keyBytes)
			if !validKVKey(key) {
				stack[0] = 0
				return
			}

			ic.PlasmaWriteCount++

			newVal, err := cfg.PlasmaStore.Decrement(plasmaSiteID(ic), key, delta)
			if err != nil {
				cfg.Logger.Warn("corona: plasma_decrement failed", "error", err)
				stack[0] = 0
				return
			}

			result := make([]byte, 8)
			binary.LittleEndian.PutUint64(result, uint64(newVal))
			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, result, "plasma_decrement")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI64}, []api.ValueType{api.ValueTypeI64}).
		Export("plasma_decrement")
}

// plasma_list() -> i64(ptr, len) — JSON array of keys
func registerPlasmaList(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.PlasmaStore == nil {
				stack[0] = 0
				return
			}

			if ic.PlasmaReadCount >= plasmaReadLimit(ic) {
				stack[0] = 0
				return
			}

			ic.PlasmaReadCount++

			keys := cfg.PlasmaStore.ListKeys(plasmaSiteID(ic))
			if keys == nil {
				keys = make([]string, 0)
			}

			data, err := json.Marshal(keys)
			if err != nil {
				cfg.Logger.Error("corona: plasma_list marshal failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, data, "plasma_list")
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("plasma_list")
}

// secret_get(key_ptr, key_len) -> i64(ptr, len)
// Gated by FlareConfig.AllowedSecrets — only keys in the allowlist can be read.
func registerSecretGet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.Secrets == nil {
				stack[0] = 0
				return
			}

			keyPtr, keyLen := decodePtrLen(stack)
			keyBytes, err := readFromGuest(mod, keyPtr, keyLen)
			if err != nil {
				cfg.Logger.Error("corona: secret_get read key failed", "error", err)
				stack[0] = 0
				return
			}

			key := string(keyBytes)

			if ic.FlareConfig == nil || !isSecretAllowed(ic.FlareConfig, key) {
				cfg.Logger.Warn("corona: secret_get denied", "key", key, "flare", flareName(ic))
				stack[0] = 0
				return
			}

			domain := ic.FlareConfig.Domain
			val, ok := cfg.Secrets.GetSecret(domain, key)
			if !ok {
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(val), "secret_get")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("secret_get")
}

func isSecretAllowed(fc *FlareConfig, key string) bool {
	if len(fc.AllowedSecrets) == 0 {
		return false
	}
	for _, allowed := range fc.AllowedSecrets {
		if allowed == key {
			return true
		}
	}
	return false
}

func flareName(ic *InvocationContext) string {
	if ic.FlareConfig != nil {
		return ic.FlareConfig.Name
	}
	return ""
}

// snowflake_id() -> i64(ptr, len)
// Returns a string snowflake ID. Gated by SnowflakeCount limit.
func registerSnowflakeID(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || cfg.Snowflake == nil {
				stack[0] = 0
				return
			}

			if ic.SnowflakeCount >= snowflakeLimit(ic) {
				stack[0] = 0
				return
			}

			ic.SnowflakeCount++

			result, err := edgeops.GenerateSnowflake(cfg.Snowflake)
			if err != nil {
				cfg.Logger.Warn("corona: snowflake_id failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "snowflake_id")
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("snowflake_id")
}
