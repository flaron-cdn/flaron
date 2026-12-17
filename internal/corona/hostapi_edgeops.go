package corona

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/flaron-cdn/flaron/internal/edgeops"
	"github.com/flaron-cdn/flaron/internal/secrets"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// registerEdgeOps registers all edgeops host functions on the builder.
func registerEdgeOps(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerCryptoHash(b, cfg)
	registerCryptoHMAC(b, cfg)
	registerCryptoSignJWT(b, cfg)
	registerCryptoEncryptAES(b, cfg)
	registerCryptoDecryptAES(b, cfg)
	registerCryptoRandomBytes(b, cfg)
	registerEncodingBase64Encode(b, cfg)
	registerEncodingBase64Decode(b, cfg)
	registerEncodingHexEncode(b, cfg)
	registerEncodingHexDecode(b, cfg)
	registerEncodingURLEncode(b, cfg)
	registerEncodingURLDecode(b, cfg)
	registerIDUUID(b, cfg)
	registerIDULID(b, cfg)
	registerIDNanoid(b, cfg)
	registerIDKSUID(b, cfg)
	registerIDSnowflake(b, cfg)
	registerTimestamp(b, cfg)
}

// resolveSecret fetches an allowlisted domain secret from the secrets store.
func resolveSecret(cfg HostAPIConfig, ic *InvocationContext, keyName string) (string, error) {
	if cfg.Secrets == nil {
		return "", fmt.Errorf("secrets not configured")
	}
	if ic == nil || ic.FlareConfig == nil || !isSecretAllowed(ic.FlareConfig, keyName) {
		return "", fmt.Errorf("secret %q not allowed", keyName)
	}
	val, ok := cfg.Secrets.GetSecret(ic.FlareConfig.Domain, keyName)
	if !ok {
		return "", fmt.Errorf("secret %q not found", keyName)
	}
	return val, nil
}

// edgeOpsArgs is the JSON envelope guests use for complex operations.
type edgeOpsArgs struct {
	Algorithm string            `json:"algorithm,omitempty"`
	SecretKey string            `json:"secret_key,omitempty"`
	Input     string            `json:"input,omitempty"`
	Length    int               `json:"length,omitempty"`
	Version   string            `json:"version,omitempty"`
	Format    string            `json:"format,omitempty"`
	Variant   string            `json:"variant,omitempty"`
	Claims    map[string]string `json:"claims,omitempty"`
}

// --- Crypto ---

// crypto_hash(args_ptr, args_len) -> i64(result_ptr, result_len)
// Args JSON: {"algorithm": "sha256", "input": "data"}
func registerCryptoHash(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			args, err := readEdgeOpsArgs(mod, stack)
			if err != nil {
				cfg.Logger.Error("corona: crypto_hash read args failed", "error", err)
				stack[0] = 0
				return
			}

			result, err := edgeops.Hash(args.Algorithm, []byte(args.Input))
			if err != nil {
				cfg.Logger.Warn("corona: crypto_hash failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "crypto_hash")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("crypto_hash")
}

// crypto_hmac(args_ptr, args_len) -> i64(result_ptr, result_len)
// Args JSON: {"secret_key": "hmac-key", "input": "data"}
func registerCryptoHMAC(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			args, err := readEdgeOpsArgs(mod, stack)
			if err != nil {
				cfg.Logger.Error("corona: crypto_hmac read args failed", "error", err)
				stack[0] = 0
				return
			}

			secret, err := resolveSecret(cfg, ic, args.SecretKey)
			if err != nil {
				cfg.Logger.Warn("corona: crypto_hmac secret resolve failed", "error", err)
				stack[0] = 0
				return
			}

			result := edgeops.ComputeHMAC([]byte(secret), []byte(args.Input))
			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "crypto_hmac")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("crypto_hmac")
}

// crypto_sign_jwt(args_ptr, args_len) -> i64(result_ptr, result_len)
// Args JSON: {"algorithm": "HS256", "secret_key": "jwt-key", "claims": {"sub": "user1"}}
func registerCryptoSignJWT(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			args, err := readEdgeOpsArgs(mod, stack)
			if err != nil {
				cfg.Logger.Error("corona: crypto_sign_jwt read args failed", "error", err)
				stack[0] = 0
				return
			}

			secret, err := resolveSecret(cfg, ic, args.SecretKey)
			if err != nil {
				cfg.Logger.Warn("corona: crypto_sign_jwt secret resolve failed", "error", err)
				stack[0] = 0
				return
			}

			result, err := edgeops.SignJWT(args.Algorithm, []byte(secret), args.Claims)
			if err != nil {
				cfg.Logger.Warn("corona: crypto_sign_jwt failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "crypto_sign_jwt")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("crypto_sign_jwt")
}

// crypto_encrypt_aes(args_ptr, args_len) -> i64(result_ptr, result_len)
// Args JSON: {"secret_key": "aes-key", "input": "plaintext"}
// Returns base64-encoded ciphertext.
func registerCryptoEncryptAES(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			args, err := readEdgeOpsArgs(mod, stack)
			if err != nil {
				cfg.Logger.Error("corona: crypto_encrypt_aes read args failed", "error", err)
				stack[0] = 0
				return
			}

			secret, err := resolveSecret(cfg, ic, args.SecretKey)
			if err != nil {
				cfg.Logger.Warn("corona: crypto_encrypt_aes secret resolve failed", "error", err)
				stack[0] = 0
				return
			}

			ciphertext, err := edgeops.EncryptAES([]byte(secret), []byte(args.Input))
			if err != nil {
				cfg.Logger.Warn("corona: crypto_encrypt_aes failed", "error", err)
				stack[0] = 0
				return
			}

			encoded := edgeops.Base64Encode(ciphertext, "")
			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(encoded), "crypto_encrypt_aes")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("crypto_encrypt_aes")
}

// crypto_decrypt_aes(args_ptr, args_len) -> i64(result_ptr, result_len)
// Args JSON: {"secret_key": "aes-key", "input": "base64-ciphertext"}
func registerCryptoDecryptAES(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			args, err := readEdgeOpsArgs(mod, stack)
			if err != nil {
				cfg.Logger.Error("corona: crypto_decrypt_aes read args failed", "error", err)
				stack[0] = 0
				return
			}

			secret, err := resolveSecret(cfg, ic, args.SecretKey)
			if err != nil {
				cfg.Logger.Warn("corona: crypto_decrypt_aes secret resolve failed", "error", err)
				stack[0] = 0
				return
			}

			ciphertext, err := edgeops.Base64Decode(args.Input, "")
			if err != nil {
				cfg.Logger.Warn("corona: crypto_decrypt_aes decode failed", "error", err)
				stack[0] = 0
				return
			}

			plaintext, err := edgeops.DecryptAES([]byte(secret), ciphertext)
			if err != nil {
				cfg.Logger.Warn("corona: crypto_decrypt_aes failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, plaintext, "crypto_decrypt_aes")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("crypto_decrypt_aes")
}

// crypto_random_bytes(length i32) -> i64(result_ptr, result_len)
// Returns hex-encoded random bytes.
func registerCryptoRandomBytes(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			length := int(api.DecodeI32(stack[0]))
			if length <= 0 {
				length = 32
			}
			if length > 256 {
				length = 256
			}

			result, err := edgeops.RandomBytes(length)
			if err != nil {
				cfg.Logger.Warn("corona: crypto_random_bytes failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "crypto_random_bytes")
		}), []api.ValueType{api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("crypto_random_bytes")
}

// --- Encoding ---

// registerBytesTransform registers a host function that reads raw bytes
// from guest memory, applies fn, and writes the result back.
func registerBytesTransform(b wazero.HostModuleBuilder, cfg HostAPIConfig, name string, fn func([]byte) ([]byte, error)) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			ptr, size := decodePtrLen(stack)
			data, err := readFromGuest(mod, ptr, size)
			if err != nil {
				cfg.Logger.Error("corona: "+name+" read failed", "error", err)
				stack[0] = 0
				return
			}

			result, err := fn(data)
			if err != nil {
				cfg.Logger.Warn("corona: "+name+" failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, result, name)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export(name)
}

func registerEncodingBase64Encode(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerBytesTransform(b, cfg, "encoding_base64_encode", func(data []byte) ([]byte, error) {
		return []byte(edgeops.Base64Encode(data, "")), nil
	})
}

func registerEncodingBase64Decode(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerBytesTransform(b, cfg, "encoding_base64_decode", func(data []byte) ([]byte, error) {
		return edgeops.Base64Decode(string(data), "")
	})
}

func registerEncodingHexEncode(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerBytesTransform(b, cfg, "encoding_hex_encode", func(data []byte) ([]byte, error) {
		return []byte(edgeops.HexEncode(data)), nil
	})
}

func registerEncodingHexDecode(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerBytesTransform(b, cfg, "encoding_hex_decode", func(data []byte) ([]byte, error) {
		return edgeops.HexDecode(string(data))
	})
}

func registerEncodingURLEncode(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerBytesTransform(b, cfg, "encoding_url_encode", func(data []byte) ([]byte, error) {
		return []byte(edgeops.URLEncode(string(data))), nil
	})
}

func registerEncodingURLDecode(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerBytesTransform(b, cfg, "encoding_url_decode", func(data []byte) ([]byte, error) {
		decoded, err := edgeops.URLDecode(string(data))
		return []byte(decoded), err
	})
}

// --- ID Generators ---

// id_uuid(args_ptr, args_len) -> i64(result_ptr, result_len)
// Args JSON: {"version": "v4"} or {"version": "v7"}
func registerIDUUID(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			args, err := readEdgeOpsArgs(mod, stack)
			if err != nil {
				cfg.Logger.Error("corona: id_uuid read args failed", "error", err)
				stack[0] = 0
				return
			}

			result, err := edgeops.GenerateUUID(args.Version)
			if err != nil {
				cfg.Logger.Warn("corona: id_uuid failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "id_uuid")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("id_uuid")
}

// id_ulid() -> i64(result_ptr, result_len)
func registerIDULID(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			result, err := edgeops.GenerateULID()
			if err != nil {
				cfg.Logger.Warn("corona: id_ulid failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "id_ulid")
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("id_ulid")
}

// id_nanoid(length i32) -> i64(result_ptr, result_len)
func registerIDNanoid(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			length := int(api.DecodeI32(stack[0]))

			result, err := edgeops.GenerateNanoid(length)
			if err != nil {
				cfg.Logger.Warn("corona: id_nanoid failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "id_nanoid")
		}), []api.ValueType{api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("id_nanoid")
}

// id_ksuid() -> i64(result_ptr, result_len)
func registerIDKSUID(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			result, err := edgeops.GenerateKSUID()
			if err != nil {
				cfg.Logger.Warn("corona: id_ksuid failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "id_ksuid")
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("id_ksuid")
}

// id_snowflake() -> i64(result_ptr, result_len)
func registerIDSnowflake(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			if cfg.Snowflake == nil {
				cfg.Logger.Warn("corona: snowflake generator not configured")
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
				cfg.Logger.Warn("corona: id_snowflake failed", "error", err)
				stack[0] = 0
				return
			}

			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "id_snowflake")
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("id_snowflake")
}

// --- Timestamp ---

// timestamp(args_ptr, args_len) -> i64(result_ptr, result_len)
// Args JSON: {"format": "unix"} — supports unix, ms, ns, rfc3339, http, iso8601
func registerTimestamp(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			args, err := readEdgeOpsArgs(mod, stack)
			if err != nil {
				cfg.Logger.Error("corona: timestamp read args failed", "error", err)
				stack[0] = 0
				return
			}

			result := edgeops.Timestamp(args.Format)
			stack[0] = writeResultToGuest(ctx, mod, ic, cfg, []byte(result), "timestamp")
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("timestamp")
}

// --- Helpers ---

func readEdgeOpsArgs(mod api.Module, stack []uint64) (*edgeOpsArgs, error) {
	ptr, size := decodePtrLen(stack)
	data, err := readFromGuest(mod, ptr, size)
	if err != nil {
		return nil, fmt.Errorf("read args: %w", err)
	}
	var args edgeOpsArgs
	if err := json.Unmarshal(data, &args); err != nil {
		return nil, fmt.Errorf("unmarshal args: %w", err)
	}
	return &args, nil
}

func writeResultToGuest(ctx context.Context, mod api.Module, ic *InvocationContext, cfg HostAPIConfig, data []byte, fnName string) uint64 {
	if len(data) == 0 {
		return 0
	}
	ptr, size, err := ic.writeToGuest(ctx, mod, data)
	if err != nil {
		cfg.Logger.Error("corona: write result failed", "fn", fnName, "error", err)
		return 0
	}
	return writePtrLen(ptr, size)
}

// Ensure secrets.Reader is used (compile-time interface check).
var _ secrets.Reader = (*secrets.Store)(nil)
