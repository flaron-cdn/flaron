package aurora

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/flaron-cdn/flaron/internal/edgeops"
)

// ExecutorConfig holds shared dependencies for action execution.
type ExecutorConfig struct {
	Snowflake *edgeops.SnowflakeGenerator
	Logger    *slog.Logger
}

// executeNonTerminal runs a non-terminal action, modifying the HTTP response/request
// or computing a value and storing it in the eval context.
func executeNonTerminal(w http.ResponseWriter, r *http.Request, a *Action, ctx *EvalContext, cfg *ExecutorConfig) {
	switch a.Type {
	case ActionSetHeader:
		for k, v := range a.Headers {
			w.Header().Set(k, v)
		}
	case ActionSetRequestHeader:
		for k, v := range a.Headers {
			r.Header.Set(k, v)
		}
	case ActionRemoveHeader:
		for _, name := range a.HeaderNames {
			w.Header().Del(name)
		}
	case ActionRewrite:
		r.URL.Path = a.Path

	case ActionSetCookie:
		val, err := executeSetCookie(a, ctx)
		if err != nil {
			logActionError(cfg, a.Type, err)
			return
		}
		w.Header().Add("Set-Cookie", val)
		storeResult(ctx, a.Output, val)

	case ActionDecodeJSON:
		executeDecodeJSON(a, ctx)

	default:
		result, err := executeEdgeOps(a, ctx, cfg)
		if err != nil {
			logActionError(cfg, a.Type, err)
			return
		}
		storeResult(ctx, a.Output, result)
	}
}

func storeResult(ctx *EvalContext, output, value string) {
	if output == "" || value == "" {
		return
	}
	if ctx.Vars == nil {
		ctx.Vars = make(map[string]string)
	}
	ctx.Vars[output] = value
}

func logActionError(cfg *ExecutorConfig, actionType ActionType, err error) {
	if cfg != nil && cfg.Logger != nil {
		cfg.Logger.Warn("aurora: action failed", "type", actionType, "error", err)
	}
}

// resolveActionInput resolves an action's input value.
// If the input matches a known field reference, returns the resolved value.
// Otherwise returns the raw input as a literal.
func resolveActionInput(ctx *EvalContext, input string) string {
	if input == "" {
		return ""
	}
	resolved := resolveField(ctx, Field(input))
	if resolved != "" {
		return resolved
	}
	return input
}

func resolveSecretKey(ctx *EvalContext, secretKey string) string {
	if ctx.Secrets == nil || secretKey == "" {
		return ""
	}
	v, _ := ctx.Secrets.GetSecret(ctx.Domain, secretKey)
	return v
}

func executeEdgeOps(a *Action, ctx *EvalContext, cfg *ExecutorConfig) (string, error) {
	switch a.Type {
	case ActionSignJWT, ActionComputeHMAC, ActionHash,
		ActionEncryptAES, ActionDecryptAES, ActionRandomBytes:
		return executeEdgeOpsCrypto(a, ctx)

	case ActionBase64Encode, ActionBase64Decode,
		ActionBase32Encode, ActionBase32Decode,
		ActionBase36Encode, ActionBase36Decode,
		ActionBase62Encode, ActionBase62Decode,
		ActionHexEncode, ActionHexDecode,
		ActionURLEncode, ActionURLDecode:
		return executeEdgeOpsEncoding(a, ctx)

	case ActionUUID, ActionULID, ActionSnowflake,
		ActionNanoid, ActionKSUID:
		return executeEdgeOpsID(a, ctx, cfg)

	case ActionTimestamp:
		return executeEdgeOpsTimestamp(a)

	default:
		return "", nil
	}
}

func executeEdgeOpsCrypto(a *Action, ctx *EvalContext) (string, error) {
	switch a.Type {
	case ActionSignJWT:
		key := []byte(resolveSecretKey(ctx, a.SecretKey))
		claims := resolveClaims(a.Claims, ctx)
		return edgeops.SignJWT(a.Algorithm, key, claims)
	case ActionComputeHMAC:
		key := []byte(resolveSecretKey(ctx, a.SecretKey))
		data := []byte(resolveActionInput(ctx, a.Input))
		return edgeops.ComputeHMAC(key, data), nil
	case ActionHash:
		return edgeops.Hash(a.Algorithm, []byte(resolveActionInput(ctx, a.Input)))
	case ActionEncryptAES:
		return executeEncryptAES(a, ctx)
	case ActionDecryptAES:
		return executeDecryptAES(a, ctx)
	case ActionRandomBytes:
		length := a.Length
		if length <= 0 {
			length = 32
		}
		return edgeops.RandomBytes(length)
	default:
		return "", nil
	}
}

func executeEncryptAES(a *Action, ctx *EvalContext) (string, error) {
	key := []byte(resolveSecretKey(ctx, a.SecretKey))
	ciphertext, err := edgeops.EncryptAES(key, []byte(resolveActionInput(ctx, a.Input)))
	if err != nil {
		return "", err
	}
	return edgeops.Base64Encode(ciphertext, ""), nil
}

func executeDecryptAES(a *Action, ctx *EvalContext) (string, error) {
	key := []byte(resolveSecretKey(ctx, a.SecretKey))
	ciphertext, err := edgeops.Base64Decode(resolveActionInput(ctx, a.Input), "")
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	plaintext, err := edgeops.DecryptAES(key, ciphertext)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

func executeEdgeOpsEncoding(a *Action, ctx *EvalContext) (string, error) {
	switch a.Type {
	case ActionBase64Encode:
		return edgeops.Base64Encode([]byte(resolveActionInput(ctx, a.Input)), a.Config["variant"]), nil
	case ActionBase64Decode:
		decoded, err := edgeops.Base64Decode(resolveActionInput(ctx, a.Input), a.Config["variant"])
		return string(decoded), err
	case ActionBase32Encode:
		return edgeops.Base32Encode([]byte(resolveActionInput(ctx, a.Input)), a.Config["variant"]), nil
	case ActionBase32Decode:
		decoded, err := edgeops.Base32Decode(resolveActionInput(ctx, a.Input), a.Config["variant"])
		return string(decoded), err
	case ActionBase36Encode:
		return edgeops.Base36Encode([]byte(resolveActionInput(ctx, a.Input))), nil
	case ActionBase36Decode:
		decoded, err := edgeops.Base36Decode(resolveActionInput(ctx, a.Input))
		return string(decoded), err
	case ActionBase62Encode:
		return edgeops.Base62Encode([]byte(resolveActionInput(ctx, a.Input))), nil
	case ActionBase62Decode:
		decoded, err := edgeops.Base62Decode(resolveActionInput(ctx, a.Input))
		return string(decoded), err
	case ActionHexEncode:
		return edgeops.HexEncode([]byte(resolveActionInput(ctx, a.Input))), nil
	case ActionHexDecode:
		decoded, err := edgeops.HexDecode(resolveActionInput(ctx, a.Input))
		return string(decoded), err
	case ActionURLEncode:
		return edgeops.URLEncode(resolveActionInput(ctx, a.Input)), nil
	case ActionURLDecode:
		return edgeops.URLDecode(resolveActionInput(ctx, a.Input))
	default:
		return "", nil
	}
}

func executeEdgeOpsID(a *Action, ctx *EvalContext, cfg *ExecutorConfig) (string, error) {
	switch a.Type {
	case ActionUUID:
		version := a.Config["version"]
		if version == "" {
			version = a.Algorithm
		}
		return edgeops.GenerateUUID(version)
	case ActionULID:
		return edgeops.GenerateULID()
	case ActionSnowflake:
		if cfg == nil || cfg.Snowflake == nil {
			return "", fmt.Errorf("snowflake generator not configured")
		}
		return edgeops.GenerateSnowflake(cfg.Snowflake)
	case ActionNanoid:
		return edgeops.GenerateNanoid(a.Length)
	case ActionKSUID:
		return edgeops.GenerateKSUID()
	default:
		return "", nil
	}
}

func executeEdgeOpsTimestamp(a *Action) (string, error) {
	format := a.Config["format"]
	if format == "" {
		format = a.Algorithm
	}
	return edgeops.Timestamp(format), nil
}

func resolveClaims(claims map[string]string, ctx *EvalContext) map[string]string {
	if len(claims) == 0 {
		return claims
	}
	resolved := make(map[string]string, len(claims))
	for k, v := range claims {
		resolved[k] = resolveActionInput(ctx, v)
	}
	return resolved
}

func executeDecodeJSON(a *Action, ctx *EvalContext) {
	if a.Input != "" {
		data := resolveActionInput(ctx, a.Input)
		parsed, err := edgeops.DecodeJSON([]byte(data))
		if err != nil {
			return
		}
		ctx.BodyJSON = parsed
		return
	}
	if ctx.Request != nil && ctx.Request.Body != nil {
		body, err := io.ReadAll(io.LimitReader(ctx.Request.Body, 1<<20))
		_ = ctx.Request.Body.Close()
		ctx.Request.Body = io.NopCloser(bytes.NewReader(body))
		if err != nil || len(body) == 0 {
			return
		}
		parsed, err := edgeops.DecodeJSON(body)
		if err != nil {
			return
		}
		ctx.BodyJSON = parsed
	}
}

func executeSetCookie(a *Action, ctx *EvalContext) (string, error) {
	cookieCfg := edgeops.CookieConfig{
		Name:     a.Config["name"],
		Value:    resolveActionInput(ctx, a.Input),
		Path:     a.Config["path"],
		Domain:   a.Config["domain"],
		SameSite: a.Config["samesite"],
		Secure:   a.Config["secure"] == "true",
		HTTPOnly: a.Config["httponly"] == "true",
	}
	if maxAge, err := strconv.Atoi(a.Config["max_age"]); err == nil {
		cookieCfg.MaxAge = maxAge
	}
	return edgeops.BuildSetCookie(cookieCfg)
}
