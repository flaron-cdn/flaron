package corona

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"

	"github.com/flaron-cdn/flaron/internal/beam"
	"github.com/flaron-cdn/flaron/internal/edgeops"
	"github.com/flaron-cdn/flaron/internal/plasma"
	"github.com/flaron-cdn/flaron/internal/quasar/backend"
	"github.com/flaron-cdn/flaron/internal/secrets"
	"github.com/flaron-cdn/flaron/internal/spark"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	hostModule     = "flaron/v1"
	maxLogLines    = 100
	maxLogMsgBytes = 4096
)

// EdgeRegistry resolves another node's reachable address by ID.
// Used by spark_pull to migrate keys between nodes.
type EdgeRegistry interface {
	GetEdgeNodeAddr(id string) (addr string, ok bool)
}

// HostAPIConfig configures the host functions available to Wasm modules.
type HostAPIConfig struct {
	BeamClient           beam.Fetcher
	BeamAllowedHosts     func() []string // optional live node/cluster host allowlist ceiling
	BeamMaxResponseBytes func() int64    // optional live node/cluster max response size ceiling
	Secrets              secrets.Reader
	Snowflake            *edgeops.SnowflakeGenerator
	SparkStore           *spark.Store
	PlasmaStore          *plasma.Store
	EdgeRegistry         EdgeRegistry
	NodeID               string
	PullTLSConfig        *tls.Config
	Logger               *slog.Logger
	QuasarDispatcher     *backend.Dispatcher
}

// RegisterHostAPI registers all flaron/v1 host functions on the wazero runtime.
// The invocation context is passed via context.Context using invCtxKey.
func RegisterHostAPI(ctx context.Context, r wazero.Runtime, cfg HostAPIConfig) error {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	builder := r.NewHostModuleBuilder(hostModule)

	// Request reading
	registerReqMethod(builder, cfg)
	registerReqURL(builder, cfg)
	registerReqHeaderGet(builder, cfg)
	registerReqBody(builder, cfg)

	// Response writing
	registerRespSetStatus(builder, cfg)
	registerRespHeaderSet(builder, cfg)
	registerRespBodySet(builder, cfg)
	registerRespBodyGet(builder, cfg)

	// Beam (outbound HTTP fetch)
	registerBeamFetch(builder, cfg)

	// Logging
	registerLogInfo(builder, cfg)
	registerLogWarn(builder, cfg)
	registerLogError(builder, cfg)

	// Edge operations (crypto, encoding, IDs, timestamps)
	registerEdgeOps(builder, cfg)

	// Spark (local per-site K/V)
	registerSparkOps(builder, cfg)

	// Plasma (cross-edge CRDT K/V)
	registerPlasmaOps(builder, cfg)

	// Secrets (per-domain secret access)
	registerSecretOps(builder, cfg)

	// Snowflake ID generation
	registerSnowflakeOp(builder, cfg)

	// WebSocket events
	registerWsOps(builder, cfg)

	// Pipeline integration: flare-registered response hooks
	registerResponseHookOp(builder, cfg)
	registerResponseBodyHookOp(builder, cfg)

	// Storage (Quasar) - v1.1 real implementation.
	registerStorageOps(builder, cfg)

	_, err := builder.Instantiate(ctx)
	if err != nil {
		return fmt.Errorf("corona: instantiate host module: %w", err)
	}
	return nil
}

// --- Request host functions ---

func registerReqMethod(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}
			ptr, size, err := ic.writeToGuest(ctx, mod, []byte(ic.Method))
			if err != nil {
				cfg.Logger.Error("corona: req_method write failed", "error", err)
				stack[0] = 0
				return
			}
			stack[0] = writePtrLen(ptr, size)
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("req_method")
}

func registerReqURL(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}
			ptr, size, err := ic.writeToGuest(ctx, mod, []byte(ic.URL))
			if err != nil {
				cfg.Logger.Error("corona: req_url write failed", "error", err)
				stack[0] = 0
				return
			}
			stack[0] = writePtrLen(ptr, size)
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("req_url")
}

func registerReqHeaderGet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			namePtr, nameLen := decodePtrLen(stack)
			nameBytes, err := readFromGuest(mod, namePtr, nameLen)
			if err != nil {
				cfg.Logger.Error("corona: req_header_get read name failed", "error", err)
				stack[0] = 0
				return
			}

			name := string(nameBytes)
			value := ic.Headers.Get(name)
			if value == "" {
				stack[0] = 0
				return
			}

			ptr, size, err := ic.writeToGuest(ctx, mod, []byte(value))
			if err != nil {
				cfg.Logger.Error("corona: req_header_get write failed", "error", err)
				stack[0] = 0
				return
			}
			stack[0] = writePtrLen(ptr, size)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("req_header_get")
}

func registerReqBody(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil || len(ic.Body) == 0 {
				stack[0] = 0
				return
			}
			ptr, size, err := ic.writeToGuest(ctx, mod, ic.Body)
			if err != nil {
				cfg.Logger.Error("corona: req_body write failed", "error", err)
				stack[0] = 0
				return
			}
			stack[0] = writePtrLen(ptr, size)
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("req_body")
}

// --- Response host functions ---

func registerRespSetStatus(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				return
			}
			code := int(api.DecodeI32(stack[0]))
			if ic.InHook && ic.HookSnap != nil {
				// Hook drain path: the main invocation has already returned
				// and ic.RespStatus is no longer load-bearing. Mutate the
				// pipeline snapshot so PhaseResponseHeaders hooks can rewrite
				// the status before it is flushed to the client.
				ic.HookSnap.SetStatus(code)
				return
			}
			ic.RespStatus = code
			ic.RespStatusSet = true
		}), []api.ValueType{api.ValueTypeI32}, []api.ValueType{}).
		Export("resp_set_status")
}

func registerRespHeaderSet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				return
			}

			namePtr := api.DecodeU32(stack[0])
			nameLen := api.DecodeU32(stack[1])
			valPtr := api.DecodeU32(stack[2])
			valLen := api.DecodeU32(stack[3])

			nameBytes, err := readFromGuest(mod, namePtr, nameLen)
			if err != nil {
				cfg.Logger.Error("corona: resp_header_set read name failed", "error", err)
				return
			}
			valBytes, err := readFromGuest(mod, valPtr, valLen)
			if err != nil {
				cfg.Logger.Error("corona: resp_header_set read value failed", "error", err)
				return
			}

			name := strings.TrimSpace(string(nameBytes))
			val := string(valBytes)
			if !isValidHeaderName(name) || !isValidHeaderValue(val) || isReservedHeaderName(name) {
				cfg.Logger.Warn("corona: resp_header_set rejected invalid or reserved header",
					"flare", flareNameOf(ic), "header", name)
				return
			}

			if ic.InHook && ic.HookSnap != nil {
				// Route to the pipeline snapshot's header map so mutations
				// take effect on the wire. Reached only from a body-phase
				// hook re-entering the flare module.
				ic.HookSnap.Headers().Set(name, val)
				return
			}
			ic.RespHeaders[name] = val
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{}).
		Export("resp_header_set")
}

func registerRespBodySet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				return
			}

			bodyPtr, bodyLen := decodePtrLen(stack)
			body, err := readFromGuest(mod, bodyPtr, bodyLen)
			if err != nil {
				cfg.Logger.Error("corona: resp_body_set read failed", "error", err)
				return
			}
			if ic.InHook && ic.HookSnap != nil {
				// Route through the snapshot's SetBody so the staging
				// buffer cap is honoured. On overflow the pre-mutation
				// bytes remain the source of truth and the flare gets a
				// WARN log.
				if setErr := ic.HookSnap.SetBody(body); setErr != nil {
					cfg.Logger.Warn("corona: resp_body_set rejected in hook",
						"flare", flareNameOf(ic), "bytes", len(body), "error", setErr)
				}
				return
			}
			ic.RespBody = body
			ic.RespBodySet = true
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{}).
		Export("resp_body_set")
}

// registerRespBodyGet exposes the current response body to the guest. In
// the normal invocation path it returns the bytes the flare already
// wrote via resp_body_set. On the hook drain path it returns the staged
// body the flare is about to mutate, enabling transform-style hooks that
// read-then-rewrite.
func registerRespBodyGet(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}
			var body []byte
			if ic.InHook && ic.HookSnap != nil {
				body, _ = ic.HookSnap.Body()
			} else {
				body = ic.RespBody
			}
			if len(body) == 0 {
				stack[0] = 0
				return
			}
			ptr, size, err := ic.writeToGuest(ctx, mod, body)
			if err != nil {
				cfg.Logger.Error("corona: resp_body_get write failed", "error", err)
				stack[0] = 0
				return
			}
			stack[0] = writePtrLen(ptr, size)
		}), []api.ValueType{}, []api.ValueType{api.ValueTypeI64}).
		Export("resp_body_get")
}

// flareNameOf returns a stable log label for an invocation context.
func flareNameOf(ic *InvocationContext) string {
	if ic == nil || ic.FlareConfig == nil || ic.FlareConfig.Name == "" {
		return "unknown"
	}
	return ic.FlareConfig.Name
}

// --- Beam (outbound HTTP fetch) ---

var beamBlockedCIDRs = func() []*net.IPNet {
	cidrs := []string{
		"169.254.169.254/32",
		"100.64.0.0/10",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

func validateBeamFetchURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid url")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme not allowed")
	}
	host := u.Hostname()
	addrs, err := net.LookupHost(host)
	if err != nil {
		return fmt.Errorf("dns lookup failed")
	}
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		for _, cidr := range beamBlockedCIDRs {
			if cidr.Contains(ip) {
				return fmt.Errorf("destination address not allowed")
			}
		}
	}
	return nil
}

// beamHostAllowed checks whether hostname matches any entry in allowed
// (supporting "*", exact match, or subdomain match ".entry").
func beamHostAllowed(allowed []string, hostname string) bool {
	hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if hostname == "" {
		return false
	}
	for _, entry := range allowed {
		entry = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry)), ".")
		if entry == "" {
			continue
		}
		if entry == "*" || hostname == entry || strings.HasSuffix(hostname, "."+entry) {
			return true
		}
	}
	return false
}

// checkBeamFetchPolicy enforces optional node/cluster and per-flare outbound
// fetch host allowlists so a flare can only narrow (never widen) ceilings.
func checkBeamFetchPolicy(rawURL string, limits ResourceLimits, ceilingHosts []string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid url")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if len(ceilingHosts) > 0 && !beamHostAllowed(ceilingHosts, host) {
		return fmt.Errorf("host %q not permitted by cluster fetch policy", host)
	}
	if len(limits.FetchAllowedHosts) > 0 && !beamHostAllowed(limits.FetchAllowedHosts, host) {
		return fmt.Errorf("host %q not permitted by flare fetch_allowed_hosts", host)
	}
	return nil
}

// effectiveBeamMaxResponseBytes computes the tightest positive response size
// ceiling across the node/cluster cap, the beam default cap, and the per-flare
// FetchMaxResponseBytes override (so a flare can never widen above the ceiling).
func effectiveBeamMaxResponseBytes(flareMax, ceilingMax int64) int64 {
	capBytes := int64(beam.DefaultMaxResponseBody)
	if ceilingMax > 0 && ceilingMax < capBytes {
		capBytes = ceilingMax
	} else if ceilingMax > capBytes {
		capBytes = ceilingMax
	}
	if flareMax > 0 && flareMax < capBytes {
		return flareMax
	}
	return capBytes
}

func registerBeamFetch(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				stack[0] = 0
				return
			}

			maxFetch := ic.FlareConfig.Limits.MaxFetchRequests
			if maxFetch <= 0 {
				maxFetch = beam.DefaultMaxFetchPerCall
			}
			if ic.FetchCount >= maxFetch {
				cfg.Logger.Warn("corona: beam fetch limit exceeded", "flare", ic.FlareConfig.Name, "count", ic.FetchCount)
				writeErrorToGuest(ctx, mod, ic, "fetch limit exceeded")
				stack[0] = 0
				return
			}
			ic.FetchCount++

			urlPtr := api.DecodeU32(stack[0])
			urlLen := api.DecodeU32(stack[1])
			optsPtr := api.DecodeU32(stack[2])
			optsLen := api.DecodeU32(stack[3])

			urlBytes, err := readFromGuest(mod, urlPtr, urlLen)
			if err != nil {
				cfg.Logger.Error("corona: beam_fetch read url failed", "error", err)
				stack[0] = 0
				return
			}

			var opts *beam.FetchOptions
			if optsLen > 0 {
				optsBytes, err := readFromGuest(mod, optsPtr, optsLen)
				if err != nil {
					cfg.Logger.Error("corona: beam_fetch read opts failed", "error", err)
					stack[0] = 0
					return
				}
				var fo beamFetchOpts
				if err := json.Unmarshal(optsBytes, &fo); err == nil {
					opts = &beam.FetchOptions{
						Method:  fo.Method,
						Headers: fo.Headers,
						Body:    []byte(fo.Body),
					}
				}
			}

			if cfg.BeamClient == nil {
				writeErrorToGuest(ctx, mod, ic, "beam not configured")
				stack[0] = 0
				return
			}

			if err := validateBeamFetchURL(string(urlBytes)); err != nil {
				cfg.Logger.Warn("corona: beam_fetch blocked", "url", string(urlBytes), "reason", err)
				writeErrorToGuest(ctx, mod, ic, "fetch not allowed")
				stack[0] = 0
				return
			}

			var ceilingHosts []string
			if cfg.BeamAllowedHosts != nil {
				ceilingHosts = cfg.BeamAllowedHosts()
			}
			var limits ResourceLimits
			if ic.FlareConfig != nil {
				limits = ic.FlareConfig.Limits
			}
			if err := checkBeamFetchPolicy(string(urlBytes), limits, ceilingHosts); err != nil {
				cfg.Logger.Warn("corona: beam_fetch policy denied",
					"flare", flareNameOf(ic), "url", string(urlBytes), "reason", err)
				writeErrorToGuest(ctx, mod, ic, "fetch host not allowed")
				stack[0] = 0
				return
			}

			result, err := cfg.BeamClient.Fetch(ctx, string(urlBytes), opts)
			if err != nil {
				cfg.Logger.Warn("corona: beam fetch failed", "url", string(urlBytes), "error", err)
				writeErrorToGuest(ctx, mod, ic, err.Error())
				stack[0] = 0
				return
			}

			var ceilingMaxResp int64
			if cfg.BeamMaxResponseBytes != nil {
				ceilingMaxResp = cfg.BeamMaxResponseBytes()
			}
			maxResp := effectiveBeamMaxResponseBytes(limits.FetchMaxResponseBytes, ceilingMaxResp)
			if maxResp > 0 && int64(len(result.Body)) > maxResp {
				cfg.Logger.Warn("corona: beam_fetch response exceeds max bytes",
					"flare", flareNameOf(ic), "bytes", len(result.Body), "limit", maxResp)
				writeErrorToGuest(ctx, mod, ic, "fetch response too large")
				stack[0] = 0
				return
			}

			respJSON, err := json.Marshal(beamFetchResp{
				Status:  result.Status,
				Headers: result.Headers,
				Body:    string(result.Body),
			})
			if err != nil {
				stack[0] = 0
				return
			}

			ptr, size, err := ic.writeToGuest(ctx, mod, respJSON)
			if err != nil {
				cfg.Logger.Error("corona: beam_fetch write response failed", "error", err)
				stack[0] = 0
				return
			}
			stack[0] = writePtrLen(ptr, size)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}).
		Export("beam_fetch")
}

type beamFetchOpts struct {
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type beamFetchResp struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// --- Logging host functions ---

func registerLogInfo(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerLog(b, cfg, "log_info", slog.LevelInfo)
}

func registerLogWarn(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerLog(b, cfg, "log_warn", slog.LevelWarn)
}

func registerLogError(b wazero.HostModuleBuilder, cfg HostAPIConfig) {
	registerLog(b, cfg, "log_error", slog.LevelError)
}

func registerLog(b wazero.HostModuleBuilder, cfg HostAPIConfig, name string, level slog.Level) {
	b.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			ic := invCtxFromContext(ctx)
			if ic == nil {
				return
			}

			if ic.LogCount >= maxLogLines {
				return
			}
			ic.LogCount++

			msgPtr, msgLen := decodePtrLen(stack)
			if msgLen > maxLogMsgBytes {
				msgLen = maxLogMsgBytes
			}
			msgBytes, err := readFromGuest(mod, msgPtr, msgLen)
			if err != nil {
				return
			}

			cfg.Logger.Log(ctx, level, string(msgBytes),
				"component", "corona",
				"flare", ic.FlareConfig.Name,
				"domain", ic.FlareConfig.Domain,
			)
		}), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{}).
		Export(name)
}

// --- Context key for InvocationContext ---

type invCtxKeyType struct{}

var invCtxKey = invCtxKeyType{}

// WithInvocationContext attaches an InvocationContext to a context.
func WithInvocationContext(ctx context.Context, ic *InvocationContext) context.Context {
	return context.WithValue(ctx, invCtxKey, ic)
}

func invCtxFromContext(ctx context.Context) *InvocationContext {
	ic, _ := ctx.Value(invCtxKey).(*InvocationContext)
	return ic
}

func writeErrorToGuest(ctx context.Context, mod api.Module, ic *InvocationContext, msg string) {
	errJSON, _ := json.Marshal(map[string]string{"error": msg})
	_, _, _ = ic.writeToGuest(ctx, mod, errJSON)
}
