package corona

import "time"

// FlareMode determines how a flare interacts with the request pipeline.
type FlareMode int

const (
	FlareModeIntercept FlareMode = iota + 1
	FlareModeTransform
	FlareModeObserver
)

func (m FlareMode) String() string {
	switch m {
	case FlareModeIntercept:
		return "intercept"
	case FlareModeTransform:
		return "transform"
	case FlareModeObserver:
		return "observer"
	default:
		return "unknown"
	}
}

// FlareConfig describes a deployed flare (Wasm edge function).
type FlareConfig struct {
	Name       string
	Domain     string
	Mode       FlareMode
	Routes     []FlareRoute
	WasmBytes  []byte
	Checksum   [32]byte // SHA-256 of WasmBytes
	DeployedBy string
	CreatedAt  time.Time

	Enabled           bool
	RequiresBody      bool
	RequiresRawAuth   bool
	RequiresWebSocket bool
	MaxWSConnections  int32
	WritesAuroraKV    bool
	WritesSparkKV     bool
	WritesPlasmaKV    bool
	AllowedSecrets    []string

	Limits ResourceLimits
	Env    map[string]string
}

// FlareRoute defines when a flare is triggered.
type FlareRoute struct {
	Path     string // glob pattern, e.g. "/api/*"
	Method   string // HTTP method or "*" for any
	Priority int32  // lower = higher priority
}

// ResourceLimits configures per-flare execution constraints.
type ResourceLimits struct {
	MaxMemoryBytes        int64    // wazero memory pages cap; default 16MB, hard cap 128MB
	MaxDurationMS         int64    // wall-clock timeout; default 50ms, hard cap 30000ms
	MaxFetchRequests      int32    // beam fetches per invocation; default 5, max 20
	MaxSparkWritesPer     int32    // spark writes per invocation; default 100
	MaxSparkReadsPer      int32    // spark reads per invocation; default 100
	MaxPlasmaWritesPer    int32    // plasma writes per invocation; default 20
	MaxPlasmaReadsPer     int32    // plasma reads per invocation; default 50
	MaxKVValueBytes       int32    // max value size for KV ops; default 65536
	MaxSnowflakePer       int32    // snowflake IDs per invocation; default 100
	MaxTTLSecs            int32    // spark max TTL; default 86400, admin can raise to 604800
	MaxConcurrent         int32    // concurrent executions; default 64, hard cap 128
	PoolMin               int32    // min pooled instances; default 2
	PoolMax               int32    // max pooled instances; default 32
	FetchAllowedHosts     []string // optional per-flare outbound fetch host allowlist (narrows cluster ceiling)
	FetchMaxResponseBytes int64    // optional per-flare outbound fetch max response bytes (narrows node/cluster ceiling)
}

// IsZero reports whether every field in l is unset (zero/empty).
func (l ResourceLimits) IsZero() bool {
	return l.MaxMemoryBytes == 0 &&
		l.MaxDurationMS == 0 &&
		l.MaxFetchRequests == 0 &&
		l.MaxSparkWritesPer == 0 &&
		l.MaxSparkReadsPer == 0 &&
		l.MaxPlasmaWritesPer == 0 &&
		l.MaxPlasmaReadsPer == 0 &&
		l.MaxKVValueBytes == 0 &&
		l.MaxSnowflakePer == 0 &&
		l.MaxTTLSecs == 0 &&
		l.MaxConcurrent == 0 &&
		l.PoolMin == 0 &&
		l.PoolMax == 0 &&
		len(l.FetchAllowedHosts) == 0 &&
		l.FetchMaxResponseBytes == 0
}

// DefaultResourceLimits returns the default limits per the design doc.
func DefaultResourceLimits() ResourceLimits {
	return ResourceLimits{
		MaxMemoryBytes:     16 << 20, // 16MB
		MaxDurationMS:      50,
		MaxFetchRequests:   5,
		MaxSparkWritesPer:  100,
		MaxSparkReadsPer:   100,
		MaxPlasmaWritesPer: 20,
		MaxPlasmaReadsPer:  50,
		MaxKVValueBytes:    65536,
		MaxSnowflakePer:    100,
		MaxTTLSecs:         86400,
		MaxConcurrent:      64,
		PoolMin:            2,
		PoolMax:            32,
	}
}

// FlareAction is the result of handle_request — tells the middleware what to do.
type FlareAction int

const (
	FlareActionRespond     FlareAction = iota + 1 // intercept: return response directly
	FlareActionTransform                          // transform: modify request, call handle_response later
	FlareActionPassThrough                        // observer: continue pipeline unchanged
)

// ExecutionResult holds the output from a flare invocation.
type ExecutionResult struct {
	Action  FlareAction
	Status  int
	Headers map[string]string
	Body    []byte
}
