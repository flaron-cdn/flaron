package corona

import (
	"crypto/sha256"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// FlareConfigFromProto converts a protobuf FlareConfig to the corona runtime type.
func FlareConfigFromProto(p *pb.FlareConfig) *FlareConfig {
	cfg := &FlareConfig{
		Name:              p.Name,
		Domain:            p.Domain,
		WasmBytes:         p.WasmBytes,
		Checksum:          sha256.Sum256(p.WasmBytes),
		DeployedBy:        p.DeployedBy,
		CreatedAt:         time.Unix(p.DeployedAt, 0),
		Enabled:           p.Enabled,
		RequiresBody:      p.RequiresBody,
		RequiresRawAuth:   p.RequiresRawAuth,
		RequiresWebSocket: p.RequiresWebSocket,
		MaxWSConnections:  p.MaxWsConnections,
		WritesAuroraKV:    p.WritesAuroraKv,
		WritesSparkKV:     p.WritesSparkKv,
		WritesPlasmaKV:    p.WritesPlasmaKv,
		Limits:            DefaultResourceLimits(),
	}

	if len(p.AllowedSecrets) > 0 {
		cfg.AllowedSecrets = make([]string, len(p.AllowedSecrets))
		copy(cfg.AllowedSecrets, p.AllowedSecrets)
	}

	if p.Env != nil {
		cfg.Env = make(map[string]string, len(p.Env))
		for k, v := range p.Env {
			cfg.Env[k] = v
		}
	}

	cfg.Routes = make([]FlareRoute, 0, len(p.Routes))
	for _, r := range p.Routes {
		cfg.Routes = append(cfg.Routes, FlareRoute{
			Path:     r.Path,
			Method:   r.Method,
			Priority: r.Priority,
		})
	}

	if p.Limits != nil {
		if p.Limits.MaxMemoryBytes > 0 {
			cfg.Limits.MaxMemoryBytes = p.Limits.MaxMemoryBytes
		}
		if p.Limits.MaxDurationMs > 0 {
			cfg.Limits.MaxDurationMS = p.Limits.MaxDurationMs
		}
		if p.Limits.MaxFetchRequests > 0 {
			cfg.Limits.MaxFetchRequests = int32(p.Limits.MaxFetchRequests)
		}
		if p.Limits.MaxTtlSecs > 0 {
			cfg.Limits.MaxTTLSecs = int32(p.Limits.MaxTtlSecs)
		}
		if p.Limits.MaxSparkWritesPer > 0 {
			cfg.Limits.MaxSparkWritesPer = p.Limits.MaxSparkWritesPer
		}
		if p.Limits.MaxSparkReadsPer > 0 {
			cfg.Limits.MaxSparkReadsPer = p.Limits.MaxSparkReadsPer
		}
		if p.Limits.MaxPlasmaWritesPer > 0 {
			cfg.Limits.MaxPlasmaWritesPer = p.Limits.MaxPlasmaWritesPer
		}
		if p.Limits.MaxPlasmaReadsPer > 0 {
			cfg.Limits.MaxPlasmaReadsPer = p.Limits.MaxPlasmaReadsPer
		}
		if p.Limits.MaxKvValueBytes > 0 {
			cfg.Limits.MaxKVValueBytes = p.Limits.MaxKvValueBytes
		}
		if p.Limits.MaxSnowflakePer > 0 {
			cfg.Limits.MaxSnowflakePer = p.Limits.MaxSnowflakePer
		}
		if p.Limits.MaxConcurrent > 0 {
			cfg.Limits.MaxConcurrent = p.Limits.MaxConcurrent
		}
		if p.Limits.PoolMin > 0 {
			cfg.Limits.PoolMin = p.Limits.PoolMin
		}
		if p.Limits.PoolMax > 0 {
			cfg.Limits.PoolMax = p.Limits.PoolMax
		}
		if len(p.Limits.FetchAllowedHosts) > 0 {
			cfg.Limits.FetchAllowedHosts = make([]string, len(p.Limits.FetchAllowedHosts))
			copy(cfg.Limits.FetchAllowedHosts, p.Limits.FetchAllowedHosts)
		}
		if p.Limits.FetchMaxResponseBytes > 0 {
			cfg.Limits.FetchMaxResponseBytes = p.Limits.FetchMaxResponseBytes
		}
	}

	return cfg
}
