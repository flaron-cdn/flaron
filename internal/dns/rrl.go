package dns

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// RRLStats reports live DNS Response Rate Limiting counters for this node.
type RRLStats struct {
	Enabled bool  `json:"enabled"`
	Dropped int64 `json:"dropped"`
	Slipped int64 `json:"slipped"`
	Allowed int64 `json:"allowed"`
}

type rrlDecision uint8

const (
	rrlAllow rrlDecision = iota
	rrlSlipTC
	rrlDrop
)

type rrlBucket struct {
	count         int
	throttledSeen int
	resetAt       time.Time
}

type rrlBucketKey struct {
	zone    string
	prefix  netip.Prefix
	isError bool
}

type effectiveRRL struct {
	enabled        bool
	responsesPerS  int
	errorsPerS     int
	window         time.Duration
	slipRatio      int
	ipv4PrefixLen  int
	ipv6PrefixLen  int
	exemptPrefixes []netip.Prefix
}

// udpRRL implements configurable per-prefix DNS Response Rate Limiting with
// cluster default + per-zone override support, separate normal/error budgets,
// exempt CIDRs, configurable TC=1 slip ratio, and live atomic counters.
type udpRRL struct {
	mu              sync.Mutex
	buckets         map[rrlBucketKey]*rrlBucket
	fallbackPerSec  int
	includeLoopback bool
	lastSweep       time.Time

	dropped atomic.Int64
	slipped atomic.Int64
	allowed atomic.Int64
}

func newUDPRRL(limitPerSec int, includeLoopback bool) *udpRRL {
	if limitPerSec <= 0 {
		limitPerSec = defaultUDPRRLPerSec
	}
	return &udpRRL{
		buckets:         make(map[rrlBucketKey]*rrlBucket),
		fallbackPerSec:  limitPerSec,
		includeLoopback: includeLoopback,
	}
}

func (r *udpRRL) resolveConfig(globalCfg, zoneOverride *pb.DNSRRLConfig) effectiveRRL {
	eff := effectiveRRL{
		enabled:       true,
		responsesPerS: r.fallbackPerSec,
		errorsPerS:    r.fallbackPerSec,
		window:        time.Second,
		slipRatio:     2,
		ipv4PrefixLen: 24,
		ipv6PrefixLen: 56,
	}

	apply := func(cfg *pb.DNSRRLConfig) {
		if cfg == nil {
			return
		}
		switch cfg.Enabled {
		case pb.TriState_TRI_STATE_ENABLED:
			eff.enabled = true
		case pb.TriState_TRI_STATE_DISABLED:
			eff.enabled = false
		}
		if cfg.ResponsesPerSecond > 0 {
			eff.responsesPerS = int(cfg.ResponsesPerSecond)
		}
		if cfg.ErrorsPerSecond > 0 {
			eff.errorsPerS = int(cfg.ErrorsPerSecond)
		} else if cfg.ResponsesPerSecond > 0 {
			// Default error budget scales with configured response budget.
			eff.errorsPerS = eff.responsesPerS
		}
		if cfg.WindowSeconds > 0 {
			eff.window = time.Duration(cfg.WindowSeconds) * time.Second
		}
		// slip_ratio: 0 on an explicitly configured struct means "drop all" ONLY
		// if explicitly configured? Keep default 2 when ResponsesPerSecond==0 &
		// SlipRatio==0; when user enables RRL and sets SlipRatio, respect it.
		if cfg.SlipRatio > 0 {
			eff.slipRatio = int(cfg.SlipRatio)
		}
		if cfg.Ipv4PrefixLen >= 1 && cfg.Ipv4PrefixLen <= 32 {
			eff.ipv4PrefixLen = int(cfg.Ipv4PrefixLen)
		}
		if cfg.Ipv6PrefixLen >= 1 && cfg.Ipv6PrefixLen <= 128 {
			eff.ipv6PrefixLen = int(cfg.Ipv6PrefixLen)
		}
		for _, raw := range cfg.ExemptCidrs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if pfx, err := netip.ParsePrefix(raw); err == nil {
				eff.exemptPrefixes = append(eff.exemptPrefixes, pfx.Masked())
			} else if addr, err := netip.ParseAddr(raw); err == nil {
				addr = addr.Unmap()
				bits := 32
				if addr.Is6() {
					bits = 128
				}
				eff.exemptPrefixes = append(eff.exemptPrefixes, netip.PrefixFrom(addr, bits))
			}
		}
	}

	apply(globalCfg)
	apply(zoneOverride)
	return eff
}

func (r *udpRRL) check(ip net.IP, zoneClean string, isError bool, globalCfg, zoneOverride *pb.DNSRRLConfig) rrlDecision {
	if r == nil || ip == nil {
		return rrlAllow
	}
	eff := r.resolveConfig(globalCfg, zoneOverride)
	if !eff.enabled {
		r.allowed.Add(1)
		return rrlAllow
	}

	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		r.allowed.Add(1)
		return rrlAllow
	}
	addr = addr.Unmap()
	if !r.includeLoopback && addr.IsLoopback() {
		r.allowed.Add(1)
		return rrlAllow
	}
	for _, ex := range eff.exemptPrefixes {
		if ex.Contains(addr) {
			r.allowed.Add(1)
			return rrlAllow
		}
	}

	bits := eff.ipv4PrefixLen
	if addr.Is6() {
		bits = eff.ipv6PrefixLen
	}
	prefix := netip.PrefixFrom(addr, bits).Masked()

	limit := eff.responsesPerS
	if isError {
		limit = eff.errorsPerS
	}
	windowSec := int(eff.window / time.Second)
	if windowSec < 1 {
		windowSec = 1
	}
	budget := limit * windowSec
	if budget < 1 {
		budget = 1
	}

	now := time.Now()
	key := rrlBucketKey{zone: zoneClean, prefix: prefix, isError: isError}

	r.mu.Lock()
	if len(r.buckets) >= maxUDPRRLBuckets && now.Sub(r.lastSweep) >= time.Second {
		for k, b := range r.buckets {
			if now.After(b.resetAt) {
				delete(r.buckets, k)
			}
		}
		r.lastSweep = now
	}

	b, exists := r.buckets[key]
	if !exists || now.After(b.resetAt) {
		if !exists && len(r.buckets) >= maxUDPRRLBuckets {
			r.mu.Unlock()
			r.slipped.Add(1)
			return rrlSlipTC
		}
		r.buckets[key] = &rrlBucket{count: 1, resetAt: now.Add(eff.window)}
		r.mu.Unlock()
		r.allowed.Add(1)
		return rrlAllow
	}

	b.count++
	if b.count <= budget {
		r.mu.Unlock()
		r.allowed.Add(1)
		return rrlAllow
	}

	b.throttledSeen++
	throttledIdx := b.throttledSeen
	r.mu.Unlock()

	// Slip to TC=1 on the 1st throttled packet and every slipRatio-th thereafter
	// (e.g. slipRatio=2 -> 1st slips, 2nd drops, 3rd slips, 4th drops).
	if eff.slipRatio > 0 && (throttledIdx-1)%eff.slipRatio == 0 {
		r.slipped.Add(1)
		return rrlSlipTC
	}
	r.dropped.Add(1)
	return rrlDrop
}

// RRLStats returns live node-local RRL counters and effective enabled state.
func (h *Handler) RRLStats() RRLStats {
	var globalCfg *pb.DNSRRLConfig
	if h.store != nil {
		if g := h.store.GetGlobalSettings(); g != nil {
			globalCfg = g.DnsRrl
		}
	}
	if h.rrl == nil {
		return RRLStats{}
	}
	eff := h.rrl.resolveConfig(globalCfg, nil)
	return RRLStats{
		Enabled: eff.enabled,
		Dropped: h.rrl.dropped.Load(),
		Slipped: h.rrl.slipped.Load(),
		Allowed: h.rrl.allowed.Load(),
	}
}
