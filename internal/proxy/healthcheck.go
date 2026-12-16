package proxy

import (
	"context"
	"net/http"
	"sync"
	"time"
)

const (
	defaultCheckInterval = 30 * time.Second
	defaultCheckTimeout  = 10 * time.Second
	defaultFailThreshold = 3
)

type HealthCheckConfig struct {
	Interval         time.Duration
	Timeout          time.Duration
	FailureThreshold int
}

type originCheck struct {
	name             string
	url              string
	interval         time.Duration
	timeout          time.Duration
	failureThreshold int
	lastChecked      time.Time
	healthy          bool
	failures         int
}

type HealthChecker struct {
	mu      sync.RWMutex
	cfg     HealthCheckConfig
	client  *http.Client
	origins map[string]*originCheck
}

func NewHealthChecker(cfg HealthCheckConfig) *HealthChecker {
	if cfg.Interval == 0 {
		cfg.Interval = defaultCheckInterval
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultCheckTimeout
	}
	if cfg.FailureThreshold == 0 {
		cfg.FailureThreshold = defaultFailThreshold
	}

	return &HealthChecker{
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.Timeout,
		},
		origins: make(map[string]*originCheck),
	}
}

func (hc *HealthChecker) AddOrigin(name, healthURL string) {
	hc.AddOriginWithConfig(name, healthURL, HealthCheckConfig{})
}

// AddOriginWithConfig registers or updates an origin health check with optional
// per-origin overrides for interval, timeout, and failure threshold. Zero values
// fall back to the HealthChecker's cluster default config.
func (hc *HealthChecker) AddOriginWithConfig(name, healthURL string, cfg HealthCheckConfig) {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	if existing, ok := hc.origins[name]; ok {
		existing.url = healthURL
		existing.interval = cfg.Interval
		existing.timeout = cfg.Timeout
		existing.failureThreshold = cfg.FailureThreshold
		return
	}
	hc.origins[name] = &originCheck{
		name:             name,
		url:              healthURL,
		interval:         cfg.Interval,
		timeout:          cfg.Timeout,
		failureThreshold: cfg.FailureThreshold,
		healthy:          true,
	}
}

// RemoveOrigin stops health checking the named origin.
func (hc *HealthChecker) RemoveOrigin(name string) {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	delete(hc.origins, name)
}

// SetDefaultInterval updates the default check interval for origins without an
// explicit per-origin interval.
func (hc *HealthChecker) SetDefaultInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	hc.mu.Lock()
	defer hc.mu.Unlock()
	hc.cfg.Interval = d
}

func (hc *HealthChecker) IsHealthy(name string) bool {
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	oc, ok := hc.origins[name]
	if !ok {
		return true
	}
	return oc.healthy
}

func (hc *HealthChecker) Statuses() map[string]bool {
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	result := make(map[string]bool, len(hc.origins))
	for name, oc := range hc.origins {
		result[name] = oc.healthy
	}
	return result
}

func (hc *HealthChecker) Start(ctx context.Context) {
	hc.mu.RLock()
	tickInterval := hc.cfg.Interval
	hc.mu.RUnlock()
	if tickInterval > time.Second {
		tickInterval = time.Second
	}
	if tickInterval < 100*time.Millisecond {
		tickInterval = 100 * time.Millisecond
	}

	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	hc.checkDue(ctx, true)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			hc.checkDue(ctx, false)
		}
	}
}

type probeTask struct {
	name    string
	url     string
	timeout time.Duration
}

func (hc *HealthChecker) checkDue(ctx context.Context, forceAll bool) {
	now := time.Now()
	hc.mu.Lock()
	defaultInterval := hc.cfg.Interval
	defaultTimeout := hc.cfg.Timeout
	tasks := make([]probeTask, 0, len(hc.origins))
	for _, oc := range hc.origins {
		iv := oc.interval
		if iv <= 0 {
			iv = defaultInterval
		}
		if !forceAll && !oc.lastChecked.IsZero() && now.Sub(oc.lastChecked) < iv {
			continue
		}
		to := oc.timeout
		if to <= 0 {
			to = defaultTimeout
		}
		oc.lastChecked = now
		tasks = append(tasks, probeTask{name: oc.name, url: oc.url, timeout: to})
	}
	hc.mu.Unlock()

	for _, t := range tasks {
		healthy := hc.probe(ctx, t.url, t.timeout)
		hc.updateStatus(t.name, healthy)
	}
}

func (hc *HealthChecker) probe(ctx context.Context, url string, timeout time.Duration) bool {
	probeCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		probeCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}

	resp, err := hc.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

func (hc *HealthChecker) updateStatus(name string, probeOK bool) {
	hc.mu.Lock()
	defer hc.mu.Unlock()

	oc, ok := hc.origins[name]
	if !ok {
		return
	}

	if probeOK {
		oc.failures = 0
		oc.healthy = true
		return
	}

	threshold := oc.failureThreshold
	if threshold <= 0 {
		threshold = hc.cfg.FailureThreshold
	}
	oc.failures++
	if oc.failures >= threshold {
		oc.healthy = false
	}
}
