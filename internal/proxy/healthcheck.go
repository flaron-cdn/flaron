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
	name     string
	url      string
	healthy  bool
	failures int
}

type HealthChecker struct {
	cfg     HealthCheckConfig
	client  *http.Client
	mu      sync.RWMutex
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
	hc.mu.Lock()
	defer hc.mu.Unlock()
	hc.origins[name] = &originCheck{
		name:    name,
		url:     healthURL,
		healthy: true,
	}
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
	ticker := time.NewTicker(hc.cfg.Interval)
	defer ticker.Stop()

	hc.checkAll(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			hc.checkAll(ctx)
		}
	}
}

func (hc *HealthChecker) checkAll(ctx context.Context) {
	hc.mu.RLock()
	origins := make([]*originCheck, 0, len(hc.origins))
	for _, oc := range hc.origins {
		origins = append(origins, oc)
	}
	hc.mu.RUnlock()

	for _, oc := range origins {
		healthy := hc.probe(ctx, oc.url)
		hc.updateStatus(oc.name, healthy)
	}
}

func (hc *HealthChecker) probe(ctx context.Context, url string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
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

	oc.failures++
	if oc.failures >= hc.cfg.FailureThreshold {
		oc.healthy = false
	}
}
