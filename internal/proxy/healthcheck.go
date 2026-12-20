package proxy

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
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
	HostHeader       string
	TLSOpts          OriginTLSOptions
}

type originCheck struct {
	name             string
	url              string
	interval         time.Duration
	timeout          time.Duration
	failureThreshold int
	hostHeader       string
	tlsOpts          OriginTLSOptions
	lastChecked      time.Time
	healthy          bool
	failures         int
}

type HealthChecker struct {
	mu           sync.RWMutex
	cfg          HealthCheckConfig
	client       *http.Client
	trustStore   *OriginCATrustStore
	transports   sync.Map // map[string]*http.Transport
	origins      map[string]*originCheck
	enabled      bool
	enabledValid bool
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
			Transport: &http.Transport{
				Proxy: nil,
			},
		},
		origins: make(map[string]*originCheck),
		enabled: true,
	}
}

// SetOriginCATrust wires the cluster OriginCATrustStore into HTTPS health check
// probes and flushes cached probe transports whenever trusted CAs reload.
func (hc *HealthChecker) SetOriginCATrust(trust *OriginCATrustStore) {
	hc.mu.Lock()
	hc.trustStore = trust
	hc.mu.Unlock()
	if trust != nil {
		trust.AddOnChange(hc.ClearTransports)
	}
	hc.ClearTransports()
}

// ClearTransports evicts all cached probe transports so CA/origin TLS changes
// take effect on the very next health check probe.
func (hc *HealthChecker) ClearTransports() {
	hc.transports.Range(func(k, v any) bool {
		hc.transports.Delete(k)
		if tr, ok := v.(*http.Transport); ok && tr != nil {
			tr.CloseIdleConnections()
		}
		return true
	})
}

// SetEnabled toggles whether health probes mark origins unhealthy (when false,
// IsHealthy returns true and probes are skipped).
func (hc *HealthChecker) SetEnabled(enabled bool) {
	hc.mu.Lock()
	hc.enabled = enabled
	hc.enabledValid = true
	hc.mu.Unlock()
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
		existing.hostHeader = cfg.HostHeader
		existing.tlsOpts = cfg.TLSOpts
		return
	}
	hc.origins[name] = &originCheck{
		name:             name,
		url:              healthURL,
		interval:         cfg.Interval,
		timeout:          cfg.Timeout,
		failureThreshold: cfg.FailureThreshold,
		hostHeader:       cfg.HostHeader,
		tlsOpts:          cfg.TLSOpts,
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
	if hc.enabledValid && !hc.enabled {
		return true
	}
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
	name       string
	url        string
	timeout    time.Duration
	hostHeader string
	tlsOpts    OriginTLSOptions
}

func (hc *HealthChecker) checkDue(ctx context.Context, forceAll bool) {
	now := time.Now()
	hc.mu.Lock()
	if hc.enabledValid && !hc.enabled {
		hc.mu.Unlock()
		return
	}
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
		tasks = append(tasks, probeTask{
			name:       oc.name,
			url:        oc.url,
			timeout:    to,
			hostHeader: oc.hostHeader,
			tlsOpts:    oc.tlsOpts,
		})
	}
	hc.mu.Unlock()

	for _, t := range tasks {
		healthy := hc.probe(ctx, t)
		hc.updateStatus(t.name, healthy)
	}
}

func (hc *HealthChecker) probeClientFor(rawURL string, opts OriginTLSOptions) *http.Client {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return hc.client
	}
	hc.mu.RLock()
	trust := hc.trustStore
	hc.mu.RUnlock()
	if trust == nil && opts.VerifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED && opts.ServerName == "" {
		return hc.client
	}
	if opts.OriginHost == "" {
		opts.OriginHost = u.Host
	}
	caKey, _ := canonicalCAIDsKey(opts.TrustedCAIDs)
	cacheKey := opts.OriginHost + "|" + opts.ServerName + "|" + opts.VerifyMode.String() + "|" + opts.CATrustPolicy.String() + "|" + caKey
	if cached, ok := hc.transports.Load(cacheKey); ok {
		return &http.Client{Transport: cached.(*http.Transport)}
	}
	var tlsCfg *tls.Config
	if trust != nil {
		tlsCfg = trust.TLSConfigForOrigin(opts)
	} else {
		tlsCfg = &tls.Config{
			ServerName:         opts.ServerName,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: opts.VerifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_INSECURE || opts.VerifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN, //nolint:gosec // explicitly configured per origin
		}
	}
	tr := &http.Transport{
		Proxy:               nil,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		TLSClientConfig:     tlsCfg,
	}
	actual, _ := hc.transports.LoadOrStore(cacheKey, tr)
	return &http.Client{Transport: actual.(*http.Transport)}
}

func (hc *HealthChecker) probe(ctx context.Context, t probeTask) bool {
	probeCtx := ctx
	var cancel context.CancelFunc
	if t.timeout > 0 {
		probeCtx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, t.url, nil)
	if err != nil {
		return false
	}
	if t.hostHeader != "" {
		req.Host = t.hostHeader
	}

	client := hc.probeClientFor(t.url, t.tlsOpts)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()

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
