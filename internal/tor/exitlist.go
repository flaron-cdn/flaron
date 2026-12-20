package tor

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultExitListURL      = "https://check.torproject.org/torbulkexitlist"
	defaultExitRefreshEvery = time.Hour
	defaultExitFetchTimeout = 15 * time.Second
	maxExitListBytes        = 4 << 20 // 4 MiB safety cap
)

type exitSnapshot struct {
	ips       map[netip.Addr]struct{}
	updatedAt time.Time
}

// ExitList maintains a lock-free in-memory set of current Tor exit node IP
// addresses, refreshed periodically from the configured exit list URL and
// cached to disk (<dataDir>/tor/exits.txt) for instant startup availability.
type ExitList struct {
	cachePath string
	client    *http.Client
	logger    *slog.Logger
	interval  time.Duration

	enabled atomic.Bool
	urlVal  atomic.Pointer[string]
	snap    atomic.Pointer[exitSnapshot]

	mu     sync.Mutex
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// ExitListConfig configures an ExitList fetcher.
type ExitListConfig struct {
	CachePath string // e.g. "<dataDir>/tor/exits.txt"
	URL       string
	Enabled   bool
	Interval  time.Duration
	Client    *http.Client
	Logger    *slog.Logger
}

// NewExitList initializes an ExitList and loads any cached disk snapshot.
func NewExitList(cfg ExitListConfig) *ExitList {
	u := strings.TrimSpace(cfg.URL)
	if u == "" {
		u = DefaultExitListURL
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = defaultExitRefreshEvery
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Timeout: defaultExitFetchTimeout,
			Transport: &http.Transport{
				Proxy:                 nil,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 10 * time.Second,
			},
		}
	}

	el := &ExitList{
		cachePath: cfg.CachePath,
		client:    client,
		logger:    logger,
		interval:  interval,
	}
	el.enabled.Store(cfg.Enabled)
	el.urlVal.Store(&u)
	el.snap.Store(&exitSnapshot{ips: make(map[netip.Addr]struct{})})

	if cfg.CachePath != "" {
		el.loadFromDisk()
	}
	return el
}

// SetConfig hot-reloads the enabled flag and upstream exit list URL.
func (el *ExitList) SetConfig(enabled bool, rawURL string) {
	el.enabled.Store(enabled)
	u := strings.TrimSpace(rawURL)
	if u == "" {
		u = DefaultExitListURL
	}
	el.urlVal.Store(&u)
}

// Enabled reports whether exit-list awareness is currently enabled.
func (el *ExitList) Enabled() bool {
	return el.enabled.Load()
}

// IsExitIP reports whether addr is currently listed as a Tor exit node.
// Lock-free and safe on hot HTTP request paths.
func (el *ExitList) IsExitIP(addr netip.Addr) bool {
	if el == nil || !el.enabled.Load() || !addr.IsValid() {
		return false
	}
	s := el.snap.Load()
	if s == nil || len(s.ips) == 0 {
		return false
	}
	_, ok := s.ips[addr.Unmap()]
	return ok
}

// IsExitIPString parses rawIP (IPv4 or IPv6) and checks IsExitIP.
func (el *ExitList) IsExitIPString(rawIP string) bool {
	if el == nil || !el.enabled.Load() {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return false
	}
	return el.IsExitIP(addr)
}

// Stats returns the current exit IP count and last successful update time.
func (el *ExitList) Stats() (count int, updatedAt time.Time) {
	if el == nil {
		return 0, time.Time{}
	}
	s := el.snap.Load()
	if s == nil {
		return 0, time.Time{}
	}
	return len(s.ips), s.updatedAt
}

// Start launches periodic background refreshes until ctx is canceled or Stop is called.
func (el *ExitList) Start(ctx context.Context) {
	el.mu.Lock()
	if el.cancel != nil {
		el.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	el.cancel = cancel
	el.wg.Add(1)
	el.mu.Unlock()

	go el.loop(runCtx)
}

// Stop terminates background refreshing cleanly.
func (el *ExitList) Stop() {
	el.mu.Lock()
	cancel := el.cancel
	el.cancel = nil
	el.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	el.wg.Wait()
}

func (el *ExitList) loop(ctx context.Context) {
	defer el.wg.Done()

	if el.enabled.Load() {
		if err := el.Refresh(ctx); err != nil {
			el.logger.Warn("tor exit list initial refresh failed", "err", err)
		}
	}

	ticker := time.NewTicker(el.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !el.enabled.Load() {
				continue
			}
			if err := el.Refresh(ctx); err != nil {
				el.logger.Warn("tor exit list refresh failed", "err", err)
			}
		}
	}
}

// Refresh fetches the configured exit list URL, atomically swaps the in-memory
// lookup table, and caches the raw file to disk.
func (el *ExitList) Refresh(ctx context.Context) error {
	urlPtr := el.urlVal.Load()
	if urlPtr == nil || *urlPtr == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *urlPtr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Flaron-TorExitList/1.0")

	resp, err := el.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("tor exit list HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxExitListBytes))
	if err != nil {
		return err
	}
	ips := parseExitIPList(raw)
	if len(ips) == 0 {
		return fmt.Errorf("tor exit list returned 0 valid IPs")
	}

	now := time.Now().UTC()
	el.snap.Store(&exitSnapshot{ips: ips, updatedAt: now})
	if el.cachePath != "" {
		el.saveToDisk(raw)
	}
	return nil
}

// LoadStatic replaces the in-memory exit set directly (useful for tests).
func (el *ExitList) LoadStatic(ips []string) {
	m := make(map[netip.Addr]struct{}, len(ips))
	for _, s := range ips {
		if addr, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			m[addr.Unmap()] = struct{}{}
		}
	}
	el.snap.Store(&exitSnapshot{ips: m, updatedAt: time.Now().UTC()})
}

func (el *ExitList) loadFromDisk() {
	fi, err := os.Stat(el.cachePath)
	if err != nil || fi.IsDir() {
		return
	}
	raw, err := os.ReadFile(el.cachePath)
	if err != nil {
		return
	}
	ips := parseExitIPList(raw)
	if len(ips) > 0 {
		el.snap.Store(&exitSnapshot{ips: ips, updatedAt: fi.ModTime().UTC()})
	}
}

func (el *ExitList) saveToDisk(raw []byte) {
	dir := filepath.Dir(el.cachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".tmp-exits-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	_ = tmp.Sync()
	_ = tmp.Close()
	_ = os.Rename(tmpName, el.cachePath)
}

func parseExitIPList(raw []byte) map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{}, 2048)
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if addr, err := netip.ParseAddr(line); err == nil {
			out[addr.Unmap()] = struct{}{}
		}
	}
	return out
}
