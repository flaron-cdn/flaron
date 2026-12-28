package pwstrength

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultHIBPBaseURL = "https://api.pwnedpasswords.com/range/"
	defaultHIBPTimeout = 2500 * time.Millisecond
	maxHIBPBodyBytes   = 256 * 1024
	hibpCacheMax       = 2048
	hibpCacheTTL       = 15 * time.Minute
	hibpRawCacheMax    = 4096
	hibpRawCacheTTL    = 24 * time.Hour
)

// HIBPOption configures an HIBPClient.
type HIBPOption func(*HIBPClient)

// WithHIBPBaseURL overrides the HIBP range endpoint (useful in tests).
func WithHIBPBaseURL(baseURL string) HIBPOption {
	return func(c *HIBPClient) {
		if strings.TrimSpace(baseURL) != "" {
			c.baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/"
		}
	}
}

// WithHIBPTimeout overrides the per-request timeout.
func WithHIBPTimeout(d time.Duration) HIBPOption {
	return func(c *HIBPClient) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithHIBPLogger attaches a logger for fail-open warnings (never logs passwords or hashes).
func WithHIBPLogger(l *slog.Logger) HIBPOption {
	return func(c *HIBPClient) {
		c.logger = l
	}
}

// WithHIBPHTTPClient overrides the HTTP client (useful in tests).
func WithHIBPHTTPClient(hc *http.Client) HIBPOption {
	return func(c *HIBPClient) {
		if hc != nil {
			c.client = hc
		}
	}
}

type hibpCacheEntry struct {
	suffixes  map[string]int
	expiresAt time.Time
}

type hibpRawCacheEntry struct {
	body      []byte
	expiresAt time.Time
}

// HIBPClient performs privacy-preserving Have I Been Pwned Pwned Passwords v3
// k-anonymity range lookups (sending only the first 5 SHA-1 hex chars with Add-Padding).
type HIBPClient struct {
	baseURL string
	timeout time.Duration
	logger  *slog.Logger
	client  *http.Client

	mu       sync.RWMutex
	cache    map[string]hibpCacheEntry
	rawCache map[string]hibpRawCacheEntry
}

// NewHIBPClient constructs an HIBPClient with safe timeouts, redirect blocking,
// and bounded prefix caches (2048-entry 15m parsed + 4096-entry 24h raw).
func NewHIBPClient(opts ...HIBPOption) *HIBPClient {
	c := &HIBPClient{
		baseURL:  defaultHIBPBaseURL,
		timeout:  defaultHIBPTimeout,
		logger:   slog.Default(),
		cache:    make(map[string]hibpCacheEntry),
		rawCache: make(map[string]hibpRawCacheEntry),
	}
	for _, o := range opts {
		if o != nil {
			o(c)
		}
	}
	if c.client == nil {
		c.client = &http.Client{
			Timeout: c.timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return c
}

// Check returns the breach count reported by HIBP for password (0 if not found).
// Sends only the 5-character uppercase SHA-1 prefix with Add-Padding: true.
// Never logs the password or full hash.
func (c *HIBPClient) Check(ctx context.Context, password string) (int, error) {
	if c == nil || password == "" {
		return 0, nil
	}
	sum := sha1.Sum([]byte(password))
	fullHex := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix := fullHex[:5]
	suffix := fullHex[5:]

	now := time.Now()
	if m, ok := c.getCached(prefix, now); ok {
		return lookupSuffixConstantTime(m, suffix), nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+prefix, nil)
	if err != nil {
		return 0, errors.New("hibp request creation failed")
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "Flaron-Halo-PasswordCheck/1.0")

	resp, err := c.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("hibp lookup failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("hibp returned status %d", resp.StatusCode)
	}

	parsed, err := parseHIBPRangeBody(io.LimitReader(resp.Body, maxHIBPBodyBytes))
	if err != nil {
		return 0, err
	}
	c.putCached(prefix, parsed, now.Add(hibpCacheTTL), now)
	return lookupSuffixConstantTime(parsed, suffix), nil
}

// FetchRangeRaw returns the raw padded HIBP k-anonymity range response for a
// strictly validated 5-character ASCII hex SHA-1 prefix. Results are cached for
// 24 hours in a bounded 4096-entry map. Never logs the prefix or body.
func (c *HIBPClient) FetchRangeRaw(ctx context.Context, prefix string) ([]byte, error) {
	if c == nil {
		return nil, errors.New("hibp client is nil")
	}
	if len(prefix) != 5 {
		return nil, errors.New("hibp prefix must be 5 hex characters")
	}
	for i := 0; i < 5; i++ {
		ch := prefix[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return nil, errors.New("hibp prefix must be valid hex")
		}
	}
	upper := strings.ToUpper(prefix)
	now := time.Now()
	if b, ok := c.getRawCached(upper, now); ok {
		return b, nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+upper, nil)
	if err != nil {
		return nil, errors.New("hibp request creation failed")
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "Flaron-HIBP-Proxy/1.0")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hibp lookup failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("hibp returned status %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHIBPBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("hibp read failed: %w", err)
	}
	if len(raw) > maxHIBPBodyBytes {
		return nil, errors.New("hibp response exceeded maximum size")
	}
	c.putRawCached(upper, raw, now.Add(hibpRawCacheTTL), now)
	return append([]byte(nil), raw...), nil
}

func (c *HIBPClient) getRawCached(prefix string, now time.Time) ([]byte, bool) {
	c.mu.RLock()
	entry, ok := c.rawCache[prefix]
	c.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return nil, false
	}
	return append([]byte(nil), entry.body...), true
}

func (c *HIBPClient) putRawCached(prefix string, body []byte, expiresAt, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rawCache == nil {
		c.rawCache = make(map[string]hibpRawCacheEntry)
	}
	if len(c.rawCache) >= hibpRawCacheMax {
		for k, e := range c.rawCache {
			if !now.Before(e.expiresAt) {
				delete(c.rawCache, k)
			}
		}
		if len(c.rawCache) >= hibpRawCacheMax {
			var oldestKey string
			var oldestAt time.Time
			for k, e := range c.rawCache {
				if oldestKey == "" || e.expiresAt.Before(oldestAt) {
					oldestKey = k
					oldestAt = e.expiresAt
				}
			}
			if oldestKey != "" {
				delete(c.rawCache, oldestKey)
			}
		}
	}
	c.rawCache[prefix] = hibpRawCacheEntry{
		body:      append([]byte(nil), body...),
		expiresAt: expiresAt,
	}
}

func parseHIBPRangeBody(r io.Reader) (map[string]int, error) {
	out := make(map[string]int, 512)
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		sfx, cntStr, ok := strings.Cut(line, ":")
		if !ok || len(sfx) != 35 {
			continue
		}
		cnt, err := strconv.Atoi(strings.TrimSpace(cntStr))
		if err != nil || cnt <= 0 {
			// Ignore :0 padding entries mandated by Add-Padding: true.
			continue
		}
		out[strings.ToUpper(sfx)] = cnt
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("hibp body parse failed: %w", err)
	}
	return out, nil
}

func lookupSuffixConstantTime(m map[string]int, target string) int {
	targetBytes := []byte(target)
	found := 0
	for sfx, cnt := range m {
		if subtle.ConstantTimeCompare([]byte(sfx), targetBytes) == 1 {
			found = cnt
		}
	}
	return found
}

func (c *HIBPClient) getCached(prefix string, now time.Time) (map[string]int, bool) {
	c.mu.RLock()
	entry, ok := c.cache[prefix]
	c.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return nil, false
	}
	return entry.suffixes, true
}

func (c *HIBPClient) putCached(prefix string, suffixes map[string]int, expiresAt, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cache) >= hibpCacheMax {
		for k, e := range c.cache {
			if !now.Before(e.expiresAt) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= hibpCacheMax {
			evict := hibpCacheMax / 4
			for k := range c.cache {
				delete(c.cache, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
	}
	c.cache[prefix] = hibpCacheEntry{
		suffixes:  suffixes,
		expiresAt: expiresAt,
	}
}
