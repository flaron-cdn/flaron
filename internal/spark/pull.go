package spark

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	pullDialTimeout     = 5 * time.Second
	pullResponseTimeout = 10 * time.Second
	pullMaxResponseB    = 2 << 20 // 2 MB
)

// pullClientCache memoises *http.Client per TLS config so callers don't
// rebuild transport + TLS config on every Pull. Keys are the pointer
// identity of the tls.Config — callers that mutate a cached config would
// race anyway, so pointer identity is the right grain.
var (
	pullClientMu    sync.Mutex
	pullClientCache = map[*tls.Config]*http.Client{}
)

func pullClient(tlsCfg *tls.Config) *http.Client {
	pullClientMu.Lock()
	defer pullClientMu.Unlock()
	if c, ok := pullClientCache[tlsCfg]; ok {
		return c
	}
	c := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
			DialContext: (&net.Dialer{
				Timeout: pullDialTimeout,
			}).DialContext,
		},
		Timeout: pullResponseTimeout,
	}
	pullClientCache[tlsCfg] = c
	return c
}

// PullEntry is a single key/value received from a remote node.
type PullEntry struct {
	Value      []byte
	TTLSecs    int64
	SourceNode string
}

// Pull fetches keys from a remote node's Spark store and writes them locally.
// Local-wins: if the key already exists locally, it is not overwritten.
// Returns the entries that were actually written.
func Pull(ctx context.Context, store *Store, targetAddr, siteID string, keys []string, tlsCfg *tls.Config) (map[string]PullEntry, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	if len(keys) > maxMigrateKeys {
		return nil, fmt.Errorf("spark: pull request exceeds %d key limit", maxMigrateKeys)
	}

	entries, sourceNode, err := fetchRemote(ctx, targetAddr, siteID, keys, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("spark: pull from %s: %w", targetAddr, err)
	}

	written := make(map[string]PullEntry, len(entries))
	for key, entry := range entries {
		// Local-wins: skip keys that already exist anywhere in this store
		// (memory or disk). Has() avoids the value copy that Get() would do.
		if store.Has(siteID, key) {
			continue
		}

		// Drop near-expired keys instead of rounding their TTL up. Rounding
		// would effectively resurrect a key the remote node intended to
		// expire within the window. Leave the cap as-is.
		ttl := entry.TTLRemainingSecs
		if ttl < MinTTLSecs {
			slog.Warn("spark: pull skipped near-expired key",
				"site", siteID, "key", key, "ttl_remaining_secs", ttl, "min_ttl_secs", MinTTLSecs)
			continue
		}
		if ttl > MaxTTLSecs {
			ttl = MaxTTLSecs
		}

		val, err := base64.StdEncoding.DecodeString(entry.Value)
		if err != nil {
			slog.Warn("spark: pull base64 decode failed",
				"site", siteID, "key", key, "err", err)
			continue
		}

		if err := store.Set(siteID, key, val, ttl); err != nil {
			slog.Warn("spark: pull Set failed",
				"site", siteID, "key", key, "err", err)
			continue
		}

		written[key] = PullEntry{
			Value:      val,
			TTLSecs:    ttl,
			SourceNode: sourceNode,
		}
	}

	return written, nil
}

func fetchRemote(ctx context.Context, targetAddr, siteID string, keys []string, tlsCfg *tls.Config) (map[string]MigrateEntryResponse, string, error) {
	client := pullClient(tlsCfg)

	reqBody, err := json.Marshal(MigrateRequest{
		SiteID: siteID,
		Keys:   keys,
	})
	if err != nil {
		return nil, "", fmt.Errorf("marshal request: %w", err)
	}

	url := fmt.Sprintf("https://%s/internal/spark/migrate", targetAddr)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(reqBody))
	if err != nil {
		return nil, "", fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, "", fmt.Errorf("http post: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, pullMaxResponseB))
	if err != nil {
		return nil, "", fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("status %d: %s", resp.StatusCode, truncateStr(string(body), 256))
	}

	var migrateResp MigrateResponse
	if err := json.Unmarshal(body, &migrateResp); err != nil {
		return nil, "", fmt.Errorf("decode response: %w", err)
	}

	return migrateResp.Entries, migrateResp.SourceNode, nil
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
