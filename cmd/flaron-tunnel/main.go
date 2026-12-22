package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/flaron-cdn/flaron/internal/tunnel"
)

// Version is injected at build time via -ldflags "-X main.Version=<sha>".
var Version = "dev"

func main() {
	var (
		token            = flag.String("token", os.Getenv("FLARON_TUNNEL_TOKEN"), "Origin tunnel token (ftun_...)")
		upstream         = flag.String("upstream", os.Getenv("FLARON_TUNNEL_UPSTREAM"), "Local upstream URL (e.g. http://127.0.0.1:8080)")
		edgesCSV         = flag.String("edges", os.Getenv("FLARON_TUNNEL_EDGES"), "Comma-separated edge wss:// URLs or hostnames")
		discoverURL      = flag.String("discover", os.Getenv("FLARON_TUNNEL_DISCOVER"), "Edge IP discovery URL (e.g. https://app.example.com/.edge/ips)")
		hostOverride     = flag.String("host", os.Getenv("FLARON_TUNNEL_HOST"), "Optional TLS SNI/Host header when dialing edge IPs")
		insecureUpstream = flag.Bool("insecure-upstream", os.Getenv("FLARON_TUNNEL_INSECURE_UPSTREAM") == "true", "Skip TLS verification for local upstream")
		maxEdges         = flag.Int("max-edges", 10, "Maximum concurrent edge tunnel connections")
		showVersion      = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println("flaron-tunnel " + Version)
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if strings.TrimSpace(*token) == "" {
		logger.Error("--token (or FLARON_TUNNEL_TOKEN) is required")
		os.Exit(1)
	}
	if strings.TrimSpace(*upstream) == "" {
		logger.Error("--upstream (or FLARON_TUNNEL_UPSTREAM) is required")
		os.Exit(1)
	}
	if strings.TrimSpace(*edgesCSV) == "" && strings.TrimSpace(*discoverURL) == "" {
		logger.Error("either --edges or --discover is required")
		os.Exit(1)
	}
	if *maxEdges <= 0 {
		*maxEdges = 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hostHdr := strings.TrimSpace(*hostOverride)
	if hostHdr == "" && *discoverURL != "" {
		if u, err := url.Parse(*discoverURL); err == nil {
			hostHdr = u.Hostname()
		}
	}

	resolveEdges := func(rctx context.Context) []string {
		var out []string
		seen := make(map[string]struct{})
		add := func(raw string) {
			u := normalizeEdgeURL(raw)
			if u == "" {
				return
			}
			if _, dup := seen[u]; dup {
				return
			}
			seen[u] = struct{}{}
			out = append(out, u)
		}
		for _, item := range strings.Split(*edgesCSV, ",") {
			add(item)
		}
		if *discoverURL != "" {
			discovered, err := fetchDiscoveredEdges(rctx, *discoverURL)
			if err != nil {
				logger.Warn("edge discovery failed", "url", *discoverURL, "err", err)
			} else {
				for _, ip := range discovered {
					add(ip)
				}
			}
		}
		if len(out) > *maxEdges {
			out = out[:*maxEdges]
		}
		return out
	}

	var mu sync.Mutex
	active := make(map[string]context.CancelFunc)
	var wg sync.WaitGroup

	reconcile := func() {
		targets := resolveEdges(ctx)
		if len(targets) == 0 {
			logger.Warn("no target edges resolved yet")
			return
		}
		want := make(map[string]struct{}, len(targets))
		for _, t := range targets {
			want[t] = struct{}{}
		}
		mu.Lock()
		for edgeURL, cancel := range active {
			if _, ok := want[edgeURL]; !ok {
				cancel()
				delete(active, edgeURL)
			}
		}
		for _, edgeURL := range targets {
			if _, ok := active[edgeURL]; ok {
				continue
			}
			ectx, ecancel := context.WithCancel(ctx)
			active[edgeURL] = ecancel
			wg.Add(1)
			go func(target string) {
				defer wg.Done()
				runEdgeLoop(ectx, logger, tunnel.ClientConfig{
					EdgeURL:          target,
					HostHeader:       hostHdr,
					Token:            *token,
					UpstreamURL:      *upstream,
					InsecureUpstream: *insecureUpstream,
					Logger:           logger.With("edge", target),
				})
			}(edgeURL)
		}
		mu.Unlock()
	}

	reconcile()

	if *discoverURL != "" {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				mu.Lock()
				for _, c := range active {
					c()
				}
				mu.Unlock()
				wg.Wait()
				return
			case <-ticker.C:
				reconcile()
			}
		}
	}

	<-ctx.Done()
	mu.Lock()
	for _, c := range active {
		c()
	}
	mu.Unlock()
	wg.Wait()
}

func runEdgeLoop(ctx context.Context, logger *slog.Logger, cfg tunnel.ClientConfig) {
	backoff := time.Second
	const maxBackoff = 30 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		logger.Info("connecting to edge", "edge", cfg.EdgeURL)
		err := tunnel.RunClientSession(ctx, cfg)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > 30*time.Second {
			backoff = time.Second
		}
		jitter := time.Duration(rand.Int64N(int64(backoff / 2)))
		wait := backoff + jitter
		logger.Warn("tunnel session ended, reconnecting", "edge", cfg.EdgeURL, "err", err, "retry_in", wait.Round(time.Millisecond))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func normalizeEdgeURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "wss://") || strings.HasPrefix(s, "ws://") {
		return s
	}
	if strings.HasPrefix(s, "https://") {
		return "wss://" + strings.TrimPrefix(s, "https://")
	}
	if strings.HasPrefix(s, "http://") {
		return "ws://" + strings.TrimPrefix(s, "http://")
	}
	if strings.Contains(s, ":") && !strings.HasPrefix(s, "[") {
		s = "[" + s + "]"
	}
	return "wss://" + s + tunnel.ConnectPath
}

func fetchDiscoveredEdges(ctx context.Context, discoverURL string) ([]string, error) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodGet, discoverURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery returned http %d", resp.StatusCode)
	}
	var feed struct {
		IPv4 []string `json:"ipv4"`
		IPv6 []string `json:"ipv6"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&feed); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(feed.IPv4)+len(feed.IPv6))
	out = append(out, feed.IPv4...)
	out = append(out, feed.IPv6...)
	return out, nil
}
