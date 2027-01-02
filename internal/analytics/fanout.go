package analytics

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// InternalAnalyticsPath serves per-node analytics buckets over mTLS :4648.
	InternalAnalyticsPath = "/internal/analytics"
	// InternalSecurityEventsPath serves recent SecurityEvents over mTLS :4648.
	InternalSecurityEventsPath = "/internal/security/events"
	// InternalSecuritySummaryPath serves aggregated SecuritySummary over mTLS :4648.
	InternalSecuritySummaryPath = "/internal/security/summary"

	defaultAnalyticsFanoutTimeout = 5 * time.Second
	maxInternalAnalyticsRespBytes = 16 << 20
)

// AnalyticsPeer identifies a cluster peer reachable over internal mTLS :4648.
type AnalyticsPeer struct {
	NodeID       string
	InternalAddr string
	Location     string
	Country      string
	Continent    string
}

// AnalyticsPeerLister returns all known cluster peers.
type AnalyticsPeerLister func() []AnalyticsPeer

// PeerError captures a non-fatal per-peer fan-out failure.
type PeerError struct {
	NodeID string `json:"node_id"`
	Error  string `json:"error"`
}

// FanoutConfig configures ClusterAnalyticsFanout.
type FanoutConfig struct {
	LocalNodeID string
	LocalMeta   NodeMeta
	Engine      *Engine
	Peers       AnalyticsPeerLister
	HTTPClient  *http.Client
	Scheme      string        // default "https"
	Timeout     time.Duration // default 5s
	Concurrency int           // default 16
}

// ClusterAnalyticsFanout merges analytics buckets, security summaries, and
// recent security events across all cluster nodes (or a single targeted node).
type ClusterAnalyticsFanout struct {
	localNodeID string
	localMeta   NodeMeta
	engine      *Engine
	peers       AnalyticsPeerLister
	client      *http.Client
	scheme      string
	timeout     time.Duration
	concurrency int
}

// NewClusterAnalyticsFanout constructs a ClusterAnalyticsFanout.
func NewClusterAnalyticsFanout(cfg FanoutConfig) *ClusterAnalyticsFanout {
	scheme := strings.TrimSpace(cfg.Scheme)
	if scheme == "" {
		scheme = "https"
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultAnalyticsFanoutTimeout
	}
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 16
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	return &ClusterAnalyticsFanout{
		localNodeID: cfg.LocalNodeID,
		localMeta:   cfg.LocalMeta,
		engine:      cfg.Engine,
		peers:       cfg.Peers,
		client:      client,
		scheme:      scheme,
		timeout:     timeout,
		concurrency: concurrency,
	}
}

// QueryAnalytics queries buckets for node ("all"/"" = cluster-wide merged, or
// specific node ID) and optional domain filter.
func (f *ClusterAnalyticsFanout) QueryAnalytics(
	ctx context.Context,
	node, domain string,
	from, to time.Time,
	tier Tier,
) ([]Bucket, []PeerError) {
	node = strings.TrimSpace(node)
	domain = strings.TrimSpace(domain)

	var (
		mu      sync.Mutex
		merged  []Bucket
		peerErr []PeerError
	)

	includeLocal := node == "" || node == "all" || node == f.localNodeID
	if includeLocal && f.engine != nil {
		local := f.engine.QueryFiltered(from, to, tier, domain)
		tagBucketsErrorSourceNode(local, f.localNodeID)
		merged = MergeBuckets(merged, local)
	}
	if node != "" && node != "all" && node == f.localNodeID {
		sortBucketsByTime(merged)
		return merged, nil
	}

	targets := f.selectPeers(node)
	if node != "" && node != "all" && len(targets) == 0 && !includeLocal {
		return []Bucket{}, []PeerError{{NodeID: node, Error: "peer not found"}}
	}

	q := url.Values{}
	q.Set("from", from.UTC().Format(time.RFC3339))
	q.Set("to", to.UTC().Format(time.RFC3339))
	q.Set("tier", strconv.Itoa(int(tier)))
	if domain != "" {
		q.Set("domain", domain)
	}

	sem := make(chan struct{}, f.concurrency)
	var wg sync.WaitGroup
	for _, peer := range targets {
		p := peer
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var buckets []Bucket
			if err := f.getJSON(ctx, p, InternalAnalyticsPath+"?"+q.Encode(), &buckets); err != nil {
				mu.Lock()
				peerErr = append(peerErr, PeerError{NodeID: p.NodeID, Error: err.Error()})
				mu.Unlock()
				return
			}
			tagBucketsErrorSourceNode(buckets, p.NodeID)
			mu.Lock()
			merged = MergeBuckets(merged, buckets)
			mu.Unlock()
		}()
	}
	wg.Wait()

	if merged == nil {
		merged = []Bucket{}
	}
	sortBucketsByTime(merged)
	sortPeerErrors(peerErr)
	return merged, peerErr
}

// QueryReport executes the same single-pass :4648 fan-out as QueryAnalytics (zero
// extra RPCs), capturing per-node NodeSummary utilisation before merging buckets
// into a complete structured Report.
func (f *ClusterAnalyticsFanout) QueryReport(
	ctx context.Context,
	node, domain string,
	from, to time.Time,
	tier Tier,
) (Report, []PeerError) {
	node = strings.TrimSpace(node)
	domain = strings.TrimSpace(domain)
	nodeLabel := node
	if nodeLabel == "" {
		nodeLabel = "all"
	}

	var (
		mu              sync.Mutex
		merged          []Bucket
		nodeSums        []NodeSummary
		countryNodeReqs = make(map[string]map[string]int64)
		peerErr         []PeerError
		localMeta       = f.resolveLocalMeta()
	)

	recordNodeCountries := func(nodeID string, buckets []Bucket) {
		if nodeID == "" {
			return
		}
		for i := range buckets {
			for cc, cnt := range buckets[i].Countries {
				if cnt <= 0 {
					continue
				}
				norm := normalizeCountryKey(cc)
				if norm == "" {
					continue
				}
				byNode := countryNodeReqs[norm]
				if byNode == nil {
					byNode = make(map[string]int64)
					countryNodeReqs[norm] = byNode
				}
				byNode[nodeID] += cnt
			}
		}
	}

	includeLocal := node == "" || node == "all" || node == f.localNodeID
	targets := f.selectPeers(node)
	totalExpected := len(targets)
	if includeLocal && f.engine != nil {
		totalExpected++
		local := f.engine.QueryFiltered(from, to, tier, domain)
		tagBucketsErrorSourceNode(local, f.localNodeID)
		nodeSums = append(nodeSums, BuildNodeSummary(f.localNodeID, localMeta, local, domain))
		recordNodeCountries(f.localNodeID, local)
		merged = MergeBuckets(merged, local)
	}
	if node != "" && node != "all" && node == f.localNodeID {
		return BuildReportWithNodes(merged, nodeSums, countryNodeReqs, from, to, tier, nodeLabel, domain, totalExpected, nil), nil
	}
	if node != "" && node != "all" && len(targets) == 0 && !includeLocal {
		errs := []PeerError{{NodeID: node, Error: "peer not found"}}
		return BuildReportWithNodes(nil, nil, nil, from, to, tier, nodeLabel, domain, 0, errs), errs
	}

	q := url.Values{}
	q.Set("from", from.UTC().Format(time.RFC3339))
	q.Set("to", to.UTC().Format(time.RFC3339))
	q.Set("tier", strconv.Itoa(int(tier)))
	if domain != "" {
		q.Set("domain", domain)
	}

	sem := make(chan struct{}, f.concurrency)
	var wg sync.WaitGroup
	for _, peer := range targets {
		p := peer
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var buckets []Bucket
			if err := f.getJSON(ctx, p, InternalAnalyticsPath+"?"+q.Encode(), &buckets); err != nil {
				mu.Lock()
				peerErr = append(peerErr, PeerError{NodeID: p.NodeID, Error: err.Error()})
				mu.Unlock()
				return
			}
			tagBucketsErrorSourceNode(buckets, p.NodeID)
			meta := NodeMeta{
				Location:  p.Location,
				Country:   p.Country,
				Continent: p.Continent,
			}
			ns := BuildNodeSummary(p.NodeID, meta, buckets, domain)
			mu.Lock()
			nodeSums = append(nodeSums, ns)
			recordNodeCountries(p.NodeID, buckets)
			merged = MergeBuckets(merged, buckets)
			mu.Unlock()
		}()
	}
	wg.Wait()

	sortPeerErrors(peerErr)
	rep := BuildReportWithNodes(merged, nodeSums, countryNodeReqs, from, to, tier, nodeLabel, domain, totalExpected, peerErr)
	return rep, peerErr
}

func (f *ClusterAnalyticsFanout) resolveLocalMeta() NodeMeta {
	if f.localMeta.Location != "" || f.localMeta.Country != "" || f.localMeta.Continent != "" {
		return f.localMeta
	}
	if f.peers != nil {
		for _, p := range f.peers() {
			if p.NodeID == f.localNodeID {
				return NodeMeta{
					Location:  p.Location,
					Country:   p.Country,
					Continent: p.Continent,
				}
			}
		}
	}
	return NodeMeta{}
}

// QuerySecurityEvents queries recent SecurityEvents across the cluster (or one
// specific node), merging and sorting newest-first.
func (f *ClusterAnalyticsFanout) QuerySecurityEvents(
	ctx context.Context,
	node string,
	filter SecurityEventFilter,
) ([]SecurityEvent, []PeerError) {
	node = strings.TrimSpace(node)
	if node == "" && filter.NodeID != "" {
		node = strings.TrimSpace(filter.NodeID)
	}
	limit := filter.Limit
	if limit <= 0 || limit > DefaultMaxSecurityEvents {
		limit = 200
	}

	var (
		mu      sync.Mutex
		all     []SecurityEvent
		peerErr []PeerError
	)

	includeLocal := node == "" || node == "all" || node == f.localNodeID
	if includeLocal && f.engine != nil {
		localFilter := filter
		localFilter.NodeID = ""
		localFilter.Limit = limit
		localEvs := f.engine.QuerySecurityEvents(localFilter)
		for i := range localEvs {
			if localEvs[i].NodeID == "" {
				localEvs[i].NodeID = f.localNodeID
			}
		}
		all = append(all, localEvs...)
	}
	if node != "" && node != "all" && node == f.localNodeID {
		sortSecurityEventsDesc(all)
		if len(all) > limit {
			all = all[:limit]
		}
		return all, nil
	}

	targets := f.selectPeers(node)
	if node != "" && node != "all" && len(targets) == 0 && !includeLocal {
		return []SecurityEvent{}, []PeerError{{NodeID: node, Error: "peer not found"}}
	}

	q := encodeSecurityEventFilterQuery(filter, limit)
	sem := make(chan struct{}, f.concurrency)
	var wg sync.WaitGroup
	for _, peer := range targets {
		p := peer
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var evs []SecurityEvent
			if err := f.getJSON(ctx, p, InternalSecurityEventsPath+"?"+q, &evs); err != nil {
				mu.Lock()
				peerErr = append(peerErr, PeerError{NodeID: p.NodeID, Error: err.Error()})
				mu.Unlock()
				return
			}
			for i := range evs {
				if evs[i].NodeID == "" {
					evs[i].NodeID = p.NodeID
				}
			}
			mu.Lock()
			all = append(all, evs...)
			mu.Unlock()
		}()
	}
	wg.Wait()

	if all == nil {
		all = []SecurityEvent{}
	}
	sortSecurityEventsDesc(all)
	if len(all) > limit {
		all = all[:limit]
	}
	sortPeerErrors(peerErr)
	return all, peerErr
}

// QuerySecuritySummary merges buckets across the cluster (or single node) and
// computes a unified SecuritySummary.
func (f *ClusterAnalyticsFanout) QuerySecuritySummary(
	ctx context.Context,
	node, domain string,
	from, to time.Time,
	tier Tier,
) (SecuritySummary, []PeerError) {
	buckets, errs := f.QueryAnalytics(ctx, node, domain, from, to, tier)
	nodeLabel := node
	if nodeLabel == "" {
		nodeLabel = "all"
	}
	return SummarizeBuckets(buckets, from, to, nodeLabel, domain), errs
}

func (f *ClusterAnalyticsFanout) selectPeers(node string) []AnalyticsPeer {
	if f.peers == nil {
		return nil
	}
	var out []AnalyticsPeer
	for _, p := range f.peers() {
		if p.NodeID == "" || p.NodeID == f.localNodeID || p.InternalAddr == "" {
			continue
		}
		if node != "" && node != "all" && p.NodeID != node {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (f *ClusterAnalyticsFanout) getJSON(ctx context.Context, peer AnalyticsPeer, pathAndQuery string, dst any) error {
	reqCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()

	fullURL := fmt.Sprintf("%s://%s%s", f.scheme, peer.InternalAddr, pathAndQuery)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("peer %s returned HTTP %d", peer.NodeID, resp.StatusCode)
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, maxInternalAnalyticsRespBytes))
	return dec.Decode(dst)
}

func encodeSecurityEventFilterQuery(filter SecurityEventFilter, limit int) string {
	q := url.Values{}
	if filter.Domain != "" {
		q.Set("domain", filter.Domain)
	}
	if filter.Action != "" {
		q.Set("action", filter.Action)
	}
	if filter.ASN != "" {
		q.Set("asn", filter.ASN)
	}
	if filter.Country != "" {
		q.Set("country", filter.Country)
	}
	if filter.JA4 != "" {
		q.Set("ja4", filter.JA4)
	}
	if filter.UAClass != "" {
		q.Set("ua_class", filter.UAClass)
	}
	if filter.MinHeadlessScore > 0 {
		q.Set("min_headless_score", strconv.Itoa(filter.MinHeadlessScore))
	}
	if filter.Search != "" {
		q.Set("search", filter.Search)
	}
	if !filter.From.IsZero() {
		q.Set("from", filter.From.UTC().Format(time.RFC3339))
	}
	if !filter.To.IsZero() {
		q.Set("to", filter.To.UTC().Format(time.RFC3339))
	}
	q.Set("limit", strconv.Itoa(limit))
	return q.Encode()
}

func sortBucketsByTime(buckets []Bucket) {
	sort.Slice(buckets, func(i, j int) bool {
		return buckets[i].Timestamp.Before(buckets[j].Timestamp)
	})
}

func sortSecurityEventsDesc(evs []SecurityEvent) {
	sort.SliceStable(evs, func(i, j int) bool {
		return evs[i].Timestamp.After(evs[j].Timestamp)
	})
}

func sortPeerErrors(errs []PeerError) {
	sort.Slice(errs, func(i, j int) bool {
		return errs[i].NodeID < errs[j].NodeID
	})
}

// NewInternalAnalyticsHandler serves GET /internal/analytics on mTLS :4648.
func NewInternalAnalyticsHandler(engine *Engine) http.Handler {
	return NewQueryHandler(engine)
}

// NewInternalSecurityEventsHandler serves GET /internal/security/events on mTLS :4648.
func NewInternalSecurityEventsHandler(engine *Engine) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		filter := SecurityEventFilter{
			NodeID:  q.Get("node"),
			Domain:  q.Get("domain"),
			Action:  q.Get("action"),
			ASN:     q.Get("asn"),
			Country: q.Get("country"),
			JA4:     q.Get("ja4"),
			UAClass: q.Get("ua_class"),
			Search:  q.Get("search"),
		}
		if v := q.Get("min_headless_score"); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				filter.MinHeadlessScore = n
			}
		}
		if v := q.Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				filter.Limit = n
			}
		}
		if v := q.Get("from"); v != "" {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				filter.From = t
			}
		}
		if v := q.Get("to"); v != "" {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				filter.To = t
			}
		}

		evs := engine.QuerySecurityEvents(filter)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(evs)
	})
}

// NewInternalSecuritySummaryHandler serves GET /internal/security/summary on mTLS :4648.
func NewInternalSecuritySummaryHandler(engine *Engine) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		from, to, tier, domain, err := parseAnalyticsQueryParams(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sum := engine.SecuritySummary(from, to, tier, domain)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sum)
	})
}

func parseAnalyticsQueryParams(r *http.Request) (from, to time.Time, tier Tier, domain string, err error) {
	q := r.URL.Query()
	fromStr := q.Get("from")
	toStr := q.Get("to")
	tierStr := q.Get("tier")
	domain = strings.TrimSpace(q.Get("domain"))

	if fromStr == "" || toStr == "" {
		return time.Time{}, time.Time{}, 0, "", fmt.Errorf("from and to are required")
	}
	from, err = time.Parse(time.RFC3339, fromStr)
	if err != nil {
		return time.Time{}, time.Time{}, 0, "", fmt.Errorf("invalid from: %w", err)
	}
	to, err = time.Parse(time.RFC3339, toStr)
	if err != nil {
		return time.Time{}, time.Time{}, 0, "", fmt.Errorf("invalid to: %w", err)
	}
	tier = Tier1Min
	if tierStr != "" {
		v, convErr := strconv.Atoi(tierStr)
		if convErr != nil || v < 0 || Tier(v) > Tier4Day {
			return time.Time{}, time.Time{}, 0, "", fmt.Errorf("invalid tier (0-3)")
		}
		tier = Tier(v)
	}
	return from, to, tier, domain, nil
}
