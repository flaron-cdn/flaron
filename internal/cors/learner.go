package cors

import (
	"fmt"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	maxLearnedDomains     = 256
	maxBucketsPerDomain   = 64
	maxValuesPerBucket    = 32
	maxSamplePathsPerBuck = 5
	maxLearnedPrefixLen   = 256
)

// LearnedObservation represents a grouped CORS preflight policy learned from
// successful origin OPTIONS responses.
type LearnedObservation struct {
	PathPrefix       string   `json:"path_prefix"`
	AllowOrigins     []string `json:"allow_origins"`
	AllowMethods     []string `json:"allow_methods"`
	AllowHeaders     []string `json:"allow_headers,omitempty"`
	ExposeHeaders    []string `json:"expose_headers,omitempty"`
	AllowCredentials bool     `json:"allow_credentials"`
	MaxAgeSeconds    int32    `json:"max_age_seconds"`
	Hits             uint64   `json:"hits"`
	SamplePaths      []string `json:"sample_paths,omitempty"`
	LastSeen         int64    `json:"last_seen"`
	NodeIDs          []string `json:"node_ids,omitempty"`
}

type learnedBucket struct {
	obs        LearnedObservation
	originSet  map[string]struct{}
	methodSet  map[string]struct{}
	headerSet  map[string]struct{}
	exposeSet  map[string]struct{}
	sampleSet  map[string]struct{}
	hasOrigins bool
}

// Learner records bounded in-memory CORS preflight observations per domain.
type Learner struct {
	nodeID  string
	nowFunc func() time.Time

	mu      sync.RWMutex
	domains map[string]map[string]*learnedBucket
}

// NewLearner constructs a bounded on-edge CORS Learner.
func NewLearner(nodeID string) *Learner {
	return &Learner{
		nodeID:  strings.TrimSpace(nodeID),
		nowFunc: time.Now,
		domains: make(map[string]map[string]*learnedBucket),
	}
}

func (l *Learner) nowUnix() int64 {
	if l.nowFunc != nil {
		return l.nowFunc().Unix()
	}
	return time.Now().Unix()
}

// NormalizeLearnedPrefix groups observed request paths into stable API prefixes.
//   - >= 3 segments (e.g. /api/v3/post, /api/v3/comment/list) -> /api/v3/
//   - 2 segments (e.g. /api/users) -> /api/
//   - <= 1 segment (e.g. /graphql, /) -> /
func NormalizeLearnedPrefix(rawPath string) string {
	p := rawPath
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		return "/"
	}
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return "/"
	}
	segs := strings.Split(trimmed, "/")
	switch {
	case len(segs) >= 3:
		return "/" + segs[0] + "/" + segs[1] + "/"
	case len(segs) == 2:
		return "/" + segs[0] + "/"
	default:
		return "/"
	}
}

func bucketKey(prefix string, allowCreds, wildcard bool) string {
	cred := "0"
	if allowCreds {
		cred = "1"
	}
	wc := "0"
	if wildcard {
		wc = "1"
	}
	return prefix + "|" + cred + "|" + wc
}

// Observe inspects a completed origin OPTIONS response and records its CORS
// policy if valid and consistent with reqOrigin.
func (l *Learner) Observe(domain, reqPath, reqOrigin string, statusCode int, respHeader http.Header) {
	if l == nil || statusCode < 200 || statusCode >= 300 || respHeader == nil {
		return
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if dom == "" {
		return
	}
	reqScheme, reqHost, reqPort, ok := parseConcreteOrigin(reqOrigin)
	if !ok {
		return
	}
	normReqOrigin := reqScheme + "://" + formatOriginHost(reqHost, reqPort)

	acao := strings.TrimSpace(respHeader.Get("Access-Control-Allow-Origin"))
	if acao == "" || strings.EqualFold(acao, "null") {
		return
	}
	allowCreds := strings.EqualFold(strings.TrimSpace(respHeader.Get("Access-Control-Allow-Credentials")), "true")
	wildcard := acao == "*"
	if wildcard && allowCreds {
		return
	}
	if !wildcard {
		acaoScheme, acaoHost, acaoPort, acaoOK := parseConcreteOrigin(acao)
		if !acaoOK {
			return
		}
		normACAO := acaoScheme + "://" + formatOriginHost(acaoHost, acaoPort)
		if normACAO != normReqOrigin {
			// Never learn mismatched origins.
			return
		}
		acao = normACAO
	}

	prefix := NormalizeLearnedPrefix(reqPath)
	if !isValidPathPrefix(prefix) || len(prefix) > maxLearnedPrefixLen {
		return
	}
	methods := parseHeaderCSVUpper(respHeader.Get("Access-Control-Allow-Methods"))
	allowHeaders := parseHeaderCSV(respHeader.Get("Access-Control-Allow-Headers"), !allowCreds)
	exposeHeaders := parseHeaderCSV(respHeader.Get("Access-Control-Expose-Headers"), false)
	var maxAge int32
	if rawMA := strings.TrimSpace(respHeader.Get("Access-Control-Max-Age")); rawMA != "" {
		if n, err := strconv.Atoi(rawMA); err == nil && n > 0 {
			if n > MaxAgeSecondsLimit {
				n = MaxAgeSecondsLimit
			}
			maxAge = int32(n)
		}
	}

	now := l.nowUnix()
	key := bucketKey(prefix, allowCreds, wildcard)

	l.mu.Lock()
	defer l.mu.Unlock()

	buckets, exists := l.domains[dom]
	if !exists {
		if len(l.domains) >= maxLearnedDomains {
			l.evictOldestDomainLocked()
		}
		buckets = make(map[string]*learnedBucket)
		l.domains[dom] = buckets
	}
	b, ok := buckets[key]
	if !ok {
		if len(buckets) >= maxBucketsPerDomain {
			evictOldestBucket(buckets)
		}
		b = &learnedBucket{
			obs: LearnedObservation{
				PathPrefix:       prefix,
				AllowCredentials: allowCreds,
			},
			originSet: make(map[string]struct{}),
			methodSet: make(map[string]struct{}),
			headerSet: make(map[string]struct{}),
			exposeSet: make(map[string]struct{}),
			sampleSet: make(map[string]struct{}),
		}
		buckets[key] = b
	}

	if wildcard {
		addBounded(&b.obs.AllowOrigins, b.originSet, "*", "*", maxValuesPerBucket)
	} else {
		addBounded(&b.obs.AllowOrigins, b.originSet, acao, acao, maxValuesPerBucket)
	}
	b.hasOrigins = true
	for _, m := range methods {
		addBounded(&b.obs.AllowMethods, b.methodSet, m, m, maxValuesPerBucket)
	}
	for _, h := range allowHeaders {
		addBounded(&b.obs.AllowHeaders, b.headerSet, strings.ToLower(h), h, maxValuesPerBucket)
	}
	for _, h := range exposeHeaders {
		addBounded(&b.obs.ExposeHeaders, b.exposeSet, strings.ToLower(h), h, maxValuesPerBucket)
	}
	if maxAge > b.obs.MaxAgeSeconds {
		b.obs.MaxAgeSeconds = maxAge
	}
	sample := reqPath
	if idx := strings.IndexByte(sample, '?'); idx >= 0 {
		sample = sample[:idx]
	}
	if sample != "" && len(sample) <= 128 && isValidControlFree(sample) {
		addBounded(&b.obs.SamplePaths, b.sampleSet, sample, sample, maxSamplePathsPerBuck)
	}
	b.obs.Hits++
	b.obs.LastSeen = now
}

func (l *Learner) evictOldestDomainLocked() {
	var oldestDomain string
	var oldestSeen int64
	for dom, buckets := range l.domains {
		var domMax int64
		for _, b := range buckets {
			if b.obs.LastSeen > domMax {
				domMax = b.obs.LastSeen
			}
		}
		if oldestDomain == "" || domMax < oldestSeen || (domMax == oldestSeen && dom < oldestDomain) {
			oldestDomain = dom
			oldestSeen = domMax
		}
	}
	if oldestDomain != "" {
		delete(l.domains, oldestDomain)
	}
}

func evictOldestBucket(buckets map[string]*learnedBucket) {
	var oldestKey string
	var oldestSeen int64
	for k, b := range buckets {
		if oldestKey == "" || b.obs.LastSeen < oldestSeen || (b.obs.LastSeen == oldestSeen && k < oldestKey) {
			oldestKey = k
			oldestSeen = b.obs.LastSeen
		}
	}
	if oldestKey != "" {
		delete(buckets, oldestKey)
	}
}

func addBounded(dst *[]string, seen map[string]struct{}, key, val string, maxLen int) {
	if _, ok := seen[key]; ok {
		return
	}
	if len(*dst) >= maxLen {
		return
	}
	seen[key] = struct{}{}
	*dst = append(*dst, val)
}

func parseHeaderCSVUpper(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		t := strings.ToUpper(strings.TrimSpace(p))
		if t != "*" && isHTTPToken(t) {
			out = append(out, t)
		}
	}
	return out
}

func parseHeaderCSV(raw string, allowWildcard bool) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		t := strings.TrimSpace(p)
		if t == "*" {
			if allowWildcard {
				out = append(out, "*")
			}
			continue
		}
		if isHTTPToken(t) {
			out = append(out, t)
		}
	}
	return out
}

// List returns cloned observations for domain sorted by prefix, credentials, and hits.
func (l *Learner) List(domain string) []LearnedObservation {
	if l == nil {
		return nil
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	l.mu.RLock()
	defer l.mu.RUnlock()

	buckets := l.domains[dom]
	if len(buckets) == 0 {
		return nil
	}
	out := make([]LearnedObservation, 0, len(buckets))
	for _, b := range buckets {
		cp := cloneObservation(b.obs)
		if l.nodeID != "" {
			cp.NodeIDs = []string{l.nodeID}
		}
		out = append(out, cp)
	}
	sortObservations(out)
	return out
}

// Clear removes all learned observations for domain.
func (l *Learner) Clear(domain string) {
	if l == nil {
		return
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.domains, dom)
}

func cloneObservation(o LearnedObservation) LearnedObservation {
	return LearnedObservation{
		PathPrefix:       o.PathPrefix,
		AllowOrigins:     append([]string(nil), o.AllowOrigins...),
		AllowMethods:     append([]string(nil), o.AllowMethods...),
		AllowHeaders:     append([]string(nil), o.AllowHeaders...),
		ExposeHeaders:    append([]string(nil), o.ExposeHeaders...),
		AllowCredentials: o.AllowCredentials,
		MaxAgeSeconds:    o.MaxAgeSeconds,
		Hits:             o.Hits,
		SamplePaths:      append([]string(nil), o.SamplePaths...),
		LastSeen:         o.LastSeen,
		NodeIDs:          append([]string(nil), o.NodeIDs...),
	}
}

func sortObservations(obs []LearnedObservation) {
	sort.Slice(obs, func(i, j int) bool {
		if obs[i].PathPrefix != obs[j].PathPrefix {
			return obs[i].PathPrefix < obs[j].PathPrefix
		}
		if obs[i].AllowCredentials != obs[j].AllowCredentials {
			return !obs[i].AllowCredentials
		}
		return obs[i].Hits > obs[j].Hits
	})
}

func containsWildcardOrigin(origins []string) bool {
	for _, o := range origins {
		if strings.TrimSpace(o) == "*" {
			return true
		}
	}
	return false
}

// MergeObservations merges learned observation lists from multiple edge nodes.
func MergeObservations(lists ...[]LearnedObservation) []LearnedObservation {
	merged := make(map[string]*learnedBucket)
	for _, list := range lists {
		for _, o := range list {
			if !isValidPathPrefix(o.PathPrefix) || len(o.PathPrefix) > maxLearnedPrefixLen {
				continue
			}
			wc := containsWildcardOrigin(o.AllowOrigins)
			if wc && o.AllowCredentials {
				continue
			}
			key := bucketKey(o.PathPrefix, o.AllowCredentials, wc)
			b, ok := merged[key]
			if !ok {
				b = &learnedBucket{
					obs: LearnedObservation{
						PathPrefix:       o.PathPrefix,
						AllowCredentials: o.AllowCredentials,
					},
					originSet: make(map[string]struct{}),
					methodSet: make(map[string]struct{}),
					headerSet: make(map[string]struct{}),
					exposeSet: make(map[string]struct{}),
					sampleSet: make(map[string]struct{}),
				}
				merged[key] = b
			}
			for _, v := range o.AllowOrigins {
				addBounded(&b.obs.AllowOrigins, b.originSet, v, v, maxValuesPerBucket)
			}
			for _, v := range o.AllowMethods {
				u := strings.ToUpper(strings.TrimSpace(v))
				addBounded(&b.obs.AllowMethods, b.methodSet, u, u, maxValuesPerBucket)
			}
			for _, v := range o.AllowHeaders {
				addBounded(&b.obs.AllowHeaders, b.headerSet, strings.ToLower(v), v, maxValuesPerBucket)
			}
			for _, v := range o.ExposeHeaders {
				addBounded(&b.obs.ExposeHeaders, b.exposeSet, strings.ToLower(v), v, maxValuesPerBucket)
			}
			for _, v := range o.SamplePaths {
				addBounded(&b.obs.SamplePaths, b.sampleSet, v, v, maxSamplePathsPerBuck)
			}
			for _, nid := range o.NodeIDs {
				nid = strings.TrimSpace(nid)
				if nid == "" {
					continue
				}
				found := false
				for _, cur := range b.obs.NodeIDs {
					if cur == nid {
						found = true
						break
					}
				}
				if !found {
					b.obs.NodeIDs = append(b.obs.NodeIDs, nid)
				}
			}
			b.obs.Hits += o.Hits
			if o.MaxAgeSeconds > b.obs.MaxAgeSeconds {
				b.obs.MaxAgeSeconds = o.MaxAgeSeconds
			}
			if o.LastSeen > b.obs.LastSeen {
				b.obs.LastSeen = o.LastSeen
			}
		}
	}
	if len(merged) == 0 {
		return nil
	}
	out := make([]LearnedObservation, 0, len(merged))
	for _, b := range merged {
		sort.Strings(b.obs.AllowOrigins)
		sort.Strings(b.obs.AllowMethods)
		sort.Strings(b.obs.AllowHeaders)
		sort.Strings(b.obs.ExposeHeaders)
		sort.Strings(b.obs.NodeIDs)
		out = append(out, b.obs)
	}
	sortObservations(out)
	return out
}

// BakeObservationsIntoPolicy merges selected learned observations into existing
// (creating or updating rules keyed by path_prefix, allow_credentials, and wildcard
// origin mode) and returns the validated, normalized policy plus the count of
// baked observations.
func BakeObservationsIntoPolicy(existing *pb.DomainCORSPolicy, obs []LearnedObservation, selectedPrefixes []string, disableLearning bool) (*pb.DomainCORSPolicy, int, error) {
	var filter map[string]struct{}
	if len(selectedPrefixes) > 0 {
		filter = make(map[string]struct{}, len(selectedPrefixes))
		for _, p := range selectedPrefixes {
			p = strings.TrimSpace(p)
			if p != "" {
				filter[p] = struct{}{}
			}
		}
	}

	var base *pb.DomainCORSPolicy
	if existing != nil {
		base = NormalizePolicy(existing)
	} else {
		base = &pb.DomainCORSPolicy{}
	}
	base.Enabled = true
	if disableLearning {
		base.LearningMode = false
	}

	ruleIndex := make(map[string]int, len(base.Rules))
	for i, r := range base.Rules {
		wc := containsWildcardOrigin(r.AllowOrigins)
		ruleIndex[bucketKey(r.PathPrefix, r.AllowCredentials, wc)] = i
	}

	baked := 0
	for _, o := range obs {
		if len(filter) > 0 {
			if _, ok := filter[o.PathPrefix]; !ok {
				continue
			}
		}
		if len(o.AllowOrigins) == 0 || len(o.AllowMethods) == 0 {
			continue
		}
		if !isValidPathPrefix(o.PathPrefix) || len(o.PathPrefix) > maxLearnedPrefixLen {
			continue
		}
		wc := containsWildcardOrigin(o.AllowOrigins)
		if wc && o.AllowCredentials {
			continue
		}
		key := bucketKey(o.PathPrefix, o.AllowCredentials, wc)
		maxAge := o.MaxAgeSeconds
		if maxAge <= 0 {
			maxAge = DefaultMaxAgeSeconds
		}
		if maxAge > MaxAgeSecondsLimit {
			maxAge = MaxAgeSecondsLimit
		}

		if idx, exists := ruleIndex[key]; exists {
			r := base.Rules[idx]
			r.AllowOrigins = append(r.AllowOrigins, o.AllowOrigins...)
			r.AllowMethods = append(r.AllowMethods, o.AllowMethods...)
			r.AllowHeaders = append(r.AllowHeaders, o.AllowHeaders...)
			r.ExposeHeaders = append(r.ExposeHeaders, o.ExposeHeaders...)
			if o.MaxAgeSeconds > r.MaxAgeSeconds {
				r.MaxAgeSeconds = o.MaxAgeSeconds
			}
			r.HandlePreflight = true
			r.InjectOnEdgeErrors = true
		} else {
			ruleIndex[key] = len(base.Rules)
			base.Rules = append(base.Rules, &pb.CORSRule{
				Id:                 fmt.Sprintf("learned-%d", len(base.Rules)+1),
				PathPrefix:         o.PathPrefix,
				AllowOrigins:       append([]string(nil), o.AllowOrigins...),
				AllowMethods:       append([]string(nil), o.AllowMethods...),
				AllowHeaders:       append([]string(nil), o.AllowHeaders...),
				ExposeHeaders:      append([]string(nil), o.ExposeHeaders...),
				AllowCredentials:   o.AllowCredentials,
				MaxAgeSeconds:      maxAge,
				HandlePreflight:    true,
				InjectOnEdgeErrors: true,
			})
		}
		baked++
	}

	normalized := NormalizePolicy(base)
	if err := ValidatePolicy(normalized); err != nil {
		return nil, 0, err
	}
	return normalized, baked, nil
}
