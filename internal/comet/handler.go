package comet

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/proxy"
)

// Manager is the core pull-through disk-backed media cache controller for an edge node.
type Manager struct {
	store            *diskStore
	nodeID           string
	logger           *slog.Logger
	originResolver   proxy.OriginResolver
	originCATrust    *proxy.OriginCATrustStore
	quasarResolver   QuasarResolver
	peerResolver     PeerResolver
	peerClient       *http.Client
	sovereignty      SovereigntyChecker
	disableSSRFCheck bool

	enabled  atomic.Bool
	maxBytes atomic.Int64
	maxFiles atomic.Int64

	profiles atomic.Pointer[map[string]*pb.CometProfile]
	bindings atomic.Pointer[map[string]DomainBinding]
	clockFn  atomic.Pointer[func() time.Time]

	sf singleflight.Group

	negMu    sync.RWMutex
	negCache map[string]negEntry

	hits        atomic.Int64
	peerHits    atomic.Int64
	misses      atomic.Int64
	negHits     atomic.Int64
	errors      atomic.Int64
	bytesServed atomic.Int64
	bytesSaved  atomic.Int64
	evictions   atomic.Int64

	evictMu      sync.Mutex
	evictTrigger chan struct{}
	bgCtx        context.Context
	bgCancel     context.CancelFunc
	bgWG         sync.WaitGroup
	closeOnce    sync.Once
}

type sfOutcome struct {
	committed *CacheEntry
	negStatus int
}

// NewManager opens Comet's disk store under cfg.DataDir and starts the
// background weighted evictor. Call Close() on shutdown.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MaxBytes < 0 {
		cfg.MaxBytes = DefaultMaxCacheBytes
	}
	if cfg.MaxFiles < 0 {
		cfg.MaxFiles = 0
	}
	if cfg.EvictInterval <= 0 {
		cfg.EvictInterval = DefaultEvictInterval
	}

	store, err := openDiskStore(cfg.DataDir, cfg.Logger)
	if err != nil {
		return nil, err
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	m := &Manager{
		store:            store,
		nodeID:           cfg.NodeID,
		logger:           cfg.Logger,
		originResolver:   cfg.OriginResolver,
		originCATrust:    cfg.OriginCATrust,
		quasarResolver:   cfg.QuasarResolver,
		peerResolver:     cfg.PeerResolver,
		peerClient:       cfg.PeerHTTPClient,
		sovereignty:      cfg.Sovereignty,
		disableSSRFCheck: cfg.DisableSSRFCheck,
		negCache:         make(map[string]negEntry),
		evictTrigger:     make(chan struct{}, 1),
		bgCtx:            bgCtx,
		bgCancel:         bgCancel,
	}
	m.enabled.Store(!cfg.Disabled)
	m.maxBytes.Store(cfg.MaxBytes)
	m.maxFiles.Store(cfg.MaxFiles)

	emptyProfiles := make(map[string]*pb.CometProfile)
	m.profiles.Store(&emptyProfiles)
	emptyBindings := make(map[string]DomainBinding)
	m.bindings.Store(&emptyBindings)

	if cfg.Clock != nil {
		fn := cfg.Clock
		m.clockFn.Store(&fn)
	}

	m.bgWG.Add(1)
	go m.evictLoop(cfg.EvictInterval)

	return m, nil
}

// Close stops background workers and closes the underlying bbolt database.
func (m *Manager) Close() error {
	var err error
	m.closeOnce.Do(func() {
		m.bgCancel()
		m.bgWG.Wait()
		err = m.store.Close()
	})
	return err
}

func (m *Manager) now() time.Time {
	if fn := m.clockFn.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	return time.Now()
}

// SetEnabled hot-toggles Comet request handling on this edge node.
func (m *Manager) SetEnabled(enabled bool) {
	m.enabled.Store(enabled)
}

// Enabled reports whether Comet is currently enabled on this edge node.
func (m *Manager) Enabled() bool {
	return m.enabled.Load()
}

// SetLimits hot-reloads this node's disk byte cap and file count cap.
// Values < 0 are clamped to 0. Triggers an async eviction pass if current
// usage exceeds the new limits.
func (m *Manager) SetLimits(maxBytes, maxFiles int64) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	if maxFiles < 0 {
		maxFiles = 0
	}
	m.maxBytes.Store(maxBytes)
	m.maxFiles.Store(maxFiles)

	files, bytes := m.store.Stats()
	if bytes > maxBytes || (maxFiles > 0 && files > maxFiles) {
		m.TriggerEvict()
	}
}

// Limits returns this node's current (maxBytes, maxFiles) quotas.
func (m *Manager) Limits() (maxBytes, maxFiles int64) {
	return m.maxBytes.Load(), m.maxFiles.Load()
}

// SetProfiles atomically replaces the full set of active CometProfiles.
func (m *Manager) SetProfiles(list []*pb.CometProfile) {
	next := make(map[string]*pb.CometProfile, len(list))
	for _, p := range list {
		if p == nil || strings.TrimSpace(p.Name) == "" {
			continue
		}
		next[p.Name] = proto.Clone(p).(*pb.CometProfile)
	}
	m.profiles.Store(&next)
}

// UpsertProfile adds or replaces a single CometProfile atomically.
func (m *Manager) UpsertProfile(p *pb.CometProfile) {
	if p == nil || strings.TrimSpace(p.Name) == "" {
		return
	}
	cur := *m.profiles.Load()
	next := make(map[string]*pb.CometProfile, len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	next[p.Name] = proto.Clone(p).(*pb.CometProfile)
	m.profiles.Store(&next)
}

// DeleteProfile removes a CometProfile by name atomically.
func (m *Manager) DeleteProfile(name string) {
	cur := *m.profiles.Load()
	if _, ok := cur[name]; !ok {
		return
	}
	next := make(map[string]*pb.CometProfile, len(cur))
	for k, v := range cur {
		if k != name {
			next[k] = v
		}
	}
	m.profiles.Store(&next)
}

// SetDomainBindings atomically replaces all domain-to-CometProfile bindings.
func (m *Manager) SetDomainBindings(list []DomainBinding) {
	next := make(map[string]DomainBinding, len(list))
	for _, b := range list {
		dom := normalizeDomainKey(b.Domain)
		prof := strings.TrimSpace(b.Profile)
		if dom == "" || prof == "" {
			continue
		}
		prefixes := make([]string, 0, len(b.PathPrefixes))
		for _, pfx := range b.PathPrefixes {
			if norm := normalizePathPrefix(pfx); norm != "" {
				prefixes = append(prefixes, norm)
			}
		}
		next[dom] = DomainBinding{
			Domain:       dom,
			Profile:      prof,
			PathPrefixes: prefixes,
		}
	}
	m.bindings.Store(&next)
}

// UpsertDomainBinding adds or replaces a single domain binding atomically.
// An empty Profile deletes the binding for that domain.
func (m *Manager) UpsertDomainBinding(b DomainBinding) {
	dom := normalizeDomainKey(b.Domain)
	if dom == "" {
		return
	}
	prof := strings.TrimSpace(b.Profile)
	if prof == "" {
		m.DeleteDomainBinding(dom)
		return
	}
	cur := *m.bindings.Load()
	next := make(map[string]DomainBinding, len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	prefixes := make([]string, 0, len(b.PathPrefixes))
	for _, pfx := range b.PathPrefixes {
		if norm := normalizePathPrefix(pfx); norm != "" {
			prefixes = append(prefixes, norm)
		}
	}
	next[dom] = DomainBinding{
		Domain:       dom,
		Profile:      prof,
		PathPrefixes: prefixes,
	}
	m.bindings.Store(&next)
}

// DeleteDomainBinding removes any Comet binding for domain.
func (m *Manager) DeleteDomainBinding(domain string) {
	dom := normalizeDomainKey(domain)
	cur := *m.bindings.Load()
	if _, ok := cur[dom]; !ok {
		return
	}
	next := make(map[string]DomainBinding, len(cur))
	for k, v := range cur {
		if k != dom {
			next[k] = v
		}
	}
	m.bindings.Store(&next)
}

// matchRoute resolves the active CometProfile for r, if any.
func (m *Manager) matchRoute(r *http.Request) (*pb.CometProfile, bool) {
	if !m.enabled.Load() {
		return nil, false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		return nil, false
	}
	host := normalizeDomainKey(r.Host)
	if host == "" {
		return nil, false
	}
	if m.sovereignty != nil && m.nodeID != "" {
		eff := m.sovereignty.ResolveEffectiveSovereignty(host)
		if eff.IsRestricted() {
			if allowed, _ := m.sovereignty.IsNodeIDCompliantForDomain(host, m.nodeID); !allowed {
				return nil, false
			}
		}
	}
	bindings := *m.bindings.Load()
	binding, ok := bindings[host]
	if !ok || binding.Profile == "" {
		return nil, false
	}
	profiles := *m.profiles.Load()
	profile, ok := profiles[binding.Profile]
	if !ok || profile == nil || !profile.Enabled {
		return nil, false
	}
	if r.Method == http.MethodOptions && len(profile.CorsAllowOrigins) == 0 {
		return nil, false
	}
	if len(binding.PathPrefixes) > 0 {
		matched := false
		for _, pfx := range binding.PathPrefixes {
			if matchesPathPrefix(r.URL.Path, pfx) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, false
		}
	}
	return profile, true
}

// MatchesRequest reports whether r matches an active Comet route. Intended to
// be passed to internal/cache.(*Cache).SetSkipFunc so Comet media routes bypass
// the in-memory RAM cache cleanly.
func (m *Manager) MatchesRequest(r *http.Request) bool {
	_, ok := m.matchRoute(r)
	return ok
}

// Stats returns a point-in-time snapshot of live node-local Comet metrics.
func (m *Manager) Stats() Stats {
	hits := m.hits.Load()
	peerHits := m.peerHits.Load()
	misses := m.misses.Load()
	negHits := m.negHits.Load()
	files, bytes := m.store.Stats()

	total := hits + peerHits + misses + negHits
	var hitRate float64
	if total > 0 {
		hitRate = math.Round((float64(hits+peerHits+negHits)/float64(total))*10000) / 100
	}

	return Stats{
		NodeID:      m.nodeID,
		Enabled:     m.enabled.Load(),
		Hits:        hits,
		PeerHits:    peerHits,
		Misses:      misses,
		NegHits:     negHits,
		Errors:      m.errors.Load(),
		BytesServed: m.bytesServed.Load(),
		BytesSaved:  m.bytesSaved.Load(),
		CachedFiles: files,
		CachedBytes: bytes,
		MaxBytes:    m.maxBytes.Load(),
		MaxFiles:    m.maxFiles.Load(),
		Evictions:   m.evictions.Load(),
		HitRate:     hitRate,
	}
}

// Purge removes cached disk blobs and negative-cache entries matching profile
// (empty = all profiles) and pathPrefix (empty = all paths).
func (m *Manager) Purge(profile, pathPrefix string) (int64, error) {
	m.purgeNegCache(profile, pathPrefix)
	return m.store.Purge(profile, pathPrefix)
}

// PurgeDomain removes all cached disk blobs and negative-cache entries associated
// with domain (either recorded on the entry or via a Comet profile bound to domain).
func (m *Manager) PurgeDomain(domain string) (int64, error) {
	dom := normalizeDomainKey(domain)
	if dom == "" {
		return 0, nil
	}
	m.negMu.Lock()
	for k, v := range m.negCache {
		if strings.EqualFold(v.domain, dom) {
			delete(m.negCache, k)
		}
	}
	m.negMu.Unlock()

	return m.store.PurgeMatching(func(e *CacheEntry) bool {
		if e == nil {
			return false
		}
		if strings.EqualFold(e.Domain, dom) {
			return true
		}
		return false
	})
}

// PurgeExcludedDomains actively removes all locally cached blobs and negative-cache
// entries for domains where this node is excluded under strict_cache_residency.
// Intended to be called from FSM sovereignty-change reconciliation hooks.
func (m *Manager) PurgeExcludedDomains() int64 {
	if m.sovereignty == nil || m.nodeID == "" {
		return 0
	}
	isExcluded := func(dom string) bool {
		if dom == "" {
			return false
		}
		eff := m.sovereignty.ResolveEffectiveSovereignty(dom)
		if !eff.StrictCacheResidency() {
			return false
		}
		allowed, _ := m.sovereignty.IsNodeIDCompliantForDomain(dom, m.nodeID)
		return !allowed
	}

	m.negMu.Lock()
	for k, v := range m.negCache {
		if isExcluded(v.domain) {
			delete(m.negCache, k)
		}
	}
	m.negMu.Unlock()

	purged, err := m.store.PurgeMatching(func(e *CacheEntry) bool {
		for _, dom := range m.domainsForEntry(e) {
			if isExcluded(dom) {
				return true
			}
		}
		return false
	})
	if err != nil {
		m.logger.Warn("comet: purge excluded domains failed", "err", err)
	}
	return purged
}

// Middleware returns an http.Handler that intercepts requests matching an
// active Comet route and passes all other requests through to next.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		profile, ok := m.matchRoute(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		m.serveCometRequest(w, r, profile)
	})
}

func (m *Manager) serveCometRequest(w http.ResponseWriter, r *http.Request, profile *pb.CometProfile) {
	if r.Method == http.MethodOptions {
		m.serveCORSPreflight(w, r, profile)
		return
	}

	normPath, ok := normalizeRequestPath(r.URL.Path, r.URL.RawQuery, profile)
	if !ok {
		m.writeErrorResponse(w, r, profile, http.StatusBadRequest, StatusBYPASS)
		return
	}

	key := CacheKey(profile.Name, normPath)

	// 1. Fast-path disk HIT (zero global lock; native 206 Range & 304 Not Modified).
	if m.tryServeDiskHit(w, r, profile, key, StatusHIT, true) {
		return
	}

	// 2. Fast-path negative cache HIT.
	if negStatus, hit := m.lookupNegCache(key); hit {
		m.negHits.Add(1)
		m.writeErrorResponse(w, r, profile, negStatus, StatusNegHIT)
		return
	}

	// 3. Race-free singleflight miss coalescing (safe against client cancellation
	//    on every exit path — mirrors the proven #368 pattern).
	if r.Context().Err() != nil {
		w.Header().Set(HeaderCometStatus, StatusBYPASS)
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}

	startedCh := make(chan struct{})
	leaderDoneCh := make(chan *sfOutcome, 1)
	var leaderOnce sync.Once
	var fnDone atomic.Bool
	var ch <-chan singleflight.Result

	handedOff := false
	defer func() {
		if !handedOff {
			leaderOnce.Do(func() {
				close(leaderDoneCh)
			})
		}
	}()

	ch = m.sf.DoChan(key, func() (any, error) {
		defer fnDone.Store(true)
		close(startedCh)
		select {
		case out := <-leaderDoneCh:
			return out, nil
		case <-r.Context().Done():
			select {
			case out := <-leaderDoneCh:
				return out, nil
			default:
				return nil, r.Context().Err()
			}
		}
	})

	select {
	case <-startedCh:
		// This request is the singleflight leader.
	case res := <-ch:
		if r.Context().Err() != nil {
			w.Header().Set(HeaderCometStatus, StatusBYPASS)
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		if out, ok := res.Val.(*sfOutcome); ok && out != nil {
			if out.committed != nil {
				if m.tryServeDiskHit(w, r, profile, key, StatusHIT, true) {
					return
				}
			}
			if out.negStatus != 0 {
				m.negHits.Add(1)
				m.writeErrorResponse(w, r, profile, out.negStatus, StatusNegHIT)
				return
			}
		}
		// Leader canceled, failed, or streamed an uncacheable/oversized object;
		// serve directly without hanging or returning 504 to a live follower.
		m.serveUncoalescedMiss(w, r, profile, key, normPath)
		return
	case <-r.Context().Done():
		w.Header().Set(HeaderCometStatus, StatusBYPASS)
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}

	finishLeader := func(out *sfOutcome, forget bool) {
		leaderOnce.Do(func() {
			if forget && !fnDone.Load() {
				m.sf.Forget(key)
			}
			leaderDoneCh <- out
			close(leaderDoneCh)
			<-ch
		})
	}
	handedOff = true
	defer finishLeader(nil, false)

	// Re-check disk & negative cache after becoming leader in case a previous
	// flight just committed right before our DoChan call.
	if m.tryServeDiskHit(w, r, profile, key, StatusHIT, true) {
		finishLeader(&sfOutcome{committed: &CacheEntry{Key: key}}, false)
		return
	}
	if negStatus, hit := m.lookupNegCache(key); hit {
		m.negHits.Add(1)
		m.writeErrorResponse(w, r, profile, negStatus, StatusNegHIT)
		finishLeader(&sfOutcome{negStatus: negStatus}, false)
		return
	}

	m.fetchAndServeMiss(w, r, profile, key, normPath, finishLeader)
}

func (m *Manager) serveUncoalescedMiss(w http.ResponseWriter, r *http.Request, profile *pb.CometProfile, key, normPath string) {
	if m.tryServeDiskHit(w, r, profile, key, StatusHIT, true) {
		return
	}
	if negStatus, hit := m.lookupNegCache(key); hit {
		m.negHits.Add(1)
		m.writeErrorResponse(w, r, profile, negStatus, StatusNegHIT)
		return
	}
	m.fetchAndServeMiss(w, r, profile, key, normPath, nil)
}

func (m *Manager) fetchAndServeMiss(
	w http.ResponseWriter,
	r *http.Request,
	profile *pb.CometProfile,
	key, normPath string,
	finishLeader func(*sfOutcome, bool),
) {
	notify := func(out *sfOutcome, forget bool) {
		if finishLeader != nil {
			finishLeader(out, forget)
		}
	}

	host := normalizeDomainKey(r.Host)

	// Step A: Optional Peer-Shield pull over cluster mTLS before hitting upstream egress.
	res := m.pullFromPeers(r.Context(), profile, host, key)
	if res == nil {
		// Step B: Ordered multi-upstream fetch.
		res = m.fetchFromUpstreams(r.Context(), profile, normPath)
	}

	if res.Status != http.StatusOK || res.Body == nil {
		if res.Body != nil {
			_ = res.Body.Close()
		}
		if res.Definitive {
			if negTTL := effectiveNegativeCacheTTL(profile); negTTL > 0 {
				m.storeNegCache(key, profile.Name, host, normPath, res.Status, negTTL)
				notify(&sfOutcome{negStatus: res.Status}, false)
			} else {
				notify(nil, true)
			}
			m.writeErrorResponse(w, r, profile, res.Status, StatusMISS)
			return
		}
		m.errors.Add(1)
		notify(nil, true)
		m.writeErrorResponse(w, r, profile, res.Status, StatusMISS)
		return
	}
	defer func() { _ = res.Body.Close() }()

	statusLabel := StatusMISS
	if res.FromPeer {
		statusLabel = StatusPeerHIT
		m.peerHits.Add(1)
	} else {
		m.misses.Add(1)
	}

	ct := res.ContentType
	if ct == "" {
		cleanP, _ := splitPathQuery(normPath)
		ct = detectContentTypeFromPath(cleanP)
	}
	etag := res.ETag
	if etag == "" {
		etag = `"` + key[:32] + `"`
	}

	now := m.now()
	expiresAt := res.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = now.Add(effectiveMaxAge(profile))
	}
	modTime := res.LastModified
	if modTime.IsZero() {
		modTime = now.UTC()
	}

	maxObjBytes := effectiveMaxObjectBytes(profile)
	canPersist := m.maxBytes.Load() > 0 && (res.ContentLength < 0 || res.ContentLength <= maxObjBytes)

	// Cold-miss Range or HEAD requests: persist full blob to temp file first,
	// commit atomically, then serve via http.ServeContent (native 206 / HEAD).
	wantsRangeOrHead := r.Method == http.MethodHead || r.Header.Get("Range") != ""
	if wantsRangeOrHead && canPersist {
		entry, exceeded, err := m.downloadAndCommit(res.Body, res.ContentLength, maxObjBytes, &CacheEntry{
			Key:          key,
			Profile:      profile.Name,
			Domain:       host,
			Path:         normPath,
			ContentType:  ct,
			ETag:         etag,
			CreatedAt:    now,
			LastAccessAt: now,
			ExpiresAt:    expiresAt,
			LastModified: modTime,
		})
		if err == nil && entry != nil {
			notify(&sfOutcome{committed: entry}, false)
			m.maybeTriggerEvict()
			if m.tryServeDiskHit(w, r, profile, key, statusLabel, false) {
				if res.FromPeer {
					m.bytesSaved.Add(entry.Size)
				}
				return
			}
		}
		if exceeded {
			notify(nil, true)
		} else {
			notify(nil, true)
			if r.Context().Err() != nil {
				return
			}
			m.errors.Add(1)
			m.writeErrorResponse(w, r, profile, http.StatusBadGateway, StatusBYPASS)
			return
		}
		// Exceeded max_object_bytes: stream HEAD headers or 502 if body already consumed.
		m.setSuccessHeaders(w, r, profile, ct, etag, StatusBYPASS)
		if r.Method == http.MethodHead {
			if res.ContentLength >= 0 {
				w.Header().Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		m.writeErrorResponse(w, r, profile, http.StatusBadGateway, StatusBYPASS)
		return
	}

	// Non-persistable stream (disk quota == 0 or Content-Length > max_object_bytes):
	// release waiting followers immediately so they aren't blocked by a giant stream.
	if !canPersist {
		notify(nil, true)
		label := statusLabel
		if !res.FromPeer && res.ContentLength > maxObjBytes {
			label = StatusBYPASS
		}
		m.setSuccessHeaders(w, r, profile, ct, etag, label)
		if res.ContentLength >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		n, _ := io.Copy(w, res.Body)
		m.bytesServed.Add(n)
		if res.FromPeer {
			m.bytesSaved.Add(n)
		}
		return
	}

	// Standard streaming MISS / PEER-HIT: stream directly to client via
	// io.TeeReader while writing a bounded temp file; commit atomically on EOF.
	tmpFile, err := m.store.BeginTempFile()
	if err != nil {
		m.logger.Warn("comet: begin temp file failed; streaming uncached", "err", err)
		notify(nil, true)
		m.setSuccessHeaders(w, r, profile, ct, etag, statusLabel)
		if res.ContentLength >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
		}
		w.WriteHeader(http.StatusOK)
		n, _ := io.Copy(w, res.Body)
		m.bytesServed.Add(n)
		if res.FromPeer {
			m.bytesSaved.Add(n)
		}
		return
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	tw := &cappedTempWriter{
		file:  tmpFile,
		path:  tmpPath,
		limit: maxObjBytes,
		onExceed: func() {
			notify(nil, true)
		},
	}

	m.setSuccessHeaders(w, r, profile, ct, etag, statusLabel)
	if res.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
	}
	w.WriteHeader(http.StatusOK)

	tee := io.TeeReader(res.Body, tw)
	written, copyErr := io.Copy(w, tee)
	m.bytesServed.Add(written)
	if res.FromPeer {
		m.bytesSaved.Add(written)
	}

	if copyErr != nil || tw.aborted || tw.writeErr != nil {
		notify(nil, true)
		return
	}
	if res.ContentLength >= 0 && written != res.ContentLength {
		// Truncated upstream response — do not poison disk cache.
		notify(nil, true)
		return
	}

	if err := tmpFile.Sync(); err != nil {
		notify(nil, true)
		return
	}
	if err := tmpFile.Close(); err != nil {
		notify(nil, true)
		return
	}

	entry := &CacheEntry{
		Key:          key,
		Profile:      profile.Name,
		Domain:       host,
		Path:         normPath,
		ContentType:  ct,
		ETag:         etag,
		Size:         written,
		CreatedAt:    now,
		LastAccessAt: now,
		ExpiresAt:    expiresAt,
		LastModified: modTime,
	}
	if err := m.store.CommitTempFile(tmpPath, entry); err != nil {
		m.logger.Warn("comet: commit temp file failed", "key", key, "err", err)
		notify(nil, true)
		return
	}
	committed = true
	notify(&sfOutcome{committed: entry}, false)
	m.maybeTriggerEvict()
}

func (m *Manager) downloadAndCommit(body io.Reader, expectedLen, maxObjBytes int64, entry *CacheEntry) (*CacheEntry, bool, error) {
	tmpFile, err := m.store.BeginTempFile()
	if err != nil {
		return nil, false, err
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	limited := io.LimitReader(body, maxObjBytes+1)
	written, err := io.Copy(tmpFile, limited)
	if err != nil {
		return nil, false, err
	}
	if written > maxObjBytes {
		return nil, true, nil
	}
	if expectedLen >= 0 && written != expectedLen {
		return nil, false, io.ErrUnexpectedEOF
	}
	if err := tmpFile.Sync(); err != nil {
		return nil, false, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, false, err
	}

	entry.Size = written
	if err := m.store.CommitTempFile(tmpPath, entry); err != nil {
		return nil, false, err
	}
	committed = true
	return entry, false, nil
}

func (m *Manager) tryServeDiskHit(
	w http.ResponseWriter,
	r *http.Request,
	profile *pb.CometProfile,
	key, statusLabel string,
	countHit bool,
) bool {
	f, entry, err := m.store.Open(key)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	now := m.now()
	if !entry.ExpiresAt.IsZero() && now.After(entry.ExpiresAt) {
		_, _, _ = m.store.Delete(key)
		return false
	}

	m.store.TouchAccess(key, entry.LastAccessAt, now)

	ct := entry.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	m.setSuccessHeaders(w, r, profile, ct, entry.ETag, statusLabel)

	modTime := entry.LastModified
	if modTime.IsZero() {
		modTime = entry.CreatedAt
	}

	cw := &countingResponseWriter{ResponseWriter: w}
	cleanP, _ := splitPathQuery(entry.Path)
	http.ServeContent(cw, r, path.Base(cleanP), modTime, f)

	if countHit {
		m.hits.Add(1)
		m.bytesSaved.Add(cw.written)
	}
	m.bytesServed.Add(cw.written)
	return true
}

func (m *Manager) serveCORSPreflight(w http.ResponseWriter, r *http.Request, profile *pb.CometProfile) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set(HeaderCometStatus, StatusBYPASS)
	applyCORSHeaders(h, r, profile, true)
	w.WriteHeader(http.StatusNoContent)
}

func (m *Manager) setSuccessHeaders(w http.ResponseWriter, r *http.Request, profile *pb.CometProfile, contentType, etag, cometStatus string) {
	clientTTL := effectiveClientCacheTTL(profile)
	h := w.Header()
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	if etag != "" {
		h.Set("ETag", etag)
	}
	h.Set("Cache-Control", fmt.Sprintf("public, max-age=%d, immutable", clientTTL))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set(HeaderCometStatus, cometStatus)
	applyCORSHeaders(h, r, profile, false)
}

func (m *Manager) writeErrorResponse(w http.ResponseWriter, r *http.Request, profile *pb.CometProfile, status int, cometStatus string) {
	if status < 400 || status > 599 {
		status = http.StatusBadGateway
	}
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set(HeaderCometStatus, cometStatus)
	applyCORSHeaders(h, r, profile, false)

	if profile != nil && len(profile.CustomErrorBodies) > 0 {
		if body, ok := profile.CustomErrorBodies[int32(status)]; ok && body != "" {
			if strings.HasPrefix(strings.TrimSpace(body), "<") {
				h.Set("Content-Type", "text/html; charset=utf-8")
			} else {
				h.Set("Content-Type", "text/plain; charset=utf-8")
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
			return
		}
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, http.StatusText(status))
}

func (m *Manager) maybeTriggerEvict() {
	maxBytes := m.maxBytes.Load()
	maxFiles := m.maxFiles.Load()
	files, bytes := m.store.Stats()
	if bytes > maxBytes || (maxFiles > 0 && files > maxFiles) {
		m.TriggerEvict()
	}
}

// --- Negative Cache helpers ---

func (m *Manager) lookupNegCache(key string) (int, bool) {
	now := m.now()
	m.negMu.RLock()
	ent, ok := m.negCache[key]
	m.negMu.RUnlock()
	if !ok {
		return 0, false
	}
	if now.After(ent.expiresAt) {
		m.negMu.Lock()
		if cur, exists := m.negCache[key]; exists && now.After(cur.expiresAt) {
			delete(m.negCache, key)
		}
		m.negMu.Unlock()
		return 0, false
	}
	return ent.status, true
}

func (m *Manager) storeNegCache(key, profile, domain, normPath string, status int, ttl time.Duration) {
	now := m.now()
	m.negMu.Lock()
	defer m.negMu.Unlock()
	if len(m.negCache) >= maxNegCacheEntries {
		for k, v := range m.negCache {
			if now.After(v.expiresAt) {
				delete(m.negCache, k)
			}
		}
		if len(m.negCache) >= maxNegCacheEntries {
			// Evict an arbitrary entry to keep memory strictly bounded.
			for k := range m.negCache {
				delete(m.negCache, k)
				break
			}
		}
	}
	m.negCache[key] = negEntry{
		profile:   profile,
		domain:    domain,
		path:      normPath,
		status:    status,
		expiresAt: now.Add(ttl),
	}
}

func (m *Manager) pruneNegCache(now time.Time) {
	m.negMu.Lock()
	defer m.negMu.Unlock()
	for k, v := range m.negCache {
		if now.After(v.expiresAt) {
			delete(m.negCache, k)
		}
	}
}

func (m *Manager) purgeNegCache(profile, pathPrefix string) {
	if pathPrefix != "" {
		pathPrefix = normalizePathPrefix(pathPrefix)
	}
	m.negMu.Lock()
	defer m.negMu.Unlock()
	for k, v := range m.negCache {
		if profile != "" && v.profile != profile {
			continue
		}
		if pathPrefix != "" && !matchesPathPrefix(v.path, pathPrefix) && !strings.HasPrefix(v.path, pathPrefix) {
			continue
		}
		delete(m.negCache, k)
	}
}

// --- Request path normalization ---

func normalizeRequestPath(reqPath, rawQuery string, profile *pb.CometProfile) (string, bool) {
	if strings.ContainsRune(reqPath, '\x00') {
		return "", false
	}
	// Reject explicit path traversal segments before cleaning.
	for _, seg := range strings.Split(reqPath, "/") {
		if seg == ".." {
			return "", false
		}
	}
	p := reqPath
	if profile != nil && profile.PathPrefix != "" {
		pfx := normalizePathPrefix(profile.PathPrefix)
		pfxNoSlash := strings.TrimRight(pfx, "/")
		if pfxNoSlash != "" && pfxNoSlash != "/" {
			if p == pfxNoSlash {
				p = "/"
			} else if strings.HasPrefix(p, pfxNoSlash+"/") {
				p = strings.TrimPrefix(p, pfxNoSlash)
			}
		}
	}
	p = path.Clean("/" + p)
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	if profile != nil && !profile.StripQuery && rawQuery != "" {
		return p + "?" + rawQuery, true
	}
	return p, true
}

// --- Streaming helper writers ---

type cappedTempWriter struct {
	file     *os.File
	path     string
	limit    int64
	written  int64
	aborted  bool
	writeErr error
	onExceed func()
}

func (w *cappedTempWriter) Write(p []byte) (int, error) {
	if w.aborted || w.writeErr != nil {
		// Never fail the client io.TeeReader stream once disk caching is aborted.
		return len(p), nil
	}
	if w.written+int64(len(p)) > w.limit {
		w.aborted = true
		_ = w.file.Close()
		_ = os.Remove(w.path)
		if w.onExceed != nil {
			w.onExceed()
		}
		return len(p), nil
	}
	n, err := w.file.Write(p)
	w.written += int64(n)
	if err != nil {
		w.writeErr = err
		_ = w.file.Close()
		_ = os.Remove(w.path)
	}
	return len(p), nil
}

type countingResponseWriter struct {
	http.ResponseWriter
	written int64
}

func (c *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	c.written += int64(n)
	return n, err
}

func (c *countingResponseWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (c *countingResponseWriter) Unwrap() http.ResponseWriter {
	return c.ResponseWriter
}

// --- CORS helpers ---

const (
	corsAllowMethods  = "GET, HEAD, OPTIONS"
	corsAllowHeaders  = "Range, If-None-Match, If-Modified-Since, Content-Type"
	corsExposeHeaders = "Content-Length, Content-Range, Accept-Ranges, ETag, Last-Modified"
	corsMaxAge        = "86400"
)

func applyCORSHeaders(h http.Header, r *http.Request, profile *pb.CometProfile, isPreflight bool) {
	if profile == nil || len(profile.CorsAllowOrigins) == 0 {
		return
	}
	var reqOrigin string
	if r != nil {
		reqOrigin = strings.TrimSpace(r.Header.Get("Origin"))
	}
	allowOrigin, varyOrigin := matchCORSOrigin(reqOrigin, profile.CorsAllowOrigins)
	if varyOrigin {
		appendVaryToken(h, "Origin")
	}
	if allowOrigin == "" {
		return
	}
	h.Set("Access-Control-Allow-Origin", allowOrigin)
	h.Set("Access-Control-Allow-Methods", corsAllowMethods)
	h.Set("Access-Control-Allow-Headers", corsAllowHeaders)
	h.Set("Access-Control-Expose-Headers", corsExposeHeaders)
	if isPreflight {
		h.Set("Access-Control-Max-Age", corsMaxAge)
	}
}

func matchCORSOrigin(reqOrigin string, allowList []string) (allowOrigin string, varyOrigin bool) {
	for _, pat := range allowList {
		if strings.TrimSpace(pat) == "*" {
			return "*", false
		}
	}
	if reqOrigin == "" {
		return "", true
	}
	reqURL, err := url.Parse(reqOrigin)
	if err != nil || (reqURL.Scheme != "http" && reqURL.Scheme != "https") || reqURL.Host == "" || reqURL.User != nil || reqURL.Path != "" || reqURL.RawQuery != "" {
		return "", true
	}
	reqScheme := strings.ToLower(reqURL.Scheme)
	reqHost := strings.ToLower(reqURL.Hostname())
	reqPort := reqURL.Port()

	for _, rawPat := range allowList {
		pat := strings.TrimRight(strings.TrimSpace(rawPat), "/")
		if pat == "" {
			continue
		}
		patURL, err := url.Parse(pat)
		if err != nil || patURL.Host == "" {
			continue
		}
		if !strings.EqualFold(patURL.Scheme, reqScheme) || patURL.Port() != reqPort {
			continue
		}
		patHost := strings.ToLower(patURL.Hostname())
		if strings.HasPrefix(patHost, "*.") {
			suffix := patHost[1:] // ".example.com"
			if len(reqHost) > len(suffix) && strings.HasSuffix(reqHost, suffix) {
				return reqOrigin, true
			}
			continue
		}
		if patHost == reqHost {
			return reqOrigin, true
		}
	}
	return "", true
}

func appendVaryToken(h http.Header, token string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	if cur := h.Get("Vary"); cur != "" {
		h.Set("Vary", cur+", "+token)
	} else {
		h.Set("Vary", token)
	}
}
