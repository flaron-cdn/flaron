package cache

import (
	"container/list"
	"context"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/pipeline"
)

const (
	headerCacheStatus = "X-Cache-Status"
	statusHIT         = "HIT"
	statusMISS        = "MISS"
	statusBYPASS      = "BYPASS"
	statusSTALE       = "STALE"

	// DefaultMaxEntrySize is 10 MiB, sized safely for memory-constrained edge nodes.
	DefaultMaxEntrySize int64 = 10 << 20
	// DefaultMaxTotalSize is 128 MiB, sized safely for memory-constrained edge nodes.
	DefaultMaxTotalSize int64 = 128 << 20
	// DefaultRevalidateTimeout bounds background stale-while-revalidate refreshes.
	DefaultRevalidateTimeout = 30 * time.Second

	defaultMaxEntries  = 100_000
	maxCacheableURILen = 4096
	maxConcurrentReval = 32
)

// Config configures the in-memory edge response cache.
type Config struct {
	MaxEntrySize      int64
	MaxTotalSize      int64
	PolicyStore       *PolicyStore
	AuthChecker       AuthChecker
	RevalidateTimeout time.Duration
	SkipFunc          func(*http.Request) bool
}

// DefaultConfig returns production-safe cache defaults sized for memory-
// constrained edge nodes (128 MiB total, 10 MiB max entry).
func DefaultConfig() Config {
	return Config{
		MaxEntrySize:      DefaultMaxEntrySize,
		MaxTotalSize:      DefaultMaxTotalSize,
		RevalidateTimeout: DefaultRevalidateTimeout,
	}
}

// DomainCacheChecker reports whether edge response caching is enabled for host.
type DomainCacheChecker interface {
	IsCacheEnabled(host string) bool
}

// Cache is a concurrent, auth-aware, LRU in-memory edge response cache with
// singleflight miss coalescing and stale-while-revalidate background refresh.
type Cache struct {
	mu                sync.Mutex
	items             map[string]*list.Element
	order             *list.List
	maxEntry          atomic.Int64
	maxTotal          atomic.Int64
	globalEnabled     atomic.Bool
	maxEntries        int
	currentSize       int64
	revalidateTimeout time.Duration

	policyStore atomic.Pointer[PolicyStore]
	authChecker atomic.Pointer[AuthChecker]
	skipFunc    atomic.Pointer[func(*http.Request) bool]
	clockFn     atomic.Pointer[func() time.Time]

	sf singleflight.Group

	revalMu      sync.Mutex
	revalidating map[string]struct{}
	revalSem     chan struct{}
	bgCtx        context.Context
	bgCancel     context.CancelFunc
	bgWG         sync.WaitGroup
}

type entry struct {
	key        string
	host       string
	header     http.Header
	body       []byte
	status     int
	storedAt   time.Time
	expiresAt  time.Time
	staleUntil time.Time
	originAge  int64
	size       int64
	isDynamic  bool
}

type lookupState int

const (
	lookupMiss lookupState = iota
	lookupFresh
	lookupStale
)

type cacheDecision struct {
	cacheable           bool
	isDynamic           bool
	evictOnNonCacheable bool
	ttl                 time.Duration
	swr                 time.Duration
	originAge           int64
}

type sfResult struct {
	entry *entry
}

// New constructs a new Cache using cfg, applying safe defaults for any
// non-positive limits.
func New(cfg Config) *Cache {
	if cfg.MaxEntrySize <= 0 {
		cfg.MaxEntrySize = DefaultMaxEntrySize
	}
	if cfg.MaxTotalSize <= 0 {
		cfg.MaxTotalSize = DefaultMaxTotalSize
	}
	if cfg.RevalidateTimeout <= 0 {
		cfg.RevalidateTimeout = DefaultRevalidateTimeout
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	c := &Cache{
		items:             make(map[string]*list.Element),
		order:             list.New(),
		maxEntries:        defaultMaxEntries,
		revalidateTimeout: cfg.RevalidateTimeout,
		revalidating:      make(map[string]struct{}),
		revalSem:          make(chan struct{}, maxConcurrentReval),
		bgCtx:             bgCtx,
		bgCancel:          bgCancel,
	}
	c.maxEntry.Store(cfg.MaxEntrySize)
	c.maxTotal.Store(cfg.MaxTotalSize)
	c.globalEnabled.Store(true)
	if cfg.PolicyStore != nil {
		c.policyStore.Store(cfg.PolicyStore)
	}
	if cfg.AuthChecker != nil {
		fn := cfg.AuthChecker
		c.authChecker.Store(&fn)
	}
	if cfg.SkipFunc != nil {
		fn := cfg.SkipFunc
		c.skipFunc.Store(&fn)
	}
	return c
}

// SetSkipFunc registers (or clears when nil) an optional predicate that causes
// matching requests to skip the in-memory cache completely (e.g., routes handled
// by the disk-backed Comet media cache).
func (c *Cache) SetSkipFunc(fn func(*http.Request) bool) {
	if fn == nil {
		c.skipFunc.Store(nil)
		return
	}
	c.skipFunc.Store(&fn)
}

// SetPolicyStore attaches or replaces the per-domain PolicyStore.
func (c *Cache) SetPolicyStore(ps *PolicyStore) {
	c.policyStore.Store(ps)
}

// SetGlobalEnabled toggles edge caching node/cluster-wide at runtime without
// restarting the server. When false, all requests bypass the cache.
func (c *Cache) SetGlobalEnabled(enabled bool) {
	c.globalEnabled.Store(enabled)
}

// GlobalEnabled reports whether edge caching is currently enabled globally.
func (c *Cache) GlobalEnabled() bool {
	return c.globalEnabled.Load()
}

// SetLimits hot-reloads the cache total byte cap and per-entry byte cap.
// Non-positive values fall back to DefaultMaxTotalSize / DefaultMaxEntrySize.
// Existing entries exceeding the new limits are evicted immediately (LRU order).
func (c *Cache) SetLimits(maxTotal, maxEntry int64) {
	if maxTotal <= 0 {
		maxTotal = DefaultMaxTotalSize
	}
	if maxEntry <= 0 {
		maxEntry = DefaultMaxEntrySize
	}
	c.maxTotal.Store(maxTotal)
	c.maxEntry.Store(maxEntry)

	c.mu.Lock()
	defer c.mu.Unlock()
	for elem := c.order.Front(); elem != nil; {
		next := elem.Next()
		e := elem.Value.(*entry)
		if e.size > maxEntry || e.size > maxTotal {
			c.removeLocked(elem)
		}
		elem = next
	}
	for c.currentSize > maxTotal && c.order.Len() > 0 {
		c.removeLocked(c.order.Back())
	}
}

// Limits returns the current (maxTotal, maxEntry) byte caps.
func (c *Cache) Limits() (maxTotal, maxEntry int64) {
	return c.maxTotal.Load(), c.maxEntry.Load()
}

// SetAuthChecker attaches or replaces the AuthChecker callback.
func (c *Cache) SetAuthChecker(fn AuthChecker) {
	if fn == nil {
		c.authChecker.Store(nil)
		return
	}
	c.authChecker.Store(&fn)
}

// Close cancels any in-flight background revalidations and waits for them to exit.
func (c *Cache) Close() {
	c.bgCancel()
	c.bgWG.Wait()
}

// WaitRevalidations blocks until all currently running background revalidations finish.
func (c *Cache) WaitRevalidations() {
	c.bgWG.Wait()
}

func (c *Cache) now() time.Time {
	if fn := c.clockFn.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	return time.Now()
}

func (c *Cache) setClock(fn func() time.Time) {
	if fn == nil {
		c.clockFn.Store(nil)
		return
	}
	c.clockFn.Store(&fn)
}

func (c *Cache) isRequestAuthenticated(r *http.Request, policy *Policy) bool {
	if hasAuthorizationHeader(r) || hasAuthCookie(r, policy) {
		return true
	}
	if ptr := c.authChecker.Load(); ptr != nil && *ptr != nil {
		return (*ptr)(r)
	}
	return false
}

// Len returns the number of entries currently stored in the cache.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// CurrentSize returns the total body bytes currently stored in the cache.
func (c *Cache) CurrentSize() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.currentSize
}

// Purge removes all cached entries for the given host.
func (c *Cache) Purge(host string) {
	target := normalizeDomainKey(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	for elem := c.order.Front(); elem != nil; {
		next := elem.Next()
		e := elem.Value.(*entry)
		if e.host == target {
			c.removeLocked(elem)
		}
		elem = next
	}
}

// PurgeMatching removes every cached entry whose host satisfies match(host).
// Returns the number of evicted entries. Used by edge sovereignty reconciliation
// to scrub RAM cache entries when this node becomes excluded for a domain.
func (c *Cache) PurgeMatching(match func(host string) bool) int {
	if match == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	for elem := c.order.Front(); elem != nil; {
		next := elem.Next()
		e := elem.Value.(*entry)
		if match(e.host) {
			c.removeLocked(elem)
			removed++
		}
		elem = next
	}
	return removed
}

// PurgeAll removes every entry from the cache.
func (c *Cache) PurgeAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = make(map[string]*list.Element)
	c.order.Init()
	c.currentSize = 0
}

func (c *Cache) get(key string) (*entry, bool) {
	e, st := c.lookup(key)
	if st == lookupFresh {
		return e, true
	}
	return nil, false
}

func (c *Cache) lookup(key string) (*entry, lookupState) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return nil, lookupMiss
	}

	e := elem.Value.(*entry)
	if !now.After(e.expiresAt) {
		c.order.MoveToFront(elem)
		return e, lookupFresh
	}
	if !now.After(e.staleUntil) {
		c.order.MoveToFront(elem)
		return e, lookupStale
	}

	c.removeLocked(elem)
	return nil, lookupMiss
}

func (c *Cache) put(e *entry) {
	maxEntry := c.maxEntry.Load()
	maxTotal := c.maxTotal.Load()
	if e == nil || e.size > maxEntry || e.size > maxTotal {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	// Re-read limits under lock in case SetLimits raced with put.
	maxEntry = c.maxEntry.Load()
	maxTotal = c.maxTotal.Load()
	if e.size > maxEntry || e.size > maxTotal {
		return
	}

	if old, ok := c.items[e.key]; ok {
		c.removeLocked(old)
	}

	for (c.currentSize+e.size > maxTotal || c.order.Len() >= c.maxEntries) && c.order.Len() > 0 {
		c.removeLocked(c.order.Back())
	}

	elem := c.order.PushFront(e)
	c.items[e.key] = elem
	c.currentSize += e.size
}

func (c *Cache) deleteKey(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[key]; ok {
		c.removeLocked(elem)
	}
}

func (c *Cache) removeLocked(elem *list.Element) {
	e := elem.Value.(*entry)
	c.order.Remove(elem)
	delete(c.items, e.key)
	c.currentSize -= e.size
}

// Middleware returns an http.Handler implementing auth-aware, Vary-safe edge
// response caching with lazy zero-buffer bypass, singleflight miss coalescing,
// and stale-while-revalidate background refresh.
//
// Cacheability decisions and writeback run as pipeline hooks: a header-phase
// hook decides cacheability, enables body capture ONLY for cacheable responses,
// and stamps X-Cache-Status; a done-phase hook commits the captured body to
// the in-memory store.
func (c *Cache) Middleware(checker DomainCacheChecker, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if skip := c.skipFunc.Load(); skip != nil && (*skip)(r) {
			next.ServeHTTP(w, r)
			return
		}
		host := normalizeDomainKey(r.Host)

		if !c.GlobalEnabled() || r.Method != http.MethodGet || checker == nil || !checker.IsCacheEnabled(host) {
			w.Header().Set(headerCacheStatus, statusBYPASS)
			next.ServeHTTP(w, r)
			return
		}

		var policy *Policy
		if ps := c.policyStore.Load(); ps != nil {
			policy, _ = ps.Get(host)
		}

		if shouldBypassPath(r.URL.Path, policy) {
			w.Header().Set(headerCacheStatus, statusBYPASS)
			next.ServeHTTP(w, r)
			return
		}

		// Requests with an explicit Authorization header always bypass shared cache.
		if hasAuthorizationHeader(r) {
			w.Header().Set(headerCacheStatus, statusBYPASS)
			next.ServeHTTP(w, r)
			return
		}

		reqURI := r.URL.RequestURI()
		if len(reqURI) > maxCacheableURILen {
			w.Header().Set(headerCacheStatus, statusBYPASS)
			next.ServeHTTP(w, r)
			return
		}

		reqAuth := c.isRequestAuthenticated(r, policy)
		encNorm := normalizeAcceptEncoding(r.Header.Get("Accept-Encoding"))
		acceptClass := classifyAccept(r.Header.Get("Accept"))
		originNorm := normalizeOriginHeader(r.Header.Get("Origin"))
		hostPort := cacheHostPort(host, r)
		key := buildFullCacheKey(hostPort, reqURI, encNorm, acceptClass, originNorm)
		state := pipeline.FromContext(r.Context())

		if e, st := c.lookup(key); st != lookupMiss {
			// Strict safety invariant: never serve cached dynamic HTML/JSON to authenticated requests.
			if e.isDynamic && reqAuth {
				w.Header().Set(headerCacheStatus, statusBYPASS)
				next.ServeHTTP(w, r)
				return
			}
			if state != nil {
				state.MarkCurrent("cache")
			}
			if st == lookupFresh {
				c.serveFromCache(w, e, statusHIT)
				return
			}
			c.serveFromCache(w, e, statusSTALE)
			c.triggerRevalidate(key, host, r, encNorm, policy, next)
			return
		}

		if state == nil {
			w.Header().Set(headerCacheStatus, statusBYPASS)
			next.ServeHTTP(w, r)
			return
		}

		// Authenticated requests never coalesce with unauthenticated flights;
		// they still flow through hooks so public static assets can cache
		// while dynamic HTML/JSON strictly bypasses.
		if reqAuth {
			c.serveMissWithHooks(w, r, state, key, host, encNorm, policy, true, nil, next)
			return
		}

		// Singleflight miss coalescing for unauthenticated requests:
		// The leader streams directly through the pipeline hooks (preserving
		// zero-buffer bypass and downstream PhaseResponseDone hooks), while
		// concurrent followers wait on the singleflight channel and serve HIT
		// once the leader commits the entry.
		if r.Context().Err() != nil {
			w.Header().Set(headerCacheStatus, statusBYPASS)
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}

		startedCh := make(chan struct{})
		leaderDoneCh := make(chan *sfResult, 1)
		var leaderOnce sync.Once
		var fnDone atomic.Bool
		var ch <-chan singleflight.Result

		// Always close our local leaderDoneCh if we exit without handing off to
		// state.AddCleanup (e.g. when select picks r.Context().Done() after
		// DoChan has already spawned our fn goroutine, or on panic). If we were
		// a follower, our fn never runs so closing our local channel is a no-op;
		// if we were the leader, closing leaderDoneCh unblocks fn immediately
		// so singleflight removes key from c.sf.m and wakes any waiters.
		handedOff := false
		defer func() {
			if !handedOff {
				leaderOnce.Do(func() {
					close(leaderDoneCh)
				})
			}
		}()

		ch = c.sf.DoChan(key, func() (any, error) {
			defer fnDone.Store(true)
			close(startedCh)
			select {
			case res := <-leaderDoneCh:
				return res, nil
			case <-r.Context().Done():
				select {
				case res := <-leaderDoneCh:
					return res, nil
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
				w.Header().Set(headerCacheStatus, statusBYPASS)
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			}
			if sfr, ok := res.Val.(*sfResult); ok && sfr != nil && sfr.entry != nil {
				state.MarkCurrent("cache")
				c.serveFromCache(w, sfr.entry, statusHIT)
				return
			}
			// Leader response was uncacheable / oversized / canceled; pass through directly.
			w.Header().Set(headerCacheStatus, statusBYPASS)
			next.ServeHTTP(w, r)
			return
		case <-r.Context().Done():
			w.Header().Set(headerCacheStatus, statusBYPASS)
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}

		finishLeader := func(e *entry, forget bool) {
			leaderOnce.Do(func() {
				if forget && !fnDone.Load() {
					c.sf.Forget(key)
				}
				leaderDoneCh <- &sfResult{entry: e}
				close(leaderDoneCh)
				<-ch
			})
		}

		// Double-check cache after becoming leader in case a just-completed
		// flight populated the entry right before our DoChan call.
		if e, st := c.lookup(key); st == lookupFresh {
			finishLeader(e, false)
			handedOff = true
			state.MarkCurrent("cache")
			c.serveFromCache(w, e, statusHIT)
			return
		}

		state.AddCleanup(func() {
			finishLeader(nil, false)
		})
		handedOff = true

		c.serveMissWithHooks(w, r, state, key, host, encNorm, policy, false, finishLeader, next)
	})
}

func (c *Cache) serveMissWithHooks(
	w http.ResponseWriter,
	r *http.Request,
	state *pipeline.State,
	key, host, encNorm string,
	policy *Policy,
	reqAuth bool,
	finishLeader func(e *entry, forget bool),
	next http.Handler,
) {
	var (
		decision      cacheDecision
		cachedHeaders http.Header
	)

	_ = state.RegisterHook(pipeline.Hook{
		Name:     "cache_decide",
		Owner:    "cache",
		Phase:    pipeline.PhaseResponseHeaders,
		Priority: 80,
		Fn: func(snap *pipeline.ResponseSnapshot) error {
			h := snap.Headers()
			decision = c.evaluateResponse(snap.Status(), h, r.URL.Path, encNorm, policy, reqAuth)
			if decision.cacheable {
				cachedHeaders = cloneCacheableHeaders(h)
				h.Set(headerCacheStatus, statusMISS)
				pipeline.WithBodyCapture(state, captureLimit(c.maxEntry.Load()))
			} else {
				h.Set(headerCacheStatus, statusBYPASS)
				// Immediately release waiting singleflight followers so
				// streaming/SSE/large/uncacheable responses never block peers.
				if finishLeader != nil {
					finishLeader(nil, true)
				}
			}
			return nil
		},
	})

	_ = state.RegisterHook(pipeline.Hook{
		Name:     "cache_write",
		Owner:    "cache",
		Phase:    pipeline.PhaseResponseDone,
		Priority: 80,
		Fn: func(snap *pipeline.ResponseSnapshot) error {
			if !decision.cacheable {
				if finishLeader != nil {
					finishLeader(nil, true)
				}
				return nil
			}
			body, capped := snap.Body()
			if capped || int64(len(body)) > c.maxEntry.Load() || int64(len(body)) > c.maxTotal.Load() {
				if finishLeader != nil {
					finishLeader(nil, false)
				}
				return nil
			}
			bodyCopy := make([]byte, len(body))
			copy(bodyCopy, body)

			now := c.now()
			expiresAt := now.Add(decision.ttl)
			e := &entry{
				key:        key,
				host:       host,
				header:     cachedHeaders,
				body:       bodyCopy,
				status:     snap.Status(),
				storedAt:   now,
				expiresAt:  expiresAt,
				staleUntil: expiresAt.Add(decision.swr),
				originAge:  decision.originAge,
				size:       int64(len(bodyCopy)),
				isDynamic:  decision.isDynamic,
			}
			c.put(e)
			if finishLeader != nil {
				finishLeader(e, false)
			}
			return nil
		},
	})

	next.ServeHTTP(w, r)
}

func captureLimit(maxEntry int64) int {
	if maxEntry >= math.MaxInt-1 {
		return math.MaxInt
	}
	return int(maxEntry) + 1
}

// evaluateResponse determines whether a response is safe and eligible to cache,
// along with its effective TTL and stale-while-revalidate window.
func (c *Cache) evaluateResponse(
	status int,
	h http.Header,
	reqPath, encNorm string,
	policy *Policy,
	reqAuth bool,
) cacheDecision {
	if status != http.StatusOK {
		return cacheDecision{}
	}

	ct := h.Get("Content-Type")
	if myhttp.IsSSEContentType(ct) {
		return cacheDecision{evictOnNonCacheable: true}
	}

	// Never cache responses carrying Set-Cookie.
	if len(h.Values("Set-Cookie")) > 0 {
		return cacheDecision{evictOnNonCacheable: true}
	}

	// Respect Vary: never cache Vary: *, Vary: Cookie, or Vary: Authorization.
	if hasUncacheableVary(h) {
		return cacheDecision{evictOnNonCacheable: true}
	}

	// Combine ALL Cache-Control header lines fail-closed.
	dir := parseCacheControlValues(h.Values("Cache-Control"))
	if dir.noStore || dir.private {
		return cacheDecision{evictOnNonCacheable: true}
	}

	// Reject known oversized bodies before allocating any capture buffer.
	if clStr := strings.TrimSpace(h.Get("Content-Length")); clStr != "" {
		if cl, err := strconv.ParseInt(clStr, 10, 64); err == nil {
			if cl < 0 || cl > c.maxEntry.Load() || cl > c.maxTotal.Load() {
				return cacheDecision{}
			}
		}
	}

	// Prevent Content-Encoding poisoning across clients.
	ce := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	if ce != "" && ce != encIdentity && ce != encGzip {
		return cacheDecision{}
	}
	if ce == encGzip && encNorm != encGzip {
		return cacheDecision{}
	}

	var rule *PathRule
	if policy != nil && len(policy.PathRules) > 0 {
		rule = matchPathRule(reqPath, cleanRequestPath(reqPath), policy.PathRules)
		if rule != nil && rule.Bypass {
			return cacheDecision{evictOnNonCacheable: true}
		}
	}

	kind := classifyContentType(ct)
	var (
		isDynamic bool
		ttl       time.Duration
	)

	explicitZeroFreshness := (dir.hasSMaxAge && dir.sMaxAge == 0) || (dir.hasMaxAge && dir.maxAge == 0)

	switch kind {
	case kindStatic:
		if dir.noCache || explicitZeroFreshness {
			return cacheDecision{}
		}
		// Never cache responses to authenticated requests unless the origin
		// explicitly declares Cache-Control: public.
		if reqAuth && !dir.public {
			return cacheDecision{}
		}
		switch {
		case rule != nil && rule.TTL > 0:
			ttl = rule.TTL
		case dir.hasSMaxAge:
			if dir.sMaxAge <= 0 {
				return cacheDecision{}
			}
			ttl = time.Duration(dir.sMaxAge) * time.Second
		case dir.public && dir.maxAge > 0:
			ttl = time.Duration(dir.maxAge) * time.Second
		default:
			return cacheDecision{}
		}

	case kindHTML, kindJSON:
		isDynamic = true
		if reqAuth || policy == nil {
			return cacheDecision{}
		}
		if kind == kindHTML && !policy.CacheUnauthHTML {
			return cacheDecision{}
		}
		if kind == kindJSON && !policy.CacheUnauthJSON {
			return cacheDecision{}
		}
		if dir.noCache || explicitZeroFreshness {
			return cacheDecision{}
		}
		switch {
		case rule != nil && rule.TTL > 0:
			ttl = rule.TTL
		case dir.hasSMaxAge:
			if dir.sMaxAge <= 0 {
				return cacheDecision{}
			}
			ttl = time.Duration(dir.sMaxAge) * time.Second
		case dir.hasMaxAge:
			if dir.maxAge <= 0 {
				return cacheDecision{}
			}
			ttl = time.Duration(dir.maxAge) * time.Second
		case policy.DefaultUnauthTTL > 0:
			ttl = policy.DefaultUnauthTTL
		default:
			return cacheDecision{}
		}

	default:
		return cacheDecision{}
	}

	var swr time.Duration
	switch {
	case dir.hasSWR:
		swr = time.Duration(dir.swr) * time.Second
	case rule != nil && rule.StaleWhileRevalidate > 0:
		swr = rule.StaleWhileRevalidate
	case policy != nil && policy.StaleWhileRevalidate > 0:
		swr = policy.StaleWhileRevalidate
	}

	var originAge int64
	if ageStr := strings.TrimSpace(h.Get("Age")); ageStr != "" {
		if v, err := strconv.ParseInt(ageStr, 10, 64); err == nil && v > 0 {
			originAge = v
		}
	}

	return cacheDecision{
		cacheable: true,
		isDynamic: isDynamic,
		ttl:       ttl,
		swr:       swr,
		originAge: originAge,
	}
}

func (c *Cache) serveFromCache(w http.ResponseWriter, e *entry, status string) {
	h := w.Header()
	for k, vals := range e.header {
		cp := make([]string, len(vals))
		copy(cp, vals)
		h[k] = cp
	}
	elapsed := int64(c.now().Sub(e.storedAt).Seconds())
	if elapsed < 0 {
		elapsed = 0
	}
	h.Set("Age", strconv.FormatInt(e.originAge+elapsed, 10))
	h.Set(headerCacheStatus, status)
	h.Set("Content-Length", strconv.FormatInt(int64(len(e.body)), 10))
	w.WriteHeader(e.status)
	_, _ = w.Write(e.body)
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func cloneCacheableHeaders(h http.Header) http.Header {
	cloned := h.Clone()
	cloned.Del("Set-Cookie")
	cloned.Del(headerCacheStatus)
	cloned.Del("Age")
	for _, k := range hopByHopHeaders {
		cloned.Del(k)
	}
	return cloned
}

// cacheHostPort appends a non-standard listener/Host port (e.g. :8448) to the
// canonical host so extra-port listeners never share cache keys with :443.
func cacheHostPort(host string, r *http.Request) string {
	var port string
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && addr != nil {
		if _, p, err := net.SplitHostPort(addr.String()); err == nil {
			port = p
		}
	}
	if port == "" {
		if _, p, err := net.SplitHostPort(r.Host); err == nil {
			port = p
		}
	}
	if port == "" || port == "443" || port == "80" {
		return host
	}
	return host + ":" + port
}

// buildCleanRevalidateRequest builds a minimal, unauthenticated background GET
// request carrying ONLY keyed request headers so unkeyed client headers cannot
// poison stale-while-revalidate refreshes.
func buildCleanRevalidateRequest(ctx context.Context, r *http.Request, encNorm string) *http.Request {
	u := &url.URL{
		Scheme:   r.URL.Scheme,
		Host:     r.URL.Host,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	bgReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		bgReq = r.Clone(ctx)
		bgReq.Body = http.NoBody
		bgReq.ContentLength = 0
		bgReq.Header = make(http.Header)
	}
	bgReq.Host = r.Host
	if encNorm == encGzip {
		bgReq.Header.Set("Accept-Encoding", encGzip)
	}
	if acc := r.Header.Get("Accept"); acc != "" {
		bgReq.Header.Set("Accept", acc)
	}
	if orig := r.Header.Get("Origin"); orig != "" {
		bgReq.Header.Set("Origin", orig)
	}
	return bgReq
}

// triggerRevalidate launches at most one background refresh for key when a
// stale entry is served within its stale-while-revalidate window.
func (c *Cache) triggerRevalidate(key, host string, r *http.Request, encNorm string, policy *Policy, next http.Handler) {
	select {
	case c.revalSem <- struct{}{}:
	default:
		// Global background revalidation concurrency cap reached.
		return
	}

	c.revalMu.Lock()
	if _, exists := c.revalidating[key]; exists {
		c.revalMu.Unlock()
		<-c.revalSem
		return
	}
	c.revalidating[key] = struct{}{}
	c.revalMu.Unlock()

	ctx, cancel := context.WithTimeout(c.bgCtx, c.revalidateTimeout)
	bgReq := buildCleanRevalidateRequest(ctx, r, encNorm)

	c.bgWG.Add(1)
	go func() {
		defer func() { <-c.revalSem }()
		defer c.bgWG.Done()
		defer cancel()
		defer func() {
			c.revalMu.Lock()
			delete(c.revalidating, key)
			c.revalMu.Unlock()
		}()
		defer func() {
			_ = recover()
		}()

		bw := &bgRevalidateWriter{
			cache:   c,
			reqPath: bgReq.URL.Path,
			encNorm: encNorm,
			policy:  policy,
			header:  make(http.Header),
		}
		next.ServeHTTP(bw, bgReq)

		if !bw.wroteHeader {
			return
		}
		if !bw.decision.cacheable {
			if bw.decision.evictOnNonCacheable {
				c.deleteKey(key)
			}
			return
		}
		if bw.overflow || int64(len(bw.buf)) > c.maxEntry.Load() || int64(len(bw.buf)) > c.maxTotal.Load() {
			return
		}

		now := c.now()
		expiresAt := now.Add(bw.decision.ttl)
		c.put(&entry{
			key:        key,
			host:       host,
			header:     bw.cachedHeaders,
			body:       bw.buf,
			status:     bw.status,
			storedAt:   now,
			expiresAt:  expiresAt,
			staleUntil: expiresAt.Add(bw.decision.swr),
			originAge:  bw.decision.originAge,
			size:       int64(len(bw.buf)),
			isDynamic:  bw.decision.isDynamic,
		})
	}()
}

// bgRevalidateWriter captures a cacheable background SWR response while
// immediately discarding bytes for non-cacheable or oversized responses.
type bgRevalidateWriter struct {
	cache         *Cache
	reqPath       string
	encNorm       string
	policy        *Policy
	header        http.Header
	cachedHeaders http.Header
	decision      cacheDecision
	status        int
	wroteHeader   bool
	abort         bool
	overflow      bool
	buf           []byte
}

func (w *bgRevalidateWriter) Header() http.Header {
	return w.header
}

func (w *bgRevalidateWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.status = code
	w.decision = w.cache.evaluateResponse(code, w.header, w.reqPath, w.encNorm, w.policy, false)
	if !w.decision.cacheable {
		w.abort = true
		return
	}
	w.cachedHeaders = cloneCacheableHeaders(w.header)
}

func (w *bgRevalidateWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.abort || w.overflow || len(p) == 0 {
		return len(p), nil
	}
	if int64(len(w.buf))+int64(len(p)) > w.cache.maxEntry.Load() {
		w.overflow = true
		w.buf = nil
		return len(p), nil
	}
	w.buf = append(w.buf, p...)
	return len(p), nil
}

func (w *bgRevalidateWriter) Flush() {}
