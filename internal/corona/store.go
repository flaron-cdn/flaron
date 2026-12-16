package corona

import (
	"strings"
	"sync"
	"sync/atomic"
)

// FlareStore holds the in-memory registry of deployed flares, fed by Raft FSM.
// Route matching is domain-scoped: each domain has an ordered list of flare routes.
type FlareStore struct {
	mu     sync.RWMutex
	flares map[string]*FlareConfig // keyed by flare name
	routes atomic.Pointer[routeIndex]
}

// routeIndex is a pre-built lookup structure for fast route matching.
type routeIndex struct {
	// domainRoutes maps domain -> sorted list of (route, flare name) by priority
	domainRoutes map[string][]routeEntry
}

type routeEntry struct {
	route     FlareRoute
	flareName string
}

// NewFlareStore creates an empty flare store.
func NewFlareStore() *FlareStore {
	s := &FlareStore{
		flares: make(map[string]*FlareConfig),
	}
	s.routes.Store(&routeIndex{domainRoutes: make(map[string][]routeEntry)})
	return s
}

// SetFlare registers or updates a flare config.
func (s *FlareStore) SetFlare(cfg *FlareConfig) {
	s.mu.Lock()
	s.flares[cfg.Name] = cfg
	s.rebuildIndex()
	s.mu.Unlock()
}

// DeleteFlare removes a flare by name.
func (s *FlareStore) DeleteFlare(name string) {
	s.mu.Lock()
	delete(s.flares, name)
	s.rebuildIndex()
	s.mu.Unlock()
}

// GetFlare returns a flare config by name.
func (s *FlareStore) GetFlare(name string) (*FlareConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg, ok := s.flares[name]
	return cfg, ok
}

// ListFlares returns all flare configs.
func (s *FlareStore) ListFlares() []*FlareConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*FlareConfig, 0, len(s.flares))
	for _, cfg := range s.flares {
		result = append(result, cfg)
	}
	return result
}

// ListFlaresForDomain returns flares bound to a specific domain.
func (s *FlareStore) ListFlaresForDomain(domain string) []*FlareConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []*FlareConfig
	for _, cfg := range s.flares {
		if cfg.Domain == domain {
			result = append(result, cfg)
		}
	}
	return result
}

// MatchRoute finds the best-matching flare for a domain+path+method combination.
// Returns nil if no flare matches.
func (s *FlareStore) MatchRoute(domain, path, method string) *FlareConfig {
	idx := s.routes.Load()
	entries := idx.domainRoutes[domain]

	var bestMatch *FlareConfig
	bestLen := -1

	for _, entry := range entries {
		cfg, ok := s.getFlareUnlocked(entry.flareName)
		if !ok || !cfg.Enabled {
			continue
		}

		if entry.route.Method != "*" && !strings.EqualFold(entry.route.Method, method) {
			continue
		}

		matchLen := matchPath(entry.route.Path, path)
		if matchLen < 0 {
			continue
		}

		// Longest prefix match wins, then priority tiebreak
		if matchLen > bestLen || (matchLen == bestLen && (bestMatch == nil || entry.route.Priority < bestMatch.Routes[0].Priority)) {
			bestMatch = cfg
			bestLen = matchLen
		}
	}

	return bestMatch
}

func (s *FlareStore) getFlareUnlocked(name string) (*FlareConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg, ok := s.flares[name]
	return cfg, ok
}

// rebuildIndex rebuilds the route index from current flare state.
// Must be called under write lock.
func (s *FlareStore) rebuildIndex() {
	idx := &routeIndex{
		domainRoutes: make(map[string][]routeEntry),
	}

	for _, cfg := range s.flares {
		if !cfg.Enabled {
			continue
		}
		for _, route := range cfg.Routes {
			idx.domainRoutes[cfg.Domain] = append(idx.domainRoutes[cfg.Domain], routeEntry{
				route:     route,
				flareName: cfg.Name,
			})
		}
	}

	// Sort each domain's routes by priority (lower = higher priority)
	for domain := range idx.domainRoutes {
		entries := idx.domainRoutes[domain]
		sortRouteEntries(entries)
		idx.domainRoutes[domain] = entries
	}

	s.routes.Store(idx)
}

// matchPath checks if a route pattern matches the request path.
// Returns the match length (for longest-prefix-wins), or -1 for no match.
func matchPath(pattern, path string) int {
	if pattern == "/*" || pattern == "/**" {
		return 1 // catch-all matches everything
	}

	if pattern == path {
		return len(pattern) // exact match
	}

	// Wildcard suffix: "/api/*" matches "/api/foo" and "/api/foo/bar"
	if strings.HasSuffix(pattern, "/*") {
		prefix := pattern[:len(pattern)-2]
		if strings.HasPrefix(path, prefix+"/") || path == prefix {
			return len(prefix)
		}
	}

	// Prefix match: "/api/" matches "/api/anything"
	if strings.HasSuffix(pattern, "/") && strings.HasPrefix(path, pattern) {
		return len(pattern)
	}

	return -1
}

func sortRouteEntries(entries []routeEntry) {
	// Insertion sort — route lists are small (typically < 20 entries)
	for i := 1; i < len(entries); i++ {
		key := entries[i]
		j := i - 1
		for j >= 0 && entries[j].route.Priority > key.route.Priority {
			entries[j+1] = entries[j]
			j--
		}
		entries[j+1] = key
	}
}
