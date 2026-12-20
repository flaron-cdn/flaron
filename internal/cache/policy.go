package cache

import (
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"time"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

// DefaultBypassPathPrefixes are generic sensitive prefixes bypassed by default
// to protect edge control-plane and common authentication endpoints.
// Domain-specific exclusions (such as federation or application-specific paths)
// are configured per domain via Policy.BypassPathPrefixes.
var DefaultBypassPathPrefixes = []string{
	"/.edge/",
	"/auth/",
	"/login",
	"/oauth/",
}

// authCookieNames are cookie names (lowercased) that indicate an authenticated
// user session. Requests carrying any of these cookies must never cache or be
// served cached dynamic HTML/JSON responses.
var authCookieNames = map[string]bool{
	"jwt":                              true,
	"remember_token":                   true,
	"session":                          true,
	"sessionid":                        true,
	"session_id":                       true,
	"sid":                              true,
	"phpsessid":                        true,
	"jsessionid":                       true,
	"connect.sid":                      true,
	"asp.net_sessionid":                true,
	"aspsessionid":                     true,
	"csrftoken":                        true,
	"csrf_token":                       true,
	"next-auth.session-token":          true,
	"__secure-next-auth.session-token": true,
	"rack.session":                     true,
	"_rails_session":                   true,
	"laravel_session":                  true,
	"django_session":                   true,
	"auth_token":                       true,
	"access_token":                     true,
	"refresh_token":                    true,
	"id_token":                         true,
	"__host-session":                   true,
	"__host-flaron-auth":               true,
	"__host-flaron-halo":               true,
	"__host-halo":                      true,
	"halo_session":                     true,
	"flaron_halo":                      true,
}

// authCookieSubstrings catch common framework/app session and auth cookie names
// (e.g. wordpress_logged_in_*, authjs.session-token) while explicitly excluding
// Flaron's own PoW clearance cookie (__host-flaron-clearance).
var authCookieSubstrings = []string{
	"sess",
	"auth",
	"token",
	"jwt",
	"login",
	"logged_in",
}

// AuthChecker reports whether a request is authenticated (for example,
// verified by internal/shield). Kept as a function type so internal/cache
// never imports internal/shield directly.
type AuthChecker func(*http.Request) bool

// PathRule defines a per-path-prefix TTL / SWR override or bypass rule.
// Longest matching PathPrefix wins.
type PathRule struct {
	PathPrefix           string
	TTL                  time.Duration
	StaleWhileRevalidate time.Duration
	Bypass               bool
}

// Policy defines per-domain edge caching behavior.
type Policy struct {
	CacheUnauthHTML      bool
	CacheUnauthJSON      bool
	DefaultUnauthTTL     time.Duration
	StaleWhileRevalidate time.Duration
	BypassPathPrefixes   []string
	PathRules            []PathRule
	AuthCookieNames      []string
}

// DefaultPolicy returns a safe default Policy with dynamic HTML/JSON caching
// disabled and DefaultBypassPathPrefixes populated.
func DefaultPolicy() *Policy {
	prefixes := make([]string, len(DefaultBypassPathPrefixes))
	copy(prefixes, DefaultBypassPathPrefixes)
	return &Policy{
		BypassPathPrefixes: prefixes,
	}
}

func clonePolicy(p *Policy) *Policy {
	if p == nil {
		return nil
	}
	cp := *p
	if len(p.BypassPathPrefixes) > 0 {
		cp.BypassPathPrefixes = make([]string, len(p.BypassPathPrefixes))
		copy(cp.BypassPathPrefixes, p.BypassPathPrefixes)
	}
	if len(p.PathRules) > 0 {
		cp.PathRules = make([]PathRule, len(p.PathRules))
		copy(cp.PathRules, p.PathRules)
	}
	if len(p.AuthCookieNames) > 0 {
		cp.AuthCookieNames = make([]string, len(p.AuthCookieNames))
		copy(cp.AuthCookieNames, p.AuthCookieNames)
	}
	return &cp
}

// PolicyStore holds per-domain caching policies using atomic.Pointer for
// zero-lock reads on the hot request path. Safe for concurrent reads and writes.
type PolicyStore struct {
	policies atomic.Pointer[map[string]*Policy]
}

// NewPolicyStore constructs an empty PolicyStore.
func NewPolicyStore() *PolicyStore {
	s := &PolicyStore{}
	empty := make(map[string]*Policy)
	s.policies.Store(&empty)
	return s
}

func normalizeDomainKey(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(myhttp.StripPort(domain))), ".")
}

// Get returns the Policy for a domain. Zero-lock read.
func (s *PolicyStore) Get(domain string) (*Policy, bool) {
	if s == nil {
		return nil, false
	}
	key := normalizeDomainKey(domain)
	if key == "" {
		return nil, false
	}
	m := s.policies.Load()
	if p, ok := (*m)[key]; ok {
		return p, true
	}
	if !strings.HasPrefix(key, "*.") {
		if idx := strings.IndexByte(key, '.'); idx > 0 && idx+1 < len(key) {
			parent := key[idx+1:]
			if strings.Contains(parent, ".") {
				if p, ok := (*m)["*."+parent]; ok {
					return p, true
				}
			}
		}
	}
	return nil, false
}

// Set updates or removes a domain's Policy. A nil policy removes the entry.
func (s *PolicyStore) Set(domain string, policy *Policy) {
	if s == nil {
		return
	}
	key := normalizeDomainKey(domain)
	cloned := clonePolicy(policy)
	for {
		old := s.policies.Load()
		var next map[string]*Policy
		if cloned == nil {
			if _, ok := (*old)[key]; !ok {
				return
			}
			next = make(map[string]*Policy, len(*old))
			for k, v := range *old {
				if k != key {
					next[k] = v
				}
			}
		} else {
			next = make(map[string]*Policy, len(*old)+1)
			for k, v := range *old {
				next[k] = v
			}
			next[key] = cloned
		}
		if s.policies.CompareAndSwap(old, &next) {
			return
		}
	}
}

// Sync updates or removes a domain's Policy (alias for Set matching FSM callbacks).
func (s *PolicyStore) Sync(domain string, policy *Policy) {
	s.Set(domain, policy)
}

// Delete removes a domain's Policy from the store.
func (s *PolicyStore) Delete(domain string) {
	s.Set(domain, nil)
}

// cleanRequestPath canonicalizes backslashes, strips semicolon path/matrix
// parameters (e.g. /auth;v=1/profile -> /auth/profile), and cleans dot-segments.
func cleanRequestPath(reqPath string) string {
	s := strings.ReplaceAll(reqPath, "\\", "/")
	segs := strings.Split(s, "/")
	for i, seg := range segs {
		if idx := strings.IndexByte(seg, ';'); idx >= 0 {
			segs[i] = seg[:idx]
		}
	}
	cleaned := path.Clean(strings.Join(segs, "/"))
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

// shouldBypassPath checks whether reqPath matches any default bypass prefix,
// any policy-configured bypass prefix, or a bypass PathRule. Both the raw path
// and its cleaned form are checked to prevent traversal bypasses (e.g. //auth/).
func shouldBypassPath(reqPath string, policy *Policy) bool {
	cleaned := cleanRequestPath(reqPath)

	if matchesAnyPrefix(reqPath, cleaned, DefaultBypassPathPrefixes) {
		return true
	}
	if policy != nil {
		if matchesAnyPrefix(reqPath, cleaned, policy.BypassPathPrefixes) {
			return true
		}
		if rule := matchPathRule(reqPath, cleaned, policy.PathRules); rule != nil && rule.Bypass {
			return true
		}
	}
	return false
}

func matchesAnyPrefix(rawPath, cleanPath string, prefixes []string) bool {
	for _, p := range prefixes {
		if p == "" {
			continue
		}
		if matchSinglePrefix(rawPath, p) || matchSinglePrefix(cleanPath, p) {
			return true
		}
	}
	return false
}

func matchSinglePrefix(reqPath, prefix string) bool {
	rp := strings.ToLower(reqPath)
	p := strings.ToLower(prefix)
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(rp, p) || rp+"/" == p
	}
	return rp == p || strings.HasPrefix(rp, p+"/") || strings.HasPrefix(rp, p)
}

// matchPathRule returns the longest-prefix matching PathRule, or nil if none match.
func matchPathRule(rawPath, cleanPath string, rules []PathRule) *PathRule {
	var best *PathRule
	bestLen := -1
	for i := range rules {
		p := rules[i].PathPrefix
		if p == "" {
			continue
		}
		if (matchSinglePrefix(rawPath, p) || matchSinglePrefix(cleanPath, p)) && len(p) > bestLen {
			best = &rules[i]
			bestLen = len(p)
		}
	}
	return best
}

// hasAuthorizationHeader reports whether the request includes any Authorization header.
func hasAuthorizationHeader(r *http.Request) bool {
	for _, v := range r.Header.Values("Authorization") {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// hasAuthCookie reports whether the request carries any built-in auth/session
// cookie or any additional domain-configured AuthCookieNames.
// Flaron's own PoW clearance cookie (__Host-flaron-clearance) is never treated
// as user authentication.
func hasAuthCookie(r *http.Request, policy *Policy) bool {
	for _, c := range r.Cookies() {
		name := strings.ToLower(strings.TrimSpace(c.Name))
		if name == "" || name == "__host-flaron-clearance" {
			continue
		}
		if authCookieNames[name] {
			return true
		}
		for _, sub := range authCookieSubstrings {
			if strings.Contains(name, sub) {
				return true
			}
		}
		if policy != nil {
			for _, extra := range policy.AuthCookieNames {
				if extra != "" && strings.EqualFold(name, strings.TrimSpace(extra)) {
					return true
				}
			}
		}
	}
	return false
}
