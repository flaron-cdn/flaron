package cors

import (
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	MaxRulesPerDomain    = 32
	MaxOriginsPerRule    = 64
	MaxMethodsPerRule    = 16
	MaxHeadersPerRule    = 64
	MaxAgeSecondsLimit   = 86400
	DefaultMaxAgeSeconds = 3600
)

func isTokenChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func isHTTPToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTokenChar(s[i]) {
			return false
		}
	}
	return true
}

func isValidControlFree(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func isValidPathPrefix(p string) bool {
	if p == "" {
		return true
	}
	if !isValidControlFree(p) || strings.ContainsAny(p, " \t\\") || strings.Contains(p, "..") {
		return false
	}
	return strings.HasPrefix(p, "/")
}

func normalizeOriginPattern(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("origin must not be empty")
	}
	if s == "*" {
		return "*", nil
	}
	if strings.EqualFold(s, "null") {
		return "", fmt.Errorf("origin 'null' is not allowed")
	}
	if !isValidControlFree(s) || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("origin %q contains invalid characters", s)
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid origin %q: %w", s, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("origin %q must use http or https scheme", s)
	}
	if u.User != nil {
		return "", fmt.Errorf("origin %q must not contain userinfo", s)
	}
	if u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("origin %q must not contain path, query, or fragment", s)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("origin %q missing host", s)
	}
	if strings.Contains(host, "*") {
		if !strings.HasPrefix(host, "*.") || strings.Count(host, "*") != 1 {
			return "", fmt.Errorf("origin wildcard %q must be of form scheme://*.domain", s)
		}
		suffix := strings.TrimPrefix(host, "*.")
		if suffix == "" || !strings.Contains(suffix, ".") || strings.HasPrefix(suffix, ".") || strings.HasSuffix(suffix, ".") || strings.Contains(suffix, "..") {
			return "", fmt.Errorf("origin wildcard %q must specify a multi-label suffix", s)
		}
	}
	port := u.Port()
	if port != "" {
		pn, err := strconv.Atoi(port)
		if err != nil || pn < 1 || pn > 65535 {
			return "", fmt.Errorf("origin %q has invalid port %q", s, port)
		}
	}
	isIPv6 := strings.Contains(host, ":")
	formattedHost := host
	if isIPv6 {
		formattedHost = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + formattedHost + ":" + port, nil
	}
	return scheme + "://" + formattedHost, nil
}

func parseConcreteOrigin(raw string) (scheme, host, port string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" || strings.EqualFold(s, "null") {
		return "", "", "", false
	}
	if !isValidControlFree(s) || strings.ContainsAny(s, " \t\r\n") {
		return "", "", "", false
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", "", false
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", "", false
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", "", false
	}
	host = strings.ToLower(u.Hostname())
	if host == "" || strings.Contains(host, "*") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", "", "", false
	}
	port = u.Port()
	if port != "" {
		pn, err := strconv.Atoi(port)
		if err != nil || pn < 1 || pn > 65535 {
			return "", "", "", false
		}
	}
	return scheme, host, port, true
}

// ValidatePolicy validates a DomainCORSPolicy against Fetch/CORS security rules.
func ValidatePolicy(p *pb.DomainCORSPolicy) error {
	if p == nil {
		return nil
	}
	if len(p.Rules) > MaxRulesPerDomain {
		return fmt.Errorf("cors policy exceeds maximum of %d rules", MaxRulesPerDomain)
	}
	for i, r := range p.Rules {
		if r == nil {
			continue
		}
		if !isValidPathPrefix(r.PathPrefix) {
			return fmt.Errorf("cors rule %d has invalid path_prefix %q", i, r.PathPrefix)
		}
		if len(r.AllowOrigins) > MaxOriginsPerRule {
			return fmt.Errorf("cors rule %d exceeds maximum of %d allow_origins", i, MaxOriginsPerRule)
		}
		if len(r.AllowMethods) > MaxMethodsPerRule {
			return fmt.Errorf("cors rule %d exceeds maximum of %d allow_methods", i, MaxMethodsPerRule)
		}
		if len(r.AllowHeaders) > MaxHeadersPerRule {
			return fmt.Errorf("cors rule %d exceeds maximum of %d allow_headers", i, MaxHeadersPerRule)
		}
		if len(r.ExposeHeaders) > MaxHeadersPerRule {
			return fmt.Errorf("cors rule %d exceeds maximum of %d expose_headers", i, MaxHeadersPerRule)
		}
		if r.MaxAgeSeconds < 0 || r.MaxAgeSeconds > MaxAgeSecondsLimit {
			return fmt.Errorf("cors rule %d max_age_seconds must be between 0 and %d", i, MaxAgeSecondsLimit)
		}
		hasWildcardOrigin := false
		for _, o := range r.AllowOrigins {
			norm, err := normalizeOriginPattern(o)
			if err != nil {
				return fmt.Errorf("cors rule %d: %w", i, err)
			}
			if norm == "*" {
				hasWildcardOrigin = true
			}
		}
		if r.AllowCredentials && hasWildcardOrigin {
			return fmt.Errorf("cors rule %d cannot combine allow_credentials with wildcard origin '*'", i)
		}
		for _, m := range r.AllowMethods {
			mm := strings.ToUpper(strings.TrimSpace(m))
			if mm == "*" || !isHTTPToken(mm) {
				return fmt.Errorf("cors rule %d has invalid method %q", i, m)
			}
		}
		for _, h := range r.AllowHeaders {
			hh := strings.TrimSpace(h)
			if hh == "*" {
				if r.AllowCredentials {
					return fmt.Errorf("cors rule %d cannot combine allow_credentials with wildcard allow_headers '*'", i)
				}
				continue
			}
			if !isHTTPToken(hh) {
				return fmt.Errorf("cors rule %d has invalid allow_header %q", i, h)
			}
		}
		for _, h := range r.ExposeHeaders {
			hh := strings.TrimSpace(h)
			if hh == "*" || !isHTTPToken(hh) {
				return fmt.Errorf("cors rule %d has invalid expose_header %q", i, h)
			}
		}
	}
	return nil
}

// NormalizePolicy returns a sanitized, deduplicated copy of p with deterministic rule IDs.
func NormalizePolicy(p *pb.DomainCORSPolicy) *pb.DomainCORSPolicy {
	if p == nil {
		return nil
	}
	out := &pb.DomainCORSPolicy{
		Enabled:      p.Enabled,
		LearningMode: p.LearningMode,
		Rules:        make([]*pb.CORSRule, 0, len(p.Rules)),
	}
	usedIDs := make(map[string]struct{}, len(p.Rules))
	for idx, r := range p.Rules {
		if r == nil {
			continue
		}
		prefix := strings.TrimSpace(r.PathPrefix)
		if prefix == "" {
			prefix = "/"
		}
		id := strings.TrimSpace(r.Id)
		if id == "" {
			id = fmt.Sprintf("rule-%d", idx+1)
		}
		baseID := id
		for n := 2; ; n++ {
			if _, dup := usedIDs[id]; !dup {
				break
			}
			id = fmt.Sprintf("%s-%d", baseID, n)
		}
		usedIDs[id] = struct{}{}

		origins := dedupNormalizedOrigins(r.AllowOrigins)
		methods := dedupUpperTokens(r.AllowMethods)
		allowHeaders := dedupLowerPreserveTokens(r.AllowHeaders)
		exposeHeaders := dedupLowerPreserveTokens(r.ExposeHeaders)
		maxAge := r.MaxAgeSeconds
		if maxAge < 0 {
			maxAge = 0
		}
		if maxAge > MaxAgeSecondsLimit {
			maxAge = MaxAgeSecondsLimit
		}
		out.Rules = append(out.Rules, &pb.CORSRule{
			Id:                 id,
			PathPrefix:         prefix,
			AllowOrigins:       origins,
			AllowMethods:       methods,
			AllowHeaders:       allowHeaders,
			ExposeHeaders:      exposeHeaders,
			AllowCredentials:   r.AllowCredentials,
			MaxAgeSeconds:      maxAge,
			HandlePreflight:    r.HandlePreflight,
			InjectOnEdgeErrors: r.InjectOnEdgeErrors,
		})
	}
	return out
}

func dedupNormalizedOrigins(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		norm, err := normalizeOriginPattern(raw)
		if err != nil {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

func dedupUpperTokens(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		t := strings.ToUpper(strings.TrimSpace(raw))
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func dedupLowerPreserveTokens(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		key := strings.ToLower(t)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, t)
	}
	return out
}

// MatchRule returns the rule with the longest matching PathPrefix for reqPath.
func MatchRule(reqPath string, rules []*pb.CORSRule) *pb.CORSRule {
	if len(rules) == 0 {
		return nil
	}
	if !isValidControlFree(reqPath) || strings.ContainsRune(reqPath, '\\') {
		return nil
	}
	reqPath = path.Clean("/" + reqPath)
	var best *pb.CORSRule
	bestLen := -1
	for _, r := range rules {
		if r == nil {
			continue
		}
		prefix := r.PathPrefix
		if prefix == "" {
			prefix = "/"
		}
		if !pathMatchesPrefix(reqPath, prefix) {
			continue
		}
		if len(prefix) > bestLen {
			best = r
			bestLen = len(prefix)
		}
	}
	return best
}

func pathMatchesPrefix(reqPath, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(reqPath, "/")
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(reqPath, prefix) || reqPath == strings.TrimSuffix(prefix, "/")
	}
	return reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")
}

// MatchOrigin validates reqOrigin against allowed origin patterns.
// Returns the Access-Control-Allow-Origin header value to emit and true if matched.
func MatchOrigin(reqOrigin string, allowed []string, allowCredentials bool) (string, bool) {
	reqScheme, reqHost, reqPort, ok := parseConcreteOrigin(reqOrigin)
	if !ok {
		return "", false
	}
	formattedReq := reqScheme + "://" + formatOriginHost(reqHost, reqPort)

	for _, raw := range allowed {
		pat := strings.TrimSpace(raw)
		if pat == "*" {
			if allowCredentials {
				continue
			}
			return "*", true
		}
		normPat, err := normalizeOriginPattern(pat)
		if err != nil {
			continue
		}
		u, err := url.Parse(normPat)
		if err != nil {
			continue
		}
		patScheme := strings.ToLower(u.Scheme)
		patHost := strings.ToLower(u.Hostname())
		patPort := u.Port()
		if patScheme != reqScheme || patPort != reqPort {
			continue
		}
		if strings.HasPrefix(patHost, "*.") {
			suffix := strings.TrimPrefix(patHost, "*.")
			// Require a non-empty subdomain label immediately before ".suffix".
			if strings.HasSuffix(reqHost, "."+suffix) && len(reqHost) > len(suffix)+1 {
				return formattedReq, true
			}
			continue
		}
		if patHost == reqHost {
			return formattedReq, true
		}
	}
	return "", false
}

func formatOriginHost(host, port string) string {
	h := host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if port != "" {
		return h + ":" + port
	}
	return h
}

// MethodsAllowed reports whether reqMethod is permitted by allowed.
func MethodsAllowed(reqMethod string, allowed []string) bool {
	want := strings.ToUpper(strings.TrimSpace(reqMethod))
	if want == "" || !isHTTPToken(want) {
		return false
	}
	for _, m := range allowed {
		if strings.ToUpper(strings.TrimSpace(m)) == want {
			return true
		}
	}
	return false
}

// HeadersAllowed reports whether every header name in the comma-separated
// Access-Control-Request-Headers value is allowed by allowed.
func HeadersAllowed(reqHeadersHeader string, allowed []string, allowCredentials bool) bool {
	if strings.TrimSpace(reqHeadersHeader) == "" {
		return true
	}
	allowSet := make(map[string]struct{}, len(allowed))
	wildcard := false
	for _, h := range allowed {
		hh := strings.ToLower(strings.TrimSpace(h))
		if hh == "" {
			continue
		}
		if hh == "*" && !allowCredentials {
			wildcard = true
			continue
		}
		allowSet[hh] = struct{}{}
	}
	if wildcard {
		return true
	}
	for _, part := range strings.Split(reqHeadersHeader, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		if _, ok := allowSet[name]; !ok {
			return false
		}
	}
	return true
}
