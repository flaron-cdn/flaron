package shield

import (
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
)

// metaCrawlerIPv6Prefix matches Meta's public crawler IPv6 netblock so stealth
// Meta crawlers spoofing mainstream browser UAs are still caught under DropAIScrapers.
var metaCrawlerIPv6Prefix = netip.MustParsePrefix("2a03:2880::/29")

// defaultAIScraperUAs contains generic, well-known AI training/scraping crawler tokens
// matched case-insensitively when DropAIScrapers is enabled.
var defaultAIScraperUAs = []string{
	"gptbot",
	"chatgpt-user",
	"oai-searchbot",
	"claudebot",
	"claude-web",
	"claude-searchbot",
	"claude-user",
	"anthropic-ai",
	"bytespider",
	"bytedance",
	"tiktokspider",
	"ccbot",
	"cohere-ai",
	"google-extended",
	"applebot-extended",
	"meta-externalagent",
	"meta-webindexer",
	"meta-externalfetcher",
	"facebookbot",
	"perplexitybot",
	"perplexity-user",
	"mistralai-user",
	"deepseekbot",
	"duckassistbot",
	"timpibot",
	"webzio-extended",
	"img2dataset",
	"omgili",
	"petalbot",
	"youbot",
	"ai2bot",
	"diffbot",
	"pangubot",
	"amazonbot",
	"epochal-search",
}

// staticExtensions lists common static asset extensions exempt when ExemptStaticAssets is true.
var staticExtensions = map[string]struct{}{
	".webmanifest": {},
	".manifest":    {},
	".ttf":         {},
	".otf":         {},
	".woff":        {},
	".woff2":       {},
	".jpg":         {},
	".jpeg":        {},
	".gif":         {},
	".png":         {},
	".webp":        {},
	".avif":        {},
	".svg":         {},
	".mp4":         {},
	".webm":        {},
	".css":         {},
	".scss":        {},
	".js":          {},
	".mjs":         {},
	".wasm":        {},
	".ico":         {},
}

// Classification describes how Shield should treat a request.
type Classification struct {
	Drop            bool
	DropReason      string
	ExemptRateLimit bool
	ExemptPoW       bool
	ExemptReason    string
	IsStatic        bool
}

// Classify evaluates generic bot/scraper drop rules and per-domain exemptions in strict priority order:
//  0. Per-domain AllowCIDRs (trusted client IPs/CIDRs bypass drops, rate limits, and PoW)
//  1. Well-known paths (/.well-known/*)
//  2. Per-domain AllowUserAgents
//  3. Hard Bot / AI scraper & ExtraDropUserAgents drops (BEFORE static/allow paths/Accept/metadata)
//  4. Static assets (GET/HEAD)
//  5. Per-domain AllowPathPrefixes and (5b) AllowPathRegexes
//  6. Machine metadata (/robots.txt, /sitemap.xml, /nodeinfo/*, *.rss, *.atom)
//  7. Per-domain ExemptAcceptHeaders -> exempt from PoW (and rate limit if ExemptAcceptFromRateLimit)
//  8. API paths (/api/*, /v1/*, /v2/*) -> exempt from PoW, NOT exempt from unauth rate limiting
//  9. Non-GET/HEAD methods -> exempt from PoW
func Classify(r *http.Request, cfg *DomainShieldConfig) Classification {
	if cfg == nil {
		return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "disabled"}
	}

	// 0. Trusted client IPs / CIDRs (unmap IPv4-mapped IPv6 before matching).
	if len(cfg.compiledAllowCIDRs) > 0 {
		if addr, err := netip.ParseAddr(extractClientIP(r)); err == nil {
			addr = addr.Unmap()
			for _, pfx := range cfg.compiledAllowCIDRs {
				if pfx.Contains(addr) {
					return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "allow_cidr"}
				}
			}
		}
	}

	reqPath := cleanPath(r.URL.Path)
	ua := r.UserAgent()
	uaLower := strings.ToLower(ua)

	// 1. Well-known paths (ACME, discovery, etc.)
	if cfg.ExemptWellKnown && strings.HasPrefix(reqPath, "/.well-known/") {
		return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "well_known"}
	}

	// 2. Per-domain explicitly allowed user agents (override default scraper drops).
	for _, allowed := range cfg.AllowUserAgents {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a != "" && strings.Contains(uaLower, a) {
			return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "allow_ua"}
		}
	}

	// 3. Hard AI scraper & custom denied user-agent drops (evaluated BEFORE
	// static assets, allow prefixes, Accept exemptions, and machine metadata so
	// scrapers cannot evade drops via .css suffixes or Accept headers).
	if cfg.DropAIScrapers {
		for _, bot := range defaultAIScraperUAs {
			if strings.Contains(uaLower, bot) {
				return Classification{Drop: true, DropReason: "ai_scraper:" + bot}
			}
		}
		// Drop stealth Meta crawlers spoofing mainstream browser UAs from Meta's
		// IPv6 crawler netblock while preserving link previews (facebookexternalhit,
		// WhatsApp). AllowCIDRs and AllowUserAgents above still take precedence.
		if ipStr := extractClientIP(r); ipStr != "" {
			if addr, err := netip.ParseAddr(ipStr); err == nil {
				if metaCrawlerIPv6Prefix.Contains(addr.Unmap()) &&
					!strings.HasPrefix(uaLower, "facebookexternalhit/") &&
					!strings.HasPrefix(uaLower, "whatsapp/") {
					return Classification{Drop: true, DropReason: "ai_scraper:meta-stealth"}
				}
			}
		}
	}
	for _, extra := range cfg.ExtraDropUserAgents {
		e := strings.ToLower(strings.TrimSpace(extra))
		if e != "" && strings.Contains(uaLower, e) {
			return Classification{Drop: true, DropReason: "custom_ua:" + e}
		}
	}

	// 4. Static assets (GET/HEAD only, rejecting matrix-URI ; params & empty basenames)
	if cfg.ExemptStaticAssets && (r.Method == http.MethodGet || r.Method == http.MethodHead) && isStaticAssetPath(r.URL.Path, reqPath) {
		return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "static", IsStatic: true}
	}

	// 5. Per-domain allowed path prefixes
	for _, prefix := range cfg.AllowPathPrefixes {
		if prefix != "" && matchPathPrefix(reqPath, prefix) {
			return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "allow_path"}
		}
	}

	// 5b. Per-domain allowed path regexes (evaluated AFTER hard scraper drops).
	for _, re := range cfg.compiledAllowPathRegexes {
		if re != nil && re.MatchString(reqPath) {
			return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "allow_path_regex"}
		}
	}

	// 6. Generic machine metadata & syndication feeds
	if cfg.ExemptMachineMetadata && isMachineMetadataPath(reqPath) {
		return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "metadata"}
	}

	var c Classification

	// 7. Per-domain exempt Accept media types (e.g. content-negotiated server-to-server protocols).
	// Strictly parsed with quality values (q>0); bypasses rate limiting only when ExemptAcceptFromRateLimit is enabled.
	if len(cfg.ExemptAcceptHeaders) > 0 && matchesExemptAccept(r.Header.Get("Accept"), cfg.ExemptAcceptHeaders) {
		c.ExemptPoW = true
		c.ExemptReason = "accept"
		if cfg.ExemptAcceptFromRateLimit {
			c.ExemptRateLimit = true
		}
	}

	// 8. API paths: exempt from HTML PoW, still eligible for unauth global rate limits
	if cfg.ExemptAPIFromPoW && isAPIPath(reqPath) {
		c.ExemptPoW = true
		if c.ExemptReason == "" {
			c.ExemptReason = "api"
		}
	}

	// 9. Non-GET/HEAD methods: exempt from HTML PoW
	if cfg.ExemptNonGetFromPoW && r.Method != http.MethodGet && r.Method != http.MethodHead {
		c.ExemptPoW = true
		if c.ExemptReason == "" {
			c.ExemptReason = "non_get"
		}
	}

	return c
}

// matchesExemptAccept parses RFC 9110 Accept media ranges with q-value checking.
// Entries with q=0 are ignored; if text/html is also requested at equal or higher
// quality than the matched media type, exemption is denied to prevent browser/bot spoofing.
func matchesExemptAccept(header string, exemptTokens []string) bool {
	if strings.TrimSpace(header) == "" || len(exemptTokens) == 0 {
		return false
	}
	want := make(map[string]struct{}, len(exemptTokens))
	for _, tok := range exemptTokens {
		t := strings.ToLower(strings.TrimSpace(tok))
		if t != "" {
			want[t] = struct{}{}
		}
	}
	if len(want) == 0 {
		return false
	}

	bestMatchQ := -1.0
	htmlQ := -1.0
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		segs := strings.Split(part, ";")
		media := strings.ToLower(strings.TrimSpace(segs[0]))
		if media == "" {
			continue
		}
		q := 1.0
		for _, p := range segs[1:] {
			p = strings.TrimSpace(p)
			if len(p) >= 2 && (p[0] == 'q' || p[0] == 'Q') && p[1] == '=' {
				if v, err := strconv.ParseFloat(strings.TrimSpace(p[2:]), 64); err == nil {
					q = v
				}
			}
		}
		if q <= 0 {
			continue
		}
		if media == "text/html" || media == "application/xhtml+xml" {
			if q > htmlQ {
				htmlQ = q
			}
		}
		if _, ok := want[media]; ok && q > bestMatchQ {
			bestMatchQ = q
		}
	}
	return bestMatchQ > 0 && bestMatchQ > htmlQ
}

func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if strings.HasSuffix(p, "/") && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

func matchPathPrefix(reqPath, prefix string) bool {
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(reqPath, prefix) || reqPath == strings.TrimSuffix(prefix, "/")
	}
	return reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")
}

func isStaticAssetPath(rawPath, cleanP string) bool {
	// Reject matrix-URI parameter tricks (e.g. /admin;x.css) and backslashes.
	if strings.ContainsAny(rawPath, ";\\") {
		return false
	}
	lower := strings.ToLower(cleanP)
	if lower == "/favicon.ico" || lower == "/apple-touch-icon.png" || lower == "/apple-touch-icon-precomposed.png" {
		return true
	}
	base := path.Base(lower)
	ext := path.Ext(base)
	// Require a non-empty stem before the extension (rejects bare "/.css" or "/.js").
	if ext == "" || len(base) <= len(ext) {
		return false
	}
	_, ok := staticExtensions[ext]
	return ok
}

func isMachineMetadataPath(p string) bool {
	lower := strings.ToLower(p)
	switch lower {
	case "/robots.txt", "/sitemap.xml", "/opensearch.xml",
		"/nodeinfo/2.0", "/nodeinfo/2.0.json",
		"/nodeinfo/2.1", "/nodeinfo/2.1.json":
		return true
	}
	if strings.HasSuffix(lower, ".rss") || strings.HasSuffix(lower, ".atom") {
		return true
	}
	return false
}

func isAPIPath(p string) bool {
	return strings.HasPrefix(p, "/api/") || p == "/api" ||
		strings.HasPrefix(p, "/v1/") || p == "/v1" ||
		strings.HasPrefix(p, "/v2/") || p == "/v2"
}
