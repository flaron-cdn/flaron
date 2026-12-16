package shield

import (
	"net/http"
	"path"
	"strings"
)

// defaultAIScraperUAs contains generic, well-known AI training/scraping crawler tokens
// matched case-insensitively when DropAIScrapers is enabled.
var defaultAIScraperUAs = []string{
	"gptbot",
	"chatgpt-user",
	"oai-searchbot",
	"claudebot",
	"claude-web",
	"anthropic-ai",
	"bytespider",
	"bytedance",
	"ccbot",
	"cohere-ai",
	"google-extended",
	"meta-externalagent",
	"facebookbot",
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
//  1. Well-known paths (/.well-known/*)
//  2. Static assets
//  3. Per-domain AllowPathPrefixes, ExemptAcceptHeaders, AllowUserAgents
//  4. Hard Bot / AI scraper drops (evaluated BEFORE machine metadata so scrapers can't harvest feeds/sitemaps)
//  5. Machine metadata (/robots.txt, /sitemap.xml, /nodeinfo/*, *.rss, *.atom)
//  6. API paths (/api/*, /v1/*, /v2/*) -> exempt from PoW, NOT exempt from unauth rate limiting
//  7. Non-GET/HEAD methods -> exempt from PoW
func Classify(r *http.Request, cfg *DomainShieldConfig) Classification {
	if cfg == nil {
		return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "disabled"}
	}

	reqPath := cleanPath(r.URL.Path)
	ua := r.UserAgent()
	uaLower := strings.ToLower(ua)

	// 1. Well-known paths (ACME, discovery, etc.)
	if cfg.ExemptWellKnown && strings.HasPrefix(reqPath, "/.well-known/") {
		return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "well_known"}
	}

	// 2. Static assets
	if cfg.ExemptStaticAssets && isStaticAssetPath(reqPath) {
		return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "static", IsStatic: true}
	}

	// 3. Per-domain allowed path prefixes
	for _, prefix := range cfg.AllowPathPrefixes {
		if prefix != "" && matchPathPrefix(reqPath, prefix) {
			return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "allow_path"}
		}
	}

	// 4. Per-domain exempt Accept header values (e.g. content-negotiated server-to-server protocols)
	if len(cfg.ExemptAcceptHeaders) > 0 {
		accept := strings.ToLower(r.Header.Get("Accept"))
		if accept != "" {
			for _, token := range cfg.ExemptAcceptHeaders {
				tok := strings.ToLower(strings.TrimSpace(token))
				if tok != "" && strings.Contains(accept, tok) {
					return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "accept"}
				}
			}
		}
	}

	// 5. Per-domain allowed user agents
	for _, allowed := range cfg.AllowUserAgents {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a != "" && strings.Contains(uaLower, a) {
			return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "allow_ua"}
		}
	}

	// 6. Drop AI scrapers & custom denied user agents (BEFORE machine metadata!)
	if cfg.DropAIScrapers {
		for _, bot := range defaultAIScraperUAs {
			if strings.Contains(uaLower, bot) {
				return Classification{Drop: true, DropReason: "ai_scraper:" + bot}
			}
		}
	}
	for _, extra := range cfg.ExtraDropUserAgents {
		e := strings.ToLower(strings.TrimSpace(extra))
		if e != "" && strings.Contains(uaLower, e) {
			return Classification{Drop: true, DropReason: "custom_ua:" + e}
		}
	}

	// 7. Generic machine metadata & syndication feeds
	if cfg.ExemptMachineMetadata && isMachineMetadataPath(reqPath) {
		return Classification{ExemptRateLimit: true, ExemptPoW: true, ExemptReason: "metadata"}
	}

	var c Classification

	// 8. API paths: exempt from HTML PoW, still eligible for unauth global rate limits
	if cfg.ExemptAPIFromPoW && isAPIPath(reqPath) {
		c.ExemptPoW = true
		c.ExemptReason = "api"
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

func isStaticAssetPath(p string) bool {
	lower := strings.ToLower(p)
	if lower == "/favicon.ico" || lower == "/apple-touch-icon.png" || lower == "/apple-touch-icon-precomposed.png" {
		return true
	}
	ext := path.Ext(lower)
	if ext == "" {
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
