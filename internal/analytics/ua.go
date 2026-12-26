package analytics

import (
	"net/http"
	"strconv"
	"strings"
)

// UA classification labels.
const (
	UAClassModernBrowser  = "modern_browser"
	UAClassAncientBrowser = "ancient_browser"
	UAClassSpoofed        = "spoofed"
	UAClassCLILibrary     = "cli_library"
	UAClassKnownBot       = "known_bot"
	UAClassEmpty          = "empty"
)

// Spoof / consistency mismatch flags.
const (
	FlagMissingSecCHUA  = "missing_sec_ch_ua"
	FlagMissingSecFetch = "missing_sec_fetch"
	FlagH1ModernChrome  = "h1_modern_chrome"
	FlagSecCHOnFirefox  = "sec_ch_on_firefox"
	FlagJA4UAMismatch   = "ja4_ua_mismatch"
)

// UAClassification holds the coarse User-Agent class, parsed browser family &
// major version, and any consistency/spoof flags detected against HTTP headers,
// protocol, and JA4 TLS fingerprint.
type UAClassification struct {
	Class         string   `json:"class"`
	Family        string   `json:"family"`
	MajorVersion  int      `json:"major_version,omitempty"`
	SpoofMismatch bool     `json:"spoof_mismatch,omitempty"`
	MismatchFlags []string `json:"mismatch_flags,omitempty"`
}

var knownBotTokens = []string{
	"googlebot", "bingbot", "duckduckbot", "applebot", "yandexbot", "baiduspider",
	"gptbot", "chatgpt-user", "oai-searchbot", "claudebot", "claude-web", "claude-searchbot", "claude-user", "anthropic-ai",
	"bytespider", "tiktokspider", "amazonbot", "ccbot", "perplexitybot", "perplexity-user",
	"meta-externalagent", "meta-webindexer", "meta-externalfetcher", "mistralai-user",
	"deepseekbot", "duckassistbot", "timpibot", "webzio-extended", "ai2bot",
	"facebookexternalhit", "twitterbot", "slackbot", "discordbot", "telegrambot",
	"linkedinbot", "whatsapp", "mastodon", "pleroma", "misskey", "akkoma", "activitypub",
	"ahrefsbot", "semrushbot", "dotbot", "mj12bot", "petalbot", "uptimerobot",
	"crawler", "spider", "bot/",
}

var cliLibraryTokens = []struct {
	needle string
	family string
}{
	{"headlesschrome", "headless"},
	{"phantomjs", "headless"},
	{"playwright", "headless"},
	{"puppeteer", "headless"},
	{"selenium", "headless"},
	{"curl/", "curl"},
	{"wget/", "wget"},
	{"python-requests", "python"},
	{"python-urllib", "python"},
	{"python-httpx", "python"},
	{"aiohttp/", "python"},
	{"scrapy/", "python"},
	{"go-http-client", "go"},
	{"axios/", "node"},
	{"node-fetch", "node"},
	{"undici", "node"},
	{"got/", "node"},
	{"okhttp/", "java"},
	{"java/", "java"},
	{"apache-httpclient", "java"},
	{"libwww-perl", "perl"},
	{"ruby", "ruby"},
	{"guzzlehttp", "php"},
	{"postmanruntime", "postman"},
	{"insomnia/", "insomnia"},
	{"httpie/", "httpie"},
}

// ClassifyUA classifies a request's User-Agent and checks header/protocol/JA4
// consistency to flag spoofed browser UAs.
func ClassifyUA(ua string, h http.Header, proto, ja4 string) UAClassification {
	trimmed := strings.TrimSpace(ua)
	if trimmed == "" {
		return UAClassification{Class: UAClassEmpty, Family: "empty"}
	}
	lower := strings.ToLower(trimmed)

	// 1. Check headless/CLI libraries first (HeadlessChrome contains "Chrome/").
	for _, cli := range cliLibraryTokens {
		if strings.Contains(lower, cli.needle) {
			return UAClassification{Class: UAClassCLILibrary, Family: cli.family}
		}
	}

	// 2. Check known crawlers / bots / federation agents.
	for _, tok := range knownBotTokens {
		if strings.Contains(lower, tok) {
			return UAClassification{Class: UAClassKnownBot, Family: "bot"}
		}
	}

	// 3. Parse mainstream browser family & major version.
	family, major := parseBrowserVersion(lower)
	if family == "" {
		// Legacy IE / Trident / Opera Presto -> ancient browser.
		if strings.Contains(lower, "msie ") || strings.Contains(lower, "trident/") {
			return UAClassification{Class: UAClassAncientBrowser, Family: "ie"}
		}
		return UAClassification{Class: UAClassCLILibrary, Family: "other"}
	}

	isAncient := false
	switch family {
	case "chrome", "edge", "opera":
		if major > 0 && major < 90 {
			isAncient = true
		}
	case "firefox":
		if major > 0 && major < 90 {
			isAncient = true
		}
	case "safari":
		if major > 0 && major < 14 {
			isAncient = true
		}
	}

	res := UAClassification{
		Class:        UAClassModernBrowser,
		Family:       family,
		MajorVersion: major,
	}
	if isAncient {
		res.Class = UAClassAncientBrowser
		return res
	}

	// 4. Consistency & spoof checks for modern browsers.
	var flags []string
	isChromium := family == "chrome" || family == "edge" || family == "opera"
	isMobileIOS := strings.Contains(lower, "crios/") || strings.Contains(lower, "fxios/") || strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad")

	if h != nil {
		hasSecCHUA := strings.TrimSpace(h.Get("Sec-CH-UA")) != ""
		hasSecFetch := strings.TrimSpace(h.Get("Sec-Fetch-Mode")) != "" ||
			strings.TrimSpace(h.Get("Sec-Fetch-Site")) != "" ||
			strings.TrimSpace(h.Get("Sec-Fetch-Dest")) != ""

		// Modern Chromium desktop/Android browsers (>= 90) send Sec-CH-UA over HTTPS.
		if isChromium && !isMobileIOS && major >= 90 && !hasSecCHUA {
			flags = append(flags, FlagMissingSecCHUA)
		}

		// Firefox never emits Chromium Client Hints (Sec-CH-UA).
		if family == "firefox" && hasSecCHUA {
			flags = append(flags, FlagSecCHOnFirefox)
		}

		// Modern browsers navigating HTML send Sec-Fetch-* headers.
		accept := strings.ToLower(h.Get("Accept"))
		if !hasSecFetch && strings.Contains(accept, "text/html") {
			if (isChromium && major >= 80) || (family == "firefox" && major >= 90) || (family == "safari" && major >= 16) {
				flags = append(flags, FlagMissingSecFetch)
			}
		}
	}

	// Modern Chrome/Edge/Firefox on HTTP/1.0 or HTTP/1.1 (non-upgrade) is suspicious on TLS edges.
	normProto := NormalizeProtocol(proto)
	isUpgrade := h != nil && strings.TrimSpace(h.Get("Upgrade")) != ""
	if !isUpgrade && (normProto == "http11" || normProto == "http10") && isChromium && major >= 90 {
		flags = append(flags, FlagH1ModernChrome)
	}

	// JA4 vs modern browser UA mismatch: old TLS version (1.0/1.1), non-h2 ALPN,
	// or tiny cipher suite list (<= 4 non-GREASE ciphers, typical of script TLS stacks).
	if tlsVer, cc, alpn, ok := ParseJA4Header(ja4); ok {
		if tlsVer == "10" || tlsVer == "11" || (alpn != "h2" && alpn != "h3") || (cc > 0 && cc <= 4) {
			flags = append(flags, FlagJA4UAMismatch)
		}
	}

	if len(flags) > 0 {
		res.SpoofMismatch = true
		res.MismatchFlags = flags
		// Promote to "spoofed" on strong contradiction or >=2 mismatch signals.
		if len(flags) >= 2 || hasFlag(flags, FlagSecCHOnFirefox) || hasFlag(flags, FlagJA4UAMismatch) {
			res.Class = UAClassSpoofed
		}
	}
	return res
}

func hasFlag(flags []string, target string) bool {
	for _, f := range flags {
		if f == target {
			return true
		}
	}
	return false
}

func parseBrowserVersion(lower string) (family string, major int) {
	switch {
	case strings.Contains(lower, "edg/"):
		return "edge", extractMajor(lower, "edg/")
	case strings.Contains(lower, "edga/"):
		return "edge", extractMajor(lower, "edga/")
	case strings.Contains(lower, "edgios/"):
		return "edge", extractMajor(lower, "edgios/")
	case strings.Contains(lower, "opr/"):
		return "opera", extractMajor(lower, "opr/")
	case strings.Contains(lower, "firefox/"):
		return "firefox", extractMajor(lower, "firefox/")
	case strings.Contains(lower, "fxios/"):
		return "firefox", extractMajor(lower, "fxios/")
	case strings.Contains(lower, "chrome/"):
		return "chrome", extractMajor(lower, "chrome/")
	case strings.Contains(lower, "crios/"):
		return "chrome", extractMajor(lower, "crios/")
	case strings.Contains(lower, "safari/") && strings.Contains(lower, "applewebkit/"):
		if v := extractMajor(lower, "version/"); v > 0 {
			return "safari", v
		}
		return "safari", 0
	default:
		return "", 0
	}
}

func extractMajor(s, prefix string) int {
	idx := strings.Index(s, prefix)
	if idx < 0 {
		return 0
	}
	rest := s[idx+len(prefix):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	v, _ := strconv.Atoi(rest[:end])
	return v
}

// NormalizeProtocol maps HTTP request protocol strings to canonical bucket keys:
// "h2", "http11", or "http10" (plus "h3" if HTTP/3).
func NormalizeProtocol(proto string) string {
	p := strings.ToUpper(strings.TrimSpace(proto))
	switch {
	case strings.HasPrefix(p, "HTTP/3"), p == "H3":
		return "h3"
	case strings.HasPrefix(p, "HTTP/2"), p == "H2":
		return "h2"
	case p == "HTTP/1.0", p == "HTTP10":
		return "http10"
	case p == "HTTP/1.1", p == "HTTP11":
		return "http11"
	default:
		return ""
	}
}
