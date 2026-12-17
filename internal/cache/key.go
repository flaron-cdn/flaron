package cache

import (
	"net/http"
	"strconv"
	"strings"
)

const (
	encGzip     = "gzip"
	encIdentity = "identity"

	acceptActivityPub = "activitypub"
	acceptHTML        = "html"
	acceptJSON        = "json"
	acceptOther       = "other"
)

// buildCacheKey produces the canonical cache key:
//
//	host|request_uri|accept_encoding_norm|accept_class
func buildCacheKey(host, requestURI, acceptEncodingNorm, acceptClass string) string {
	return host + "|" + requestURI + "|" + acceptEncodingNorm + "|" + acceptClass
}

// buildFullCacheKey extends buildCacheKey with an optional normalized Origin
// component so Vary: Origin responses stay isolated per origin without changing
// the key format for same-origin / non-CORS requests.
func buildFullCacheKey(hostPort, requestURI, acceptEncodingNorm, acceptClass, originNorm string) string {
	base := buildCacheKey(hostPort, requestURI, acceptEncodingNorm, acceptClass)
	if originNorm == "" {
		return base
	}
	return base + "|" + originNorm
}

// normalizeOriginHeader canonicalizes an Origin request header for cache keying.
func normalizeOriginHeader(origin string) string {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return ""
	}
	return strings.ToLower(origin)
}

// normalizeAcceptEncoding reduces the Accept-Encoding header to either "gzip"
// or "identity", respecting quality values (e.g. "gzip;q=0" -> "identity").
func normalizeAcceptEncoding(header string) string {
	if header == "" {
		return encIdentity
	}
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		enc, q := parseMediaOrTokenQ(part)
		if enc == encGzip && q > 0 {
			return encGzip
		}
	}
	return encIdentity
}

// classifyAccept maps a request Accept header to one of:
// "activitypub", "html", "json", or "other".
//
// Quality values (q=...) are respected; q=0 entries are ignored. When multiple
// classes match, the highest quality value wins, breaking ties in order:
// activitypub > html > json > other.
func classifyAccept(header string) string {
	if header == "" {
		return acceptOther
	}

	bestClass := acceptOther
	bestQ := -1.0
	bestRank := 0 // higher rank breaks q ties: activitypub(3) > html(2) > json(1)

	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		mediaType, q := parseMediaOrTokenQ(part)
		if q <= 0 {
			continue
		}

		var class string
		var rank int
		switch {
		case mediaType == "application/activity+json" || mediaType == "application/ld+json":
			class = acceptActivityPub
			rank = 3
		case mediaType == "text/html" || mediaType == "application/xhtml+xml":
			class = acceptHTML
			rank = 2
		case mediaType == "application/json" || (strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json")):
			class = acceptJSON
			rank = 1
		default:
			continue
		}

		if q > bestQ || (q == bestQ && rank > bestRank) {
			bestClass = class
			bestQ = q
			bestRank = rank
		}
	}

	return bestClass
}

// parseMediaOrTokenQ splits a comma-separated Accept or Accept-Encoding item
// into its lowercased primary token and quality factor (default 1.0).
func parseMediaOrTokenQ(item string) (string, float64) {
	parts := strings.Split(item, ";")
	token := strings.ToLower(strings.TrimSpace(parts[0]))
	q := 1.0
	for _, param := range parts[1:] {
		param = strings.TrimSpace(param)
		if len(param) < 2 {
			continue
		}
		if (param[0] == 'q' || param[0] == 'Q') && param[1] == '=' {
			if v, err := strconv.ParseFloat(strings.TrimSpace(param[2:]), 64); err == nil {
				q = v
			}
		}
	}
	return token, q
}

// hasUncacheableVary returns true if the response Vary header contains any
// header not represented in our cache key (allowlist: Accept-Encoding, Accept,
// Origin). Rejects "*", "Cookie", "Authorization", "Accept-Language", "RSC",
// and any other unkeyed request header across all Vary header lines.
func hasUncacheableVary(h http.Header) bool {
	for _, val := range h.Values("Vary") {
		for _, tok := range strings.Split(val, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok == "" {
				continue
			}
			switch tok {
			case "accept-encoding", "accept", "origin":
				// Keyed in buildFullCacheKey.
			default:
				return true
			}
		}
	}
	return false
}

type contentKind int

const (
	kindOther contentKind = iota
	kindStatic
	kindHTML
	kindJSON
)

func classifyContentType(ct string) contentKind {
	base := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	if base == "" {
		return kindOther
	}
	if cacheableTypes[base] {
		return kindStatic
	}
	switch base {
	case "text/html", "application/xhtml+xml":
		return kindHTML
	case "application/json":
		return kindJSON
	}
	if strings.HasPrefix(base, "application/") && strings.HasSuffix(base, "+json") {
		return kindJSON
	}
	return kindOther
}

var cacheableTypes = map[string]bool{
	"image/png":                true,
	"image/jpeg":               true,
	"image/gif":                true,
	"image/webp":               true,
	"image/avif":               true,
	"image/svg+xml":            true,
	"image/x-icon":             true,
	"image/vnd.microsoft.icon": true,
	"text/css":                 true,
	"application/javascript":   true,
	"text/javascript":          true,
	"font/woff":                true,
	"font/woff2":               true,
	"font/ttf":                 true,
	"font/otf":                 true,
	"application/font-woff":    true,
	"application/font-woff2":   true,
	"audio/mpeg":               true,
	"audio/ogg":                true,
	"audio/wav":                true,
	"video/mp4":                true,
	"video/webm":               true,
	"video/ogg":                true,
	"application/wasm":         true,
}

func isCacheableType(ct string) bool {
	return classifyContentType(ct) == kindStatic
}

type cacheDirective struct {
	public     bool
	noStore    bool
	noCache    bool
	private    bool
	maxAge     int
	hasMaxAge  bool
	sMaxAge    int
	hasSMaxAge bool
	swr        int
	hasSWR     bool
}

// parseCacheControlValues combines all Cache-Control header lines fail-closed:
// boolean restrictions (no-store, no-cache, private) are ORed and repeated
// max-age/s-maxage/stale-while-revalidate directives take the smallest value.
func parseCacheControlValues(headers []string) cacheDirective {
	var d cacheDirective
	for _, hdr := range headers {
		cur := parseCacheControl(hdr)
		d.public = d.public || cur.public
		d.noStore = d.noStore || cur.noStore
		d.noCache = d.noCache || cur.noCache
		d.private = d.private || cur.private
		if cur.hasMaxAge {
			if !d.hasMaxAge || cur.maxAge < d.maxAge {
				d.maxAge = cur.maxAge
				d.hasMaxAge = true
			}
		}
		if cur.hasSMaxAge {
			if !d.hasSMaxAge || cur.sMaxAge < d.sMaxAge {
				d.sMaxAge = cur.sMaxAge
				d.hasSMaxAge = true
			}
		}
		if cur.hasSWR {
			if !d.hasSWR || cur.swr < d.swr {
				d.swr = cur.swr
				d.hasSWR = true
			}
		}
	}
	return d
}

func parseCacheControl(header string) cacheDirective {
	var d cacheDirective
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		switch {
		case part == "public":
			d.public = true
		case part == "no-store":
			d.noStore = true
		case part == "no-cache" || strings.HasPrefix(part, "no-cache="):
			d.noCache = true
		case part == "private" || strings.HasPrefix(part, "private="):
			d.private = true
		case strings.HasPrefix(part, "max-age="):
			if v, ok := parseDirectiveInt(strings.TrimPrefix(part, "max-age=")); ok {
				if !d.hasMaxAge || v < d.maxAge {
					d.maxAge = v
					d.hasMaxAge = true
				}
			}
		case strings.HasPrefix(part, "s-maxage="):
			if v, ok := parseDirectiveInt(strings.TrimPrefix(part, "s-maxage=")); ok {
				if !d.hasSMaxAge || v < d.sMaxAge {
					d.sMaxAge = v
					d.hasSMaxAge = true
				}
			}
		case strings.HasPrefix(part, "stale-while-revalidate="):
			if v, ok := parseDirectiveInt(strings.TrimPrefix(part, "stale-while-revalidate=")); ok {
				if !d.hasSWR || v < d.swr {
					d.swr = v
					d.hasSWR = true
				}
			}
		}
	}
	return d
}

func parseDirectiveInt(s string) (int, bool) {
	s = strings.Trim(strings.TrimSpace(s), "\"")
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}
