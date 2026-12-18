package tor

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

var urlHostTokenRe = regexp.MustCompile(`(?i)(https?:|wss?:|)//([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)

const (
	// HeaderFlaronTor is stamped authoritatively by Flaron on Tor traffic:
	// "exit" for clearnet traffic from a known Tor exit IP, or "onion" for
	// requests entering via Flaron's loopback .onion listener.
	HeaderFlaronTor     = "X-Flaron-Tor"
	HeaderOnionLocation = "Onion-Location"

	maxRewriteBodyBytes = 4 << 20 // 4 MiB safety cap for optional body rewriting
)

// ClearnetMiddleware runs on the clearnet HTTPS pipeline:
//  1. Strips spoofed client X-Flaron-Tor headers and stamps X-Flaron-Tor: exit
//     when the client IP matches the current Tor exit list.
//  2. Injects the Onion-Location header on HTTPS responses for domains mapped
//     to an enabled OnionServiceConfig with advertise_onion_location=true.
func (m *Manager) ClearnetMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(HeaderFlaronTor)

		clientIP := extractClientIPFromRequest(r)
		if clientIP != "" && m.exitList != nil && m.exitList.IsExitIPString(clientIP) {
			r.Header.Set(HeaderFlaronTor, "exit")
		}

		isHTTPS := r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
		if isHTTPS && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			host := normalizeHost(r.Host)
			if onionHost := m.lookupOnionForClearnetHost(host); onionHost != "" {
				w.Header().Set(HeaderOnionLocation, "http://"+onionHost+r.URL.RequestURI())
			}
		}

		next.ServeHTTP(w, r)
	})
}

// lookupOnionForClearnetHost maps a clearnet domain to its advertised .onion
// hostname across all enabled OnionServiceConfigs with advertise_onion_location.
func (m *Manager) lookupOnionForClearnetHost(host string) string {
	if m == nil || m.store == nil || host == "" {
		return ""
	}
	for _, svc := range m.store.ListOnionServices() {
		if svc == nil || !svc.Enabled || !svc.AdvertiseOnionLocation || svc.OnionAddress == "" {
			continue
		}
		onionBase := strings.ToLower(strings.TrimSpace(svc.OnionAddress))
		baseDom := normalizeHost(svc.BaseDomain)
		if baseDom != "" && host == baseDom {
			return onionBase
		}
		// Check explicit domain_aliases (sublabel -> clearnet domain).
		if len(svc.DomainAliases) > 0 {
			keys := make([]string, 0, len(svc.DomainAliases))
			for k := range svc.DomainAliases {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, sub := range keys {
				if normalizeHost(svc.DomainAliases[sub]) == host {
					subClean := strings.ToLower(strings.Trim(strings.TrimSpace(sub), "."))
					if subClean == "" || subClean == "@" {
						return onionBase
					}
					return subClean + "." + onionBase
				}
			}
		}
		// Check wildcard subdomains when include_subdomains is enabled.
		if svc.IncludeSubdomains && baseDom != "" && strings.HasSuffix(host, "."+baseDom) {
			sub := strings.TrimSuffix(host, "."+baseDom)
			if sub != "" {
				return sub + "." + onionBase
			}
		}
	}
	return ""
}

// OnionHandler handles inbound HTTP traffic on the loopback listener registered
// with Tor ControlPort (ADD_ONION Port=80,<listenAddr>). It maps [sub.]<56>.onion
// to the target clearnet DomainConfig, enforces Edge Sovereignty, stamps
// X-Flaron-Tor: onion, rewrites headers (Location, Set-Cookie, CSP, CORS) and
// optionally rewrites safe text response bodies (skipping ActivityPub JSON-LD).
func (m *Manager) OnionHandler(pipeline http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHost := normalizeHost(r.Host)
		if !strings.HasSuffix(reqHost, ".onion") {
			http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
			return
		}

		svc, targetDomain, ok := m.resolveOnionInboundHost(reqHost)
		if !ok || svc == nil || targetDomain == "" {
			http.NotFound(w, r)
			return
		}

		// Enforce Edge Sovereignty for both the OnionService and target clearnet domain.
		if m.nodeID != "" {
			if allowed, eff := m.store.IsNodeIDCompliantForOnionService(svc, m.nodeID); !allowed {
				status := eff.BlockedHTTPStatus()
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Flaron-Sovereignty", "excluded-edge")
				http.Error(w, http.StatusText(status), status)
				return
			}
			if allowed, eff := m.store.IsNodeIDCompliantForDomain(targetDomain, m.nodeID); !allowed {
				status := eff.BlockedHTTPStatus()
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Flaron-Sovereignty", "excluded-edge")
				http.Error(w, http.StatusText(status), status)
				return
			}
		}

		rewriter := newOnionRewriter(svc, reqHost, targetDomain)

		// Rewrite inbound request to target clearnet domain.
		req := r.Clone(r.Context())
		req.Host = targetDomain
		req.URL.Host = targetDomain
		req.Header.Set(HeaderFlaronTor, "onion")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", targetDomain)

		if orig := req.Header.Get("Origin"); orig != "" {
			req.Header.Set("Origin", rewriteURLHost(orig, rewriter.mapOnionHost, "https"))
		}
		if ref := req.Header.Get("Referer"); ref != "" {
			req.Header.Set("Referer", rewriteURLHost(ref, rewriter.mapOnionHost, "https"))
		}
		if svc.RewriteResponseBodies {
			// Request uncompressed responses so optional body rewriting operates cleanly.
			req.Header.Del("Accept-Encoding")
		}

		rw := &onionResponseWriter{
			ResponseWriter: w,
			rewriter:       rewriter,
			rewriteBodies:  svc.RewriteResponseBodies,
			isHead:         r.Method == http.MethodHead,
		}
		pipeline.ServeHTTP(rw, req)
		rw.finish()
	})
}

func (m *Manager) resolveOnionInboundHost(onionHost string) (*pb.OnionServiceConfig, string, bool) {
	// Extract the 56-char base32 + ".onion" root address (last 2 labels).
	labels := strings.Split(onionHost, ".")
	if len(labels) < 2 || labels[len(labels)-1] != "onion" {
		return nil, "", false
	}
	baseOnion := labels[len(labels)-2] + ".onion"
	subLabel := ""
	if len(labels) > 2 {
		subLabel = strings.Join(labels[:len(labels)-2], ".")
	}

	svc, ok := m.store.GetOnionServiceByAddress(baseOnion)
	if !ok || svc == nil || !svc.Enabled {
		return nil, "", false
	}

	baseDom := normalizeHost(svc.BaseDomain)
	if subLabel == "" {
		if baseDom == "" {
			return nil, "", false
		}
		return svc, baseDom, true
	}

	if len(svc.DomainAliases) > 0 {
		for k, target := range svc.DomainAliases {
			if strings.EqualFold(strings.Trim(strings.TrimSpace(k), "."), subLabel) {
				if norm := normalizeHost(target); norm != "" {
					return svc, norm, true
				}
			}
		}
	}

	if svc.IncludeSubdomains && baseDom != "" {
		return svc, subLabel + "." + baseDom, true
	}
	return nil, "", false
}

type onionRewriter struct {
	c2o               map[string]string
	o2c               map[string]string
	baseDomain        string
	onionBase         string
	includeSubdomains bool
}

func newOnionRewriter(svc *pb.OnionServiceConfig, reqOnionHost, targetDomain string) *onionRewriter {
	rw := &onionRewriter{
		c2o:               make(map[string]string),
		o2c:               make(map[string]string),
		baseDomain:        normalizeHost(svc.BaseDomain),
		onionBase:         normalizeHost(svc.OnionAddress),
		includeSubdomains: svc.IncludeSubdomains,
	}
	add := func(clearnet, onion string) {
		clearnet = normalizeHost(clearnet)
		onion = normalizeHost(onion)
		if clearnet == "" || onion == "" {
			return
		}
		rw.c2o[clearnet] = onion
		rw.o2c[onion] = clearnet
	}

	add(rw.baseDomain, rw.onionBase)
	add(targetDomain, reqOnionHost)
	// Explicit domain_aliases take precedence over generic subdomain mappings.
	if len(svc.DomainAliases) > 0 {
		keys := make([]string, 0, len(svc.DomainAliases))
		for k := range svc.DomainAliases {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, sub := range keys {
			dom := svc.DomainAliases[sub]
			subClean := strings.ToLower(strings.Trim(strings.TrimSpace(sub), "."))
			if subClean == "" || subClean == "@" {
				add(dom, rw.onionBase)
			} else {
				add(dom, subClean+"."+rw.onionBase)
			}
		}
	}
	return rw
}

func isValidSubdomainPrefix(sub string) bool {
	if sub == "" || strings.HasPrefix(sub, ".") || strings.HasSuffix(sub, ".") || strings.Contains(sub, "..") {
		return false
	}
	for i := 0; i < len(sub); i++ {
		c := sub[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func (rw *onionRewriter) mapClearnetHost(raw string) (string, bool) {
	h := normalizeHost(raw)
	if h == "" {
		return "", false
	}
	if mapped, ok := rw.c2o[h]; ok {
		return mapped, true
	}
	if rw.includeSubdomains && rw.baseDomain != "" && rw.onionBase != "" && strings.HasSuffix(h, "."+rw.baseDomain) {
		sub := strings.TrimSuffix(h, "."+rw.baseDomain)
		if isValidSubdomainPrefix(sub) {
			return sub + "." + rw.onionBase, true
		}
	}
	return "", false
}

func (rw *onionRewriter) mapOnionHost(raw string) (string, bool) {
	h := normalizeHost(raw)
	if h == "" {
		return "", false
	}
	if mapped, ok := rw.o2c[h]; ok {
		return mapped, true
	}
	if rw.includeSubdomains && rw.baseDomain != "" && rw.onionBase != "" && strings.HasSuffix(h, "."+rw.onionBase) {
		sub := strings.TrimSuffix(h, "."+rw.onionBase)
		if isValidSubdomainPrefix(sub) {
			return sub + "." + rw.baseDomain, true
		}
	}
	return "", false
}

func rewriteURLHost(raw string, mapHost func(string) (string, bool), targetScheme string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	if mapped, ok := mapHost(u.Host); ok {
		u.Host = mapped
		if targetScheme != "" {
			u.Scheme = targetScheme
		}
		return u.String()
	}
	return raw
}

func rewriteSetCookie(raw string, mapHost func(string) (string, bool)) string {
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		if i == 0 {
			out = append(out, part)
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "domain=") {
			domVal := strings.TrimPrefix(trimmed[7:], ".")
			if mapped, ok := mapHost(domVal); ok {
				trimmed = "Domain=" + mapped
			}
		}
		out = append(out, " "+trimmed)
	}
	return strings.Join(out, ";")
}

func (rw *onionRewriter) rewriteStringHosts(s string) string {
	return urlHostTokenRe.ReplaceAllStringFunc(s, func(match string) string {
		idx := strings.Index(match, "//")
		if idx < 0 {
			return match
		}
		scheme := match[:idx]
		host := match[idx+2:]
		mapped, ok := rw.mapClearnetHost(host)
		if !ok {
			return match
		}
		switch strings.ToLower(scheme) {
		case "https:", "http:":
			return "http://" + mapped
		case "wss:", "ws:":
			return "ws://" + mapped
		default:
			return "//" + mapped
		}
	})
}

func (rw *onionRewriter) rewriteCSPToken(tok string) string {
	// First rewrite any scheme://host[/path] occurrences.
	if strings.Contains(tok, "://") {
		// Handle wildcard CSP sources like https://*.example.com.
		if rw.includeSubdomains && rw.baseDomain != "" && rw.onionBase != "" {
			if idx := strings.Index(tok, "://"); idx > 0 {
				scheme := strings.ToLower(tok[:idx+1])
				rest := tok[idx+3:]
				hostPart, suffix := rest, ""
				if slash := strings.IndexByte(rest, '/'); slash >= 0 {
					hostPart, suffix = rest[:slash], rest[slash:]
				}
				if strings.EqualFold(hostPart, "*."+rw.baseDomain) {
					outScheme := "http:"
					if scheme == "wss:" || scheme == "ws:" {
						outScheme = "ws:"
					}
					return outScheme + "//*." + rw.onionBase + suffix
				}
			}
		}
		return rw.rewriteStringHosts(tok)
	}

	// Bare wildcard source like *.example.com.
	if rw.includeSubdomains && rw.baseDomain != "" && rw.onionBase != "" && strings.EqualFold(tok, "*."+rw.baseDomain) {
		return "*." + rw.onionBase
	}
	// Bare host source like photos.cdn.example.com or example.com.
	if !strings.HasPrefix(tok, "'") && strings.Contains(tok, ".") && !strings.Contains(tok, ":") {
		hostPart, suffix := tok, ""
		if slash := strings.IndexByte(tok, '/'); slash >= 0 {
			hostPart, suffix = tok[:slash], tok[slash:]
		}
		if mapped, ok := rw.mapClearnetHost(hostPart); ok {
			return mapped + suffix
		}
	}
	return tok
}

// rewriteCSPHeader strips upgrade-insecure-requests and block-all-mixed-content
// (which break http://*.onion sites in Tor Browser) and rewrites clearnet host
// sources (including *.baseDomain sibling subdomains) to their .onion equivalents.
func (rw *onionRewriter) rewriteCSPHeader(csp string) string {
	rawDirectives := strings.Split(csp, ";")
	out := make([]string, 0, len(rawDirectives))
	for _, rawDir := range rawDirectives {
		dir := strings.TrimSpace(rawDir)
		if dir == "" {
			continue
		}
		tokens := strings.Fields(dir)
		if len(tokens) == 0 {
			continue
		}
		name := strings.ToLower(tokens[0])
		if name == "upgrade-insecure-requests" || name == "block-all-mixed-content" {
			continue
		}
		for i := 1; i < len(tokens); i++ {
			tokens[i] = rw.rewriteCSPToken(tokens[i])
		}
		out = append(out, strings.Join(tokens, " "))
	}
	return strings.Join(out, "; ")
}

func isRewritableContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = strings.TrimSpace(strings.Split(ct, ";")[0])
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	// STRICTLY skip ActivityPub & JSON-LD so federated object IDs are never mutated!
	if mt == "application/activity+json" || mt == "application/ld+json" {
		return false
	}
	switch mt {
	case "text/html", "text/css", "text/javascript", "application/javascript",
		"application/x-javascript", "application/json", "application/xml",
		"text/xml", "application/rss+xml", "application/atom+xml":
		return true
	default:
		return false
	}
}

type onionResponseWriter struct {
	http.ResponseWriter
	rewriter      *onionRewriter
	rewriteBodies bool
	isHead        bool

	headerDone bool
	buffering  bool
	isGzip     bool
	statusCode int
	buf        bytes.Buffer
}

func (w *onionResponseWriter) WriteHeader(code int) {
	if w.headerDone {
		return
	}
	w.headerDone = true
	w.statusCode = code
	w.rewriteHeaders()

	h := w.Header()
	ce := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	canDecompress := ce == "" || ce == "gzip"
	if w.rewriteBodies && !w.isHead && code != http.StatusNoContent && code != http.StatusNotModified &&
		canDecompress && isRewritableContentType(h.Get("Content-Type")) {
		if cl, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64); err != nil || cl <= maxRewriteBodyBytes {
			w.buffering = true
			w.isGzip = ce == "gzip"
			h.Del("Content-Length")
			return
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *onionResponseWriter) Write(p []byte) (int, error) {
	if !w.headerDone {
		w.WriteHeader(http.StatusOK)
	}
	if !w.buffering {
		return w.ResponseWriter.Write(p)
	}
	if w.buf.Len()+len(p) > maxRewriteBodyBytes {
		// Exceeded cap: flush unrewritten bytes and switch to direct streaming.
		w.buffering = false
		w.isGzip = false
		w.ResponseWriter.WriteHeader(w.statusCode)
		if w.buf.Len() > 0 {
			_, _ = w.ResponseWriter.Write(w.buf.Bytes())
			w.buf.Reset()
		}
		return w.ResponseWriter.Write(p)
	}
	return w.buf.Write(p)
}

func (w *onionResponseWriter) finish() {
	if !w.buffering {
		return
	}
	w.buffering = false
	rawBytes := w.buf.Bytes()
	if len(rawBytes) == 0 {
		w.ResponseWriter.WriteHeader(w.statusCode)
		return
	}

	bodyStr := ""
	if w.isGzip {
		gz, err := gzip.NewReader(bytes.NewReader(rawBytes))
		if err != nil {
			// Invalid gzip payload: pass through untouched.
			w.Header().Set("Content-Length", strconv.Itoa(len(rawBytes)))
			w.ResponseWriter.WriteHeader(w.statusCode)
			_, _ = w.ResponseWriter.Write(rawBytes)
			w.buf.Reset()
			return
		}
		decompressed, readErr := io.ReadAll(io.LimitReader(gz, maxRewriteBodyBytes+1))
		_ = gz.Close()
		if readErr != nil || len(decompressed) > maxRewriteBodyBytes {
			// Exceeded decompressed cap or read error: pass through original gzip bytes safely.
			w.Header().Set("Content-Length", strconv.Itoa(len(rawBytes)))
			w.ResponseWriter.WriteHeader(w.statusCode)
			_, _ = w.ResponseWriter.Write(rawBytes)
			w.buf.Reset()
			return
		}
		w.Header().Del("Content-Encoding")
		w.Header().Del("ETag")
		bodyStr = string(decompressed)
	} else {
		bodyStr = string(rawBytes)
	}
	w.buf.Reset()

	rewritten := w.rewriter.rewriteStringHosts(bodyStr)
	w.Header().Set("Content-Length", strconv.Itoa(len(rewritten)))
	w.ResponseWriter.WriteHeader(w.statusCode)
	_, _ = w.ResponseWriter.Write([]byte(rewritten))
}

func (w *onionResponseWriter) Flush() {
	if !w.buffering {
		if f, ok := w.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func (w *onionResponseWriter) rewriteHeaders() {
	h := w.Header()
	// HSTS and Onion-Location do not apply to .onion responses.
	h.Del("Strict-Transport-Security")
	h.Del(HeaderOnionLocation)

	if loc := h.Get("Location"); loc != "" {
		h.Set("Location", rewriteURLHost(loc, w.rewriter.mapClearnetHost, "http"))
	}
	if acao := h.Get("Access-Control-Allow-Origin"); acao != "" && acao != "*" {
		h.Set("Access-Control-Allow-Origin", rewriteURLHost(acao, w.rewriter.mapClearnetHost, "http"))
	}
	for _, cspKey := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		if vals := h.Values(cspKey); len(vals) > 0 {
			h.Del(cspKey)
			for _, v := range vals {
				if cleaned := w.rewriter.rewriteCSPHeader(v); cleaned != "" {
					h.Add(cspKey, cleaned)
				}
			}
		}
	}
	if cookies := h.Values("Set-Cookie"); len(cookies) > 0 {
		h.Del("Set-Cookie")
		for _, c := range cookies {
			h.Add("Set-Cookie", rewriteSetCookie(c, w.rewriter.mapClearnetHost))
		}
	}
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}

func extractClientIPFromRequest(r *http.Request) string {
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-Ip")); realIP != "" {
		if h, _, err := net.SplitHostPort(realIP); err == nil {
			return h
		}
		return realIP
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return strings.TrimSpace(r.RemoteAddr)
}
