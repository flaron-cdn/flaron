package tor

import (
	"bytes"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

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

		clearnetToOnion, onionToClearnet := buildRewriteMaps(svc, reqHost, targetDomain)

		// Rewrite inbound request to target clearnet domain.
		req := r.Clone(r.Context())
		req.Host = targetDomain
		req.URL.Host = targetDomain
		req.Header.Set(HeaderFlaronTor, "onion")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", targetDomain)

		if orig := req.Header.Get("Origin"); orig != "" {
			req.Header.Set("Origin", rewriteURLHost(orig, onionToClearnet, "https"))
		}
		if ref := req.Header.Get("Referer"); ref != "" {
			req.Header.Set("Referer", rewriteURLHost(ref, onionToClearnet, "https"))
		}
		if svc.RewriteResponseBodies {
			// Request uncompressed responses so optional body rewriting operates cleanly.
			req.Header.Del("Accept-Encoding")
		}

		rw := &onionResponseWriter{
			ResponseWriter:  w,
			clearnetToOnion: clearnetToOnion,
			rewriteBodies:   svc.RewriteResponseBodies,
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

type hostPair struct {
	from string
	to   string
}

func buildRewriteMaps(svc *pb.OnionServiceConfig, reqOnionHost, targetDomain string) (clearnetToOnion, onionToClearnet []hostPair) {
	c2o := make(map[string]string)
	o2c := make(map[string]string)
	add := func(clearnet, onion string) {
		clearnet = normalizeHost(clearnet)
		onion = normalizeHost(onion)
		if clearnet == "" || onion == "" {
			return
		}
		c2o[clearnet] = onion
		o2c[onion] = clearnet
	}

	onionBase := normalizeHost(svc.OnionAddress)
	add(svc.BaseDomain, onionBase)
	add(targetDomain, reqOnionHost)
	for sub, dom := range svc.DomainAliases {
		subClean := strings.ToLower(strings.Trim(strings.TrimSpace(sub), "."))
		if subClean == "" || subClean == "@" {
			add(dom, onionBase)
		} else {
			add(dom, subClean+"."+onionBase)
		}
	}

	toSortedPairs := func(m map[string]string) []hostPair {
		out := make([]hostPair, 0, len(m))
		for k, v := range m {
			out = append(out, hostPair{from: k, to: v})
		}
		// Longest host first so subdomains match before apex domain.
		sort.Slice(out, func(i, j int) bool {
			if len(out[i].from) != len(out[j].from) {
				return len(out[i].from) > len(out[j].from)
			}
			return out[i].from < out[j].from
		})
		return out
	}

	return toSortedPairs(c2o), toSortedPairs(o2c)
}

func rewriteURLHost(raw string, pairs []hostPair, targetScheme string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	h := normalizeHost(u.Host)
	for _, p := range pairs {
		if h == p.from {
			u.Host = p.to
			if targetScheme != "" {
				u.Scheme = targetScheme
			}
			return u.String()
		}
	}
	return raw
}

func rewriteSetCookie(raw string, pairs []hostPair) string {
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
			normDom := normalizeHost(domVal)
			for _, p := range pairs {
				if normDom == p.from {
					trimmed = "Domain=" + p.to
					break
				}
			}
		}
		out = append(out, " "+trimmed)
	}
	return strings.Join(out, ";")
}

func rewriteStringHosts(s string, pairs []hostPair) string {
	out := s
	for _, p := range pairs {
		out = strings.ReplaceAll(out, "https://"+p.from, "http://"+p.to)
		out = strings.ReplaceAll(out, "http://"+p.from, "http://"+p.to)
		out = strings.ReplaceAll(out, "//"+p.from, "//"+p.to)
	}
	return out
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
	clearnetToOnion []hostPair
	rewriteBodies   bool

	headerDone bool
	buffering  bool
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
	if w.rewriteBodies && h.Get("Content-Encoding") == "" && isRewritableContentType(h.Get("Content-Type")) {
		if cl, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64); err != nil || cl <= maxRewriteBodyBytes {
			w.buffering = true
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
	rewritten := rewriteStringHosts(w.buf.String(), w.clearnetToOnion)
	w.buf.Reset()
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
		h.Set("Location", rewriteURLHost(loc, w.clearnetToOnion, "http"))
	}
	if acao := h.Get("Access-Control-Allow-Origin"); acao != "" && acao != "*" {
		h.Set("Access-Control-Allow-Origin", rewriteURLHost(acao, w.clearnetToOnion, "http"))
	}
	if csp := h.Get("Content-Security-Policy"); csp != "" {
		h.Set("Content-Security-Policy", rewriteStringHosts(csp, w.clearnetToOnion))
	}
	if cookies := h.Values("Set-Cookie"); len(cookies) > 0 {
		h.Del("Set-Cookie")
		for _, c := range cookies {
			h.Add("Set-Cookie", rewriteSetCookie(c, w.clearnetToOnion))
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
