package probe

import (
	"bytes"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

// Flat same-origin probe endpoints served natively under /.edge/.
const (
	EndpointProbeJS     = "/.edge/probe.js"
	EndpointPing        = "/.edge/ping"
	EndpointProbeReport = "/.edge/probe-report"
)

var cspNonceRegex = regexp.MustCompile(`'nonce-([A-Za-z0-9+/=_-]+)'`)

// nonHTMLAssetExtensions are request path extensions that never carry HTML
// documents and must skip Accept-Encoding stripping and body buffering so
// edge/origin compression stays active.
var nonHTMLAssetExtensions = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".css": true, ".map": true,
	".json": true, ".svg": true, ".xml": true, ".rss": true, ".atom": true,
	".wasm": true, ".txt": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".avif": true, ".ico": true, ".bmp": true,
	".mp4": true, ".webm": true, ".mp3": true, ".ogg": true, ".wav": true, ".flac": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".pdf": true, ".zip": true, ".gz": true, ".br": true, ".tar": true,
}

func mightReturnHTML(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if ext := strings.ToLower(path.Ext(r.URL.Path)); ext != "" && nonHTMLAssetExtensions[ext] {
		return false
	}
	accept := strings.ToLower(strings.TrimSpace(r.Header.Get("Accept")))
	if accept != "" &&
		!strings.Contains(accept, "text/html") &&
		!strings.Contains(accept, "application/xhtml") &&
		!strings.Contains(accept, "*/*") &&
		!strings.Contains(accept, "text/*") {
		return false
	}
	return true
}

const maxInjectBytes = 1 << 20 // 1MB

type ProbeConfig interface {
	ProbeInjectEnabled(domain string) bool
	ProbeExcludePrefixes(domain string) []string
}

type Injector struct {
	config    ProbeConfig
	probeHost string
	scriptTag string
	valid     bool
}

func isValidProbeHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') &&
			(c < '0' || c > '9') && c != '.' && c != '-' && c != ':' {
			return false
		}
	}
	return true
}

func NewInjector(cfg ProbeConfig, probeHost string) *Injector {
	probeHost = strings.TrimSpace(probeHost)
	if probeHost == "" {
		return &Injector{
			config:    cfg,
			probeHost: "",
			scriptTag: `<script src="` + EndpointProbeJS + `" defer></script>`,
			valid:     true,
		}
	}
	if !isValidProbeHost(probeHost) {
		return &Injector{
			config: cfg,
			valid:  false,
		}
	}
	return &Injector{
		config:    cfg,
		probeHost: probeHost,
		scriptTag: `<script src="https://` + probeHost + `/js/probe.js" defer></script>`,
		valid:     true,
	}
}

func (inj *Injector) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimSuffix(strings.ToLower(myhttp.StripPort(r.Host)), ".")

		if !inj.shouldInject(host, r.URL.Path) || myhttp.IsWebSocketUpgrade(r) || !mightReturnHTML(r) {
			next.ServeHTTP(w, r)
			return
		}

		// Strip Accept-Encoding on a shallow clone so neither downstream proxy
		// compression nor the origin returns a compressed body we cannot safely
		// inspect or inject into.
		req := r
		if r.Header.Get("Accept-Encoding") != "" {
			req = r.Clone(r.Context())
			req.Header.Del("Accept-Encoding")
		}

		capture := &responseCapture{
			ResponseWriter: w,
			header:         make(http.Header),
		}
		next.ServeHTTP(capture, req)

		if capture.passthrough {
			return
		}

		status := capture.statusCode
		if status == 0 {
			status = http.StatusOK
		}

		// Never inject raw script bytes into already-encoded or non-HTML bodies.
		ct := capture.header.Get("Content-Type")
		if capture.header.Get("Content-Encoding") != "" || !isHTML(ct) {
			copyHeaders(w.Header(), capture.header)
			w.WriteHeader(status)
			_, _ = w.Write(capture.body.Bytes())
			return
		}

		body := capture.body.Bytes()
		tag := inj.scriptTag
		if inj.probeHost == "" {
			if nonce := extractCSPNonce(capture.header.Values("Content-Security-Policy")); nonce != "" {
				tag = `<script src="` + EndpointProbeJS + `" nonce="` + nonce + `" defer></script>`
			}
		}
		modified := inj.injectScriptWithTag(body, tag)

		copyHeaders(w.Header(), capture.header)

		if inj.probeHost != "" {
			if csps := w.Header().Values("Content-Security-Policy"); len(csps) > 0 {
				updated := make([]string, len(csps))
				for i, csp := range csps {
					updated[i] = inj.modifyCSP(csp)
				}
				w.Header().Del("Content-Security-Policy")
				for _, csp := range updated {
					w.Header().Add("Content-Security-Policy", csp)
				}
			}
		}

		w.Header().Del("Content-Length")
		w.WriteHeader(status)
		_, _ = w.Write(modified)
	})
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func (inj *Injector) shouldInject(host, reqPath string) bool {
	if !inj.valid {
		return false
	}
	if !inj.config.ProbeInjectEnabled(host) {
		return false
	}

	cleaned := path.Clean(strings.ReplaceAll(reqPath, "\\", "/"))
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	for _, prefix := range inj.config.ProbeExcludePrefixes(host) {
		if prefix == "" {
			continue
		}
		if strings.HasPrefix(reqPath, prefix) || strings.HasPrefix(cleaned, prefix) {
			return false
		}
	}

	return true
}

// indexASCIIFold finds the first index of lowerNeedle (which must be pure
// lowercase ASCII) inside body using ASCII-only case folding so byte offsets
// are guaranteed identical to body even when body contains multi-byte UTF-8
// runes whose Unicode lowercasing changes byte length (e.g. U+0130 'İ').
func indexASCIIFold(body, lowerNeedle []byte) int {
	n := len(lowerNeedle)
	if n == 0 || len(body) < n {
		return -1
	}
	for i := 0; i <= len(body)-n; i++ {
		match := true
		for j := 0; j < n; j++ {
			b := body[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func extractCSPNonce(csps []string) string {
	for _, csp := range csps {
		if csp == "" {
			continue
		}
		for _, directive := range strings.Split(csp, ";") {
			d := strings.TrimSpace(directive)
			if strings.HasPrefix(strings.ToLower(d), "script-src") {
				fields := strings.Fields(d)
				if len(fields) > 0 && strings.EqualFold(fields[0], "script-src") {
					if m := cspNonceRegex.FindStringSubmatch(d); len(m) == 2 {
						return m[1]
					}
				}
			}
		}
	}
	for _, csp := range csps {
		if m := cspNonceRegex.FindStringSubmatch(csp); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func (inj *Injector) injectScriptWithTag(body []byte, tag string) []byte {
	if inj.probeHost == "" {
		if indexASCIIFold(body, []byte(`src="`+EndpointProbeJS+`"`)) >= 0 ||
			indexASCIIFold(body, []byte(`src='`+EndpointProbeJS+`'`)) >= 0 {
			return body
		}
	}

	if idx := indexASCIIFold(body, []byte("</head>")); idx != -1 {
		result := make([]byte, 0, len(body)+len(tag))
		result = append(result, body[:idx]...)
		result = append(result, tag...)
		result = append(result, body[idx:]...)
		return result
	}

	if idx := indexASCIIFold(body, []byte("</body>")); idx != -1 {
		result := make([]byte, 0, len(body)+len(tag))
		result = append(result, body[:idx]...)
		result = append(result, tag...)
		result = append(result, body[idx:]...)
		return result
	}

	return append(body, []byte(tag)...)
}

func (inj *Injector) modifyCSP(csp string) string {
	directives := strings.Split(csp, ";")
	modified := make([]string, 0, len(directives))
	probeOrigin := "https://" + inj.probeHost

	for _, d := range directives {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		fields := strings.Fields(d)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if (name == "script-src" || name == "connect-src") && !containsCSPSource(fields[1:], inj.probeHost, probeOrigin) {
			d += " " + probeOrigin
		}

		modified = append(modified, d)
	}

	return strings.Join(modified, "; ")
}

func containsCSPSource(tokens []string, host, origin string) bool {
	for _, tok := range tokens {
		if strings.EqualFold(tok, host) || strings.EqualFold(tok, origin) {
			return true
		}
	}
	return false
}

func isHTML(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType := ct
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		mediaType = strings.TrimSpace(ct[:i])
	}
	return strings.EqualFold(mediaType, "text/html") || strings.EqualFold(mediaType, "application/xhtml+xml")
}

type responseCapture struct {
	http.ResponseWriter
	header      http.Header
	body        bytes.Buffer
	statusCode  int
	wroteHeader bool
	passthrough bool
}

func (rc *responseCapture) Header() http.Header {
	return rc.header
}

func (rc *responseCapture) Unwrap() http.ResponseWriter {
	return rc.ResponseWriter
}

func (rc *responseCapture) enterPassthrough(code int) {
	rc.passthrough = true
	copyHeaders(rc.ResponseWriter.Header(), rc.header)
	rc.ResponseWriter.WriteHeader(code)
	if rc.body.Len() > 0 {
		_, _ = rc.ResponseWriter.Write(rc.body.Bytes())
		rc.body.Reset()
	}
}

func (rc *responseCapture) Write(b []byte) (int, error) {
	if !rc.wroteHeader {
		rc.WriteHeader(http.StatusOK)
	}
	if rc.passthrough {
		return rc.ResponseWriter.Write(b)
	}
	if rc.body.Len()+len(b) > maxInjectBytes {
		rc.enterPassthrough(rc.statusCode)
		return rc.ResponseWriter.Write(b)
	}
	return rc.body.Write(b)
}

func (rc *responseCapture) WriteHeader(code int) {
	if rc.wroteHeader {
		return
	}
	rc.wroteHeader = true
	rc.statusCode = code

	ct := rc.header.Get("Content-Type")
	ce := rc.header.Get("Content-Encoding")

	// Stream directly without buffering for SSE, pre-compressed, known non-HTML,
	// or large responses.
	if myhttp.IsSSEContentType(ct) || ce != "" || (ct != "" && !isHTML(ct)) {
		rc.enterPassthrough(code)
		return
	}

	if cl := rc.header.Get("Content-Length"); cl != "" {
		if size, err := strconv.ParseInt(cl, 10, 64); err == nil && size > maxInjectBytes {
			rc.enterPassthrough(code)
			return
		}
	}
}

func (rc *responseCapture) Flush() {
	if rc.passthrough {
		if f, ok := rc.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
	}
}
