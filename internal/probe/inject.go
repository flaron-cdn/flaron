package probe

import (
	"bytes"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"

	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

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
}

func NewInjector(cfg ProbeConfig, probeHost string) *Injector {
	tag := ""
	if probeHost != "" {
		tag = `<script src="https://` + probeHost + `/js/probe.js" defer></script>`
	}
	return &Injector{
		config:    cfg,
		probeHost: probeHost,
		scriptTag: tag,
	}
}

func (inj *Injector) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := myhttp.StripPort(r.Host)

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
		modified := inj.injectScript(body)

		copyHeaders(w.Header(), capture.header)

		if csp := w.Header().Get("Content-Security-Policy"); csp != "" {
			w.Header().Set("Content-Security-Policy", inj.modifyCSP(csp))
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

func (inj *Injector) shouldInject(host, path string) bool {
	if inj.probeHost == "" {
		return false
	}
	if !inj.config.ProbeInjectEnabled(host) {
		return false
	}

	for _, prefix := range inj.config.ProbeExcludePrefixes(host) {
		if strings.HasPrefix(path, prefix) {
			return false
		}
	}

	return true
}

func (inj *Injector) injectScript(body []byte) []byte {
	tag := inj.scriptTag
	lower := bytes.ToLower(body)

	if idx := bytes.Index(lower, []byte("</head>")); idx != -1 {
		result := make([]byte, 0, len(body)+len(tag))
		result = append(result, body[:idx]...)
		result = append(result, tag...)
		result = append(result, body[idx:]...)
		return result
	}

	if idx := bytes.Index(lower, []byte("</body>")); idx != -1 {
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

	for _, d := range directives {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}

		if strings.HasPrefix(d, "script-src") && !strings.Contains(d, inj.probeHost) {
			d += " " + inj.probeHost
		}
		if strings.HasPrefix(d, "connect-src") && !strings.Contains(d, inj.probeHost) {
			d += " " + inj.probeHost
		}

		modified = append(modified, d)
	}

	return strings.Join(modified, "; ")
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

func (rc *responseCapture) ReadFrom(r io.Reader) (int64, error) {
	if rc.passthrough {
		return io.Copy(rc.ResponseWriter, r)
	}
	return rc.body.ReadFrom(r)
}
