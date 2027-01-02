package shield

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"text/template/parse"
)

const (
	defaultChallengeTitle        = "Checking your browser"
	defaultChallengeMessage      = "Checking your browser…"
	defaultRateLimitTitle        = "Too many requests"
	defaultRateLimitMessage      = "Heavy automated traffic right now — please try again in a moment."
	defaultRateLimitLoginMessage = "Heavy automated traffic right now — log in for unlimited access, or try again in a moment."
	defaultLoginLabel            = "Log in"

	maxCachedCustomTemplates = 256
)

//go:embed templates/challenge.html templates/429.html
var shieldTemplateFS embed.FS

//go:embed assets/load.mjs assets/gate.js assets/passive.js assets/spa-bridge.js
var shieldAssetFS embed.FS

// pageTemplateData holds normalized template fields for both default and custom HTML templates.
type pageTemplateData struct {
	Title             string
	Subtitle          string
	Message           string
	TraceID           string
	ContactURL        string
	LoginURL          string
	LoginLabel        string
	LogoURL           string
	DoneLogoURL       string
	CustomCSS         template.CSS
	HasThemeCSSAsset  bool
	RetryURL          string
	RetryAfterSeconds int
	ClientConfigJSON  template.JS
}

// ThemeManager renders neutral default or per-domain customized Shield HTML pages
// and serves strictly domain-scoped static assets.
type ThemeManager struct {
	challengeTmpl *template.Template
	rateLimitTmpl *template.Template
	loadMJS       []byte

	customMu    sync.RWMutex
	customCache map[[32]byte]*template.Template
}

// Compile-time interface conformance check against ThemeProvider.
var _ ThemeProvider = (*ThemeManager)(nil)

// NewThemeManager parses embedded Shield default templates and loads the embedded JS engine.
func NewThemeManager() (*ThemeManager, error) {
	chTmpl, err := template.ParseFS(shieldTemplateFS, "templates/challenge.html")
	if err != nil {
		return nil, fmt.Errorf("shield: parse challenge template: %w", err)
	}
	rlTmpl, err := template.ParseFS(shieldTemplateFS, "templates/429.html")
	if err != nil {
		return nil, fmt.Errorf("shield: parse 429 template: %w", err)
	}
	loadJS, err := fs.ReadFile(shieldAssetFS, "assets/load.mjs")
	if err != nil {
		return nil, fmt.Errorf("shield: read embedded load.mjs: %w", err)
	}
	if _, err := fs.ReadFile(shieldAssetFS, "assets/gate.js"); err != nil {
		return nil, fmt.Errorf("shield: read embedded gate.js: %w", err)
	}
	if _, err := fs.ReadFile(shieldAssetFS, "assets/passive.js"); err != nil {
		return nil, fmt.Errorf("shield: read embedded passive.js: %w", err)
	}
	if _, err := fs.ReadFile(shieldAssetFS, "assets/spa-bridge.js"); err != nil {
		return nil, fmt.Errorf("shield: read embedded spa-bridge.js: %w", err)
	}
	return &ThemeManager{
		challengeTmpl: chTmpl,
		rateLimitTmpl: rlTmpl,
		loadMJS:       loadJS,
		customCache:   make(map[[32]byte]*template.Template),
	}, nil
}

// MustNewThemeManager returns a ThemeManager or panics if embedded assets are invalid.
func MustNewThemeManager() *ThemeManager {
	tm, err := NewThemeManager()
	if err != nil {
		panic(err)
	}
	return tm
}

// SanitizeCustomCSS prevents breaking out of an inline <style> tag.
func SanitizeCustomCSS(raw string) template.CSS {
	if raw == "" {
		return ""
	}
	cleaned := raw
	for {
		lower := strings.ToLower(cleaned)
		idx := strings.Index(lower, "</style")
		if idx < 0 {
			break
		}
		cleaned = cleaned[:idx] + cleaned[idx+len("</style"):]
	}
	cleaned = strings.ReplaceAll(cleaned, "<!--", "")
	cleaned = strings.ReplaceAll(cleaned, "-->", "")
	return template.CSS(cleaned)
}

// RenderChallenge renders the PoW challenge page using theme customization if present,
// or neutral defaults otherwise.
func (tm *ThemeManager) RenderChallenge(w http.ResponseWriter, statusCode int, theme *ThemeConfig, traceID, retryURL string, clientCfg ClientShieldConfig) error {
	if statusCode <= 0 {
		statusCode = http.StatusForbidden
	}

	data, err := buildChallengeData(theme, traceID, retryURL, clientCfg)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	if theme != nil && strings.TrimSpace(theme.CustomChallengeHTML) != "" {
		if err := tm.renderCustomHTML(&buf, theme.CustomChallengeHTML, data); err != nil {
			return err
		}
	} else {
		if err := tm.challengeTmpl.Execute(&buf, data); err != nil {
			return err
		}
	}

	setNoCacheHTMLHeaders(w)
	w.WriteHeader(statusCode)
	_, err = w.Write(buf.Bytes())
	return err
}

// RenderRateLimit renders the friendly 429 page with immediate client-side localStorage
// auto-upgrade configured via window.__FLARON_SHIELD_CONFIG__.
func (tm *ThemeManager) RenderRateLimit(w http.ResponseWriter, theme *ThemeConfig, traceID, retryURL string, retryAfterSeconds int, clientCfg ClientShieldConfig) error {
	data, err := buildRateLimitData(theme, traceID, retryURL, retryAfterSeconds, clientCfg)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	if theme != nil && strings.TrimSpace(theme.Custom429HTML) != "" {
		if err := tm.renderCustomHTML(&buf, theme.Custom429HTML, data); err != nil {
			return err
		}
	} else {
		if err := tm.rateLimitTmpl.Execute(&buf, data); err != nil {
			return err
		}
	}

	setNoCacheHTMLHeaders(w)
	if retryAfterSeconds > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
	}
	w.WriteHeader(http.StatusTooManyRequests)
	_, err = w.Write(buf.Bytes())
	return err
}

// ServeBuiltInScript serves embedded Shield JS scripts ("gate.js", "passive.js", or "spa-bridge.js").
func ServeBuiltInScript(w http.ResponseWriter, r *http.Request, scriptName string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var filePath string
	switch scriptName {
	case "gate.js":
		filePath = "assets/gate.js"
	case "passive.js":
		filePath = "assets/passive.js"
	case "spa-bridge.js":
		filePath = "assets/spa-bridge.js"
	default:
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(shieldAssetFS, filePath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// ServeAsset serves built-in neutral load.mjs or per-domain uploaded assets from theme.Assets.
// Assets in theme.Assets are strictly scoped to the domain owning theme; any unknown asset
// or path traversal returns 404 Not Found.
func (tm *ThemeManager) ServeAsset(w http.ResponseWriter, r *http.Request, theme *ThemeConfig, assetName string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rel := strings.TrimPrefix(assetName, EndpointAssetsPrefix)
	if !isSafeAssetName(rel) {
		http.NotFound(w, r)
		return
	}

	if rel == "load.mjs" {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(tm.loadMJS)
		}
		return
	}

	if theme == nil || len(theme.Assets) == 0 {
		http.NotFound(w, r)
		return
	}

	asset, ok := theme.Assets[rel]
	if !ok {
		http.NotFound(w, r)
		return
	}

	ct := strings.TrimSpace(asset.ContentType)
	if ct == "" {
		ct = inferAssetContentType(rel, asset.Data)
	}
	if !isAllowedUploadedAssetContentType(ct) {
		http.NotFound(w, r)
		return
	}
	// Prevent active script execution if an uploaded asset is opened directly.
	if strings.Contains(strings.ToLower(ct), "svg") {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	} else {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(asset.Data)
	}
}

const legacyShieldAssetsPrefix = "/_edge/shield/assets/"

// normalizeThemeAssetURL rewrites legacy /_edge/shield/assets/ references to
// the flat /.edge/assets/ namespace without serving any legacy HTTP routes.
func normalizeThemeAssetURL(raw string) string {
	v := strings.TrimSpace(raw)
	if strings.HasPrefix(v, legacyShieldAssetsPrefix) {
		return EndpointAssetsPrefix + strings.TrimPrefix(v, legacyShieldAssetsPrefix)
	}
	return v
}

func buildChallengeData(theme *ThemeConfig, traceID, retryURL string, clientCfg ClientShieldConfig) (pageTemplateData, error) {
	cfg := normalizeClientConfig(theme, clientCfg)
	cfgJSON, err := marshalSafeClientConfig(cfg)
	if err != nil {
		return pageTemplateData{}, err
	}

	d := pageTemplateData{
		Title:            defaultChallengeTitle,
		Message:          defaultChallengeMessage,
		TraceID:          strings.TrimSpace(traceID),
		RetryURL:         normalizeRetryURL(retryURL),
		ClientConfigJSON: cfgJSON,
	}
	if theme != nil {
		if v := strings.TrimSpace(theme.Title); v != "" {
			d.Title = v
		}
		d.Subtitle = strings.TrimSpace(theme.Subtitle)
		if v := strings.TrimSpace(theme.ChallengeMessage); v != "" {
			d.Message = v
		}
		d.ContactURL = strings.TrimSpace(theme.ContactURL)
		d.LoginURL = strings.TrimSpace(theme.LoginURL)
		d.LoginLabel = strings.TrimSpace(theme.LoginLabel)
		d.LogoURL = normalizeThemeAssetURL(theme.LogoURL)
		d.DoneLogoURL = normalizeThemeAssetURL(theme.DoneLogoURL)
		d.CustomCSS = SanitizeCustomCSS(theme.CustomCSS)
		if _, ok := theme.Assets["theme.css"]; ok {
			d.HasThemeCSSAsset = true
		}
	}
	if d.LoginURL == "" {
		d.LoginURL = cfg.LoginURL
	}
	if d.LoginLabel == "" {
		d.LoginLabel = defaultLoginLabel
	}
	return d, nil
}

func buildRateLimitData(theme *ThemeConfig, traceID, retryURL string, retryAfterSeconds int, clientCfg ClientShieldConfig) (pageTemplateData, error) {
	cfg := normalizeClientConfig(theme, clientCfg)
	cfgJSON, err := marshalSafeClientConfig(cfg)
	if err != nil {
		return pageTemplateData{}, err
	}

	d := pageTemplateData{
		Title:             defaultRateLimitTitle,
		TraceID:           strings.TrimSpace(traceID),
		RetryURL:          normalizeRetryURL(retryURL),
		RetryAfterSeconds: retryAfterSeconds,
		ClientConfigJSON:  cfgJSON,
	}
	if theme != nil {
		if v := strings.TrimSpace(theme.RateLimitTitle); v != "" {
			d.Title = v
		}
		d.Subtitle = strings.TrimSpace(theme.Subtitle)
		if v := strings.TrimSpace(theme.RateLimitMessage); v != "" {
			d.Message = v
		}
		d.ContactURL = strings.TrimSpace(theme.ContactURL)
		d.LoginURL = strings.TrimSpace(theme.LoginURL)
		d.LoginLabel = strings.TrimSpace(theme.LoginLabel)
		d.LogoURL = normalizeThemeAssetURL(theme.LogoURL)
		d.DoneLogoURL = normalizeThemeAssetURL(theme.DoneLogoURL)
		d.CustomCSS = SanitizeCustomCSS(theme.CustomCSS)
		if _, ok := theme.Assets["theme.css"]; ok {
			d.HasThemeCSSAsset = true
		}
	}
	if d.LoginURL == "" {
		d.LoginURL = cfg.LoginURL
	}
	if d.LoginLabel == "" {
		d.LoginLabel = defaultLoginLabel
	}
	if d.Message == "" {
		if d.LoginURL != "" {
			d.Message = defaultRateLimitLoginMessage
		} else {
			d.Message = defaultRateLimitMessage
		}
	}
	return d, nil
}

func (tm *ThemeManager) renderCustomHTML(buf *bytes.Buffer, rawHTML string, data pageTemplateData) error {
	tmpl, err := tm.getOrCompileCustomTemplate(rawHTML)
	if err != nil {
		return fmt.Errorf("shield: parse custom HTML template: %w", err)
	}
	if err := tmpl.Execute(buf, data); err != nil {
		return err
	}
	// Ensure window.__FLARON_SHIELD_CONFIG__ is available if custom HTML loads load.mjs
	// without explicitly interpolating ClientConfigJSON.
	out := buf.String()
	if !strings.Contains(out, "__FLARON_SHIELD_CONFIG__") {
		scriptTag := "<script>window.__FLARON_SHIELD_CONFIG__=" + string(data.ClientConfigJSON) + ";</script>"
		lower := strings.ToLower(out)
		if idx := strings.LastIndex(lower, "</body>"); idx >= 0 {
			buf.Reset()
			buf.WriteString(out[:idx])
			buf.WriteString(scriptTag)
			buf.WriteString(out[idx:])
		} else {
			buf.WriteString(scriptTag)
		}
	}
	return nil
}

func (tm *ThemeManager) getOrCompileCustomTemplate(rawHTML string) (*template.Template, error) {
	sum := sha256.Sum256([]byte(rawHTML))

	tm.customMu.RLock()
	if cached, ok := tm.customCache[sum]; ok {
		tm.customMu.RUnlock()
		return cached, nil
	}
	tm.customMu.RUnlock()

	parsed, err := template.New("custom").Parse(rawHTML)
	if err != nil {
		return nil, err
	}
	// Reject {{define}}/{{template}}/{{block}} nodes to prevent recursive
	// template expansion DoS.
	if len(parsed.Templates()) > 1 {
		return nil, fmt.Errorf("custom template must not define nested templates")
	}
	if parsed.Tree != nil && hasTemplateCallNode(parsed.Tree.Root) {
		return nil, fmt.Errorf("custom template must not invoke {{template}} or {{block}}")
	}

	tm.customMu.Lock()
	if len(tm.customCache) >= maxCachedCustomTemplates {
		tm.customCache = make(map[[32]byte]*template.Template)
	}
	tm.customCache[sum] = parsed
	tm.customMu.Unlock()
	return parsed, nil
}

func hasTemplateCallNode(n parse.Node) bool {
	if n == nil {
		return false
	}
	switch node := n.(type) {
	case *parse.TemplateNode:
		return true
	case *parse.ListNode:
		if node == nil {
			return false
		}
		for _, child := range node.Nodes {
			if hasTemplateCallNode(child) {
				return true
			}
		}
	case *parse.IfNode:
		return hasTemplateCallNode(node.List) || hasTemplateCallNode(node.ElseList)
	case *parse.RangeNode:
		return hasTemplateCallNode(node.List) || hasTemplateCallNode(node.ElseList)
	case *parse.WithNode:
		return hasTemplateCallNode(node.List) || hasTemplateCallNode(node.ElseList)
	}
	return false
}

func normalizeClientConfig(theme *ThemeConfig, cfg ClientShieldConfig) ClientShieldConfig {
	if strings.TrimSpace(cfg.VerifyEndpoint) == "" {
		cfg.VerifyEndpoint = EndpointVerifySession
	}
	if strings.TrimSpace(cfg.MakeChallengeEndpoint) == "" {
		cfg.MakeChallengeEndpoint = EndpointMakeChallenge
	}
	if strings.TrimSpace(cfg.VerifyChallengeEndpoint) == "" {
		cfg.VerifyChallengeEndpoint = EndpointVerifyChallenge
	}
	if strings.TrimSpace(cfg.LoginURL) == "" && theme != nil {
		cfg.LoginURL = strings.TrimSpace(theme.LoginURL)
	}
	return cfg
}

func marshalSafeClientConfig(cfg ClientShieldConfig) (template.JS, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	// Escape sequences that could close a <script> tag or break JS string literals.
	s := string(b)
	s = strings.ReplaceAll(s, "</", `<\/`)
	s = strings.ReplaceAll(s, "<!--", `\u003c!--`)
	s = strings.ReplaceAll(s, "\u2028", `\u2028`)
	s = strings.ReplaceAll(s, "\u2029", `\u2029`)
	return template.JS(s), nil
}

func normalizeRetryURL(u string) string {
	u = strings.TrimSpace(u)
	if !strings.HasPrefix(u, "/") || strings.HasPrefix(u, "//") || strings.HasPrefix(u, `/\`) || strings.ContainsAny(u, "\r\n\x00") {
		return "."
	}
	return u
}

func isAllowedUploadedAssetContentType(ct string) bool {
	mediaType := strings.ToLower(strings.TrimSpace(ct))
	if idx := strings.IndexByte(mediaType, ';'); idx >= 0 {
		mediaType = strings.TrimSpace(mediaType[:idx])
	}
	switch {
	case mediaType == "text/css":
		return true
	case strings.HasPrefix(mediaType, "image/"):
		return true
	case strings.HasPrefix(mediaType, "font/"):
		return true
	default:
		return false
	}
}

func isSafeAssetName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
		return false
	}
	return path.Clean(name) == name
}

func setNoCacheHTMLHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
}

func inferAssetContentType(file string, data []byte) string {
	switch strings.ToLower(path.Ext(file)) {
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".webp":
		return "image/webp"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".ico":
		return "image/x-icon"
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	default:
		if len(data) > 0 {
			return http.DetectContentType(data)
		}
		return "application/octet-stream"
	}
}
