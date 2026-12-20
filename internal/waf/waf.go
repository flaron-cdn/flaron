package waf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/flaron-cdn/flaron/internal/analytics"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

const (
	// DefaultRequestBodyLimit matches the 50 MiB limit used in the Ansible
	// Caddyfile (SecRequestBodyLimit 52428800).
	DefaultRequestBodyLimit = 50 << 20 // 50 MiB

	// DefaultRequestBodyNoFilesLimit caps non-multipart request bodies
	// inspected by Coraza (1 MiB by default).
	DefaultRequestBodyNoFilesLimit = 1 << 20 // 1 MiB

	// BodyLimitActionReject rejects oversized request bodies with HTTP 413.
	BodyLimitActionReject = "reject"

	// BodyLimitActionSkip bypasses WAF body inspection when a request body
	// exceeds the inspection cap, streaming it directly to the origin.
	BodyLimitActionSkip = "skip"

	// internalWAFPLHeader is an internal-only synthetic header injected solely
	// into Coraza transactions (never copied from client headers or forwarded
	// to origins) so per-domain ParanoiaLevel drives CRS tx.blocking_paranoia_level.
	internalWAFPLHeader = "X-Flaron-Internal-Waf-Pl"
)

// emptyFS is a read-only fs.FS with zero files, used to sandbox Coraza engines
// that do not load an external CRS directory so no host filesystem paths can be opened.
type emptyFS struct{}

func (emptyFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

var allowedSecLangDirectives = map[string]struct{}{
	"secrule":                  {},
	"secruleremovebyid":        {},
	"secruleremovebytag":       {},
	"secruleremovebymsg":       {},
	"secruleupdateactionbyid":  {},
	"secruleupdatetargetbyid":  {},
	"secruleupdatetargetbytag": {},
	"secaction":                {},
	"secmarker":                {},
}

var forbiddenSecLangSubstrings = []string{
	"@inspectfile",
	"@pmfromfile",
	"@ipmatchfromfile",
	"@geolookup",
	"ctl:ruleengine",
	"ctl:auditengine",
	"ctl:auditlogparts",
	"ctl:debugloglevel",
}

// ValidateCustomRules verifies that every user-supplied SecLang custom rule
// uses only allowlisted safe rule directives and contains no filesystem,
// command-execution, remote-rule, or engine-disabling operators/actions.
func ValidateCustomRules(rules []string) error {
	for idx, raw := range rules {
		// Rejoin backslash-continued lines before checking directive tokens.
		logicalLines := splitLogicalSecLangLines(raw)
		for _, line := range logicalLines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) == 0 {
				continue
			}
			directive := strings.ToLower(fields[0])
			if _, ok := allowedSecLangDirectives[directive]; !ok {
				return fmt.Errorf("custom rule #%d: forbidden SecLang directive %q", idx+1, fields[0])
			}
			lower := strings.ToLower(trimmed)
			for _, bad := range forbiddenSecLangSubstrings {
				if strings.Contains(lower, bad) {
					return fmt.Errorf("custom rule #%d: forbidden SecLang operator/control %q", idx+1, bad)
				}
			}
			if hasExecAction(lower) {
				return fmt.Errorf("custom rule #%d: forbidden SecLang action \"exec\"", idx+1)
			}
		}
	}
	return nil
}

func splitLogicalSecLangLines(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	rawLines := strings.Split(raw, "\n")
	var out []string
	var buf strings.Builder
	for _, l := range rawLines {
		trimmedRight := strings.TrimRight(l, " \t")
		if strings.HasSuffix(trimmedRight, "\\") {
			buf.WriteString(strings.TrimSuffix(trimmedRight, "\\"))
			buf.WriteByte(' ')
			continue
		}
		buf.WriteString(l)
		out = append(out, buf.String())
		buf.Reset()
	}
	if buf.Len() > 0 {
		out = append(out, buf.String())
	}
	return out
}

func hasExecAction(lower string) bool {
	// Detect exec:/... action preceded by delimiter (", ', comma, or whitespace).
	idx := 0
	for {
		pos := strings.Index(lower[idx:], "exec:")
		if pos < 0 {
			return false
		}
		abs := idx + pos
		if abs == 0 {
			return true
		}
		prev := lower[abs-1]
		if prev == ',' || prev == '"' || prev == '\'' || prev == ' ' || prev == '\t' {
			return true
		}
		idx = abs + len("exec:")
	}
}

// DomainWAFConfig holds per-domain WAF settings stored in the Raft cluster.
type DomainWAFConfig struct {
	Enabled            bool
	ParanoiaLevel      int
	DetectionOnly      bool
	MaxBodyBytes       int64
	BodyBypassPrefixes []string
	BodyLimitAction    string
}

// DomainConfigProvider retrieves WAF configuration for a given domain.
type DomainConfigProvider interface {
	WAFConfigForDomain(domain string) (DomainWAFConfig, bool)
}

// AuditEntry is a single WAF event record.
type AuditEntry struct {
	Timestamp   string `json:"timestamp"`
	Domain      string `json:"domain"`
	ClientIP    string `json:"client_ip"`
	RuleID      int    `json:"rule_id"`
	Severity    string `json:"severity"`
	Action      string `json:"action"`
	URI         string `json:"uri"`
	MatchedData string `json:"matched_data"`
}

// AuditLogger receives WAF audit events.
type AuditLogger interface {
	Log(entry AuditEntry)
}

// GlobalConfig holds cluster-wide WAF settings (mapped from pb.WAFConfig).
type GlobalConfig struct {
	Configured           bool
	GlobalEnabled        bool
	DefaultParanoiaLevel int
	DefaultMaxBodyBytes  int64
	Exclusions           []Exclusion
	CustomRules          []string
	DomainCustomRules    map[string][]string
}

// Exclusion suppresses specific Coraza rule IDs either globally (Domain == "" or "*")
// or for a specific domain (exact match or wildcard "*.example.com").
type Exclusion struct {
	Domain  string
	RuleIDs []int
	Reason  string
}

// Config configures the WAF middleware.
type Config struct {
	DomainConfig            DomainConfigProvider
	GlobalConfig            *GlobalConfig
	AuditLogger             AuditLogger
	Logger                  *slog.Logger
	CRSPath                 string
	RequestBodyLimit        int64
	RequestBodyNoFilesLimit int64
}

// Middleware is an HTTP middleware that applies WAF rules per domain.
type Middleware struct {
	mu            sync.RWMutex
	buildMu       sync.Mutex
	crsPath       string
	bodyLimit     int64
	noFilesLimit  int64
	globalCfg     GlobalConfig
	engine        coraza.WAF
	domainEngines map[string]coraza.WAF
	domainConfig  DomainConfigProvider
	auditLogger   AuditLogger
	logger        *slog.Logger
}

// NewMiddleware creates a WAF middleware with an initial Coraza engine.
func NewMiddleware(cfg Config) (*Middleware, error) {
	if cfg.DomainConfig == nil {
		return nil, fmt.Errorf("waf: DomainConfig is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	bodyLimit := cfg.RequestBodyLimit
	if bodyLimit <= 0 {
		bodyLimit = DefaultRequestBodyLimit
	}
	noFilesLimit := cfg.RequestBodyNoFilesLimit
	if noFilesLimit <= 0 {
		noFilesLimit = DefaultRequestBodyNoFilesLimit
	}
	if noFilesLimit > bodyLimit {
		noFilesLimit = bodyLimit
	}

	globalCfg := GlobalConfig{GlobalEnabled: true}
	if cfg.GlobalConfig != nil {
		globalCfg = *cfg.GlobalConfig
	}

	engine, domainEngines, err := buildEngines(cfg.CRSPath, bodyLimit, noFilesLimit, globalCfg)
	if err != nil {
		return nil, fmt.Errorf("waf: build engine: %w", err)
	}

	return &Middleware{
		crsPath:       cfg.CRSPath,
		bodyLimit:     bodyLimit,
		noFilesLimit:  noFilesLimit,
		globalCfg:     globalCfg,
		engine:        engine,
		domainEngines: domainEngines,
		domainConfig:  cfg.DomainConfig,
		auditLogger:   cfg.AuditLogger,
		logger:        cfg.Logger,
	}, nil
}

// ApplyGlobalConfig compiles and atomically activates cluster-wide WAF settings
// (master enable switch, default paranoia level, default body limit, exclusions,
// global custom rules, and per-domain custom rules). If compilation fails, the
// previous engine remains active and the error is returned.
func (m *Middleware) ApplyGlobalConfig(cfg GlobalConfig) error {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()

	m.mu.RLock()
	crsPath := m.crsPath
	bodyLimit := m.bodyLimit
	noFilesLimit := m.noFilesLimit
	m.mu.RUnlock()

	if cfg.DefaultMaxBodyBytes > 0 {
		bodyLimit = cfg.DefaultMaxBodyBytes
		if noFilesLimit > bodyLimit {
			noFilesLimit = bodyLimit
		}
	}

	engine, domainEngines, err := buildEngines(crsPath, bodyLimit, noFilesLimit, cfg)
	if err != nil {
		return fmt.Errorf("waf: apply global config: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.globalCfg = cfg
	m.bodyLimit = bodyLimit
	m.noFilesLimit = noFilesLimit
	m.engine = engine
	m.domainEngines = domainEngines
	return nil
}

// SetBodyLimits updates request body inspection limits and rebuilds the engine atomically.
func (m *Middleware) SetBodyLimits(bodyLimit, noFilesLimit int64) error {
	if bodyLimit <= 0 {
		bodyLimit = DefaultRequestBodyLimit
	}
	if noFilesLimit <= 0 {
		noFilesLimit = DefaultRequestBodyNoFilesLimit
	}
	if noFilesLimit > bodyLimit {
		noFilesLimit = bodyLimit
	}

	m.buildMu.Lock()
	defer m.buildMu.Unlock()

	m.mu.RLock()
	crsPath := m.crsPath
	globalCfg := m.globalCfg
	same := m.bodyLimit == bodyLimit && m.noFilesLimit == noFilesLimit
	m.mu.RUnlock()
	if same {
		return nil
	}

	engine, domainEngines, err := buildEngines(crsPath, bodyLimit, noFilesLimit, globalCfg)
	if err != nil {
		return fmt.Errorf("waf: update body limits: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bodyLimit = bodyLimit
	m.noFilesLimit = noFilesLimit
	m.engine = engine
	m.domainEngines = domainEngines
	return nil
}

// Reload rebuilds the WAF engine atomically using the current global config and limits.
func (m *Middleware) Reload() error {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()

	m.mu.RLock()
	crsPath := m.crsPath
	bodyLimit := m.bodyLimit
	noFilesLimit := m.noFilesLimit
	globalCfg := m.globalCfg
	m.mu.RUnlock()

	engine, domainEngines, err := buildEngines(crsPath, bodyLimit, noFilesLimit, globalCfg)
	if err != nil {
		return fmt.Errorf("waf: rebuild engine: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.engine = engine
	m.domainEngines = domainEngines
	return nil
}

// Wrap returns an http.Handler that applies WAF inspection before next.
// Panic containment is provided by the surrounding pipeline; this middleware
// must not install its own recover() so panics propagate to the central
// hook drain and surface in pipeline metrics.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.RLock()
		globalCfg := m.globalCfg
		m.mu.RUnlock()

		if globalCfg.Configured && !globalCfg.GlobalEnabled {
			next.ServeHTTP(w, r)
			return
		}

		host := myhttp.NormalizeHost(r.Host)

		domainCfg, ok := m.lookupDomainConfig(host)
		if !ok || !domainCfg.Enabled {
			next.ServeHTTP(w, r)
			return
		}
		if domainCfg.ParanoiaLevel <= 0 && globalCfg.DefaultParanoiaLevel > 0 {
			domainCfg.ParanoiaLevel = globalCfg.DefaultParanoiaLevel
		}

		tx, blocked := m.inspectRequest(w, r, host, domainCfg)
		defer func() {
			tx.ProcessLogging()
			_ = tx.Close()
		}()
		if blocked {
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (m *Middleware) lookupDomainConfig(host string) (DomainWAFConfig, bool) {
	if cfg, ok := m.domainConfig.WAFConfigForDomain(host); ok {
		return cfg, true
	}
	if idx := strings.IndexByte(host, '.'); idx > 0 {
		parent := host[idx+1:]
		if strings.Contains(parent, ".") {
			if cfg, ok := m.domainConfig.WAFConfigForDomain("*." + parent); ok {
				return cfg, true
			}
		}
	}
	return DomainWAFConfig{}, false
}

// inspectRequest runs the Coraza engine against the request. Returns the open
// transaction (caller must defer ProcessLogging + Close AFTER next.ServeHTTP
// so temp-file-backed bodies > SecRequestBodyInMemoryLimit remain readable)
// and whether the request was blocked.
func (m *Middleware) engineForHost(host string) (coraza.WAF, int64, int64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.domainEngines) > 0 {
		if eng, ok := m.domainEngines[host]; ok && eng != nil {
			return eng, m.bodyLimit, m.noFilesLimit
		}
		if idx := strings.IndexByte(host, '.'); idx > 0 {
			parent := host[idx+1:]
			if strings.Contains(parent, ".") {
				if eng, ok := m.domainEngines["*."+parent]; ok && eng != nil {
					return eng, m.bodyLimit, m.noFilesLimit
				}
			}
		}
	}
	return m.engine, m.bodyLimit, m.noFilesLimit
}

func (m *Middleware) inspectRequest(w http.ResponseWriter, r *http.Request, host string, cfg DomainWAFConfig) (types.Transaction, bool) {
	engine, bodyLimit, noFilesLimit := m.engineForHost(host)

	tx := engine.NewTransaction()

	clientIP, clientPort := parseRemoteAddr(r.RemoteAddr)
	tx.ProcessConnection(clientIP, clientPort, host, 443)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)

	// ProcessURI does not populate ARGS — add query params explicitly,
	// including semicolon-separated params that Go's url.ParseQuery ignores.
	addQueryArguments(tx, r.URL.RawQuery)

	for k, vs := range r.Header {
		if strings.EqualFold(k, internalWAFPLHeader) {
			continue
		}
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.AddRequestHeader("Host", r.Host)
	if cfg.ParanoiaLevel >= 1 && cfg.ParanoiaLevel <= 4 {
		tx.AddRequestHeader(internalWAFPLHeader, strconv.Itoa(cfg.ParanoiaLevel))
	}

	if it := tx.ProcessRequestHeaders(); it != nil {
		m.logMatchedRules(tx, host, clientIP, r.URL.RequestURI(), cfg.DetectionOnly, it.RuleID)
		if !cfg.DetectionOnly {
			analytics.MarkWAFBlockedWithRule(r, firstMatchedRuleID(tx, it.RuleID))
			writeWAFErrorCORS(w, r)
			w.WriteHeader(it.Status)
			return tx, true
		}
	}

	// Skip body buffering and phase-2 body rules on configured bypass prefixes
	// (e.g. binary/encrypted media uploads) while keeping phase-1 header/URI
	// inspection active above.
	if matchesBodyBypassPrefix(r, cfg.BodyBypassPrefixes) {
		return tx, false
	}

	// WebSocket upgrades are GET handshakes without a request body; skip body
	// buffering while still running ProcessRequestBody so phase-2 URI/query/header
	// rules (e.g. SQLi/XSS) inspect the opening handshake.
	hasBody := !myhttp.IsWebSocketUpgrade(r) && r.Body != nil && r.Body != http.NoBody
	if hasBody {
		// Enforce effective inspection limit in Go before buffering into Coraza
		// because Coraza v3 does not enforce SecRequestBodyNoFilesLimit natively.
		// Per-domain WafMaxBodyBytes overrides cluster defaults when set (> 0).
		effectiveLimit := bodyLimit
		if cfg.MaxBodyBytes > 0 {
			effectiveLimit = cfg.MaxBodyBytes
		} else {
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if !strings.HasPrefix(ct, "multipart/form-data") && noFilesLimit > 0 && noFilesLimit < effectiveLimit {
				effectiveLimit = noFilesLimit
			}
		}
		skipOversized := strings.EqualFold(strings.TrimSpace(cfg.BodyLimitAction), BodyLimitActionSkip)
		if effectiveLimit > 0 && r.ContentLength > effectiveLimit {
			if skipOversized {
				return tx, false
			}
			m.logger.Warn("request body exceeds WAF inspection limit",
				"host", host, "content_length", r.ContentLength, "limit", effectiveLimit)
			if !cfg.DetectionOnly {
				analytics.MarkWAFBlockedWithRule(r, "body_limit")
				writeWAFErrorCORS(w, r)
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return tx, true
			}
		}

		bodyReader := io.Reader(r.Body)
		if skipOversized && effectiveLimit > 0 && r.ContentLength < 0 {
			// Unknown/chunked Content-Length: probe up to effectiveLimit+1 bytes.
			// If the body exceeds the cap, splice the buffered prefix back onto
			// the live stream and skip Coraza body inspection.
			origBody := r.Body
			buf, readErr := io.ReadAll(io.LimitReader(origBody, effectiveLimit+1))
			if readErr != nil {
				m.logger.Warn("failed to read request body into WAF",
					"host", host, "error", readErr)
				if !cfg.DetectionOnly {
					analytics.MarkWAFBlockedWithRule(r, "body_read_error")
					writeWAFErrorCORS(w, r)
					http.Error(w, "Bad Request", http.StatusBadRequest)
					return tx, true
				}
				r.Body = &compositeReadCloser{
					Reader: io.MultiReader(bytes.NewReader(buf), origBody),
					Closer: origBody,
				}
				return tx, false
			}
			if int64(len(buf)) > effectiveLimit {
				r.Body = &compositeReadCloser{
					Reader: io.MultiReader(bytes.NewReader(buf), origBody),
					Closer: origBody,
				}
				return tx, false
			}
			_ = origBody.Close()
			r.Body = io.NopCloser(bytes.NewReader(buf))
			bodyReader = bytes.NewReader(buf)
		} else if effectiveLimit > 0 {
			bodyReader = &limitCheckReader{r: r.Body, max: effectiveLimit}
		}

		it, _, err := tx.ReadRequestBodyFrom(bodyReader)
		if err != nil {
			m.logger.Warn("failed to read request body into WAF",
				"host", host, "error", err)
			if !cfg.DetectionOnly {
				analytics.MarkWAFBlockedWithRule(r, "body_read_error")
				writeWAFErrorCORS(w, r)
				var maxBytesErr *http.MaxBytesError
				if errors.Is(err, errBodyLimitExceeded) || errors.As(err, &maxBytesErr) {
					http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				} else {
					http.Error(w, "Bad Request", http.StatusBadRequest)
				}
				return tx, true
			}
		}
		if it != nil {
			m.logMatchedRules(tx, host, clientIP, r.URL.RequestURI(), cfg.DetectionOnly, it.RuleID)
			if !cfg.DetectionOnly {
				analytics.MarkWAFBlockedWithRule(r, firstMatchedRuleID(tx, it.RuleID))
				writeWAFErrorCORS(w, r)
				w.WriteHeader(it.Status)
				return tx, true
			}
		}
	}

	it, err := tx.ProcessRequestBody()
	if err != nil {
		m.logger.Warn("failed to process request body in WAF",
			"host", host, "error", err)
		if !cfg.DetectionOnly {
			analytics.MarkWAFBlockedWithRule(r, "body_process_error")
			writeWAFErrorCORS(w, r)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return tx, true
		}
	}
	if it != nil {
		m.logMatchedRules(tx, host, clientIP, r.URL.RequestURI(), cfg.DetectionOnly, it.RuleID)
		if !cfg.DetectionOnly {
			analytics.MarkWAFBlockedWithRule(r, firstMatchedRuleID(tx, it.RuleID))
			writeWAFErrorCORS(w, r)
			w.WriteHeader(it.Status)
			return tx, true
		}
	}

	if hasBody {
		// Replace body after ProcessRequestBody so downstream handlers read from offset 0.
		if reader, err := tx.RequestBodyReader(); err == nil {
			r.Body = io.NopCloser(reader)
		}
	}

	return tx, false
}

type compositeReadCloser struct {
	io.Reader
	io.Closer
}

func writeWAFErrorCORS(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Header.Get("Origin") == "" {
		return
	}
	if w.Header().Get("Access-Control-Allow-Origin") == "" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Add("Vary", "Origin")
	}
}

func cleanWAFPath(raw string) string {
	if raw == "" {
		return "/"
	}
	cleaned := path.Clean(raw)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

func hasAmbiguousWAFPathEncoding(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return true
	}
	if strings.Contains(r.URL.Path, "\\") || strings.Contains(r.URL.Path, "..") {
		return true
	}
	raw := strings.ToLower(r.URL.EscapedPath())
	return strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") || strings.Contains(raw, "%2e")
}

func matchesBodyBypassPrefix(r *http.Request, prefixes []string) bool {
	if len(prefixes) == 0 || hasAmbiguousWAFPathEncoding(r) {
		return false
	}
	cleanedPath := cleanWAFPath(r.URL.Path)
	rawPath := r.URL.Path
	for _, prefix := range prefixes {
		p := strings.TrimSpace(prefix)
		if p == "" || !strings.HasPrefix(p, "/") {
			continue
		}
		cleanPrefix := cleanWAFPath(p)
		if cleanPrefix == "/" {
			return true
		}
		matchClean := cleanedPath == cleanPrefix || strings.HasPrefix(cleanedPath, cleanPrefix+"/")
		matchRaw := rawPath == cleanPrefix || strings.HasPrefix(rawPath, cleanPrefix+"/")
		if matchClean && matchRaw {
			return true
		}
	}
	return false
}

var errBodyLimitExceeded = errors.New("waf: request body exceeds inspection limit")

type limitCheckReader struct {
	r    io.Reader
	max  int64
	read int64
}

func (l *limitCheckReader) Read(p []byte) (int, error) {
	if l.read >= l.max {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			return 0, errBodyLimitExceeded
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	remain := l.max - l.read
	if int64(len(p)) > remain {
		p = p[:remain]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	return n, err
}

func addQueryArguments(tx types.Transaction, rawQuery string) {
	if rawQuery == "" {
		return
	}
	// Split on both '&' and ';' so Go's url.ParseQuery dropping ';'-containing
	// segments cannot hide payloads from Coraza ARGS inspection.
	for _, part := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		if part == "" {
			continue
		}
		rawKey, rawVal, _ := strings.Cut(part, "=")
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			key = rawKey
		}
		val, err := url.QueryUnescape(rawVal)
		if err != nil {
			val = rawVal
		}
		tx.AddGetRequestArgument(key, val)
	}
}

// isInternalSetupRuleID reports whether id belongs to Flaron's internal
// non-blocking plumbing rules (body processors 200001-200003, .well-known
// 200010, paranoia level setup 200011-200015, per-domain exclusions 200100+).
func isInternalSetupRuleID(id int) bool {
	return id >= 200000 && id < 201000
}

// isNonBlockingHelperRule returns true for internal setup rules and silent
// pass/nolog helper rules (e.g. CRS initialization rules) that must not be
// attributed as the blocking WAF rule ID in audit logs or security analytics.
func isNonBlockingHelperRule(mr types.MatchedRule, interruptRuleID int) bool {
	if mr == nil || mr.Rule() == nil {
		return true
	}
	id := mr.Rule().ID()
	if id <= 0 || isInternalSetupRuleID(id) {
		return true
	}
	if id == interruptRuleID {
		return false
	}
	if mr.Message() == "" {
		raw := strings.ToLower(mr.Rule().Raw())
		if strings.Contains(raw, "pass") &&
			!strings.Contains(raw, "deny") &&
			!strings.Contains(raw, "drop") &&
			!strings.Contains(raw, "block") {
			return true
		}
	}
	return false
}

func firstMatchedRuleID(tx types.Transaction, fallback int) string {
	for _, mr := range tx.MatchedRules() {
		if !mr.Disruptive() || isNonBlockingHelperRule(mr, fallback) {
			continue
		}
		return strconv.Itoa(mr.Rule().ID())
	}
	if fallback > 0 && !isInternalSetupRuleID(fallback) {
		return strconv.Itoa(fallback)
	}
	return ""
}

func (m *Middleware) logMatchedRules(tx types.Transaction, domain, clientIP, uri string, detectionOnly bool, interruptRuleID int) {
	if m.auditLogger == nil {
		return
	}

	for _, mr := range tx.MatchedRules() {
		if !mr.Disruptive() || isNonBlockingHelperRule(mr, interruptRuleID) {
			continue
		}
		rule := mr.Rule()
		action := "deny"
		if detectionOnly {
			action = "log"
		}

		var matchedData string
		if datas := mr.MatchedDatas(); len(datas) > 0 {
			matchedData = datas[0].Value()
		}

		m.auditLogger.Log(AuditEntry{
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			Domain:      domain,
			ClientIP:    clientIP,
			RuleID:      rule.ID(),
			Severity:    rule.Severity().String(),
			Action:      action,
			URI:         uri,
			MatchedData: matchedData,
		})
	}
}

func buildEngines(crsPath string, bodyLimit, noFilesLimit int64, globalCfg GlobalConfig) (coraza.WAF, map[string]coraza.WAF, error) {
	base, err := buildEngine(crsPath, bodyLimit, noFilesLimit, globalCfg)
	if err != nil {
		return nil, nil, err
	}
	if len(globalCfg.DomainCustomRules) == 0 {
		return base, nil, nil
	}
	domainEngines := make(map[string]coraza.WAF, len(globalCfg.DomainCustomRules))
	for dom, rules := range globalCfg.DomainCustomRules {
		normDom := myhttp.NormalizeHost(dom)
		if normDom == "" || len(rules) == 0 {
			continue
		}
		if err := ValidateCustomRules(rules); err != nil {
			return nil, nil, fmt.Errorf("domain %q: %w", normDom, err)
		}
		domCfg := globalCfg
		combined := make([]string, 0, len(globalCfg.CustomRules)+len(rules))
		combined = append(combined, globalCfg.CustomRules...)
		combined = append(combined, rules...)
		domCfg.CustomRules = combined
		eng, err := buildEngine(crsPath, bodyLimit, noFilesLimit, domCfg)
		if err != nil {
			return nil, nil, fmt.Errorf("domain %q custom rules: %w", normDom, err)
		}
		domainEngines[normDom] = eng
	}
	return base, domainEngines, nil
}

func buildEngine(crsPath string, bodyLimit, noFilesLimit int64, globalCfg GlobalConfig) (coraza.WAF, error) {
	if err := ValidateCustomRules(globalCfg.CustomRules); err != nil {
		return nil, err
	}
	preGlobal, postGlobal := buildGlobalDirectives(globalCfg)

	if crsPath == "" {
		cfg := coraza.NewWAFConfig().
			WithRootFS(emptyFS{}).
			WithDirectives(coreDirectives(bodyLimit, noFilesLimit))
		if preGlobal != "" {
			cfg = cfg.WithDirectives(preGlobal)
		}
		if postGlobal != "" {
			cfg = cfg.WithDirectives(postGlobal)
		}
		return coraza.NewWAF(cfg)
	}

	info, err := os.Stat(crsPath)
	if err != nil {
		return nil, fmt.Errorf("stat CRS path %s: %w", crsPath, err)
	}

	if !info.IsDir() {
		crsDir := filepath.Dir(crsPath)
		cfg := coraza.NewWAFConfig().
			WithRootFS(os.DirFS(crsDir)).
			WithDirectives(crsPreDirectives())
		if preGlobal != "" {
			cfg = cfg.WithDirectives(preGlobal)
		}
		cfg = cfg.WithDirectivesFromFile(filepath.Base(crsPath)).
			WithDirectives(crsPostDirectives(bodyLimit, noFilesLimit))
		if postGlobal != "" {
			cfg = cfg.WithDirectives(postGlobal)
		}
		return coraza.NewWAF(cfg)
	}

	files, err := filepath.Glob(filepath.Join(crsPath, "*.conf"))
	if err != nil {
		return nil, fmt.Errorf("glob CRS dir %s: %w", crsPath, err)
	}

	if len(files) == 0 {
		slog.Warn("no .conf files in CRS directory, using inline rules", "path", crsPath)
		cfg := coraza.NewWAFConfig().
			WithRootFS(emptyFS{}).
			WithDirectives(coreDirectives(bodyLimit, noFilesLimit))
		if preGlobal != "" {
			cfg = cfg.WithDirectives(preGlobal)
		}
		if postGlobal != "" {
			cfg = cfg.WithDirectives(postGlobal)
		}
		return coraza.NewWAF(cfg)
	}

	sort.Strings(files)
	cfg := coraza.NewWAFConfig().
		WithRootFS(os.DirFS(crsPath)).
		WithDirectives(crsPreDirectives())
	if preGlobal != "" {
		cfg = cfg.WithDirectives(preGlobal)
	}
	for _, f := range files {
		cfg = cfg.WithDirectivesFromFile(filepath.Base(f))
	}
	cfg = cfg.WithDirectives(crsPostDirectives(bodyLimit, noFilesLimit))
	if postGlobal != "" {
		cfg = cfg.WithDirectives(postGlobal)
	}
	return coraza.NewWAF(cfg)
}

// buildGlobalDirectives translates GlobalConfig (default paranoia level,
// per-domain and global exclusions, and custom SecLang rules) into Coraza
// pre- and post-CRS directives.
func buildGlobalDirectives(globalCfg GlobalConfig) (pre, post string) {
	var preLines []string
	var postLines []string

	if globalCfg.DefaultParanoiaLevel >= 1 && globalCfg.DefaultParanoiaLevel <= 4 {
		pl := globalCfg.DefaultParanoiaLevel
		preLines = append(preLines, fmt.Sprintf(
			`SecAction "id:200011,phase:1,nolog,pass,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"`,
			pl, pl,
		))
	}

	// Per-domain paranoia level override (driven by internal-only transaction
	// header populated from DomainWAFConfig.ParanoiaLevel).
	for pl := 1; pl <= 4; pl++ {
		preLines = append(preLines, fmt.Sprintf(
			`SecRule REQUEST_HEADERS:%s "@streq %d" "id:%d,phase:1,nolog,pass,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"`,
			internalWAFPLHeader, pl, 200011+pl, pl, pl,
		))
	}

	nextExclID := 200100
	for _, ex := range globalCfg.Exclusions {
		dom := strings.TrimSpace(ex.Domain)
		for _, rid := range ex.RuleIDs {
			if rid <= 0 {
				continue
			}
			if dom == "" || dom == "*" {
				postLines = append(postLines, fmt.Sprintf("SecRuleRemoveById %d", rid))
				continue
			}
			pattern := domainHostRegex(dom)
			preLines = append(preLines, fmt.Sprintf(
				`SecRule REQUEST_HEADERS:Host "@rx %s" "id:%d,phase:1,pass,nolog,ctl:ruleRemoveById=%d"`,
				pattern, nextExclID, rid,
			))
			nextExclID++
		}
	}

	for _, rule := range globalCfg.CustomRules {
		trimmed := strings.TrimSpace(rule)
		if trimmed != "" {
			postLines = append(postLines, trimmed)
		}
	}

	return strings.Join(preLines, "\n"), strings.Join(postLines, "\n")
}

func domainHostRegex(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	wildcard := strings.HasPrefix(d, "*.")
	if wildcard {
		d = d[2:]
	}
	var b strings.Builder
	b.WriteString("^(?i)")
	if wildcard {
		b.WriteString(`[^.]+\.`)
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else if c == '.' {
			b.WriteString(`\.`)
		}
	}
	b.WriteString(`(?::\d+)?$`)
	return b.String()
}

// crsPreDirectives run before CRS phase-1 rules so ctl:ruleRemoveById takes
// effect before rule 920350 evaluates /.well-known/ requests.
func crsPreDirectives() string {
	return `SecRule REQUEST_URI "@beginsWith /.well-known/" "id:200010,phase:1,pass,nolog,ctl:ruleRemoveById=920350"`
}

// crsPostDirectives override CRS request body limits after CRS files load.
func crsPostDirectives(bodyLimit, noFilesLimit int64) string {
	return strings.Join([]string{
		fmt.Sprintf("SecRequestBodyLimit %d", bodyLimit),
		fmt.Sprintf("SecRequestBodyNoFilesLimit %d", noFilesLimit),
		"SecRequestBodyLimitAction Reject",
	}, "\n")
}

func coreDirectives(bodyLimit, noFilesLimit int64) string {
	return strings.Join([]string{
		"SecRuleEngine On",
		"SecRequestBodyAccess On",
		fmt.Sprintf("SecRequestBodyLimit %d", bodyLimit),
		fmt.Sprintf("SecRequestBodyNoFilesLimit %d", noFilesLimit),
		"SecRequestBodyLimitAction Reject",
		"SecResponseBodyAccess Off",
		"",
		`SecRule REQUEST_HEADERS:Content-Type "@rx (?:application/json|\+json)" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"`,
		`SecRule REQUEST_HEADERS:Content-Type "^multipart/form-data" "id:200002,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=MULTIPART"`,
		`SecRule REQUEST_HEADERS:Content-Type "@rx (?:text/xml|application/xml|\+xml)" "id:200003,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"`,
		`SecRule REQUEST_URI "@beginsWith /.well-known/" "id:200010,phase:1,pass,nolog,ctl:ruleRemoveById=920350"`,
		"",
		`SecRule ARGS|REQUEST_URI|REQUEST_BODY "@rx (?i)(?:union\s+(?:all\s+)?select|;\s*(?:drop|alter|delete|insert|update)\s+|'\s*or\s+[\d']+\s*=\s*[\d']+)" "id:942100,phase:2,deny,status:403,log,severity:CRITICAL,msg:'SQL Injection Attack Detected'"`,
		"",
		`SecRule ARGS|REQUEST_URI|REQUEST_BODY "@rx (?i)(?:<script[\s/>]|onerror\s*=)" "id:941100,phase:2,deny,status:403,log,severity:CRITICAL,msg:'XSS Attack Detected'"`,
	}, "\n")
}

func parseRemoteAddr(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}
