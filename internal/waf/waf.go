package waf

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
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
)

// DomainWAFConfig holds per-domain WAF settings stored in the Raft cluster.
type DomainWAFConfig struct {
	Enabled       bool
	ParanoiaLevel int
	DetectionOnly bool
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
	Exclusions           []Exclusion
	CustomRules          []string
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
	mu           sync.RWMutex
	crsPath      string
	bodyLimit    int64
	noFilesLimit int64
	globalCfg    GlobalConfig
	engine       coraza.WAF
	domainConfig DomainConfigProvider
	auditLogger  AuditLogger
	logger       *slog.Logger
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

	engine, err := buildEngine(cfg.CRSPath, bodyLimit, noFilesLimit, globalCfg)
	if err != nil {
		return nil, fmt.Errorf("waf: build engine: %w", err)
	}

	return &Middleware{
		crsPath:      cfg.CRSPath,
		bodyLimit:    bodyLimit,
		noFilesLimit: noFilesLimit,
		globalCfg:    globalCfg,
		engine:       engine,
		domainConfig: cfg.DomainConfig,
		auditLogger:  cfg.AuditLogger,
		logger:       cfg.Logger,
	}, nil
}

// ApplyGlobalConfig compiles and atomically activates cluster-wide WAF settings
// (master enable switch, default paranoia level, exclusions, and custom rules).
// If compilation fails (e.g., invalid custom SecLang rule), the previous engine
// remains active and the error is returned.
func (m *Middleware) ApplyGlobalConfig(cfg GlobalConfig) error {
	m.mu.RLock()
	crsPath := m.crsPath
	bodyLimit := m.bodyLimit
	noFilesLimit := m.noFilesLimit
	m.mu.RUnlock()

	engine, err := buildEngine(crsPath, bodyLimit, noFilesLimit, cfg)
	if err != nil {
		return fmt.Errorf("waf: apply global config: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.globalCfg = cfg
	m.engine = engine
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

	m.mu.RLock()
	crsPath := m.crsPath
	globalCfg := m.globalCfg
	same := m.bodyLimit == bodyLimit && m.noFilesLimit == noFilesLimit
	m.mu.RUnlock()
	if same {
		return nil
	}

	engine, err := buildEngine(crsPath, bodyLimit, noFilesLimit, globalCfg)
	if err != nil {
		return fmt.Errorf("waf: update body limits: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bodyLimit = bodyLimit
	m.noFilesLimit = noFilesLimit
	m.engine = engine
	return nil
}

// Reload rebuilds the WAF engine atomically using the current global config and limits.
func (m *Middleware) Reload() error {
	m.mu.RLock()
	crsPath := m.crsPath
	bodyLimit := m.bodyLimit
	noFilesLimit := m.noFilesLimit
	globalCfg := m.globalCfg
	m.mu.RUnlock()

	engine, err := buildEngine(crsPath, bodyLimit, noFilesLimit, globalCfg)
	if err != nil {
		return fmt.Errorf("waf: rebuild engine: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.engine = engine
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

		host := myhttp.StripPort(r.Host)

		domainCfg, ok := m.lookupDomainConfig(host)
		if !ok || !domainCfg.Enabled {
			next.ServeHTTP(w, r)
			return
		}
		if domainCfg.ParanoiaLevel <= 0 && globalCfg.DefaultParanoiaLevel > 0 {
			domainCfg.ParanoiaLevel = globalCfg.DefaultParanoiaLevel
		}

		if myhttp.IsWebSocketUpgrade(r) {
			next.ServeHTTP(w, r)
			return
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
func (m *Middleware) inspectRequest(w http.ResponseWriter, r *http.Request, host string, cfg DomainWAFConfig) (types.Transaction, bool) {
	m.mu.RLock()
	engine := m.engine
	m.mu.RUnlock()

	tx := engine.NewTransaction()

	clientIP, clientPort := parseRemoteAddr(r.RemoteAddr)
	tx.ProcessConnection(clientIP, clientPort, host, 443)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)

	// ProcessURI does not populate ARGS — add query params explicitly
	for k, vs := range r.URL.Query() {
		for _, v := range vs {
			tx.AddGetRequestArgument(k, v)
		}
	}

	for k, vs := range r.Header {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.AddRequestHeader("Host", r.Host)

	if it := tx.ProcessRequestHeaders(); it != nil {
		m.logMatchedRules(tx, host, clientIP, r.URL.RequestURI(), cfg.DetectionOnly)
		if !cfg.DetectionOnly {
			analytics.MarkWAFBlockedWithRule(r, firstMatchedRuleID(tx, it.RuleID))
			w.WriteHeader(it.Status)
			return tx, true
		}
	}

	hasBody := r.Body != nil && r.Body != http.NoBody
	if hasBody {
		it, _, err := tx.ReadRequestBodyFrom(r.Body)
		if err != nil {
			m.logger.Warn("failed to write request body to WAF",
				"host", host, "error", err)
		}
		if it != nil {
			m.logMatchedRules(tx, host, clientIP, r.URL.RequestURI(), cfg.DetectionOnly)
			if !cfg.DetectionOnly {
				analytics.MarkWAFBlockedWithRule(r, firstMatchedRuleID(tx, it.RuleID))
				w.WriteHeader(it.Status)
				return tx, true
			}
		}
	}

	if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
		m.logMatchedRules(tx, host, clientIP, r.URL.RequestURI(), cfg.DetectionOnly)
		if !cfg.DetectionOnly {
			analytics.MarkWAFBlockedWithRule(r, firstMatchedRuleID(tx, it.RuleID))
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

func firstMatchedRuleID(tx types.Transaction, fallback int) string {
	for _, mr := range tx.MatchedRules() {
		if mr.Disruptive() && mr.Rule() != nil && mr.Rule().ID() > 0 {
			return strconv.Itoa(mr.Rule().ID())
		}
	}
	if fallback > 0 {
		return strconv.Itoa(fallback)
	}
	return ""
}

func (m *Middleware) logMatchedRules(tx types.Transaction, domain, clientIP, uri string, detectionOnly bool) {
	if m.auditLogger == nil {
		return
	}

	for _, mr := range tx.MatchedRules() {
		if !mr.Disruptive() {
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

func buildEngine(crsPath string, bodyLimit, noFilesLimit int64, globalCfg GlobalConfig) (coraza.WAF, error) {
	preGlobal, postGlobal := buildGlobalDirectives(globalCfg)

	if crsPath == "" {
		cfg := coraza.NewWAFConfig().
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
		cfg := coraza.NewWAFConfig().
			WithDirectives(crsPreDirectives())
		if preGlobal != "" {
			cfg = cfg.WithDirectives(preGlobal)
		}
		cfg = cfg.WithDirectivesFromFile(crsPath).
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
	cfg := coraza.NewWAFConfig().WithDirectives(crsPreDirectives())
	if preGlobal != "" {
		cfg = cfg.WithDirectives(preGlobal)
	}
	for _, f := range files {
		cfg = cfg.WithDirectivesFromFile(f)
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
		`SecRule REQUEST_HEADERS:Content-Type "application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"`,
		`SecRule REQUEST_HEADERS:Content-Type "^multipart/form-data" "id:200002,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=MULTIPART"`,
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
