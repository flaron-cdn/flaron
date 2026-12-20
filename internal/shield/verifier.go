package shield

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
)

const (
	defaultVerifyTimeout      = 3 * time.Second
	defaultMaxVerifyCache     = 50_000
	defaultMaxVerifyBodyBytes = 64 * 1024 // 64 KiB cap for origin verification JSON
	defaultMaxJWTLength       = 4096
	defaultMaxFailedVerifyIPs = 50_000
	defaultFailedVerifyPerMin = 10.0
	defaultFailedVerifyBurst  = 10
	failedVerifyIPIdleTTL     = 10 * time.Minute
)

var (
	ErrNoOrigin          = errors.New("shield: no origin resolved for domain")
	ErrVerifyRateLimited = errors.New("shield: origin auth verification throttled for IP")
)

// OriginTarget identifies the upstream origin server to contact for session verification.
type OriginTarget struct {
	Addr               string
	Port               int32
	TLS                bool
	SNI                string
	InsecureSkipVerify bool
	TLSVerifyMode      pb.OriginTLSVerifyMode
	CATrustPolicy      pb.OriginCATrustPolicy
	TrustedCAIDs       []string
}

// OriginResolver resolves a request hostname to its configured OriginTarget.
type OriginResolver interface {
	ResolveOrigin(host string) (OriginTarget, bool)
}

// OriginResolverFunc adapts a function to OriginResolver.
type OriginResolverFunc func(host string) (OriginTarget, bool)

func (f OriginResolverFunc) ResolveOrigin(host string) (OriginTarget, bool) {
	return f(host)
}

type verifyCacheEntry struct {
	key       string
	valid     bool
	expiresAt time.Time
}

type ipFailEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// OriginVerifier verifies credentials against per-domain configured origin HTTP endpoints
// using a bounded LRU+TTL positive/negative cache, singleflight coalescing, and per-IP
// failed-verification throttling.
type OriginVerifier struct {
	resolver         OriginResolver
	timeout          time.Duration
	maxCacheEntries  int
	now              func() time.Time
	httpClient       *http.Client // optional override for tests
	tlsConfigBuilder func(target OriginTarget, originHost, sni string) *tls.Config

	mu    sync.Mutex
	items map[string]*list.Element
	order *list.List

	sf singleflight.Group

	failMu        sync.Mutex
	failLimiters  map[string]*ipFailEntry
	failLastSweep time.Time
	failRate      rate.Limit
	failBurst     int

	transportMu sync.RWMutex
	transports  map[string]*http.Transport
}

// OriginVerifierConfig configures an OriginVerifier.
type OriginVerifierConfig struct {
	Resolver           OriginResolver
	Timeout            time.Duration
	MaxCacheEntries    int
	NowFunc            func() time.Time
	HTTPClient         *http.Client
	TLSConfigBuilder   func(target OriginTarget, originHost, sni string) *tls.Config
	FailedVerifyPerMin float64
	FailedVerifyBurst  int
}

// NewOriginVerifier creates a new OriginVerifier.
func NewOriginVerifier(cfg OriginVerifierConfig) *OriginVerifier {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultVerifyTimeout
	}
	maxEntries := cfg.MaxCacheEntries
	if maxEntries <= 0 {
		maxEntries = defaultMaxVerifyCache
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	failPerMin := cfg.FailedVerifyPerMin
	if failPerMin <= 0 {
		failPerMin = defaultFailedVerifyPerMin
	}
	failBurst := cfg.FailedVerifyBurst
	if failBurst <= 0 {
		failBurst = defaultFailedVerifyBurst
	}

	return &OriginVerifier{
		resolver:         cfg.Resolver,
		timeout:          timeout,
		maxCacheEntries:  maxEntries,
		now:              nowFn,
		httpClient:       cfg.HTTPClient,
		tlsConfigBuilder: cfg.TLSConfigBuilder,
		items:            make(map[string]*list.Element),
		order:            list.New(),
		failLimiters:     make(map[string]*ipFailEntry),
		failLastSweep:    nowFn(),
		failRate:         rate.Limit(failPerMin / 60.0),
		failBurst:        failBurst,
		transports:       make(map[string]*http.Transport),
	}
}

// ClearTransports flushes all cached upstream verification transports so
// updated trusted origin CAs or per-origin TLS settings take effect immediately.
func (v *OriginVerifier) ClearTransports() {
	v.transportMu.Lock()
	old := v.transports
	v.transports = make(map[string]*http.Transport)
	v.transportMu.Unlock()
	for _, tr := range old {
		if tr != nil {
			tr.CloseIdleConnections()
		}
	}
}

// ExtractedCredential represents a credential extracted from an incoming request
// according to a specific AuthVerifierRule.
type ExtractedCredential struct {
	Rule            AuthVerifierRule
	Token           string
	ForwardedCookie string // populated when Rule.CredentialPlacement == PlacementForwardCookies
	Source          string // "origin_cookie", "bearer", "header", "query"
}

// ExtractCredentials inspects r for credentials matching any configured AuthVerifierRule.
func ExtractCredentials(r *http.Request, rules []AuthVerifierRule) []ExtractedCredential {
	var out []ExtractedCredential
	for _, rule := range rules {
		minLen := rule.MinTokenLength
		if minLen <= 0 {
			minLen = defaultMinTokenLength
		}

		// 1. Cookies
		if len(rule.CookieNames) > 0 {
			if rule.CredentialPlacement == PlacementForwardCookies {
				var pairs []string
				var combined strings.Builder
				for _, cname := range rule.CookieNames {
					c, err := r.Cookie(cname)
					if err != nil || len(strings.TrimSpace(c.Value)) < minLen {
						continue
					}
					pairs = append(pairs, c.Name+"="+c.Value)
					if combined.Len() > 0 {
						combined.WriteByte(';')
					}
					combined.WriteString(c.Name)
					combined.WriteByte('=')
					combined.WriteString(c.Value)
				}
				if len(pairs) > 0 {
					out = append(out, ExtractedCredential{
						Rule:            rule,
						Token:           combined.String(),
						ForwardedCookie: strings.Join(pairs, "; "),
						Source:          "origin_cookie",
					})
				}
			} else {
				for _, cname := range rule.CookieNames {
					c, err := r.Cookie(cname)
					if err != nil {
						continue
					}
					val := strings.TrimSpace(c.Value)
					if len(val) >= minLen {
						out = append(out, ExtractedCredential{
							Rule:   rule,
							Token:  val,
							Source: "origin_cookie",
						})
						break
					}
				}
			}
		}

		// 2. Authorization: Bearer <token>
		if rule.HeaderBearer {
			authz := strings.TrimSpace(r.Header.Get("Authorization"))
			if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
				tok := strings.TrimSpace(authz[7:])
				if len(tok) >= minLen {
					out = append(out, ExtractedCredential{
						Rule:   rule,
						Token:  tok,
						Source: "bearer",
					})
				}
			}
		}

		// 3. Arbitrary named header
		if rule.HeaderName != "" {
			val := strings.TrimSpace(r.Header.Get(rule.HeaderName))
			if len(val) >= minLen {
				out = append(out, ExtractedCredential{
					Rule:   rule,
					Token:  val,
					Source: "header",
				})
			}
		}

		// 4. Query parameter
		if rule.QueryParam != "" {
			val := strings.TrimSpace(r.URL.Query().Get(rule.QueryParam))
			if len(val) >= minLen {
				out = append(out, ExtractedCredential{
					Rule:   rule,
					Token:  val,
					Source: "query",
				})
			}
		}
	}
	return out
}

// Verify checks whether cred is valid for domain against the configured origin endpoint.
// Uses pre-filtering, LRU+TTL cache, per-IP failure throttling, and singleflight coalescing.
func (v *OriginVerifier) Verify(
	ctx context.Context,
	domain, clientIP string,
	cred ExtractedCredential,
	posTTL, negTTL time.Duration,
) (bool, error) {
	rule := cred.Rule
	token := strings.TrimSpace(cred.Token)
	minLen := rule.MinTokenLength
	if minLen <= 0 {
		minLen = defaultMinTokenLength
	}
	if len(token) < minLen || len(token) > defaultMaxJWTLength*2 {
		return false, nil
	}

	// Local zero-cost JWT syntax & expiry pre-filter before touching origin or cache.
	if rule.RequireJWTFormat && !ValidateJWTFormat(token, v.now()) {
		return false, nil
	}

	cacheKey := verifyCacheKey(domain, rule.Name, token)
	if valid, hit := v.cacheGet(cacheKey); hit {
		return valid, nil
	}

	// Prevent bots from hammering origin verify endpoints with unique random tokens per IP.
	if !v.allowVerifyAttempt(clientIP) {
		return false, ErrVerifyRateLimited
	}

	res, err, _ := v.sf.Do(cacheKey, func() (any, error) {
		// Re-check cache inside singleflight in case another goroutine just populated it.
		if valid, hit := v.cacheGet(cacheKey); hit {
			return valid, nil
		}

		ok, verifyErr := v.callOrigin(ctx, domain, cred)
		if verifyErr != nil {
			// Do not cache transient network/origin errors so legitimate users recover immediately.
			return false, verifyErr
		}

		ttl := negTTL
		if ok {
			ttl = posTTL
		} else {
			v.recordVerifyFailure(clientIP)
		}
		if ttl > 0 {
			v.cachePut(cacheKey, ok, ttl)
		}
		return ok, nil
	})
	if err != nil {
		return false, err
	}
	valid, _ := res.(bool)
	return valid, nil
}

func (v *OriginVerifier) callOrigin(ctx context.Context, domain string, cred ExtractedCredential) (bool, error) {
	if v.resolver == nil {
		return false, ErrNoOrigin
	}
	target, ok := v.resolver.ResolveOrigin(domain)
	if !ok || strings.TrimSpace(target.Addr) == "" {
		return false, ErrNoOrigin
	}
	if cred.Rule.VerifyPath == "" {
		return false, nil
	}

	scheme := "http"
	if target.TLS {
		scheme = "https"
	}
	port := target.Port
	if port <= 0 {
		if target.TLS {
			port = 443
		} else {
			port = 80
		}
	}
	addr := strings.Trim(target.Addr, "[]")
	hostPort := net.JoinHostPort(addr, strconv.Itoa(int(port)))

	verifyPath := cred.Rule.VerifyPath
	if !strings.HasPrefix(verifyPath, "/") {
		verifyPath = "/" + verifyPath
	}
	endpointURL := fmt.Sprintf("%s://%s%s", scheme, hostPort, verifyPath)

	method := strings.ToUpper(strings.TrimSpace(cred.Rule.VerifyMethod))
	if method == "" {
		method = http.MethodGet
	}

	var body io.Reader
	var contentType string

	switch cred.Rule.CredentialPlacement {
	case PlacementJSONBody:
		field := cred.Rule.JSONBodyField
		if field == "" {
			field = "token"
		}
		payload, err := json.Marshal(map[string]string{field: cred.Token})
		if err != nil {
			return false, err
		}
		body = bytes.NewReader(payload)
		contentType = "application/json"
	}

	reqCtx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, endpointURL, body)
	if err != nil {
		return false, err
	}

	reqHost := strings.TrimSpace(cred.Rule.VerifyHost)
	if reqHost == "" {
		reqHost = domain
	}
	req.Host = reqHost
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	switch cred.Rule.CredentialPlacement {
	case PlacementBearerHeader, "":
		req.Header.Set("Authorization", "Bearer "+cred.Token)
	case PlacementForwardCookies:
		cookieHdr := cred.ForwardedCookie
		if cookieHdr == "" {
			cookieHdr = cred.Token
		}
		req.Header.Set("Cookie", cookieHdr)
	case PlacementHeader:
		hdr := cred.Rule.VerifyHeaderName
		if hdr == "" {
			hdr = "Authorization"
		}
		req.Header.Set(hdr, cred.Token)
	case PlacementCookie:
		cname := cred.Rule.VerifyCookieName
		if cname == "" && len(cred.Rule.CookieNames) > 0 {
			cname = cred.Rule.CookieNames[0]
		}
		if cname != "" {
			req.Header.Set("Cookie", cname+"="+cred.Token)
		}
	case PlacementJSONBody:
		// Already placed in JSON body.
	}

	client := v.clientForTarget(target, reqHost)
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()

	// Drain bounded body so keep-alive connections can be reused.
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, defaultMaxVerifyBodyBytes))
	if err != nil {
		return false, err
	}

	if !statusAllowed(resp.StatusCode, cred.Rule.ValidStatusCodes) {
		return false, nil
	}

	if cred.Rule.ValidJSONField != "" {
		return checkJSONFieldTruthy(respBody, cred.Rule.ValidJSONField), nil
	}
	return true, nil
}

func (v *OriginVerifier) clientForTarget(target OriginTarget, fallbackSNI string) *http.Client {
	if v.httpClient != nil {
		return v.httpClient
	}
	sni := target.SNI
	if sni == "" {
		sni = fallbackSNI
	}
	sni = strings.TrimPrefix(strings.ToLower(sni), "*.")
	originHost := net.JoinHostPort(strings.Trim(target.Addr, "[]"), strconv.Itoa(int(target.Port)))
	caIDs := append([]string(nil), target.TrustedCAIDs...)
	sort.Strings(caIDs)
	key := fmt.Sprintf("%s|%s|%t|%d|%d|%s", originHost, sni, target.InsecureSkipVerify, target.TLSVerifyMode, target.CATrustPolicy, strings.Join(caIDs, ","))

	v.transportMu.RLock()
	tr := v.transports[key]
	v.transportMu.RUnlock()

	if tr == nil {
		v.transportMu.Lock()
		tr = v.transports[key]
		if tr == nil {
			var tlsCfg *tls.Config
			if v.tlsConfigBuilder != nil {
				tlsCfg = v.tlsConfigBuilder(target, originHost, sni)
			} else {
				insecure := target.InsecureSkipVerify ||
					target.TLSVerifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_INSECURE ||
					target.TLSVerifyMode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN
				tlsCfg = &tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         sni,
					InsecureSkipVerify: insecure, //nolint:gosec // explicitly configured per origin
				}
			}
			tr = &http.Transport{
				Proxy: nil,
				DialContext: (&net.Dialer{
					Timeout:   v.timeout,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     60 * time.Second,
				ForceAttemptHTTP2:   true,
				TLSClientConfig:     tlsCfg,
			}
			v.transports[key] = tr
		}
		v.transportMu.Unlock()
	}

	return &http.Client{
		Transport: tr,
		Timeout:   v.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Never follow redirects (prevents SSRF and catches login redirects as invalid sessions).
			return http.ErrUseLastResponse
		},
	}
}

func statusAllowed(code int, allowed []int) bool {
	if len(allowed) == 0 {
		return code == http.StatusOK
	}
	for _, a := range allowed {
		if code == a {
			return true
		}
	}
	return false
}

// checkJSONFieldTruthy parses body as a JSON object and traverses dot-separated path
// (e.g. "my_user" or "user.id"), returning true iff the target exists and is non-null,
// non-empty string, non-false bool, non-zero number, or non-empty object/array.
func checkJSONFieldTruthy(body []byte, fieldPath string) bool {
	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		return false
	}
	cur := root
	for _, seg := range strings.Split(fieldPath, ".") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return false
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		next, exists := m[seg]
		if !exists {
			return false
		}
		cur = next
	}
	switch val := cur.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(val) != ""
	case bool:
		return val
	case float64:
		return val != 0
	case []any:
		return len(val) > 0
	case map[string]any:
		return len(val) > 0
	default:
		return true
	}
}

// ValidateJWTFormat performs fast local syntax & expiry validation on a 3-segment JWT
// without verifying cryptographic signature (which the origin verifies). Rejects forged
// junk strings and already-expired JWTs in ~1us without touching the origin.
func ValidateJWTFormat(token string, now time.Time) bool {
	if len(token) < 16 || len(token) > defaultMaxJWTLength {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || len(hdr) == 0 {
		return false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return false
	}
	if _, err := base64.RawURLEncoding.DecodeString(parts[2]); err != nil {
		return false
	}
	if expRaw, ok := claims["exp"]; ok {
		if expFloat, ok := expRaw.(float64); ok {
			if now.Unix() > int64(expFloat)+30 {
				return false
			}
		}
	}
	return true
}

func verifyCacheKey(domain, ruleName, token string) string {
	h := sha256.New()
	h.Write([]byte(strings.ToLower(domain)))
	h.Write([]byte{0})
	h.Write([]byte(ruleName))
	h.Write([]byte{0})
	h.Write([]byte(token))
	return hex.EncodeToString(h.Sum(nil))
}

func (v *OriginVerifier) cacheGet(key string) (bool, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	elem, ok := v.items[key]
	if !ok {
		return false, false
	}
	entry := elem.Value.(*verifyCacheEntry)
	if v.now().After(entry.expiresAt) {
		v.order.Remove(elem)
		delete(v.items, key)
		return false, false
	}
	v.order.MoveToFront(elem)
	return entry.valid, true
}

func (v *OriginVerifier) cachePut(key string, valid bool, ttl time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if elem, ok := v.items[key]; ok {
		entry := elem.Value.(*verifyCacheEntry)
		entry.valid = valid
		entry.expiresAt = v.now().Add(ttl)
		v.order.MoveToFront(elem)
		return
	}
	for v.order.Len() >= v.maxCacheEntries {
		back := v.order.Back()
		if back == nil {
			break
		}
		old := back.Value.(*verifyCacheEntry)
		v.order.Remove(back)
		delete(v.items, old.key)
	}
	elem := v.order.PushFront(&verifyCacheEntry{
		key:       key,
		valid:     valid,
		expiresAt: v.now().Add(ttl),
	})
	v.items[key] = elem
}

func (v *OriginVerifier) allowVerifyAttempt(clientIP string) bool {
	if clientIP == "" {
		return true
	}
	now := v.now()
	v.failMu.Lock()
	defer v.failMu.Unlock()
	entry, ok := v.failLimiters[clientIP]
	if !ok {
		return true
	}
	entry.lastSeen = now
	return entry.limiter.TokensAt(now) >= 1.0
}

func (v *OriginVerifier) recordVerifyFailure(clientIP string) {
	if clientIP == "" {
		return
	}
	now := v.now()
	v.failMu.Lock()
	defer v.failMu.Unlock()

	if now.Sub(v.failLastSweep) > failedVerifyIPIdleTTL || len(v.failLimiters) >= defaultMaxFailedVerifyIPs {
		for ip, e := range v.failLimiters {
			if now.Sub(e.lastSeen) > failedVerifyIPIdleTTL {
				delete(v.failLimiters, ip)
			}
		}
		if len(v.failLimiters) >= defaultMaxFailedVerifyIPs {
			v.failLimiters = make(map[string]*ipFailEntry)
		}
		v.failLastSweep = now
	}

	entry, ok := v.failLimiters[clientIP]
	if !ok {
		entry = &ipFailEntry{
			limiter:  rate.NewLimiter(v.failRate, v.failBurst),
			lastSeen: now,
		}
		v.failLimiters[clientIP] = entry
	}
	entry.lastSeen = now
	entry.limiter.AllowN(now, 1)
}
