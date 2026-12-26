package shield

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"
)

// Headless detection enforcement actions.
const (
	HeadlessActionLog             = "log"
	HeadlessActionBumpPoW         = "bump_pow"
	HeadlessActionStrictRateLimit = "strict_ratelimit"
	HeadlessActionDrop            = "drop"

	defaultHeadlessThreshold = 60
	defaultHeadlessPoWBonus  = 4
	maxPoWDifficultyCap      = 28
)

// Clearance cookie binding modes.
const (
	CookieBindNone   = "none"
	CookieBindIP     = "ip"
	CookieBindSubnet = "subnet"
	CookieBindASN    = "asn"
)

// ClientPoWSignals carries lightweight browser-environment and solve timing
// signals submitted by load.mjs alongside a PoW solution.
type ClientPoWSignals struct {
	Webdriver     bool    `json:"webdriver,omitempty"`
	WebGLRenderer string  `json:"webglRenderer,omitempty"`
	HasChrome     *bool   `json:"hasChrome,omitempty"`
	LangCount     *int    `json:"langCount,omitempty"`
	PluginCount   *int    `json:"pluginCount,omitempty"`
	OuterWidth    *int    `json:"outerWidth,omitempty"`
	ScreenMatch   bool    `json:"screenMatch,omitempty"`
	Cores         int     `json:"cores,omitempty"`
	SolveMs       int64   `json:"solveMs,omitempty"`
	HashRate      float64 `json:"hashRate,omitempty"`
}

// HeadlessAssessment is the server-side risk score (0–100) and matched signal
// identifiers derived from ClientPoWSignals + User-Agent.
type HeadlessAssessment struct {
	Score   int      `json:"score"`
	Signals []string `json:"signals,omitempty"`
}

// EvaluateHeadlessSignals computes a deterministic 0–100 headless browser score.
// Omitting signals entirely (sig == nil) is scored at defaultHeadlessThreshold
// so automated solvers cannot bypass headless checks by stripping the field.
func EvaluateHeadlessSignals(sig *ClientPoWSignals, ua string) HeadlessAssessment {
	return EvaluateHeadlessSignalsWithElapsed(sig, ua, 0, -1)
}

// EvaluateHeadlessSignalsWithElapsed computes the headless score while also
// incorporating server-side elapsed solve time (now - challenge issuedAt).
func EvaluateHeadlessSignalsWithElapsed(sig *ClientPoWSignals, ua string, solvedDiff uint8, serverElapsedMs int64) HeadlessAssessment {
	return EvaluateHeadlessSignalsWithOptions(sig, ua, solvedDiff, serverElapsedMs, false)
}

// EvaluateHeadlessSignalsWithOptions computes the headless score with optional
// Tor Browser ResistFingerprinting (RFP) tolerance. When torRFPTolerance is
// true, signals routinely produced by Tor Browser's RFP protections
// (software WebGL / Mesa / SwiftShader, letterboxed viewport / zero outerWidth,
// empty plugin list, and minimal language count) are exempted while true
// automation signals (webdriver, impossible solve speeds) remain enforced.
func EvaluateHeadlessSignalsWithOptions(sig *ClientPoWSignals, ua string, solvedDiff uint8, serverElapsedMs int64, torRFPTolerance bool) HeadlessAssessment {
	if sig == nil {
		return HeadlessAssessment{
			Score:   defaultHeadlessThreshold,
			Signals: []string{"missing_signals"},
		}
	}

	var score int
	var matched []string
	add := func(points int, name string) {
		score += points
		matched = append(matched, name)
	}

	if sig.Webdriver {
		add(65, "webdriver")
	}

	if !torRFPTolerance {
		renderer := strings.ToLower(strings.TrimSpace(sig.WebGLRenderer))
		if renderer != "" && (strings.Contains(renderer, "swiftshader") ||
			strings.Contains(renderer, "llvmpipe") ||
			strings.Contains(renderer, "mesa") ||
			strings.Contains(renderer, "softpipe") ||
			strings.Contains(renderer, "software")) {
			add(35, "software_webgl")
		}

		if sig.OuterWidth != nil && *sig.OuterWidth == 0 {
			add(25, "zero_outer_width")
		}

		if sig.LangCount != nil && *sig.LangCount == 0 {
			add(20, "no_languages")
		}

		if sig.PluginCount != nil && *sig.PluginCount == 0 && sig.LangCount != nil && *sig.LangCount <= 1 {
			add(10, "no_plugins")
		}

		if sig.ScreenMatch && sig.OuterWidth != nil && *sig.OuterWidth > 0 && *sig.OuterWidth <= 800 {
			add(10, "headless_viewport")
		}
	}

	lowerUA := strings.ToLower(ua)
	isDesktopChrome := strings.Contains(lowerUA, "chrome/") &&
		!strings.Contains(lowerUA, "crios/") &&
		!strings.Contains(lowerUA, "android") &&
		!strings.Contains(lowerUA, "mobile")
	if isDesktopChrome && sig.HasChrome != nil && !*sig.HasChrome {
		add(25, "missing_window_chrome")
	}

	// Extremely fast PoW solve (>5 MH/s in <15ms) indicates native/non-JS solver.
	if sig.SolveMs > 0 && sig.SolveMs < 15 && sig.HashRate > 5_000_000 {
		add(20, "anomalous_hash_rate")
	} else if solvedDiff >= 18 && serverElapsedMs >= 0 && serverElapsedMs < 15 {
		// Server-measured impossibly fast solve for >= 2^18 expected hashes.
		add(20, "anomalous_server_solve_time")
	}

	if score > 100 {
		score = 100
	}
	return HeadlessAssessment{
		Score:   score,
		Signals: matched,
	}
}

// ResolveCookieBinding resolves the effective clearance cookie binding mode,
// honoring legacy BindIPPrefix when CookieBinding is empty.
func ResolveCookieBinding(mode string, bindIPPrefixLegacy bool) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case CookieBindIP:
		return CookieBindIP
	case CookieBindSubnet:
		return CookieBindSubnet
	case CookieBindASN:
		return CookieBindASN
	case CookieBindNone:
		return CookieBindNone
	default:
		if bindIPPrefixLegacy {
			return CookieBindSubnet
		}
		return CookieBindNone
	}
}

// CookieBindingKey returns the context binding token embedded in PoW challenges
// and signed clearance cookies for the given mode.
func CookieBindingKey(mode, clientIP, asn string) string {
	switch mode {
	case CookieBindIP:
		return strings.TrimSpace(clientIP)
	case CookieBindSubnet:
		return IPPrefix(clientIP)
	case CookieBindASN:
		a := strings.ToUpper(strings.TrimSpace(asn))
		if a == "" {
			return "AS0"
		}
		return a
	default:
		return ""
	}
}

const (
	defaultMaxReplayTrackedCookies = 10_000
	defaultReplayCookieTTL         = time.Hour
	replayIPThreshold              = 4
	replayASNThreshold             = 2
	maxTrackedIPsPerCookie         = 16
	maxTrackedASNsPerCookie        = 8
)

type cookieUsage struct {
	ips      map[string]struct{}
	asns     map[string]struct{}
	lastSeen time.Time
}

// ClearanceReplayTracker detects a single clearance cookie being shared/replayed
// across many distinct IPs or multiple ASNs (typical of solver-farm proxies).
// Strictly bounded in memory for 1 GiB edge nodes.
type ClearanceReplayTracker struct {
	mu         sync.Mutex
	entries    map[string]*cookieUsage
	maxEntries int
	ttl        time.Duration
	lastSweep  time.Time
}

// NewClearanceReplayTracker constructs a bounded ClearanceReplayTracker.
func NewClearanceReplayTracker(maxEntries int, ttl time.Duration) *ClearanceReplayTracker {
	if maxEntries <= 0 {
		maxEntries = defaultMaxReplayTrackedCookies
	}
	if ttl <= 0 {
		ttl = defaultReplayCookieTTL
	}
	return &ClearanceReplayTracker{
		entries:    make(map[string]*cookieUsage),
		maxEntries: maxEntries,
		ttl:        ttl,
	}
}

// RecordAndCheck records (ip, asn) against cookieValue and returns distinct
// IP/ASN counts plus whether cookie replay thresholds were exceeded.
func (t *ClearanceReplayTracker) RecordAndCheck(cookieValue, ip, asn string, now time.Time) (distinctIPs, distinctASNs int, replayed bool) {
	if t == nil || cookieValue == "" {
		return 0, 0, false
	}
	sum := sha256.Sum256([]byte(cookieValue))
	key := hex.EncodeToString(sum[:12])

	t.mu.Lock()
	defer t.mu.Unlock()

	if now.Sub(t.lastSweep) > 5*time.Minute || len(t.entries) >= t.maxEntries {
		for k, u := range t.entries {
			if now.Sub(u.lastSeen) > t.ttl {
				delete(t.entries, k)
			}
		}
		if len(t.entries) >= t.maxEntries {
			evictOldestCookieUsage(t.entries, t.maxEntries/10+1)
		}
		t.lastSweep = now
	}

	u, ok := t.entries[key]
	if !ok {
		u = &cookieUsage{
			ips:  make(map[string]struct{}, 2),
			asns: make(map[string]struct{}, 2),
		}
		t.entries[key] = u
	}
	u.lastSeen = now
	if ip != "" && len(u.ips) < maxTrackedIPsPerCookie {
		u.ips[ip] = struct{}{}
	}
	asnNorm := strings.ToUpper(strings.TrimSpace(asn))
	if asnNorm != "" && asnNorm != "AS0" && len(u.asns) < maxTrackedASNsPerCookie {
		u.asns[asnNorm] = struct{}{}
	}

	distinctIPs = len(u.ips)
	distinctASNs = len(u.asns)
	replayed = distinctIPs >= replayIPThreshold || distinctASNs >= replayASNThreshold
	return distinctIPs, distinctASNs, replayed
}

type suspicionEntry struct {
	powBonus  uint8
	strictRL  bool
	expiresAt time.Time
}

// ClientSuspicionTracker remembers recently flagged headless/replay clients in
// a bounded TTL map so follow-up challenges bump PoW difficulty or enforce
// stricter rate limits without per-request external calls.
type ClientSuspicionTracker struct {
	mu         sync.Mutex
	entries    map[string]suspicionEntry
	maxEntries int
	lastSweep  time.Time
}

func newClientSuspicionTracker(maxEntries int) *ClientSuspicionTracker {
	if maxEntries <= 0 {
		maxEntries = 10_000
	}
	return &ClientSuspicionTracker{
		entries:    make(map[string]suspicionEntry),
		maxEntries: maxEntries,
	}
}

func (s *ClientSuspicionTracker) Mark(key string, powBonus uint8, strictRL bool, ttl time.Duration, now time.Time) {
	if s == nil || key == "" {
		return
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if now.Sub(s.lastSweep) > 2*time.Minute || len(s.entries) >= s.maxEntries {
		for k, e := range s.entries {
			if now.After(e.expiresAt) {
				delete(s.entries, k)
			}
		}
		if len(s.entries) >= s.maxEntries {
			evictOldestSuspicion(s.entries, s.maxEntries/10+1)
		}
		s.lastSweep = now
	}

	cur := s.entries[key]
	if powBonus > cur.powBonus {
		cur.powBonus = powBonus
	}
	if strictRL {
		cur.strictRL = true
	}
	cur.expiresAt = now.Add(ttl)
	s.entries[key] = cur
}

func evictOldestCookieUsage(entries map[string]*cookieUsage, count int) {
	if count <= 0 || len(entries) == 0 {
		return
	}
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(entries))
	for k, u := range entries {
		all = append(all, kv{k: k, t: u.lastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	if count > len(all) {
		count = len(all)
	}
	for i := 0; i < count; i++ {
		delete(entries, all[i].k)
	}
}

func evictOldestSuspicion(entries map[string]suspicionEntry, count int) {
	if count <= 0 || len(entries) == 0 {
		return
	}
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(entries))
	for k, e := range entries {
		all = append(all, kv{k: k, t: e.expiresAt})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	if count > len(all) {
		count = len(all)
	}
	for i := 0; i < count; i++ {
		delete(entries, all[i].k)
	}
}

func (s *ClientSuspicionTracker) Get(key string, now time.Time) (powBonus uint8, strictRL bool) {
	if s == nil || key == "" {
		return 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	if !ok {
		return 0, false
	}
	if now.After(e.expiresAt) {
		delete(s.entries, key)
		return 0, false
	}
	return e.powBonus, e.strictRL
}
