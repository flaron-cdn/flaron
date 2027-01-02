package shield

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
)

const (
	formGateTokenVersion  = "fg1"
	formGateDefaultTTL    = 5 * time.Minute
	formGateDefaultDiff   = uint8(16)
	formGateMaxReplay     = 100_000
	formGateMaxBodyBytes  = 32 * 1024
	formGateMaxPOSTPeek   = 1 << 20 // 1 MiB cap when inspecting POST body for _flaron_gate
	passiveMaxInjectBytes = 2 << 20 // 2 MiB cap for passive HTML script injection
	DefaultGateFormField  = "_flaron_gate"
	HeaderEdgeGateToken   = "X-Edge-Gate-Token"
)

var (
	ErrInvalidFormGateToken = errors.New("shield: invalid form-gate token")
	ErrExpiredFormGateToken = errors.New("shield: expired form-gate token")
	ErrReplayedFormGate     = errors.New("shield: form-gate token already used")
	ErrFormGateMismatch     = errors.New("shield: form-gate token context mismatch")

	cspNonceRegex = regexp.MustCompile(`'nonce-([A-Za-z0-9+/=_-]+)'`)
)

// FormGateResult is returned by VerifyFormGateToken and POST /.edge/siteverify.
type FormGateResult struct {
	Success     bool      `json:"success"`
	ChallengeTS time.Time `json:"challenge_ts,omitempty"`
	Hostname    string    `json:"hostname,omitempty"`
	Score       int       `json:"score"`
	Action      string    `json:"action,omitempty"`
	ErrorCodes  []string  `json:"error-codes,omitempty"`
}

// FormGateWidgetSpec describes everything an in-process caller (such as Halo)
// needs to embed the /.edge/gate.js widget with zero HTTP loopback.
type FormGateWidgetSpec struct {
	Enabled       bool   `json:"enabled"`
	ScriptURL     string `json:"script_url"`
	ChallengeURL  string `json:"challenge_url"`
	VerifyURL     string `json:"verify_url"`
	SiteKey       string `json:"sitekey"`
	Mode          string `json:"mode"`
	InputName     string `json:"input_name"`
	HoneypotField string `json:"honeypot_field,omitempty"`
	HoneypotToken string `json:"honeypot_token,omitempty"`
}

type formGateTokenClaims struct {
	JTI    string `json:"jti"`
	Domain string `json:"dom"`
	IP     string `json:"ip,omitempty"`
	Site   string `json:"sk,omitempty"`
	IAT    int64  `json:"iat"`
	EXP    int64  `json:"exp"`
	Score  int    `json:"sc"`
	Action string `json:"act"`
}

// FormGateManager mints and validates single-use HMAC-SHA256 Form-Gate tokens.
type FormGateManager struct {
	key       []byte
	now       func() time.Time
	maxReplay int

	mu        sync.Mutex
	used      map[string]int64
	lastSweep int64
}

// NewFormGateManager creates a FormGateManager with a domain-separated key derived from clusterSecret.
func NewFormGateManager(clusterSecret []byte, nowFn func() time.Time) *FormGateManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	secret := clusterSecret
	if len(secret) < 16 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	return &FormGateManager{
		key:       deriveSubkey(secret, "flaron-shield-formgate-v1"),
		now:       nowFn,
		maxReplay: formGateMaxReplay,
		used:      make(map[string]int64),
	}
}

// MintToken creates a single-use HMAC-SHA256 signed Form-Gate token.
func (m *FormGateManager) MintToken(domain, clientIP, siteKey, action string, score int, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = formGateDefaultTTL
	}
	var jtiBytes [16]byte
	if _, err := rand.Read(jtiBytes[:]); err != nil {
		return "", time.Time{}, err
	}
	now := m.now().UTC()
	exp := now.Add(ttl)

	claims := formGateTokenClaims{
		JTI:    hex.EncodeToString(jtiBytes[:]),
		Domain: normalizeDomain(domain),
		IP:     strings.TrimSpace(clientIP),
		Site:   strings.TrimSpace(siteKey),
		IAT:    now.Unix(),
		EXP:    exp.Unix(),
		Score:  score,
		Action: action,
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	sig := m.sign(enc)
	token := formGateTokenVersion + "." + enc + "." + base64.RawURLEncoding.EncodeToString(sig)
	return token, exp, nil
}

// VerifyToken validates signature, domain, optional client IP, expiry/maxAge,
// and single-use replay protection.
func (m *FormGateManager) VerifyToken(domain, clientIP, token string, maxAge time.Duration) (FormGateResult, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return FormGateResult{Success: false, ErrorCodes: []string{"missing-input-response"}}, ErrInvalidFormGateToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != formGateTokenVersion {
		return FormGateResult{Success: false, ErrorCodes: []string{"invalid-input-response"}}, ErrInvalidFormGateToken
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != sha256.Size {
		return FormGateResult{Success: false, ErrorCodes: []string{"invalid-input-response"}}, ErrInvalidFormGateToken
	}
	if !hmac.Equal(m.sign(parts[1]), sigBytes) {
		return FormGateResult{Success: false, ErrorCodes: []string{"invalid-input-response"}}, ErrInvalidFormGateToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return FormGateResult{Success: false, ErrorCodes: []string{"invalid-input-response"}}, ErrInvalidFormGateToken
	}
	var claims formGateTokenClaims
	if err := json.Unmarshal(raw, &claims); err != nil || claims.JTI == "" {
		return FormGateResult{Success: false, ErrorCodes: []string{"invalid-input-response"}}, ErrInvalidFormGateToken
	}

	if normDom := normalizeDomain(domain); normDom != "" && claims.Domain != normDom {
		return FormGateResult{Success: false, ErrorCodes: []string{"hostname-mismatch"}}, ErrFormGateMismatch
	}
	if reqIP := strings.TrimSpace(clientIP); reqIP != "" && claims.IP != "" && reqIP != claims.IP {
		return FormGateResult{Success: false, ErrorCodes: []string{"remoteip-mismatch"}}, ErrFormGateMismatch
	}

	now := m.now().UTC()
	nowUnix := now.Unix()
	if nowUnix > claims.EXP {
		return FormGateResult{Success: false, ErrorCodes: []string{"timeout-or-duplicate"}}, ErrExpiredFormGateToken
	}
	if claims.IAT > nowUnix+30 {
		return FormGateResult{Success: false, ErrorCodes: []string{"invalid-input-response"}}, ErrInvalidFormGateToken
	}
	if maxAge > 0 && now.Sub(time.Unix(claims.IAT, 0).UTC()) > maxAge {
		return FormGateResult{Success: false, ErrorCodes: []string{"timeout-or-duplicate"}}, ErrExpiredFormGateToken
	}

	if !m.consumeJTI(claims.JTI, claims.EXP, nowUnix) {
		return FormGateResult{Success: false, ErrorCodes: []string{"timeout-or-duplicate"}}, ErrReplayedFormGate
	}

	return FormGateResult{
		Success:     true,
		ChallengeTS: time.Unix(claims.IAT, 0).UTC(),
		Hostname:    claims.Domain,
		Score:       claims.Score,
		Action:      claims.Action,
	}, nil
}

func (m *FormGateManager) sign(encPayload string) []byte {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(formGateTokenVersion))
	mac.Write([]byte{0})
	mac.Write([]byte(encPayload))
	return mac.Sum(nil)
}

func (m *FormGateManager) consumeJTI(jti string, expiresAt, now int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if exp, seen := m.used[jti]; seen && exp >= now {
		return false
	}
	if now-m.lastSweep >= 30 || len(m.used) >= m.maxReplay {
		for k, exp := range m.used {
			if exp < now {
				delete(m.used, k)
			}
		}
		m.lastSweep = now
	}
	if len(m.used) >= m.maxReplay {
		evictTarget := m.maxReplay / 10
		if evictTarget < 1 {
			evictTarget = 1
		}
		type item struct {
			k   string
			exp int64
		}
		all := make([]item, 0, len(m.used))
		for k, exp := range m.used {
			all = append(all, item{k: k, exp: exp})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].exp < all[j].exp })
		if evictTarget > len(all) {
			evictTarget = len(all)
		}
		for i := 0; i < evictTarget; i++ {
			delete(m.used, all[i].k)
		}
	}
	m.used[jti] = expiresAt
	return true
}

// --- Exported In-Process Go API for Halo ---

// VerifyFormGateToken verifies and consumes a single-use Form-Gate token in-process
// (designed for Halo login/register/reset forms with zero HTTP loopback).
func (s *Shield) VerifyFormGateToken(domain, clientIP, token string, maxAge time.Duration) (FormGateResult, error) {
	if s == nil || s.formGate == nil {
		return FormGateResult{Success: false, ErrorCodes: []string{"internal-error"}}, ErrInvalidFormGateToken
	}
	return s.formGate.VerifyToken(domain, clientIP, token, maxAge)
}

// IssueFormGateWidgetSpec returns the embeddable widget specification (including a
// freshly rotated HMAC-signed honeypot decoy field) for domain so Halo or server-side
// templates can render the Form-Gate widget directly in-process.
func (s *Shield) IssueFormGateWidgetSpec(domain string) FormGateWidgetSpec {
	spec := FormGateWidgetSpec{
		ScriptURL:    EndpointGateJS,
		ChallengeURL: EndpointGateChallenge,
		VerifyURL:    EndpointGateVerify,
		Mode:         FormGateManaged,
		InputName:    DefaultGateFormField,
	}
	if s == nil {
		return spec
	}
	normDom := normalizeDomain(domain)
	if cfg, ok := s.store.Get(normDom); ok && cfg != nil {
		spec.Enabled = cfg.FormGate.Enabled
		spec.SiteKey = cfg.FormGate.SiteKey
		if m := normalizeFormGateMode(cfg.FormGate.Mode); m != "" {
			spec.Mode = m
		}
	}
	if s.honeypot != nil && normDom != "" {
		if hp, err := s.honeypot.IssueHoneypotSpec(normDom, s.now(), defaultHoneypotTTL); err == nil {
			spec.HoneypotField = hp.FieldName
			spec.HoneypotToken = hp.Token
		}
	}
	return spec
}

func normalizeFormGateMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case FormGateInvisible:
		return FormGateInvisible
	case FormGateInteractive:
		return FormGateInteractive
	case FormGateManaged:
		return FormGateManaged
	default:
		return ""
	}
}

// --- Built-in /.edge/gate-* and /.edge/siteverify HTTP Handlers ---

type gateChallengeRequest struct {
	SiteKey string `json:"sitekey"`
	Mode    string `json:"mode"`
}

type gateVerifyRequest struct {
	SiteKey        string              `json:"sitekey"`
	Token          string              `json:"token"`
	ChallengeToken string              `json:"challenge_token"`
	StepUpToken    string              `json:"step_up_token,omitempty"`
	Signals        *ClientPoWSignals   `json:"signals,omitempty"`
	Behavioural    *BehaviouralSummary `json:"behavioural,omitempty"`
}

const formGateStepUpVersion = "su1"

func (m *FormGateManager) mintStepUpToken(domain, bindKey, challengeToken string, minDiff uint8, ttl time.Duration) string {
	if ttl <= 0 {
		ttl = formGateDefaultTTL
	}
	exp := m.now().UTC().Add(ttl).Unix()
	chHash := sha256.Sum256([]byte(challengeToken))
	payload := fmt.Sprintf("%s|%s|%s|%s|%d|%d",
		formGateStepUpVersion,
		normalizeDomain(domain),
		strings.TrimSpace(bindKey),
		hex.EncodeToString(chHash[:16]),
		minDiff,
		exp,
	)
	enc := base64.RawURLEncoding.EncodeToString([]byte(payload))
	sig := m.sign("stepup:" + enc)
	return formGateStepUpVersion + "." + enc + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (m *FormGateManager) verifyStepUpToken(domain, bindKey, challengeToken, token string, requiredDiff uint8) bool {
	if m == nil || strings.TrimSpace(token) == "" {
		return false
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != formGateStepUpVersion {
		return false
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != sha256.Size {
		return false
	}
	if !hmac.Equal(m.sign("stepup:"+parts[1]), sigBytes) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	fields := strings.Split(string(raw), "|")
	if len(fields) != 6 || fields[0] != formGateStepUpVersion {
		return false
	}
	if fields[1] != normalizeDomain(domain) || fields[2] != strings.TrimSpace(bindKey) {
		return false
	}
	chHash := sha256.Sum256([]byte(challengeToken))
	if subtle.ConstantTimeCompare([]byte(fields[3]), []byte(hex.EncodeToString(chHash[:16]))) != 1 {
		return false
	}
	minDiff, err1 := strconv.Atoi(fields[4])
	exp, err2 := strconv.ParseInt(fields[5], 10, 64)
	if err1 != nil || err2 != nil {
		return false
	}
	if m.now().UTC().Unix() > exp {
		return false
	}
	return uint8(minDiff) >= requiredDiff
}

func (s *Shield) effectiveFormGateDifficulty(r *http.Request, cfg *DomainShieldConfig) uint8 {
	diff := cfg.FormGate.Difficulty
	if diff == 0 {
		diff = cfg.PoW.Difficulty
	}
	if diff == 0 {
		diff = formGateDefaultDiff
	}
	if isTor, _, _ := torProvenance(r); isTor && cfg.TorPoWDifficulty > 0 {
		diff = cfg.TorPoWDifficulty
	}
	if cfg.UnderAttack {
		uaAdd := cfg.UnderAttackPoWBonus
		if uaAdd == 0 {
			uaAdd = defaultUnderAttackAdd
		}
		if int(diff)+int(uaAdd) > maxPoWDifficultyCap {
			diff = maxPoWDifficultyCap
		} else {
			diff += uaAdd
		}
	}
	return diff
}

func (s *Shield) handleGateChallenge(w http.ResponseWriter, r *http.Request, host, cfgDomain, clientIP string, meta RequestMeta, cfg *DomainShieldConfig) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeShieldJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if r.Header.Get("Origin") != "" && !isSameOriginRequest(r, host) {
		writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "cross_origin_forbidden"})
		return
	}
	if cfg == nil || !cfg.FormGate.Enabled {
		writeShieldJSON(w, http.StatusNotFound, map[string]string{"error": "form_gate_not_enabled"})
		return
	}

	var req gateChallengeRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, formGateMaxBodyBytes)
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	if cfg.FormGate.SiteKey != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.SiteKey)), []byte(cfg.FormGate.SiteKey)) != 1 {
		writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "invalid_sitekey"})
		return
	}

	diff := s.effectiveFormGateDifficulty(r, cfg)

	uaFamily := ExtractUAFamily(r.UserAgent())
	bindMode := ResolveCookieBinding(cfg.PoW.CookieBinding, cfg.PoW.BindIPPrefix)
	bindKey := CookieBindingKey(bindMode, clientIP, meta.ASN)

	payload, err := s.makeChallengeForClient(host, cfgDomain, clientIP, bindKey, uaFamily, diff)
	if err != nil {
		writeShieldJSON(w, http.StatusInternalServerError, map[string]string{"error": "challenge_generation_failed"})
		return
	}

	mode := normalizeFormGateMode(cfg.FormGate.Mode)
	if mode == "" {
		mode = FormGateManaged
	}

	minDwellMs := int64(0)
	if cfg.Behavioural.Enabled && (cfg.Behavioural.TimingEnabled || cfg.Behavioural.MinFormDwellMs > 0) {
		minDwellMs = cfg.Behavioural.MinFormDwellMs
		if minDwellMs <= 0 {
			minDwellMs = defaultMinFormDwellMs
		}
	}

	resp := map[string]any{
		"challenge":       payload.Challenge,
		"challenge_token": payload.ChallengeToken,
		"difficulty":      payload.Difficulty,
		"target":          payload.Target,
		"expires_at":      payload.ExpiresAt,
		"mode":            mode,
		"min_dwell_ms":    minDwellMs,
	}
	if s.honeypot != nil {
		if hp, hpErr := s.honeypot.IssueHoneypotSpec(host, s.now(), defaultHoneypotTTL); hpErr == nil {
			resp["honeypot_field"] = hp.FieldName
			resp["honeypot_token"] = hp.Token
		}
	}

	writeShieldJSON(w, http.StatusOK, resp)
}

func (s *Shield) handleGateVerify(w http.ResponseWriter, r *http.Request, host, cfgDomain, clientIP string, meta RequestMeta, cfg *DomainShieldConfig) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeShieldJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if r.Header.Get("Origin") != "" && !isSameOriginRequest(r, host) {
		writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "cross_origin_forbidden"})
		return
	}
	if cfg == nil || !cfg.FormGate.Enabled {
		writeShieldJSON(w, http.StatusNotFound, map[string]string{"error": "form_gate_not_enabled"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, formGateMaxBodyBytes)
	var req gateVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeShieldJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	if cfg.FormGate.SiteKey != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.SiteKey)), []byte(cfg.FormGate.SiteKey)) != 1 {
		writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "invalid_sitekey"})
		return
	}

	uaFamily := ExtractUAFamily(r.UserAgent())
	bindMode := ResolveCookieBinding(cfg.PoW.CookieBinding, cfg.PoW.BindIPPrefix)
	bindKey := CookieBindingKey(bindMode, clientIP, meta.ASN)

	ok, solvedDiff, issuedAt, err := s.verifySolutionForClient(host, bindKey, uaFamily, req.Token, req.ChallengeToken, cfg.FormGate.Difficulty)
	if err != nil || !ok {
		writeShieldJSON(w, http.StatusForbidden, map[string]string{"error": "invalid_solution"})
		return
	}

	// Enforce current effective difficulty (honors UnderAttack / TorPoWDifficulty so
	// pre-fetched low-difficulty challenges cannot bypass emergency escalation).
	effectiveDiff := s.effectiveFormGateDifficulty(r, cfg)
	if cfg.EffectiveMode() == ModeEnforce && solvedDiff < effectiveDiff {
		retryPayload, mkErr := s.makeChallengeForClient(host, cfgDomain, clientIP, bindKey, uaFamily, effectiveDiff)
		if mkErr == nil {
			writeShieldJSON(w, http.StatusConflict, map[string]any{
				"verified":        false,
				"error":           "higher_difficulty_required",
				"retry_challenge": retryPayload,
			})
			return
		}
	}

	serverElapsedMs := int64(-1)
	if !issuedAt.IsZero() {
		elapsed := s.now().Sub(issuedAt).Milliseconds()
		if elapsed < 0 {
			elapsed = 0
		}
		serverElapsedMs = elapsed
	}

	isTor, _, _ := torProvenance(r)
	torSafe := (isTor && cfg.TorRFPTolerance) || cfg.Behavioural.TorSafeMode

	// Evaluate headless browser signals.
	headlessAssess := EvaluateHeadlessSignalsWithOptions(req.Signals, r.UserAgent(), solvedDiff, serverElapsedMs, torSafe)

	// Evaluate behavioural & dynamic honeypot signals.
	honeypotValid := true
	hpElapsedMs := serverElapsedMs
	if cfg.Behavioural.Enabled && cfg.Behavioural.HoneypotEnabled {
		honeypotValid = false
		if req.Behavioural != nil && s.honeypot != nil {
			if hpIssuedAt, hpOK := s.honeypot.VerifyHoneypotToken(host, req.Behavioural.HoneypotField, req.Behavioural.HoneypotToken, s.now()); hpOK {
				honeypotValid = true
				hpElapsedMs = s.now().Sub(hpIssuedAt).Milliseconds()
				if hpElapsedMs < 0 {
					hpElapsedMs = 0
				}
			}
		}
	}

	behAssess := EvaluateBehavioural(req.Behavioural, cfg.Behavioural, torSafe, hpElapsedMs, honeypotValid)
	combinedScore := behAssess.Score
	if headlessAssess.Score > combinedScore {
		combinedScore = headlessAssess.Score
	}

	// Derive unified enforcement action from combinedScore (behavioural + headless).
	bumpThresh := cfg.Behavioural.BumpThreshold
	if bumpThresh <= 0 {
		bumpThresh = defaultBehaviouralBump
	}
	interactiveThresh := cfg.Behavioural.InteractiveThreshold
	if interactiveThresh <= 0 {
		interactiveThresh = defaultBehaviouralInteract
	}
	blockThresh := cfg.Behavioural.BlockThreshold
	if blockThresh <= 0 {
		blockThresh = defaultBehaviouralBlock
	}
	headlessThresh := cfg.PoW.HeadlessThreshold
	if headlessThresh <= 0 {
		headlessThresh = defaultHeadlessThreshold
	}

	action := recommendBehaviouralAction(combinedScore, bumpThresh, interactiveThresh, blockThresh)
	if behAssess.RecommendedAction == BehaviouralActionBlock {
		action = BehaviouralActionBlock
	}
	if headlessAssess.Score >= headlessThresh {
		headlessAct := strings.ToLower(strings.TrimSpace(cfg.PoW.HeadlessAction))
		if cfg.UnderAttack && (headlessAct == "" || headlessAct == HeadlessActionLog) {
			headlessAct = HeadlessActionDrop
		}
		switch headlessAct {
		case HeadlessActionDrop:
			action = BehaviouralActionBlock
		case HeadlessActionBumpPoW:
			if action == BehaviouralActionPass {
				action = BehaviouralActionBumpPoW
			}
		default:
			if action == BehaviouralActionPass {
				action = BehaviouralActionInteractive
			}
		}
	}

	if cfg.EffectiveMode() == ModeEnforce {
		bonus := cfg.PoW.HeadlessPoWBonus
		if bonus == 0 {
			bonus = defaultHeadlessPoWBonus
		}
		targetDiff := effectiveDiff
		if int(targetDiff)+int(bonus) > maxPoWDifficultyCap {
			targetDiff = maxPoWDifficultyCap
		} else {
			targetDiff += bonus
		}

		switch action {
		case BehaviouralActionBlock:
			s.recordDecisionWithAnalytics(r, host, "drop", "formgate_behavioural_block", "")
			writeShieldJSON(w, http.StatusForbidden, map[string]any{
				"verified": false,
				"error":    "behavioural_blocked",
				"score":    combinedScore,
				"reasons":  behAssess.Reasons,
			})
			return

		case BehaviouralActionInteractive:
			// Require a server-signed step-up challenge token solved at targetDiff
			// (never trust an unsigned client boolean).
			stepUpOK := solvedDiff >= targetDiff &&
				s.formGate.verifyStepUpToken(host, bindKey, req.ChallengeToken, req.StepUpToken, targetDiff)
			if !stepUpOK {
				retryPayload, mkErr := s.makeChallengeForClient(host, cfgDomain, clientIP, bindKey, uaFamily, targetDiff)
				if mkErr != nil {
					writeShieldJSON(w, http.StatusInternalServerError, map[string]string{"error": "stepup_challenge_failed"})
					return
				}
				stepUpTok := s.formGate.mintStepUpToken(host, bindKey, retryPayload.ChallengeToken, targetDiff, formGateDefaultTTL)
				writeShieldJSON(w, http.StatusOK, map[string]any{
					"verified":             false,
					"interactive_required": true,
					"action":               BehaviouralActionInteractive,
					"score":                combinedScore,
					"reasons":              behAssess.Reasons,
					"step_up_token":        stepUpTok,
					"retry_challenge":      retryPayload,
				})
				return
			}

		case BehaviouralActionBumpPoW:
			if solvedDiff < targetDiff {
				retryPayload, mkErr := s.makeChallengeForClient(host, cfgDomain, clientIP, bindKey, uaFamily, targetDiff)
				if mkErr == nil {
					writeShieldJSON(w, http.StatusConflict, map[string]any{
						"verified":        false,
						"error":           "higher_difficulty_required",
						"score":           combinedScore,
						"retry_challenge": retryPayload,
					})
					return
				}
			}
		}
	}

	ttl := cfg.FormGate.TokenTTL
	if ttl <= 0 {
		ttl = formGateDefaultTTL
	}
	tok, exp, err := s.formGate.MintToken(host, clientIP, cfg.FormGate.SiteKey, action, combinedScore, ttl)
	if err != nil {
		writeShieldJSON(w, http.StatusInternalServerError, map[string]string{"error": "token_mint_failed"})
		return
	}

	s.recordDecision(host, "formgate_verify", "passed")
	writeShieldJSON(w, http.StatusOK, map[string]any{
		"verified":   true,
		"token":      tok,
		"expires_at": exp.Unix(),
		"score":      combinedScore,
		"action":     action,
	})
}

func (s *Shield) handleSiteVerify(w http.ResponseWriter, r *http.Request, host string, cfg *DomainShieldConfig) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeShieldJSON(w, http.StatusMethodNotAllowed, FormGateResult{Success: false, ErrorCodes: []string{"method-not-allowed"}})
		return
	}
	if cfg == nil || !cfg.FormGate.Enabled {
		writeShieldJSON(w, http.StatusNotFound, FormGateResult{Success: false, ErrorCodes: []string{"form-gate-not-enabled"}})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, formGateMaxBodyBytes)
	var secret, responseTok, remoteIP string
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			writeShieldJSON(w, http.StatusBadRequest, FormGateResult{Success: false, ErrorCodes: []string{"bad-request"}})
			return
		}
		secret = r.FormValue("secret")
		responseTok = r.FormValue("response")
		remoteIP = r.FormValue("remoteip")
	} else {
		var body struct {
			Secret   string `json:"secret"`
			Response string `json:"response"`
			RemoteIP string `json:"remoteip"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeShieldJSON(w, http.StatusBadRequest, FormGateResult{Success: false, ErrorCodes: []string{"bad-request"}})
			return
		}
		secret = body.Secret
		responseTok = body.Response
		remoteIP = body.RemoteIP
	}

	expectedSecret := cfg.FormGate.SiteSecret
	if expectedSecret == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(expectedSecret)) != 1 {
		writeShieldJSON(w, http.StatusOK, FormGateResult{
			Success:    false,
			ErrorCodes: []string{"invalid-input-secret"},
		})
		return
	}

	res, _ := s.VerifyFormGateToken(host, remoteIP, responseTok, cfg.FormGate.TokenTTL)
	writeShieldJSON(w, http.StatusOK, res)
}

// --- Edge-Enforced POST Form Gating ---

func matchesProtectedPOSTPath(reqPath string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	lowerReq := strings.ToLower(reqPath)
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "*") {
			prefix := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(lowerReq, prefix) {
				return true
			}
			continue
		}
		if strings.HasSuffix(p, "/") {
			if strings.HasPrefix(lowerReq, p) {
				return true
			}
			continue
		}
		if lowerReq == p {
			return true
		}
	}
	return false
}

// extractFormGateTokenFromPOST reads X-Edge-Gate-Token or the _flaron_gate form field
// from an application/x-www-form-urlencoded or multipart/form-data POST while restoring
// r.Body completely intact for downstream origin forwarding.
func extractFormGateTokenFromPOST(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get(HeaderEdgeGateToken)); tok != "" {
		return tok
	}
	if r.Body == nil {
		return ""
	}
	ct := r.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return ""
	}
	if mediaType != "application/x-www-form-urlencoded" && mediaType != "multipart/form-data" {
		return ""
	}

	limited := io.LimitReader(r.Body, formGateMaxPOSTPeek+1)
	peeked, readErr := io.ReadAll(limited)
	if readErr != nil {
		r.Body = io.NopCloser(bytes.NewReader(peeked))
		return ""
	}
	if len(peeked) > formGateMaxPOSTPeek {
		// Restore full stream without truncating oversized bodies.
		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(peeked), r.Body),
			Closer: r.Body,
		}
		return ""
	}
	// Restore exact original body bytes for upstream.
	r.Body = io.NopCloser(bytes.NewReader(peeked))

	switch mediaType {
	case "application/x-www-form-urlencoded":
		vals, err := url.ParseQuery(string(peeked))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(vals.Get(DefaultGateFormField))
	case "multipart/form-data":
		boundary := params["boundary"]
		if boundary == "" {
			return ""
		}
		mr := multipart.NewReader(bytes.NewReader(peeked), boundary)
		for {
			part, err := mr.NextPart()
			if err != nil {
				return ""
			}
			name := part.FormName()
			if name == DefaultGateFormField {
				val, _ := io.ReadAll(io.LimitReader(part, 4096))
				_ = part.Close()
				return strings.TrimSpace(string(val))
			}
			_ = part.Close()
		}
	}
	return ""
}

// checkProtectedFormPOST enforces Form-Gate verification on configured POST paths.
// Returns (handled=true) if the request was rejected and written to w.
func (s *Shield) checkProtectedFormPOST(w http.ResponseWriter, r *http.Request, host, clientIP, reqPath string, cfg *DomainShieldConfig) (handled bool, passed bool) {
	if cfg == nil || !cfg.FormGate.Enabled || r.Method != http.MethodPost {
		return false, false
	}
	if !matchesProtectedPOSTPath(reqPath, cfg.FormGate.ProtectedPOSTPaths) {
		return false, false
	}
	tok := extractFormGateTokenFromPOST(r)
	res, err := s.VerifyFormGateToken(host, clientIP, tok, cfg.FormGate.TokenTTL)
	if err == nil && res.Success {
		s.recordDecisionWithAnalytics(r, host, "formgate_pass", "verified", "")
		return false, true
	}

	s.recordDecisionWithAnalytics(r, host, "formgate_reject", "missing_or_invalid_token", "")
	analytics.RecordShield(r, analytics.ShieldSignal{
		Action: "drop",
		Reason: "formgate_reject",
	})
	if cfg.EffectiveMode() == ModeEnforce {
		markShieldGenerator(r)
		w.Header().Set("Cache-Control", "no-store")
		writeShieldJSON(w, http.StatusForbidden, map[string]any{
			"error":       "form_gate_required",
			"error_codes": res.ErrorCodes,
		})
		return true, false
	}
	s.logger.Info("shield monitor: would reject protected POST without valid form-gate token",
		"domain", host, "ip", clientIP, "path", reqPath)
	return false, false
}

// --- HTML Script Injector (passive.js / spa-bridge.js) ---

// htmlScriptInjector buffers small HTML 200 responses (plain or gzip) and
// injects one or more <script src="..." [nonce="..."] defer></script> tags
// right before </head> (or </body>), skipping any src already present. Non-HTML,
// non-200, unsupported encodings, or responses exceeding passiveMaxInjectBytes
// pass straight through unmodified.
type htmlScriptInjector struct {
	w           http.ResponseWriter
	scriptSrcs  []string
	statusCode  int
	wroteHeader bool
	decided     bool
	intercept   bool
	isGzip      bool
	buf         bytes.Buffer
}

func newHTMLScriptInjector(w http.ResponseWriter, scriptSrcs ...string) *htmlScriptInjector {
	return &htmlScriptInjector{
		w:          w,
		scriptSrcs: scriptSrcs,
		statusCode: http.StatusOK,
	}
}

func (p *htmlScriptInjector) Header() http.Header {
	return p.w.Header()
}

func (p *htmlScriptInjector) WriteHeader(code int) {
	if p.wroteHeader {
		return
	}
	p.wroteHeader = true
	p.statusCode = code
	p.decide()
	if !p.intercept {
		p.w.WriteHeader(code)
	}
}

func (p *htmlScriptInjector) decide() {
	if p.decided {
		return
	}
	p.decided = true
	if p.statusCode != http.StatusOK || len(p.scriptSrcs) == 0 {
		return
	}
	ct := strings.ToLower(p.w.Header().Get("Content-Type"))
	if !strings.Contains(ct, "text/html") {
		return
	}
	ce := strings.ToLower(strings.TrimSpace(p.w.Header().Get("Content-Encoding")))
	switch ce {
	case "":
		p.intercept = true
	case "gzip":
		p.intercept = true
		p.isGzip = true
	default:
		return
	}
	if clStr := p.w.Header().Get("Content-Length"); clStr != "" {
		if cl, err := strconv.Atoi(clStr); err == nil && cl > passiveMaxInjectBytes {
			p.intercept = false
			p.isGzip = false
		}
	}
}

func (p *htmlScriptInjector) Write(b []byte) (int, error) {
	if !p.wroteHeader {
		if p.w.Header().Get("Content-Type") == "" {
			p.w.Header().Set("Content-Type", http.DetectContentType(b))
		}
		p.WriteHeader(http.StatusOK)
	}
	if !p.intercept {
		return p.w.Write(b)
	}
	if p.buf.Len()+len(b) > passiveMaxInjectBytes {
		// Spill over to passthrough so large pages never blow memory.
		p.intercept = false
		p.w.WriteHeader(p.statusCode)
		if p.buf.Len() > 0 {
			_, _ = p.w.Write(p.buf.Bytes())
			p.buf.Reset()
		}
		return p.w.Write(b)
	}
	return p.buf.Write(b)
}

func (p *htmlScriptInjector) finish() {
	if !p.intercept {
		return
	}
	raw := p.buf.Bytes()
	var htmlBytes []byte
	if p.isGzip {
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			p.w.WriteHeader(p.statusCode)
			_, _ = p.w.Write(raw)
			return
		}
		decoded, err := io.ReadAll(io.LimitReader(gr, passiveMaxInjectBytes+1))
		_ = gr.Close()
		if err != nil || len(decoded) > passiveMaxInjectBytes {
			p.w.WriteHeader(p.statusCode)
			_, _ = p.w.Write(raw)
			return
		}
		htmlBytes = decoded
	} else {
		htmlBytes = raw
	}

	nonce := extractCSPNonce(p.w.Header().Get("Content-Security-Policy"))
	injected := injectScriptsHTML(htmlBytes, nonce, p.scriptSrcs...)

	var out []byte
	if p.isGzip {
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		_, _ = gw.Write(injected)
		_ = gw.Close()
		out = gzBuf.Bytes()
	} else {
		out = injected
	}

	p.w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	p.w.WriteHeader(p.statusCode)
	_, _ = p.w.Write(out)
}

func (p *htmlScriptInjector) Flush() {
	if !p.intercept {
		if f, ok := p.w.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func (p *htmlScriptInjector) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := p.w.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, fmt.Errorf("shield: underlying ResponseWriter does not implement http.Hijacker")
}

func (p *htmlScriptInjector) Unwrap() http.ResponseWriter {
	return p.w
}

func acceptsGzipEncoding(ae string) bool {
	for _, part := range strings.Split(ae, ",") {
		segs := strings.Split(part, ";")
		token := strings.ToLower(strings.TrimSpace(segs[0]))
		if token != "gzip" && token != "x-gzip" {
			continue
		}
		q := 1.0
		for _, rawParam := range segs[1:] {
			p := strings.TrimSpace(rawParam)
			if len(p) >= 2 && (p[0] == 'q' || p[0] == 'Q') && p[1] == '=' {
				v, err := strconv.ParseFloat(strings.TrimSpace(p[2:]), 64)
				if err != nil {
					q = 0
					break
				}
				q = v
			}
		}
		if q > 0 {
			return true
		}
	}
	return false
}

func prepareAcceptEncodingForInjection(r *http.Request) {
	if r == nil {
		return
	}
	ae := r.Header.Get("Accept-Encoding")
	if ae == "" {
		return
	}
	if acceptsGzipEncoding(ae) {
		r.Header.Set("Accept-Encoding", "gzip")
		return
	}
	r.Header.Del("Accept-Encoding")
}

func extractCSPNonce(csp string) string {
	if csp == "" {
		return ""
	}
	// Prefer nonce from script-src directive if present, else any CSP nonce.
	for _, directive := range strings.Split(csp, ";") {
		d := strings.TrimSpace(directive)
		if strings.HasPrefix(strings.ToLower(d), "script-src") {
			if m := cspNonceRegex.FindStringSubmatch(d); len(m) == 2 {
				return m[1]
			}
		}
	}
	if m := cspNonceRegex.FindStringSubmatch(csp); len(m) == 2 {
		return m[1]
	}
	return ""
}

func injectPassiveScriptHTML(htmlBytes []byte, nonce string) []byte {
	return injectScriptsHTML(htmlBytes, nonce, EndpointPassiveJS)
}

func injectScriptsHTML(htmlBytes []byte, nonce string, scriptSrcs ...string) []byte {
	if len(scriptSrcs) == 0 {
		return htmlBytes
	}
	var tags strings.Builder
	seen := make(map[string]struct{}, len(scriptSrcs))
	for _, src := range scriptSrcs {
		if src == "" {
			continue
		}
		if _, dup := seen[src]; dup {
			continue
		}
		seen[src] = struct{}{}
		lowerSrc := strings.ToLower(src)
		if asciiIndexFold(htmlBytes, `src="`+lowerSrc+`"`) >= 0 ||
			asciiIndexFold(htmlBytes, `src='`+lowerSrc+`'`) >= 0 {
			continue
		}
		if nonce != "" {
			tags.WriteString(`<script src="` + src + `" nonce="` + nonce + `" defer></script>`)
		} else {
			tags.WriteString(`<script src="` + src + `" defer></script>`)
		}
	}
	if tags.Len() == 0 {
		return htmlBytes
	}
	tagStr := tags.String()
	if idx := asciiIndexFold(htmlBytes, "</head>"); idx >= 0 {
		out := make([]byte, 0, len(htmlBytes)+len(tagStr))
		out = append(out, htmlBytes[:idx]...)
		out = append(out, tagStr...)
		out = append(out, htmlBytes[idx:]...)
		return out
	}
	if idx := asciiLastIndexFold(htmlBytes, "</body>"); idx >= 0 {
		out := make([]byte, 0, len(htmlBytes)+len(tagStr))
		out = append(out, htmlBytes[:idx]...)
		out = append(out, tagStr...)
		out = append(out, htmlBytes[idx:]...)
		return out
	}
	return htmlBytes
}

// asciiIndexFold finds the first byte index of lowercase ASCII needle in haystack
// using strict 1:1 ASCII case-folding so multi-byte UTF-8 sequences never shift offsets.
func asciiIndexFold(haystack []byte, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 || len(haystack) < n {
		return -1
	}
	for i := 0; i <= len(haystack)-n; i++ {
		matched := true
		for j := 0; j < n; j++ {
			b := haystack[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

// asciiLastIndexFold finds the last byte index of lowercase ASCII needle in haystack
// using strict 1:1 ASCII case-folding (UTF-8 offset-safe).
func asciiLastIndexFold(haystack []byte, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 || len(haystack) < n {
		return -1
	}
	for i := len(haystack) - n; i >= 0; i-- {
		matched := true
		for j := 0; j < n; j++ {
			b := haystack[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}
