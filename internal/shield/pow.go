package shield

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"math/bits"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	powTokenVersion       = "v1"
	powNonceBytes         = 32
	powMinSolutionBytes   = 8
	powMaxSolutionBytes   = 128
	powDefaultTTL         = 5 * time.Minute
	powDefaultClockSkew   = 30 * time.Second
	powDefaultDifficulty  = uint8(20)
	powDefaultMaxDiff     = uint8(24)
	powDefaultMaxReplay   = 100_000
	powDefaultMaxDomains  = 4096
	powLoadWindowDuration = time.Minute
)

var (
	ErrInvalidChallengeToken = errors.New("shield: invalid challenge token")
	ErrChallengeExpired      = errors.New("shield: challenge expired")
	ErrChallengeReplayed     = errors.New("shield: challenge already used")
	ErrChallengeMismatch     = errors.New("shield: challenge context mismatch")
	ErrInvalidSolution       = errors.New("shield: invalid PoW solution")
	ErrInsufficientWork      = errors.New("shield: insufficient PoW difficulty")
)

// ChallengePayload is returned by MakeChallenge to the browser PoW solver.
type ChallengePayload struct {
	Challenge      string `json:"challenge"`
	ChallengeToken string `json:"challenge_token"`
	Difficulty     uint8  `json:"difficulty"`
	Target         string `json:"target"`
	ExpiresAt      int64  `json:"expires_at"`
}

// PoWConfig configures the stateless HMAC-signed SHA-256 Proof-of-Work engine.
type PoWConfig struct {
	Secret            []byte
	TTL               time.Duration
	MaxClockSkew      time.Duration
	DefaultDifficulty uint8
	MaxDifficulty     uint8
	MaxReplayEntries  int
	NowFunc           func() time.Time
}

const maxTrackedLoadClientsPerWindow = 4096

type domainLoadWindow struct {
	windowStart int64
	prevCount   int
	currCount   int
	currClients map[string]struct{}
}

// PoWEngine issues stateless HMAC-signed challenges and verifies SHA-256 solutions
// with a bounded expiring replay-guard set and optional adaptive difficulty.
type PoWEngine struct {
	key               []byte
	ttl               time.Duration
	maxClockSkew      time.Duration
	defaultDifficulty uint8
	maxDifficulty     uint8
	maxReplayEntries  int
	now               func() time.Time

	replayMu  sync.Mutex
	used      map[[powNonceBytes]byte]int64
	lastSweep int64

	loadMu     sync.Mutex
	domainLoad map[string]*domainLoadWindow
}

// NewPoWEngine creates a new stateless HMAC-signed PoW engine.
// If cfg.Secret is empty, an ephemeral 32-byte random key is generated.
func NewPoWEngine(cfg PoWConfig) *PoWEngine {
	secret := cfg.Secret
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}

	// Cryptographic domain separation from other keys derived from FLARON_NODE_SECRET.
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("flaron-shield-pow-key-v1"))
	derivedKey := mac.Sum(nil)

	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = powDefaultTTL
	}
	skew := cfg.MaxClockSkew
	if skew <= 0 {
		skew = powDefaultClockSkew
	}
	defDiff := cfg.DefaultDifficulty
	if defDiff == 0 {
		defDiff = powDefaultDifficulty
	}
	maxDiff := cfg.MaxDifficulty
	if maxDiff == 0 {
		maxDiff = powDefaultMaxDiff
	}
	if maxDiff < defDiff {
		maxDiff = defDiff
	}
	maxReplay := cfg.MaxReplayEntries
	if maxReplay <= 0 {
		maxReplay = powDefaultMaxReplay
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}

	return &PoWEngine{
		key:               derivedKey,
		ttl:               ttl,
		maxClockSkew:      skew,
		defaultDifficulty: defDiff,
		maxDifficulty:     maxDiff,
		maxReplayEntries:  maxReplay,
		now:               nowFn,
		used:              make(map[[powNonceBytes]byte]int64),
		domainLoad:        make(map[string]*domainLoadWindow),
	}
}

// MakeChallenge generates a stateless HMAC-SHA256 signed PoW challenge.
// Pending challenges consume zero server memory.
func (e *PoWEngine) MakeChallenge(domain, clientIP, uaFamily string, difficulty uint8) (ChallengePayload, error) {
	return e.MakeChallengeWithLoad(domain, domain, clientIP, clientIP, uaFamily, difficulty)
}

// MakeChallengeWithLoad issues a PoW challenge bound to domain/bindKey while
// recording adaptive difficulty load under loadDomain deduplicated by clientKey.
func (e *PoWEngine) MakeChallengeWithLoad(domain, loadDomain, clientKey, bindKey, uaFamily string, difficulty uint8) (ChallengePayload, error) {
	normDomain := normalizeDomain(domain)
	normLoadDomain := normalizeDomain(loadDomain)
	if normLoadDomain == "" {
		normLoadDomain = normDomain
	}
	normUA := strings.TrimSpace(uaFamily)
	normBind := strings.TrimSpace(bindKey)

	if difficulty == 0 {
		difficulty = e.defaultDifficulty
	}

	var nonce [powNonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ChallengePayload{}, err
	}

	now := e.now().Unix()
	ttlSec := int64(e.ttl.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	expiresAt := now + ttlSec

	payloadBytes, err := encodeChallengePayload(nonce, now, expiresAt, difficulty, normDomain, normUA)
	if err != nil {
		return ChallengePayload{}, err
	}

	sig := e.signPayload(payloadBytes, normBind)
	token := powTokenVersion + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes) + "." +
		base64.RawURLEncoding.EncodeToString(sig)

	e.recordChallengeLoad(normLoadDomain, strings.TrimSpace(clientKey), now)

	return ChallengePayload{
		Challenge:      hex.EncodeToString(nonce[:]),
		ChallengeToken: token,
		Difficulty:     difficulty,
		Target:         DifficultyTargetHex(difficulty),
		ExpiresAt:      expiresAt,
	}, nil
}

// VerifySolution validates the stateless HMAC challenge token, checks expiry and context
// binding (domain, clientIP, uaFamily), verifies the SHA-256 PoW solution, and enforces
// single-use via a compact expiring replay-guard set.
func (e *PoWEngine) VerifySolution(domain, clientIP, uaFamily string, token string, challengeToken string) (bool, error) {
	ok, _, err := e.VerifySolutionWithMeta(domain, clientIP, uaFamily, token, challengeToken)
	return ok, err
}

// VerifySolutionWithMeta validates a PoW solution and also returns the verified
// challenge difficulty bits on success.
func (e *PoWEngine) VerifySolutionWithMeta(domain, clientIP, uaFamily string, token string, challengeToken string) (bool, uint8, error) {
	ok, diff, _, err := e.VerifySolutionDetails(domain, clientIP, uaFamily, token, challengeToken)
	return ok, diff, err
}

// VerifySolutionDetails validates a PoW solution and returns the verified
// challenge difficulty bits and signed issuance timestamp on success.
func (e *PoWEngine) VerifySolutionDetails(domain, clientIP, uaFamily string, token string, challengeToken string) (bool, uint8, time.Time, error) {
	normDomain := normalizeDomain(domain)
	normUA := strings.TrimSpace(uaFamily)
	normIP := strings.TrimSpace(clientIP)

	parts := strings.Split(challengeToken, ".")
	if len(parts) != 3 || parts[0] != powTokenVersion {
		return false, 0, time.Time{}, ErrInvalidChallengeToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false, 0, time.Time{}, ErrInvalidChallengeToken
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != sha256.Size {
		return false, 0, time.Time{}, ErrInvalidChallengeToken
	}

	expectedSig := e.signPayload(payloadBytes, normIP)
	if !hmac.Equal(expectedSig, sigBytes) {
		return false, 0, time.Time{}, ErrInvalidChallengeToken
	}

	nonce, issuedAt, expiresAt, difficulty, tokDomain, tokUA, err := decodeChallengePayload(payloadBytes)
	if err != nil {
		return false, 0, time.Time{}, ErrInvalidChallengeToken
	}

	if tokDomain != normDomain || tokUA != normUA {
		return false, 0, time.Time{}, ErrChallengeMismatch
	}

	now := e.now().Unix()
	if now > expiresAt {
		return false, 0, time.Time{}, ErrChallengeExpired
	}
	skewSec := int64(e.maxClockSkew.Seconds())
	if issuedAt > now+skewSec {
		return false, 0, time.Time{}, ErrInvalidChallengeToken
	}

	// Fast replay check before hashing.
	if e.isReplayed(nonce, now) {
		return false, 0, time.Time{}, ErrChallengeReplayed
	}

	// Decode hex solution bytes.
	solHex := strings.TrimSpace(token)
	if len(solHex) == 0 || len(solHex)%2 != 0 || len(solHex) > powMaxSolutionBytes*2 {
		return false, 0, time.Time{}, ErrInvalidSolution
	}
	solBytes, err := hex.DecodeString(solHex)
	if err != nil {
		return false, 0, time.Time{}, ErrInvalidSolution
	}
	if len(solBytes) < powMinSolutionBytes || len(solBytes) < powNonceBytes+powMinSolutionBytes {
		return false, 0, time.Time{}, ErrInvalidSolution
	}
	if !bytes.HasPrefix(solBytes, nonce[:]) {
		return false, 0, time.Time{}, ErrInvalidSolution
	}

	digest := sha256.Sum256(solBytes)
	if LeadingZeroBits(digest[:]) < int(difficulty) {
		return false, 0, time.Time{}, ErrInsufficientWork
	}

	// Atomically record nonce in replay-guard set so concurrent replays cannot both pass.
	if !e.markUsed(nonce, expiresAt, now) {
		return false, 0, time.Time{}, ErrChallengeReplayed
	}

	return true, difficulty, time.Unix(issuedAt, 0), nil
}

// AdaptiveDifficulty returns an effective PoW difficulty between base and max
// based on recent challenge issuance rate for domain relative to highLoadPerMin.
func (e *PoWEngine) AdaptiveDifficulty(domain string, base, max uint8, highLoadPerMin int) uint8 {
	if base == 0 {
		base = e.defaultDifficulty
	}
	if max == 0 {
		max = e.maxDifficulty
	}
	if max <= base || highLoadPerMin <= 0 {
		return base
	}
	rate := e.currentChallengeRate(normalizeDomain(domain), e.now().Unix())
	loadRatio := rate / float64(highLoadPerMin)
	return ComputeAdaptiveDifficulty(base, max, loadRatio)
}

// ComputeAdaptiveDifficulty scales difficulty smoothly from base to max as loadRatio rises
// from 0.5 (50% of high-load threshold) to 1.0+ (at or above threshold).
func ComputeAdaptiveDifficulty(base, max uint8, loadRatio float64) uint8 {
	if max <= base || loadRatio <= 0.5 || math.IsNaN(loadRatio) {
		return base
	}
	if loadRatio >= 1.0 {
		return max
	}
	// Linear interpolation over (0.5, 1.0]
	frac := (loadRatio - 0.5) / 0.5
	delta := int(math.Round(frac * float64(max-base)))
	eff := int(base) + delta
	if eff > int(max) {
		eff = int(max)
	}
	if eff < int(base) {
		eff = int(base)
	}
	return uint8(eff)
}

// LeadingZeroBits counts the number of consecutive leading 0 bits in b.
func LeadingZeroBits(b []byte) int {
	total := 0
	for _, v := range b {
		if v == 0 {
			total += 8
			continue
		}
		total += bits.LeadingZeros8(v)
		break
	}
	return total
}

// DifficultyTargetHex returns the 32-byte big-endian target in lowercase hex such that
// digest < target is equivalent to LeadingZeroBits(digest) >= difficulty.
func DifficultyTargetHex(difficulty uint8) string {
	var target [32]byte
	if difficulty == 0 {
		for i := range target {
			target[i] = 0xff
		}
		return hex.EncodeToString(target[:])
	}
	byteIdx := int(difficulty-1) / 8
	bitIdx := int(difficulty-1) % 8
	if byteIdx < len(target) {
		target[byteIdx] = byte(1 << (7 - bitIdx))
	}
	return hex.EncodeToString(target[:])
}

// ReplayCacheLen returns the current number of entries in the replay-guard set (useful for metrics/tests).
func (e *PoWEngine) ReplayCacheLen() int {
	e.replayMu.Lock()
	defer e.replayMu.Unlock()
	return len(e.used)
}

func (e *PoWEngine) signPayload(payload []byte, clientIP string) []byte {
	mac := hmac.New(sha256.New, e.key)
	mac.Write([]byte("flaron-shield-pow-v1:"))
	mac.Write(payload)
	mac.Write([]byte{0})
	mac.Write([]byte(clientIP))
	return mac.Sum(nil)
}

func (e *PoWEngine) isReplayed(nonce [powNonceBytes]byte, now int64) bool {
	e.replayMu.Lock()
	defer e.replayMu.Unlock()
	exp, ok := e.used[nonce]
	if !ok {
		return false
	}
	if exp < now {
		delete(e.used, nonce)
		return false
	}
	return true
}

func (e *PoWEngine) markUsed(nonce [powNonceBytes]byte, expiresAt, now int64) bool {
	e.replayMu.Lock()
	defer e.replayMu.Unlock()

	if exp, ok := e.used[nonce]; ok && exp >= now {
		return false
	}

	if now-e.lastSweep >= 30 || len(e.used) >= e.maxReplayEntries {
		e.sweepReplayLocked(now)
	}

	// Enforce hard memory cap by evicting oldest-expiry nonces first so freshly
	// issued unexpired solutions cannot be randomly evicted under solve floods.
	if len(e.used) >= e.maxReplayEntries {
		evictTarget := e.maxReplayEntries / 10
		if evictTarget < 1 {
			evictTarget = 1
		}
		type nonceExp struct {
			k   [powNonceBytes]byte
			exp int64
		}
		all := make([]nonceExp, 0, len(e.used))
		for k, exp := range e.used {
			all = append(all, nonceExp{k: k, exp: exp})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].exp < all[j].exp })
		if evictTarget > len(all) {
			evictTarget = len(all)
		}
		for i := 0; i < evictTarget; i++ {
			delete(e.used, all[i].k)
		}
	}

	e.used[nonce] = expiresAt
	return true
}

func (e *PoWEngine) sweepReplayLocked(now int64) {
	for k, exp := range e.used {
		if exp < now {
			delete(e.used, k)
		}
	}
	e.lastSweep = now
}

func (e *PoWEngine) recordChallengeLoad(domain, clientKey string, now int64) {
	if domain == "" {
		return
	}
	winSec := int64(powLoadWindowDuration.Seconds())
	bucket := (now / winSec) * winSec

	e.loadMu.Lock()
	defer e.loadMu.Unlock()

	w, ok := e.domainLoad[domain]
	if !ok {
		if len(e.domainLoad) >= powDefaultMaxDomains {
			for k, v := range e.domainLoad {
				if bucket-v.windowStart >= winSec*2 {
					delete(e.domainLoad, k)
				}
			}
		}
		if len(e.domainLoad) >= powDefaultMaxDomains {
			return
		}
		w = &domainLoadWindow{windowStart: bucket}
		e.domainLoad[domain] = w
	}

	switch {
	case bucket == w.windowStart:
		// Same window.
	case bucket == w.windowStart+winSec:
		w.prevCount = w.currCount
		w.currCount = 0
		w.currClients = nil
		w.windowStart = bucket
	default:
		w.prevCount = 0
		w.currCount = 0
		w.currClients = nil
		w.windowStart = bucket
	}

	// Deduplicate adaptive load per unique client key (IP/subnet) within the window
	// so a single attacker cannot spam make-challenge to force MaxDifficulty globally.
	if clientKey != "" {
		if w.currClients == nil {
			w.currClients = make(map[string]struct{})
		}
		if _, seen := w.currClients[clientKey]; seen {
			return
		}
		if len(w.currClients) < maxTrackedLoadClientsPerWindow {
			w.currClients[clientKey] = struct{}{}
		}
	}
	w.currCount++
}

func (e *PoWEngine) currentChallengeRate(domain string, now int64) float64 {
	if domain == "" {
		return 0
	}
	winSec := int64(powLoadWindowDuration.Seconds())
	bucket := (now / winSec) * winSec
	elapsedInBucket := float64(now - bucket)
	prevWeight := float64(winSec-int64(elapsedInBucket)) / float64(winSec)

	e.loadMu.Lock()
	defer e.loadMu.Unlock()

	w, ok := e.domainLoad[domain]
	if !ok {
		return 0
	}
	switch {
	case bucket == w.windowStart:
		return float64(w.currCount) + float64(w.prevCount)*prevWeight
	case bucket == w.windowStart+winSec:
		return float64(w.currCount) * prevWeight
	default:
		return 0
	}
}

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	return d
}

// Binary payload format:
//
//	[0..32)   nonce (32 bytes)
//	[32..40)  issuedAt (int64 big-endian)
//	[40..48)  expiresAt (int64 big-endian)
//	[48]      difficulty (uint8)
//	[49..51)  domainLen (uint16 big-endian)
//	[...]     domain bytes
//	[..+2)    uaLen (uint16 big-endian)
//	[...]     uaFamily bytes
func encodeChallengePayload(nonce [powNonceBytes]byte, issuedAt, expiresAt int64, difficulty uint8, domain, uaFamily string) ([]byte, error) {
	if len(domain) > 65535 || len(uaFamily) > 65535 {
		return nil, ErrInvalidChallengeToken
	}
	buf := make([]byte, 0, powNonceBytes+8+8+1+2+len(domain)+2+len(uaFamily))
	buf = append(buf, nonce[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(issuedAt))
	buf = binary.BigEndian.AppendUint64(buf, uint64(expiresAt))
	buf = append(buf, difficulty)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(domain)))
	buf = append(buf, domain...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(uaFamily)))
	buf = append(buf, uaFamily...)
	return buf, nil
}

func decodeChallengePayload(b []byte) (nonce [powNonceBytes]byte, issuedAt, expiresAt int64, difficulty uint8, domain, uaFamily string, err error) {
	const headerSize = powNonceBytes + 8 + 8 + 1 + 2
	if len(b) < headerSize+2 {
		return nonce, 0, 0, 0, "", "", ErrInvalidChallengeToken
	}
	copy(nonce[:], b[0:powNonceBytes])
	issuedAt = int64(binary.BigEndian.Uint64(b[32:40]))
	expiresAt = int64(binary.BigEndian.Uint64(b[40:48]))
	difficulty = b[48]

	domLen := int(binary.BigEndian.Uint16(b[49:51]))
	offset := 51
	if offset+domLen+2 > len(b) {
		return nonce, 0, 0, 0, "", "", ErrInvalidChallengeToken
	}
	domain = string(b[offset : offset+domLen])
	offset += domLen

	uaLen := int(binary.BigEndian.Uint16(b[offset : offset+2]))
	offset += 2
	if offset+uaLen != len(b) {
		return nonce, 0, 0, 0, "", "", ErrInvalidChallengeToken
	}
	uaFamily = string(b[offset : offset+uaLen])
	return nonce, issuedAt, expiresAt, difficulty, domain, uaFamily, nil
}
