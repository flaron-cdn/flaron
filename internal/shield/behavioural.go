package shield

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Behavioural risk assessment recommended actions.
const (
	BehaviouralActionPass        = "pass"
	BehaviouralActionBumpPoW     = "bump_pow"
	BehaviouralActionInteractive = "interactive"
	BehaviouralActionBlock       = "block"

	defaultMinFormDwellMs      = int64(1200)
	defaultBehaviouralBump     = 45
	defaultBehaviouralInteract = 65
	defaultBehaviouralBlock    = 85
	defaultHoneypotTTL         = 15 * time.Minute
	honeypotTokenVersion       = "hp1"
	maxDwellLieSkewMs          = 5000
)

var honeypotFieldPrefixes = []string{
	"contact_url_",
	"company_ext_",
	"alt_handle_",
	"ref_code_",
	"website_ref_",
	"secondary_id_",
}

// BehaviouralSummary is an ephemeral, privacy-preserving interaction summary
// collected in-memory by the client widget or challenge script. It NEVER carries
// raw keystrokes, cursor coordinates, DOM contents, or PII.
type BehaviouralSummary struct {
	PointerEvents         int    `json:"pointerEvents,omitempty"`
	PointerVarianceBucket uint8  `json:"pointerVarianceBucket,omitempty"` // 0=none/uniform, 1=low, 2=medium, 3=high
	TouchEvents           int    `json:"touchEvents,omitempty"`
	ScrollEvents          int    `json:"scrollEvents,omitempty"`
	FocusEvents           int    `json:"focusEvents,omitempty"`
	KeyCadenceBucket      uint8  `json:"keyCadenceBucket,omitempty"` // 0=none/uniform, 1=low, 2=normal, 3=varied
	KeyboardOnly          bool   `json:"keyboardOnly,omitempty"`
	AutofillDetected      bool   `json:"autofillDetected,omitempty"`
	DwellMs               int64  `json:"dwellMs,omitempty"`
	HoneypotField         string `json:"honeypotField,omitempty"`
	HoneypotValue         string `json:"honeypotValue,omitempty"`
	HoneypotToken         string `json:"honeypotToken,omitempty"`
}

// BehaviouralAssessment is the deterministic server-side evaluation of a BehaviouralSummary.
type BehaviouralAssessment struct {
	Score             int      `json:"score"`
	Reasons           []string `json:"reasons,omitempty"`
	RecommendedAction string   `json:"recommended_action"`
}

// HoneypotSpec describes a rotated hidden decoy field and its HMAC-signed server token.
type HoneypotSpec struct {
	FieldName string `json:"honeypot_field"`
	Token     string `json:"honeypot_token"`
	ExpiresAt int64  `json:"expires_at"`
}

// HoneypotSigner issues and verifies stateless HMAC-SHA256 honeypot tokens bound to a domain
// and a dynamically rotated hidden decoy field name.
type HoneypotSigner struct {
	key []byte
}

// NewHoneypotSigner derives a domain-separated HMAC key from clusterSecret.
// If clusterSecret is shorter than 16 bytes, an ephemeral random key is generated.
func NewHoneypotSigner(clusterSecret []byte) *HoneypotSigner {
	secret := clusterSecret
	if len(secret) < 16 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	return &HoneypotSigner{
		key: deriveSubkey(secret, "flaron-shield-honeypot-v1"),
	}
}

// IssueHoneypotSpec generates a fresh rotated decoy field name and signed token for domain.
func (h *HoneypotSigner) IssueHoneypotSpec(domain string, now time.Time, ttl time.Duration) (HoneypotSpec, error) {
	if ttl <= 0 {
		ttl = defaultHoneypotTTL
	}
	var rnd [5]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return HoneypotSpec{}, err
	}
	prefix := honeypotFieldPrefixes[int(rnd[0])%len(honeypotFieldPrefixes)]
	fieldName := prefix + hex.EncodeToString(rnd[1:])

	normDomain := normalizeDomain(domain)
	iatMs := now.UnixMilli()
	expMs := now.Add(ttl).UnixMilli()
	payload := fmt.Sprintf("%s|%s|%s|%d|%d", honeypotTokenVersion, normDomain, fieldName, iatMs, expMs)
	token := h.sign(payload)

	return HoneypotSpec{
		FieldName: fieldName,
		Token:     token,
		ExpiresAt: now.Add(ttl).Unix(),
	}, nil
}

// VerifyHoneypotToken validates signature, domain binding, expected field name, and expiry,
// returning the authoritative server-side issuance timestamp on success.
func (h *HoneypotSigner) VerifyHoneypotToken(domain, fieldName, token string, now time.Time) (time.Time, bool) {
	if h == nil || token == "" || fieldName == "" {
		return time.Time{}, false
	}
	payload, ok := h.verify(token)
	if !ok {
		return time.Time{}, false
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 5 || parts[0] != honeypotTokenVersion {
		return time.Time{}, false
	}
	if parts[1] != normalizeDomain(domain) || parts[2] != fieldName {
		return time.Time{}, false
	}
	iatMs, err1 := strconv.ParseInt(parts[3], 10, 64)
	expMs, err2 := strconv.ParseInt(parts[4], 10, 64)
	if err1 != nil || err2 != nil {
		return time.Time{}, false
	}
	nowMs := now.UnixMilli()
	if nowMs > expMs || iatMs > nowMs+30_000 {
		return time.Time{}, false
	}
	return time.UnixMilli(iatMs), true
}

func (h *HoneypotSigner) sign(payload string) string {
	encPayload := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, h.key)
	mac.Write([]byte(encPayload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encPayload + "." + sig
}

func (h *HoneypotSigner) verify(token string) (string, bool) {
	dot := strings.IndexByte(token, '.')
	if dot <= 0 || dot >= len(token)-1 {
		return "", false
	}
	encPayload := token[:dot]
	sigBytes, err := base64.RawURLEncoding.DecodeString(token[dot+1:])
	if err != nil || len(sigBytes) != sha256.Size {
		return "", false
	}
	mac := hmac.New(sha256.New, h.key)
	mac.Write([]byte(encPayload))
	if !hmac.Equal(mac.Sum(nil), sigBytes) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encPayload)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// EvaluateBehavioural computes a deterministic 0..100 risk score and recommended action
// from an ephemeral BehaviouralSummary.
//
// Accessibility, password-manager autofill, and Tor Browser ResistFingerprinting (RFP)
// safety are strictly preserved: when KeyboardOnly, AutofillDetected, or torRFPTolerance
// is active, absent pointer/touch/scroll entropy is NEVER penalized.
func EvaluateBehavioural(
	summary *BehaviouralSummary,
	cfg BehaviouralConfig,
	torRFPTolerance bool,
	serverElapsedMs int64,
	honeypotValid bool,
) BehaviouralAssessment {
	if !cfg.Enabled {
		return BehaviouralAssessment{
			Score:             0,
			RecommendedAction: BehaviouralActionPass,
		}
	}

	bumpThresh := cfg.BumpThreshold
	if bumpThresh <= 0 {
		bumpThresh = defaultBehaviouralBump
	}
	interactiveThresh := cfg.InteractiveThreshold
	if interactiveThresh <= 0 {
		interactiveThresh = defaultBehaviouralInteract
	}
	blockThresh := cfg.BlockThreshold
	if blockThresh <= 0 {
		blockThresh = defaultBehaviouralBlock
	}
	minDwell := cfg.MinFormDwellMs
	if minDwell <= 0 {
		minDwell = defaultMinFormDwellMs
	}

	if summary == nil {
		return BehaviouralAssessment{
			Score:             interactiveThresh,
			Reasons:           []string{"missing_behavioural_summary"},
			RecommendedAction: recommendBehaviouralAction(interactiveThresh, bumpThresh, interactiveThresh, blockThresh),
		}
	}

	var score int
	var reasons []string
	add := func(pts int, reason string) {
		score += pts
		reasons = append(reasons, reason)
	}

	// 1. Dynamic honeypot enforcement (always active when configured — even for autofill/a11y).
	if cfg.HoneypotEnabled {
		if strings.TrimSpace(summary.HoneypotValue) != "" {
			add(90, "honeypot_filled")
		}
		if !honeypotValid {
			add(85, "honeypot_invalid")
		}
	}

	// 2. Dwell timing enforcement (autofill-exempt to avoid breaking password managers).
	timingActive := cfg.TimingEnabled || cfg.MinFormDwellMs > 0
	if timingActive && !summary.AutofillDetected {
		effectiveDwell := summary.DwellMs
		if serverElapsedMs >= 0 {
			if summary.DwellMs > serverElapsedMs+maxDwellLieSkewMs {
				add(35, "dwell_mismatch")
			}
			if effectiveDwell <= 0 || serverElapsedMs < effectiveDwell {
				effectiveDwell = serverElapsedMs
			}
		}
		if effectiveDwell >= 0 && effectiveDwell < minDwell {
			if effectiveDwell < minDwell/3 {
				add(55, "impossible_fast_submit")
			} else {
				add(30, "fast_submit")
			}
		}
	}

	// 3. Interaction entropy checks — strictly skipped for keyboard-only a11y, autofill, and Tor RFP.
	exemptPointerEntropy := summary.KeyboardOnly || summary.AutofillDetected || torRFPTolerance || cfg.TorSafeMode
	if !exemptPointerEntropy {
		totalEvents := summary.PointerEvents + summary.TouchEvents + summary.ScrollEvents + summary.FocusEvents
		if totalEvents == 0 {
			if cfg.RequireInteraction {
				add(50, "zero_interaction")
			} else {
				add(25, "no_interaction_signals")
			}
		} else if summary.PointerEvents >= 5 && summary.PointerVarianceBucket == 0 {
			add(35, "synthetic_linear_pointer")
		}
		if summary.KeyCadenceBucket == 0 && summary.PointerEvents == 0 && summary.TouchEvents == 0 && summary.FocusEvents > 0 {
			add(15, "uniform_cadence")
		}
	}

	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}

	return BehaviouralAssessment{
		Score:             score,
		Reasons:           reasons,
		RecommendedAction: recommendBehaviouralAction(score, bumpThresh, interactiveThresh, blockThresh),
	}
}

func recommendBehaviouralAction(score, bump, interactive, block int) string {
	switch {
	case score >= block:
		return BehaviouralActionBlock
	case score >= interactive:
		return BehaviouralActionInteractive
	case score >= bump:
		return BehaviouralActionBumpPoW
	default:
		return BehaviouralActionPass
	}
}
