package pwstrength

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/flaron-cdn/flaron/internal/breachedpw"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	DefaultMinLength = 12
	MinAllowedLength = 6
	WarnBelowLength  = 8
	MaxAllowedLength = 64
	MaxBcryptBytes   = 72
)

var validCharClasses = map[string]string{
	"upper":   "uppercase",
	"lower":   "lowercase",
	"digit":   "digits",
	"special": "special symbols",
}

var scoreLabels = [5]string{"Very Weak", "Weak", "Fair", "Strong", "Very Strong"}

// Policy defines the normalized password requirements for a Halo realm.
type Policy struct {
	MinLength            int      `json:"min_length"`
	MinStrength          int      `json:"min_strength"`
	MinCharClasses       int      `json:"min_char_classes"`
	MinCharsPerClass     int      `json:"min_chars_per_class"`
	RequiredClasses      []string `json:"required_classes,omitempty"`
	CombinationMode      string   `json:"combination_mode"`
	CheckBreachedOffline bool     `json:"check_breached_offline"`
	CheckHIBP            bool     `json:"check_hibp"`
	HIBPMinCount         int      `json:"hibp_min_count"`
	RejectUserContext    bool     `json:"reject_user_context"`
}

func clampStrength(v int) int {
	if v < 0 {
		return 0
	}
	if v > 4 {
		return 4
	}
	return v
}

// EffectiveMinLength resolves 0 (unset) to DefaultMinLength (12).
func EffectiveMinLength(minLen int) int {
	if minLen <= 0 {
		return DefaultMinLength
	}
	return minLen
}

// PolicyFromProto builds a normalized Policy from pb.HaloAuthPolicy, safely
// handling nil auth or password policy messages.
func PolicyFromProto(ap *pb.HaloAuthPolicy) Policy {
	p := Policy{
		MinLength:       DefaultMinLength,
		CombinationMode: "and",
		HIBPMinCount:    1,
	}
	if ap == nil {
		return p
	}
	p.CheckBreachedOffline = ap.CheckBreachedPasswords
	pp := ap.PasswordPolicy
	if pp == nil {
		return p
	}
	p.MinLength = EffectiveMinLength(int(pp.MinLength))
	p.MinStrength = clampStrength(int(pp.MinStrength))
	p.MinCharClasses = int(pp.MinCharClasses)
	p.MinCharsPerClass = int(pp.MinCharsPerClass)
	for _, c := range pp.RequiredClasses {
		norm := strings.ToLower(strings.TrimSpace(c))
		if _, ok := validCharClasses[norm]; ok && !slices.Contains(p.RequiredClasses, norm) {
			p.RequiredClasses = append(p.RequiredClasses, norm)
		}
	}
	if (p.MinCharClasses > 0 || len(p.RequiredClasses) > 0) && p.MinCharsPerClass <= 0 {
		p.MinCharsPerClass = 1
	}
	mode := strings.ToLower(strings.TrimSpace(pp.CombinationMode))
	if mode == "or" {
		p.CombinationMode = "or"
	} else {
		p.CombinationMode = "and"
	}
	p.CheckHIBP = pp.CheckHibp
	if pp.HibpMinCount > 0 {
		p.HIBPMinCount = int(pp.HibpMinCount)
	}
	p.RejectUserContext = pp.RejectUserContext
	return p
}

// ValidatePolicyConfig validates password policy bounds and rejects impossible
// character-class combinations exceeding bcrypt's 72-byte limit.
func ValidatePolicyConfig(p Policy) error {
	if p.MinLength != 0 && (p.MinLength < MinAllowedLength || p.MinLength > MaxAllowedLength) {
		return fmt.Errorf("min_length must be 0 (default %d) or between %d and %d", DefaultMinLength, MinAllowedLength, MaxAllowedLength)
	}
	if p.MinStrength < 0 || p.MinStrength > 4 {
		return errors.New("min_strength must be between 0 and 4")
	}
	if p.MinCharClasses < 0 || p.MinCharClasses > 4 {
		return errors.New("min_char_classes must be between 0 and 4")
	}
	if p.MinCharsPerClass < 0 || p.MinCharsPerClass > 8 {
		return errors.New("min_chars_per_class must be between 0 and 8")
	}
	seen := make(map[string]struct{}, len(p.RequiredClasses))
	for _, c := range p.RequiredClasses {
		norm := strings.ToLower(strings.TrimSpace(c))
		if _, ok := validCharClasses[norm]; !ok {
			return fmt.Errorf("unknown required character class %q", c)
		}
		seen[norm] = struct{}{}
	}
	switch strings.ToLower(strings.TrimSpace(p.CombinationMode)) {
	case "", "and", "or":
	default:
		return fmt.Errorf("invalid combination_mode %q (must be and or or)", p.CombinationMode)
	}
	if p.HIBPMinCount < 0 {
		return errors.New("hibp_min_count must be >= 0")
	}

	effectiveClasses := p.MinCharClasses
	if len(seen) > effectiveClasses {
		effectiveClasses = len(seen)
	}
	if effectiveClasses > 0 {
		perClass := p.MinCharsPerClass
		if perClass <= 0 {
			perClass = 1
		}
		if effectiveClasses*perClass > MaxBcryptBytes {
			return fmt.Errorf("character class rules require at least %d characters, exceeding %d-byte limit", effectiveClasses*perClass, MaxBcryptBytes)
		}
	}
	return nil
}

// PolicySummary returns a plain-English description of p, keeping length and
// breach checks clearly outside the AND/OR strength/class combinator.
func PolicySummary(p Policy) string {
	minLen := EffectiveMinLength(p.MinLength)
	base := fmt.Sprintf("At least %d characters", minLen)
	switch {
	case p.CheckBreachedOffline && p.CheckHIBP:
		base += " and not found in known breaches (offline list + HIBP)"
	case p.CheckBreachedOffline:
		base += " and not found in known breaches"
	case p.CheckHIBP:
		base += " and not found in HIBP breaches"
	}
	if p.RejectUserContext {
		base += ", without your username or email"
	}
	base += "."

	classesActive := p.MinCharClasses > 0 || len(p.RequiredClasses) > 0
	strengthActive := p.MinStrength > 0
	if !classesActive && !strengthActive {
		return base
	}

	classDesc := describeClassRule(p)
	strengthDesc := ""
	if strengthActive {
		s := p.MinStrength
		if s > 4 {
			s = 4
		}
		strengthDesc = fmt.Sprintf("reach %s (%d/4) quality", scoreLabels[s], s)
	}

	switch {
	case classesActive && strengthActive && strings.EqualFold(p.CombinationMode, "or"):
		return fmt.Sprintf("%s Must %s OR %s.", base, classDesc, strengthDesc)
	case classesActive && strengthActive:
		return fmt.Sprintf("%s Must %s AND %s.", base, classDesc, strengthDesc)
	case classesActive:
		return fmt.Sprintf("%s Must %s.", base, classDesc)
	default:
		return fmt.Sprintf("%s Must %s.", base, strengthDesc)
	}
}

func describeClassRule(p Policy) string {
	per := p.MinCharsPerClass
	if per <= 0 {
		per = 1
	}
	charWord := "character"
	if per > 1 {
		charWord = "characters"
	}
	var parts []string
	if p.MinCharClasses > 0 {
		parts = append(parts, fmt.Sprintf("include at least %d %s from %d of 4 classes", per, charWord, p.MinCharClasses))
	}
	if len(p.RequiredClasses) > 0 {
		var names []string
		for _, c := range p.RequiredClasses {
			if label, ok := validCharClasses[c]; ok {
				names = append(names, label)
			}
		}
		if len(names) > 0 {
			parts = append(parts, fmt.Sprintf("include at least %d %s from %s", per, charWord, strings.Join(names, ", ")))
		}
	}
	return strings.Join(parts, " and ")
}

// PolicyJSON returns compact JSON suitable for data-pw-policy attributes on edge templates.
func PolicyJSON(p Policy) string {
	norm := p
	norm.MinLength = EffectiveMinLength(norm.MinLength)
	if (norm.MinCharClasses > 0 || len(norm.RequiredClasses) > 0) && norm.MinCharsPerClass <= 0 {
		norm.MinCharsPerClass = 1
	}
	if strings.ToLower(strings.TrimSpace(norm.CombinationMode)) == "or" {
		norm.CombinationMode = "or"
	} else {
		norm.CombinationMode = "and"
	}
	b, _ := json.Marshal(norm)
	return string(b)
}

// CheckPassword validates password against p. Length, offline breach, HIBP
// k-anonymity (fail-open), and RejectUserContext are ALWAYS enforced outside
// the AND/OR combinator governing character-class mix vs. quality score.
func CheckPassword(ctx context.Context, password string, p Policy, userInputs []string, hibp *HIBPClient) (Result, error) {
	minLen := EffectiveMinLength(p.MinLength)
	p.MinStrength = clampStrength(p.MinStrength)

	// 1. Always-enforced length bounds checked before Evaluate to avoid allocating
	// a full rune slice on oversized inputs.
	if utf8.RuneCountInString(password) < minLen {
		return Result{CharClasses: CountCharClasses(password)}, fmt.Errorf("password must be at least %d characters long", minLen)
	}
	if len(password) > MaxBcryptBytes {
		return Result{CharClasses: CountCharClasses(password)}, fmt.Errorf("password must be at most %d bytes long", MaxBcryptBytes)
	}

	res := Evaluate(password, userInputs)

	// 2. Always-enforced offline breach check.
	if p.CheckBreachedOffline && breachedpw.IsBreached(password) {
		return res, errors.New("that password appears in a known data breach; please choose a stronger password")
	}

	// 3. Always-enforced opt-in HIBP k-anonymity check (fail-open on network/timeout errors).
	if p.CheckHIBP && hibp != nil {
		threshold := p.HIBPMinCount
		if threshold <= 0 {
			threshold = 1
		}
		count, err := hibp.Check(ctx, password)
		if err != nil {
			if hibp.logger != nil {
				hibp.logger.Warn("hibp password check unavailable, failing open", "error", err)
			}
		} else if count >= threshold {
			return res, errors.New("that password appears in a known data breach; please choose a stronger password")
		}
	}

	// 4. Always-enforced user-context hard rejection when RejectUserContext is true.
	if p.RejectUserContext && containsUserContext(password, userInputs) {
		return res, errors.New("password must not contain your username, email, or site name")
	}

	// 5. Combinator for character-class mix vs. quality score.
	classesActive := p.MinCharClasses > 0 || len(p.RequiredClasses) > 0
	strengthActive := p.MinStrength > 0
	classesOK := checkCharClassRule(res.CharClasses, p)
	strengthOK := !strengthActive || res.Score >= p.MinStrength

	if classesActive && strengthActive && strings.EqualFold(p.CombinationMode, "or") {
		if classesOK || strengthOK {
			return res, nil
		}
		tip := ""
		if res.Warning != "" {
			tip = " (" + strings.ToLower(res.Warning) + ")"
		}
		return res, fmt.Errorf("password must %s or reach %s (%d/4) quality%s", describeClassRule(p), scoreLabels[p.MinStrength], p.MinStrength, tip)
	}

	if classesActive && !classesOK {
		return res, fmt.Errorf("password must %s", describeClassRule(p))
	}
	if strengthActive && !strengthOK {
		if res.Warning != "" {
			return res, fmt.Errorf("password quality is too low (need %s %d/4): %s", scoreLabels[p.MinStrength], p.MinStrength, strings.ToLower(res.Warning))
		}
		return res, fmt.Errorf("password quality is too low (need %s %d/4); try adding unrelated words or more variety", scoreLabels[p.MinStrength], p.MinStrength)
	}
	return res, nil
}

// PolicyFromDomainConfig builds a normalized Policy from a DomainPasswordConfig.
func PolicyFromDomainConfig(dpc *pb.DomainPasswordConfig) Policy {
	if dpc == nil {
		return PolicyFromProto(nil)
	}
	return PolicyFromProto(&pb.HaloAuthPolicy{
		CheckBreachedPasswords: dpc.CheckBreachedOffline,
		PasswordPolicy:         dpc.Policy,
	})
}

// VerifyResult is the structured JSON response returned by /.edge/pw-verify.
type VerifyResult struct {
	Valid           bool     `json:"valid"`
	Score           int      `json:"score"`
	ScoreLabel      string   `json:"score_label"`
	Length          int      `json:"length"`
	BreachedOffline bool     `json:"breached_offline"`
	HIBPCount       int      `json:"hibp_count"`
	HIBPBreached    bool     `json:"hibp_breached"`
	Reasons         []string `json:"reasons,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// EvaluateDetailed validates password against p and returns structured breach,
// score, and reason metadata suitable for /.edge/pw-verify. Fails open on HIBP
// errors and never logs the password.
func EvaluateDetailed(ctx context.Context, password string, p Policy, userInputs []string, hibp *HIBPClient) VerifyResult {
	minLen := EffectiveMinLength(p.MinLength)
	p.MinStrength = clampStrength(p.MinStrength)

	cc := CountCharClasses(password)
	out := VerifyResult{
		Length: cc.Length,
	}

	if cc.Length < minLen {
		out.Reasons = append(out.Reasons, fmt.Sprintf("password must be at least %d characters long", minLen))
	}
	if len(password) > MaxBcryptBytes {
		out.Reasons = append(out.Reasons, fmt.Sprintf("password must be at most %d bytes long", MaxBcryptBytes))
		out.ScoreLabel = scoreLabels[0]
		out.Error = out.Reasons[0]
		return out
	}

	res := Evaluate(password, userInputs)
	out.Score = clampStrength(res.Score)
	out.ScoreLabel = scoreLabels[out.Score]

	if p.CheckBreachedOffline && breachedpw.IsBreached(password) {
		out.BreachedOffline = true
		out.Reasons = append(out.Reasons, "that password appears in a known data breach; please choose a stronger password")
	}

	if p.CheckHIBP && hibp != nil && cc.Length >= minLen {
		threshold := p.HIBPMinCount
		if threshold <= 0 {
			threshold = 1
		}
		cnt, err := hibp.Check(ctx, password)
		if err != nil {
			if hibp.logger != nil {
				hibp.logger.Warn("hibp password check unavailable, failing open", "error", err)
			}
		} else {
			out.HIBPCount = cnt
			if cnt >= threshold {
				out.HIBPBreached = true
				out.Reasons = append(out.Reasons, "that password appears in a known data breach; please choose a stronger password")
			}
		}
	}

	if p.RejectUserContext && containsUserContext(password, userInputs) {
		out.Reasons = append(out.Reasons, "password must not contain your username, email, or site name")
	}

	classesActive := p.MinCharClasses > 0 || len(p.RequiredClasses) > 0
	strengthActive := p.MinStrength > 0
	classesOK := checkCharClassRule(res.CharClasses, p)
	strengthOK := !strengthActive || out.Score >= p.MinStrength

	if classesActive && strengthActive && strings.EqualFold(p.CombinationMode, "or") {
		if !classesOK && !strengthOK {
			tip := ""
			if res.Warning != "" {
				tip = " (" + strings.ToLower(res.Warning) + ")"
			}
			out.Reasons = append(out.Reasons, fmt.Sprintf("password must %s or reach %s (%d/4) quality%s", describeClassRule(p), scoreLabels[p.MinStrength], p.MinStrength, tip))
		}
	} else {
		if classesActive && !classesOK {
			out.Reasons = append(out.Reasons, fmt.Sprintf("password must %s", describeClassRule(p)))
		}
		if strengthActive && !strengthOK {
			if res.Warning != "" {
				out.Reasons = append(out.Reasons, fmt.Sprintf("password quality is too low (need %s %d/4): %s", scoreLabels[p.MinStrength], p.MinStrength, strings.ToLower(res.Warning)))
			} else {
				out.Reasons = append(out.Reasons, fmt.Sprintf("password quality is too low (need %s %d/4); try adding unrelated words or more variety", scoreLabels[p.MinStrength], p.MinStrength))
			}
		}
	}

	out.Valid = len(out.Reasons) == 0
	if !out.Valid {
		out.Error = out.Reasons[0]
	}
	return out
}

func checkCharClassRule(cc ClassCounts, p Policy) bool {
	per := p.MinCharsPerClass
	if per <= 0 {
		per = 1
	}
	counts := map[string]int{
		"upper":   cc.Upper,
		"lower":   cc.Lower,
		"digit":   cc.Digit,
		"special": cc.Special,
	}
	for _, req := range p.RequiredClasses {
		norm := strings.ToLower(strings.TrimSpace(req))
		if counts[norm] < per {
			return false
		}
	}
	if p.MinCharClasses > 0 {
		met := 0
		for _, c := range counts {
			if c >= per {
				met++
			}
		}
		if met < p.MinCharClasses {
			return false
		}
	}
	return true
}

func containsUserContext(password string, userInputs []string) bool {
	lowerPW := strings.ToLower(password)
	for _, raw := range userInputs {
		parts := strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		})
		for _, tok := range parts {
			n := utf8.RuneCountInString(tok)
			if n >= 4 && strings.Contains(lowerPW, tok) {
				return true
			}
			if n == 3 && lowerPW == tok {
				return true
			}
		}
	}
	return false
}
