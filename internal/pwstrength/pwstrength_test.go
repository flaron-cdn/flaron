package pwstrength

import (
	"context"
	"strings"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestEvaluate_MatchersAndScores(t *testing.T) {
	// Common breached passwords score low.
	for _, weak := range []string{"password", "12345678", "qwertyuiop", "P@ssw0rd", "abcabcabc", "123456789", "987654321", "1990-01-15"} {
		res := Evaluate(weak, nil)
		if res.Score > 2 {
			t.Errorf("Evaluate(%q) score = %d (log10=%.2f), expected <= 2", weak, res.Score, res.Log10Guesses)
		}
	}

	// User-context match drops score sharply and sets warning.
	ctxRes := Evaluate("Alice2026!", []string{"alice@example.com", "Example Hub"})
	if ctxRes.Score > 1 || !strings.Contains(strings.ToLower(ctxRes.Warning), "username") {
		t.Fatalf("user-context Evaluate unexpected: score=%d warning=%q", ctxRes.Score, ctxRes.Warning)
	}

	// Repeat & sequence patterns detected.
	repRes := Evaluate("aaaaaa", nil)
	if repRes.Score != 0 {
		t.Fatalf("repeat score = %d, want 0", repRes.Score)
	}
	seqRes := Evaluate("abcdefghij", nil)
	if seqRes.Score > 1 {
		t.Fatalf("sequence score = %d, want <= 1", seqRes.Score)
	}
	walkRes := Evaluate("qazwsxedc", nil)
	if walkRes.Score > 2 {
		t.Fatalf("spatial walk score = %d, want <= 2", walkRes.Score)
	}

	// Strong random passphrase scores 4.
	strongRes := Evaluate("cobalt-timber-quartz-lantern-74", nil)
	if strongRes.Score < 3 {
		t.Fatalf("strong passphrase score = %d (log10=%.2f), want >= 3", strongRes.Score, strongRes.Log10Guesses)
	}

	// Unicode character counting works cleanly.
	cc := CountCharClasses("Éclair9!")
	if cc.Length != 8 || cc.Upper != 1 || cc.Lower != 5 || cc.Digit != 1 || cc.Special != 1 {
		t.Fatalf("CountCharClasses unicode mismatch: %+v", cc)
	}
}

func TestEvaluate_LongInputBounded(t *testing.T) {
	// Warm up one-time breachedpw dictionary load before timing.
	_ = Evaluate("warmup-password", nil)

	longPW := strings.Repeat("aB3!xY9@", 250) // 2000 chars
	start := time.Now()
	res := Evaluate(longPW, []string{"alice", "alice@example.com"})
	elapsed := time.Since(start)
	if res.Score != 4 {
		t.Fatalf("long random-like password score = %d, want 4", res.Score)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("long input Evaluate took %v, expected bounded O(1) fast execution", elapsed)
	}
}

func TestPolicy_ValidationANDOR_And_AlwaysEnforcedChecks(t *testing.T) {
	// ValidatePolicyConfig bounds.
	for _, bad := range []Policy{
		{MinLength: 5},
		{MinLength: 65},
		{MinStrength: 5},
		{MinCharClasses: 5},
		{MinCharsPerClass: 9},
		{RequiredClasses: []string{"emoji"}},
		{CombinationMode: "xor"},
		{HIBPMinCount: -1},
		{MinCharClasses: 4, MinCharsPerClass: 20}, // 80 > 72 bcrypt limit
	} {
		if err := ValidatePolicyConfig(bad); err == nil {
			t.Errorf("ValidatePolicyConfig(%+v) should fail", bad)
		}
	}

	// Min length 6 works when configured explicitly.
	p6 := Policy{MinLength: 6, CombinationMode: "and"}
	if _, err := CheckPassword(context.Background(), "abcdef", p6, nil, nil); err != nil {
		t.Fatalf("expected 6-char password allowed with MinLength=6, got %v", err)
	}
	if _, err := CheckPassword(context.Background(), "abcde", p6, nil, nil); err == nil {
		t.Fatal("expected 5-char password rejected with MinLength=6")
	}

	// OR mode: Mix (3 classes x 2 chars) OR Strong (3/4).
	pOr := Policy{
		MinLength:            12,
		MinStrength:          3,
		MinCharClasses:       3,
		MinCharsPerClass:     2,
		CombinationMode:      "or",
		CheckBreachedOffline: true,
		RejectUserContext:    true,
	}
	// Passes via Strong passphrase even though only 1 char class (lower + special).
	if _, err := CheckPassword(context.Background(), "cobalt-timber-quartz-lantern", pOr, []string{"alice"}, nil); err != nil {
		t.Fatalf("OR mode should accept strong passphrase: %v", err)
	}
	// Passes via class mix even if pattern-y (not in top100k).
	if _, err := CheckPassword(context.Background(), "AAbb11223344", pOr, []string{"alice"}, nil); err != nil {
		t.Fatalf("OR mode should accept 3x2 char class mix: %v", err)
	}
	// Breached password blocked EVEN when class mix satisfied outside OR!
	if _, err := CheckPassword(context.Background(), "P@ssW0rd1234", pOr, []string{"alice"}, nil); err == nil {
		t.Fatal("offline breached check must always run outside OR")
	}
	// User-context hard check blocks even when class mix satisfied outside OR!
	if _, err := CheckPassword(context.Background(), "Alice99!!XXyy", pOr, []string{"alice@example.com"}, nil); err == nil {
		t.Fatal("RejectUserContext must always run outside OR")
	}

	// AND mode requires BOTH class mix AND strength.
	pAnd := pOr
	pAnd.CombinationMode = "and"
	if _, err := CheckPassword(context.Background(), "cobalt-timber-quartz-lantern", pAnd, []string{"alice"}, nil); err == nil {
		t.Fatal("AND mode should reject passphrase missing 3x2 char classes")
	}
	if _, err := CheckPassword(context.Background(), "CoBaLt-91#TiMbEr-47!", pAnd, []string{"alice"}, nil); err != nil {
		t.Fatalf("AND mode should accept strong mixed password: %v", err)
	}

	// RequiredClasses enforced strictly.
	pReq := Policy{MinLength: 8, RequiredClasses: []string{"upper", "special"}, MinCharsPerClass: 1}
	if _, err := CheckPassword(context.Background(), "alllowercase123", pReq, nil, nil); err == nil {
		t.Fatal("expected RequiredClasses rejection")
	}
	if _, err := CheckPassword(context.Background(), "HasUpper!123", pReq, nil, nil); err != nil {
		t.Fatalf("expected RequiredClasses pass, got %v", err)
	}

	// Summary mentions OR and keeps length/breach outside.
	summary := PolicySummary(pOr)
	if !strings.Contains(summary, "At least 12 characters") || !strings.Contains(summary, "OR") || !strings.Contains(summary, "known breaches") {
		t.Fatalf("unexpected PolicySummary: %q", summary)
	}
}

func TestSecurityRegressions_ClampStrengthOversizedAndL33tUserContext(t *testing.T) {
	// 1. Out-of-range MinStrength must be clamped cleanly in PolicyFromProto and CheckPassword (zero panic).
	pHigh := PolicyFromProto(&pb.HaloAuthPolicy{
		PasswordPolicy: &pb.HaloPasswordPolicy{MinLength: 8, MinStrength: 99},
	})
	if pHigh.MinStrength != 4 {
		t.Fatalf("PolicyFromProto MinStrength(99) = %d, want 4", pHigh.MinStrength)
	}
	pLow := PolicyFromProto(&pb.HaloAuthPolicy{
		PasswordPolicy: &pb.HaloPasswordPolicy{MinLength: 8, MinStrength: -5},
	})
	if pLow.MinStrength != 0 {
		t.Fatalf("PolicyFromProto MinStrength(-5) = %d, want 0", pLow.MinStrength)
	}
	for _, s := range []int{-1, 99} {
		p := Policy{MinLength: 12, MinStrength: s, CombinationMode: "and"}
		_, _ = CheckPassword(context.Background(), "weakweakweak", p, nil, nil)
		p.MinCharClasses = 2
		p.CombinationMode = "or"
		_, _ = CheckPassword(context.Background(), "weakweakweak", p, nil, nil)
	}

	// Oversized input (>72 bytes) rejected cleanly before DP evaluation.
	if _, err := CheckPassword(context.Background(), strings.Repeat("aB3!", 30), Policy{MinLength: 12, MinStrength: 3}, nil, nil); err == nil {
		t.Fatal("expected oversized password (>72 bytes) rejected")
	}

	// 2. L33t-substituted user-context token not in top-100K must trigger user_context penalty & warning.
	res := Evaluate("z3phyr1x", []string{"zephyrix"})
	foundUserCtx := false
	for _, m := range res.Matches {
		if m.Pattern == "user_context" {
			foundUserCtx = true
			break
		}
	}
	if !foundUserCtx {
		t.Fatalf("expected user_context match for l33t token z3phyr1x, matches=%+v", res.Matches)
	}
	if res.Score > 1 || !strings.Contains(strings.ToLower(res.Warning), "username") {
		t.Fatalf("expected low score & user-context warning for z3phyr1x, got score=%d warning=%q", res.Score, res.Warning)
	}
}
