package shield

import (
	"slices"
	"testing"
	"time"
)

func TestHoneypotSigner_IssueAndVerify(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	signer := NewHoneypotSigner([]byte("0123456789abcdef0123456789abcdef"))

	spec, err := signer.IssueHoneypotSpec("app.example.com", now, 5*time.Minute)
	if err != nil {
		t.Fatalf("IssueHoneypotSpec: %v", err)
	}
	if spec.FieldName == "" || spec.Token == "" {
		t.Fatalf("empty honeypot spec: %+v", spec)
	}

	// Valid verification returns exact server issuance time.
	iat, ok := signer.VerifyHoneypotToken("app.example.com", spec.FieldName, spec.Token, now.Add(2*time.Second))
	if !ok {
		t.Fatal("expected valid honeypot verification")
	}
	if iat.UnixMilli() != now.UnixMilli() {
		t.Fatalf("iat = %v, want %v", iat, now)
	}

	// Wrong domain fails.
	if _, ok := signer.VerifyHoneypotToken("other.example.com", spec.FieldName, spec.Token, now.Add(time.Second)); ok {
		t.Fatal("expected wrong domain to fail")
	}
	// Wrong field name fails.
	if _, ok := signer.VerifyHoneypotToken("app.example.com", "wrong_field", spec.Token, now.Add(time.Second)); ok {
		t.Fatal("expected wrong field name to fail")
	}
	// Expired token fails.
	if _, ok := signer.VerifyHoneypotToken("app.example.com", spec.FieldName, spec.Token, now.Add(6*time.Minute)); ok {
		t.Fatal("expected expired token to fail")
	}
	// Tampered token fails.
	if _, ok := signer.VerifyHoneypotToken("app.example.com", spec.FieldName, spec.Token+"x", now.Add(time.Second)); ok {
		t.Fatal("expected tampered token to fail")
	}
}

func TestEvaluateBehavioural_ScenariosAndAccessibilitySafety(t *testing.T) {
	cfg := BehaviouralConfig{
		Enabled:            true,
		MinFormDwellMs:     1200,
		HoneypotEnabled:    true,
		RequireInteraction: true,
	}

	t.Run("normal human passes", func(t *testing.T) {
		res := EvaluateBehavioural(&BehaviouralSummary{
			PointerEvents:         14,
			PointerVarianceBucket: 2,
			ScrollEvents:          3,
			FocusEvents:           2,
			KeyCadenceBucket:      2,
			DwellMs:               3400,
		}, cfg, false, 3500, true)
		if res.Score != 0 || res.RecommendedAction != BehaviouralActionPass {
			t.Fatalf("human got %+v, want score=0 pass", res)
		}
	})

	t.Run("keyboard-only accessibility user MUST pass without pointer signals", func(t *testing.T) {
		res := EvaluateBehavioural(&BehaviouralSummary{
			PointerEvents:         0,
			PointerVarianceBucket: 0,
			TouchEvents:           0,
			ScrollEvents:          0,
			FocusEvents:           3,
			KeyboardOnly:          true,
			DwellMs:               2800,
		}, cfg, false, 2900, true)
		if res.Score != 0 || res.RecommendedAction != BehaviouralActionPass {
			t.Fatalf("keyboard-only a11y user got %+v, want score=0 pass", res)
		}
	})

	t.Run("password manager autofill MUST pass even on fast submit without mouse", func(t *testing.T) {
		res := EvaluateBehavioural(&BehaviouralSummary{
			PointerEvents:    0,
			AutofillDetected: true,
			DwellMs:          250,
		}, cfg, false, 260, true)
		if res.Score != 0 || res.RecommendedAction != BehaviouralActionPass {
			t.Fatalf("autofill user got %+v, want score=0 pass", res)
		}
	})

	t.Run("Tor RFP tolerance MUST NOT penalize absent pointer entropy", func(t *testing.T) {
		res := EvaluateBehavioural(&BehaviouralSummary{
			PointerEvents:         0,
			PointerVarianceBucket: 0,
			DwellMs:               2200,
		}, cfg, true, 2300, true)
		if res.Score != 0 || res.RecommendedAction != BehaviouralActionPass {
			t.Fatalf("Tor RFP user got %+v, want score=0 pass", res)
		}
	})

	t.Run("honeypot filled blocks even with autofill flag", func(t *testing.T) {
		res := EvaluateBehavioural(&BehaviouralSummary{
			AutofillDetected: true,
			HoneypotValue:    "https://spam.example",
			DwellMs:          4000,
		}, cfg, false, 4000, true)
		if res.RecommendedAction != BehaviouralActionBlock || !slices.Contains(res.Reasons, "honeypot_filled") {
			t.Fatalf("filled honeypot got %+v, want block + honeypot_filled", res)
		}
	})

	t.Run("invalid or missing honeypot token blocks", func(t *testing.T) {
		res := EvaluateBehavioural(&BehaviouralSummary{
			PointerEvents:         10,
			PointerVarianceBucket: 2,
			DwellMs:               3000,
		}, cfg, false, 3000, false)
		if res.RecommendedAction != BehaviouralActionBlock || !slices.Contains(res.Reasons, "honeypot_invalid") {
			t.Fatalf("invalid honeypot got %+v, want block + honeypot_invalid", res)
		}
	})

	t.Run("impossibly fast automated submit with zero interaction blocks", func(t *testing.T) {
		res := EvaluateBehavioural(&BehaviouralSummary{
			DwellMs: 120,
		}, cfg, false, 100, true)
		if res.RecommendedAction != BehaviouralActionBlock ||
			!slices.Contains(res.Reasons, "impossible_fast_submit") ||
			!slices.Contains(res.Reasons, "zero_interaction") {
			t.Fatalf("fast zero-interaction bot got %+v, want block", res)
		}
	})

	t.Run("client lying about dwell time flagged", func(t *testing.T) {
		res := EvaluateBehavioural(&BehaviouralSummary{
			PointerEvents:         8,
			PointerVarianceBucket: 2,
			DwellMs:               15000,
		}, cfg, false, 150, true)
		if !slices.Contains(res.Reasons, "dwell_mismatch") || !slices.Contains(res.Reasons, "impossible_fast_submit") {
			t.Fatalf("dwell lie got %+v, want dwell_mismatch + impossible_fast_submit", res)
		}
		if res.RecommendedAction != BehaviouralActionBlock {
			t.Fatalf("dwell lie action = %q, want block", res.RecommendedAction)
		}
	})

	t.Run("synthetic linear pointer events trigger bump_pow or higher", func(t *testing.T) {
		res := EvaluateBehavioural(&BehaviouralSummary{
			PointerEvents:         20,
			PointerVarianceBucket: 0,
			DwellMs:               800,
		}, cfg, false, 800, true)
		if !slices.Contains(res.Reasons, "synthetic_linear_pointer") || res.Score < 65 {
			t.Fatalf("synthetic pointer + fast submit got %+v", res)
		}
		if res.RecommendedAction != BehaviouralActionInteractive {
			t.Fatalf("action = %q, want interactive", res.RecommendedAction)
		}
	})
}
