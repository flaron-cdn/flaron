// Smoke tests for the Aurora route-target test helpers in aurora.go. These
// prove every constructor produces a string that round-trips through the
// real parser, every re-exported sentinel matches the underlying aurora
// error via errors.Is, and ValidateRouteTarget composes correctly. Downstream
// test authors building synthetic Aurora directives depend on these guarantees.
package coronatest_test

import (
	"errors"
	"testing"

	"github.com/flaron-cdn/flaron/pkg/coronatest"
)

func TestOriginTarget_RoundTrip(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantRest string
	}{
		{"default", "", ""},
		{"named", "api", "api"},
		{"with dashes", "primary-east", "primary-east"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target := coronatest.OriginTarget(tc.input)
			scheme, rest, err := coronatest.ParseRouteTarget(target)
			if err != nil {
				t.Fatalf("ParseRouteTarget(%q) err = %v", target, err)
			}
			if scheme != coronatest.SchemeOrigin {
				t.Errorf("scheme = %q, want %q", scheme, coronatest.SchemeOrigin)
			}
			if rest != tc.wantRest {
				t.Errorf("rest = %q, want %q", rest, tc.wantRest)
			}
			if err := coronatest.ValidateRouteTarget(target); err != nil {
				t.Errorf("ValidateRouteTarget(%q) = %v, want nil", target, err)
			}
		})
	}
}

func TestRedirectTarget_RoundTrip(t *testing.T) {
	target := coronatest.RedirectTarget(302, "https://new.example.com$path")
	const want = "redirect://302/https://new.example.com$path"
	if target != want {
		t.Fatalf("RedirectTarget = %q, want %q", target, want)
	}

	scheme, rest, err := coronatest.ParseRouteTarget(target)
	if err != nil {
		t.Fatalf("ParseRouteTarget: %v", err)
	}
	if scheme != coronatest.SchemeRedirect {
		t.Errorf("scheme = %q, want %q", scheme, coronatest.SchemeRedirect)
	}
	if rest != "302/https://new.example.com$path" {
		t.Errorf("rest = %q", rest)
	}
	if err := coronatest.ValidateRouteTarget(target); err != nil {
		t.Errorf("ValidateRouteTarget = %v, want nil", err)
	}
}

func TestFlareTarget_RoundTrip(t *testing.T) {
	target := coronatest.FlareTarget("hello-world")
	scheme, rest, err := coronatest.ParseRouteTarget(target)
	if err != nil {
		t.Fatalf("ParseRouteTarget: %v", err)
	}
	if scheme != coronatest.SchemeFlare {
		t.Errorf("scheme = %q, want %q", scheme, coronatest.SchemeFlare)
	}
	if rest != "hello-world" {
		t.Errorf("rest = %q, want hello-world", rest)
	}
	if err := coronatest.ValidateRouteTarget(target); err != nil {
		t.Errorf("ValidateRouteTarget = %v, want nil", err)
	}
}

func TestNebulaTarget_RoundTrip(t *testing.T) {
	target := coronatest.NebulaTarget("/assets/app.js")
	const want = "nebula:///assets/app.js"
	if target != want {
		t.Fatalf("NebulaTarget = %q, want %q", target, want)
	}
	scheme, rest, err := coronatest.ParseRouteTarget(target)
	if err != nil {
		t.Fatalf("ParseRouteTarget: %v", err)
	}
	if scheme != coronatest.SchemeNebula {
		t.Errorf("scheme = %q, want %q", scheme, coronatest.SchemeNebula)
	}
	if rest != "/assets/app.js" {
		t.Errorf("rest = %q", rest)
	}
	if err := coronatest.ValidateRouteTarget(target); err != nil {
		t.Errorf("ValidateRouteTarget = %v, want nil", err)
	}
}

func TestStorageTarget_RoundTrip(t *testing.T) {
	target := coronatest.StorageTarget("user_profiles", "alice.json")
	const want = "storage://user_profiles/alice.json"
	if target != want {
		t.Fatalf("StorageTarget = %q, want %q", target, want)
	}

	scheme, rest, err := coronatest.ParseRouteTarget(target)
	if err != nil {
		t.Fatalf("ParseRouteTarget: %v", err)
	}
	if scheme != coronatest.SchemeStorage {
		t.Errorf("scheme = %q, want %q", scheme, coronatest.SchemeStorage)
	}
	if rest != "user_profiles/alice.json" {
		t.Errorf("rest = %q", rest)
	}

	if err := coronatest.ValidateRouteTarget(target); err != nil {
		t.Errorf("ValidateRouteTarget(%q) = %v, want nil", target, err)
	}
	if err := coronatest.ValidateRouteTarget("storage://user_profiles"); err == nil {
		t.Errorf("ValidateRouteTarget(storage://user_profiles) = nil, want error for missing path")
	}
}

func TestParseRouteTarget_ErrorSentinelsMatch(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		wantErr error
	}{
		{"empty", "", coronatest.ErrRouteTargetEmpty},
		{"missing separator", "origin", coronatest.ErrRouteTargetMissingScheme},
		{"unknown scheme", "ftp://example.com", coronatest.ErrRouteTargetUnknownScheme},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := coronatest.ParseRouteTarget(tc.target)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("ParseRouteTarget(%q) err = %v, want errors.Is(.., %v)", tc.target, err, tc.wantErr)
			}
		})
	}
}
