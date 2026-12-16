package coronatest_test

import (
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/corona"
	"github.com/flaron-cdn/flaron/pkg/coronatest"
)

// TestFixture_InvokeTransform_FullOverride exercises a flare that touches
// status, headers, and body. The merge result should reflect the flare's
// values for all three.
func TestFixture_InvokeTransform_FullOverride(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))

	origin := coronatest.OriginResponse{
		Status: 200,
		Headers: http.Header{
			"Content-Type": []string{"text/html"},
			"X-Origin":     []string{"upstream"},
		},
		Body: []byte("<html>upstream body</html>"),
	}

	got := f.InvokeTransform(t, "GET", "/transform-modify", "", origin)

	if got.Result.Action != corona.FlareActionTransform {
		t.Errorf("Result.Action = %v, want Transform", got.Result.Action)
	}
	if !got.StatusOverridden {
		t.Error("StatusOverridden = false, want true")
	}
	if !got.BodyReplaced {
		t.Error("BodyReplaced = false, want true")
	}

	if got.Status != 202 {
		t.Errorf("Status = %d, want 202", got.Status)
	}
	if got.Headers.Get("X-Transform") != "applied" {
		t.Errorf("X-Transform = %q, want applied", got.Headers.Get("X-Transform"))
	}
	// Origin headers untouched by the flare survive the merge.
	if got.Headers.Get("Content-Type") != "text/html" {
		t.Errorf("Content-Type = %q, want text/html", got.Headers.Get("Content-Type"))
	}
	if got.Headers.Get("X-Origin") != "upstream" {
		t.Errorf("X-Origin = %q, want upstream", got.Headers.Get("X-Origin"))
	}
	if string(got.Body) != "transformed" {
		t.Errorf("Body = %q, want transformed", got.Body)
	}
}

// TestFixture_InvokeTransform_HeadersOnly exercises a flare that adds a
// header but does not touch status or body. The merge should preserve the
// origin status and body, only adding the new header.
func TestFixture_InvokeTransform_HeadersOnly(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))

	origin := coronatest.OriginResponse{
		Status: 418,
		Headers: http.Header{
			"X-Origin": []string{"upstream"},
		},
		Body: []byte("teapot body"),
	}

	got := f.InvokeTransform(t, "GET", "/transform-headers-only", "", origin)

	if got.Result.Action != corona.FlareActionTransform {
		t.Errorf("Result.Action = %v, want Transform", got.Result.Action)
	}
	if got.StatusOverridden {
		t.Error("StatusOverridden = true, want false")
	}
	if got.BodyReplaced {
		t.Error("BodyReplaced = true, want false")
	}

	// Origin status preserved because flare did not call resp_set_status.
	if got.Status != 418 {
		t.Errorf("Status = %d, want 418 (origin preserved)", got.Status)
	}
	// New header added.
	if got.Headers.Get("X-Transform-Header") != "merged" {
		t.Errorf("X-Transform-Header = %q, want merged", got.Headers.Get("X-Transform-Header"))
	}
	// Origin header preserved.
	if got.Headers.Get("X-Origin") != "upstream" {
		t.Errorf("X-Origin = %q, want upstream", got.Headers.Get("X-Origin"))
	}
	// Origin body preserved because flare did not call resp_body_set.
	if string(got.Body) != "teapot body" {
		t.Errorf("Body = %q, want teapot body (origin preserved)", got.Body)
	}
}

// TestFixture_InvokeTransform_StatusOnly exercises a flare that overrides
// status but leaves headers and body untouched.
func TestFixture_InvokeTransform_StatusOnly(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))

	origin := coronatest.OriginResponse{
		Status: 200,
		Headers: http.Header{
			"X-Origin": []string{"upstream"},
		},
		Body: []byte("ok body"),
	}

	got := f.InvokeTransform(t, "GET", "/transform-status-only", "", origin)

	if got.Result.Action != corona.FlareActionTransform {
		t.Errorf("Result.Action = %v, want Transform", got.Result.Action)
	}
	if !got.StatusOverridden {
		t.Error("StatusOverridden = false, want true")
	}
	if got.BodyReplaced {
		t.Error("BodyReplaced = true, want false")
	}

	if got.Status != 503 {
		t.Errorf("Status = %d, want 503", got.Status)
	}
	if got.Headers.Get("X-Origin") != "upstream" {
		t.Errorf("X-Origin = %q, want upstream", got.Headers.Get("X-Origin"))
	}
	if string(got.Body) != "ok body" {
		t.Errorf("Body = %q, want ok body (origin preserved)", got.Body)
	}
}

// TestFixture_InvokeTransform_NoOpFlare exercises the existing /transform
// route which returns ACTION_TRANSFORM without touching anything. Both
// origin status and origin body should be preserved.
func TestFixture_InvokeTransform_NoOpFlare(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))

	origin := coronatest.OriginResponse{
		Status: 301,
		Headers: http.Header{
			"Location": []string{"https://example.com/new"},
		},
		Body: []byte("redirect body"),
	}

	got := f.InvokeTransform(t, "GET", "/transform", "", origin)

	if got.Result.Action != corona.FlareActionTransform {
		t.Errorf("Result.Action = %v, want Transform", got.Result.Action)
	}
	if got.StatusOverridden {
		t.Error("StatusOverridden = true, want false")
	}
	if got.BodyReplaced {
		t.Error("BodyReplaced = true, want false")
	}

	if got.Status != 301 {
		t.Errorf("Status = %d, want 301 (origin preserved)", got.Status)
	}
	if got.Headers.Get("Location") != "https://example.com/new" {
		t.Errorf("Location = %q, want preserved", got.Headers.Get("Location"))
	}
	if string(got.Body) != "redirect body" {
		t.Errorf("Body = %q, want redirect body", got.Body)
	}
}

// TestFixture_InvokeTransform_NilOriginHeaders verifies the merge handles
// a nil Headers field on the origin response without panicking. Flare-set
// headers should still appear in the merged map.
func TestFixture_InvokeTransform_NilOriginHeaders(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))

	origin := coronatest.OriginResponse{
		Status:  200,
		Headers: nil,
		Body:    []byte("body"),
	}

	got := f.InvokeTransform(t, "GET", "/transform-modify", "", origin)

	if got.Headers == nil {
		t.Fatal("Headers nil, want non-nil")
	}
	if got.Headers.Get("X-Transform") != "applied" {
		t.Errorf("X-Transform = %q, want applied", got.Headers.Get("X-Transform"))
	}
}

// TestFixture_InvokeTransform_HeaderOverride verifies that a flare-set
// header replaces (not appends to) a same-named origin header.
func TestFixture_InvokeTransform_HeaderOverride(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))

	origin := coronatest.OriginResponse{
		Status: 200,
		Headers: http.Header{
			"X-Transform": []string{"origin-value"},
		},
		Body: []byte("body"),
	}

	got := f.InvokeTransform(t, "GET", "/transform-modify", "", origin)

	values := got.Headers.Values("X-Transform")
	if len(values) != 1 || values[0] != "applied" {
		t.Errorf("X-Transform values = %v, want [applied]", values)
	}
}

// TestFixture_InvokeTransform_DoesNotMutateOriginHeaders guards against the
// helper accidentally aliasing the caller's headers map. After the call,
// the original origin.Headers must be unchanged.
func TestFixture_InvokeTransform_DoesNotMutateOriginHeaders(t *testing.T) {
	f := coronatest.NewFixture(t, coronatest.WithWasm(loadFixtureWasm(t)))

	origin := coronatest.OriginResponse{
		Status: 200,
		Headers: http.Header{
			"X-Origin": []string{"keep-me"},
		},
		Body: []byte("body"),
	}

	got := f.InvokeTransform(t, "GET", "/transform-modify", "", origin)
	got.Headers.Set("X-Mutated", "after-the-fact")
	got.Headers.Set("X-Origin", "clobbered")

	if origin.Headers.Get("X-Mutated") != "" {
		t.Error("origin.Headers leaked merged map: X-Mutated should not be present")
	}
	if origin.Headers.Get("X-Origin") != "keep-me" {
		t.Errorf("origin.Headers.X-Origin mutated: got %q, want keep-me", origin.Headers.Get("X-Origin"))
	}
}
