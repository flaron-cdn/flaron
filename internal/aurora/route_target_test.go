package aurora

import (
	"errors"
	"testing"
)

func TestParseRouteTarget(t *testing.T) {
	tests := []struct {
		name       string
		in         string
		wantScheme RouteScheme
		wantRest   string
		wantErr    error
	}{
		{"origin default", "origin://", SchemeOrigin, "", nil},
		{"origin named", "origin://api", SchemeOrigin, "api", nil},
		{"origin upper", "ORIGIN://api", SchemeOrigin, "api", nil},
		{"redirect 302", "redirect://302/https://new.example.com$path", SchemeRedirect, "302/https://new.example.com$path", nil},
		{"redirect 301 relative", "redirect://301//$path$query", SchemeRedirect, "301//$path$query", nil},
		{"flare named", "flare://hello-world", SchemeFlare, "hello-world", nil},
		{"nebula root", "nebula:///", SchemeNebula, "/", nil},
		{"nebula nested", "nebula:///assets/app.js", SchemeNebula, "/assets/app.js", nil},
		{"storage parses", "storage://user_profiles/alice.json", SchemeStorage, "user_profiles/alice.json", nil},
		{"empty", "", "", "", ErrRouteTargetEmpty},
		{"missing separator", "origin", "", "", ErrRouteTargetMissingScheme},
		{"leading separator", "://foo", "", "", ErrRouteTargetMissingScheme},
		{"unknown scheme", "ftp://example.com", "", "", ErrRouteTargetUnknownScheme},
		{"bogus scheme", "javascript://alert(1)", "", "", ErrRouteTargetUnknownScheme},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme, rest, err := parseRouteTarget(tc.in)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("parseRouteTarget(%q) err = %v, want %v", tc.in, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseRouteTarget(%q) unexpected err: %v", tc.in, err)
			}
			if scheme != tc.wantScheme {
				t.Errorf("scheme = %q, want %q", scheme, tc.wantScheme)
			}
			if rest != tc.wantRest {
				t.Errorf("rest = %q, want %q", rest, tc.wantRest)
			}
		})
	}
}

func TestValidateRouteTarget(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr error
	}{
		{"origin default ok", "origin://", nil},
		{"origin named ok", "origin://api", nil},
		{"flare ok", "flare://hello", nil},
		{"flare empty name", "flare://", nil}, // ErrNotNil below
		{"nebula ok", "nebula:///index.html", nil},
		{"nebula empty path", "nebula://", nil}, // ErrNotNil below
		{"redirect 301 ok", "redirect://301/https://new.example.com/", nil},
		{"redirect 302 ok", "redirect://302/$path", nil},
		{"redirect 200 not 3xx", "redirect://200/foo", nil},    // ErrNotNil below
		{"redirect missing slash", "redirect://302", nil},      // ErrNotNil below
		{"redirect empty url", "redirect://302/", nil},         // ErrNotNil below
		{"redirect garbage status", "redirect://3x2/foo", nil}, // ErrNotNil below
		{"storage ok", "storage://users/alice.json", nil},
		{"storage missing path", "storage://users", nil}, // ErrNotNil below
		{"storage empty", "storage://", nil},             // ErrNotNil below
		{"empty", "", ErrRouteTargetEmpty},
		{"unknown scheme", "gopher://old.example.com", ErrRouteTargetUnknownScheme},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRouteTarget(tc.in)
			wantErrNotNil := tc.name == "flare empty name" || tc.name == "nebula empty path" ||
				tc.name == "redirect 200 not 3xx" || tc.name == "redirect missing slash" ||
				tc.name == "redirect empty url" || tc.name == "redirect garbage status" ||
				tc.name == "storage missing path" || tc.name == "storage empty"
			if wantErrNotNil {
				if err == nil {
					t.Fatalf("ValidateRouteTarget(%q) = nil, want error", tc.in)
				}
				return
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateRouteTarget(%q) err = %v, want %v", tc.in, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Errorf("ValidateRouteTarget(%q) = %v, want nil", tc.in, err)
			}
		})
	}
}

// TestCompileRuleRejectsBadRouteTargets wires ValidateRouteTarget into the
// rule compile path. These cases prove that a misconfigured RuleSet is
// refused at config load (via SetRuleSet -> CompileRuleSet -> CompileRule)
// rather than silently reaching the runtime dispatcher.
func TestCompileRuleRejectsBadRouteTargets(t *testing.T) {
	tests := []struct {
		name   string
		target string
	}{
		{"storage missing path", "storage://users"},
		{"storage empty", "storage://"},
		{"unknown scheme", "gopher://old.example.com"},
		{"missing separator", "api"},
		{"empty", ""},
		{"redirect non 3xx", "redirect://200/https://new.example.com/"},
		{"redirect missing slash", "redirect://302"},
		{"redirect garbage status", "redirect://3x2/foo"},
		{"flare empty name", "flare://"},
		{"nebula empty path", "nebula://"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore()
			err := store.SetRuleSet(&RuleSet{
				Domain: "example.com",
				Rules: []*Rule{{
					ID: "bad", Position: 1, Enabled: true,
					Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/"}},
					Actions:    []Action{{Type: ActionRoute, Target: tc.target}},
				}},
			})
			if err == nil {
				t.Fatalf("SetRuleSet(%q) = nil, want rejection at config load", tc.target)
			}
		})
	}
}

// TestCompileRuleStorageValidAccepted verifies that a well-formed v1.1
// storage://<binding>/<path> target compiles cleanly via SetRuleSet.
func TestCompileRuleStorageValidAccepted(t *testing.T) {
	store := NewStore()
	err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "storage-ok", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/"}},
			Actions:    []Action{{Type: ActionRoute, Target: "storage://bucket/key"}},
		}},
	})
	if err != nil {
		t.Fatalf("SetRuleSet with valid storage:// target = %v, want nil", err)
	}
}
