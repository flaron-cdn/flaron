package aurora

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEvaluateCondition(t *testing.T) {
	tests := []struct {
		name     string
		cond     Condition
		fieldVal string
		want     bool
	}{
		// --- eq / ne ---
		{name: "eq match", cond: Condition{Operator: OpEq, Value: "/api"}, fieldVal: "/api", want: true},
		{name: "eq no match", cond: Condition{Operator: OpEq, Value: "/api"}, fieldVal: "/other", want: false},
		{name: "ne match", cond: Condition{Operator: OpNe, Value: "/api"}, fieldVal: "/other", want: true},
		{name: "ne no match", cond: Condition{Operator: OpNe, Value: "/api"}, fieldVal: "/api", want: false},

		// --- contains ---
		{name: "contains match", cond: Condition{Operator: OpContains, Value: "api"}, fieldVal: "/api/v1", want: true},
		{name: "contains no match", cond: Condition{Operator: OpContains, Value: "admin"}, fieldVal: "/api/v1", want: false},

		// --- starts_with / ends_with ---
		{name: "starts_with match", cond: Condition{Operator: OpStartWith, Value: "/api"}, fieldVal: "/api/v1/users", want: true},
		{name: "starts_with no match", cond: Condition{Operator: OpStartWith, Value: "/admin"}, fieldVal: "/api/v1", want: false},
		{name: "ends_with match", cond: Condition{Operator: OpEndsWith, Value: ".json"}, fieldVal: "/data.json", want: true},
		{name: "ends_with no match", cond: Condition{Operator: OpEndsWith, Value: ".xml"}, fieldVal: "/data.json", want: false},

		// --- regex ---
		{name: "regex match", cond: Condition{Operator: OpRegex, Value: `^/api/v[0-9]+/`}, fieldVal: "/api/v2/users", want: true},
		{name: "regex no match", cond: Condition{Operator: OpRegex, Value: `^/api/v[0-9]+/`}, fieldVal: "/web/page", want: false},

		// --- in / not_in ---
		{name: "in match", cond: Condition{Operator: OpIn, Value: "AU,NZ,FJ"}, fieldVal: "NZ", want: true},
		{name: "in no match", cond: Condition{Operator: OpIn, Value: "AU,NZ,FJ"}, fieldVal: "US", want: false},
		{name: "not_in match", cond: Condition{Operator: OpNotIn, Value: "CN,RU"}, fieldVal: "AU", want: true},
		{name: "not_in no match", cond: Condition{Operator: OpNotIn, Value: "CN,RU"}, fieldVal: "CN", want: false},

		// --- numeric comparisons ---
		{name: "gt match", cond: Condition{Operator: OpGt, Value: "10"}, fieldVal: "15", want: true},
		{name: "gt no match", cond: Condition{Operator: OpGt, Value: "10"}, fieldVal: "5", want: false},
		{name: "gt equal no match", cond: Condition{Operator: OpGt, Value: "10"}, fieldVal: "10", want: false},
		{name: "gte match equal", cond: Condition{Operator: OpGte, Value: "10"}, fieldVal: "10", want: true},
		{name: "lt match", cond: Condition{Operator: OpLt, Value: "10"}, fieldVal: "5", want: true},
		{name: "lt no match", cond: Condition{Operator: OpLt, Value: "10"}, fieldVal: "15", want: false},
		{name: "lte match equal", cond: Condition{Operator: OpLte, Value: "10"}, fieldVal: "10", want: true},

		// --- CIDR ---
		{name: "cidr match", cond: Condition{Operator: OpCIDR, Value: "10.0.0.0/8"}, fieldVal: "10.1.2.3", want: true},
		{name: "cidr no match", cond: Condition{Operator: OpCIDR, Value: "10.0.0.0/8"}, fieldVal: "192.168.1.1", want: false},
		{name: "cidr multi match", cond: Condition{Operator: OpCIDR, Value: "10.0.0.0/8,172.16.0.0/12"}, fieldVal: "172.20.1.1", want: true},
		{name: "cidr multi no match", cond: Condition{Operator: OpCIDR, Value: "10.0.0.0/8,172.16.0.0/12"}, fieldVal: "8.8.8.8", want: false},

		// --- exists / not_exists ---
		{name: "exists match", cond: Condition{Operator: OpExists}, fieldVal: "something", want: true},
		{name: "exists no match", cond: Condition{Operator: OpExists}, fieldVal: "", want: false},
		{name: "not_exists match", cond: Condition{Operator: OpNotExists}, fieldVal: "", want: true},
		{name: "not_exists no match", cond: Condition{Operator: OpNotExists}, fieldVal: "val", want: false},

		// --- negate ---
		{name: "negate eq", cond: Condition{Operator: OpEq, Value: "/api", Negate: true}, fieldVal: "/api", want: false},
		{name: "negate eq no match becomes true", cond: Condition{Operator: OpEq, Value: "/api", Negate: true}, fieldVal: "/other", want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cond.Compile(); err != nil {
				t.Fatalf("compile: %v", err)
			}
			got := evaluateCondition(&tc.cond, tc.fieldVal)
			if got != tc.want {
				t.Errorf("evaluateCondition(%q, %q) = %v, want %v", tc.cond.Operator, tc.fieldVal, got, tc.want)
			}
		})
	}
}

func TestEvaluateConditionMapLookup(t *testing.T) {
	maps := map[string]*AuroraMap{
		"blocklist": {
			Entries: map[string]string{
				"bad-bot":  "1",
				"bad-bot2": "1",
			},
		},
	}

	tests := []struct {
		name     string
		cond     Condition
		fieldVal string
		want     bool
	}{
		{
			name:     "map_lookup found",
			cond:     Condition{Operator: OpMapLookup, Value: "blocklist"},
			fieldVal: "bad-bot",
			want:     true,
		},
		{
			name:     "map_lookup not found",
			cond:     Condition{Operator: OpMapLookup, Value: "blocklist"},
			fieldVal: "good-bot",
			want:     false,
		},
		{
			name:     "map_lookup unknown map",
			cond:     Condition{Operator: OpMapLookup, Value: "nonexistent"},
			fieldVal: "anything",
			want:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateMapLookup(&tc.cond, tc.fieldVal, maps)
			if got != tc.want {
				t.Errorf("evaluateMapLookup = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestResolveField(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/users?page=1&sort=name", nil)
	req.Header.Set("Accept-Language", "en-US")
	req.Header.Set("Cookie", "session=abc123; theme=dark")
	req.RemoteAddr = "203.0.113.42:12345"

	ctx := &EvalContext{
		Request: req,
		Country: "AU",
	}

	tests := []struct {
		name  string
		field Field
		want  string
	}{
		{name: "path", field: FieldPath, want: "/api/v1/users"},
		{name: "method", field: FieldMethod, want: "GET"},
		{name: "host", field: FieldHost, want: "example.com"},
		{name: "scheme", field: FieldScheme, want: "https"},
		{name: "query", field: FieldQuery, want: "page=1&sort=name"},
		{name: "uri", field: FieldURI, want: "/api/v1/users?page=1&sort=name"},
		{name: "ip", field: FieldIP, want: "203.0.113.42"},
		{name: "country", field: FieldCountry, want: "AU"},
		{name: "header.Accept-Language", field: "header.Accept-Language", want: "en-US"},
		{name: "query.page", field: "query.page", want: "1"},
		{name: "query.missing", field: "query.missing", want: ""},
		{name: "cookie.session", field: "cookie.session", want: "abc123"},
		{name: "cookie.missing", field: "cookie.missing", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveField(ctx, tc.field)
			if got != tc.want {
				t.Errorf("resolveField(%q) = %q, want %q", tc.field, got, tc.want)
			}
		})
	}
}

func TestEvaluateRule(t *testing.T) {
	tests := []struct {
		name    string
		rule    Rule
		ctx     *EvalContext
		matched bool
	}{
		{
			name: "all conditions match",
			rule: Rule{
				Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpStartWith, Value: "/api"},
					{Field: FieldMethod, Operator: OpEq, Value: "GET"},
				},
				Actions: []Action{{Type: ActionBlock, Status: 403}},
			},
			ctx: &EvalContext{
				Request: httptest.NewRequest(http.MethodGet, "https://example.com/api/v1", nil),
			},
			matched: true,
		},
		{
			name: "one condition fails — short circuit",
			rule: Rule{
				Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpStartWith, Value: "/api"},
					{Field: FieldMethod, Operator: OpEq, Value: "POST"},
				},
				Actions: []Action{{Type: ActionBlock, Status: 403}},
			},
			ctx: &EvalContext{
				Request: httptest.NewRequest(http.MethodGet, "https://example.com/api/v1", nil),
			},
			matched: false,
		},
		{
			name: "disabled rule never matches",
			rule: Rule{
				Enabled: false,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpEq, Value: "/"},
				},
				Actions: []Action{{Type: ActionBlock, Status: 403}},
			},
			ctx: &EvalContext{
				Request: httptest.NewRequest(http.MethodGet, "https://example.com/", nil),
			},
			matched: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := CompileRule(&tc.rule); err != nil {
				t.Fatalf("compile: %v", err)
			}
			result := EvaluateRule(&tc.rule, tc.ctx)
			if result.Matched != tc.matched {
				t.Errorf("EvaluateRule matched = %v, want %v", result.Matched, tc.matched)
			}
		})
	}
}

func TestEvaluateRuleSet(t *testing.T) {
	rules := &RuleSet{
		Domain: "example.com",
		Rules: []*Rule{
			{
				ID: "rule-1", Name: "Block admin", Position: 1, Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpStartWith, Value: "/admin"},
				},
				Actions: []Action{{Type: ActionBlock, Status: 403, Body: "forbidden"}},
			},
			{
				ID: "rule-2", Name: "Redirect old API", Position: 2, Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpStartWith, Value: "/api/v1"},
				},
				Actions: []Action{{Type: ActionRedirect, URL: "/api/v2$path", Status: 301}},
			},
			{
				ID: "rule-3", Name: "Set security headers", Position: 3, Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpStartWith, Value: "/"},
				},
				Actions: []Action{{Type: ActionSetHeader, Headers: map[string]string{"X-Frame-Options": "DENY"}}},
			},
		},
	}

	if err := CompileRuleSet(rules); err != nil {
		t.Fatalf("compile: %v", err)
	}

	t.Run("first match wins — block", func(t *testing.T) {
		ctx := &EvalContext{
			Request: httptest.NewRequest(http.MethodGet, "https://example.com/admin/users", nil),
		}
		result := Evaluate(rules, ctx)
		if !result.Matched {
			t.Fatal("expected match")
		}
		if result.RuleID != "rule-1" {
			t.Errorf("rule = %q, want rule-1", result.RuleID)
		}
		if result.TerminalAction == nil || result.TerminalAction.Type != ActionBlock {
			t.Error("expected terminal block action")
		}
	})

	t.Run("second rule matches", func(t *testing.T) {
		ctx := &EvalContext{
			Request: httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/users", nil),
		}
		result := Evaluate(rules, ctx)
		if !result.Matched {
			t.Fatal("expected match")
		}
		if result.RuleID != "rule-2" {
			t.Errorf("rule = %q, want rule-2", result.RuleID)
		}
	})

	t.Run("catch-all rule", func(t *testing.T) {
		ctx := &EvalContext{
			Request: httptest.NewRequest(http.MethodGet, "https://example.com/page", nil),
		}
		result := Evaluate(rules, ctx)
		if !result.Matched {
			t.Fatal("expected match")
		}
		if result.RuleID != "rule-3" {
			t.Errorf("rule = %q, want rule-3", result.RuleID)
		}
		if result.TerminalAction != nil {
			t.Error("set_header is non-terminal, should be nil")
		}
	})

	t.Run("no rules — pass through", func(t *testing.T) {
		empty := &RuleSet{Domain: "empty.com"}
		ctx := &EvalContext{
			Request: httptest.NewRequest(http.MethodGet, "https://empty.com/", nil),
		}
		result := Evaluate(empty, ctx)
		if result.Matched {
			t.Error("expected no match on empty rule set")
		}
	})
}

func TestEvaluateRuleSetWithNonTerminalThenTerminal(t *testing.T) {
	rules := &RuleSet{
		Domain: "example.com",
		Rules: []*Rule{
			{
				ID: "rule-1", Name: "Header then redirect", Position: 1, Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpEq, Value: "/old"},
				},
				Actions: []Action{
					{Type: ActionSetHeader, Headers: map[string]string{"X-Redirected": "true"}},
					{Type: ActionRedirect, URL: "/new", Status: 301},
				},
			},
		},
	}
	if err := CompileRuleSet(rules); err != nil {
		t.Fatalf("compile: %v", err)
	}

	ctx := &EvalContext{
		Request: httptest.NewRequest(http.MethodGet, "https://example.com/old", nil),
	}
	result := Evaluate(rules, ctx)
	if !result.Matched {
		t.Fatal("expected match")
	}
	if len(result.NonTerminalActions) != 1 {
		t.Fatalf("expected 1 non-terminal action, got %d", len(result.NonTerminalActions))
	}
	if result.NonTerminalActions[0].Type != ActionSetHeader {
		t.Errorf("non-terminal action type = %q, want set_header", result.NonTerminalActions[0].Type)
	}
	if result.TerminalAction == nil || result.TerminalAction.Type != ActionRedirect {
		t.Error("expected terminal redirect action")
	}
}

func TestEvaluateGeoConditions(t *testing.T) {
	rule := &Rule{
		ID: "geo-block", Enabled: true,
		Conditions: []Condition{
			{Field: FieldCountry, Operator: OpNotIn, Value: "AU,NZ"},
		},
		Actions: []Action{{Type: ActionBlock, Status: 403}},
	}
	if err := CompileRule(rule); err != nil {
		t.Fatalf("compile: %v", err)
	}

	t.Run("AU allowed", func(t *testing.T) {
		ctx := &EvalContext{
			Request: httptest.NewRequest(http.MethodGet, "https://example.com/", nil),
			Country: "AU",
		}
		result := EvaluateRule(rule, ctx)
		if result.Matched {
			t.Error("AU should not match not_in AU,NZ")
		}
	})

	t.Run("US blocked", func(t *testing.T) {
		ctx := &EvalContext{
			Request: httptest.NewRequest(http.MethodGet, "https://example.com/", nil),
			Country: "US",
		}
		result := EvaluateRule(rule, ctx)
		if !result.Matched {
			t.Error("US should match not_in AU,NZ")
		}
	})
}

func TestEvaluateCIDRCondition(t *testing.T) {
	rule := &Rule{
		ID: "cidr-block", Enabled: true,
		Conditions: []Condition{
			{Field: FieldIP, Operator: OpCIDR, Value: "10.0.0.0/8,172.16.0.0/12"},
		},
		Actions: []Action{{Type: ActionBlock, Status: 403}},
	}
	if err := CompileRule(rule); err != nil {
		t.Fatalf("compile: %v", err)
	}

	tests := []struct {
		ip   string
		want bool
	}{
		{"10.1.2.3", true},
		{"172.20.0.1", true},
		{"192.168.1.1", false},
		{"8.8.8.8", false},
	}

	for _, tc := range tests {
		t.Run(tc.ip, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			req.RemoteAddr = tc.ip + ":1234"
			ctx := &EvalContext{Request: req}
			result := EvaluateRule(rule, ctx)
			if result.Matched != tc.want {
				t.Errorf("IP %s matched = %v, want %v", tc.ip, result.Matched, tc.want)
			}
		})
	}
}

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		name string
		cond Condition
	}{
		{name: "bad regex", cond: Condition{Operator: OpRegex, Value: "[invalid"}},
		{name: "bad cidr", cond: Condition{Operator: OpCIDR, Value: "not-a-cidr"}},
		{name: "bad numeric", cond: Condition{Operator: OpGt, Value: "not-a-number"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cond.Compile(); err == nil {
				t.Error("expected compile error")
			}
		})
	}
}

func BenchmarkEvaluateRuleSet(b *testing.B) {
	rules := &RuleSet{
		Domain: "example.com",
		Rules: []*Rule{
			{
				ID: "r1", Position: 1, Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpStartWith, Value: "/admin"},
					{Field: FieldCountry, Operator: OpIn, Value: "AU,NZ"},
				},
				Actions: []Action{{Type: ActionBlock, Status: 403}},
			},
			{
				ID: "r2", Position: 2, Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpRegex, Value: `^/api/v[0-9]+/`},
				},
				Actions: []Action{{Type: ActionSetHeader, Headers: map[string]string{"X-API": "true"}}},
			},
			{
				ID: "r3", Position: 3, Enabled: true,
				Conditions: []Condition{
					{Field: FieldIP, Operator: OpCIDR, Value: "10.0.0.0/8"},
				},
				Actions: []Action{{Type: ActionBlock, Status: 403}},
			},
			{
				ID: "r4", Position: 4, Enabled: true,
				Conditions: []Condition{
					{Field: "header.X-Custom", Operator: OpExists},
				},
				Actions: []Action{{Type: ActionSetHeader, Headers: map[string]string{"X-Found": "1"}}},
			},
			{
				ID: "r5", Position: 5, Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpStartWith, Value: "/"},
				},
				Actions: []Action{{Type: ActionSetHeader, Headers: map[string]string{"X-Frame-Options": "DENY"}}},
			},
		},
	}
	if err := CompileRuleSet(rules); err != nil {
		b.Fatalf("compile: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com/api/v2/users?page=1", nil)
	req.RemoteAddr = "203.0.113.42:12345"
	ctx := &EvalContext{
		Request: req,
		Country: "US",
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Evaluate(rules, ctx)
	}
}
