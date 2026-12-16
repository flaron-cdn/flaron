package aurora

import (
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestRuleSetRoundTrip(t *testing.T) {
	rs := &RuleSet{
		Domain: "example.com",
		Rules: []*Rule{
			{
				ID: "r1", Name: "Block admin", Position: 1, Enabled: true,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpStartWith, Value: "/admin"},
					{Field: FieldCountry, Operator: OpIn, Value: "US,CA", Negate: true},
				},
				Actions: []Action{
					{Type: ActionSetHeader, Headers: map[string]string{"X-Blocked": "true"}},
					{Type: ActionBlock, Status: 403, Body: "forbidden"},
				},
			},
			{
				ID: "r2", Name: "Redirect API", Position: 2, Enabled: false,
				Conditions: []Condition{
					{Field: FieldPath, Operator: OpRegex, Value: `^/api/v1/`},
				},
				Actions: []Action{
					{Type: ActionRedirect, URL: "/api/v2$path", Status: 301},
				},
			},
		},
	}

	proto := RuleSetToProto(rs)
	if proto.Domain != "example.com" {
		t.Errorf("domain = %q", proto.Domain)
	}
	if len(proto.Rules) != 2 {
		t.Fatalf("rules = %d", len(proto.Rules))
	}

	back := RuleSetFromProto(proto)
	if back.Domain != rs.Domain {
		t.Errorf("roundtrip domain = %q", back.Domain)
	}
	if len(back.Rules) != len(rs.Rules) {
		t.Fatalf("roundtrip rules = %d", len(back.Rules))
	}

	r1 := back.Rules[0]
	if r1.ID != "r1" || r1.Name != "Block admin" || r1.Position != 1 || !r1.Enabled {
		t.Errorf("r1 fields mismatch: %+v", r1)
	}
	if len(r1.Conditions) != 2 {
		t.Fatalf("r1 conditions = %d", len(r1.Conditions))
	}
	if r1.Conditions[1].Negate != true {
		t.Error("negate not preserved")
	}
	if len(r1.Actions) != 2 {
		t.Fatalf("r1 actions = %d", len(r1.Actions))
	}
	if r1.Actions[0].Headers["X-Blocked"] != "true" {
		t.Error("headers not preserved")
	}

	r2 := back.Rules[1]
	if r2.Enabled != false {
		t.Error("enabled should be false for r2")
	}
}

func TestMapFromProto(t *testing.T) {
	p := &pb.AuroraMapEntry{
		Id:      "m1",
		Domain:  "example.com",
		Name:    "blocklist",
		Entries: map[string]string{"bad-bot": "1", "crawler": "1"},
	}

	m := MapFromProto(p)
	if m.ID != "m1" || m.Domain != "example.com" || m.Name != "blocklist" {
		t.Errorf("fields mismatch: %+v", m)
	}
	if len(m.Entries) != 2 {
		t.Errorf("entries = %d", len(m.Entries))
	}
}
