package aurora

import (
	"fmt"
	"sync"
	"testing"
)

func TestStoreRuleSetCRUD(t *testing.T) {
	s := NewStore()

	t.Run("empty store", func(t *testing.T) {
		_, ok := s.GetRuleSet("example.com")
		if ok {
			t.Error("expected no rule set")
		}
	})

	t.Run("set and get", func(t *testing.T) {
		rs := &RuleSet{
			Domain: "example.com",
			Rules: []*Rule{
				{
					ID: "r1", Name: "test", Position: 1, Enabled: true,
					Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
					Actions:    []Action{{Type: ActionBlock, Status: 403}},
				},
			},
		}
		if err := s.SetRuleSet(rs); err != nil {
			t.Fatalf("set: %v", err)
		}

		got, ok := s.GetRuleSet("example.com")
		if !ok {
			t.Fatal("expected rule set")
		}
		if len(got.Rules) != 1 {
			t.Errorf("rules = %d, want 1", len(got.Rules))
		}
	})

	t.Run("delete", func(t *testing.T) {
		s.DeleteRuleSet("example.com")
		_, ok := s.GetRuleSet("example.com")
		if ok {
			t.Error("expected no rule set after delete")
		}
	})

	t.Run("delete nonexistent", func(t *testing.T) {
		s.DeleteRuleSet("nonexistent.com")
	})
}

func TestStoreMapCRUD(t *testing.T) {
	s := NewStore()

	t.Run("empty maps", func(t *testing.T) {
		m := s.GetMaps("example.com")
		if m != nil {
			t.Error("expected nil maps")
		}
	})

	t.Run("set map", func(t *testing.T) {
		s.SetMap(&AuroraMap{
			ID: "m1", Domain: "example.com", Name: "blocklist",
			Entries: map[string]string{"bad-ip": "1"},
		})

		maps := s.GetMaps("example.com")
		if maps == nil {
			t.Fatal("expected maps")
		}
		if _, ok := maps["blocklist"]; !ok {
			t.Error("expected blocklist map")
		}
	})

	t.Run("delete map", func(t *testing.T) {
		s.DeleteMap("example.com", "blocklist")
		maps := s.GetMaps("example.com")
		if maps != nil {
			t.Error("expected nil maps after deleting only map")
		}
	})

	t.Run("delete map from unknown domain", func(t *testing.T) {
		s.DeleteMap("unknown.com", "test")
	})
}

func TestStoreDeleteAllForDomain(t *testing.T) {
	s := NewStore()

	if err := s.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "r1", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
			Actions:    []Action{{Type: ActionBlock, Status: 403}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	s.SetMap(&AuroraMap{ID: "m1", Domain: "example.com", Name: "test", Entries: map[string]string{"a": "1"}})

	s.DeleteAllForDomain("example.com")

	if _, ok := s.GetRuleSet("example.com"); ok {
		t.Error("rules still exist")
	}
	if m := s.GetMaps("example.com"); m != nil {
		t.Error("maps still exist")
	}
}

func TestStoreConcurrentAccess(t *testing.T) {
	s := NewStore()
	var wg sync.WaitGroup

	for i := range 100 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			domain := fmt.Sprintf("domain-%d.com", i%10)
			_ = s.SetRuleSet(&RuleSet{
				Domain: domain,
				Rules: []*Rule{{
					ID: fmt.Sprintf("r%d", i), Position: int32(i), Enabled: true,
					Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
					Actions:    []Action{{Type: ActionBlock, Status: 403}},
				}},
			})
		}(i)
	}

	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.GetRuleSet("domain-5.com")
			s.ListRuleSets()
		}()
	}

	wg.Wait()
}

func TestStoreCompileError(t *testing.T) {
	s := NewStore()
	err := s.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "bad", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpRegex, Value: "[invalid"}},
			Actions:    []Action{{Type: ActionBlock, Status: 403}},
		}},
	})
	if err == nil {
		t.Error("expected compile error")
	}

	if _, ok := s.GetRuleSet("example.com"); ok {
		t.Error("bad rule set should not be stored")
	}
}

func BenchmarkStoreGetRuleSet(b *testing.B) {
	s := NewStore()
	for i := range 100 {
		_ = s.SetRuleSet(&RuleSet{
			Domain: fmt.Sprintf("domain-%d.com", i),
			Rules: []*Rule{{
				ID: "r1", Position: 1, Enabled: true,
				Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
				Actions:    []Action{{Type: ActionBlock, Status: 403}},
			}},
		})
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.GetRuleSet("domain-50.com")
	}
}
