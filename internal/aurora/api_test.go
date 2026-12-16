package aurora

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type mockProposer struct {
	store *Store
	err   error
}

func (m *mockProposer) ProposeAuroraRuleSet(rs *RuleSet) error {
	if m.err != nil {
		return m.err
	}
	return m.store.SetRuleSet(rs)
}

func (m *mockProposer) ProposeAuroraDelete(domain, _ string) error {
	if m.err != nil {
		return m.err
	}
	m.store.DeleteRuleSet(domain)
	return nil
}

func setupAPI() (*APIHandler, *Store) {
	store := NewStore()
	proposer := &mockProposer{store: store}
	return NewAPIHandler(store, proposer), store
}

func TestAPICreateRule(t *testing.T) {
	h, _ := setupAPI()

	enabled := true
	body, _ := json.Marshal(RuleRequest{
		Name:     "Block admin",
		Position: 1,
		Enabled:  &enabled,
		Conditions: []Condition{
			{Field: FieldPath, Operator: OpStartWith, Value: "/admin"},
		},
		Actions: []Action{
			{Type: ActionBlock, Status: 403},
		},
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/domains/example.com/auroras", bytes.NewReader(body))
	req.SetPathValue("domain", "example.com")
	w := httptest.NewRecorder()
	h.HandleCreateRule(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", w.Code)
	}

	var resp RuleResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.ID == "" {
		t.Error("expected generated ID")
	}
	if resp.Name != "Block admin" {
		t.Errorf("name = %q, want 'Block admin'", resp.Name)
	}
	if resp.Domain != "example.com" {
		t.Errorf("domain = %q, want example.com", resp.Domain)
	}
}

func TestAPICreateRuleValidation(t *testing.T) {
	h, _ := setupAPI()

	tests := []struct {
		name string
		req  RuleRequest
	}{
		{name: "missing name", req: RuleRequest{
			Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
			Actions:    []Action{{Type: ActionBlock}},
		}},
		{name: "missing conditions", req: RuleRequest{
			Name:    "test",
			Actions: []Action{{Type: ActionBlock}},
		}},
		{name: "missing actions", req: RuleRequest{
			Name:       "test",
			Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(tc.req)
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
			req.SetPathValue("domain", "example.com")
			w := httptest.NewRecorder()
			h.HandleCreateRule(w, req)

			if w.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", w.Code)
			}
		})
	}
}

func TestAPICreateRuleCompileError(t *testing.T) {
	h, _ := setupAPI()

	enabled := true
	body, _ := json.Marshal(RuleRequest{
		Name:     "bad",
		Position: 1,
		Enabled:  &enabled,
		Conditions: []Condition{
			{Field: FieldPath, Operator: OpRegex, Value: "[invalid"},
		},
		Actions: []Action{{Type: ActionBlock}},
	})

	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.SetPathValue("domain", "example.com")
	w := httptest.NewRecorder()
	h.HandleCreateRule(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for bad regex", w.Code)
	}
}

func TestAPIListRules(t *testing.T) {
	h, store := setupAPI()

	t.Run("empty", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetPathValue("domain", "example.com")
		w := httptest.NewRecorder()
		h.HandleListRules(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", w.Code)
		}
		var resp []RuleResponse
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		if len(resp) != 0 {
			t.Errorf("got %d rules, want 0", len(resp))
		}
	})

	_ = store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{
			{ID: "r1", Name: "Rule 1", Position: 1, Enabled: true,
				Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
				Actions:    []Action{{Type: ActionBlock, Status: 403}}},
			{ID: "r2", Name: "Rule 2", Position: 2, Enabled: true,
				Conditions: []Condition{{Field: FieldMethod, Operator: OpEq, Value: "POST"}},
				Actions:    []Action{{Type: ActionBlock, Status: 405}}},
		},
	})

	t.Run("with rules", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetPathValue("domain", "example.com")
		w := httptest.NewRecorder()
		h.HandleListRules(w, req)

		var resp []RuleResponse
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		if len(resp) != 2 {
			t.Errorf("got %d rules, want 2", len(resp))
		}
	})
}

func TestAPIGetRule(t *testing.T) {
	h, store := setupAPI()

	_ = store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "r1", Name: "Test", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
			Actions:    []Action{{Type: ActionBlock, Status: 403}},
		}},
	})

	t.Run("found", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetPathValue("domain", "example.com")
		req.SetPathValue("id", "r1")
		w := httptest.NewRecorder()
		h.HandleGetRule(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", w.Code)
		}
	})

	t.Run("not found", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetPathValue("domain", "example.com")
		req.SetPathValue("id", "nonexistent")
		w := httptest.NewRecorder()
		h.HandleGetRule(w, req)

		if w.Code != http.StatusNotFound {
			t.Errorf("status = %d, want 404", w.Code)
		}
	})
}

func TestAPIUpdateRule(t *testing.T) {
	h, store := setupAPI()

	_ = store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "r1", Name: "Old Name", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
			Actions:    []Action{{Type: ActionBlock, Status: 403}},
		}},
	})

	enabled := true
	body, _ := json.Marshal(RuleRequest{
		Name:     "New Name",
		Position: 5,
		Enabled:  &enabled,
		Conditions: []Condition{
			{Field: FieldPath, Operator: OpStartWith, Value: "/api"},
		},
		Actions: []Action{{Type: ActionRedirect, URL: "/new", Status: 301}},
	})

	req := httptest.NewRequest(http.MethodPut, "/", bytes.NewReader(body))
	req.SetPathValue("domain", "example.com")
	req.SetPathValue("id", "r1")
	w := httptest.NewRecorder()
	h.HandleUpdateRule(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}

	var resp RuleResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Name != "New Name" {
		t.Errorf("name = %q, want 'New Name'", resp.Name)
	}
	if resp.Position != 5 {
		t.Errorf("position = %d, want 5", resp.Position)
	}
}

func TestAPIDeleteRule(t *testing.T) {
	h, store := setupAPI()

	_ = store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{
			{ID: "r1", Name: "Rule 1", Position: 1, Enabled: true,
				Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/"}},
				Actions:    []Action{{Type: ActionBlock, Status: 403}}},
			{ID: "r2", Name: "Rule 2", Position: 2, Enabled: true,
				Conditions: []Condition{{Field: FieldMethod, Operator: OpEq, Value: "POST"}},
				Actions:    []Action{{Type: ActionBlock, Status: 405}}},
		},
	})

	t.Run("delete one of two", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/", nil)
		req.SetPathValue("domain", "example.com")
		req.SetPathValue("id", "r1")
		w := httptest.NewRecorder()
		h.HandleDeleteRule(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", w.Code)
		}

		rs, ok := store.GetRuleSet("example.com")
		if !ok {
			t.Fatal("rule set should still exist")
		}
		if len(rs.Rules) != 1 {
			t.Errorf("rules = %d, want 1", len(rs.Rules))
		}
	})

	t.Run("delete last rule removes rule set", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/", nil)
		req.SetPathValue("domain", "example.com")
		req.SetPathValue("id", "r2")
		w := httptest.NewRecorder()
		h.HandleDeleteRule(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", w.Code)
		}

		_, ok := store.GetRuleSet("example.com")
		if ok {
			t.Error("rule set should be deleted when last rule removed")
		}
	})

	t.Run("delete nonexistent", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/", nil)
		req.SetPathValue("domain", "example.com")
		req.SetPathValue("id", "nonexistent")
		w := httptest.NewRecorder()
		h.HandleDeleteRule(w, req)

		if w.Code != http.StatusNotFound {
			t.Errorf("status = %d, want 404", w.Code)
		}
	})
}

func TestAPICRUDFlow(t *testing.T) {
	h, store := setupAPI()

	enabled := true
	body, _ := json.Marshal(RuleRequest{
		Name:     "Block bots",
		Position: 1,
		Enabled:  &enabled,
		Conditions: []Condition{
			{Field: "header.User-Agent", Operator: OpContains, Value: "bot"},
		},
		Actions: []Action{{Type: ActionBlock, Status: 403}},
	})
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.SetPathValue("domain", "example.com")
	w := httptest.NewRecorder()
	h.HandleCreateRule(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status = %d", w.Code)
	}

	var created RuleResponse
	_ = json.NewDecoder(w.Body).Decode(&created)

	rs, _ := store.GetRuleSet("example.com")
	if len(rs.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rs.Rules))
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetPathValue("domain", "example.com")
	req.SetPathValue("id", created.ID)
	w = httptest.NewRecorder()
	h.HandleGetRule(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("get: status = %d", w.Code)
	}

	body, _ = json.Marshal(RuleRequest{
		Name:     "Block all bots v2",
		Position: 1,
		Enabled:  &enabled,
		Conditions: []Condition{
			{Field: "header.User-Agent", Operator: OpRegex, Value: `(?i)bot|crawler|spider`},
		},
		Actions: []Action{{Type: ActionBlock, Status: 403, Body: "go away"}},
	})
	req = httptest.NewRequest(http.MethodPut, "/", bytes.NewReader(body))
	req.SetPathValue("domain", "example.com")
	req.SetPathValue("id", created.ID)
	w = httptest.NewRecorder()
	h.HandleUpdateRule(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("update: status = %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/", nil)
	req.SetPathValue("domain", "example.com")
	req.SetPathValue("id", created.ID)
	w = httptest.NewRecorder()
	h.HandleDeleteRule(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("delete: status = %d", w.Code)
	}

	_, ok := store.GetRuleSet("example.com")
	if ok {
		t.Error("rule set should be gone")
	}
}
