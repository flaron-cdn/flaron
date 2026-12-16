package aurora

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSimulate(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{
			{
				ID: "block-admin", Name: "Block admin", Position: 1, Enabled: true,
				Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/admin"}},
				Actions:    []Action{{Type: ActionBlock, Status: 403, Body: "forbidden"}},
			},
			{
				ID: "redirect-api", Name: "Redirect old API", Position: 2, Enabled: true,
				Conditions: []Condition{{Field: FieldPath, Operator: OpStartWith, Value: "/api/v1"}},
				Actions:    []Action{{Type: ActionRedirect, URL: "/api/v2", Status: 301}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	t.Run("matching block rule", func(t *testing.T) {
		resp, err := Simulate(store, "example.com", &SimulateRequest{
			Method: "GET",
			Path:   "/admin/users",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !resp.Matched {
			t.Error("expected match")
		}
		if resp.RuleID != "block-admin" {
			t.Errorf("rule = %q, want block-admin", resp.RuleID)
		}
		if resp.Action != ActionBlock {
			t.Errorf("action = %q, want block", resp.Action)
		}
		if resp.EvaluatedRules != 1 {
			t.Errorf("evaluated = %d, want 1", resp.EvaluatedRules)
		}
	})

	t.Run("matching redirect rule", func(t *testing.T) {
		resp, err := Simulate(store, "example.com", &SimulateRequest{
			Method: "GET",
			Path:   "/api/v1/users",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !resp.Matched {
			t.Error("expected match")
		}
		if resp.RuleID != "redirect-api" {
			t.Errorf("rule = %q, want redirect-api", resp.RuleID)
		}
		if resp.Action != ActionRedirect {
			t.Errorf("action = %q, want redirect", resp.Action)
		}
	})

	t.Run("no match", func(t *testing.T) {
		resp, err := Simulate(store, "example.com", &SimulateRequest{
			Method: "GET",
			Path:   "/page",
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Matched {
			t.Error("expected no match")
		}
		if resp.EvaluatedRules != 2 {
			t.Errorf("evaluated = %d, want 2", resp.EvaluatedRules)
		}
	})

	t.Run("unknown domain", func(t *testing.T) {
		resp, err := Simulate(store, "unknown.com", &SimulateRequest{Path: "/"})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Matched {
			t.Error("expected no match for unknown domain")
		}
	})
}

func TestHandleSimulate(t *testing.T) {
	store := NewStore()
	if err := store.SetRuleSet(&RuleSet{
		Domain: "example.com",
		Rules: []*Rule{{
			ID: "r1", Name: "Block", Position: 1, Enabled: true,
			Conditions: []Condition{{Field: FieldPath, Operator: OpEq, Value: "/blocked"}},
			Actions:    []Action{{Type: ActionBlock, Status: 403}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	handler := HandleSimulate(store)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/domains/{domain}/auroras/simulate", handler)

	t.Run("valid simulation", func(t *testing.T) {
		body, _ := json.Marshal(SimulateRequest{Method: "GET", Path: "/blocked"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/domains/example.com/auroras/simulate", bytes.NewReader(body))
		req.SetPathValue("domain", "example.com")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", w.Code)
		}

		var resp SimulateResponse
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if !resp.Matched {
			t.Error("expected match")
		}
		if resp.EvaluationTimeUS < 0 {
			t.Error("evaluation time should be non-negative")
		}
	})

	t.Run("missing path", func(t *testing.T) {
		body, _ := json.Marshal(SimulateRequest{Method: "GET"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/domains/example.com/auroras/simulate", bytes.NewReader(body))
		req.SetPathValue("domain", "example.com")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", w.Code)
		}
	})

	t.Run("missing domain", func(t *testing.T) {
		body, _ := json.Marshal(SimulateRequest{Path: "/"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/domains//auroras/simulate", bytes.NewReader(body))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", w.Code)
		}
	})
}
