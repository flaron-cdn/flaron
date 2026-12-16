package aurora

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"
)

// SimulateRequest is the input for testing a rule set against a synthetic request.
type SimulateRequest struct {
	Method    string            `json:"method"`
	Path      string            `json:"path"`
	Headers   map[string]string `json:"headers,omitempty"`
	IP        string            `json:"ip,omitempty"`
	Country   string            `json:"country,omitempty"`
	Continent string            `json:"continent,omitempty"`
}

// SimulateResponse is the output of a rule simulation.
type SimulateResponse struct {
	Matched          bool       `json:"matched"`
	RuleID           string     `json:"rule_id,omitempty"`
	RuleName         string     `json:"rule_name,omitempty"`
	Action           ActionType `json:"action,omitempty"`
	ActionParams     *Action    `json:"action_params,omitempty"`
	EvaluatedRules   int        `json:"evaluated_rules"`
	EvaluationTimeUS int64      `json:"evaluation_time_us"`
	NonTerminal      []Action   `json:"non_terminal_actions,omitempty"`
}

// Simulate evaluates a synthetic request against a domain's rule set.
func Simulate(store *Store, domain string, req *SimulateRequest) (*SimulateResponse, error) {
	rs, ok := store.GetRuleSet(domain)
	if !ok {
		return &SimulateResponse{}, nil
	}

	method := req.Method
	if method == "" {
		method = http.MethodGet
	}

	url := fmt.Sprintf("https://%s%s", domain, req.Path)
	httpReq := httptest.NewRequest(method, url, nil)

	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	if req.IP != "" {
		httpReq.RemoteAddr = req.IP + ":0"
	}

	ctx := &EvalContext{
		Request:   httpReq,
		Country:   req.Country,
		Continent: req.Continent,
		Maps:      store.GetMaps(domain),
		TimeHour:  time.Now().UTC().Hour(),
		Weekday:   int(time.Now().UTC().Weekday()),
	}

	start := time.Now()
	result := Evaluate(rs, ctx)
	elapsed := time.Since(start)

	resp := &SimulateResponse{
		Matched:          result.Matched,
		RuleID:           result.RuleID,
		RuleName:         result.RuleName,
		EvaluatedRules:   result.RulesEvaluated,
		EvaluationTimeUS: elapsed.Microseconds(),
		NonTerminal:      result.NonTerminalActions,
	}

	if result.TerminalAction != nil {
		resp.Action = result.TerminalAction.Type
		resp.ActionParams = result.TerminalAction
	}

	return resp, nil
}

// HandleSimulate returns an http.HandlerFunc for the simulate endpoint.
// Expects domain as a path parameter.
func HandleSimulate(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		domain := r.PathValue("domain")
		if domain == "" {
			writeSimError(w, http.StatusBadRequest, "domain required")
			return
		}

		var req SimulateRequest
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeSimError(w, http.StatusBadRequest, "invalid json")
			return
		}

		if req.Path == "" {
			writeSimError(w, http.StatusBadRequest, "path required")
			return
		}

		resp, err := Simulate(store, domain, &req)
		if err != nil {
			writeSimError(w, http.StatusInternalServerError, err.Error())
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}
}

func writeSimError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
