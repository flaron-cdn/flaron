package aurora

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

// Proposer abstracts the Raft apply interface for Aurora CRUD.
type Proposer interface {
	ProposeAuroraRuleSet(rs *RuleSet) error
	ProposeAuroraDelete(domain, ruleID string) error
}

// APIHandler provides admin CRUD endpoints for Aurora rules.
type APIHandler struct {
	store    *Store
	proposer Proposer
}

// NewAPIHandler creates an API handler for Aurora rule management.
func NewAPIHandler(store *Store, proposer Proposer) *APIHandler {
	return &APIHandler{store: store, proposer: proposer}
}

// --- Request/Response types ---

// RuleRequest is the JSON input for creating/updating a rule.
type RuleRequest struct {
	Name       string      `json:"name"`
	Position   int32       `json:"position"`
	Enabled    *bool       `json:"enabled,omitempty"`
	Conditions []Condition `json:"conditions"`
	Actions    []Action    `json:"actions"`
}

// RuleResponse is the JSON output for a rule.
type RuleResponse struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Position   int32       `json:"position"`
	Enabled    bool        `json:"enabled"`
	Conditions []Condition `json:"conditions"`
	Actions    []Action    `json:"actions"`
	Domain     string      `json:"domain"`
}

func ruleToResponse(r *Rule, domain string) RuleResponse {
	return RuleResponse{
		ID:         r.ID,
		Name:       r.Name,
		Position:   r.Position,
		Enabled:    r.Enabled,
		Conditions: r.Conditions,
		Actions:    r.Actions,
		Domain:     domain,
	}
}

// --- Handlers ---

// HandleListRules returns all rules for a domain.
func (h *APIHandler) HandleListRules(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeAPIError(w, http.StatusBadRequest, "domain required")
		return
	}

	rs, ok := h.store.GetRuleSet(domain)
	if !ok {
		writeAPIJSON(w, http.StatusOK, []RuleResponse{})
		return
	}

	result := make([]RuleResponse, 0, len(rs.Rules))
	for _, rule := range rs.Rules {
		result = append(result, ruleToResponse(rule, domain))
	}
	writeAPIJSON(w, http.StatusOK, result)
}

// HandleGetRule returns a single rule.
func (h *APIHandler) HandleGetRule(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	ruleID := r.PathValue("id")

	rule, ok := h.findRule(domain, ruleID)
	if !ok {
		writeAPIError(w, http.StatusNotFound, "rule not found")
		return
	}

	writeAPIJSON(w, http.StatusOK, ruleToResponse(rule, domain))
}

// HandleCreateRule creates a new rule for a domain.
func (h *APIHandler) HandleCreateRule(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeAPIError(w, http.StatusBadRequest, "domain required")
		return
	}

	var req RuleRequest
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if err := validateRuleRequest(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	rule := &Rule{
		ID:         generateID(),
		Name:       req.Name,
		Position:   req.Position,
		Enabled:    enabled,
		Conditions: req.Conditions,
		Actions:    req.Actions,
	}

	if err := CompileRule(rule); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	rs := h.getOrCreateRuleSet(domain)
	rs.Rules = append(rs.Rules, rule)
	rs.SortByPosition()

	if err := h.proposer.ProposeAuroraRuleSet(rs); err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeAPIJSON(w, http.StatusCreated, ruleToResponse(rule, domain))
}

// HandleUpdateRule updates an existing rule.
func (h *APIHandler) HandleUpdateRule(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	ruleID := r.PathValue("id")

	if _, ok := h.findRule(domain, ruleID); !ok {
		writeAPIError(w, http.StatusNotFound, "rule not found")
		return
	}

	var req RuleRequest
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if err := validateRuleRequest(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	updated := &Rule{
		ID:         ruleID,
		Name:       req.Name,
		Position:   req.Position,
		Enabled:    enabled,
		Conditions: req.Conditions,
		Actions:    req.Actions,
	}

	if err := CompileRule(updated); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	rs := h.getOrCreateRuleSet(domain)
	for i, rule := range rs.Rules {
		if rule.ID == ruleID {
			rs.Rules[i] = updated
			break
		}
	}
	rs.SortByPosition()

	if err := h.proposer.ProposeAuroraRuleSet(rs); err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeAPIJSON(w, http.StatusOK, ruleToResponse(updated, domain))
}

// HandleDeleteRule deletes a rule from a domain.
func (h *APIHandler) HandleDeleteRule(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	ruleID := r.PathValue("id")

	rs, ok := h.store.GetRuleSet(domain)
	if !ok {
		writeAPIError(w, http.StatusNotFound, "rule not found")
		return
	}

	found := false
	newRules := make([]*Rule, 0, len(rs.Rules))
	for _, rule := range rs.Rules {
		if rule.ID == ruleID {
			found = true
			continue
		}
		newRules = append(newRules, rule)
	}

	if !found {
		writeAPIError(w, http.StatusNotFound, "rule not found")
		return
	}

	if len(newRules) == 0 {
		if err := h.proposer.ProposeAuroraDelete(domain, ""); err != nil {
			writeAPIError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		updated := &RuleSet{Domain: domain, Rules: newRules}
		if err := h.proposer.ProposeAuroraRuleSet(updated); err != nil {
			writeAPIError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	writeAPIJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- Helpers ---

func (h *APIHandler) findRule(domain, ruleID string) (*Rule, bool) {
	rs, ok := h.store.GetRuleSet(domain)
	if !ok {
		return nil, false
	}
	for _, rule := range rs.Rules {
		if rule.ID == ruleID {
			return rule, true
		}
	}
	return nil, false
}

func (h *APIHandler) getOrCreateRuleSet(domain string) *RuleSet {
	rs, ok := h.store.GetRuleSet(domain)
	if !ok {
		return &RuleSet{Domain: domain}
	}
	cp := &RuleSet{
		Domain: rs.Domain,
		Rules:  make([]*Rule, len(rs.Rules)),
	}
	copy(cp.Rules, rs.Rules)
	return cp
}

func validateRuleRequest(req *RuleRequest) error {
	if req.Name == "" {
		return errMissing("name")
	}
	if len(req.Conditions) == 0 {
		return errMissing("conditions")
	}
	if len(req.Actions) == 0 {
		return errMissing("actions")
	}
	return nil
}

type validationError struct {
	field string
}

func (e *validationError) Error() string {
	return e.field + " is required"
}

func errMissing(field string) error {
	return &validationError{field: field}
}

func generateID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return hex.EncodeToString([]byte(time.Now().String()))
	}
	return hex.EncodeToString(b)
}

func writeAPIJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeAPIJSON(w, status, map[string]string{"error": msg})
}
