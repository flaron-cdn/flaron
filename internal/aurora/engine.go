package aurora

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/flaron-cdn/flaron/internal/secrets"
)

// EvalContext carries per-request data needed for field resolution.
// Allocated per-request, never shared between goroutines.
type EvalContext struct {
	Request   *http.Request
	Country   string
	Continent string
	Maps      map[string]*AuroraMap
	TimeHour  int
	Weekday   int
	Secrets   secrets.Reader
	Vars      map[string]string // populated by actions (sign_jwt, hash, etc.)
	BodyJSON  map[string]any    // parsed JSON body for body.json.* resolution
	Domain    string            // current domain (for secret lookups)
}

// EvalResult describes what happened when rules were evaluated.
type EvalResult struct {
	Matched            bool
	RuleID             string
	RuleName           string
	NonTerminalActions []Action
	TerminalAction     *Action
	RulesEvaluated     int
}

// Evaluate runs the rule set against the request context.
// First-match-wins: the first rule whose conditions all match is executed.
func Evaluate(rs *RuleSet, ctx *EvalContext) EvalResult {
	result := EvalResult{}
	if rs == nil || len(rs.Rules) == 0 {
		return result
	}

	for _, rule := range rs.Rules {
		result.RulesEvaluated++

		rr := EvaluateRule(rule, ctx)
		if !rr.Matched {
			continue
		}

		result.Matched = true
		result.RuleID = rule.ID
		result.RuleName = rule.Name
		result.NonTerminalActions = rr.NonTerminalActions
		result.TerminalAction = rr.TerminalAction
		return result
	}

	return result
}

// RuleResult is the outcome of evaluating a single rule.
type RuleResult struct {
	Matched            bool
	NonTerminalActions []Action
	TerminalAction     *Action
}

// EvaluateRule checks all conditions (AND) and collects actions.
func EvaluateRule(rule *Rule, ctx *EvalContext) RuleResult {
	if !rule.Enabled {
		return RuleResult{}
	}

	for i := range rule.Conditions {
		cond := &rule.Conditions[i]
		var fieldVal string

		if cond.Operator == OpMapLookup {
			fieldVal = resolveField(ctx, cond.Field)
			if !evaluateMapLookup(cond, fieldVal, ctx.Maps) {
				return RuleResult{}
			}
			continue
		}

		fieldVal = resolveField(ctx, cond.Field)
		if !evaluateCondition(cond, fieldVal) {
			return RuleResult{}
		}
	}

	var nonTerminal []Action
	var terminal *Action
	for i := range rule.Actions {
		a := &rule.Actions[i]
		if a.IsTerminal() {
			terminal = a
			break
		}
		nonTerminal = append(nonTerminal, *a)
	}

	return RuleResult{
		Matched:            true,
		NonTerminalActions: nonTerminal,
		TerminalAction:     terminal,
	}
}

// resolveField extracts the field value from the request context.
func resolveField(ctx *EvalContext, field Field) string {
	switch field {
	case FieldPath:
		return ctx.Request.URL.Path
	case FieldMethod:
		return ctx.Request.Method
	case FieldHost:
		return ctx.Request.Host
	case FieldScheme:
		if ctx.Request.TLS != nil {
			return "https"
		}
		return ctx.Request.URL.Scheme
	case FieldQuery:
		return ctx.Request.URL.RawQuery
	case FieldURI:
		u := ctx.Request.URL.Path
		if ctx.Request.URL.RawQuery != "" {
			u += "?" + ctx.Request.URL.RawQuery
		}
		return u
	case FieldIP:
		return clientIP(ctx.Request)
	case FieldCountry:
		return ctx.Country
	case FieldContinent:
		return ctx.Continent
	case FieldTLSVer:
		if ctx.Request.TLS != nil {
			return tlsVersionString(ctx.Request.TLS.Version)
		}
		return ""
	case FieldTimeHour:
		return strconv.Itoa(ctx.TimeHour)
	case FieldWeekday:
		return strconv.Itoa(ctx.Weekday)
	default:
		return resolveFieldByPrefix(ctx, string(field))
	}
}

func resolveFieldByPrefix(ctx *EvalContext, f string) string {
	if strings.HasPrefix(f, fieldPrefixHeader) {
		return ctx.Request.Header.Get(f[len(fieldPrefixHeader):])
	}
	if strings.HasPrefix(f, fieldPrefixQuery) {
		return ctx.Request.URL.Query().Get(f[len(fieldPrefixQuery):])
	}
	if strings.HasPrefix(f, fieldPrefixCookie) {
		c, err := ctx.Request.Cookie(f[len(fieldPrefixCookie):])
		if err != nil {
			return ""
		}
		return c.Value
	}
	if strings.HasPrefix(f, fieldPrefixMap) {
		return resolveMapField(ctx, f)
	}
	if strings.HasPrefix(f, fieldPrefixSecret) {
		if ctx.Secrets == nil {
			return ""
		}
		v, _ := ctx.Secrets.GetSecret(ctx.Domain, f[len(fieldPrefixSecret):])
		return v
	}
	if strings.HasPrefix(f, fieldPrefixCtx) {
		if ctx.Vars == nil {
			return ""
		}
		return ctx.Vars[f[len(fieldPrefixCtx):]]
	}
	if strings.HasPrefix(f, fieldPrefixBodyJSON) {
		return resolveBodyJSONField(ctx, f[len(fieldPrefixBodyJSON):])
	}
	return ""
}

// resolveBodyJSONField traverses parsed JSON body using dot-path notation.
func resolveBodyJSONField(ctx *EvalContext, path string) string {
	if ctx.BodyJSON == nil {
		return ""
	}
	return resolveJSONPath(ctx.BodyJSON, path)
}

func resolveJSONPath(data map[string]any, path string) string {
	parts := strings.Split(path, ".")
	var current any = data

	for _, part := range parts {
		switch v := current.(type) {
		case map[string]any:
			current = v[part]
		default:
			return ""
		}
	}

	switch v := current.(type) {
	case string:
		return v
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	case nil:
		return ""
	default:
		return ""
	}
}

// resolveMapField handles "map.<map_name>.<key>" field resolution.
func resolveMapField(ctx *EvalContext, field string) string {
	if ctx.Maps == nil {
		return ""
	}
	rest := field[len(fieldPrefixMap):]
	dot := strings.IndexByte(rest, '.')
	if dot < 0 {
		return ""
	}
	mapName := rest[:dot]
	key := rest[dot+1:]
	m, ok := ctx.Maps[mapName]
	if !ok {
		return ""
	}
	return m.Entries[key]
}

// evaluateCondition checks a single condition against a resolved field value.
func evaluateCondition(c *Condition, fieldVal string) bool {
	result := evaluateOp(c, fieldVal)
	if c.Negate {
		return !result
	}
	return result
}

func evaluateOp(c *Condition, fieldVal string) bool {
	switch c.Operator {
	case OpEq, OpNe, OpContains, OpStartWith, OpEndsWith:
		return evaluateStringOp(c.Operator, fieldVal, c.Value)
	case OpRegex:
		return c.compiledRegex != nil && c.compiledRegex.MatchString(fieldVal)
	case OpIn, OpNotIn:
		return evaluateSetOp(c.Operator, fieldVal, c.compiledInSet)
	case OpGt, OpGte, OpLt, OpLte:
		return evaluateNumeric(c, fieldVal)
	case OpCIDR:
		return evaluateCIDR(c, fieldVal)
	case OpExists:
		return fieldVal != ""
	case OpNotExists:
		return fieldVal == ""
	default:
		return false
	}
}

func evaluateStringOp(op Operator, fieldVal, value string) bool {
	switch op {
	case OpEq:
		return fieldVal == value
	case OpNe:
		return fieldVal != value
	case OpContains:
		return strings.Contains(fieldVal, value)
	case OpStartWith:
		return strings.HasPrefix(fieldVal, value)
	case OpEndsWith:
		return strings.HasSuffix(fieldVal, value)
	default:
		return false
	}
}

func evaluateSetOp(op Operator, fieldVal string, inSet map[string]struct{}) bool {
	if inSet == nil {
		return op == OpNotIn
	}
	_, found := inSet[fieldVal]
	if op == OpNotIn {
		return !found
	}
	return found
}

func evaluateNumeric(c *Condition, fieldVal string) bool {
	if !c.numValParsed {
		return false
	}
	fv, err := strconv.ParseFloat(fieldVal, 64)
	if err != nil {
		return false
	}
	switch c.Operator {
	case OpGt:
		return fv > c.compiledNumVal
	case OpGte:
		return fv >= c.compiledNumVal
	case OpLt:
		return fv < c.compiledNumVal
	case OpLte:
		return fv <= c.compiledNumVal
	default:
		return false
	}
}

func evaluateCIDR(c *Condition, fieldVal string) bool {
	if len(c.compiledCIDRs) == 0 {
		return false
	}
	ip := net.ParseIP(fieldVal)
	if ip == nil {
		return false
	}
	for _, cidr := range c.compiledCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// evaluateMapLookup checks if the field value exists as a key in the named map.
func evaluateMapLookup(c *Condition, fieldVal string, maps map[string]*AuroraMap) bool {
	found := false
	if maps != nil {
		if m, ok := maps[c.Value]; ok {
			_, found = m.Entries[fieldVal]
		}
	}
	if c.Negate {
		return !found
	}
	return found
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func tlsVersionString(v uint16) string {
	switch v {
	case 0x0300:
		return "3.0"
	case 0x0301:
		return "1.0"
	case 0x0302:
		return "1.1"
	case 0x0303:
		return "1.2"
	case 0x0304:
		return "1.3"
	default:
		return ""
	}
}
