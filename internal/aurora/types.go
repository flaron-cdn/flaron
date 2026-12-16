package aurora

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Field identifies what part of the request a condition matches against.
type Field string

const (
	FieldPath      Field = "path"
	FieldMethod    Field = "method"
	FieldHost      Field = "host"
	FieldScheme    Field = "scheme"
	FieldQuery     Field = "query"
	FieldURI       Field = "uri"
	FieldIP        Field = "ip"
	FieldCountry   Field = "country"
	FieldContinent Field = "continent"
	FieldTLSVer    Field = "tls_version"
	FieldTimeHour  Field = "time.hour"
	FieldWeekday   Field = "time.weekday"
)

const (
	fieldPrefixQuery    = "query."
	fieldPrefixHeader   = "header."
	fieldPrefixCookie   = "cookie."
	fieldPrefixMap      = "map."
	fieldPrefixJWT      = "jwt."
	fieldPrefixSession  = "session."
	fieldPrefixCtx      = "ctx."
	fieldPrefixKV       = "kv."
	fieldPrefixSecret   = "secret."
	fieldPrefixBodyJSON = "body.json."
)

// Operator defines how a condition compares the field value.
type Operator string

const (
	OpEq        Operator = "eq"
	OpNe        Operator = "ne"
	OpContains  Operator = "contains"
	OpStartWith Operator = "starts_with"
	OpEndsWith  Operator = "ends_with"
	OpRegex     Operator = "regex"
	OpIn        Operator = "in"
	OpNotIn     Operator = "not_in"
	OpGt        Operator = "gt"
	OpGte       Operator = "gte"
	OpLt        Operator = "lt"
	OpLte       Operator = "lte"
	OpCIDR      Operator = "cidr"
	OpExists    Operator = "exists"
	OpNotExists Operator = "not_exists"
	OpMapLookup Operator = "map_lookup"
)

// ActionType defines what a matched rule does.
type ActionType string

const (
	ActionRedirect         ActionType = "redirect"
	ActionRewrite          ActionType = "rewrite"
	ActionSetHeader        ActionType = "set_header"
	ActionSetRequestHeader ActionType = "set_request_header"
	ActionRemoveHeader     ActionType = "remove_header"
	ActionBlock            ActionType = "block"
	ActionRespond          ActionType = "respond"
	ActionRoute            ActionType = "route"
	ActionSignJWT          ActionType = "sign_jwt"
	ActionComputeHMAC      ActionType = "compute_hmac"
	ActionHash             ActionType = "hash"
	ActionDecodeJSON       ActionType = "decode_json"
	ActionSetCookie        ActionType = "set_cookie"
	ActionEncryptAES       ActionType = "encrypt_aes"
	ActionDecryptAES       ActionType = "decrypt_aes"
	ActionRandomBytes      ActionType = "random_bytes"
	ActionBase64Encode     ActionType = "base64_encode"
	ActionBase64Decode     ActionType = "base64_decode"
	ActionBase32Encode     ActionType = "base32_encode"
	ActionBase32Decode     ActionType = "base32_decode"
	ActionBase36Encode     ActionType = "base36_encode"
	ActionBase36Decode     ActionType = "base36_decode"
	ActionBase62Encode     ActionType = "base62_encode"
	ActionBase62Decode     ActionType = "base62_decode"
	ActionHexEncode        ActionType = "hex_encode"
	ActionHexDecode        ActionType = "hex_decode"
	ActionURLEncode        ActionType = "url_encode"
	ActionURLDecode        ActionType = "url_decode"
	ActionUUID             ActionType = "uuid"
	ActionULID             ActionType = "ulid"
	ActionSnowflake        ActionType = "snowflake"
	ActionNanoid           ActionType = "nanoid"
	ActionKSUID            ActionType = "ksuid"
	ActionTimestamp        ActionType = "timestamp"
)

// Condition represents a single match clause in a rule.
type Condition struct {
	Field    Field    `json:"field"`
	Operator Operator `json:"operator"`
	Value    string   `json:"value"`
	Negate   bool     `json:"negate,omitempty"`

	// Pre-compiled at load time — not serialized.
	compiledRegex  *regexp.Regexp
	compiledCIDRs  []*net.IPNet
	compiledInSet  map[string]struct{}
	compiledNumVal float64
	numValParsed   bool
}

// Action represents an operation to perform when a rule matches.
type Action struct {
	Type        ActionType        `json:"type"`
	URL         string            `json:"url,omitempty"`
	Status      int               `json:"status,omitempty"`
	Path        string            `json:"path,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	HeaderNames []string          `json:"header_names,omitempty"`
	Body        string            `json:"body,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Target      string            `json:"target,omitempty"`

	// Fields for crypto/encoding/ID actions.
	Input     string            `json:"input,omitempty"`      // input value or field reference (e.g. "{{header.Authorization}}")
	Output    string            `json:"output,omitempty"`     // ctx var name to store result
	SecretKey string            `json:"secret_key,omitempty"` // domain secret key name
	Algorithm string            `json:"algorithm,omitempty"`  // hash/jwt/encoding algorithm
	Claims    map[string]string `json:"claims,omitempty"`     // JWT claims
	Config    map[string]string `json:"config,omitempty"`     // generic config (cookie attrs, encoding variant, etc.)
	Length    int               `json:"length,omitempty"`     // byte count for random_bytes, length for nanoid
}

// IsTerminal returns true if this action type stops further rule evaluation
// and returns a response directly.
func (a *Action) IsTerminal() bool {
	switch a.Type {
	case ActionRedirect, ActionBlock, ActionRespond, ActionRoute:
		return true
	default:
		return false
	}
}

// Rule is a single Aurora rule with conditions and actions.
type Rule struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Position   int32       `json:"position"`
	Enabled    bool        `json:"enabled"`
	Conditions []Condition `json:"conditions"`
	Actions    []Action    `json:"actions"`
}

// RuleSet holds all rules for a single domain, sorted by position.
type RuleSet struct {
	Domain string  `json:"domain"`
	Rules  []*Rule `json:"rules"`
}

// SortByPosition sorts rules in ascending position order.
func (rs *RuleSet) SortByPosition() {
	sort.Slice(rs.Rules, func(i, j int) bool {
		return rs.Rules[i].Position < rs.Rules[j].Position
	})
}

// AuroraMap is a named lookup table for O(1) membership checks.
type AuroraMap struct {
	ID      string            `json:"id"`
	Domain  string            `json:"domain"`
	Name    string            `json:"name"`
	Entries map[string]string `json:"entries"`
}

// Compile pre-processes condition fields that benefit from up-front parsing:
// regex compilation, CIDR parsing, in-set building, numeric conversion.
// Call this once at rule load time, not per request.
func (c *Condition) Compile() error {
	switch c.Operator {
	case OpRegex:
		re, err := regexp.Compile(c.Value)
		if err != nil {
			return fmt.Errorf("compile regex %q: %w", c.Value, err)
		}
		c.compiledRegex = re

	case OpCIDR:
		parts := strings.Split(c.Value, ",")
		c.compiledCIDRs = make([]*net.IPNet, 0, len(parts))
		for _, cidr := range parts {
			_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
			if err != nil {
				return fmt.Errorf("parse CIDR %q: %w", cidr, err)
			}
			c.compiledCIDRs = append(c.compiledCIDRs, ipNet)
		}

	case OpIn, OpNotIn:
		parts := strings.Split(c.Value, ",")
		c.compiledInSet = make(map[string]struct{}, len(parts))
		for _, p := range parts {
			c.compiledInSet[strings.TrimSpace(p)] = struct{}{}
		}

	case OpGt, OpGte, OpLt, OpLte:
		v, err := strconv.ParseFloat(c.Value, 64)
		if err != nil {
			return fmt.Errorf("parse numeric value %q: %w", c.Value, err)
		}
		c.compiledNumVal = v
		c.numValParsed = true
	}

	return nil
}

// CompileRule compiles all conditions in a rule and validates every action
// whose shape is known at load time. Action validation rejects malformed
// route targets and, for Flaron v1.0, any storage:// target with
// ErrRouteTargetStorageUnavailable so operators get an immediate, actionable
// error instead of a runtime surprise.
func CompileRule(r *Rule) error {
	for i := range r.Conditions {
		if err := r.Conditions[i].Compile(); err != nil {
			return fmt.Errorf("rule %q condition %d: %w", r.ID, i, err)
		}
	}
	for i := range r.Actions {
		if r.Actions[i].Type == ActionRoute {
			if err := ValidateRouteTarget(r.Actions[i].Target); err != nil {
				return fmt.Errorf("rule %q action %d: %w", r.ID, i, err)
			}
		}
	}
	return nil
}

// CompileRuleSet compiles all rules, sorts by position.
func CompileRuleSet(rs *RuleSet) error {
	for _, r := range rs.Rules {
		if err := CompileRule(r); err != nil {
			return err
		}
	}
	rs.SortByPosition()
	return nil
}
