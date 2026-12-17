package shield

import (
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Mitigation rule match types.
const (
	MatchASN     = "asn"
	MatchJA4     = "ja4"
	MatchSubnet  = "subnet"
	MatchIP      = "ip"
	MatchCountry = "country"
	MatchUAClass = "ua_class"
)

// Mitigation rule actions (ordered by enforcement severity).
const (
	MitigationDrop      = "drop"
	MitigationRateLimit = "ratelimit"
	MitigationChallenge = "challenge"
	MitigationBumpPoW   = "bump_pow"
)

// MitigationRule represents a dynamic edge mitigation rule (global when Domain
// is empty, or scoped to a single domain) with optional TTL expiration.
type MitigationRule struct {
	ID         string    `json:"id"`
	Domain     string    `json:"domain,omitempty"`
	MatchType  string    `json:"match_type"`
	MatchValue string    `json:"match_value"`
	Action     string    `json:"action"`
	PoWBonus   uint8     `json:"pow_bonus,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	CreatedBy  string    `json:"created_by,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

// MitigationContext supplies extracted request signals for rule matching.
type MitigationContext struct {
	ClientIP string
	Subnet   string
	ASN      string
	JA4      string
	Country  string
	UAClass  string
}

type compiledMitigation struct {
	rule       MitigationRule
	domain     string
	matchType  string
	matchValue string
	prefix     netip.Prefix
	hasPrefix  bool
	severity   int
}

// MitigationStore holds active dynamic mitigation rules in an atomic.Pointer
// slice for lock-free hot-path evaluation.
type MitigationStore struct {
	rules atomic.Pointer[[]compiledMitigation]
}

// NewMitigationStore constructs an empty MitigationStore.
func NewMitigationStore() *MitigationStore {
	s := &MitigationStore{}
	empty := make([]compiledMitigation, 0)
	s.rules.Store(&empty)
	return s
}

func compileMitigation(r MitigationRule) compiledMitigation {
	cm := compiledMitigation{
		rule:       r,
		domain:     strings.ToLower(strings.TrimSpace(r.Domain)),
		matchType:  strings.ToLower(strings.TrimSpace(r.MatchType)),
		matchValue: strings.TrimSpace(r.MatchValue),
		severity:   mitigationSeverity(r.Action),
	}
	switch cm.matchType {
	case MatchASN:
		v := strings.ToUpper(cm.matchValue)
		if v != "" && !strings.HasPrefix(v, "AS") {
			v = "AS" + v
		}
		cm.matchValue = v
	case MatchCountry:
		cm.matchValue = strings.ToUpper(cm.matchValue)
	case MatchUAClass:
		cm.matchValue = strings.ToLower(cm.matchValue)
	case MatchSubnet:
		if p, err := netip.ParsePrefix(cm.matchValue); err == nil {
			cm.prefix = p.Masked()
			cm.hasPrefix = true
			cm.matchValue = cm.prefix.String()
		}
	}
	return cm
}

func mitigationSeverity(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case MitigationDrop:
		return 4
	case MitigationRateLimit:
		return 3
	case MitigationChallenge:
		return 2
	case MitigationBumpPoW:
		return 1
	default:
		return 0
	}
}

// SetRules atomically replaces the entire set of dynamic mitigation rules.
func (s *MitigationStore) SetRules(rules []MitigationRule) {
	if s == nil {
		return
	}
	compiled := make([]compiledMitigation, 0, len(rules))
	for _, r := range rules {
		if r.ID == "" || r.MatchType == "" || r.MatchValue == "" || r.Action == "" {
			continue
		}
		compiled = append(compiled, compileMitigation(r))
	}
	sort.SliceStable(compiled, func(i, j int) bool {
		if compiled[i].severity != compiled[j].severity {
			return compiled[i].severity > compiled[j].severity
		}
		return compiled[i].rule.ID < compiled[j].rule.ID
	})
	s.rules.Store(&compiled)
}

// Upsert inserts or replaces a single mitigation rule by ID.
func (s *MitigationStore) Upsert(rule MitigationRule) {
	if s == nil || rule.ID == "" {
		return
	}
	cm := compileMitigation(rule)
	for {
		old := s.rules.Load()
		next := make([]compiledMitigation, 0, len(*old)+1)
		replaced := false
		for _, cur := range *old {
			if cur.rule.ID == rule.ID {
				next = append(next, cm)
				replaced = true
			} else {
				next = append(next, cur)
			}
		}
		if !replaced {
			next = append(next, cm)
		}
		sort.SliceStable(next, func(i, j int) bool {
			if next[i].severity != next[j].severity {
				return next[i].severity > next[j].severity
			}
			return next[i].rule.ID < next[j].rule.ID
		})
		if s.rules.CompareAndSwap(old, &next) {
			return
		}
	}
}

// Delete removes a mitigation rule by ID, returning true if it existed.
func (s *MitigationStore) Delete(id string) bool {
	if s == nil || id == "" {
		return false
	}
	for {
		old := s.rules.Load()
		found := false
		next := make([]compiledMitigation, 0, len(*old))
		for _, cur := range *old {
			if cur.rule.ID == id {
				found = true
				continue
			}
			next = append(next, cur)
		}
		if !found {
			return false
		}
		if s.rules.CompareAndSwap(old, &next) {
			return true
		}
	}
}

// List returns active rules (filtered by domain when non-empty, including global rules).
func (s *MitigationStore) List(domain string) []MitigationRule {
	if s == nil {
		return nil
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	cur := s.rules.Load()
	out := make([]MitigationRule, 0, len(*cur))
	for _, cm := range *cur {
		if dom != "" && cm.domain != "" && cm.domain != dom {
			continue
		}
		out = append(out, cm.rule)
	}
	return out
}

// PruneExpired drops rules whose ExpiresAt has passed and returns how many were removed.
func (s *MitigationStore) PruneExpired(now time.Time) int {
	if s == nil {
		return 0
	}
	for {
		old := s.rules.Load()
		removed := 0
		next := make([]compiledMitigation, 0, len(*old))
		for _, cm := range *old {
			if !cm.rule.ExpiresAt.IsZero() && !now.Before(cm.rule.ExpiresAt) {
				removed++
				continue
			}
			next = append(next, cm)
		}
		if removed == 0 {
			return 0
		}
		if s.rules.CompareAndSwap(old, &next) {
			return removed
		}
	}
}

// Match returns the highest-severity non-expired MitigationRule matching domain
// and ctx at time now. Zero-lock hot path.
func (s *MitigationStore) Match(domain string, ctx MitigationContext, now time.Time) (MitigationRule, bool) {
	if s == nil {
		return MitigationRule{}, false
	}
	cur := s.rules.Load()
	if len(*cur) == 0 {
		return MitigationRule{}, false
	}

	dom := strings.ToLower(strings.TrimSpace(domain))
	asnNorm := strings.ToUpper(strings.TrimSpace(ctx.ASN))
	if asnNorm != "" && !strings.HasPrefix(asnNorm, "AS") {
		asnNorm = "AS" + asnNorm
	}
	countryNorm := strings.ToUpper(strings.TrimSpace(ctx.Country))
	uaClassNorm := strings.ToLower(strings.TrimSpace(ctx.UAClass))
	var parsedIP netip.Addr
	var parsedIPOK bool

	// Slice is pre-sorted by severity descending, so first match wins!
	for i := range *cur {
		cm := &(*cur)[i]
		if cm.domain != "" && !mitigationDomainMatches(cm.domain, dom) {
			continue
		}
		if !cm.rule.ExpiresAt.IsZero() && !now.Before(cm.rule.ExpiresAt) {
			continue
		}

		matched := false
		switch cm.matchType {
		case MatchASN:
			matched = asnNorm != "" && asnNorm == cm.matchValue
		case MatchJA4:
			matched = ctx.JA4 != "" && ctx.JA4 == cm.matchValue
		case MatchIP:
			matched = ctx.ClientIP != "" && ctx.ClientIP == cm.matchValue
		case MatchCountry:
			matched = countryNorm != "" && countryNorm == cm.matchValue
		case MatchUAClass:
			matched = uaClassNorm != "" && uaClassNorm == cm.matchValue
		case MatchSubnet:
			if ctx.Subnet != "" && ctx.Subnet == cm.matchValue {
				matched = true
			} else if cm.hasPrefix && ctx.ClientIP != "" {
				if !parsedIPOK {
					if a, err := netip.ParseAddr(strings.Trim(ctx.ClientIP, "[]")); err == nil {
						parsedIP = a.Unmap()
						parsedIPOK = true
					}
				}
				if parsedIPOK && cm.prefix.Contains(parsedIP) {
					matched = true
				}
			}
		}

		if matched {
			return cm.rule, true
		}
	}
	return MitigationRule{}, false
}

// mitigationDomainMatches matches exact domains and wildcard "*.parent" rules.
func mitigationDomainMatches(ruleDomain, reqDomain string) bool {
	if ruleDomain == reqDomain {
		return true
	}
	if strings.HasPrefix(ruleDomain, "*.") && len(ruleDomain) > 2 {
		suffix := ruleDomain[1:] // ".parent"
		return len(reqDomain) > len(suffix) && strings.HasSuffix(reqDomain, suffix)
	}
	return false
}
