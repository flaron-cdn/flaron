package aurora

import (
	"fmt"
	"sync/atomic"
)

// Store holds all Aurora rule sets and maps, using atomic.Pointer for
// zero-lock reads on the hot path. Writes happen only via Raft FSM Apply.
type Store struct {
	ruleSets atomic.Pointer[map[string]*RuleSet]
	maps     atomic.Pointer[map[string]map[string]*AuroraMap]
}

// NewStore creates an empty Aurora store.
func NewStore() *Store {
	s := &Store{}
	empty := make(map[string]*RuleSet)
	s.ruleSets.Store(&empty)
	emptyMaps := make(map[string]map[string]*AuroraMap)
	s.maps.Store(&emptyMaps)
	return s
}

// GetRuleSet returns the compiled rule set for a domain. Zero-lock read.
func (s *Store) GetRuleSet(domain string) (*RuleSet, bool) {
	m := s.ruleSets.Load()
	rs, ok := (*m)[domain]
	return rs, ok
}

// ListRuleSets returns all rule sets. Used for snapshots and admin API.
func (s *Store) ListRuleSets() map[string]*RuleSet {
	return *s.ruleSets.Load()
}

// SetRuleSet adds or replaces a rule set for a domain.
// Compiles all conditions before storing. Called from FSM Apply.
func (s *Store) SetRuleSet(rs *RuleSet) error {
	if err := CompileRuleSet(rs); err != nil {
		return fmt.Errorf("compile rule set for %q: %w", rs.Domain, err)
	}

	for {
		old := s.ruleSets.Load()
		newMap := make(map[string]*RuleSet, len(*old)+1)
		for k, v := range *old {
			newMap[k] = v
		}
		newMap[rs.Domain] = rs
		if s.ruleSets.CompareAndSwap(old, &newMap) {
			return nil
		}
	}
}

// DeleteRuleSet removes all rules for a domain. Called from FSM Apply.
func (s *Store) DeleteRuleSet(domain string) {
	for {
		old := s.ruleSets.Load()
		if _, ok := (*old)[domain]; !ok {
			return
		}
		newMap := make(map[string]*RuleSet, len(*old))
		for k, v := range *old {
			if k != domain {
				newMap[k] = v
			}
		}
		if s.ruleSets.CompareAndSwap(old, &newMap) {
			return
		}
	}
}

// GetMaps returns all maps for a domain. Zero-lock read.
func (s *Store) GetMaps(domain string) map[string]*AuroraMap {
	m := s.maps.Load()
	return (*m)[domain]
}

// SetMap adds or replaces a map for a domain. Called from FSM Apply.
func (s *Store) SetMap(am *AuroraMap) {
	for {
		old := s.maps.Load()
		newOuter := make(map[string]map[string]*AuroraMap, len(*old)+1)
		for k, v := range *old {
			newOuter[k] = v
		}
		domainMaps, ok := newOuter[am.Domain]
		if !ok {
			domainMaps = make(map[string]*AuroraMap)
		} else {
			cp := make(map[string]*AuroraMap, len(domainMaps)+1)
			for k, v := range domainMaps {
				cp[k] = v
			}
			domainMaps = cp
		}
		domainMaps[am.Name] = am
		newOuter[am.Domain] = domainMaps
		if s.maps.CompareAndSwap(old, &newOuter) {
			return
		}
	}
}

// DeleteMap removes a map from a domain. Called from FSM Apply.
func (s *Store) DeleteMap(domain, name string) {
	for {
		old := s.maps.Load()
		domainMaps, ok := (*old)[domain]
		if !ok {
			return
		}
		if _, ok := domainMaps[name]; !ok {
			return
		}
		newOuter := make(map[string]map[string]*AuroraMap, len(*old))
		for k, v := range *old {
			newOuter[k] = v
		}
		cp := make(map[string]*AuroraMap, len(domainMaps))
		for k, v := range domainMaps {
			if k != name {
				cp[k] = v
			}
		}
		if len(cp) == 0 {
			delete(newOuter, domain)
		} else {
			newOuter[domain] = cp
		}
		if s.maps.CompareAndSwap(old, &newOuter) {
			return
		}
	}
}

// DeleteAllForDomain removes all rules and maps for a domain.
func (s *Store) DeleteAllForDomain(domain string) {
	s.DeleteRuleSet(domain)
	for {
		old := s.maps.Load()
		if _, ok := (*old)[domain]; !ok {
			return
		}
		newOuter := make(map[string]map[string]*AuroraMap, len(*old))
		for k, v := range *old {
			if k != domain {
				newOuter[k] = v
			}
		}
		if s.maps.CompareAndSwap(old, &newOuter) {
			return
		}
	}
}

// ListMaps returns all maps. Used for snapshots.
func (s *Store) ListMaps() map[string]map[string]*AuroraMap {
	return *s.maps.Load()
}
