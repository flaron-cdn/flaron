package config

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"google.golang.org/protobuf/proto"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// Canonical sovereignty resolution sources returned by ResolveEffectiveSovereignty.
const (
	SovereigntySourceDomain             = "domain"
	SovereigntySourceDomainGroup        = "domain_group"
	SovereigntySourceLegacyAllowedEdges = "legacy_allowed_edges"
	SovereigntySourceZone               = "zone"
	SovereigntySourceZoneGroup          = "zone_group"
	SovereigntySourceGlobal             = "global"
	SovereigntySourceUnrestricted       = "unrestricted"
	SovereigntySourceCustom             = "custom"
	SovereigntySourceOnionService       = "onion_service"
	SovereigntySourceOnionGroup         = "onion_group"
	SovereigntySourceHaloRealm          = "halo_realm"
	SovereigntySourceHaloGroup          = "halo_group"
)

// DefaultBlockedHTTPStatus is returned when an excluded PoP receives direct HTTP traffic.
const DefaultBlockedHTTPStatus = 451

var validContinents = map[string]struct{}{
	"AF": {},
	"AN": {},
	"AS": {},
	"EU": {},
	"NA": {},
	"OC": {},
	"SA": {},
}

// EffectiveSovereignty represents the resolved jurisdiction policy for a domain or zone.
type EffectiveSovereignty struct {
	Source      string
	SourceLabel string
	GroupID     string
	GroupName   string
	Policy      *pb.EdgeSovereigntyPolicy
}

// IsRestricted returns true when the effective policy enforces ALLOW or DENY filtering.
func (e EffectiveSovereignty) IsRestricted() bool {
	if e.Policy == nil {
		return false
	}
	return e.Policy.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW ||
		e.Policy.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY
}

// StrictCertResidency returns true when TLS private keys must never reside on excluded PoPs.
func (e EffectiveSovereignty) StrictCertResidency() bool {
	return e.IsRestricted() && e.Policy.StrictCertResidency
}

// StrictCacheResidency returns true when RAM/Comet/Nebula caches must never reside on excluded PoPs.
func (e EffectiveSovereignty) StrictCacheResidency() bool {
	return e.IsRestricted() && e.Policy.StrictCacheResidency
}

// BlockedHTTPStatus returns the HTTP status code to serve on excluded PoPs (default 451).
func (e EffectiveSovereignty) BlockedHTTPStatus() int {
	if e.Policy != nil && e.Policy.BlockedHttpStatus >= 400 && e.Policy.BlockedHttpStatus <= 499 {
		return int(e.Policy.BlockedHttpStatus)
	}
	return DefaultBlockedHTTPStatus
}

// FleetNodeEvaluation captures a single edge node's compliance outcome under a policy.
type FleetNodeEvaluation struct {
	ID        string
	Location  string
	Country   string
	Continent string
	Healthy   bool
	Allowed   bool
	Reason    string
}

// FleetEvaluation summarizes fleet compliance for a sovereignty policy.
type FleetEvaluation struct {
	Compliant               []FleetNodeEvaluation
	Excluded                []FleetNodeEvaluation
	CompliantCount          int
	ExcludedCount           int
	HealthyCompliantCount   int
	TotalNodes              int
	UnknownGeoExcludedCount int
}

// NormalizeSovereigntyDomain strips ports, trailing dots, whitespace, and lowercases host/domain names.
func NormalizeSovereigntyDomain(host string) string {
	norm := strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(norm); err == nil {
		norm = h
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(norm)), ".")
}

// NormalizeSovereigntyPolicy returns a cloned, canonicalized EdgeSovereigntyPolicy
// (deduplicated/uppercased ISO-2 countries & continents, trimmed/deduplicated node IDs).
func NormalizeSovereigntyPolicy(p *pb.EdgeSovereigntyPolicy) *pb.EdgeSovereigntyPolicy {
	if p == nil {
		return nil
	}
	cp := proto.Clone(p).(*pb.EdgeSovereigntyPolicy)
	cp.Countries = normalizeUpperUnique(cp.Countries)
	cp.Continents = normalizeUpperUnique(cp.Continents)
	cp.NodeIds = normalizeTrimUnique(cp.NodeIds)
	return cp
}

// ValidateSovereigntyPolicy validates an EdgeSovereigntyPolicy according to the canonical schema rules.
func ValidateSovereigntyPolicy(p *pb.EdgeSovereigntyPolicy) error {
	if p == nil || p.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED ||
		p.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED {
		if p != nil && p.BlockedHttpStatus != 0 && (p.BlockedHttpStatus < 400 || p.BlockedHttpStatus > 499) {
			return fmt.Errorf("blocked_http_status must be 0 or between 400 and 499")
		}
		return nil
	}
	if p.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW &&
		p.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY {
		return fmt.Errorf("invalid sovereignty mode %v", p.Mode)
	}
	if p.BlockedHttpStatus != 0 && (p.BlockedHttpStatus < 400 || p.BlockedHttpStatus > 499) {
		return fmt.Errorf("blocked_http_status must be 0 or between 400 and 499")
	}
	for _, c := range p.Countries {
		cc := strings.ToUpper(strings.TrimSpace(c))
		if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			return fmt.Errorf("invalid ISO-3166 alpha-2 country code %q", c)
		}
	}
	for _, cont := range p.Continents {
		cu := strings.ToUpper(strings.TrimSpace(cont))
		if _, ok := validContinents[cu]; !ok {
			return fmt.Errorf("invalid continent code %q (expected AF, AN, AS, EU, NA, OC, or SA)", cont)
		}
	}
	if len(p.Countries) == 0 && len(p.Continents) == 0 && len(p.NodeIds) == 0 {
		return fmt.Errorf("allow/deny sovereignty policy requires at least one country, continent, or node_id")
	}
	return nil
}

// IsNodeCompliant evaluates whether node is allowed under policy and returns an
// exclusion reason ("node_id", "country", "continent", "unknown_geo", "not_in_allowlist",
// or "unknown_node") when allowed is false.
func IsNodeCompliant(policy *pb.EdgeSovereigntyPolicy, node *pb.EdgeNode) (bool, string) {
	if policy == nil ||
		policy.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED ||
		policy.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED {
		return true, ""
	}

	hasGeoRules := len(policy.Countries) > 0 || len(policy.Continents) > 0
	if node == nil {
		if policy.Mode == pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW {
			return false, "unknown_node"
		}
		if hasGeoRules && policy.FailClosedUnknownGeo {
			return false, "unknown_geo"
		}
		return true, ""
	}

	nodeID := strings.TrimSpace(node.Id)
	country := strings.ToUpper(strings.TrimSpace(node.Country))
	continent := strings.ToUpper(strings.TrimSpace(node.Continent))

	matchNodeID := containsFoldTrim(policy.NodeIds, nodeID)
	matchCountry := country != "" && containsUpperTrim(policy.Countries, country)
	matchContinent := continent != "" && containsUpperTrim(policy.Continents, continent)

	switch policy.Mode {
	case pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW:
		if matchNodeID || matchCountry || matchContinent {
			return true, ""
		}
		if hasGeoRules && country == "" && continent == "" {
			return false, "unknown_geo"
		}
		return false, "not_in_allowlist"

	case pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY:
		if matchNodeID {
			return false, "node_id"
		}
		if matchCountry {
			return false, "country"
		}
		if matchContinent {
			return false, "continent"
		}
		if hasGeoRules && country == "" && continent == "" && policy.FailClosedUnknownGeo {
			return false, "unknown_geo"
		}
		return true, ""

	default:
		return true, ""
	}
}

// AllowsNode is a convenience wrapper around IsNodeCompliant returning only the boolean decision.
func AllowsNode(policy *pb.EdgeSovereigntyPolicy, node *pb.EdgeNode) bool {
	allowed, _ := IsNodeCompliant(policy, node)
	return allowed
}

func unrestrictedEffective() EffectiveSovereignty {
	return EffectiveSovereignty{
		Source:      SovereigntySourceUnrestricted,
		SourceLabel: SovereigntySourceUnrestricted,
		Policy: &pb.EdgeSovereigntyPolicy{
			Mode: pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED,
		},
	}
}

// ResolveEffectiveSovereignty resolves the effective sovereignty policy for a domain or hostname
// following the canonical precedence chain:
//  1. DomainConfig.sovereignty (mode != UNSPECIFIED)
//  2. DomainConfig.sovereignty_group_id -> SovereigntyPolicyGroup
//  3. Legacy DomainConfig.allowed_edges[] -> ALLOW{node_ids}
//  4. Longest-suffix matching ZoneConfig.sovereignty (mode != UNSPECIFIED)
//  5. Longest-suffix matching ZoneConfig.sovereignty_group_id -> SovereigntyPolicyGroup
//  6. GlobalSettings.default_sovereignty (mode != UNSPECIFIED)
//  7. Unrestricted
func (s *Store) ResolveEffectiveSovereignty(domainName string) EffectiveSovereignty {
	if s == nil {
		return unrestrictedEffective()
	}
	norm := NormalizeSovereigntyDomain(domainName)

	s.mu.RLock()
	defer s.mu.RUnlock()

	// 1-3: DomainConfig (exact match first, then single-label wildcard fallback)
	if norm != "" {
		if dc := s.lookupDomainLocked(norm); dc != nil {
			if dc.Sovereignty != nil && dc.Sovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
				return EffectiveSovereignty{
					Source:      SovereigntySourceDomain,
					SourceLabel: "domain:" + dc.Domain,
					Policy:      NormalizeSovereigntyPolicy(dc.Sovereignty),
				}
			}
			if gid := strings.TrimSpace(dc.SovereigntyGroupId); gid != "" {
				if grp, ok := s.sovereigntyGroups[gid]; ok && grp != nil &&
					grp.Policy != nil && grp.Policy.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
					name := grp.Name
					if name == "" {
						name = grp.Id
					}
					return EffectiveSovereignty{
						Source:      SovereigntySourceDomainGroup,
						SourceLabel: "group:" + name,
						GroupID:     grp.Id,
						GroupName:   name,
						Policy:      NormalizeSovereigntyPolicy(grp.Policy),
					}
				}
			}
			if len(dc.AllowedEdges) > 0 {
				return EffectiveSovereignty{
					Source:      SovereigntySourceLegacyAllowedEdges,
					SourceLabel: "legacy_allowed_edges:" + dc.Domain,
					Policy: NormalizeSovereigntyPolicy(&pb.EdgeSovereigntyPolicy{
						Mode:    pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
						NodeIds: append([]string(nil), dc.AllowedEdges...),
					}),
				}
			}
		}

		// 4-5: Longest-suffix matching ZoneConfig
		if zc := s.longestMatchingZoneLocked(norm); zc != nil {
			if zc.Sovereignty != nil && zc.Sovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
				return EffectiveSovereignty{
					Source:      SovereigntySourceZone,
					SourceLabel: "zone:" + zc.Zone,
					Policy:      NormalizeSovereigntyPolicy(zc.Sovereignty),
				}
			}
			if gid := strings.TrimSpace(zc.SovereigntyGroupId); gid != "" {
				if grp, ok := s.sovereigntyGroups[gid]; ok && grp != nil &&
					grp.Policy != nil && grp.Policy.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
					name := grp.Name
					if name == "" {
						name = grp.Id
					}
					return EffectiveSovereignty{
						Source:      SovereigntySourceZoneGroup,
						SourceLabel: "zone:" + zc.Zone + " (" + name + ")",
						GroupID:     grp.Id,
						GroupName:   name,
						Policy:      NormalizeSovereigntyPolicy(grp.Policy),
					}
				}
			}
		}
	}

	// 6: GlobalSettings default
	if s.global != nil && s.global.DefaultSovereignty != nil &&
		s.global.DefaultSovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		return EffectiveSovereignty{
			Source:      SovereigntySourceGlobal,
			SourceLabel: "global",
			Policy:      NormalizeSovereigntyPolicy(s.global.DefaultSovereignty),
		}
	}

	// 7: Unrestricted
	return unrestrictedEffective()
}

// ResolveZoneSovereignty resolves the effective policy for an authoritative DNS zone
// (ZoneConfig.sovereignty -> ZoneConfig.sovereignty_group_id -> GlobalSettings.default_sovereignty -> Unrestricted).
func (s *Store) ResolveZoneSovereignty(zoneName string) EffectiveSovereignty {
	if s == nil {
		return unrestrictedEffective()
	}
	norm := NormalizeSovereigntyDomain(zoneName)

	s.mu.RLock()
	defer s.mu.RUnlock()

	if zc, ok := s.dnsZones[norm]; ok && zc != nil {
		if zc.Sovereignty != nil && zc.Sovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
			return EffectiveSovereignty{
				Source:      SovereigntySourceZone,
				SourceLabel: "zone:" + zc.Zone,
				Policy:      NormalizeSovereigntyPolicy(zc.Sovereignty),
			}
		}
		if gid := strings.TrimSpace(zc.SovereigntyGroupId); gid != "" {
			if grp, ok := s.sovereigntyGroups[gid]; ok && grp != nil &&
				grp.Policy != nil && grp.Policy.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
				name := grp.Name
				if name == "" {
					name = grp.Id
				}
				return EffectiveSovereignty{
					Source:      SovereigntySourceZoneGroup,
					SourceLabel: "zone:" + zc.Zone + " (" + name + ")",
					GroupID:     grp.Id,
					GroupName:   name,
					Policy:      NormalizeSovereigntyPolicy(grp.Policy),
				}
			}
		}
	}

	if s.global != nil && s.global.DefaultSovereignty != nil &&
		s.global.DefaultSovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		return EffectiveSovereignty{
			Source:      SovereigntySourceGlobal,
			SourceLabel: "global",
			Policy:      NormalizeSovereigntyPolicy(s.global.DefaultSovereignty),
		}
	}

	return unrestrictedEffective()
}

// IsNodeIDCompliantForDomain resolves the effective policy for domainName and checks whether
// edge node nodeID is compliant. If nodeID is not registered in Store, a synthetic node with
// empty geo metadata is evaluated (so explicit node_ids still match and fail_closed_unknown_geo
// fails closed when geo rules are active).
func (s *Store) IsNodeIDCompliantForDomain(domainName, nodeID string) (bool, EffectiveSovereignty) {
	eff := s.ResolveEffectiveSovereignty(domainName)
	if !eff.IsRestricted() {
		return true, eff
	}
	var node *pb.EdgeNode
	if s != nil && nodeID != "" {
		if n, ok := s.GetEdgeNode(nodeID); ok {
			node = n
		} else {
			node = &pb.EdgeNode{Id: nodeID}
		}
	}
	allowed, _ := IsNodeCompliant(eff.Policy, node)
	return allowed, eff
}

// ResolveOnionSovereignty resolves the effective sovereignty policy for a Tor v3
// OnionServiceConfig following the precedence chain:
//  1. svc.Sovereignty (mode != UNSPECIFIED)
//  2. svc.SovereigntyGroupId -> SovereigntyPolicyGroup
//  3. Inherit from svc.BaseDomain via ResolveEffectiveSovereignty
func (s *Store) ResolveOnionSovereignty(svc *pb.OnionServiceConfig) EffectiveSovereignty {
	if s == nil || svc == nil {
		return unrestrictedEffective()
	}
	if svc.Sovereignty != nil && svc.Sovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		return EffectiveSovereignty{
			Source:      SovereigntySourceOnionService,
			SourceLabel: "onion:" + svc.Id,
			Policy:      NormalizeSovereigntyPolicy(svc.Sovereignty),
		}
	}
	if gid := strings.TrimSpace(svc.SovereigntyGroupId); gid != "" {
		if grp, ok := s.GetSovereigntyGroup(gid); ok && grp != nil &&
			grp.Policy != nil && grp.Policy.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
			name := grp.Name
			if name == "" {
				name = grp.Id
			}
			return EffectiveSovereignty{
				Source:      SovereigntySourceOnionGroup,
				SourceLabel: "group:" + name,
				GroupID:     grp.Id,
				GroupName:   name,
				Policy:      NormalizeSovereigntyPolicy(grp.Policy),
			}
		}
	}
	if strings.TrimSpace(svc.BaseDomain) != "" {
		return s.ResolveEffectiveSovereignty(svc.BaseDomain)
	}
	return s.ResolveEffectiveSovereignty("")
}

// IsNodeIDCompliantForOnionService evaluates whether edge node nodeID is permitted
// to host the private key and serve traffic for svc.
func (s *Store) IsNodeIDCompliantForOnionService(svc *pb.OnionServiceConfig, nodeID string) (bool, EffectiveSovereignty) {
	eff := s.ResolveOnionSovereignty(svc)
	if !eff.IsRestricted() {
		return true, eff
	}
	var node *pb.EdgeNode
	if s != nil && nodeID != "" {
		if n, ok := s.GetEdgeNode(nodeID); ok {
			node = n
		} else {
			node = &pb.EdgeNode{Id: nodeID}
		}
	}
	allowed, _ := IsNodeCompliant(eff.Policy, node)
	return allowed, eff
}

// ResolveHaloRealmSovereignty resolves the effective sovereignty policy for a Halo realm
// following the precedence chain:
//  1. realm.Sovereignty (mode != UNSPECIFIED)
//  2. realm.SovereigntyGroupId -> SovereigntyPolicyGroup
//  3. Unrestricted
func (s *Store) ResolveHaloRealmSovereignty(realm *pb.HaloRealm) EffectiveSovereignty {
	if s == nil || realm == nil {
		return unrestrictedEffective()
	}
	if realm.Sovereignty != nil && realm.Sovereignty.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
		return EffectiveSovereignty{
			Source:      SovereigntySourceHaloRealm,
			SourceLabel: "halo_realm:" + realm.Id,
			Policy:      NormalizeSovereigntyPolicy(realm.Sovereignty),
		}
	}
	if gid := strings.TrimSpace(realm.SovereigntyGroupId); gid != "" {
		if grp, ok := s.GetSovereigntyGroup(gid); ok && grp != nil &&
			grp.Policy != nil && grp.Policy.Mode != pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNSPECIFIED {
			name := grp.Name
			if name == "" {
				name = grp.Id
			}
			return EffectiveSovereignty{
				Source:      SovereigntySourceHaloGroup,
				SourceLabel: "group:" + name,
				GroupID:     grp.Id,
				GroupName:   name,
				Policy:      NormalizeSovereigntyPolicy(grp.Policy),
			}
		}
	}
	return unrestrictedEffective()
}

// IsNodeIDCompliantForHaloRealm evaluates whether edge node nodeID is permitted
// to hold data and serve requests for realm.
func (s *Store) IsNodeIDCompliantForHaloRealm(realm *pb.HaloRealm, nodeID string) (bool, EffectiveSovereignty) {
	eff := s.ResolveHaloRealmSovereignty(realm)
	if !eff.IsRestricted() {
		return true, eff
	}
	var node *pb.EdgeNode
	if s != nil && nodeID != "" {
		if n, ok := s.GetEdgeNode(nodeID); ok {
			node = n
		} else {
			node = &pb.EdgeNode{Id: nodeID}
		}
	}
	allowed, _ := IsNodeCompliant(eff.Policy, node)
	return allowed, eff
}

// EvaluateFleet evaluates policy against every registered EdgeNode in the store.
// When healthFn is nil, non-draining nodes (!node.Draining) are treated as healthy.
func (s *Store) EvaluateFleet(policy *pb.EdgeSovereigntyPolicy, healthFn func(nodeID string) bool) FleetEvaluation {
	eval := FleetEvaluation{
		Compliant: make([]FleetNodeEvaluation, 0),
		Excluded:  make([]FleetNodeEvaluation, 0),
	}
	if s == nil {
		return eval
	}
	nodes := s.ListEdgeNodes()
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Id < nodes[j].Id })
	eval.TotalNodes = len(nodes)

	for _, n := range nodes {
		if n == nil {
			continue
		}
		healthy := !n.Draining
		if healthFn != nil {
			healthy = healthFn(n.Id) && !n.Draining
		}
		allowed, reason := IsNodeCompliant(policy, n)
		item := FleetNodeEvaluation{
			ID:        n.Id,
			Location:  n.Location,
			Country:   strings.ToUpper(strings.TrimSpace(n.Country)),
			Continent: strings.ToUpper(strings.TrimSpace(n.Continent)),
			Healthy:   healthy,
			Allowed:   allowed,
			Reason:    reason,
		}
		if allowed {
			eval.Compliant = append(eval.Compliant, item)
			eval.CompliantCount++
			if healthy {
				eval.HealthyCompliantCount++
			}
		} else {
			eval.Excluded = append(eval.Excluded, item)
			eval.ExcludedCount++
			if reason == "unknown_geo" {
				eval.UnknownGeoExcludedCount++
			}
		}
	}
	return eval
}

// WildcardOverlapWarning returns a non-empty warning when domainName enforces strict TLS
// key residency, yet a covering single-label wildcard certificate ("*.parent") exists whose
// effective policy permits at least one edge node excluded by domainName (or lacks strict
// cert residency). Operators should apply the policy to the wildcard/zone or ensure a
// dedicated leaf certificate is issued.
func (s *Store) WildcardOverlapWarning(domainName string) string {
	if s == nil {
		return ""
	}
	norm := NormalizeSovereigntyDomain(domainName)
	if norm == "" || strings.HasPrefix(norm, "*.") {
		return ""
	}
	idx := strings.IndexByte(norm, '.')
	if idx <= 0 || idx >= len(norm)-1 {
		return ""
	}
	eff := s.ResolveEffectiveSovereignty(norm)
	if !eff.StrictCertResidency() {
		return ""
	}

	wildcard := "*." + norm[idx+1:]
	_, hasWildcardCert := s.GetCertMeta(wildcard)
	_, hasWildcardDom := s.GetDomain(wildcard)
	if !hasWildcardCert && !hasWildcardDom {
		return ""
	}

	wcEff := s.ResolveEffectiveSovereignty(wildcard)
	if !wcEff.StrictCertResidency() {
		return fmt.Sprintf("Covering wildcard %s does not enforce strict key residency; its private key may still be distributed to PoPs excluded by %s. Apply the policy to %s or the parent zone for complete wildcard key isolation.", wildcard, norm, wildcard)
	}

	// Check whether any node excluded by domainName is still allowed by wildcard.
	nodes := s.ListEdgeNodes()
	for _, n := range nodes {
		if !AllowsNode(eff.Policy, n) && AllowsNode(wcEff.Policy, n) {
			return fmt.Sprintf("Covering wildcard %s allows PoPs (such as %s) that %s excludes; apply the stricter policy to %s or the parent zone to prevent wildcard key overlap.", wildcard, n.Id, norm, wildcard)
		}
	}
	return ""
}

// ListDomainsAffectedByZone returns sorted DomainConfig names belonging to zone.
func (s *Store) ListDomainsAffectedByZone(zone string) []string {
	if s == nil {
		return nil
	}
	z := NormalizeSovereigntyDomain(zone)
	if z == "" {
		return nil
	}
	domains := s.ListDomains()
	var out []string
	for _, d := range domains {
		if d == nil {
			continue
		}
		dn := NormalizeSovereigntyDomain(d.Domain)
		bare := strings.TrimPrefix(dn, "*.")
		if bare == z || strings.HasSuffix(bare, "."+z) {
			out = append(out, d.Domain)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Store) lookupDomainLocked(norm string) *pb.DomainConfig {
	if d, ok := s.domains[norm]; ok && d != nil {
		return d
	}
	if !strings.HasPrefix(norm, "*.") {
		if idx := strings.IndexByte(norm, '.'); idx > 0 && idx < len(norm)-1 {
			if d, ok := s.domains["*."+norm[idx+1:]]; ok && d != nil {
				return d
			}
		}
	}
	return nil
}

func (s *Store) longestMatchingZoneLocked(norm string) *pb.ZoneConfig {
	candidate := strings.TrimPrefix(norm, "*.")
	if candidate == "" {
		return nil
	}
	for {
		if z, ok := s.dnsZones[candidate]; ok && z != nil {
			return z
		}
		idx := strings.IndexByte(candidate, '.')
		if idx < 0 || idx >= len(candidate)-1 {
			return nil
		}
		candidate = candidate[idx+1:]
	}
}

func normalizeUpperUnique(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.ToUpper(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func normalizeTrimUnique(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func containsUpperTrim(list []string, targetUpper string) bool {
	for _, item := range list {
		if strings.ToUpper(strings.TrimSpace(item)) == targetUpper {
			return true
		}
	}
	return false
}

func containsFoldTrim(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}
