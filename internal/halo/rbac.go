package halo

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// Delegated realm administration tier constants (member < admin < owner).
const (
	RealmRoleMember = ""
	RealmRoleAdmin  = "admin"
	RealmRoleOwner  = "owner"
)

const (
	maxRBACDefinitions    = 256
	maxRBACLabelLen       = 128
	maxRBACDescriptionLen = 512
	maxGroupTraverseDepth = 16
)

var validRBACSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,63}$`)

// ValidateRBACSlug normalizes (trim + lowercase) and validates a role or group slug.
func ValidateRBACSlug(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !validRBACSlugRe.MatchString(s) {
		return "", fmt.Errorf("invalid rbac slug %q: must match ^[a-z0-9][a-z0-9_.:-]{0,63}$", raw)
	}
	return s, nil
}

// ValidateRealmRole normalizes and validates a per-user delegated realm tier.
// "" and "member" both normalize to RealmRoleMember ("").
func ValidateRealmRole(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "member":
		return RealmRoleMember, nil
	case RealmRoleAdmin:
		return RealmRoleAdmin, nil
	case RealmRoleOwner:
		return RealmRoleOwner, nil
	default:
		return "", fmt.Errorf("invalid realm_role %q: must be member, admin, or owner", raw)
	}
}

// RealmRoleRank returns the numeric rank of a realm tier ("" -> 0, "admin" -> 1, "owner" -> 2).
func RealmRoleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case RealmRoleOwner:
		return 2
	case RealmRoleAdmin:
		return 1
	default:
		return 0
	}
}

// ValidateRoleDefinitions normalizes, deduplicates-checks, and validates role definitions.
func ValidateRoleDefinitions(defs []*pb.HaloRoleDef) ([]*pb.HaloRoleDef, error) {
	if len(defs) > maxRBACDefinitions {
		return nil, fmt.Errorf("too many role definitions (max %d)", maxRBACDefinitions)
	}
	seen := make(map[string]struct{}, len(defs))
	out := make([]*pb.HaloRoleDef, 0, len(defs))
	for _, d := range defs {
		if d == nil {
			continue
		}
		name, err := ValidateRBACSlug(d.Name)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("duplicate role definition %q", name)
		}
		seen[name] = struct{}{}
		label := strings.TrimSpace(d.Label)
		if len(label) > maxRBACLabelLen {
			return nil, fmt.Errorf("role %q label exceeds %d bytes", name, maxRBACLabelLen)
		}
		desc := strings.TrimSpace(d.Description)
		if len(desc) > maxRBACDescriptionLen {
			return nil, fmt.Errorf("role %q description exceeds %d bytes", name, maxRBACDescriptionLen)
		}
		out = append(out, &pb.HaloRoleDef{
			Name:        name,
			Label:       label,
			Description: desc,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ValidateGroupDefinitions normalizes, validates, and verifies that group inheritance
// forms a strict DAG with zero cycles (including self-inclusion).
func ValidateGroupDefinitions(defs []*pb.HaloGroupDef) ([]*pb.HaloGroupDef, error) {
	if len(defs) > maxRBACDefinitions {
		return nil, fmt.Errorf("too many group definitions (max %d)", maxRBACDefinitions)
	}
	seen := make(map[string]struct{}, len(defs))
	byName := make(map[string]*pb.HaloGroupDef, len(defs))
	out := make([]*pb.HaloGroupDef, 0, len(defs))

	for _, d := range defs {
		if d == nil {
			continue
		}
		name, err := ValidateRBACSlug(d.Name)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("duplicate group definition %q", name)
		}
		seen[name] = struct{}{}

		label := strings.TrimSpace(d.Label)
		if len(label) > maxRBACLabelLen {
			return nil, fmt.Errorf("group %q label exceeds %d bytes", name, maxRBACLabelLen)
		}
		desc := strings.TrimSpace(d.Description)
		if len(desc) > maxRBACDescriptionLen {
			return nil, fmt.Errorf("group %q description exceeds %d bytes", name, maxRBACDescriptionLen)
		}

		roles, err := normalizeUniqueSlugs(d.Roles)
		if err != nil {
			return nil, fmt.Errorf("group %q roles: %w", name, err)
		}
		included, err := normalizeUniqueSlugs(d.IncludedGroups)
		if err != nil {
			return nil, fmt.Errorf("group %q included_groups: %w", name, err)
		}
		for _, inc := range included {
			if inc == name {
				return nil, errors.New("group inheritance cycle detected")
			}
		}

		clean := &pb.HaloGroupDef{
			Name:           name,
			Label:          label,
			Description:    desc,
			Roles:          roles,
			IncludedGroups: included,
		}
		byName[name] = clean
		out = append(out, clean)
	}

	// Detect cycles via 3-color DFS (0=unvisited, 1=visiting, 2=done).
	color := make(map[string]uint8, len(byName))
	var visit func(name string) error
	visit = func(name string) error {
		color[name] = 1
		g := byName[name]
		if g != nil {
			for _, inc := range g.IncludedGroups {
				if _, known := byName[inc]; !known {
					continue
				}
				switch color[inc] {
				case 1:
					return errors.New("group inheritance cycle detected")
				case 0:
					if err := visit(inc); err != nil {
						return err
					}
				}
			}
		}
		color[name] = 2
		return nil
	}
	for name := range byName {
		if color[name] == 0 {
			if err := visit(name); err != nil {
				return nil, err
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func normalizeUniqueSlugs(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		slug, err := ValidateRBACSlug(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[slug]; !dup {
			seen[slug] = struct{}{}
			out = append(out, slug)
		}
	}
	sort.Strings(out)
	return out, nil
}

// ResolveEffectiveRolesAndGroups computes the deduplicated, sorted transitive
// closure of roles and groups for a user in realm (preserving any legacy or
// unregistered direct strings). Traverses at most maxGroupTraverseDepth levels
// with a visited set to remain cycle-safe on arbitrary snapshots.
func ResolveEffectiveRolesAndGroups(realm *pb.HaloRealm, directRoles, directGroups []string) (effectiveRoles, effectiveGroups []string) {
	roleSet := make(map[string]struct{}, len(directRoles))
	groupSet := make(map[string]struct{}, len(directGroups))

	for _, r := range directRoles {
		if norm := strings.ToLower(strings.TrimSpace(r)); norm != "" {
			roleSet[norm] = struct{}{}
		}
	}

	var groupDefs map[string]*pb.HaloGroupDef
	if realm != nil && len(realm.GroupDefinitions) > 0 {
		groupDefs = make(map[string]*pb.HaloGroupDef, len(realm.GroupDefinitions))
		for _, g := range realm.GroupDefinitions {
			if g == nil {
				continue
			}
			if norm := strings.ToLower(strings.TrimSpace(g.Name)); norm != "" {
				groupDefs[norm] = g
			}
		}
	}

	type queueItem struct {
		name  string
		depth int
	}
	var queue []queueItem
	for _, g := range directGroups {
		norm := strings.ToLower(strings.TrimSpace(g))
		if norm == "" {
			continue
		}
		if _, seen := groupSet[norm]; !seen {
			groupSet[norm] = struct{}{}
			queue = append(queue, queueItem{name: norm, depth: 0})
		}
	}

	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		def, ok := groupDefs[item.name]
		if !ok || def == nil {
			continue
		}
		for _, r := range def.Roles {
			if norm := strings.ToLower(strings.TrimSpace(r)); norm != "" {
				roleSet[norm] = struct{}{}
			}
		}
		if item.depth >= maxGroupTraverseDepth {
			continue
		}
		for _, inc := range def.IncludedGroups {
			norm := strings.ToLower(strings.TrimSpace(inc))
			if norm == "" {
				continue
			}
			if _, seen := groupSet[norm]; !seen {
				groupSet[norm] = struct{}{}
				queue = append(queue, queueItem{name: norm, depth: item.depth + 1})
			}
		}
	}

	if len(roleSet) > 0 {
		effectiveRoles = make([]string, 0, len(roleSet))
		for r := range roleSet {
			effectiveRoles = append(effectiveRoles, r)
		}
		sort.Strings(effectiveRoles)
	}
	if len(groupSet) > 0 {
		effectiveGroups = make([]string, 0, len(groupSet))
		for g := range groupSet {
			effectiveGroups = append(effectiveGroups, g)
		}
		sort.Strings(effectiveGroups)
	}
	return effectiveRoles, effectiveGroups
}

// EffectiveRealmRole returns the highest delegated realm tier granted to user
// (max of user.RealmRole and any tier mapped from effectiveRoles via
// realm.RealmAdminRoles / realm.RealmOwnerRoles). Returns "" if nil or disabled.
func EffectiveRealmRole(realm *pb.HaloRealm, user *pb.HaloUserRecord) string {
	if realm == nil || user == nil || user.Disabled {
		return RealmRoleMember
	}
	return configuredTierForAccess(realm, user.RealmRole, user.Roles, user.Groups)
}

// IsOwnerAccount reports whether user is configured as a realm owner (directly
// via realm_role or via realm_owner_roles/group inheritance), ignoring user.Disabled.
// Use this for target-protection checks so temporarily disabled owners cannot be
// modified, demoted, or deleted by non-owner admins.
func IsOwnerAccount(realm *pb.HaloRealm, user *pb.HaloUserRecord) bool {
	if realm == nil || user == nil {
		return false
	}
	return configuredTierForAccess(realm, user.RealmRole, user.Roles, user.Groups) == RealmRoleOwner
}

func configuredTierForAccess(realm *pb.HaloRealm, realmRole string, directRoles, directGroups []string) string {
	if realm == nil {
		return RealmRoleMember
	}
	best := RealmRoleMember
	if norm, err := ValidateRealmRole(realmRole); err == nil {
		best = norm
	}
	if len(realm.RealmAdminRoles) == 0 && len(realm.RealmOwnerRoles) == 0 {
		return best
	}
	effRoles, _ := ResolveEffectiveRolesAndGroups(realm, directRoles, directGroups)
	if hasAnyFold(effRoles, realm.RealmOwnerRoles) {
		return RealmRoleOwner
	}
	if best != RealmRoleOwner && hasAnyFold(effRoles, realm.RealmAdminRoles) {
		return RealmRoleAdmin
	}
	return best
}

// GrantsOwnerRole reports whether assigning directRoles and directGroups grants
// any role listed in realm.RealmOwnerRoles (directly or via group inheritance).
func GrantsOwnerRole(realm *pb.HaloRealm, directRoles, directGroups []string) bool {
	if realm == nil || len(realm.RealmOwnerRoles) == 0 {
		return false
	}
	effRoles, _ := ResolveEffectiveRolesAndGroups(realm, directRoles, directGroups)
	return hasAnyFold(effRoles, realm.RealmOwnerRoles)
}

// GroupGrantsOwnerTransitively reports whether groupName grants any role in
// realm.RealmOwnerRoles directly or through included groups.
func GroupGrantsOwnerTransitively(realm *pb.HaloRealm, groupName string) bool {
	if realm == nil || len(realm.RealmOwnerRoles) == 0 || strings.TrimSpace(groupName) == "" {
		return false
	}
	return GrantsOwnerRole(realm, nil, []string{groupName})
}

// EnsureAdHocDefinitions clones realm and appends minimal HaloRoleDef/HaloGroupDef
// entries for any valid role or group slugs not yet registered in the realm directory.
// Returns an error if adding the new entries would exceed maxRBACDefinitions (256).
func EnsureAdHocDefinitions(realm *pb.HaloRealm, roles, groups []string) (bool, *pb.HaloRealm, error) {
	if realm == nil {
		return false, nil, nil
	}
	roleSet := make(map[string]struct{}, len(realm.RoleDefinitions))
	for _, d := range realm.RoleDefinitions {
		if d != nil {
			roleSet[strings.ToLower(strings.TrimSpace(d.Name))] = struct{}{}
		}
	}
	groupSet := make(map[string]struct{}, len(realm.GroupDefinitions))
	for _, d := range realm.GroupDefinitions {
		if d != nil {
			groupSet[strings.ToLower(strings.TrimSpace(d.Name))] = struct{}{}
		}
	}

	var newRoles []*pb.HaloRoleDef
	for _, raw := range roles {
		slug, err := ValidateRBACSlug(raw)
		if err != nil {
			continue
		}
		if _, exists := roleSet[slug]; !exists {
			roleSet[slug] = struct{}{}
			newRoles = append(newRoles, &pb.HaloRoleDef{Name: slug, Label: slug})
		}
	}
	var newGroups []*pb.HaloGroupDef
	for _, raw := range groups {
		slug, err := ValidateRBACSlug(raw)
		if err != nil {
			continue
		}
		if _, exists := groupSet[slug]; !exists {
			groupSet[slug] = struct{}{}
			newGroups = append(newGroups, &pb.HaloGroupDef{Name: slug, Label: slug})
		}
	}

	if len(newRoles) == 0 && len(newGroups) == 0 {
		return false, realm, nil
	}
	if len(realm.RoleDefinitions)+len(newRoles) > maxRBACDefinitions {
		return false, nil, fmt.Errorf("too many role definitions (max %d)", maxRBACDefinitions)
	}
	if len(realm.GroupDefinitions)+len(newGroups) > maxRBACDefinitions {
		return false, nil, fmt.Errorf("too many group definitions (max %d)", maxRBACDefinitions)
	}
	cp := proto.Clone(realm).(*pb.HaloRealm)
	cp.RoleDefinitions = append(cp.RoleDefinitions, newRoles...)
	cp.GroupDefinitions = append(cp.GroupDefinitions, newGroups...)
	sort.Slice(cp.RoleDefinitions, func(i, j int) bool { return cp.RoleDefinitions[i].Name < cp.RoleDefinitions[j].Name })
	sort.Slice(cp.GroupDefinitions, func(i, j int) bool { return cp.GroupDefinitions[i].Name < cp.GroupDefinitions[j].Name })
	return true, cp, nil
}

// DeleteRoleDefinition removes role name from realm's RoleDefinitions and strips
// it from every GroupDef.Roles slice. Returns the cloned realm and whether it changed.
func DeleteRoleDefinition(realm *pb.HaloRealm, name string) (*pb.HaloRealm, bool) {
	if realm == nil {
		return nil, false
	}
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return realm, false
	}
	cp := proto.Clone(realm).(*pb.HaloRealm)
	changed := false
	kept := make([]*pb.HaloRoleDef, 0, len(cp.RoleDefinitions))
	for _, d := range cp.RoleDefinitions {
		if d != nil && strings.ToLower(strings.TrimSpace(d.Name)) == norm {
			changed = true
			continue
		}
		kept = append(kept, d)
	}
	cp.RoleDefinitions = kept
	for _, g := range cp.GroupDefinitions {
		if g == nil || len(g.Roles) == 0 {
			continue
		}
		filtered := make([]string, 0, len(g.Roles))
		for _, r := range g.Roles {
			if strings.ToLower(strings.TrimSpace(r)) == norm {
				changed = true
				continue
			}
			filtered = append(filtered, r)
		}
		g.Roles = filtered
	}
	if !changed {
		return realm, false
	}
	return cp, true
}

// DeleteGroupDefinition removes group name from realm's GroupDefinitions and strips
// it from every GroupDef.IncludedGroups slice. Returns the cloned realm and whether it changed.
func DeleteGroupDefinition(realm *pb.HaloRealm, name string) (*pb.HaloRealm, bool) {
	if realm == nil {
		return nil, false
	}
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return realm, false
	}
	cp := proto.Clone(realm).(*pb.HaloRealm)
	changed := false
	kept := make([]*pb.HaloGroupDef, 0, len(cp.GroupDefinitions))
	for _, g := range cp.GroupDefinitions {
		if g != nil && strings.ToLower(strings.TrimSpace(g.Name)) == norm {
			changed = true
			continue
		}
		kept = append(kept, g)
	}
	cp.GroupDefinitions = kept
	for _, g := range cp.GroupDefinitions {
		if g == nil || len(g.IncludedGroups) == 0 {
			continue
		}
		filtered := make([]string, 0, len(g.IncludedGroups))
		for _, inc := range g.IncludedGroups {
			if strings.ToLower(strings.TrimSpace(inc)) == norm {
				changed = true
				continue
			}
			filtered = append(filtered, inc)
		}
		g.IncludedGroups = filtered
	}
	if !changed {
		return realm, false
	}
	return cp, true
}

// diffInherited returns items present in effective but not in direct (case-insensitive).
func diffInherited(direct, effective []string) []string {
	if len(effective) == 0 {
		return nil
	}
	directSet := make(map[string]struct{}, len(direct))
	for _, d := range direct {
		directSet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}
	var out []string
	for _, e := range effective {
		if _, ok := directSet[strings.ToLower(strings.TrimSpace(e))]; !ok {
			out = append(out, e)
		}
	}
	return out
}

func equalStringSlices(a, b []string) bool {
	return slices.Equal(a, b)
}
