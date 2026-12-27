package config

import (
	"strings"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestSovereignty_PrecedenceAndMatching(t *testing.T) {
	store := NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu-1", Location: "Frankfurt", Country: "DE", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu-2", Location: "Amsterdam", Country: "NL", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us-1", Location: "Ashburn", Country: "US", Continent: "NA"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-ca-1", Location: "Toronto", Country: "CA", Continent: "NA"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-unknown", Location: "Lab", Country: "", Continent: ""})

	store.SetSovereigntyGroup(&pb.SovereigntyPolicyGroup{
		Id:   "eu-only",
		Name: "EU-Only (GDPR)",
		Policy: &pb.EdgeSovereigntyPolicy{
			Mode:                 pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Continents:           []string{"eu"},
			StrictCertResidency:  true,
			StrictCacheResidency: true,
			FailClosedUnknownGeo: true,
		},
	})

	// 1. Global default applies when nothing else is set.
	store.SetGlobalSettings(&pb.GlobalSettings{
		DefaultSovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:                 pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:            []string{"US"},
			StrictCertResidency:  true,
			StrictCacheResidency: true,
			FailClosedUnknownGeo: true,
		},
	})
	eff := store.ResolveEffectiveSovereignty("unconfigured.example.org")
	if eff.Source != SovereigntySourceGlobal || !eff.IsRestricted() {
		t.Fatalf("expected global policy, got %+v", eff)
	}
	eval := store.EvaluateFleet(eff.Policy, nil)
	if eval.CompliantCount != 3 || eval.ExcludedCount != 2 || eval.UnknownGeoExcludedCount != 1 {
		t.Fatalf("expected 3 compliant / 2 excluded (1 unknown_geo), got %+v", eval)
	}

	// 2. Zone group overrides global default for apex & subdomains.
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:               "example.org",
		SovereigntyGroupId: "eu-only",
	})
	effSub := store.ResolveEffectiveSovereignty("sub.example.org")
	if effSub.Source != SovereigntySourceZoneGroup || effSub.GroupID != "eu-only" {
		t.Fatalf("expected zone_group eu-only, got %+v", effSub)
	}
	if ok, _ := store.IsNodeIDCompliantForDomain("sub.example.org", "edge-eu-1"); !ok {
		t.Fatalf("expected edge-eu-1 compliant for eu-only zone")
	}
	if ok, _ := store.IsNodeIDCompliantForDomain("sub.example.org", "edge-ca-1"); ok {
		t.Fatalf("expected edge-ca-1 excluded for eu-only zone")
	}

	// 3. Domain explicit UNRESTRICTED opts out of inherited zone policy.
	store.SetDomain(&pb.DomainConfig{
		Domain: "public.example.org",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode: pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED,
		},
	})
	effPub := store.ResolveEffectiveSovereignty("public.example.org")
	if effPub.Source != SovereigntySourceDomain || effPub.IsRestricted() {
		t.Fatalf("expected domain UNRESTRICTED opt-out, got %+v", effPub)
	}
	if ok, _ := store.IsNodeIDCompliantForDomain("public.example.org", "edge-us-1"); !ok {
		t.Fatalf("expected edge-us-1 allowed on UNRESTRICTED domain")
	}

	// 4. Legacy allowed_edges maps seamlessly to ALLOW{node_ids}.
	store.SetDomain(&pb.DomainConfig{
		Domain:       "legacy.example.org",
		AllowedEdges: []string{"edge-ca-1"},
	})
	effLeg := store.ResolveEffectiveSovereignty("legacy.example.org")
	if effLeg.Source != SovereigntySourceLegacyAllowedEdges || len(effLeg.Policy.NodeIds) != 1 {
		t.Fatalf("expected legacy_allowed_edges, got %+v", effLeg)
	}
	if ok, _ := store.IsNodeIDCompliantForDomain("legacy.example.org", "edge-ca-1"); !ok {
		t.Fatalf("expected edge-ca-1 allowed on legacy domain")
	}
	if ok, _ := store.IsNodeIDCompliantForDomain("legacy.example.org", "edge-eu-1"); ok {
		t.Fatalf("expected edge-eu-1 excluded on legacy domain")
	}

	// 5. Wildcard overlap warning fires when child is stricter than covering wildcard cert.
	store.SetCertMeta(&pb.CertMetadata{Domain: "*.example.net"})
	store.SetDomain(&pb.DomainConfig{
		Domain: "*.example.net",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode: pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED,
		},
	})
	store.SetDomain(&pb.DomainConfig{
		Domain:             "vault.example.net",
		SovereigntyGroupId: "eu-only",
	})
	warn := store.WildcardOverlapWarning("vault.example.net")
	if !strings.Contains(warn, "*.example.net") {
		t.Fatalf("expected wildcard overlap warning mentioning *.example.net, got %q", warn)
	}
}

func TestSovereignty_ValidatePolicy(t *testing.T) {
	if err := ValidateSovereigntyPolicy(&pb.EdgeSovereigntyPolicy{
		Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
		Countries: []string{"US"},
	}); err != nil {
		t.Fatalf("expected valid policy, got %v", err)
	}
	if err := ValidateSovereigntyPolicy(&pb.EdgeSovereigntyPolicy{
		Mode: pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
	}); err == nil {
		t.Fatalf("expected error for empty allow policy")
	}
	if err := ValidateSovereigntyPolicy(&pb.EdgeSovereigntyPolicy{
		Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
		Countries: []string{"USA"},
	}); err == nil {
		t.Fatalf("expected error for invalid country code")
	}
	if err := ValidateSovereigntyPolicy(&pb.EdgeSovereigntyPolicy{
		Mode:       pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
		Continents: []string{"XX"},
	}); err == nil {
		t.Fatalf("expected error for invalid continent code")
	}
	if err := ValidateSovereigntyPolicy(&pb.EdgeSovereigntyPolicy{
		Mode:              pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
		Countries:         []string{"US"},
		BlockedHttpStatus: 200,
	}); err == nil {
		t.Fatalf("expected error for invalid blocked_http_status")
	}
}

func TestSovereignty_ResolveOnionServiceInheritance(t *testing.T) {
	store := NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu-1", Country: "DE", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us-1", Country: "US", Continent: "NA"})
	store.SetDNSZone(&pb.ZoneConfig{
		Zone: "example.org",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:                 pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:            []string{"US"},
			StrictCertResidency:  true,
			StrictCacheResidency: true,
			FailClosedUnknownGeo: true,
		},
	})
	store.SetSovereigntyGroup(&pb.SovereigntyPolicyGroup{
		Id:   "eu-only",
		Name: "EU Only",
		Policy: &pb.EdgeSovereigntyPolicy{
			Mode:       pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Continents: []string{"EU"},
		},
	})

	// 1. Inherits from BaseDomain -> ZoneConfig when onion service has no explicit override.
	svcInherit := &pb.OnionServiceConfig{
		Id:         "onion-inherit",
		BaseDomain: "app.example.org",
	}
	allowedUS, eff := store.IsNodeIDCompliantForOnionService(svcInherit, "edge-us-1")
	if allowedUS || eff.Source != SovereigntySourceZone {
		t.Fatalf("expected inherited zone deny US, got allowedUS=%v eff=%+v", allowedUS, eff)
	}
	if allowedEU, _ := store.IsNodeIDCompliantForOnionService(svcInherit, "edge-eu-1"); !allowedEU {
		t.Fatalf("expected edge-eu-1 allowed on inherited onion service")
	}

	// 2. Explicit SovereigntyGroupId overrides BaseDomain inheritance.
	svcGroup := &pb.OnionServiceConfig{
		Id:                 "onion-group",
		BaseDomain:         "app.example.org",
		SovereigntyGroupId: "eu-only",
	}
	effGrp := store.ResolveOnionSovereignty(svcGroup)
	if effGrp.Source != SovereigntySourceOnionGroup || effGrp.GroupID != "eu-only" {
		t.Fatalf("expected onion_group eu-only, got %+v", effGrp)
	}

	// 3. Explicit inline Sovereignty overrides everything.
	svcInline := &pb.OnionServiceConfig{
		Id:         "onion-inline",
		BaseDomain: "app.example.org",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode: pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_UNRESTRICTED,
		},
	}
	if ok, effInline := store.IsNodeIDCompliantForOnionService(svcInline, "edge-us-1"); !ok || effInline.Source != SovereigntySourceOnionService {
		t.Fatalf("expected explicit unrestricted override, got ok=%v eff=%+v", ok, effInline)
	}
}

func TestSovereignty_ResolveHaloRealmPrecedenceAndCompliance(t *testing.T) {
	store := NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu-1", Country: "DE", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us-1", Country: "US", Continent: "NA"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-unknown", Country: "", Continent: ""})
	store.SetSovereigntyGroup(&pb.SovereigntyPolicyGroup{
		Id:   "eu-only",
		Name: "EU Only",
		Policy: &pb.EdgeSovereigntyPolicy{
			Mode:                 pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Continents:           []string{"EU"},
			FailClosedUnknownGeo: true,
		},
	})

	// 1. Default unrestricted when neither inline policy nor group is set.
	realmDefault := &pb.HaloRealm{Id: "default"}
	if ok, eff := store.IsNodeIDCompliantForHaloRealm(realmDefault, "edge-us-1"); !ok || eff.Source != SovereigntySourceUnrestricted {
		t.Fatalf("expected unrestricted default realm, got ok=%v eff=%+v", ok, eff)
	}

	// 2. Group policy applies when inline policy is unset/unspecified.
	realmGroup := &pb.HaloRealm{Id: "eu-realm", SovereigntyGroupId: "eu-only"}
	if ok, eff := store.IsNodeIDCompliantForHaloRealm(realmGroup, "edge-eu-1"); !ok || eff.Source != SovereigntySourceHaloGroup || eff.GroupID != "eu-only" {
		t.Fatalf("expected edge-eu-1 compliant via halo_group, got ok=%v eff=%+v", ok, eff)
	}
	if ok, _ := store.IsNodeIDCompliantForHaloRealm(realmGroup, "edge-us-1"); ok {
		t.Fatalf("expected edge-us-1 excluded via halo_group")
	}
	if ok, _ := store.IsNodeIDCompliantForHaloRealm(realmGroup, "edge-unknown"); ok {
		t.Fatalf("expected unknown geo node excluded via halo_group")
	}
	if ok, _ := store.IsNodeIDCompliantForHaloRealm(realmGroup, "edge-unregistered"); ok {
		t.Fatalf("expected unregistered node excluded via halo_group")
	}

	// 3. Explicit inline policy overrides group policy.
	realmInline := &pb.HaloRealm{
		Id:                 "inline-realm",
		SovereigntyGroupId: "eu-only",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries: []string{"DE"},
		},
	}
	if ok, eff := store.IsNodeIDCompliantForHaloRealm(realmInline, "edge-us-1"); !ok || eff.Source != SovereigntySourceHaloRealm {
		t.Fatalf("expected edge-us-1 allowed via inline halo_realm policy, got ok=%v eff=%+v", ok, eff)
	}
	if ok, _ := store.IsNodeIDCompliantForHaloRealm(realmInline, "edge-eu-1"); ok {
		t.Fatalf("expected edge-eu-1 excluded via inline halo_realm deny DE")
	}

	// 4. Nil realm is unrestricted.
	if ok, eff := store.IsNodeIDCompliantForHaloRealm(nil, "edge-us-1"); !ok || eff.Source != SovereigntySourceUnrestricted {
		t.Fatalf("expected nil realm unrestricted, got ok=%v eff=%+v", ok, eff)
	}
}
