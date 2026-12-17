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
