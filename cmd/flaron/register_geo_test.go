package main

import (
	"log/slog"
	"testing"

	"github.com/flaron-cdn/flaron/internal/cluster"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/dns"
)

func TestBuildRegisterRequest_GeoIPAutoFillAndEnvOverride(t *testing.T) {
	geo := dns.NewStaticGeo(map[string]*dns.GeoResult{
		"198.51.100.10": {
			CityName:      "Sydney",
			Continent:     "OC",
			ContinentCode: "OC",
			CountryCode:   "AU",
		},
	})

	// 1. Unset env vars -> auto-populated from GeoIP with Auto* flags set.
	t.Setenv("FLARON_PUBLIC_IP", "198.51.100.10")
	t.Setenv("FLARON_PUBLIC_IPV6", "")
	t.Setenv("FLARON_LOCATION", "")
	t.Setenv("FLARON_CONTINENT", "")
	t.Setenv("FLARON_COUNTRY", "")

	req, ok := buildRegisterRequest("edge-syd", nil, geo, slog.Default())
	if !ok {
		t.Fatal("buildRegisterRequest returned ok=false")
	}
	if req.Location != "Sydney" || req.Continent != "OC" || req.Country != "AU" {
		t.Fatalf("unexpected GeoIP auto-fill: %+v", req)
	}
	if !req.AutoLocation || !req.AutoContinent || !req.AutoCountry {
		t.Fatalf("expected Auto* flags true when env vars unset: %+v", req)
	}

	// 2. Leader-side MergeExistingRegion preserves admin-edited values when Auto* is true.
	existingAdminEdit := &pb.EdgeNode{
		Id:        "edge-syd",
		Location:  "Melbourne",
		Continent: "OC",
		Country:   "AU",
	}
	merged := req.MergeExistingRegion(existingAdminEdit)
	if merged.Location != "Melbourne" || merged.Continent != "OC" || merged.Country != "AU" {
		t.Fatalf("expected admin-edited Location preserved over GeoIP auto-fill, got %+v", merged)
	}

	// 3. Leader-side MergeExistingRegion fills blank fields from GeoIP auto-fill.
	existingBlank := &pb.EdgeNode{
		Id:       "edge-syd",
		Location: "Custom City",
	}
	mergedBlank := req.MergeExistingRegion(existingBlank)
	if mergedBlank.Location != "Custom City" || mergedBlank.Continent != "OC" || mergedBlank.Country != "AU" {
		t.Fatalf("expected blank Continent/Country filled from GeoIP while preserving Location, got %+v", mergedBlank)
	}

	// 4. Explicit env vars override both GeoIP and existing Raft state (Auto* false).
	t.Setenv("FLARON_LOCATION", "Tokyo")
	t.Setenv("FLARON_CONTINENT", "as")
	t.Setenv("FLARON_COUNTRY", "jp")

	reqExplicit, ok := buildRegisterRequest("edge-syd", nil, geo, slog.Default())
	if !ok {
		t.Fatal("buildRegisterRequest explicit returned ok=false")
	}
	if reqExplicit.Location != "Tokyo" || reqExplicit.Continent != "AS" || reqExplicit.Country != "JP" {
		t.Fatalf("unexpected explicit env values: %+v", reqExplicit)
	}
	if reqExplicit.AutoLocation || reqExplicit.AutoContinent || reqExplicit.AutoCountry {
		t.Fatalf("expected Auto* flags false when env vars explicit: %+v", reqExplicit)
	}
	mergedExplicit := reqExplicit.MergeExistingRegion(existingAdminEdit)
	if mergedExplicit.Location != "Tokyo" || mergedExplicit.Continent != "AS" || mergedExplicit.Country != "JP" {
		t.Fatalf("expected explicit env vars to override existing Raft state, got %+v", mergedExplicit)
	}

	// 5. Typed-nil *dns.GeoReader never panics.
	t.Setenv("FLARON_LOCATION", "")
	t.Setenv("FLARON_CONTINENT", "")
	t.Setenv("FLARON_COUNTRY", "")
	var nilReader *dns.GeoReader
	reqNil, ok := buildRegisterRequest("edge-syd", nil, nilReader, slog.Default())
	if !ok || reqNil.NodeID != "edge-syd" {
		t.Fatalf("expected safe handling with typed-nil GeoReader, got ok=%v req=%+v", ok, reqNil)
	}

	// 6. Legacy caller sending empty region preserves existing Raft values.
	legacy := cluster.RegisterRequest{NodeID: "edge-syd", PublicIP: "198.51.100.10"}
	mergedLegacy := legacy.MergeExistingRegion(existingAdminEdit)
	if mergedLegacy.Location != "Melbourne" || mergedLegacy.Continent != "OC" || mergedLegacy.Country != "AU" {
		t.Fatalf("expected legacy empty registration to preserve existing region, got %+v", mergedLegacy)
	}
}
