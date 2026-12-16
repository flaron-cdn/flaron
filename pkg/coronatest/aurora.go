package coronatest

import (
	"fmt"

	"github.com/flaron-cdn/flaron/internal/aurora"
)

// Aurora route-target test helpers.
//
// External test consumers (downstream packages, integration tests, fixtures)
// need to construct synthetic Aurora Route directives without importing
// internal/aurora directly. This file re-exports the route target parser
// surface and provides typed constructors for each recognized scheme so test
// code does not concatenate raw URI strings by hand.
//
// Constructors return strings (not typed objects) because Aurora's Route
// action target is itself a string field on the protobuf rule. The contract:
// any string returned by these constructors is guaranteed to round-trip
// through ParseRouteTarget producing the matching scheme.

// RouteScheme is a recognized Aurora Route action target scheme. Mirrors
// aurora.RouteScheme.
type RouteScheme = aurora.RouteScheme

// Recognized route target schemes. Mirrors aurora.Scheme*.
const (
	SchemeOrigin   = aurora.SchemeOrigin
	SchemeRedirect = aurora.SchemeRedirect
	SchemeFlare    = aurora.SchemeFlare
	SchemeNebula   = aurora.SchemeNebula
	SchemeStorage  = aurora.SchemeStorage
)

// Route target parsing error sentinels. Mirrors aurora.ErrRouteTarget*.
// Test consumers compare with errors.Is.
var (
	ErrRouteTargetEmpty              = aurora.ErrRouteTargetEmpty
	ErrRouteTargetMissingScheme      = aurora.ErrRouteTargetMissingScheme
	ErrRouteTargetUnknownScheme      = aurora.ErrRouteTargetUnknownScheme
	ErrRouteTargetStorageUnavailable = aurora.ErrRouteTargetStorageUnavailable
)

// ParseRouteTarget parses an Aurora Route action target URI into its scheme
// and scheme-specific remainder. Wraps aurora.ParseRouteTarget so test
// consumers do not import internal/aurora directly.
func ParseRouteTarget(target string) (RouteScheme, string, error) {
	return aurora.ParseRouteTarget(target)
}

// ValidateRouteTarget reports whether target is a well-formed Aurora Route
// action target acceptable to a v1.0 config load. Wraps
// aurora.ValidateRouteTarget so test consumers do not import internal/aurora
// directly.
func ValidateRouteTarget(target string) error {
	return aurora.ValidateRouteTarget(target)
}

// OriginTarget builds an origin:// route target. Pass an empty name for the
// site default origin; pass a name string to select a named origin.
//
//	OriginTarget("")    -> "origin://"
//	OriginTarget("api") -> "origin://api"
func OriginTarget(name string) string {
	return "origin://" + name
}

// RedirectTarget builds a redirect:// route target. status must be a 3xx
// code; url is the destination, which may contain Aurora variable
// substitutions like $path or $query. The constructor does not validate
// status or url; pass the result to ValidateRouteTarget for that.
//
//	RedirectTarget(302, "https://new.example.com$path")
//	  -> "redirect://302/https://new.example.com$path"
func RedirectTarget(status int, url string) string {
	return fmt.Sprintf("redirect://%d/%s", status, url)
}

// FlareTarget builds a flare:// route target naming the flare to invoke.
//
//	FlareTarget("hello-world") -> "flare://hello-world"
func FlareTarget(name string) string {
	return "flare://" + name
}

// NebulaTarget builds a nebula:// route target. path is the request path the
// asset is served from, including the leading slash.
//
//	NebulaTarget("/index.html") -> "nebula:///index.html"
func NebulaTarget(path string) string {
	return "nebula://" + path
}

// StorageTarget builds a storage:// route target naming a Quasar binding and
// the object path within it. Reserved for Flaron v1.1; v1.0 ValidateRouteTarget
// rejects these with ErrRouteTargetStorageUnavailable. Test fixtures use this
// constructor to build the rejection cases.
//
//	StorageTarget("user_profiles", "alice.json")
//	  -> "storage://user_profiles/alice.json"
func StorageTarget(binding, path string) string {
	return "storage://" + binding + "/" + path
}
