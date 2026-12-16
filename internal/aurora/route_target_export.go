package aurora

// ParseRouteTarget is the exported wrapper around parseRouteTarget for use by
// external test helpers (pkg/coronatest) that need to construct and inspect
// synthetic Aurora directives without copying parser logic.
//
// Production callers inside this package use parseRouteTarget directly. This
// wrapper exists solely so test consumers in other packages can build directives
// against the same parser the runtime uses, eliminating the risk of test code
// drifting away from production parsing rules.
//
// The contract matches parseRouteTarget exactly: returns the recognized scheme,
// the scheme-specific remainder, and one of the ErrRouteTarget* sentinels for
// classification via errors.Is.
func ParseRouteTarget(target string) (RouteScheme, string, error) {
	return parseRouteTarget(target)
}
