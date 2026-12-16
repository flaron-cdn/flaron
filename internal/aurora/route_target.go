package aurora

import (
	"errors"
	"fmt"
	"strings"
)

// RouteScheme is a recognized Aurora Route action target scheme.
type RouteScheme string

const (
	// SchemeOrigin proxies the request to an origin server.
	// URI form: origin://[name]. Empty name means the site default origin.
	SchemeOrigin RouteScheme = "origin"

	// SchemeRedirect emits an HTTP redirect response.
	// URI form: redirect://<status>/<url>.
	SchemeRedirect RouteScheme = "redirect"

	// SchemeFlare forces a named flare to handle the request regardless of
	// FlareRoute matching. URI form: flare://<name>.
	SchemeFlare RouteScheme = "flare"

	// SchemeNebula serves a static asset from Nebula. URI form: nebula://<path>.
	// The path is the rewritten request path relative to the site root.
	SchemeNebula RouteScheme = "nebula"

	// SchemeStorage routes to a Quasar bucket object. URI form:
	// storage://<binding>/<path>. Supported from Flaron v1.1.
	SchemeStorage RouteScheme = "storage"
)

// Route target parsing errors. Callers use errors.Is to classify failures.
var (
	// ErrRouteTargetEmpty indicates the target string was empty.
	ErrRouteTargetEmpty = errors.New("aurora: route target is empty")

	// ErrRouteTargetMissingScheme indicates the target lacked the "://" separator.
	ErrRouteTargetMissingScheme = errors.New("aurora: route target missing scheme separator")

	// ErrRouteTargetUnknownScheme indicates the scheme is not in the allowlist.
	ErrRouteTargetUnknownScheme = errors.New("aurora: unknown route target scheme")

	// ErrRouteTargetStorageUnavailable is kept for compatibility; no longer
	// returned by ValidateRouteTarget in v1.1.
	ErrRouteTargetStorageUnavailable = errors.New("aurora: storage:// route targets are not available in flaron v1.0; ship in v1.1 with Quasar")
)

// parseRouteTarget parses an Aurora Route action target URI into its scheme
// and scheme-specific remainder.
//
// Valid schemes: origin, redirect, flare, nebula, storage. Unknown schemes
// return ErrRouteTargetUnknownScheme. The parser does not validate the
// remainder beyond non-emptiness rules enforced by the scheme-specific
// handlers; callers must validate format per scheme.
//
// storage:// parses successfully. Config-load code is expected to reject
// it with ErrRouteTargetStorageUnavailable before it reaches the runtime.
func parseRouteTarget(target string) (RouteScheme, string, error) {
	if target == "" {
		return "", "", ErrRouteTargetEmpty
	}
	idx := strings.Index(target, "://")
	if idx <= 0 {
		return "", "", fmt.Errorf("%w: %q", ErrRouteTargetMissingScheme, target)
	}
	scheme := RouteScheme(strings.ToLower(target[:idx]))
	rest := target[idx+3:]
	switch scheme {
	case SchemeOrigin, SchemeRedirect, SchemeFlare, SchemeNebula, SchemeStorage:
		return scheme, rest, nil
	default:
		return "", "", fmt.Errorf("%w: %q", ErrRouteTargetUnknownScheme, string(scheme))
	}
}

// ValidateRouteTarget returns nil if target is a well-formed Route action
// target. This is the config-time gate: it parses the target and applies
// scheme-specific shape checks.
func ValidateRouteTarget(target string) error {
	scheme, rest, err := parseRouteTarget(target)
	if err != nil {
		return err
	}
	switch scheme {
	case SchemeStorage:
		if rest == "" || !strings.Contains(rest, "/") {
			return fmt.Errorf("aurora: storage:// target must be <binding>/<path>")
		}
		return nil
	case SchemeOrigin:
		return nil
	case SchemeFlare:
		if rest == "" {
			return fmt.Errorf("aurora: flare:// target requires a flare name")
		}
		return nil
	case SchemeNebula:
		if rest == "" {
			return fmt.Errorf("aurora: nebula:// target requires a path")
		}
		return nil
	case SchemeRedirect:
		return validateRedirectRest(rest)
	default:
		return fmt.Errorf("%w: %q", ErrRouteTargetUnknownScheme, string(scheme))
	}
}

// validateRedirectRest checks that a redirect:// remainder has the form
// "<status>/<url>" with a 3xx status and a non-empty URL.
func validateRedirectRest(rest string) error {
	status, url, ok := splitRedirectRest(rest)
	if !ok {
		return fmt.Errorf("aurora: redirect:// target must be <status>/<url>")
	}
	if status < 300 || status > 399 {
		return fmt.Errorf("aurora: redirect:// status %d is not a 3xx code", status)
	}
	if url == "" {
		return fmt.Errorf("aurora: redirect:// target has empty URL")
	}
	return nil
}

// splitRedirectRest splits "<status>/<url>" into the integer status and URL.
func splitRedirectRest(rest string) (status int, url string, ok bool) {
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return 0, "", false
	}
	statusStr := rest[:slash]
	url = rest[slash+1:]
	if _, err := fmt.Sscanf(statusStr, "%d", &status); err != nil {
		return 0, "", false
	}
	// Reject status strings with trailing garbage (e.g. "302x").
	if fmt.Sprintf("%d", status) != statusStr {
		return 0, "", false
	}
	return status, url, true
}
