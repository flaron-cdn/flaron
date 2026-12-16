// Package routectx carries Aurora routing directives on a request context.
//
// Aurora's Route action with a scheme-prefixed target (origin://, flare://,
// nebula://) writes a Directive on the request context before calling the
// next handler. Downstream middlewares read the directive to steer the
// request: the proxy uses OriginName to pick a named origin, Corona uses
// ForcedFlareName to bypass FlareRoute matching, and the Nebula middleware
// uses NebulaPath to serve a rewritten static asset path.
//
// This package lives outside aurora to avoid import cycles between the
// writers (aurora) and readers (proxy, corona, nebula).
package routectx

import (
	"context"
	"net/http"
)

type directiveKey struct{}

// Directive is the Aurora routing directive attached to a request context.
// A non-nil directive always has exactly one of the dispatch fields set.
type Directive struct {
	// HasOrigin is true when Aurora dispatched an origin:// target. The
	// proxy uses this flag (not OriginName alone) to distinguish "no
	// directive" from "origin:// with empty name means default origin".
	HasOrigin bool

	// OriginName is the name of a named origin server, empty means the
	// site's default origin. Valid only when HasOrigin is true.
	OriginName string

	// ForcedFlareName names a flare that must handle the request regardless
	// of FlareRoute matching. Corona reads this during its flare lookup.
	ForcedFlareName string

	// NebulaPath is the rewritten static asset request path. The Nebula
	// middleware serves this path instead of the incoming URL path, and
	// treats a miss as a hard 404 rather than falling through to origin.
	NebulaPath string
}

// WithDirective returns a child context carrying d. If d is nil the parent
// context is returned unchanged.
func WithDirective(ctx context.Context, d *Directive) context.Context {
	if d == nil {
		return ctx
	}
	return context.WithValue(ctx, directiveKey{}, d)
}

// FromRequest returns the routing directive attached to r, or nil when no
// directive is present or r is nil.
func FromRequest(r *http.Request) *Directive {
	if r == nil {
		return nil
	}
	return FromContext(r.Context())
}

// FromContext returns the routing directive attached to ctx, or nil.
func FromContext(ctx context.Context) *Directive {
	if ctx == nil {
		return nil
	}
	v := ctx.Value(directiveKey{})
	if v == nil {
		return nil
	}
	d, _ := v.(*Directive)
	return d
}
