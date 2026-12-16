// Package cond contains reusable hook condition predicates. Callers pass
// these to pipeline.Hook.Cond to gate hook execution on snapshot properties.
package cond

import (
	"strings"

	"github.com/flaron-cdn/flaron/internal/pipeline"
)

// OnStatus returns a condition that fires when the snapshot status equals
// one of the supplied codes.
func OnStatus(codes ...int) pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		got := snap.Status()
		for _, c := range codes {
			if got == c {
				return true
			}
		}
		return false
	}
}

// OnStatus2xx fires when the snapshot status is in [200, 300).
func OnStatus2xx() pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		s := snap.Status()
		return s >= 200 && s < 300
	}
}

// OnStatus3xx fires when the snapshot status is in [300, 400).
func OnStatus3xx() pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		s := snap.Status()
		return s >= 300 && s < 400
	}
}

// OnStatus4xx fires when the snapshot status is in [400, 500).
func OnStatus4xx() pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		s := snap.Status()
		return s >= 400 && s < 500
	}
}

// OnStatus5xx fires when the snapshot status is in [500, 600).
func OnStatus5xx() pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		s := snap.Status()
		return s >= 500 && s < 600
	}
}

// OnGenerator fires when the recorded generator matches any of the names.
func OnGenerator(names ...string) pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		got := snap.Generator()
		for _, n := range names {
			if got == n {
				return true
			}
		}
		return false
	}
}

// OnContentType fires when the response Content-Type (with parameters
// stripped) matches any of the supplied types. Comparison is case
// insensitive.
func OnContentType(types ...string) pipeline.Condition {
	lower := make([]string, len(types))
	for i, t := range types {
		lower[i] = strings.ToLower(t)
	}
	return func(snap *pipeline.ResponseSnapshot) bool {
		got := strings.ToLower(snap.ContentType())
		for _, t := range lower {
			if got == t {
				return true
			}
		}
		return false
	}
}

// OnMethod fires when the request method matches any of methods. Methods
// are compared case sensitively (HTTP methods are canonical upper).
func OnMethod(methods ...string) pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		got := snap.Request().Method
		for _, m := range methods {
			if got == m {
				return true
			}
		}
		return false
	}
}

// OnPathPrefix fires when the request URL path starts with any of prefixes.
func OnPathPrefix(prefixes ...string) pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		path := snap.Request().URL.Path
		for _, p := range prefixes {
			if strings.HasPrefix(path, p) {
				return true
			}
		}
		return false
	}
}

// And composes conditions with logical AND. With zero conditions the
// result is always true.
func And(conds ...pipeline.Condition) pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		for _, c := range conds {
			if c == nil {
				continue
			}
			if !c(snap) {
				return false
			}
		}
		return true
	}
}

// Or composes conditions with logical OR. With zero conditions the result
// is always false.
func Or(conds ...pipeline.Condition) pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		for _, c := range conds {
			if c == nil {
				continue
			}
			if c(snap) {
				return true
			}
		}
		return false
	}
}

// Not negates a condition. A nil inner condition becomes false (since nil
// is treated as "always true").
func Not(c pipeline.Condition) pipeline.Condition {
	return func(snap *pipeline.ResponseSnapshot) bool {
		if c == nil {
			return false
		}
		return !c(snap)
	}
}
