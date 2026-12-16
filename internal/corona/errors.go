package corona

import "errors"

var (
	ErrConcurrencyLimit = errors.New("corona: per-flare concurrency limit reached")
	ErrGlobalLimit      = errors.New("corona: node-level execution limit reached")
	ErrFlareNotFound    = errors.New("corona: flare not found")
	ErrFlareDisabled    = errors.New("corona: flare is disabled")
	ErrNoRouteMatch     = errors.New("corona: no flare matches this route")
	ErrFetchLimit       = errors.New("corona: fetch request limit exceeded")
	ErrFetchBlocked     = errors.New("corona: fetch blocked by SSRF protection")
	ErrFetchTimeout     = errors.New("corona: fetch request timed out")

	ErrWSNotSupported  = errors.New("corona: flare does not support websocket")
	ErrWSSiteLimit     = errors.New("corona: per-site websocket connection limit reached")
	ErrWSNodeLimit     = errors.New("corona: per-node websocket connection limit reached")
	ErrWSRateLimit     = errors.New("corona: websocket inbound rate limit exceeded")
	ErrWSSessionExpiry = errors.New("corona: websocket session expired")
	ErrWSIdleTimeout   = errors.New("corona: websocket idle timeout")
)
