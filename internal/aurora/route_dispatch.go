package aurora

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/quasar/backend"
	"github.com/flaron-cdn/flaron/internal/routectx"
)

// dispatchRouteTarget handles a terminal ActionRoute. It parses the target
// URI, then either writes a routectx.Directive onto the request context and
// calls next, or emits a response directly.
func dispatchRouteTarget(w http.ResponseWriter, r *http.Request, a *Action, next http.Handler, domainCfg *pb.DomainConfig, dispatcher *backend.Dispatcher, logger *slog.Logger) {
	scheme, rest, err := parseRouteTarget(a.Target)
	if err != nil {
		logRouteError(logger, "route target parse failed", a.Target, err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	switch scheme {
	case SchemeOrigin:
		d := &routectx.Directive{HasOrigin: true, OriginName: rest}
		next.ServeHTTP(w, r.WithContext(routectx.WithDirective(r.Context(), d)))

	case SchemeRedirect:
		dispatchRedirectTarget(w, r, rest, logger)

	case SchemeFlare:
		if rest == "" {
			logRouteError(logger, "flare:// target missing name", a.Target, nil)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		d := &routectx.Directive{ForcedFlareName: rest}
		next.ServeHTTP(w, r.WithContext(routectx.WithDirective(r.Context(), d)))

	case SchemeNebula:
		path := rest
		if path == "" {
			logRouteError(logger, "nebula:// target missing path", a.Target, nil)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		if path[0] != '/' {
			path = "/" + path
		}
		d := &routectx.Directive{NebulaPath: path}
		next.ServeHTTP(w, r.WithContext(routectx.WithDirective(r.Context(), d)))

	case SchemeStorage:
		dispatchStorageTarget(w, r, rest, domainCfg, dispatcher, logger)

	default:
		// parseRouteTarget already filters unknown schemes; this is belt
		// and braces in case someone adds a scheme and forgets to update
		// the switch.
		logRouteError(logger, "route target scheme not handled", a.Target, errors.New(string(scheme)))
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}
}

// dispatchRedirectTarget emits an HTTP redirect for a redirect://<status>/<url>
// target. It validates the status is a 3xx code and guards against
// open-redirect, header injection, and non-http schemes.
func dispatchRedirectTarget(w http.ResponseWriter, r *http.Request, rest string, logger *slog.Logger) {
	status, rawURL, ok := splitRedirectRest(rest)
	if !ok {
		logRouteError(logger, "redirect:// malformed target", rest, nil)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	if status < 300 || status > 399 {
		logRouteError(logger, "redirect:// non-3xx status", rest, nil)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	if rawURL == "" {
		logRouteError(logger, "redirect:// empty URL", rest, nil)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	final := substituteURL(rawURL, r)
	if !isSafeRedirectURL(final) {
		logRouteError(logger, "redirect:// unsafe target after substitution", final, nil)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	http.Redirect(w, r, final, status)
}

// isSafeRedirectURL returns false if the redirect URL could be used for an
// open-redirect attack, header injection, or a non-http(s) scheme. Per knox
// OR-1: the operator template is trusted, but $path substitution pulls in
// request-controlled data that must not promote a relative path to an
// absolute URL or smuggle CRLF into the Location header.
func isSafeRedirectURL(u string) bool {
	if u == "" {
		return false
	}
	// Header injection guard: any ASCII control char (< 0x20 or 0x7f) in the
	// Location header allows response splitting or header corruption.
	for i := 0; i < len(u); i++ {
		if u[i] < 0x20 || u[i] == 0x7f {
			return false
		}
	}
	// Protocol-relative URL guard: "//evil.com/foo" is a cross-origin
	// redirect in browsers. Also reject backslash variants that some
	// browsers normalize to forward slashes.
	if strings.HasPrefix(u, "//") || strings.HasPrefix(u, "/\\") || strings.HasPrefix(u, "\\") {
		return false
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return false
	}
	// If a scheme is present it must be http or https with a non-empty host.
	// Absolute URLs with other schemes (javascript:, data:, file:) are rejected.
	if parsed.Scheme != "" {
		s := strings.ToLower(parsed.Scheme)
		if s != "http" && s != "https" || parsed.Host == "" {
			return false
		}
	}
	return true
}

func logRouteError(logger *slog.Logger, msg, target string, err error) {
	if logger == nil {
		return
	}
	if err != nil {
		logger.Error(msg, "target", target, "error", err)
		return
	}
	logger.Error(msg, "target", target)
}

// dispatchStorageTarget handles a storage://<binding>/<path> route target.
// It resolves the binding from the domain config, enforces capabilities and
// size limits, and proxies GET/PUT/DELETE/HEAD to the Quasar backend.
func dispatchStorageTarget(w http.ResponseWriter, r *http.Request, rest string, domainCfg *pb.DomainConfig, dispatcher *backend.Dispatcher, logger *slog.Logger) {
	if domainCfg == nil || dispatcher == nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	bindingName := rest[:slash]
	objectPath := rest[slash+1:]
	if objectPath == "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	if err := confinePath(objectPath); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	var binding *pb.BucketBinding
	for _, b := range domainCfg.BucketBindings {
		if b.LogicalName == bindingName {
			binding = b
			break
		}
	}
	if binding == nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	be, err := dispatcher.ForBucket(r.Context(), binding.BucketId)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		logRouteError(logger, "storage: backend lookup failed", binding.BucketId, err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	caps := binding.Capabilities

	switch r.Method {
	case http.MethodGet:
		if caps == nil || !caps.CanRead {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		rc, info, err := be.Get(r.Context(), objectPath)
		if err != nil {
			if errors.Is(err, backend.ErrObjectNotFound) {
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
			logRouteError(logger, "storage: get failed", objectPath, err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		defer func() { _ = rc.Close() }()
		w.Header().Set("Content-Type", info.ContentType)
		w.Header().Set("ETag", info.ETag)
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
		w.WriteHeader(http.StatusOK)
		if _, err := io.Copy(w, rc); err != nil {
			logRouteError(logger, "storage: copy response body failed", objectPath, err)
		}

	case http.MethodPut:
		if caps == nil || !caps.CanWrite {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		body := r.Body
		if binding.MaxObjectSizeBytes > 0 {
			if r.ContentLength > int64(binding.MaxObjectSizeBytes) {
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			body = http.MaxBytesReader(w, r.Body, int64(binding.MaxObjectSizeBytes))
		}
		ct := r.Header.Get("Content-Type")
		if ct == "" {
			ct = "application/octet-stream"
		}
		if _, err := be.Put(r.Context(), objectPath, body, r.ContentLength, ct); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			logRouteError(logger, "storage: put failed", objectPath, err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)

	case http.MethodDelete:
		if caps == nil || !caps.CanDelete {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		if err := be.Delete(r.Context(), objectPath); err != nil {
			if errors.Is(err, backend.ErrObjectNotFound) {
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
			logRouteError(logger, "storage: delete failed", objectPath, err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case http.MethodHead:
		if caps == nil || !caps.CanRead {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		info, err := be.Head(r.Context(), objectPath)
		if err != nil {
			if errors.Is(err, backend.ErrObjectNotFound) {
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
			logRouteError(logger, "storage: head failed", objectPath, err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", info.ContentType)
		w.Header().Set("ETag", info.ETag)
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
		w.WriteHeader(http.StatusOK)

	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// confinePath rejects object paths that escape the bucket root. Enforces the
// QR-F threat model: no ".." segments, no null bytes. Uses path.Clean to
// normalise and then verifies the result matches the original clean path.
func confinePath(p string) error {
	if strings.ContainsRune(p, 0) {
		return errors.New("null byte in path")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return errors.New("path traversal")
		}
	}
	// path.Clean normalises; if the result starts with ".." the path escapes root.
	if clean := path.Clean("/" + p); strings.HasPrefix(clean, "/..") {
		return errors.New("path traversal after clean")
	}
	return nil
}
