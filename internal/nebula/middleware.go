package nebula

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/flaron-cdn/flaron/internal/pipeline/cond"
	"github.com/flaron-cdn/flaron/internal/routectx"
)

// ConfigReader provides read access to per-site Nebula configuration.
// Implemented by *config.Store.
type ConfigReader interface {
	GetDomain(domain string) (*pb.DomainConfig, bool)
	GetNebulaDeployment(siteID string) (*pb.NebulaDeployment, bool)
}

// BlobOpener opens a content-addressed blob for reading. The returned
// ReadCloser is expected to implement io.ReadSeeker (the store returns
// *os.File). The int64 is the blob size. Implemented by *store.Store.
type BlobOpener interface {
	Open(contentHash string) (io.ReadCloser, int64, error)
}

// BlobPuller fetches a missing blob from peers. Called on the cold-miss
// path when the local store does not have the blob. Implemented by
// *dist.Puller.
type BlobPuller interface {
	PullSync(ctx context.Context, hash string) error
}

// HitRecorder records a single request hit for analytics rollup.
// Implemented by *HitCounter.
type HitRecorder interface {
	Record(siteID, path string)
}

// MiddlewareConfig configures the Nebula middleware.
type MiddlewareConfig struct {
	Config    ConfigReader
	Blobs     BlobOpener
	Puller    BlobPuller
	Hits      HitRecorder
	AllowHost func(domain string) bool
	Logger    *slog.Logger
}

// fileIndex is a per-deployment cache of RequestPath → NebulaFile for O(1) lookups.
type fileIndex struct {
	manifestHash string
	files        map[string]*pb.NebulaFile
}

// Middleware serves Nebula static assets and registers error page hooks.
type Middleware struct {
	config    ConfigReader
	blobs     BlobOpener
	puller    BlobPuller
	hits      HitRecorder
	allowHost func(domain string) bool
	logger    *slog.Logger

	mu      sync.RWMutex
	indices map[string]*fileIndex // domain → file index, invalidated on manifest change
}

// NewMiddleware creates the Nebula request-phase middleware.
func NewMiddleware(cfg MiddlewareConfig) *Middleware {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Middleware{
		config:    cfg.Config,
		blobs:     cfg.Blobs,
		puller:    cfg.Puller,
		hits:      cfg.Hits,
		allowHost: cfg.AllowHost,
		logger:    logger,
	}
}

// pullTimeout is the deadline for a cold-miss peer pull.
const (
	pullTimeout       = 10 * time.Second
	maxErrorPageBytes = 1 << 20 // 1 MiB cap on custom error page reads
)

// Wrap returns an http.Handler that serves Nebula static assets when
// Aurora dispatches to nebula://, and registers error page body hooks
// when the site has custom error pages configured.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain := strings.TrimSuffix(strings.ToLower(myhttp.StripPort(r.Host)), ".")
		if m.allowHost != nil && !m.allowHost(domain) {
			next.ServeHTTP(w, r)
			return
		}

		domCfg, ok := m.config.GetDomain(domain)
		if !ok || domCfg.Nebula == nil || !domCfg.Nebula.Enabled {
			next.ServeHTTP(w, r)
			return
		}
		nebCfg := domCfg.Nebula

		state := pipeline.FromContext(r.Context())

		if len(nebCfg.ErrorPages) > 0 && state != nil {
			m.registerErrorPageHook(state, domain, nebCfg)
		}

		cleanedPath := path.Clean(r.URL.Path)
		if !strings.HasPrefix(cleanedPath, "/") {
			cleanedPath = "/" + cleanedPath
		}
		for _, prefix := range nebCfg.BypassPathPrefixes {
			if prefix == "" {
				continue
			}
			if strings.HasPrefix(r.URL.Path, prefix) || strings.HasPrefix(cleanedPath, prefix) {
				next.ServeHTTP(w, r)
				return
			}
		}

		dir := routectx.FromRequest(r)
		if dir != nil {
			if dir.NebulaPath == "" {
				// Explicit Aurora directive to origin:// or flare:// — pass through.
				next.ServeHTTP(w, r)
				return
			}
			if state != nil {
				state.MarkCurrent("nebula")
			}
			m.serveBlob(w, r, domain, dir.NebulaPath, nebCfg)
			return
		}

		// No Aurora directive: serve directly when the domain has an active
		// Nebula deployment (standalone serves all non-bypassed paths with SPA
		// fallback / 404; overlay serves matching static files and falls through
		// to origin on miss).
		dep, hasDep := m.config.GetNebulaDeployment(domain)
		if !hasDep || len(dep.Files) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		if nebCfg.OverlayMode {
			if m.lookupFile(domain, dep, cleanedPath) == nil {
				next.ServeHTTP(w, r)
				return
			}
		}

		if state != nil {
			state.MarkCurrent("nebula")
		}

		m.serveBlob(w, r, domain, cleanedPath, nebCfg)
	})
}

// serveBlob resolves the nebula path to a blob hash and serves it via
// http.ServeContent for free Range/conditional support.
func (m *Middleware) serveBlob(
	w http.ResponseWriter,
	r *http.Request,
	domain, nebulaPath string,
	nebCfg *pb.NebulaConfig,
) {
	dep, ok := m.config.GetNebulaDeployment(domain)
	if !ok || len(dep.Files) == 0 {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	file := m.lookupFile(domain, dep, nebulaPath)
	if file == nil && nebCfg.SpaFallbackPath != "" {
		file = m.lookupFile(domain, dep, nebCfg.SpaFallbackPath)
	}
	if file == nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	rc, _, err := m.blobs.Open(file.ContentHash)
	if err != nil {
		if m.puller != nil {
			pullCtx, cancel := context.WithTimeout(r.Context(), pullTimeout)
			defer cancel()
			if pullErr := m.puller.PullSync(pullCtx, file.ContentHash); pullErr != nil {
				m.logger.Warn("nebula: cold-miss pull failed",
					"domain", domain, "path", nebulaPath,
					"hash", file.ContentHash, "error", pullErr)
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
			rc, _, err = m.blobs.Open(file.ContentHash)
			if err != nil {
				m.logger.Error("nebula: open after pull failed",
					"domain", domain, "hash", file.ContentHash, "error", err)
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
		} else {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
	}
	defer func() { _ = rc.Close() }()

	rs, ok := rc.(io.ReadSeeker)
	if !ok {
		m.logger.Error("nebula: blob does not implement io.ReadSeeker",
			"domain", domain, "hash", file.ContentHash)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if file.Etag != "" {
		w.Header().Set("ETag", file.Etag)
	}
	if file.ContentType != "" {
		w.Header().Set("Content-Type", file.ContentType)
	}
	if file.ContentEncoding != "" {
		w.Header().Set("Content-Encoding", file.ContentEncoding)
	}
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if ct := file.ContentType; strings.HasPrefix(ct, "text/html") || strings.HasPrefix(ct, "image/svg+xml") {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'")
	}

	http.ServeContent(w, r, "", time.Time{}, rs)

	if m.hits != nil {
		// Record hits against the resolved manifest RequestPath (never raw missing
		// SPA-fallback paths) to prevent unauthenticated HitCounter/Plasma OOM.
		hitPath := file.RequestPath
		if hitPath == "" {
			hitPath = nebulaPath
		}
		m.hits.Record(domain, hitPath)
	}
}

// registerErrorPageHook registers a PhaseResponseBody hook that replaces
// 4xx/5xx response bodies with the site's configured error pages.
func (m *Middleware) registerErrorPageHook(
	state *pipeline.State,
	domain string,
	nebCfg *pb.NebulaConfig,
) {
	errorPages := nebCfg.ErrorPages
	capturedBlobs := m.blobs
	capturedPuller := m.puller
	capturedLogger := m.logger

	err := state.RegisterHook(pipeline.Hook{
		Name:     "nebula-error-page",
		Owner:    "nebula:" + domain,
		Phase:    pipeline.PhaseResponseBody,
		Priority: 50,
		Cond: cond.And(
			cond.Or(cond.OnStatus4xx(), cond.OnStatus5xx()),
			cond.Not(cond.OnGenerator("aurora")),
		),
		Fn: func(snap *pipeline.ResponseSnapshot) error {
			status := snap.Status()
			hash, ok := errorPages[int32(status)]
			if !ok {
				return nil
			}

			if !isValidHexHash(hash) {
				capturedLogger.Warn("nebula: invalid error page blob hash",
					"domain", domain, "status", status, "hash", hash)
				return nil
			}
			// If the site has a deployment manifest, verify the error page hash
			// belongs to this site to prevent cross-site blob disclosure.
			if dep, hasDep := m.config.GetNebulaDeployment(domain); hasDep && len(dep.Files) > 0 {
				owned := false
				for _, f := range dep.Files {
					if f.ContentHash == hash {
						owned = true
						break
					}
				}
				if !owned {
					capturedLogger.Warn("nebula: error page hash not owned by site deployment",
						"domain", domain, "status", status, "hash", hash)
					return nil
				}
			}

			rc, _, openErr := capturedBlobs.Open(hash)
			if openErr != nil && capturedPuller != nil {
				pullCtx, cancel := context.WithTimeout(context.Background(), pullTimeout)
				pullErr := capturedPuller.PullSync(pullCtx, hash)
				cancel()
				if pullErr == nil {
					rc, _, openErr = capturedBlobs.Open(hash)
				}
			}
			if openErr != nil {
				capturedLogger.Warn("nebula: error page blob missing",
					"domain", domain, "status", status, "hash", hash, "error", openErr)
				return nil
			}
			defer func() { _ = rc.Close() }()

			body, readErr := io.ReadAll(io.LimitReader(rc, maxErrorPageBytes+1))
			if readErr != nil {
				capturedLogger.Warn("nebula: error page read failed",
					"domain", domain, "status", status, "error", readErr)
				return nil
			}
			if len(body) > maxErrorPageBytes {
				capturedLogger.Warn("nebula: error page exceeds 1 MiB cap",
					"domain", domain, "status", status, "hash", hash)
				return nil
			}

			if setErr := snap.SetBody(body); setErr != nil {
				if errors.Is(setErr, pipeline.ErrBodyTooLarge) {
					capturedLogger.Warn("nebula: error page exceeds body buffer",
						"domain", domain, "status", status, "size", len(body))
				}
				return fmt.Errorf("nebula: set error page body: %w", setErr)
			}

			snap.Headers().Set("Content-Type", "text/html; charset=utf-8")
			snap.Headers().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'")
			return nil
		},
	})
	if err != nil {
		m.logger.Warn("nebula: error page hook registration failed",
			"domain", domain, "error", err)
	}
}

func isValidHexHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// lookupFile returns the NebulaFile for path within dep. It maintains a
// per-domain cache keyed by manifest hash so repeated lookups within the
// same deployment are O(1) after the first build.
func (m *Middleware) lookupFile(domain string, dep *pb.NebulaDeployment, reqPath string) *pb.NebulaFile {
	m.mu.RLock()
	idx := m.indices[domain]
	m.mu.RUnlock()

	if idx == nil || idx.manifestHash != dep.ManifestHash {
		fileMap := make(map[string]*pb.NebulaFile, len(dep.Files))
		for _, f := range dep.Files {
			fileMap[f.RequestPath] = f
		}
		idx = &fileIndex{manifestHash: dep.ManifestHash, files: fileMap}
		m.mu.Lock()
		if m.indices == nil {
			m.indices = make(map[string]*fileIndex)
		}
		m.indices[domain] = idx
		m.mu.Unlock()
	}

	if f := idx.files[reqPath]; f != nil {
		return f
	}
	// Resolve directory index ("/" -> "/index.html", "/docs" or "/docs/" -> "/docs/index.html").
	idxPath := strings.TrimSuffix(reqPath, "/") + "/index.html"
	return idx.files[idxPath]
}
