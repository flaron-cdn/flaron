package nebula_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/nebula"
	"github.com/flaron-cdn/flaron/internal/nebula/store"
	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/flaron-cdn/flaron/internal/routectx"
)

// --- test doubles ---

type stubConfig struct {
	domains     map[string]*pb.DomainConfig
	deployments map[string]*pb.NebulaDeployment
}

func (c *stubConfig) GetDomain(domain string) (*pb.DomainConfig, bool) {
	d, ok := c.domains[domain]
	return d, ok
}

func (c *stubConfig) GetNebulaDeployment(siteID string) (*pb.NebulaDeployment, bool) {
	d, ok := c.deployments[siteID]
	return d, ok
}

type stubHits struct {
	recorded []hitRecord
}

type hitRecord struct {
	siteID string
	path   string
}

func (h *stubHits) Record(siteID, path string) {
	h.recorded = append(h.recorded, hitRecord{siteID: siteID, path: path})
}

type stubPuller struct {
	called bool
	err    error
}

func (p *stubPuller) PullSync(_ context.Context, _ string) error {
	p.called = true
	return p.err
}

func blobHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func putBlob(t *testing.T, s *store.Store, body []byte) string {
	t.Helper()
	hash := blobHash(body)
	err := s.Put(hash, bytes.NewReader(body), int64(len(body)))
	if err != nil && !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("put blob: %v", err)
	}
	return hash
}

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	return s
}

func newPipelineHandler(inner http.Handler) http.Handler {
	p := pipeline.New(nil)
	return p.Handler(inner)
}

// --- tests ---

func TestMiddleware_PassThrough_NoDomain(t *testing.T) {
	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: &stubConfig{},
		Blobs:  newTestStore(t),
	})

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	handler := newPipelineHandler(mw.Wrap(next))
	req := httptest.NewRequest("GET", "http://unknown.example.com/foo", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Fatal("expected next handler to be called")
	}
}

func TestMiddleware_PassThrough_NebulaDisabled(t *testing.T) {
	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{Enabled: false},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  newTestStore(t),
	})

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	handler := newPipelineHandler(mw.Wrap(next))
	req := httptest.NewRequest("GET", "http://example.com/foo", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Fatal("expected next handler to be called for disabled nebula")
	}
}

func TestMiddleware_PassThrough_NoNebulaDirective(t *testing.T) {
	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{Enabled: true},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  newTestStore(t),
	})

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	handler := newPipelineHandler(mw.Wrap(next))
	req := httptest.NewRequest("GET", "http://example.com/foo", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Fatal("expected next handler to be called without nebula directive")
	}
}

func TestMiddleware_ServesBlob(t *testing.T) {
	blobStore := newTestStore(t)
	body := []byte("<html>hello nebula</html>")
	hash := putBlob(t, blobStore, body)

	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{Enabled: true},
			},
		},
		deployments: map[string]*pb.NebulaDeployment{
			"example.com": {
				SiteId: "example.com",
				Files: []*pb.NebulaFile{
					{
						RequestPath: "/index.html",
						ContentHash: hash,
						ContentType: "text/html",
						Etag:        `"abc123"`,
						Size:        int64(len(body)),
					},
				},
			},
		},
	}

	hits := &stubHits{}
	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  blobStore,
		Hits:   hits,
	})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called for nebula dispatch")
	})

	inner := mw.Wrap(next)
	handler := newPipelineHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := routectx.WithDirective(r.Context(), &routectx.Directive{
			NebulaPath: "/index.html",
		})
		inner.ServeHTTP(w, r.WithContext(ctx))
	}))

	req := httptest.NewRequest("GET", "http://example.com/index.html", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Type") != "text/html" {
		t.Fatalf("expected text/html content-type, got %q", rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("ETag") != `"abc123"` {
		t.Fatalf("expected etag, got %q", rec.Header().Get("ETag"))
	}
	if rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("unexpected cache-control: %q", rec.Header().Get("Cache-Control"))
	}
	if !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatalf("body mismatch: got %q", rec.Body.String())
	}

	if len(hits.recorded) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits.recorded))
	}
	if hits.recorded[0].siteID != "example.com" || hits.recorded[0].path != "/index.html" {
		t.Fatalf("unexpected hit: %+v", hits.recorded[0])
	}
}

func TestMiddleware_404_MissingBlob(t *testing.T) {
	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{Enabled: true},
			},
		},
		deployments: map[string]*pb.NebulaDeployment{
			"example.com": {
				SiteId: "example.com",
				Files:  []*pb.NebulaFile{},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  newTestStore(t),
	})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next should not be called")
	})

	inner := mw.Wrap(next)
	handler := newPipelineHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := routectx.WithDirective(r.Context(), &routectx.Directive{
			NebulaPath: "/missing.html",
		})
		inner.ServeHTTP(w, r.WithContext(ctx))
	}))

	req := httptest.NewRequest("GET", "http://example.com/missing.html", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}

func TestMiddleware_SPAFallback(t *testing.T) {
	blobStore := newTestStore(t)
	body := []byte("<html>SPA</html>")
	hash := putBlob(t, blobStore, body)

	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{
					Enabled:         true,
					SpaFallbackPath: "/index.html",
				},
			},
		},
		deployments: map[string]*pb.NebulaDeployment{
			"example.com": {
				SiteId: "example.com",
				Files: []*pb.NebulaFile{
					{
						RequestPath: "/index.html",
						ContentHash: hash,
						ContentType: "text/html",
						Size:        int64(len(body)),
					},
				},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  blobStore,
	})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next should not be called")
	})

	inner := mw.Wrap(next)
	handler := newPipelineHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := routectx.WithDirective(r.Context(), &routectx.Directive{
			NebulaPath: "/unknown/route",
		})
		inner.ServeHTTP(w, r.WithContext(ctx))
	}))

	req := httptest.NewRequest("GET", "http://example.com/unknown/route", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from SPA fallback, got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatalf("body mismatch: got %q", rec.Body.String())
	}
}

func TestMiddleware_BypassPrefix(t *testing.T) {
	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{
					Enabled:            true,
					BypassPathPrefixes: []string{"/api/"},
				},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  newTestStore(t),
	})

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	inner := mw.Wrap(next)
	handler := newPipelineHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := routectx.WithDirective(r.Context(), &routectx.Directive{
			NebulaPath: "/api/data",
		})
		inner.ServeHTTP(w, r.WithContext(ctx))
	}))

	req := httptest.NewRequest("GET", "http://example.com/api/data", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Fatal("expected bypass to call next handler")
	}
}

func TestMiddleware_ErrorPageHook(t *testing.T) {
	blobStore := newTestStore(t)
	errorBody := []byte("<html>custom 404</html>")
	errorHash := putBlob(t, blobStore, errorBody)

	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{
					Enabled: true,
					ErrorPages: map[int32]string{
						404: errorHash,
					},
				},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  blobStore,
	})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("default 404"))
	})

	handler := newPipelineHandler(mw.Wrap(next))

	req := httptest.NewRequest("GET", "http://example.com/missing", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}

	gotBody := rec.Body.String()
	if !strings.Contains(gotBody, "custom 404") {
		t.Fatalf("expected error page body, got %q", gotBody)
	}
}

func TestMiddleware_ColdMiss_PullSync(t *testing.T) {
	blobStore := newTestStore(t)
	body := []byte("<html>pulled</html>")
	hash := blobHash(body)

	puller := &stubPuller{}

	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{Enabled: true},
			},
		},
		deployments: map[string]*pb.NebulaDeployment{
			"example.com": {
				SiteId: "example.com",
				Files: []*pb.NebulaFile{
					{
						RequestPath: "/pulled.html",
						ContentHash: hash,
						ContentType: "text/html",
						Size:        int64(len(body)),
					},
				},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  blobStore,
		Puller: puller,
	})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next should not be called")
	})

	inner := mw.Wrap(next)
	handler := newPipelineHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := routectx.WithDirective(r.Context(), &routectx.Directive{
			NebulaPath: "/pulled.html",
		})
		inner.ServeHTTP(w, r.WithContext(ctx))
	}))

	req := httptest.NewRequest("GET", "http://example.com/pulled.html", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !puller.called {
		t.Fatal("expected puller to be called on cold miss")
	}
	// Pull was called but we didn't actually add the blob, so this should 500
	// after the pull succeeds but open still fails
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 after pull with missing blob, got %d", rec.Code)
	}
}

func TestMiddleware_ColdMiss_PullFails(t *testing.T) {
	blobStore := newTestStore(t)
	body := []byte("<html>unreachable</html>")
	hash := blobHash(body)

	puller := &stubPuller{err: errors.New("all peers failed")}

	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{Enabled: true},
			},
		},
		deployments: map[string]*pb.NebulaDeployment{
			"example.com": {
				SiteId: "example.com",
				Files: []*pb.NebulaFile{
					{
						RequestPath: "/unreachable.html",
						ContentHash: hash,
						ContentType: "text/html",
						Size:        int64(len(body)),
					},
				},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  blobStore,
		Puller: puller,
	})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next should not be called")
	})

	inner := mw.Wrap(next)
	handler := newPipelineHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := routectx.WithDirective(r.Context(), &routectx.Directive{
			NebulaPath: "/unreachable.html",
		})
		inner.ServeHTTP(w, r.WithContext(ctx))
	}))

	req := httptest.NewRequest("GET", "http://example.com/unreachable.html", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on pull failure, got %d", rec.Code)
	}
}

func TestMiddleware_RangeRequest(t *testing.T) {
	blobStore := newTestStore(t)
	body := []byte("0123456789abcdef")
	hash := putBlob(t, blobStore, body)

	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"example.com": {
				Domain: "example.com",
				Nebula: &pb.NebulaConfig{Enabled: true},
			},
		},
		deployments: map[string]*pb.NebulaDeployment{
			"example.com": {
				SiteId: "example.com",
				Files: []*pb.NebulaFile{
					{
						RequestPath: "/data.bin",
						ContentHash: hash,
						ContentType: "application/octet-stream",
						Size:        int64(len(body)),
					},
				},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  blobStore,
	})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next should not be called")
	})

	inner := mw.Wrap(next)
	handler := newPipelineHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := routectx.WithDirective(r.Context(), &routectx.Directive{
			NebulaPath: "/data.bin",
		})
		inner.ServeHTTP(w, r.WithContext(ctx))
	}))

	req := httptest.NewRequest("GET", "http://example.com/data.bin", nil)
	req.Header.Set("Range", "bytes=0-3")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusPartialContent {
		t.Fatalf("expected 206, got %d", rec.Code)
	}
	got, _ := io.ReadAll(rec.Body)
	if string(got) != "0123" {
		t.Fatalf("expected partial body '0123', got %q", string(got))
	}
}

func TestMiddleware_StandaloneWithoutAuroraDirective(t *testing.T) {
	blobStore := newTestStore(t)
	indexBody := []byte("<html>standalone index</html>")
	helloBody := []byte("hello standalone nebula")
	indexHash := putBlob(t, blobStore, indexBody)
	helloHash := putBlob(t, blobStore, helloBody)

	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"static.example.test": {
				Domain: "static.example.test",
				Nebula: &pb.NebulaConfig{
					Enabled:            true,
					OverlayMode:        false,
					BypassPathPrefixes: []string{"/api/"},
				},
			},
		},
		deployments: map[string]*pb.NebulaDeployment{
			"static.example.test": {
				SiteId:       "static.example.test",
				ManifestHash: "manifest-v1",
				Files: []*pb.NebulaFile{
					{RequestPath: "/index.html", ContentHash: indexHash, Size: int64(len(indexBody)), ContentType: "text/html"},
					{RequestPath: "/hello.txt", ContentHash: helloHash, Size: int64(len(helloBody)), ContentType: "text/plain"},
				},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  blobStore,
	})

	proxyCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalled = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied"))
	})
	handler := newPipelineHandler(mw.Wrap(next))

	// 1. Direct asset with non-standard Host port & uppercase domain serves 200 without Aurora directive.
	req := httptest.NewRequest("GET", "https://STATIC.EXAMPLE.TEST:18443/hello.txt", nil)
	req.Host = "STATIC.EXAMPLE.TEST:18443"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != string(helloBody) {
		t.Fatalf("standalone /hello.txt: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if proxyCalled {
		t.Fatal("standalone static hit must not fall through to origin proxy")
	}

	// 2. Root "/" resolves to "/index.html".
	recRoot := httptest.NewRecorder()
	handler.ServeHTTP(recRoot, httptest.NewRequest("GET", "https://static.example.test:18443/", nil))
	if recRoot.Code != http.StatusOK || recRoot.Body.String() != string(indexBody) {
		t.Fatalf("standalone /: code=%d body=%q", recRoot.Code, recRoot.Body.String())
	}

	// 3. Missing path in standalone mode returns 404 (never falls through to proxy!).
	recMiss := httptest.NewRecorder()
	handler.ServeHTTP(recMiss, httptest.NewRequest("GET", "https://static.example.test/does-not-exist", nil))
	if recMiss.Code != http.StatusNotFound || proxyCalled {
		t.Fatalf("standalone miss: want 404 without proxy, got code=%d proxyCalled=%v", recMiss.Code, proxyCalled)
	}

	// 4. BypassPathPrefixes still falls through to next.
	recBypass := httptest.NewRecorder()
	handler.ServeHTTP(recBypass, httptest.NewRequest("GET", "https://static.example.test/api/status", nil))
	if recBypass.Code != http.StatusOK || !proxyCalled {
		t.Fatalf("bypass prefix did not reach next: code=%d proxyCalled=%v", recBypass.Code, proxyCalled)
	}
}

func TestMiddleware_OverlayWithoutAuroraDirective(t *testing.T) {
	blobStore := newTestStore(t)
	assetBody := []byte("overlay static file")
	assetHash := putBlob(t, blobStore, assetBody)

	cfg := &stubConfig{
		domains: map[string]*pb.DomainConfig{
			"overlay.example.test": {
				Domain: "overlay.example.test",
				Nebula: &pb.NebulaConfig{
					Enabled:     true,
					OverlayMode: true,
				},
			},
		},
		deployments: map[string]*pb.NebulaDeployment{
			"overlay.example.test": {
				SiteId:       "overlay.example.test",
				ManifestHash: "manifest-overlay",
				Files: []*pb.NebulaFile{
					{RequestPath: "/hello.txt", ContentHash: assetHash, Size: int64(len(assetBody)), ContentType: "text/plain"},
				},
			},
		},
	}

	mw := nebula.NewMiddleware(nebula.MiddlewareConfig{
		Config: cfg,
		Blobs:  blobStore,
	})

	proxyCalls := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-dynamic"))
	})
	handler := newPipelineHandler(mw.Wrap(next))

	// Hit in deployment serves static asset directly without calling origin.
	recHit := httptest.NewRecorder()
	handler.ServeHTTP(recHit, httptest.NewRequest("GET", "https://overlay.example.test:18443/hello.txt", nil))
	if recHit.Code != http.StatusOK || recHit.Body.String() != string(assetBody) || proxyCalls != 0 {
		t.Fatalf("overlay hit: code=%d body=%q proxyCalls=%d", recHit.Code, recHit.Body.String(), proxyCalls)
	}

	// Miss in overlay mode falls through cleanly to origin proxy.
	recMiss := httptest.NewRecorder()
	handler.ServeHTTP(recMiss, httptest.NewRequest("GET", "https://overlay.example.test:18443/dynamic", nil))
	if recMiss.Code != http.StatusOK || recMiss.Body.String() != "origin-dynamic" || proxyCalls != 1 {
		t.Fatalf("overlay miss: code=%d body=%q proxyCalls=%d", recMiss.Code, recMiss.Body.String(), proxyCalls)
	}
}
