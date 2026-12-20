package comet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/proxy"
	quasarbackend "github.com/flaron-cdn/flaron/internal/quasar/backend"
)

type stubOriginResolver struct {
	origins map[string]*proxy.OriginInfo
}

func (s *stubOriginResolver) LookupOrigin(name string) (*proxy.OriginInfo, bool) {
	o, ok := s.origins[name]
	return o, ok
}

type memQuasarBackend struct {
	objects map[string]struct {
		body        []byte
		contentType string
		etag        string
		updatedAt   time.Time
	}
}

func (b *memQuasarBackend) Get(_ context.Context, key string) (io.ReadCloser, *quasarbackend.ObjectInfo, error) {
	obj, ok := b.objects[key]
	if !ok {
		return nil, nil, quasarbackend.ErrObjectNotFound
	}
	return io.NopCloser(bytes.NewReader(obj.body)), &quasarbackend.ObjectInfo{
		Key:         key,
		Size:        int64(len(obj.body)),
		ContentType: obj.contentType,
		ETag:        obj.etag,
		UpdatedAt:   obj.updatedAt,
	}, nil
}

func (b *memQuasarBackend) Put(context.Context, string, io.Reader, int64, string) (*quasarbackend.ObjectInfo, error) {
	return nil, nil
}
func (b *memQuasarBackend) Delete(context.Context, string) error { return nil }
func (b *memQuasarBackend) List(context.Context, string, string, int) ([]*quasarbackend.ObjectInfo, string, error) {
	return nil, "", nil
}
func (b *memQuasarBackend) Head(context.Context, string) (*quasarbackend.ObjectInfo, error) {
	return nil, nil
}

type stubQuasarResolver struct {
	buckets map[string]quasarbackend.Backend
}

func (r *stubQuasarResolver) ForBucket(_ context.Context, bucketID string) (quasarbackend.Backend, error) {
	b, ok := r.buckets[bucketID]
	if !ok {
		return nil, quasarbackend.ErrBucketNotFound
	}
	return b, nil
}

type stubPeerResolver struct {
	peers []PeerNode
}

func (r *stubPeerResolver) ListPeers() []PeerNode {
	return r.peers
}

func newTestManager(t *testing.T, modify func(*Config)) *Manager {
	t.Helper()
	cfg := DefaultConfig(t.TempDir())
	cfg.NodeID = "edge-test-1"
	cfg.DisableSSRFCheck = true
	cfg.EvictInterval = time.Hour // deterministic manual / trigger eviction in tests
	if modify != nil {
		modify(&cfg)
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestComet_DiskSharding_Range206_NotModified304_AndHead(t *testing.T) {
	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	var originHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.URL.Path != "/uploads/pic.png" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("ETag", `"etag-pic-1"`)
		w.Header().Set("Last-Modified", time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).Format(http.TimeFormat))
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	dir := t.TempDir()
	m := newTestManager(t, func(cfg *Config) {
		cfg.DataDir = dir
	})
	m.SetProfiles([]*pb.CometProfile{{
		Name:                  "media",
		Enabled:               true,
		UpstreamUrls:          []string{upstream.URL + "/uploads"},
		PathPrefix:            "/media",
		StripQuery:            true,
		ClientCacheTtlSeconds: 3600,
		MaxAgeSeconds:         86400,
	}})
	m.SetDomainBindings([]DomainBinding{{
		Domain:       "cdn.example.com",
		Profile:      "media",
		PathPrefixes: []string{"/media/"},
	}})

	passthrough := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Passthrough", "1")
		w.WriteHeader(http.StatusOK)
	})
	h := m.Middleware(passthrough)

	// Non-matching path passes straight through.
	recPass := httptest.NewRecorder()
	h.ServeHTTP(recPass, httptest.NewRequest(http.MethodGet, "https://cdn.example.com/api/health", nil))
	if recPass.Header().Get("X-Passthrough") != "1" {
		t.Fatalf("expected non-matching path to pass through")
	}

	// 1. Cold MISS (with query string stripped by profile).
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "https://cdn.example.com/media/pic.png?v=123", nil))
	if rec1.Code != http.StatusOK || !bytes.Equal(rec1.Body.Bytes(), payload) {
		t.Fatalf("cold miss failed: code=%d body=%q", rec1.Code, rec1.Body.String())
	}
	if got := rec1.Header().Get(HeaderCometStatus); got != StatusMISS {
		t.Fatalf("want MISS, got %q", got)
	}
	if got := rec1.Header().Get("Cache-Control"); got != "public, max-age=3600, immutable" {
		t.Fatalf("unexpected Cache-Control: %q", got)
	}
	if got := rec1.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("unexpected X-Content-Type-Options: %q", got)
	}

	// Verify sharded on-disk blob layout: <dataDir>/blobs/<sha256[:2]>/<sha256>.
	key := CacheKey("media", "/pic.png")
	blobPath := filepath.Join(dir, "blobs", key[:2], key)
	diskBytes, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("expected sharded blob at %s: %v", blobPath, err)
	}
	if !bytes.Equal(diskBytes, payload) {
		t.Fatalf("disk blob content mismatch")
	}

	// 2. Warm HIT with Range header -> 206 Partial Content.
	reqRange := httptest.NewRequest(http.MethodGet, "https://cdn.example.com/media/pic.png?v=999", nil)
	reqRange.Header.Set("Range", "bytes=4-9")
	recRange := httptest.NewRecorder()
	h.ServeHTTP(recRange, reqRange)
	if recRange.Code != http.StatusPartialContent {
		t.Fatalf("want 206 Partial Content, got %d", recRange.Code)
	}
	if recRange.Header().Get(HeaderCometStatus) != StatusHIT {
		t.Fatalf("want HIT, got %q", recRange.Header().Get(HeaderCometStatus))
	}
	if recRange.Body.String() != "456789" {
		t.Fatalf("want range body '456789', got %q", recRange.Body.String())
	}

	// 3. Conditional If-None-Match -> 304 Not Modified.
	req304 := httptest.NewRequest(http.MethodGet, "https://cdn.example.com/media/pic.png", nil)
	req304.Header.Set("If-None-Match", `"etag-pic-1"`)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("want 304 Not Modified, got %d", rec304.Code)
	}

	// 4. HEAD on cached object.
	recHead := httptest.NewRecorder()
	h.ServeHTTP(recHead, httptest.NewRequest(http.MethodHead, "https://cdn.example.com/media/pic.png", nil))
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD failed: code=%d bodyLen=%d", recHead.Code, recHead.Body.Len())
	}
	if recHead.Header().Get("Content-Length") != strconv.Itoa(len(payload)) {
		t.Fatalf("HEAD Content-Length = %q, want %d", recHead.Header().Get("Content-Length"), len(payload))
	}

	// Origin must have been called strictly once across all 4 requests.
	if originHits.Load() != 1 {
		t.Fatalf("expected 1 origin hit, got %d", originHits.Load())
	}

	st := m.Stats()
	if st.Misses != 1 || st.Hits != 3 || st.CachedFiles != 1 || st.CachedBytes != int64(len(payload)) {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestComet_OrderedFallback_Preserves404OverDeadFallback_AndNegativeCache(t *testing.T) {
	var primaryHits atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		if r.URL.Path == "/missing.jpg" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/fallback-only.jpg" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write([]byte("primary-img"))
	}))
	defer primary.Close()

	// Dead fallback server: bind a port and close it immediately so dials get connection refused.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fallback-only.jpg" {
			w.Header().Set("Content-Type", "image/jpeg")
			_, _ = w.Write([]byte("secondary-img"))
			return
		}
		http.NotFound(w, r)
	}))
	defer secondary.Close()

	m := newTestManager(t, nil)
	m.SetProfiles([]*pb.CometProfile{
		{
			Name:                    "dead-fallback",
			Enabled:                 true,
			UpstreamUrls:            []string{primary.URL, "http://" + deadAddr},
			NegativeCacheTtlSeconds: 120,
			CustomErrorBodies: map[int32]string{
				404: "Custom Not Found Body",
			},
		},
		{
			Name:         "live-fallback",
			Enabled:      true,
			UpstreamUrls: []string{primary.URL, secondary.URL},
		},
	})
	m.SetDomainBindings([]DomainBinding{
		{Domain: "deadfb.example.com", Profile: "dead-fallback"},
		{Domain: "livefb.example.com", Profile: "live-fallback"},
	})
	h := m.Middleware(http.NotFoundHandler())

	// 1. Primary returns 404, fallback #2 refuses connection -> MUST preserve 404 (not 500/502)
	//    and serve custom_error_bodies[404]!
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "https://deadfb.example.com/missing.jpg", nil))
	if rec1.Code != http.StatusNotFound {
		t.Fatalf("expected preserved 404 when fallback refuses connection, got %d", rec1.Code)
	}
	if rec1.Body.String() != "Custom Not Found Body" {
		t.Fatalf("expected custom 404 body, got %q", rec1.Body.String())
	}

	// 2. Second request hits negative cache (no upstream call, X-Comet-Status: NEG-HIT).
	before := primaryHits.Load()
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "https://deadfb.example.com/missing.jpg", nil))
	if rec2.Code != http.StatusNotFound || rec2.Header().Get(HeaderCometStatus) != StatusNegHIT {
		t.Fatalf("expected NEG-HIT 404, got code=%d status=%q", rec2.Code, rec2.Header().Get(HeaderCometStatus))
	}
	if rec2.Body.String() != "Custom Not Found Body" {
		t.Fatalf("expected custom 404 body on NEG-HIT, got %q", rec2.Body.String())
	}
	if primaryHits.Load() != before {
		t.Fatalf("negative cache failed to shield upstream: hits %d -> %d", before, primaryHits.Load())
	}

	// 3. Ordered fallback succeeds when primary returns 404 and secondary returns 200.
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "https://livefb.example.com/fallback-only.jpg", nil))
	if rec3.Code != http.StatusOK || rec3.Body.String() != "secondary-img" {
		t.Fatalf("fallback #2 failed: code=%d body=%q", rec3.Code, rec3.Body.String())
	}
}

func TestComet_OriginAndQuasarUpstreams_AndContentTypeFilter(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/assets/banner.webp":
			w.Header().Set("Content-Type", "image/webp")
			_, _ = w.Write([]byte("origin-webp"))
		case "/assets/bad.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html>nope</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer originSrv.Close()

	host, portStr, _ := net.SplitHostPort(originSrv.Listener.Addr().String())
	portNum, _ := strconv.Atoi(portStr)

	qBackend := &memQuasarBackend{
		objects: map[string]struct {
			body        []byte
			contentType string
			etag        string
			updatedAt   time.Time
		}{
			"archive/clip.mp4": {
				body:        []byte("quasar-video-bytes"),
				contentType: "video/mp4",
				etag:        `"q-etag-1"`,
				updatedAt:   time.Now().UTC(),
			},
		},
	}

	m := newTestManager(t, func(cfg *Config) {
		cfg.OriginResolver = &stubOriginResolver{
			origins: map[string]*proxy.OriginInfo{
				"media-origin": {
					Addr: host,
					Port: int32(portNum),
					TLS:  false,
				},
			},
		}
		cfg.QuasarResolver = &stubQuasarResolver{
			buckets: map[string]quasarbackend.Backend{
				"media-bucket": qBackend,
			},
		}
	})
	m.SetProfiles([]*pb.CometProfile{{
		Name:                    "multi-scheme",
		Enabled:                 true,
		UpstreamUrls:            []string{"origin://media-origin/assets", "quasar://media-bucket/archive"},
		AllowedContentTypes:     []string{"image/", "video/"},
		NegativeCacheTtlSeconds: -1, // disable negative cache
		CustomErrorBodies:       map[int32]string{403: "Blocked content type"},
	}})
	m.SetDomainBindings([]DomainBinding{{Domain: "media.example.com", Profile: "multi-scheme"}})
	h := m.Middleware(http.NotFoundHandler())

	// Hits origin://media-origin/assets/banner.webp
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "https://media.example.com/banner.webp", nil))
	if rec1.Code != http.StatusOK || rec1.Body.String() != "origin-webp" {
		t.Fatalf("origin:// failed: code=%d body=%q", rec1.Code, rec1.Body.String())
	}

	// Falls through 404 on origin:// to quasar://media-bucket/archive/clip.mp4
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "https://media.example.com/clip.mp4", nil))
	if rec2.Code != http.StatusOK || rec2.Body.String() != "quasar-video-bytes" {
		t.Fatalf("quasar:// failed: code=%d body=%q", rec2.Code, rec2.Body.String())
	}

	// Disallowed Content-Type (text/html) -> 403 with custom body, not cached.
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "https://media.example.com/bad.html", nil))
	if rec3.Code != http.StatusForbidden || rec3.Body.String() != "Blocked content type" {
		t.Fatalf("content-type filter failed: code=%d body=%q", rec3.Code, rec3.Body.String())
	}
}

func TestComet_SSRFMetadataGuard(t *testing.T) {
	blocked := []string{
		"169.254.169.254",
		"169.254.170.2",
		"100.100.100.200",
		"fd00:ec2::254",
		"fe80::1",
		"0.0.0.0",
		"::",
		"127.0.0.1",
		"::1",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if !isBlockedIP(ip, false) {
			t.Fatalf("expected %s to be blocked by SSRF guard", raw)
		}
	}
	// Public IPs and private LAN origins remain reachable.
	allowed := []string{"93.184.216.34", "10.0.0.5", "192.168.1.10", "2001:db8::1"}
	for _, raw := range allowed {
		ip := netip.MustParseAddr(raw)
		if isBlockedIP(ip, false) {
			t.Fatalf("expected %s to be allowed", raw)
		}
	}
}

func TestComet_WeightedEviction_AndConcurrentActiveReader(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		switch r.URL.Path {
		case "/expired.bin":
			_, _ = w.Write(bytes.Repeat([]byte("E"), 1024))
		case "/old-large-idle.bin":
			_, _ = w.Write(bytes.Repeat([]byte("L"), 4096))
		case "/fresh-small-hot.bin":
			_, _ = w.Write(bytes.Repeat([]byte("H"), 1024))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	m := newTestManager(t, func(cfg *Config) {
		cfg.Clock = getNow
		cfg.MaxBytes = 100 << 10
	})
	m.SetProfiles([]*pb.CometProfile{
		{
			Name:          "short-ttl",
			Enabled:       true,
			UpstreamUrls:  []string{upstream.URL},
			MaxAgeSeconds: 60, // expires after 1 minute
		},
		{
			Name:          "long-ttl",
			Enabled:       true,
			UpstreamUrls:  []string{upstream.URL},
			MaxAgeSeconds: 86400 * 7,
		},
	})
	m.SetDomainBindings([]DomainBinding{
		{Domain: "short.example.com", Profile: "short-ttl"},
		{Domain: "long.example.com", Profile: "long-ttl"},
	})
	h := m.Middleware(http.NotFoundHandler())

	// Populate /expired.bin and /old-large-idle.bin at t=0.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://short.example.com/expired.bin", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://long.example.com/old-large-idle.bin", nil))

	// Advance 10 hours -> /expired.bin is expired, /old-large-idle.bin is 10h old & 10h idle.
	advance(10 * time.Hour)

	// Populate /fresh-small-hot.bin at t=10h.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://long.example.com/fresh-small-hot.bin", nil))

	// Open an active reader handle on /old-large-idle.bin BEFORE eviction runs.
	oldKey := CacheKey("long-ttl", "/old-large-idle.bin")
	activeFile, _, err := m.store.Open(oldKey)
	if err != nil {
		t.Fatalf("open active reader: %v", err)
	}
	defer func() { _ = activeFile.Close() }()

	// Shrink quota to 2048 bytes -> must evict /expired.bin (expired) AND /old-large-idle.bin
	// (highest size*age*idle score), keeping /fresh-small-hot.bin (1024 bytes)!
	// SetLimits triggers async eviction; calling evictOnce() synchronously
	// ensures eviction has finished before asserting total evictions.
	m.SetLimits(2048, 0)
	_ = m.evictOnce()

	// Active reader's open fd must still read all 4096 bytes cleanly despite unlink!
	readBack, err := io.ReadAll(activeFile)
	if err != nil || len(readBack) != 4096 {
		t.Fatalf("active reader disrupted by eviction: len=%d err=%v", len(readBack), err)
	}

	// Verify /expired.bin and /old-large-idle.bin were evicted, while /fresh-small-hot.bin survived.
	if fExp, _, err := m.store.Open(CacheKey("short-ttl", "/expired.bin")); err == nil {
		_ = fExp.Close()
		t.Fatal("expected /expired.bin to be evicted")
	}
	if fOld, _, err := m.store.Open(oldKey); err == nil {
		_ = fOld.Close()
		t.Fatal("expected /old-large-idle.bin to be evicted")
	}
	hotKey := CacheKey("long-ttl", "/fresh-small-hot.bin")
	fHot, _, err := m.store.Open(hotKey)
	if err != nil {
		t.Fatalf("expected fresh-small-hot.bin to survive eviction: %v", err)
	}
	_ = fHot.Close()

	st := m.Stats()
	if st.CachedFiles != 1 || st.CachedBytes != 1024 || st.Evictions != 2 {
		t.Fatalf("unexpected post-eviction stats: %+v", st)
	}
}

func TestComet_PeerShieldPull_AndInternalEndpoints(t *testing.T) {
	var originHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("ETag", `"shield-img"`)
		_, _ = w.Write([]byte("shared-shield-blob"))
	}))
	defer upstream.Close()

	// Shield peer edge A.
	edgeA := newTestManager(t, func(cfg *Config) {
		cfg.NodeID = "edge-a"
	})
	profile := &pb.CometProfile{
		Name:              "media",
		Enabled:           true,
		UpstreamUrls:      []string{upstream.URL},
		PeerShieldEnabled: true,
	}
	edgeA.SetProfiles([]*pb.CometProfile{profile})
	edgeA.SetDomainBindings([]DomainBinding{{Domain: "media.example.com", Profile: "media"}})

	// Expose edge A's internal :4648 endpoints over httptest.
	internalMux := http.NewServeMux()
	internalMux.HandleFunc(InternalBlobPath, edgeA.ServeInternalBlob)
	internalMux.HandleFunc(InternalStatsPath, edgeA.ServeInternalStats)
	internalMux.HandleFunc(InternalPurgePath, edgeA.ServeInternalPurge)
	internalSrv := httptest.NewServer(internalMux)
	defer internalSrv.Close()

	// Warm edge A from origin (1 origin hit).
	recA := httptest.NewRecorder()
	edgeA.Middleware(http.NotFoundHandler()).ServeHTTP(recA, httptest.NewRequest(http.MethodGet, "https://media.example.com/photo.png", nil))
	if recA.Code != http.StatusOK || recA.Header().Get(HeaderCometStatus) != StatusMISS {
		t.Fatalf("edgeA warm failed: code=%d status=%q", recA.Code, recA.Header().Get(HeaderCometStatus))
	}
	if originHits.Load() != 1 {
		t.Fatalf("want 1 origin hit, got %d", originHits.Load())
	}

	// Edge B pulls from shield peer A -> PEER-HIT, zero additional origin egress, persists locally!
	edgeB := newTestManager(t, func(cfg *Config) {
		cfg.NodeID = "edge-b"
		cfg.PeerResolver = &stubPeerResolver{
			peers: []PeerNode{{
				ID:             "edge-a",
				InternalAddr:   internalSrv.URL,
				ShieldEligible: true,
			}},
		}
		cfg.PeerHTTPClient = internalSrv.Client()
	})
	edgeB.SetProfiles([]*pb.CometProfile{profile})
	edgeB.SetDomainBindings([]DomainBinding{{Domain: "media.example.com", Profile: "media"}})
	hB := edgeB.Middleware(http.NotFoundHandler())

	recB1 := httptest.NewRecorder()
	hB.ServeHTTP(recB1, httptest.NewRequest(http.MethodGet, "https://media.example.com/photo.png", nil))
	if recB1.Code != http.StatusOK || recB1.Body.String() != "shared-shield-blob" {
		t.Fatalf("edgeB peer pull failed: code=%d body=%q", recB1.Code, recB1.Body.String())
	}
	if recB1.Header().Get(HeaderCometStatus) != StatusPeerHIT {
		t.Fatalf("expected PEER-HIT, got %q", recB1.Header().Get(HeaderCometStatus))
	}
	if originHits.Load() != 1 {
		t.Fatalf("peer-shield failed to avoid origin egress: originHits=%d", originHits.Load())
	}

	// Edge B second request is now a local disk HIT!
	recB2 := httptest.NewRecorder()
	hB.ServeHTTP(recB2, httptest.NewRequest(http.MethodGet, "https://media.example.com/photo.png", nil))
	if recB2.Header().Get(HeaderCometStatus) != StatusHIT {
		t.Fatalf("expected local HIT after PEER-HIT persist, got %q", recB2.Header().Get(HeaderCometStatus))
	}

	// Edge C with MaxBytes=0 gets PEER-HIT without writing local disk files.
	edgeC := newTestManager(t, func(cfg *Config) {
		cfg.NodeID = "edge-c"
		cfg.MaxBytes = 0
		cfg.PeerResolver = &stubPeerResolver{
			peers: []PeerNode{{ID: "edge-a", InternalAddr: internalSrv.URL, ShieldEligible: true}},
		}
		cfg.PeerHTTPClient = internalSrv.Client()
	})
	edgeC.SetProfiles([]*pb.CometProfile{profile})
	edgeC.SetDomainBindings([]DomainBinding{{Domain: "media.example.com", Profile: "media"}})
	recC := httptest.NewRecorder()
	edgeC.Middleware(http.NotFoundHandler()).ServeHTTP(recC, httptest.NewRequest(http.MethodGet, "https://media.example.com/photo.png", nil))
	if recC.Code != http.StatusOK || recC.Header().Get(HeaderCometStatus) != StatusPeerHIT {
		t.Fatalf("edgeC zero-quota peer pull failed: code=%d status=%q", recC.Code, recC.Header().Get(HeaderCometStatus))
	}
	if edgeC.Stats().CachedFiles != 0 {
		t.Fatalf("expected 0 cached files when MaxBytes=0, got %d", edgeC.Stats().CachedFiles)
	}

	// Verify /internal/comet/stats and /internal/comet/purge endpoints on edgeA.
	respStats, err := internalSrv.Client().Get(internalSrv.URL + InternalStatsPath)
	if err != nil {
		t.Fatalf("GET internal stats: %v", err)
	}
	defer func() { _ = respStats.Body.Close() }()
	var parsedStats Stats
	if err := json.NewDecoder(respStats.Body).Decode(&parsedStats); err != nil {
		t.Fatalf("decode internal stats: %v", err)
	}
	if parsedStats.NodeID != "edge-a" || parsedStats.CachedFiles != 1 {
		t.Fatalf("unexpected internal stats: %+v", parsedStats)
	}

	respPurge, err := internalSrv.Client().Post(
		internalSrv.URL+InternalPurgePath,
		"application/json",
		strings.NewReader(`{"profile":"media","path_prefix":"/photo.png"}`),
	)
	if err != nil {
		t.Fatalf("POST internal purge: %v", err)
	}
	defer func() { _ = respPurge.Body.Close() }()
	var purgeResp InternalPurgeResponse
	if err := json.NewDecoder(respPurge.Body).Decode(&purgeResp); err != nil {
		t.Fatalf("decode purge response: %v", err)
	}
	if purgeResp.PurgedEntries != 1 || edgeA.Stats().CachedFiles != 0 {
		t.Fatalf("purge mismatch: resp=%+v cachedFiles=%d", purgeResp, edgeA.Stats().CachedFiles)
	}
}

func TestComet_Singleflight_CanceledLeaderNeverWedgesKey(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/webp")
		_, _ = w.Write([]byte("ok-media-payload"))
	}))
	defer upstream.Close()

	m := newTestManager(t, nil)
	m.SetProfiles([]*pb.CometProfile{{
		Name:         "media",
		Enabled:      true,
		UpstreamUrls: []string{upstream.URL},
	}})
	m.SetDomainBindings([]DomainBinding{{Domain: "media.example.com", Profile: "media"}})
	h := m.Middleware(http.NotFoundHandler())

	for i := 0; i < 200; i++ {
		_, _ = m.Purge("media", "")

		// 1. Pre-canceled context.
		ctxPre, cancelPre := context.WithCancel(context.Background())
		cancelPre()
		reqPre := httptest.NewRequest(http.MethodGet, "https://media.example.com/item.webp", nil).WithContext(ctxPre)
		h.ServeHTTP(httptest.NewRecorder(), reqPre)

		// 2. Concurrent immediate cancel racing with DoChan startup.
		ctxRace, cancelRace := context.WithCancel(context.Background())
		go cancelRace()
		reqRace := httptest.NewRequest(http.MethodGet, "https://media.example.com/item.webp", nil).WithContext(ctxRace)
		h.ServeHTTP(httptest.NewRecorder(), reqRace)

		// 3. Subsequent live request MUST succeed immediately with 200 OK.
		ctxOK, cancelOK := context.WithTimeout(context.Background(), 2*time.Second)
		reqOK := httptest.NewRequest(http.MethodGet, "https://media.example.com/item.webp", nil).WithContext(ctxOK)
		recOK := httptest.NewRecorder()
		h.ServeHTTP(recOK, reqOK)
		cancelOK()

		if recOK.Code != http.StatusOK || recOK.Body.String() != "ok-media-payload" {
			t.Fatalf("iter %d: key wedged after canceled leader: code=%d status=%q body=%q",
				i, recOK.Code, recOK.Header().Get(HeaderCometStatus), recOK.Body.String())
		}
	}
}

func TestComet_Singleflight_MidFlightLeaderCancelReleasesAllWaiters(t *testing.T) {
	leaderInOrigin := make(chan struct{})
	releaseOrigin := make(chan struct{})
	var calls atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(leaderInOrigin)
			select {
			case <-r.Context().Done():
				return
			case <-releaseOrigin:
			}
		}
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write([]byte("recovered-jpeg"))
	}))
	defer upstream.Close()

	m := newTestManager(t, nil)
	m.SetProfiles([]*pb.CometProfile{{
		Name:         "media",
		Enabled:      true,
		UpstreamUrls: []string{upstream.URL},
	}})
	m.SetDomainBindings([]DomainBinding{{Domain: "media.example.com", Profile: "media"}})
	h := m.Middleware(http.NotFoundHandler())

	leaderCtx, leaderCancel := context.WithCancel(context.Background())
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		req := httptest.NewRequest(http.MethodGet, "https://media.example.com/slow.jpg", nil).WithContext(leaderCtx)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}()

	<-leaderInOrigin

	const numWaiters = 8
	type waiterRes struct {
		idx  int
		code int
		body string
	}
	results := make(chan waiterRes, numWaiters)
	for i := 0; i < numWaiters; i++ {
		idx := i
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req := httptest.NewRequest(http.MethodGet, "https://media.example.com/slow.jpg", nil).WithContext(ctx)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			results <- waiterRes{idx: idx, code: rec.Code, body: rec.Body.String()}
		}()
	}

	time.Sleep(25 * time.Millisecond)
	leaderCancel()

	timeout := time.After(4 * time.Second)
	for i := 0; i < numWaiters; i++ {
		select {
		case res := <-results:
			if res.code != http.StatusOK || res.body != "recovered-jpeg" {
				close(releaseOrigin)
				t.Fatalf("waiter %d failed after leader cancel: code=%d body=%q", res.idx, res.code, res.body)
			}
		case <-timeout:
			close(releaseOrigin)
			t.Fatalf("waiter hung after leader cancel (completed %d/%d)", i, numWaiters)
		}
	}

	close(releaseOrigin)
	<-leaderDone
}

func TestComet_MaxObjectBytes_StreamsWithoutPoisoningDisk_AndPurgeScoping(t *testing.T) {
	bigPayload := bytes.Repeat([]byte("X"), 4096)
	smallPayload := []byte("small-ok")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		switch r.URL.Path {
		case "/a/big.bin":
			// Flush chunked (unknown Content-Length) to test mid-stream cap abort.
			fl, _ := w.(http.Flusher)
			for off := 0; off < len(bigPayload); off += 512 {
				_, _ = w.Write(bigPayload[off : off+512])
				if fl != nil {
					fl.Flush()
				}
			}
		case "/a/small.bin", "/b/small.bin":
			_, _ = w.Write(smallPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	m := newTestManager(t, nil)
	m.SetProfiles([]*pb.CometProfile{{
		Name:           "media",
		Enabled:        true,
		UpstreamUrls:   []string{upstream.URL},
		MaxObjectBytes: 1024, // smaller than 4096 bigPayload
	}})
	m.SetDomainBindings([]DomainBinding{{Domain: "media.example.com", Profile: "media"}})
	h := m.Middleware(http.NotFoundHandler())

	// Oversized chunked response streams completely to client, does NOT store on disk.
	recBig := httptest.NewRecorder()
	h.ServeHTTP(recBig, httptest.NewRequest(http.MethodGet, "https://media.example.com/a/big.bin", nil))
	if recBig.Code != http.StatusOK || !bytes.Equal(recBig.Body.Bytes(), bigPayload) {
		t.Fatalf("oversized stream failed: code=%d len=%d", recBig.Code, recBig.Body.Len())
	}
	if m.Stats().CachedFiles != 0 {
		t.Fatalf("oversized file should not be stored on disk, cachedFiles=%d", m.Stats().CachedFiles)
	}

	// Cache two small objects under /a/ and /b/, then purge only /a/.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://media.example.com/a/small.bin", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://media.example.com/b/small.bin", nil))
	if m.Stats().CachedFiles != 2 {
		t.Fatalf("expected 2 cached files, got %d", m.Stats().CachedFiles)
	}

	purged, err := m.Purge("media", "/a/")
	if err != nil || purged != 1 {
		t.Fatalf("Purge(/a/) = (%d, %v), want (1, nil)", purged, err)
	}
	if m.Stats().CachedFiles != 1 {
		t.Fatalf("expected 1 remaining cached file under /b/, got %d", m.Stats().CachedFiles)
	}
}

func TestComet_UpstreamOriginSecret_AndCrossHostRedirectStripping(t *testing.T) {
	const testSecret = "super-secret-origin-token-123"

	// Target B on a distinct host:port must NEVER receive X-Comet-Origin-Secret on redirect.
	var targetBSecret atomic.Value
	targetB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetBSecret.Store(r.Header.Get(HeaderOriginSecret))
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("redirected-png"))
	}))
	defer targetB.Close()

	// Primary origin requires X-Comet-Origin-Secret; also has a cross-host redirect route.
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderOriginSecret) != testSecret {
			http.Error(w, "unauthorized origin access", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/redirect.png" {
			http.Redirect(w, r, targetB.URL+"/final.png", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("secret-protected-png"))
	}))
	defer originSrv.Close()

	host, portStr, _ := net.SplitHostPort(originSrv.Listener.Addr().String())
	portNum, _ := strconv.Atoi(portStr)

	m := newTestManager(t, func(cfg *Config) {
		cfg.OriginResolver = &stubOriginResolver{
			origins: map[string]*proxy.OriginInfo{
				"private-media": {
					Addr: host,
					Port: int32(portNum),
					TLS:  false,
					SNI:  "media-origin.internal",
				},
			},
		}
	})
	m.SetProfiles([]*pb.CometProfile{
		{
			Name:                 "origin-auth",
			Enabled:              true,
			UpstreamUrls:         []string{"origin://private-media"},
			UpstreamOriginSecret: testSecret,
		},
		{
			Name:                 "http-auth",
			Enabled:              true,
			UpstreamUrls:         []string{originSrv.URL},
			UpstreamOriginSecret: testSecret,
		},
	})
	m.SetDomainBindings([]DomainBinding{
		{Domain: "orig.example.com", Profile: "origin-auth"},
		{Domain: "http.example.com", Profile: "http-auth"},
	})
	h := m.Middleware(http.NotFoundHandler())

	// 1. origin:// receives X-Comet-Origin-Secret and returns 200; client never sees secret header.
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "https://orig.example.com/ok.png", nil))
	if rec1.Code != http.StatusOK || rec1.Body.String() != "secret-protected-png" {
		t.Fatalf("origin:// with secret failed: code=%d body=%q", rec1.Code, rec1.Body.String())
	}
	if rec1.Header().Get(HeaderOriginSecret) != "" {
		t.Fatalf("client response must never contain %s", HeaderOriginSecret)
	}

	// 2. http:// cross-host redirect strips X-Comet-Origin-Secret before hitting targetB.
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "https://http.example.com/redirect.png", nil))
	if rec2.Code != http.StatusOK || rec2.Body.String() != "redirected-png" {
		t.Fatalf("redirected fetch failed: code=%d body=%q", rec2.Code, rec2.Body.String())
	}
	if leaked, _ := targetBSecret.Load().(string); leaked != "" {
		t.Fatalf("X-Comet-Origin-Secret leaked across host redirect: %q", leaked)
	}
}

func TestComet_CORSAllowOrigins_AndOptionsPreflight(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing.png" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/webp")
		_, _ = w.Write([]byte("cors-media"))
	}))
	defer upstream.Close()

	m := newTestManager(t, nil)
	m.SetProfiles([]*pb.CometProfile{
		{
			Name:                    "cors-star",
			Enabled:                 true,
			UpstreamUrls:            []string{upstream.URL},
			CorsAllowOrigins:        []string{"*"},
			NegativeCacheTtlSeconds: 120,
		},
		{
			Name:             "cors-scoped",
			Enabled:          true,
			UpstreamUrls:     []string{upstream.URL},
			CorsAllowOrigins: []string{"https://app.example.com", "https://*.sub.example.com"},
		},
		{
			Name:         "no-cors",
			Enabled:      true,
			UpstreamUrls: []string{upstream.URL},
		},
	})
	m.SetDomainBindings([]DomainBinding{
		{Domain: "star.example.com", Profile: "cors-star"},
		{Domain: "scoped.example.com", Profile: "cors-scoped"},
		{Domain: "nocors.example.com", Profile: "no-cors"},
	})
	passthrough := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Passthrough", "1")
		w.WriteHeader(http.StatusOK)
	})
	h := m.Middleware(passthrough)

	// 1. Wildcard "*" on MISS, HIT, NEG-HIT, and OPTIONS 204 preflight.
	for i, wantStatus := range []string{StatusMISS, StatusHIT} {
		req := httptest.NewRequest(http.MethodGet, "https://star.example.com/pic.webp", nil)
		req.Header.Set("Origin", "https://anywhere.example.org")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get(HeaderCometStatus) != wantStatus {
			t.Fatalf("star iter %d: code=%d status=%q", i, rec.Code, rec.Header().Get(HeaderCometStatus))
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("star iter %d: ACAO=%q, want *", i, got)
		}
		if got := rec.Header().Get("Access-Control-Expose-Headers"); !strings.Contains(got, "Content-Range") {
			t.Fatalf("star iter %d: missing Expose-Headers: %q", i, got)
		}
	}

	// NEG-HIT also emits CORS headers.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://star.example.com/missing.png", nil))
	recNeg := httptest.NewRecorder()
	h.ServeHTTP(recNeg, httptest.NewRequest(http.MethodGet, "https://star.example.com/missing.png", nil))
	if recNeg.Code != http.StatusNotFound || recNeg.Header().Get(HeaderCometStatus) != StatusNegHIT {
		t.Fatalf("star neg-hit failed: code=%d status=%q", recNeg.Code, recNeg.Header().Get(HeaderCometStatus))
	}
	if recNeg.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("star neg-hit missing ACAO: %q", recNeg.Header().Get("Access-Control-Allow-Origin"))
	}

	// OPTIONS preflight returns 204 No Content with Max-Age.
	reqOpt := httptest.NewRequest(http.MethodOptions, "https://star.example.com/pic.webp", nil)
	reqOpt.Header.Set("Origin", "https://anywhere.example.org")
	recOpt := httptest.NewRecorder()
	h.ServeHTTP(recOpt, reqOpt)
	if recOpt.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS preflight code=%d, want 204", recOpt.Code)
	}
	if recOpt.Header().Get("Access-Control-Allow-Origin") != "*" || recOpt.Header().Get("Access-Control-Max-Age") != "86400" {
		t.Fatalf("OPTIONS preflight headers wrong: ACAO=%q MaxAge=%q",
			recOpt.Header().Get("Access-Control-Allow-Origin"), recOpt.Header().Get("Access-Control-Max-Age"))
	}

	// 2. Scoped exact + *.sub.example.com reflection + Vary: Origin + rejection of non-matching origins.
	cases := []struct {
		origin   string
		wantACAO string
	}{
		{"https://app.example.com", "https://app.example.com"},
		{"https://web.sub.example.com", "https://web.sub.example.com"},
		{"https://a.b.sub.example.com", "https://a.b.sub.example.com"},
		{"https://sub.example.com", ""},      // apex must NOT match *.sub.example.com
		{"https://evil-sub.example.com", ""}, // suffix spoof must NOT match
		{"http://app.example.com", ""},       // scheme mismatch must NOT match
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "https://scoped.example.com/pic.webp", nil)
		req.Header.Set("Origin", tc.origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != tc.wantACAO {
			t.Fatalf("origin=%q: ACAO=%q, want %q", tc.origin, got, tc.wantACAO)
		}
		if !strings.Contains(rec.Header().Get("Vary"), "Origin") {
			t.Fatalf("origin=%q: expected Vary: Origin, got %q", tc.origin, rec.Header().Get("Vary"))
		}
	}

	// 3. Profile without cors_allow_origins still passes OPTIONS through to origin.
	recPassOpt := httptest.NewRecorder()
	h.ServeHTTP(recPassOpt, httptest.NewRequest(http.MethodOptions, "https://nocors.example.com/pic.webp", nil))
	if recPassOpt.Header().Get("X-Passthrough") != "1" {
		t.Fatalf("expected OPTIONS on non-CORS profile to pass through")
	}
}
