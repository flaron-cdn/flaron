package nebula

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
	"github.com/flaron-cdn/flaron/internal/routectx"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func buildTestTarball(t *testing.T, entries map[string][]byte) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range entries {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("write tar header %s: %v", name, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("write tar body %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return &buf
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(data)
	_ = gz.Close()
	return buf.Bytes()
}

func TestIngestTarball_PopulatesETagAndContentEncoding(t *testing.T) {
	bs, err := nebulastore.New(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	gzHTML := gzipBytes(t, []byte("<html>pre-gzipped</html>"))
	gzCSS := gzipBytes(t, []byte("body{color:red}"))
	tb := buildTestTarball(t, map[string][]byte{
		"./index.html":        []byte("<html>plain</html>"),
		"assets/app.js.br":    []byte("fake-brotli-bytes"),
		"assets/style.css.gz": gzCSS,
		"compressed.html":     gzHTML,
		"release.tar.gz":      gzCSS,
	})

	res, err := IngestTarball(tb, bs, IngestOptions{})
	if err != nil {
		t.Fatalf("IngestTarball: %v", err)
	}
	if len(res.Files) != 5 {
		t.Fatalf("want 5 files, got %d", len(res.Files))
	}
	if res.ManifestHash == "" {
		t.Fatal("expected non-empty ManifestHash")
	}

	byPath := make(map[string]*pb.NebulaFile, len(res.Files))
	for _, f := range res.Files {
		byPath[f.RequestPath] = f
		if f.Etag != `"`+f.ContentHash+`"` {
			t.Errorf("%s: want strong ETag %q, got %q", f.RequestPath, `"`+f.ContentHash+`"`, f.Etag)
		}
	}

	if got := byPath["/index.html"].ContentEncoding; got != "" {
		t.Errorf("/index.html: want empty ContentEncoding, got %q", got)
	}
	if got := byPath["/assets/app.js.br"].ContentEncoding; got != "br" {
		t.Errorf("/assets/app.js.br: want ContentEncoding br, got %q", got)
	}
	if got := byPath["/assets/style.css.gz"].ContentEncoding; got != "gzip" {
		t.Errorf("/assets/style.css.gz: want ContentEncoding gzip, got %q", got)
	}
	if got := byPath["/compressed.html"].ContentEncoding; got != "gzip" {
		t.Errorf("/compressed.html (gzip magic): want ContentEncoding gzip, got %q", got)
	}
	if got := byPath["/release.tar.gz"].ContentEncoding; got != "" {
		t.Errorf("/release.tar.gz (archive): want empty ContentEncoding, got %q", got)
	}

	// Re-ingesting identical tarball reports full deduplication and same ManifestHash.
	tb2 := buildTestTarball(t, map[string][]byte{
		"./index.html":        []byte("<html>plain</html>"),
		"assets/app.js.br":    []byte("fake-brotli-bytes"),
		"assets/style.css.gz": gzCSS,
		"compressed.html":     gzHTML,
		"release.tar.gz":      gzCSS,
	})
	res2, err := IngestTarball(tb2, bs, IngestOptions{})
	if err != nil {
		t.Fatalf("re-ingest: %v", err)
	}
	if res2.ManifestHash != res.ManifestHash {
		t.Fatalf("manifest hash mismatch on idempotent ingest: %s != %s", res2.ManifestHash, res.ManifestHash)
	}
	if res2.DeduplicatedBytes != res2.TotalBytes {
		t.Fatalf("expected 100%% dedup: got %d / %d", res2.DeduplicatedBytes, res2.TotalBytes)
	}

	// Traversal rejected.
	bad := buildTestTarball(t, map[string][]byte{"../etc/passwd": []byte("nope")})
	if _, err := IngestTarball(bad, bs, IngestOptions{}); !errors.Is(err, ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal, got %v", err)
	}
}

func TestApplyConfigUpdate_EnabledAndBypassPrefixesRoundTrip(t *testing.T) {
	dom := &pb.DomainConfig{
		Domain: "static.example.com",
		Nebula: &pb.NebulaConfig{
			Enabled:            true,
			OverlayMode:        true,
			SpaFallbackPath:    "/index.html",
			BypassPathPrefixes: []string{"/api/", "/admin/"},
			ErrorPages:         map[int32]string{404: "hash404"},
		},
	}

	// Toggle Enabled=false without touching BypassPathPrefixes or ErrorPages.
	disabled := false
	u1 := ApplyConfigUpdate(dom, ConfigUpdate{Enabled: &disabled})
	if u1.Nebula.Enabled {
		t.Fatal("expected Enabled=false")
	}
	if len(u1.Nebula.BypassPathPrefixes) != 2 || u1.Nebula.BypassPathPrefixes[0] != "/api/" {
		t.Fatalf("BypassPathPrefixes wiped unexpectedly: %v", u1.Nebula.BypassPathPrefixes)
	}
	if u1.Nebula.ErrorPages[404] != "hash404" {
		t.Fatalf("ErrorPages wiped unexpectedly: %v", u1.Nebula.ErrorPages)
	}

	// Update BypassPathPrefixes with normalization & dedup, re-enable.
	enabled := true
	u2 := ApplyConfigUpdate(u1, ConfigUpdate{
		Enabled:               &enabled,
		BypassPathPrefixes:    []string{"api/", "/api/", "/_edge/", "  "},
		BypassPathPrefixesSet: true,
	})
	if !u2.Nebula.Enabled {
		t.Fatal("expected Enabled=true")
	}
	if len(u2.Nebula.BypassPathPrefixes) != 2 || u2.Nebula.BypassPathPrefixes[0] != "/api/" || u2.Nebula.BypassPathPrefixes[1] != "/_edge/" {
		t.Fatalf("unexpected normalized BypassPathPrefixes: %v", u2.Nebula.BypassPathPrefixes)
	}

	// Middleware honors cleaned bypass prefix (e.g. //api/v1/users bypasses Nebula).
	cfgStore := config.NewStore()
	cfgStore.SetDomain(u2)
	mw := NewMiddleware(MiddlewareConfig{Config: cfgStore})

	var nextCalled bool
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusTeapot)
	}))

	req := httptest.NewRequest(http.MethodGet, "https://static.example.com//api/v1/users", nil)
	req = req.WithContext(routectx.WithDirective(req.Context(), &routectx.Directive{NebulaPath: "/index.html"}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !nextCalled || rec.Code != http.StatusTeapot {
		t.Fatalf("expected bypass to next handler on //api/v1/users: called=%v code=%d", nextCalled, rec.Code)
	}
}

type fakeNebulaProposer struct {
	store    *config.Store
	leader   bool
	proposed []*pb.RaftLogEntry
}

func (p *fakeNebulaProposer) IsLeader() bool { return p.leader }

func (p *fakeNebulaProposer) Apply(entry *pb.RaftLogEntry, _ time.Duration) error {
	p.proposed = append(p.proposed, entry)
	switch entry.Type {
	case pb.EntryType_CONFIG_UPDATE:
		var dc pb.DomainConfig
		if err := proto.Unmarshal(entry.Payload, &dc); err != nil {
			return err
		}
		p.store.SetDomain(&dc)
	case pb.EntryType_NEBULA_DEPLOY:
		var d pb.NebulaDeployment
		if err := proto.Unmarshal(entry.Payload, &d); err != nil {
			return err
		}
		// Simulate FSM retention deprecation for hashes dropped in the new manifest.
		newHashes := make(map[string]struct{}, len(d.Files))
		for _, f := range d.Files {
			newHashes[f.ContentHash] = struct{}{}
		}
		if prev, ok := p.store.GetNebulaSiteRetention(d.SiteId); ok {
			updated := proto.Clone(prev).(*pb.NebulaSiteRetention)
			var activeBytes, depBytes int64
			for h, e := range updated.Entries {
				if _, keep := newHashes[h]; !keep {
					e.State = pb.RetentionState_DEPRECATED
					e.DeprecatedAt = timestamppb.Now()
					depBytes += e.Size
				} else {
					activeBytes += e.Size
				}
			}
			updated.TotalActiveBytes = activeBytes
			updated.TotalDeprecatedBytes = depBytes
			p.store.SetNebulaSiteRetention(updated)
		}
		p.store.SetNebulaDeployment(&d)
	case pb.EntryType_NEBULA_RETENTION_GC:
		var gcPayload pb.NebulaSiteRetention
		if err := proto.Unmarshal(entry.Payload, &gcPayload); err != nil {
			return err
		}
		if prev, ok := p.store.GetNebulaSiteRetention(gcPayload.SiteId); ok {
			updated := proto.Clone(prev).(*pb.NebulaSiteRetention)
			for h := range gcPayload.Entries {
				delete(updated.Entries, h)
			}
			p.store.SetNebulaSiteRetention(updated)
		}
	}
	return nil
}

func TestDisableDeleteListRetentionAndManualGC(t *testing.T) {
	cfgStore := config.NewStore()
	sharedHash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	uniqueHash := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	cfgStore.SetDomain(&pb.DomainConfig{
		Domain: "site-a.example.com",
		Nebula: &pb.NebulaConfig{Enabled: true, CurrentManifest: "m1"},
	})
	cfgStore.SetNebulaDeployment(&pb.NebulaDeployment{
		SiteId:       "site-a.example.com",
		ManifestHash: "m1",
		Files: []*pb.NebulaFile{
			{RequestPath: "/a.txt", ContentHash: uniqueHash, Size: 100},
			{RequestPath: "/shared.txt", ContentHash: sharedHash, Size: 200},
		},
	})
	now := timestamppb.Now()
	cfgStore.SetNebulaSiteRetention(&pb.NebulaSiteRetention{
		SiteId:           "site-a.example.com",
		TotalActiveBytes: 300,
		Entries: map[string]*pb.NebulaRetentionEntry{
			uniqueHash: {ContentHash: uniqueHash, Size: 100, State: pb.RetentionState_ACTIVE, FirstSeenAt: now},
			sharedHash: {ContentHash: sharedHash, Size: 200, State: pb.RetentionState_ACTIVE, FirstSeenAt: now},
		},
	})
	// Site B also actively uses sharedHash (cross-site protection test!).
	cfgStore.SetNebulaSiteRetention(&pb.NebulaSiteRetention{
		SiteId:           "site-b.example.com",
		TotalActiveBytes: 200,
		Entries: map[string]*pb.NebulaRetentionEntry{
			sharedHash: {ContentHash: sharedHash, Size: 200, State: pb.RetentionState_ACTIVE, FirstSeenAt: now},
		},
	})

	prop := &fakeNebulaProposer{store: cfgStore, leader: true}

	// DeleteDeployment disables Nebula and deprecates all blobs for site-a.
	if err := DeleteDeployment(context.Background(), cfgStore, prop, "site-a.example.com", "admin", "edge-1", time.Second); err != nil {
		t.Fatalf("DeleteDeployment: %v", err)
	}
	domA, _ := cfgStore.GetDomain("site-a.example.com")
	if domA.Nebula.Enabled || domA.Nebula.CurrentManifest != "" {
		t.Fatalf("expected site-a disabled with empty manifest, got %+v", domA.Nebula)
	}

	// ListRetention shows both entries deprecated, with sharedHash marked Protected=true!
	view := ListRetention(cfgStore, "site-a.example.com")
	if len(view.Entries) != 2 || view.TotalActiveBytes != 0 || view.TotalDeprecatedBytes != 300 {
		t.Fatalf("unexpected retention view: %+v", view)
	}
	byHash := map[string]RetentionEntryView{}
	for _, e := range view.Entries {
		byHash[e.ContentHash] = e
	}
	if byHash[uniqueHash].State != "deprecated" || byHash[uniqueHash].Protected {
		t.Fatalf("uniqueHash should be deprecated & unprotected: %+v", byHash[uniqueHash])
	}
	if byHash[sharedHash].State != "deprecated" || !byHash[sharedHash].Protected {
		t.Fatalf("sharedHash should be deprecated & protected by site-b: %+v", byHash[sharedHash])
	}

	// Respect-TTL GC immediately after deprecation expires 0 entries.
	resNoForce, err := ProposeSiteGC(context.Background(), cfgStore, prop, "site-a.example.com", 7*24*time.Hour, false)
	if err != nil {
		t.Fatalf("ProposeSiteGC(force=false): %v", err)
	}
	if len(resNoForce.ExpiredHashes) != 0 {
		t.Fatalf("expected 0 expired before TTL, got %v", resNoForce.ExpiredHashes)
	}

	// Force manual GC expires ONLY uniqueHash (100 bytes), STILL protecting sharedHash!
	resForce, err := ProposeSiteGC(context.Background(), cfgStore, prop, "site-a.example.com", 7*24*time.Hour, true)
	if err != nil {
		t.Fatalf("ProposeSiteGC(force=true): %v", err)
	}
	if len(resForce.ExpiredHashes) != 1 || resForce.ExpiredHashes[0] != uniqueHash || resForce.ReclaimedBytes != 100 {
		t.Fatalf("unexpected force GC result: %+v", resForce)
	}
}
