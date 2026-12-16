package control

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/quasar/backend"
	localstore "github.com/flaron-cdn/flaron/internal/quasar/store"
	"github.com/flaron-cdn/flaron/internal/secrets"
	bolt "go.etcd.io/bbolt"
)

type mockProposer struct {
	store   *config.Store
	entries []*pb.RaftLogEntry
}

func (m *mockProposer) Apply(entry *pb.RaftLogEntry, _ time.Duration) error {
	m.entries = append(m.entries, entry)
	switch entry.Type {
	case pb.EntryType_QUASAR_BUCKET_CREATE, pb.EntryType_QUASAR_BUCKET_UPDATE:
		bc, err := pb.UnmarshalBucketConfig(entry.Payload)
		if err != nil {
			return err
		}
		m.store.SetBucket(bc)
	case pb.EntryType_QUASAR_BUCKET_DELETE:
		bc, err := pb.UnmarshalBucketConfig(entry.Payload)
		if err != nil {
			return err
		}
		m.store.DeleteBucket(bc.Id)
	case pb.EntryType_QUASAR_CLUSTER_CONFIG_SET:
		cfg, err := pb.UnmarshalQuasarClusterConfig(entry.Payload)
		if err != nil {
			return err
		}
		m.store.SetQuasarClusterConfig(cfg)
	}
	return nil
}

func newTestService(t *testing.T) (*Service, *config.Store, *localstore.LocalStore, *secrets.Store, *mockProposer) {
	t.Helper()
	tmpDir := t.TempDir()
	db, err := bolt.Open(filepath.Join(tmpDir, "quasar.db"), 0o600, nil)
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ls, err := localstore.New(db, filepath.Join(tmpDir, "blobs"), logger)
	if err != nil {
		t.Fatalf("new localstore: %v", err)
	}
	cfgStore := config.NewStore()
	secStore, err := secrets.NewStore([]byte("test-cluster-secret-key-01234567"))
	if err != nil {
		t.Fatalf("new secret store: %v", err)
	}
	disp := backend.NewDispatcher(cfgStore, ls, secStore, logger)
	prop := &mockProposer{store: cfgStore}
	svc := New(cfgStore, prop, disp, secStore, logger).WithLocalStore(ls)
	return svc, cfgStore, ls, secStore, prop
}

func mountTestMux(svc *Service) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/quasar/buckets", svc.HandleListBuckets)
	mux.HandleFunc("POST /api/v1/quasar/buckets", svc.HandleCreateBucket)
	mux.HandleFunc("GET /api/v1/quasar/buckets/{bucket_id}", svc.HandleGetBucket)
	mux.HandleFunc("PUT /api/v1/quasar/buckets/{bucket_id}", svc.HandleUpdateBucket)
	mux.HandleFunc("DELETE /api/v1/quasar/buckets/{bucket_id}", svc.HandleDeleteBucket)
	mux.HandleFunc("GET /api/v1/quasar/buckets/{bucket_id}/objects", svc.HandleListObjects)
	mux.HandleFunc("GET /api/v1/quasar/buckets/{bucket_id}/objects/{key...}", svc.HandleGetObject)
	mux.HandleFunc("DELETE /api/v1/quasar/buckets/{bucket_id}/objects/{key...}", svc.HandleDeleteObject)
	mux.HandleFunc("GET /api/v1/quasar/config", svc.HandleGetClusterConfig)
	mux.HandleFunc("PUT /api/v1/quasar/config", svc.HandleUpdateClusterConfig)
	return mux
}

func TestBucketFullCRUD_InternalAndS3(t *testing.T) {
	svc, cfgStore, _, secStore, _ := newTestService(t)
	mux := mountTestMux(svc)

	// 1. Create internal bucket with node_ids and replication.
	createInternal := `{"id":"b-int","name":"Assets","backend_type":"internal","node_ids":["edge-a","edge-b","edge-a"],"replication":{"level":"two","min_copies":2},"max_object_bytes":1048576}`
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/quasar/buckets", strings.NewReader(createInternal)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create internal: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created bucketResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Fatalf("expected non-zero created_at/updated_at, got %+v", created)
	}
	if len(created.NodeIDs) != 2 || created.NodeIDs[0] != "edge-a" || created.NodeIDs[1] != "edge-b" {
		t.Fatalf("unexpected node_ids: %v", created.NodeIDs)
	}
	if created.Replication == nil || created.Replication.Level != "two" || created.Replication.MinCopies != 2 {
		t.Fatalf("unexpected replication: %+v", created.Replication)
	}

	// 2. Create S3 bucket with credential + kek_hint.
	createS3 := `{"id":"a-s3","name":"Archive","backend_type":"s3","endpoint":"https://s3.example.com","bucket":"backups","region":"us-east-1","path_style":true,"access_key_id":"AKIA1","secret":"supersecret","kek_hint":"kek-v1"}`
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/quasar/buckets", strings.NewReader(createS3)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create s3: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. List buckets -> sorted by ID (a-s3, b-int).
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/quasar/buckets", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list buckets: status=%d", rec.Code)
	}
	var listResp listBucketsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listResp.Buckets) != 2 || listResp.Buckets[0].ID != "a-s3" || listResp.Buckets[1].ID != "b-int" {
		t.Fatalf("unexpected bucket list order: %+v", listResp.Buckets)
	}
	if !listResp.Buckets[0].HasSecret || listResp.Buckets[0].KEKHint != "kek-v1" {
		t.Fatalf("expected has_secret=true and kek_hint=kek-v1, got %+v", listResp.Buckets[0])
	}

	// 4. Update S3 bucket without providing secret -> MUST preserve existing encrypted secret and CreatedAt!
	origS3, _ := cfgStore.GetBucket("a-s3")
	origCreated := origS3.CreatedAt.AsTime()
	time.Sleep(2 * time.Millisecond)

	updS3 := `{"name":"Archive Renamed","region":"eu-central-1","kek_hint":"kek-v2","replication":{"level":"all","min_copies":3}}`
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/quasar/buckets/a-s3", strings.NewReader(updS3)))
	if rec.Code != http.StatusOK {
		t.Fatalf("update s3: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated bucketResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated: %v", err)
	}
	if updated.Name != "Archive Renamed" || updated.Region != "eu-central-1" || updated.KEKHint != "kek-v2" {
		t.Fatalf("unexpected updated response: %+v", updated)
	}
	if !updated.HasSecret {
		t.Fatal("updating S3 bucket without secret wiped stored secret")
	}
	if !updated.CreatedAt.Equal(origCreated) {
		t.Fatalf("created_at changed: got %v want %v", updated.CreatedAt, origCreated)
	}
	if !updated.UpdatedAt.After(origCreated) {
		t.Fatalf("updated_at did not advance: %v <= %v", updated.UpdatedAt, origCreated)
	}

	storedS3, _ := cfgStore.GetBucket("a-s3")
	plain, err := secStore.Decrypt(storedS3.GetS3Compat().Credential.EncryptedSecret)
	if err != nil || string(plain) != "supersecret" {
		t.Fatalf("preserved secret mismatch: got %q err=%v", string(plain), err)
	}

	// 5. Update internal bucket node_ids.
	updInt := `{"node_ids":["edge-c"]}`
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/quasar/buckets/b-int", strings.NewReader(updInt)))
	if rec.Code != http.StatusOK {
		t.Fatalf("update internal: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := cfgStore.ListBuckets(); len(got) != 2 {
		t.Fatalf("expected 2 buckets, got %d", len(got))
	}
	bInt, _ := cfgStore.GetBucket("b-int")
	if len(bInt.GetQuasarInternal().NodeIds) != 1 || bInt.GetQuasarInternal().NodeIds[0] != "edge-c" {
		t.Fatalf("unexpected updated node_ids: %v", bInt.GetQuasarInternal().NodeIds)
	}

	// 6. Delete bucket.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/quasar/buckets/b-int", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete bucket: status=%d", rec.Code)
	}
	if _, ok := cfgStore.GetBucket("b-int"); ok {
		t.Fatal("bucket should be deleted")
	}
}

func TestObjectsListInspectDelete_ReadDeleteOnly(t *testing.T) {
	svc, _, ls, _, _ := newTestService(t)
	mux := mountTestMux(svc)

	// Create internal bucket.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/quasar/buckets", strings.NewReader(`{"id":"media","name":"Media","backend_type":"internal"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create bucket: %d", rec.Code)
	}

	// Seed an object directly in LocalStore (admin API never exposes object upload).
	payload := []byte("hello quasar object")
	meta, err := ls.Put(context.Background(), "media", "dir/hello.txt", bytes.NewReader(payload), int64(len(payload)), "text/plain")
	if err != nil {
		t.Fatalf("seed object: %v", err)
	}

	// List objects.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/quasar/buckets/media/objects?prefix=dir/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list objects: %d %s", rec.Code, rec.Body.String())
	}
	var listRes listObjectsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listRes); err != nil {
		t.Fatalf("decode list objects: %v", err)
	}
	if len(listRes.Objects) != 1 || listRes.Objects[0].Key != "dir/hello.txt" {
		t.Fatalf("unexpected objects: %+v", listRes.Objects)
	}

	// Inspect object metadata (GET /objects/{key...}).
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/quasar/buckets/media/objects/dir/hello.txt", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get object: %d %s", rec.Code, rec.Body.String())
	}
	var obj objectResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &obj); err != nil {
		t.Fatalf("decode object: %v", err)
	}
	if obj.Key != "dir/hello.txt" || obj.Size != int64(len(payload)) || obj.ContentHash != meta.ContentHash || obj.ContentType != "text/plain" {
		t.Fatalf("unexpected object metadata: %+v", obj)
	}
	if obj.CreatedAt.IsZero() || obj.UpdatedAt.IsZero() {
		t.Fatalf("expected timestamps on object metadata: %+v", obj)
	}

	// Delete object.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/quasar/buckets/media/objects/dir/hello.txt", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete object: %d %s", rec.Code, rec.Body.String())
	}

	// Inspect after delete -> 404.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/quasar/buckets/media/objects/dir/hello.txt", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rec.Code)
	}
}

func TestClusterConfig_GetAndUpdate(t *testing.T) {
	svc, cfgStore, _, _, _ := newTestService(t)
	mux := mountTestMux(svc)

	// GET default when unset.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/quasar/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get config: %d", rec.Code)
	}

	// PUT valid cluster config.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/quasar/config",
		strings.NewReader(`{"default_replication_level":"two","max_upload_bytes":52428800,"gc_interval_seconds":3600}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("put config: %d %s", rec.Code, rec.Body.String())
	}

	stored := cfgStore.GetQuasarClusterConfig()
	if stored == nil || stored.DefaultReplicationLevel != pb.ReplicationLevel_REPLICATION_TWO ||
		stored.MaxUploadBytes != 52428800 || stored.GcIntervalSeconds != 3600 {
		t.Fatalf("unexpected stored cluster config: %+v", stored)
	}

	// GET returns updated values.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/quasar/config", nil))
	var got clusterConfigDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if got.DefaultReplicationLevel != "two" || got.MaxUploadBytes != 52428800 || got.GCIntervalSeconds != 3600 {
		t.Fatalf("unexpected config response: %+v", got)
	}

	// Validation rejection for bad replication level.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/quasar/config",
		strings.NewReader(`{"default_replication_level":"invalid"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid level, got %d", rec.Code)
	}
}
