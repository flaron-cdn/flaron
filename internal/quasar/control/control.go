// Package control provides the admin HTTP handlers for Quasar bucket management.
// Bucket configuration changes are proposed to the Raft cluster via the Proposer
// interface; reads are served directly from the in-memory config.Store.
package control

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/quasar/backend"
	"github.com/flaron-cdn/flaron/internal/secrets"
)

// Proposer submits Raft log entries to the cluster.
type Proposer interface {
	Apply(entry *pb.RaftLogEntry, timeout time.Duration) error
}

// Service handles admin operations for Quasar buckets and objects.
type Service struct {
	configStore *config.Store
	proposer    Proposer
	dispatcher  *backend.Dispatcher
	secretStore *secrets.Store
	logger      *slog.Logger
}

// New returns a Service wired to the given dependencies.
func New(
	configStore *config.Store,
	proposer Proposer,
	dispatcher *backend.Dispatcher,
	secretStore *secrets.Store,
	logger *slog.Logger,
) *Service {
	return &Service{
		configStore: configStore,
		proposer:    proposer,
		dispatcher:  dispatcher,
		secretStore: secretStore,
		logger:      logger,
	}
}

const raftTimeout = 5 * time.Second

// JSON request/response types.

type createBucketRequest struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	BackendType    string `json:"backend_type"` // "internal", "webdav", "s3"
	URL            string `json:"url,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	BucketName     string `json:"bucket,omitempty"`
	Region         string `json:"region,omitempty"`
	PathStyle      bool   `json:"path_style,omitempty"`
	AccessKeyID    string `json:"access_key_id,omitempty"`
	Secret         string `json:"secret,omitempty"`
	MaxObjectBytes int64  `json:"max_object_bytes,omitempty"`
}

type bucketResponse struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	BackendType    string    `json:"backend_type"`
	URL            string    `json:"url,omitempty"`
	Endpoint       string    `json:"endpoint,omitempty"`
	Bucket         string    `json:"bucket,omitempty"`
	Region         string    `json:"region,omitempty"`
	AccessKeyID    string    `json:"access_key_id,omitempty"`
	PathStyle      bool      `json:"path_style,omitempty"`
	MaxObjectBytes int64     `json:"max_object_bytes,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type objectResponse struct {
	Key         string    `json:"key"`
	Size        int64     `json:"size"`
	ContentType string    `json:"content_type,omitempty"`
	ETag        string    `json:"etag,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

type listObjectsResponse struct {
	Objects    []*objectResponse `json:"objects"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

// HandleCreateBucket handles POST /api/v1/quasar/buckets.
func (s *Service) HandleCreateBucket(w http.ResponseWriter, r *http.Request) {
	var req createBucketRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.ID == "" || req.Name == "" || req.BackendType == "" {
		http.Error(w, "id, name and backend_type are required", http.StatusBadRequest)
		return
	}
	if _, exists := s.configStore.GetBucket(req.ID); exists {
		http.Error(w, "bucket already exists", http.StatusConflict)
		return
	}

	bc, err := s.buildBucketConfig(&req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if err := s.propose(pb.EntryType_QUASAR_BUCKET_CREATE, bc); err != nil {
		s.logger.Error("quasar control: propose create bucket", slog.String("id", req.ID), slog.Any("err", err))
		http.Error(w, "failed to apply bucket config", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(bucketConfigToResponse(bc))
}

// HandleGetBucket handles GET /api/v1/quasar/buckets/{bucket_id}.
func (s *Service) HandleGetBucket(w http.ResponseWriter, r *http.Request) {
	bucketID := r.PathValue("bucket_id")
	bc, ok := s.configStore.GetBucket(bucketID)
	if !ok {
		http.Error(w, "bucket not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(bucketConfigToResponse(bc))
}

// HandleDeleteBucket handles DELETE /api/v1/quasar/buckets/{bucket_id}.
func (s *Service) HandleDeleteBucket(w http.ResponseWriter, r *http.Request) {
	bucketID := r.PathValue("bucket_id")
	bc, ok := s.configStore.GetBucket(bucketID)
	if !ok {
		http.Error(w, "bucket not found", http.StatusNotFound)
		return
	}
	if err := s.propose(pb.EntryType_QUASAR_BUCKET_DELETE, bc); err != nil {
		s.logger.Error("quasar control: propose delete bucket", slog.String("id", bucketID), slog.Any("err", err))
		http.Error(w, "failed to delete bucket", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleListObjects handles GET /api/v1/quasar/buckets/{bucket_id}/objects.
// Query params: prefix, cursor, limit.
func (s *Service) HandleListObjects(w http.ResponseWriter, r *http.Request) {
	bucketID := r.PathValue("bucket_id")
	q := r.URL.Query()
	prefix := q.Get("prefix")
	cursor := q.Get("cursor")
	limit := 100
	if l := q.Get("limit"); l != "" {
		if n, err := parseInt(l); err == nil && n > 0 {
			limit = n
		}
	}

	b, err := s.dispatcher.ForBucket(r.Context(), bucketID)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	infos, nextCursor, err := b.List(r.Context(), prefix, cursor, limit)
	if err != nil {
		s.logger.Error("quasar control: list objects", slog.String("bucket", bucketID), slog.Any("err", err))
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}

	objs := make([]*objectResponse, len(infos))
	for i, info := range infos {
		objs[i] = &objectResponse{
			Key:         info.Key,
			Size:        info.Size,
			ContentType: info.ContentType,
			ETag:        info.ETag,
			UpdatedAt:   info.UpdatedAt,
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&listObjectsResponse{Objects: objs, NextCursor: nextCursor})
}

// HandleDeleteObject handles DELETE /api/v1/quasar/buckets/{bucket_id}/objects/{key...}.
func (s *Service) HandleDeleteObject(w http.ResponseWriter, r *http.Request) {
	bucketID := r.PathValue("bucket_id")
	key := r.PathValue("key")
	if key == "" {
		http.Error(w, "key is required", http.StatusBadRequest)
		return
	}

	b, err := s.dispatcher.ForBucket(r.Context(), bucketID)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			http.Error(w, "bucket not found", http.StatusNotFound)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if err := b.Delete(r.Context(), key); err != nil {
		if errors.Is(err, backend.ErrObjectNotFound) {
			http.Error(w, "object not found", http.StatusNotFound)
			return
		}
		s.logger.Error("quasar control: delete object",
			slog.String("bucket", bucketID), slog.String("key", key), slog.Any("err", err))
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// propose marshals bc into a RaftLogEntry payload and submits it to the cluster.
// Uses pb.MarshalBucketConfig (not proto.Marshal) because BucketConfig is hand-written.
func (s *Service) propose(entryType pb.EntryType, bc *pb.BucketConfig) error {
	payload, err := pb.MarshalBucketConfig(bc)
	if err != nil {
		return err
	}
	return s.proposer.Apply(&pb.RaftLogEntry{Type: entryType, Payload: payload}, raftTimeout)
}

// buildBucketConfig constructs a BucketConfig from the create request,
// encrypting any credential secret via the secretStore.
func (s *Service) buildBucketConfig(req *createBucketRequest) (*pb.BucketConfig, error) {
	bc := &pb.BucketConfig{
		Id:             req.ID,
		Name:           req.Name,
		MaxObjectBytes: req.MaxObjectBytes,
	}

	switch req.BackendType {
	case "internal":
		bc.Backend = &pb.BucketConfig_QuasarInternal{
			QuasarInternal: &pb.QuasarInternalBackend{},
		}
	case "webdav":
		if req.URL == "" {
			return nil, errors.New("url is required for webdav backend")
		}
		cred, err := s.encryptCredential(req.AccessKeyID, req.Secret)
		if err != nil {
			return nil, err
		}
		bc.Backend = &pb.BucketConfig_Webdav{
			Webdav: &pb.WebDAVBackend{Url: req.URL, Credential: cred},
		}
	case "s3":
		if req.Endpoint == "" || req.BucketName == "" {
			return nil, errors.New("endpoint and bucket are required for s3 backend")
		}
		cred, err := s.encryptCredential(req.AccessKeyID, req.Secret)
		if err != nil {
			return nil, err
		}
		bc.Backend = &pb.BucketConfig_S3Compat{
			S3Compat: &pb.S3CompatBackend{
				Endpoint:   req.Endpoint,
				Bucket:     req.BucketName,
				Region:     req.Region,
				PathStyle:  req.PathStyle,
				Credential: cred,
			},
		}
	default:
		return nil, errors.New("unknown backend_type: must be internal, webdav or s3")
	}
	return bc, nil
}

func (s *Service) encryptCredential(accessKeyID, secret string) (*pb.BackendCredential, error) {
	if accessKeyID == "" && secret == "" {
		return nil, nil
	}
	cred := &pb.BackendCredential{AccessKeyId: accessKeyID}
	if secret != "" {
		enc, err := s.secretStore.Encrypt([]byte(secret))
		if err != nil {
			return nil, errors.New("failed to encrypt credential")
		}
		cred.EncryptedSecret = enc
	}
	return cred, nil
}

func bucketConfigToResponse(bc *pb.BucketConfig) *bucketResponse {
	resp := &bucketResponse{
		ID:             bc.Id,
		Name:           bc.Name,
		MaxObjectBytes: bc.MaxObjectBytes,
	}
	if bc.CreatedAt != nil {
		resp.CreatedAt = bc.CreatedAt.AsTime()
	}
	if bc.UpdatedAt != nil {
		resp.UpdatedAt = bc.UpdatedAt.AsTime()
	}
	switch b := bc.Backend.(type) {
	case *pb.BucketConfig_QuasarInternal:
		_ = b
		resp.BackendType = "internal"
	case *pb.BucketConfig_Webdav:
		resp.BackendType = "webdav"
		resp.URL = b.Webdav.Url
		if b.Webdav.Credential != nil {
			resp.AccessKeyID = b.Webdav.Credential.AccessKeyId
		}
	case *pb.BucketConfig_S3Compat:
		resp.BackendType = "s3"
		resp.Endpoint = b.S3Compat.Endpoint
		resp.Bucket = b.S3Compat.Bucket
		resp.Region = b.S3Compat.Region
		resp.PathStyle = b.S3Compat.PathStyle
		if b.S3Compat.Credential != nil {
			resp.AccessKeyID = b.S3Compat.Credential.AccessKeyId
		}
	}
	return resp
}

func parseInt(s string) (int, error) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("not an integer")
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}
