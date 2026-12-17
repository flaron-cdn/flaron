// Package control provides the admin HTTP handlers for Quasar bucket and
// cluster configuration management. Bucket and cluster config changes are
// proposed to the Raft cluster via the Proposer interface; reads are served
// directly from the in-memory config.Store. Object operations are strictly
// read and delete only (list, inspect metadata, delete).
package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/quasar/backend"
	localstore "github.com/flaron-cdn/flaron/internal/quasar/store"
	"github.com/flaron-cdn/flaron/internal/secrets"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Proposer submits Raft log entries to the cluster.
type Proposer interface {
	Apply(entry *pb.RaftLogEntry, timeout time.Duration) error
}

// Service handles admin operations for Quasar buckets, cluster config, and
// read/delete object inspection.
type Service struct {
	configStore *config.Store
	proposer    Proposer
	dispatcher  *backend.Dispatcher
	localStore  *localstore.LocalStore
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
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		configStore: configStore,
		proposer:    proposer,
		dispatcher:  dispatcher,
		secretStore: secretStore,
		logger:      logger,
	}
}

// WithLocalStore optionally attaches the node-local Quasar LocalStore so
// HandleGetObject can return rich ObjectMetadata fields (content_hash,
// custom_metadata) for QuasarInternal buckets in addition to Backend.Head.
func (s *Service) WithLocalStore(ls *localstore.LocalStore) *Service {
	s.localStore = ls
	return s
}

const (
	raftTimeout  = 5 * time.Second
	maxBodyBytes = 1 << 20 // 1 MiB
)

// JSON request/response types.

type replicationPolicyDTO struct {
	Level     string `json:"level"`
	MinCopies int32  `json:"min_copies,omitempty"`
}

type createBucketRequest struct {
	ID             string                `json:"id"`
	Name           string                `json:"name"`
	BackendType    string                `json:"backend_type"` // "internal", "webdav", "s3"
	NodeIDs        []string              `json:"node_ids,omitempty"`
	URL            string                `json:"url,omitempty"`
	Endpoint       string                `json:"endpoint,omitempty"`
	BucketName     string                `json:"bucket,omitempty"`
	Region         string                `json:"region,omitempty"`
	PathStyle      bool                  `json:"path_style,omitempty"`
	AccessKeyID    string                `json:"access_key_id,omitempty"`
	Secret         string                `json:"secret,omitempty"`
	KEKHint        string                `json:"kek_hint,omitempty"`
	Replication    *replicationPolicyDTO `json:"replication,omitempty"`
	MaxObjectBytes int64                 `json:"max_object_bytes,omitempty"`
}

type updateBucketRequest struct {
	Name           string                `json:"name,omitempty"`
	BackendType    string                `json:"backend_type,omitempty"`
	NodeIDs        []string              `json:"node_ids,omitempty"`
	URL            string                `json:"url,omitempty"`
	Endpoint       string                `json:"endpoint,omitempty"`
	BucketName     string                `json:"bucket,omitempty"`
	Region         string                `json:"region,omitempty"`
	PathStyle      *bool                 `json:"path_style,omitempty"`
	AccessKeyID    *string               `json:"access_key_id,omitempty"`
	Secret         string                `json:"secret,omitempty"`
	KEKHint        *string               `json:"kek_hint,omitempty"`
	Replication    *replicationPolicyDTO `json:"replication,omitempty"`
	MaxObjectBytes *int64                `json:"max_object_bytes,omitempty"`
}

type bucketResponse struct {
	ID             string                `json:"id"`
	Name           string                `json:"name"`
	BackendType    string                `json:"backend_type"`
	NodeIDs        []string              `json:"node_ids,omitempty"`
	URL            string                `json:"url,omitempty"`
	Endpoint       string                `json:"endpoint,omitempty"`
	Bucket         string                `json:"bucket,omitempty"`
	Region         string                `json:"region,omitempty"`
	AccessKeyID    string                `json:"access_key_id,omitempty"`
	HasSecret      bool                  `json:"has_secret"`
	KEKHint        string                `json:"kek_hint,omitempty"`
	PathStyle      bool                  `json:"path_style,omitempty"`
	Replication    *replicationPolicyDTO `json:"replication,omitempty"`
	MaxObjectBytes int64                 `json:"max_object_bytes,omitempty"`
	CreatedAt      time.Time             `json:"created_at,omitempty"`
	UpdatedAt      time.Time             `json:"updated_at,omitempty"`
}

type listBucketsResponse struct {
	Buckets []*bucketResponse `json:"buckets"`
}

type objectResponse struct {
	Key            string            `json:"key"`
	BucketID       string            `json:"bucket_id,omitempty"`
	Size           int64             `json:"size"`
	ContentType    string            `json:"content_type,omitempty"`
	ETag           string            `json:"etag,omitempty"`
	ContentHash    string            `json:"content_hash,omitempty"`
	CreatedAt      time.Time         `json:"created_at,omitempty"`
	UpdatedAt      time.Time         `json:"updated_at,omitempty"`
	CustomMetadata map[string]string `json:"custom_metadata,omitempty"`
}

type listObjectsResponse struct {
	Objects    []*objectResponse `json:"objects"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

type clusterConfigDTO struct {
	DefaultReplicationLevel string `json:"default_replication_level"`
	MaxUploadBytes          int64  `json:"max_upload_bytes"`
	GCIntervalSeconds       int32  `json:"gc_interval_seconds"`
}

func pathBucketID(r *http.Request) string {
	if id := r.PathValue("bucket_id"); id != "" {
		return id
	}
	return r.PathValue("id")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// HandleListBuckets handles GET /api/v1/quasar/buckets.
func (s *Service) HandleListBuckets(w http.ResponseWriter, r *http.Request) {
	raw := s.configStore.ListBuckets()
	sort.Slice(raw, func(i, j int) bool {
		return raw[i].Id < raw[j].Id
	})
	out := make([]*bucketResponse, len(raw))
	for i, bc := range raw {
		out[i] = bucketConfigToResponse(bc)
	}
	writeJSON(w, http.StatusOK, &listBucketsResponse{Buckets: out})
}

// HandleCreateBucket handles POST /api/v1/quasar/buckets.
func (s *Service) HandleCreateBucket(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req createBucketRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.ID == "" || req.Name == "" || req.BackendType == "" {
		writeJSONError(w, http.StatusBadRequest, "id, name and backend_type are required")
		return
	}
	if err := backend.ValidateBucketID(req.ID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, exists := s.configStore.GetBucket(req.ID); exists {
		writeJSONError(w, http.StatusConflict, "bucket already exists")
		return
	}

	bc, err := s.buildBucketConfig(&req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.propose(pb.EntryType_QUASAR_BUCKET_CREATE, bc); err != nil {
		s.logger.Error("quasar control: propose create bucket", slog.String("id", req.ID), slog.Any("err", err))
		writeJSONError(w, http.StatusInternalServerError, "failed to apply bucket config")
		return
	}

	writeJSON(w, http.StatusCreated, bucketConfigToResponse(bc))
}

// HandleGetBucket handles GET /api/v1/quasar/buckets/{bucket_id}.
func (s *Service) HandleGetBucket(w http.ResponseWriter, r *http.Request) {
	bucketID := pathBucketID(r)
	bc, ok := s.configStore.GetBucket(bucketID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "bucket not found")
		return
	}
	writeJSON(w, http.StatusOK, bucketConfigToResponse(bc))
}

// HandleUpdateBucket handles PUT /api/v1/quasar/buckets/{bucket_id}.
func (s *Service) HandleUpdateBucket(w http.ResponseWriter, r *http.Request) {
	bucketID := pathBucketID(r)
	existing, ok := s.configStore.GetBucket(bucketID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "bucket not found")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req updateBucketRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	updated, err := s.buildUpdatedBucketConfig(existing, &req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.propose(pb.EntryType_QUASAR_BUCKET_UPDATE, updated); err != nil {
		s.logger.Error("quasar control: propose update bucket", slog.String("id", bucketID), slog.Any("err", err))
		writeJSONError(w, http.StatusInternalServerError, "failed to update bucket config")
		return
	}

	writeJSON(w, http.StatusOK, bucketConfigToResponse(updated))
}

// HandleDeleteBucket handles DELETE /api/v1/quasar/buckets/{bucket_id}.
func (s *Service) HandleDeleteBucket(w http.ResponseWriter, r *http.Request) {
	bucketID := pathBucketID(r)
	bc, ok := s.configStore.GetBucket(bucketID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "bucket not found")
		return
	}
	if err := s.propose(pb.EntryType_QUASAR_BUCKET_DELETE, bc); err != nil {
		s.logger.Error("quasar control: propose delete bucket", slog.String("id", bucketID), slog.Any("err", err))
		writeJSONError(w, http.StatusInternalServerError, "failed to delete bucket")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleListObjects handles GET /api/v1/quasar/buckets/{bucket_id}/objects.
// Query params: prefix, cursor, limit.
func (s *Service) HandleListObjects(w http.ResponseWriter, r *http.Request) {
	if s.dispatcher == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "quasar storage dispatcher not configured")
		return
	}
	bucketID := pathBucketID(r)
	q := r.URL.Query()
	prefix := q.Get("prefix")
	cursor := q.Get("cursor")
	limit := 100
	if l := q.Get("limit"); l != "" {
		if n, err := parseInt(l); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 1000 {
		limit = 1000
	}

	b, err := s.dispatcher.ForBucket(r.Context(), bucketID)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			writeJSONError(w, http.StatusNotFound, "bucket not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	infos, nextCursor, err := b.List(r.Context(), prefix, cursor, limit)
	if err != nil {
		s.logger.Error("quasar control: list objects", slog.String("bucket", bucketID), slog.Any("err", err))
		writeJSONError(w, http.StatusInternalServerError, "list failed")
		return
	}

	objs := make([]*objectResponse, len(infos))
	for i, info := range infos {
		objs[i] = &objectResponse{
			Key:         info.Key,
			BucketID:    bucketID,
			Size:        info.Size,
			ContentType: info.ContentType,
			ETag:        info.ETag,
			CreatedAt:   info.CreatedAt,
			UpdatedAt:   info.UpdatedAt,
		}
	}

	writeJSON(w, http.StatusOK, &listObjectsResponse{Objects: objs, NextCursor: nextCursor})
}

// HandleGetObject handles GET /api/v1/quasar/buckets/{bucket_id}/objects/{key...}.
// Returns object metadata for inspection (read-only; object uploads are not exposed).
func (s *Service) HandleGetObject(w http.ResponseWriter, r *http.Request) {
	bucketID := pathBucketID(r)
	key := r.PathValue("key")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "key is required")
		return
	}

	bc, ok := s.configStore.GetBucket(bucketID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "bucket not found")
		return
	}

	// If localStore is attached and this is an internal bucket, read full
	// ObjectMetadata (including content_hash and custom_metadata).
	if s.localStore != nil {
		if _, isInternal := bc.Backend.(*pb.BucketConfig_QuasarInternal); isInternal {
			meta, err := s.localStore.Head(r.Context(), bucketID, key)
			if err != nil {
				if errors.Is(err, localstore.ErrNotFound) {
					writeJSONError(w, http.StatusNotFound, "object not found")
					return
				}
				s.logger.Error("quasar control: inspect local object",
					slog.String("bucket", bucketID), slog.String("key", key), slog.Any("err", err))
				writeJSONError(w, http.StatusInternalServerError, "inspect failed")
				return
			}
			resp := &objectResponse{
				Key:            meta.Key,
				BucketID:       meta.BucketId,
				Size:           meta.Size,
				ContentType:    meta.ContentType,
				ETag:           meta.Etag,
				ContentHash:    meta.ContentHash,
				CustomMetadata: meta.CustomMetadata,
			}
			if meta.CreatedAt != nil {
				resp.CreatedAt = meta.CreatedAt.AsTime()
			}
			if meta.UpdatedAt != nil {
				resp.UpdatedAt = meta.UpdatedAt.AsTime()
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}
	}

	if s.dispatcher == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "quasar storage dispatcher not configured")
		return
	}

	b, err := s.dispatcher.ForBucket(r.Context(), bucketID)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			writeJSONError(w, http.StatusNotFound, "bucket not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	info, err := b.Head(r.Context(), key)
	if err != nil {
		if errors.Is(err, backend.ErrObjectNotFound) {
			writeJSONError(w, http.StatusNotFound, "object not found")
			return
		}
		s.logger.Error("quasar control: head object",
			slog.String("bucket", bucketID), slog.String("key", key), slog.Any("err", err))
		writeJSONError(w, http.StatusInternalServerError, "inspect failed")
		return
	}

	writeJSON(w, http.StatusOK, &objectResponse{
		Key:         info.Key,
		BucketID:    bucketID,
		Size:        info.Size,
		ContentType: info.ContentType,
		ETag:        info.ETag,
		CreatedAt:   info.CreatedAt,
		UpdatedAt:   info.UpdatedAt,
	})
}

// HandleDeleteObject handles DELETE /api/v1/quasar/buckets/{bucket_id}/objects/{key...}.
func (s *Service) HandleDeleteObject(w http.ResponseWriter, r *http.Request) {
	if s.dispatcher == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "quasar storage dispatcher not configured")
		return
	}
	bucketID := pathBucketID(r)
	key := r.PathValue("key")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "key is required")
		return
	}

	b, err := s.dispatcher.ForBucket(r.Context(), bucketID)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			writeJSONError(w, http.StatusNotFound, "bucket not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	if err := b.Delete(r.Context(), key); err != nil {
		if errors.Is(err, backend.ErrObjectNotFound) {
			writeJSONError(w, http.StatusNotFound, "object not found")
			return
		}
		s.logger.Error("quasar control: delete object",
			slog.String("bucket", bucketID), slog.String("key", key), slog.Any("err", err))
		writeJSONError(w, http.StatusInternalServerError, "delete failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleGetClusterConfig handles GET /api/v1/quasar/config.
func (s *Service) HandleGetClusterConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.configStore.GetQuasarClusterConfig()
	writeJSON(w, http.StatusOK, clusterConfigToDTO(cfg))
}

// HandleUpdateClusterConfig handles PUT /api/v1/quasar/config.
func (s *Service) HandleUpdateClusterConfig(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req clusterConfigDTO
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.MaxUploadBytes < 0 {
		writeJSONError(w, http.StatusBadRequest, "max_upload_bytes must be non-negative")
		return
	}
	if req.GCIntervalSeconds < 0 {
		writeJSONError(w, http.StatusBadRequest, "gc_interval_seconds must be non-negative")
		return
	}
	level, err := parseReplicationLevel(req.DefaultReplicationLevel)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	pbCfg := &pb.QuasarClusterConfig{
		DefaultReplicationLevel: level,
		MaxUploadBytes:          req.MaxUploadBytes,
		GcIntervalSeconds:       req.GCIntervalSeconds,
	}
	payload := pb.MarshalQuasarClusterConfig(pbCfg)
	if err := s.proposer.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_QUASAR_CLUSTER_CONFIG_SET,
		Payload: payload,
	}, raftTimeout); err != nil {
		s.logger.Error("quasar control: propose cluster config", slog.Any("err", err))
		writeJSONError(w, http.StatusInternalServerError, "failed to update quasar cluster config")
		return
	}

	writeJSON(w, http.StatusOK, clusterConfigToDTO(pbCfg))
}

// propose marshals bc into a RaftLogEntry payload and submits it to the cluster.
func (s *Service) propose(entryType pb.EntryType, bc *pb.BucketConfig) error {
	payload, err := pb.MarshalBucketConfig(bc)
	if err != nil {
		return err
	}
	return s.proposer.Apply(&pb.RaftLogEntry{Type: entryType, Payload: payload}, raftTimeout)
}

// buildBucketConfig constructs a BucketConfig from the create request,
// encrypting any credential secret via the secretStore and stamping timestamps.
func (s *Service) buildBucketConfig(req *createBucketRequest) (*pb.BucketConfig, error) {
	if req.MaxObjectBytes < 0 {
		return nil, errors.New("max_object_bytes must be non-negative")
	}
	repl, err := parseReplicationPolicy(req.Replication)
	if err != nil {
		return nil, err
	}

	now := timestamppb.Now()
	bc := &pb.BucketConfig{
		Id:             req.ID,
		Name:           req.Name,
		Replication:    repl,
		MaxObjectBytes: req.MaxObjectBytes,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	switch req.BackendType {
	case "internal":
		bc.Backend = &pb.BucketConfig_QuasarInternal{
			QuasarInternal: &pb.QuasarInternalBackend{
				NodeIds: cleanNodeIDs(req.NodeIDs),
			},
		}
	case "webdav":
		if err := backend.ValidateBackendURL(req.URL); err != nil {
			return nil, fmt.Errorf("webdav url: %w", err)
		}
		cred, err := s.encryptCredential(req.AccessKeyID, req.Secret, req.KEKHint, nil)
		if err != nil {
			return nil, err
		}
		bc.Backend = &pb.BucketConfig_Webdav{
			Webdav: &pb.WebDAVBackend{Url: req.URL, Credential: cred},
		}
	case "s3":
		if err := backend.ValidateBackendURL(req.Endpoint); err != nil {
			return nil, fmt.Errorf("s3 endpoint: %w", err)
		}
		if err := backend.ValidateS3BucketName(req.BucketName); err != nil {
			return nil, err
		}
		cred, err := s.encryptCredential(req.AccessKeyID, req.Secret, req.KEKHint, nil)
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

func (s *Service) buildUpdatedBucketConfig(existing *pb.BucketConfig, req *updateBucketRequest) (*pb.BucketConfig, error) {
	name := existing.Name
	if req.Name != "" {
		name = req.Name
	}

	maxObj := existing.MaxObjectBytes
	if req.MaxObjectBytes != nil {
		if *req.MaxObjectBytes < 0 {
			return nil, errors.New("max_object_bytes must be non-negative")
		}
		maxObj = *req.MaxObjectBytes
	}

	repl := existing.Replication
	if req.Replication != nil {
		parsed, err := parseReplicationPolicy(req.Replication)
		if err != nil {
			return nil, err
		}
		repl = parsed
	}

	backendType := req.BackendType
	if backendType == "" {
		backendType = backendTypeOf(existing)
	}

	now := timestamppb.Now()
	createdAt := existing.CreatedAt
	if createdAt == nil {
		createdAt = now
	}

	bc := &pb.BucketConfig{
		Id:             existing.Id,
		Name:           name,
		Replication:    repl,
		MaxObjectBytes: maxObj,
		CreatedAt:      createdAt,
		UpdatedAt:      now,
	}

	switch backendType {
	case "internal":
		var nodeIDs []string
		if req.NodeIDs != nil {
			nodeIDs = cleanNodeIDs(req.NodeIDs)
		} else if prev, ok := existing.Backend.(*pb.BucketConfig_QuasarInternal); ok && prev.QuasarInternal != nil {
			nodeIDs = append([]string(nil), prev.QuasarInternal.NodeIds...)
		}
		bc.Backend = &pb.BucketConfig_QuasarInternal{
			QuasarInternal: &pb.QuasarInternalBackend{NodeIds: nodeIDs},
		}

	case "webdav":
		var prevURL string
		var prevCred *pb.BackendCredential
		if prev, ok := existing.Backend.(*pb.BucketConfig_Webdav); ok && prev.Webdav != nil {
			prevURL = prev.Webdav.Url
			prevCred = prev.Webdav.Credential
		}
		url := prevURL
		if req.URL != "" {
			url = req.URL
		}
		if err := backend.ValidateBackendURL(url); err != nil {
			return nil, fmt.Errorf("webdav url: %w", err)
		}
		accessKey := ""
		kekHint := ""
		if prevCred != nil {
			accessKey = prevCred.AccessKeyId
			kekHint = prevCred.KekHint
		}
		if req.AccessKeyID != nil {
			accessKey = *req.AccessKeyID
		}
		if req.KEKHint != nil {
			kekHint = *req.KEKHint
		}
		cred, err := s.encryptCredential(accessKey, req.Secret, kekHint, prevCred)
		if err != nil {
			return nil, err
		}
		bc.Backend = &pb.BucketConfig_Webdav{
			Webdav: &pb.WebDAVBackend{Url: url, Credential: cred},
		}

	case "s3":
		var prevEndpoint, prevBucket, prevRegion string
		var prevPathStyle bool
		var prevCred *pb.BackendCredential
		if prev, ok := existing.Backend.(*pb.BucketConfig_S3Compat); ok && prev.S3Compat != nil {
			prevEndpoint = prev.S3Compat.Endpoint
			prevBucket = prev.S3Compat.Bucket
			prevRegion = prev.S3Compat.Region
			prevPathStyle = prev.S3Compat.PathStyle
			prevCred = prev.S3Compat.Credential
		}
		endpoint := prevEndpoint
		if req.Endpoint != "" {
			endpoint = req.Endpoint
		}
		bucketName := prevBucket
		if req.BucketName != "" {
			bucketName = req.BucketName
		}
		if err := backend.ValidateBackendURL(endpoint); err != nil {
			return nil, fmt.Errorf("s3 endpoint: %w", err)
		}
		if err := backend.ValidateS3BucketName(bucketName); err != nil {
			return nil, err
		}
		region := prevRegion
		if req.Region != "" {
			region = req.Region
		}
		pathStyle := prevPathStyle
		if req.PathStyle != nil {
			pathStyle = *req.PathStyle
		}
		accessKey := ""
		kekHint := ""
		if prevCred != nil {
			accessKey = prevCred.AccessKeyId
			kekHint = prevCred.KekHint
		}
		if req.AccessKeyID != nil {
			accessKey = *req.AccessKeyID
		}
		if req.KEKHint != nil {
			kekHint = *req.KEKHint
		}
		cred, err := s.encryptCredential(accessKey, req.Secret, kekHint, prevCred)
		if err != nil {
			return nil, err
		}
		bc.Backend = &pb.BucketConfig_S3Compat{
			S3Compat: &pb.S3CompatBackend{
				Endpoint:   endpoint,
				Bucket:     bucketName,
				Region:     region,
				PathStyle:  pathStyle,
				Credential: cred,
			},
		}

	default:
		return nil, errors.New("unknown backend_type: must be internal, webdav or s3")
	}

	return bc, nil
}

func (s *Service) encryptCredential(accessKeyID, secret, kekHint string, existing *pb.BackendCredential) (*pb.BackendCredential, error) {
	hasExistingSecret := existing != nil && len(existing.EncryptedSecret) > 0
	if accessKeyID == "" && secret == "" && kekHint == "" && !hasExistingSecret {
		return nil, nil
	}
	cred := &pb.BackendCredential{
		AccessKeyId: accessKeyID,
		KekHint:     kekHint,
	}
	if secret != "" {
		if s.secretStore == nil {
			return nil, errors.New("secret store not configured")
		}
		enc, err := s.secretStore.Encrypt([]byte(secret))
		if err != nil {
			return nil, errors.New("failed to encrypt credential")
		}
		cred.EncryptedSecret = enc
	} else if hasExistingSecret {
		cred.EncryptedSecret = append([]byte(nil), existing.EncryptedSecret...)
	}
	return cred, nil
}

func backendTypeOf(bc *pb.BucketConfig) string {
	switch bc.Backend.(type) {
	case *pb.BucketConfig_QuasarInternal:
		return "internal"
	case *pb.BucketConfig_Webdav:
		return "webdav"
	case *pb.BucketConfig_S3Compat:
		return "s3"
	default:
		return ""
	}
}

func cleanNodeIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func parseReplicationLevel(s string) (pb.ReplicationLevel, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "unspecified", "replication_level_unspecified":
		return pb.ReplicationLevel_REPLICATION_LEVEL_UNSPECIFIED, nil
	case "all", "replication_all":
		return pb.ReplicationLevel_REPLICATION_ALL, nil
	case "two", "2", "replication_two":
		return pb.ReplicationLevel_REPLICATION_TWO, nil
	case "one", "1", "replication_one":
		return pb.ReplicationLevel_REPLICATION_ONE, nil
	default:
		return pb.ReplicationLevel_REPLICATION_LEVEL_UNSPECIFIED, errors.New("invalid replication level: must be all, two, or one")
	}
}

func replicationLevelString(l pb.ReplicationLevel) string {
	switch l {
	case pb.ReplicationLevel_REPLICATION_ALL:
		return "all"
	case pb.ReplicationLevel_REPLICATION_TWO:
		return "two"
	case pb.ReplicationLevel_REPLICATION_ONE:
		return "one"
	default:
		return ""
	}
}

func parseReplicationPolicy(dto *replicationPolicyDTO) (*pb.ReplicationPolicy, error) {
	if dto == nil {
		return nil, nil
	}
	if dto.MinCopies < 0 {
		return nil, errors.New("replication min_copies must be non-negative")
	}
	level, err := parseReplicationLevel(dto.Level)
	if err != nil {
		return nil, err
	}
	if level == pb.ReplicationLevel_REPLICATION_LEVEL_UNSPECIFIED && dto.MinCopies == 0 {
		return nil, nil
	}
	return &pb.ReplicationPolicy{
		Level:     level,
		MinCopies: dto.MinCopies,
	}, nil
}

func clusterConfigToDTO(cfg *pb.QuasarClusterConfig) *clusterConfigDTO {
	if cfg == nil {
		return &clusterConfigDTO{}
	}
	return &clusterConfigDTO{
		DefaultReplicationLevel: replicationLevelString(cfg.DefaultReplicationLevel),
		MaxUploadBytes:          cfg.MaxUploadBytes,
		GCIntervalSeconds:       cfg.GcIntervalSeconds,
	}
}

func bucketConfigToResponse(bc *pb.BucketConfig) *bucketResponse {
	resp := &bucketResponse{
		ID:             bc.Id,
		Name:           bc.Name,
		MaxObjectBytes: bc.MaxObjectBytes,
	}
	if bc.Replication != nil {
		resp.Replication = &replicationPolicyDTO{
			Level:     replicationLevelString(bc.Replication.Level),
			MinCopies: bc.Replication.MinCopies,
		}
	}
	if bc.CreatedAt != nil {
		resp.CreatedAt = bc.CreatedAt.AsTime()
	}
	if bc.UpdatedAt != nil {
		resp.UpdatedAt = bc.UpdatedAt.AsTime()
	}
	switch b := bc.Backend.(type) {
	case *pb.BucketConfig_QuasarInternal:
		resp.BackendType = "internal"
		if b.QuasarInternal != nil && len(b.QuasarInternal.NodeIds) > 0 {
			resp.NodeIDs = append([]string(nil), b.QuasarInternal.NodeIds...)
		}
	case *pb.BucketConfig_Webdav:
		resp.BackendType = "webdav"
		resp.URL = b.Webdav.Url
		if b.Webdav.Credential != nil {
			resp.AccessKeyID = b.Webdav.Credential.AccessKeyId
			resp.HasSecret = len(b.Webdav.Credential.EncryptedSecret) > 0
			resp.KEKHint = b.Webdav.Credential.KekHint
		}
	case *pb.BucketConfig_S3Compat:
		resp.BackendType = "s3"
		resp.Endpoint = b.S3Compat.Endpoint
		resp.Bucket = b.S3Compat.Bucket
		resp.Region = b.S3Compat.Region
		resp.PathStyle = b.S3Compat.PathStyle
		if b.S3Compat.Credential != nil {
			resp.AccessKeyID = b.S3Compat.Credential.AccessKeyId
			resp.HasSecret = len(b.S3Compat.Credential.EncryptedSecret) > 0
			resp.KEKHint = b.S3Compat.Credential.KekHint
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
