// Package backend provides pluggable storage backends for Quasar objects.
// The Dispatcher resolves a bucket ID to a concrete Backend by reading the
// Raft-replicated BucketConfig and decrypting any stored credentials.
// Supported backends: QuasarInternal (local bbolt + blobs), WebDAV, S3-compatible.
package backend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	localstore "github.com/flaron-cdn/flaron/internal/quasar/store"
	"github.com/flaron-cdn/flaron/internal/secrets"
)

var (
	ErrBucketNotFound = errors.New("quasar backend: bucket not found")
	ErrObjectNotFound = errors.New("quasar backend: object not found")
	ErrUnknownBackend = errors.New("quasar backend: unknown backend type")
)

// ObjectInfo holds summary metadata for a stored object.
type ObjectInfo struct {
	Key         string
	Size        int64
	ContentType string
	ETag        string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Backend is the interface implemented by all Quasar storage backends.
type Backend interface {
	Get(ctx context.Context, key string) (io.ReadCloser, *ObjectInfo, error)
	Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) (*ObjectInfo, error)
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string, cursor string, limit int) ([]*ObjectInfo, string, error)
	Head(ctx context.Context, key string) (*ObjectInfo, error)
}

// InternalBackend routes object operations to the node-local blob store for a
// specific bucket.
type InternalBackend struct {
	store    *localstore.LocalStore
	bucketID string
}

func (b *InternalBackend) Get(ctx context.Context, key string) (io.ReadCloser, *ObjectInfo, error) {
	rc, meta, err := b.store.Get(ctx, b.bucketID, key)
	if err != nil {
		if errors.Is(err, localstore.ErrNotFound) {
			return nil, nil, ErrObjectNotFound
		}
		return nil, nil, err
	}
	return rc, metaToInfo(meta), nil
}

func (b *InternalBackend) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) (*ObjectInfo, error) {
	meta, err := b.store.Put(ctx, b.bucketID, key, r, size, contentType)
	if err != nil {
		return nil, err
	}
	return metaToInfo(meta), nil
}

func (b *InternalBackend) Delete(ctx context.Context, key string) error {
	err := b.store.Delete(ctx, b.bucketID, key)
	if errors.Is(err, localstore.ErrNotFound) {
		return ErrObjectNotFound
	}
	return err
}

func (b *InternalBackend) List(ctx context.Context, prefix string, cursor string, limit int) ([]*ObjectInfo, string, error) {
	metas, nextCursor, err := b.store.List(ctx, b.bucketID, prefix, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	infos := make([]*ObjectInfo, len(metas))
	for i, m := range metas {
		infos[i] = metaToInfo(m)
	}
	return infos, nextCursor, nil
}

func (b *InternalBackend) Head(ctx context.Context, key string) (*ObjectInfo, error) {
	meta, err := b.store.Head(ctx, b.bucketID, key)
	if err != nil {
		if errors.Is(err, localstore.ErrNotFound) {
			return nil, ErrObjectNotFound
		}
		return nil, err
	}
	return metaToInfo(meta), nil
}

func metaToInfo(meta *pb.ObjectMetadata) *ObjectInfo {
	info := &ObjectInfo{
		Key:         meta.Key,
		Size:        meta.Size,
		ContentType: meta.ContentType,
		ETag:        meta.Etag,
	}
	if meta.CreatedAt != nil {
		info.CreatedAt = meta.CreatedAt.AsTime()
	}
	if meta.UpdatedAt != nil {
		info.UpdatedAt = meta.UpdatedAt.AsTime()
	}
	return info
}

// Dispatcher resolves a bucket ID to its configured Backend.
type Dispatcher struct {
	configStore *config.Store
	localStore  *localstore.LocalStore
	secretStore *secrets.Store
	logger      *slog.Logger
}

// NewDispatcher returns a Dispatcher.
func NewDispatcher(configStore *config.Store, localStore *localstore.LocalStore, secretStore *secrets.Store, logger *slog.Logger) *Dispatcher {
	return &Dispatcher{
		configStore: configStore,
		localStore:  localStore,
		secretStore: secretStore,
		logger:      logger,
	}
}

// ForBucket returns the Backend configured for the given bucket ID.
func (d *Dispatcher) ForBucket(_ context.Context, bucketID string) (Backend, error) {
	bc, ok := d.configStore.GetBucket(bucketID)
	if !ok {
		return nil, ErrBucketNotFound
	}
	switch b := bc.Backend.(type) {
	case *pb.BucketConfig_QuasarInternal:
		_ = b
		return &InternalBackend{store: d.localStore, bucketID: bucketID}, nil
	case *pb.BucketConfig_Webdav:
		cred, err := d.resolveCredential(b.Webdav.Credential)
		if err != nil {
			return nil, fmt.Errorf("resolve webdav credential: %w", err)
		}
		return newWebDAVBackend(b.Webdav.Url, cred, d.logger), nil
	case *pb.BucketConfig_S3Compat:
		cred, err := d.resolveCredential(b.S3Compat.Credential)
		if err != nil {
			return nil, fmt.Errorf("resolve s3 credential: %w", err)
		}
		return newS3Backend(b.S3Compat.Endpoint, b.S3Compat.Bucket, b.S3Compat.Region, b.S3Compat.PathStyle, cred, d.logger), nil
	default:
		return nil, ErrUnknownBackend
	}
}

func (d *Dispatcher) resolveCredential(cred *pb.BackendCredential) (*Credential, error) {
	if cred == nil {
		return &Credential{}, nil
	}
	var secret string
	if len(cred.EncryptedSecret) > 0 {
		plaintext, err := d.secretStore.Decrypt(cred.EncryptedSecret)
		if err != nil {
			return nil, fmt.Errorf("decrypt credential: %w", err)
		}
		secret = string(plaintext)
	}
	return &Credential{
		AccessKeyID: cred.AccessKeyId,
		Secret:      secret,
	}, nil
}
