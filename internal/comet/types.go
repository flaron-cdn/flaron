// Package comet implements Flaron's pull-through disk-backed media cache.
//
// Comet sits in the HTTP edge pipeline for configured domains and path prefixes,
// serving cached media directly from a sharded on-disk blob store indexed by
// bbolt with native HTTP 206 Range and 304 Not Modified support. On local
// misses it optionally pulls from eligible peer shield edges over the internal
// mTLS listener before falling back through an ordered multi-upstream chain
// (origin://, quasar://, https://, http://) with smart negative caching and
// race-free singleflight coalescing.
package comet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/proxy"
	quasarbackend "github.com/flaron-cdn/flaron/internal/quasar/backend"
)

const (
	// HeaderCometStatus reports cache handling outcome on HTTP responses.
	HeaderCometStatus = "X-Comet-Status"
	// HeaderOriginSecret is attached to upstream fetches when a profile
	// configures upstream_origin_secret. Never emitted to clients or peers.
	HeaderOriginSecret = "X-Comet-Origin-Secret"

	StatusHIT     = "HIT"
	StatusPeerHIT = "PEER-HIT"
	StatusMISS    = "MISS"
	StatusNegHIT  = "NEG-HIT"
	StatusBYPASS  = "BYPASS"

	// Internal peer-to-peer HTTP header names used on :4648/internal/comet/blob.
	headerInternalContentType  = "X-Comet-Content-Type"
	headerInternalETag         = "X-Comet-ETag"
	headerInternalExpiresAt    = "X-Comet-Expires-At"
	headerInternalLastModified = "X-Comet-Last-Modified"

	// Default configuration and profile fallbacks.
	DefaultMaxObjectBytes          int64 = 256 << 20        // 256 MiB
	DefaultMaxCacheBytes           int64 = 1 << 30          // 1 GiB
	DefaultMaxAgeSeconds           int32 = 7 * 24 * 3600    // 7 days
	DefaultClientCacheTTLSeconds   int32 = 24 * 3600        // 24 hours
	DefaultNegativeCacheTTLSeconds int32 = 120              // 2 minutes
	DefaultUpstreamTimeoutSeconds  int32 = 30               // 30 seconds
	DefaultEvictInterval                 = 60 * time.Second // 1 minute

	maxNegCacheEntries  = 16384
	maxPeerAttempts     = 3
	defaultPeerTimeout  = 15 * time.Second
	maxUpstreamRedirect = 5
)

// QuasarResolver resolves a Quasar bucket ID to its storage backend.
// *quasarbackend.Dispatcher satisfies this interface directly.
type QuasarResolver interface {
	ForBucket(ctx context.Context, bucketID string) (quasarbackend.Backend, error)
}

// PeerNode describes a remote edge node reachable over the internal mTLS listener.
type PeerNode struct {
	ID             string
	InternalAddr   string // host:port or https://host:port
	ShieldEligible bool
}

// PeerResolver lists active peer edge nodes in the cluster.
type PeerResolver interface {
	ListPeers() []PeerNode
}

// SovereigntyChecker evaluates effective edge sovereignty policies for domains
// and edge nodes. *config.Store satisfies this interface directly.
type SovereigntyChecker interface {
	ResolveEffectiveSovereignty(domainName string) config.EffectiveSovereignty
	IsNodeIDCompliantForDomain(domainName, nodeID string) (bool, config.EffectiveSovereignty)
}

// DomainBinding associates a domain (and optional path prefixes) with a CometProfile.
type DomainBinding struct {
	Domain       string
	Profile      string
	PathPrefixes []string
}

// Config configures a Comet Manager instance.
type Config struct {
	// DataDir is the root directory for Comet's disk store (blobs/, tmp/, index.db).
	DataDir string
	// NodeID identifies this local edge node (used to exclude self from peer pulls
	// and populate Stats.NodeID).
	NodeID string
	// MaxBytes is the local disk quota in bytes. A value < 0 uses DefaultMaxCacheBytes;
	// 0 means zero local disk quota (stream-through / peer-shield without local persistence).
	MaxBytes int64
	// MaxFiles is the local file-count cap. Values <= 0 mean unlimited.
	MaxFiles int64
	// Disabled starts the manager disabled until SetEnabled(true) is called.
	Disabled bool

	OriginResolver proxy.OriginResolver
	OriginCATrust  *proxy.OriginCATrustStore
	QuasarResolver QuasarResolver
	PeerResolver   PeerResolver
	PeerHTTPClient *http.Client
	Sovereignty    SovereigntyChecker

	EvictInterval    time.Duration
	DisableSSRFCheck bool // test-only escape hatch for httptest servers on 127.0.0.1
	Clock            func() time.Time
	Logger           *slog.Logger
}

// DefaultConfig returns a Config populated with production-safe defaults.
func DefaultConfig(dataDir string) Config {
	return Config{
		DataDir:       dataDir,
		MaxBytes:      DefaultMaxCacheBytes,
		MaxFiles:      0,
		EvictInterval: DefaultEvictInterval,
	}
}

// Stats captures live node-local Comet metrics and matches the Admin REST JSON contract.
type Stats struct {
	NodeID      string  `json:"node_id,omitempty"`
	Enabled     bool    `json:"enabled"`
	Hits        int64   `json:"hits"`
	PeerHits    int64   `json:"peer_hits"`
	Misses      int64   `json:"misses"`
	NegHits     int64   `json:"neg_hits"`
	Errors      int64   `json:"errors"`
	BytesServed int64   `json:"bytes_served"`
	BytesSaved  int64   `json:"bytes_saved"`
	CachedFiles int64   `json:"cached_files"`
	CachedBytes int64   `json:"cached_bytes"`
	MaxBytes    int64   `json:"max_bytes"`
	MaxFiles    int64   `json:"max_files"`
	Evictions   int64   `json:"evictions"`
	HitRate     float64 `json:"hit_rate"`
}

// CacheEntry is the metadata stored in bbolt for each cached on-disk blob.
type CacheEntry struct {
	Key          string    `json:"key"`
	Profile      string    `json:"profile"`
	Domain       string    `json:"domain,omitempty"`
	Path         string    `json:"path"`
	ContentType  string    `json:"content_type"`
	ETag         string    `json:"etag"`
	Size         int64     `json:"size"`
	CreatedAt    time.Time `json:"created_at"`
	LastAccessAt time.Time `json:"last_access_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	LastModified time.Time `json:"last_modified,omitempty"`
}

type negEntry struct {
	profile   string
	domain    string
	path      string
	status    int
	expiresAt time.Time
}

// CacheKey deterministically hashes a (profile, normalizedPath) pair into a
// 64-character lowercase SHA-256 hex digest suitable for sharded disk storage.
func CacheKey(profile, normPath string) string {
	h := sha256.New()
	h.Write([]byte(profile))
	h.Write([]byte{0})
	h.Write([]byte(normPath))
	return hex.EncodeToString(h.Sum(nil))
}

func isValidHexKey(key string) bool {
	if len(key) != 64 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func effectiveMaxObjectBytes(p *pb.CometProfile) int64 {
	if p != nil && p.MaxObjectBytes > 0 {
		return p.MaxObjectBytes
	}
	return DefaultMaxObjectBytes
}

func effectiveMaxAge(p *pb.CometProfile) time.Duration {
	if p != nil && p.MaxAgeSeconds > 0 {
		return time.Duration(p.MaxAgeSeconds) * time.Second
	}
	return time.Duration(DefaultMaxAgeSeconds) * time.Second
}

func effectiveClientCacheTTL(p *pb.CometProfile) int32 {
	if p != nil && p.ClientCacheTtlSeconds > 0 {
		return p.ClientCacheTtlSeconds
	}
	return DefaultClientCacheTTLSeconds
}

// effectiveNegativeCacheTTL returns 0 when negative caching is disabled (< 0),
// DefaultNegativeCacheTTLSeconds when 0, or the configured duration when > 0.
func effectiveNegativeCacheTTL(p *pb.CometProfile) time.Duration {
	if p == nil {
		return time.Duration(DefaultNegativeCacheTTLSeconds) * time.Second
	}
	if p.NegativeCacheTtlSeconds < 0 {
		return 0
	}
	if p.NegativeCacheTtlSeconds == 0 {
		return time.Duration(DefaultNegativeCacheTTLSeconds) * time.Second
	}
	return time.Duration(p.NegativeCacheTtlSeconds) * time.Second
}

func effectiveUpstreamTimeout(p *pb.CometProfile) time.Duration {
	if p != nil && p.UpstreamTimeoutSeconds > 0 {
		return time.Duration(p.UpstreamTimeoutSeconds) * time.Second
	}
	return time.Duration(DefaultUpstreamTimeoutSeconds) * time.Second
}

func normalizeDomainKey(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return ""
	}
	// Strip port (handling bracketed IPv6 if present).
	if strings.HasPrefix(host, "[") {
		if idx := strings.LastIndex(host, "]"); idx != -1 {
			return strings.TrimSuffix(host[:idx+1], ".")
		}
		return host
	}
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		host = host[:idx]
	}
	return strings.TrimSuffix(host, ".")
}

func normalizePathPrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func matchesPathPrefix(reqPath, prefix string) bool {
	prefix = normalizePathPrefix(prefix)
	if prefix == "" || prefix == "/" {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(reqPath, prefix) || reqPath == strings.TrimSuffix(prefix, "/")
	}
	return reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")
}
