package acme

import (
	"context"
	"errors"
	"time"

	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	RenewalThreshold   = 30 * 24 * time.Hour
	LockTTL            = 10 * time.Minute
	CheckInterval      = 1 * time.Hour
	LeaderPollInterval = 500 * time.Millisecond
	ChallengeTTL       = uint32(60)
)

var (
	ErrNotLeader           = errors.New("not the raft leader")
	ErrLocked              = errors.New("domain renewal already locked")
	ErrLockExpired         = errors.New("renewal lock expired")
	ErrNoPeers             = errors.New("no peers available")
	ErrPeerTransfer        = errors.New("peer cert transfer failed")
	ErrFingerprintMismatch = errors.New("fingerprint mismatch")
)

// RaftProposer proposes log entries to the Raft cluster.
type RaftProposer interface {
	Apply(entry *pb.RaftLogEntry, timeout time.Duration) error
	IsLeader() bool
}

// CertMetaReader reads cert metadata from the config store.
type CertMetaReader interface {
	GetCertMeta(domain string) (*pb.CertMetadata, bool)
	ListCertMeta() []*pb.CertMetadata
}

// Issuer issues TLS certificates for a domain.
type Issuer interface {
	Issue(ctx context.Context, domain string, sans []string) (*certstore.CertBundle, error)
}

// PeerTransport handles cert push/pull between cluster nodes.
type PeerTransport interface {
	PushCert(ctx context.Context, peerAddr string, domain string, bundle *certstore.CertBundle) error
	PullCert(ctx context.Context, peerAddr string, domain string) (*certstore.CertBundle, error)
}

// RenewalLockReader reads cert renewal lock state from the config store.
type RenewalLockReader interface {
	GetRenewalLock(domain string) (*pb.CertRenewalLock, bool)
}

// PeerLister returns the addresses of peer nodes.
type PeerLister interface {
	PeerAddresses() []string
}

// DomainLister returns all configured proxy domains that need TLS certs.
type DomainLister interface {
	ListConfiguredDomains() []string
}
