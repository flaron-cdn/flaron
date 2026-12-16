package certimport

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const raftTimeout = 10 * time.Second

// RaftApplier proposes Raft log entries.
type RaftApplier interface {
	Apply(entry *pb.RaftLogEntry, timeout time.Duration) error
}

// CertReader checks if a cert already exists.
type CertReader interface {
	Get(domain string) (*certstore.CertBundle, error)
}

// CertWriter stores encrypted cert bundles.
type CertWriter interface {
	Put(domain string, bundle *certstore.CertBundle) ([]byte, error)
}

// MetadataLister lists all domains with cert metadata in the config store.
type MetadataLister interface {
	ListCertMetaDomains() []string
}

// CertPusher pushes cert bundles to peer nodes.
type CertPusher interface {
	PushCert(ctx context.Context, peerAddr, domain string, bundle *certstore.CertBundle) error
}

// PeerLister returns addresses of peer nodes in the cluster.
type PeerLister interface {
	PeerAddresses() []string
}

// Config configures a cert import run.
type Config struct {
	Dir   string
	Store interface {
		CertReader
		CertWriter
	}
	Raft        RaftApplier
	Force       bool
	Metadata    MetadataLister
	Distributor CertPusher
	Peers       PeerLister
}

// Result summarises an import run.
type Result struct {
	Imported   int
	Skipped    int
	Failed     int
	Cleaned    int
	PushErrors int
	Errors     []string
}

// Import walks dir for <domain>/cert.pem + <domain>/key.pem pairs,
// encrypts them into the certstore, and publishes CertMetadata to Raft.
func Import(cfg Config) (*Result, error) {
	entries, err := os.ReadDir(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("read cert dir %s: %w", cfg.Dir, err)
	}

	result := &Result{}
	var imported []importedCert

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		domain := entry.Name()
		certPath := filepath.Join(cfg.Dir, domain, "cert.pem")
		keyPath := filepath.Join(cfg.Dir, domain, "key.pem")

		if _, err := os.Stat(certPath); os.IsNotExist(err) {
			continue
		}

		if _, err := os.Stat(keyPath); os.IsNotExist(err) {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: missing key.pem", domain))
			continue
		}

		if existing, err := cfg.Store.Get(domain); err == nil {
			if !cfg.Force && !isSelfSigned(existing) {
				result.Skipped++
				continue
			}
		}

		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: read cert.pem: %v", domain, err))
			continue
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: read key.pem: %v", domain, err))
			continue
		}

		bundle := &certstore.CertBundle{CertPEM: certPEM, KeyPEM: keyPEM}

		// Validate the PEM parses as a valid cert+key pair.
		if _, err := bundle.TLSCertificate(); err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: invalid cert/key pair: %v", domain, err))
			continue
		}

		fingerprint, err := cfg.Store.Put(domain, bundle)
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: store put: %v", domain, err))
			continue
		}

		if err := publishMetadata(cfg.Raft, domain, bundle, fingerprint); err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: publish metadata: %v", domain, err))
			continue
		}

		imported = append(imported, importedCert{domain: domain, bundle: bundle})
		result.Imported++
	}

	pushCertsToPeers(cfg, imported, result)

	if cfg.Metadata != nil {
		for _, domain := range cfg.Metadata.ListCertMetaDomains() {
			if _, err := cfg.Store.Get(domain); err == nil {
				continue
			}
			if err := deleteMetadata(cfg.Raft, domain); err != nil {
				result.Failed++
				result.Errors = append(result.Errors, fmt.Sprintf("%s: delete orphaned metadata: %v", domain, err))
				continue
			}
			result.Cleaned++
		}
	}

	return result, nil
}

func isSelfSigned(bundle *certstore.CertBundle) bool {
	block, _ := pem.Decode(bundle.CertPEM)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return cert.Issuer.CommonName == cert.Subject.CommonName
}

func deleteMetadata(r RaftApplier, domain string) error {
	meta := &pb.CertMetadata{Domain: domain}
	payload, err := proto.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal delete metadata: %w", err)
	}
	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_CERT_METADATA,
		Payload: payload,
	}
	return r.Apply(entry, raftTimeout)
}

type importedCert struct {
	domain string
	bundle *certstore.CertBundle
}

func pushCertsToPeers(cfg Config, imported []importedCert, result *Result) {
	if cfg.Distributor == nil || cfg.Peers == nil {
		return
	}
	peers := cfg.Peers.PeerAddresses()
	if len(peers) == 0 || len(imported) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for _, cert := range imported {
		for _, peer := range peers {
			if err := cfg.Distributor.PushCert(ctx, peer, cert.domain, cert.bundle); err != nil {
				slog.Warn("cert push failed", "domain", cert.domain, "peer", peer, "error", err)
				result.PushErrors++
			}
		}
	}
}

func publishMetadata(r RaftApplier, domain string, bundle *certstore.CertBundle, fingerprint []byte) error {
	notBefore := time.Now()
	notAfter := notBefore.Add(90 * 24 * time.Hour)
	issuer := "unknown"
	var sans []string

	block, _ := pem.Decode(bundle.CertPEM)
	if block != nil {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			notBefore = cert.NotBefore
			notAfter = cert.NotAfter
			issuer = cert.Issuer.CommonName
			if issuer == "" && len(cert.Issuer.Organization) > 0 {
				issuer = cert.Issuer.Organization[0]
			}
			sans = cert.DNSNames
		}
	}

	meta := &pb.CertMetadata{
		Domain:            domain,
		Sans:              sans,
		NotBefore:         timestamppb.New(notBefore),
		NotAfter:          timestamppb.New(notAfter),
		Sha256Fingerprint: fingerprint,
		Issuer:            issuer,
	}

	payload, err := proto.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}

	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_CERT_METADATA,
		Payload: payload,
	}

	return r.Apply(entry, raftTimeout)
}
