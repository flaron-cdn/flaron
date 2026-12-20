package certimport

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	raftTimeout     = 10 * time.Second
	maxPEMFileBytes = 256 << 10 // 256 KiB cap on imported cert.pem / key.pem files
)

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
		if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
			continue
		}
		domain := entry.Name()
		if _, err := certstore.ValidateDomain(domain); err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: invalid domain name: %v", domain, err))
			continue
		}
		certPath := filepath.Join(cfg.Dir, domain, "cert.pem")
		keyPath := filepath.Join(cfg.Dir, domain, "key.pem")

		if info, err := os.Lstat(certPath); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: stat cert.pem: %v", domain, err))
			continue
		} else if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: cert.pem must be a regular file (symlinks disallowed)", domain))
			continue
		}

		if info, err := os.Lstat(keyPath); err != nil {
			if os.IsNotExist(err) {
				result.Failed++
				result.Errors = append(result.Errors, fmt.Sprintf("%s: missing key.pem", domain))
				continue
			}
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: stat key.pem: %v", domain, err))
			continue
		} else if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: key.pem must be a regular file (symlinks disallowed)", domain))
			continue
		}

		if existing, err := cfg.Store.Get(domain); err == nil {
			if !cfg.Force && !isSelfSigned(existing) {
				result.Skipped++
				continue
			}
		}

		certPEM, err := readRegularFileLimited(certPath, maxPEMFileBytes)
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: read cert.pem: %v", domain, err))
			continue
		}
		keyPEM, err := readRegularFileLimited(keyPath, maxPEMFileBytes)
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

func readRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %q must be a regular non-symlink file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %q size %d exceeds limit %d", path, info.Size(), maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds limit %d", path, maxBytes)
	}
	return data, nil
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
