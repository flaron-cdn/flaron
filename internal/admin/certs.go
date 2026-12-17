package admin

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// CertRenewer triggers certificate renewal for a specific domain.
type CertRenewer interface {
	RenewDomain(ctx context.Context, domain string, sans []string) error
}

// CertStoreManager handles uploading custom PEM certificates and deleting
// certificates from local encrypted storage and cluster peers.
type CertStoreManager interface {
	ImportPEM(ctx context.Context, domain string, certPEM, keyPEM []byte) (*pb.CertMetadata, error)
	DeleteCert(ctx context.Context, domain string) error
}

type CertResponse struct {
	Domain        string               `json:"domain"`
	SANs          []string             `json:"sans,omitempty"`
	NotBefore     string               `json:"not_before,omitempty"`
	NotAfter      string               `json:"not_after,omitempty"`
	Fingerprint   string               `json:"fingerprint,omitempty"`
	Issuer        string               `json:"issuer,omitempty"`
	Locked        bool                 `json:"locked,omitempty"`
	LockedByNode  string               `json:"locked_by_node,omitempty"`
	LockExpiresAt string               `json:"lock_expires_at,omitempty"`
	KeyResidency  *CertKeyResidencyDTO `json:"key_residency,omitempty"`
}

type CertUploadRequest struct {
	Domain  string `json:"domain"`
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

type CertRenewRequest struct {
	SANs []string `json:"sans,omitempty"`
}

type BulkCertRenewRequest struct {
	Domains []string `json:"domains"`
}

type BulkCertRenewResponse struct {
	Initiated []string          `json:"initiated"`
	Errors    map[string]string `json:"errors,omitempty"`
}

type CertLockResponse struct {
	Domain       string `json:"domain"`
	LockedByNode string `json:"locked_by_node"`
	LockedAt     string `json:"locked_at,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
}

func (h *Handler) certToResponse(c *pb.CertMetadata) CertResponse {
	resp := CertResponse{
		Domain: c.Domain,
		SANs:   c.Sans,
		Issuer: c.Issuer,
	}
	if c.NotBefore != nil {
		resp.NotBefore = c.NotBefore.AsTime().UTC().Format(time.RFC3339)
	}
	if c.NotAfter != nil {
		resp.NotAfter = c.NotAfter.AsTime().UTC().Format(time.RFC3339)
	}
	if len(c.Sha256Fingerprint) > 0 {
		resp.Fingerprint = hex.EncodeToString(c.Sha256Fingerprint)
	}
	if h != nil && h.store != nil {
		resp.KeyResidency = h.certKeyResidency(c.Domain)
		if lock, ok := h.store.GetRenewalLock(c.Domain); ok {
			if lock.ExpiresAt == nil || lock.ExpiresAt.AsTime().After(time.Now()) {
				resp.Locked = true
				resp.LockedByNode = lock.LockedByNode
				if lock.ExpiresAt != nil {
					resp.LockExpiresAt = lock.ExpiresAt.AsTime().UTC().Format(time.RFC3339)
				}
			}
		}
	}
	return resp
}

func (h *Handler) handleListCerts(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	certs := h.store.ListCertMeta()

	result := make([]CertResponse, 0, len(certs))
	for _, c := range certs {
		if info.CanAccessDomain(c.Domain) {
			result = append(result, h.certToResponse(c))
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetCert(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "certificate not found")
		return
	}
	c, ok := h.store.GetCertMeta(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "certificate not found")
		return
	}
	writeJSON(w, http.StatusOK, h.certToResponse(c))
}

func (h *Handler) handleUploadCert(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req CertUploadRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Domain = strings.TrimSpace(req.Domain)
	if req.Domain == "" || strings.TrimSpace(req.CertPEM) == "" || strings.TrimSpace(req.KeyPEM) == "" {
		writeError(w, http.StatusBadRequest, "domain, cert_pem, and key_pem are required")
		return
	}

	pair, err := tls.X509KeyPair([]byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid cert/key pair: %v", err))
		return
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("parse certificate: %v", err))
		return
	}

	var meta *pb.CertMetadata
	if h.certManager != nil {
		meta, err = h.certManager.ImportPEM(r.Context(), req.Domain, []byte(req.CertPEM), []byte(req.KeyPEM))
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("import cert: %v", err))
			return
		}
	} else {
		fp := sha256.Sum256(leaf.Raw)
		sans := leaf.DNSNames
		if len(sans) == 0 && leaf.Subject.CommonName != "" {
			sans = []string{leaf.Subject.CommonName}
		}
		meta = &pb.CertMetadata{
			Domain:            req.Domain,
			Sans:              sans,
			NotBefore:         timestamppb.New(leaf.NotBefore),
			NotAfter:          timestamppb.New(leaf.NotAfter),
			Sha256Fingerprint: fp[:],
			Issuer:            leaf.Issuer.CommonName,
		}
		if err := h.propose(pb.EntryType_CERT_METADATA, meta); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	writeJSON(w, http.StatusCreated, h.certToResponse(meta))
}

func (h *Handler) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}
	if _, ok := h.store.GetCertMeta(domain); !ok {
		writeError(w, http.StatusNotFound, "certificate not found")
		return
	}

	if h.certManager != nil {
		if err := h.certManager.DeleteCert(r.Context(), domain); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("delete cert: %v", err))
			return
		}
	}

	// Empty Sha256Fingerprint signals deletion in the Raft FSM.
	if err := h.propose(pb.EntryType_CERT_METADATA, &pb.CertMetadata{Domain: domain}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "domain": domain})
}

func (h *Handler) handleListCertLocks(w http.ResponseWriter, r *http.Request) {
	snap := h.store.Snapshot()
	result := make([]CertLockResponse, 0, len(snap.RenewalLocks))
	for _, l := range snap.RenewalLocks {
		item := CertLockResponse{
			Domain:       l.Domain,
			LockedByNode: l.LockedByNode,
		}
		if l.LockedAt != nil {
			item.LockedAt = l.LockedAt.AsTime().UTC().Format(time.RFC3339)
		}
		if l.ExpiresAt != nil {
			item.ExpiresAt = l.ExpiresAt.AsTime().UTC().Format(time.RFC3339)
		}
		result = append(result, item)
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleReleaseCertLock(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}
	if _, ok := h.store.GetRenewalLock(domain); !ok {
		writeError(w, http.StatusNotFound, "renewal lock not found")
		return
	}

	if err := h.propose(pb.EntryType_CERT_RENEWAL_RELEASE, &pb.CertRenewalLock{Domain: domain}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "unlocked", "domain": domain})
}

func (h *Handler) handleRenewCert(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}

	if h.certRenewer == nil {
		writeError(w, http.StatusNotImplemented, "cert renewal not configured")
		return
	}

	var sans []string
	if r.Body != nil {
		var req CertRenewRequest
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		sans = trimStrings(req.SANs)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()

	if err := h.certRenewer.RenewDomain(ctx, domain, sans); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("renew cert: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "renewal initiated", "domain": domain})
}

func (h *Handler) handleBulkRenewCerts(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	if h.certRenewer == nil {
		writeError(w, http.StatusNotImplemented, "cert renewal not configured")
		return
	}

	var req BulkCertRenewRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(req.Domains) == 0 {
		writeError(w, http.StatusBadRequest, "domains list is required")
		return
	}

	initiated := make([]string, 0, len(req.Domains))
	errs := make(map[string]string)

	for _, domain := range req.Domains {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		err := h.certRenewer.RenewDomain(ctx, domain, nil)
		cancel()
		if err != nil {
			errs[domain] = err.Error()
			continue
		}
		initiated = append(initiated, domain)
	}

	resp := BulkCertRenewResponse{Initiated: initiated}
	if len(errs) > 0 {
		resp.Errors = errs
	}
	writeJSON(w, http.StatusOK, resp)
}
