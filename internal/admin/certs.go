package admin

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// CertRenewer triggers certificate renewal for a specific domain.
type CertRenewer interface {
	RenewDomain(ctx context.Context, domain string, sans []string) error
}

type CertResponse struct {
	Domain      string   `json:"domain"`
	SANs        []string `json:"sans,omitempty"`
	NotBefore   string   `json:"not_before,omitempty"`
	NotAfter    string   `json:"not_after,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
}

func certToResponse(c *pb.CertMetadata) CertResponse {
	resp := CertResponse{
		Domain: c.Domain,
		SANs:   c.Sans,
		Issuer: c.Issuer,
	}
	if c.NotBefore != nil {
		resp.NotBefore = c.NotBefore.AsTime().Format(time.RFC3339)
	}
	if c.NotAfter != nil {
		resp.NotAfter = c.NotAfter.AsTime().Format(time.RFC3339)
	}
	if len(c.Sha256Fingerprint) > 0 {
		resp.Fingerprint = hex.EncodeToString(c.Sha256Fingerprint)
	}
	return resp
}

func (h *Handler) handleListCerts(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	certs := h.store.ListCertMeta()

	result := make([]CertResponse, 0, len(certs))
	for _, c := range certs {
		if info.CanAccessDomain(c.Domain) {
			result = append(result, certToResponse(c))
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleRenewCert(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}

	if h.certRenewer == nil {
		writeError(w, http.StatusNotImplemented, "cert renewal not configured")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()

	if err := h.certRenewer.RenewDomain(ctx, domain, nil); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("renew cert: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "renewal initiated", "domain": domain})
}
