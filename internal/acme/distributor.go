package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/flaron-cdn/flaron/internal/certstore"
)

// peerURL ensures the address has an https:// scheme. Peer addresses from
// raftPeerLister are bare host:port strings; internal traffic uses mTLS.
func peerURL(addr string) string {
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return addr
	}
	return "https://" + addr
}

type certTransferPayload struct {
	Domain  string `json:"domain"`
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

// HTTPDistributor pushes/pulls certs via HTTP to peer nodes.
type HTTPDistributor struct {
	client *http.Client
}

func NewHTTPDistributor(client *http.Client) *HTTPDistributor {
	return &HTTPDistributor{client: client}
}

func (d *HTTPDistributor) PushCert(ctx context.Context, peerAddr string, domain string, bundle *certstore.CertBundle) error {
	payload := certTransferPayload{
		Domain:  domain,
		CertPEM: string(bundle.CertPEM),
		KeyPEM:  string(bundle.KeyPEM),
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal push payload: %w", err)
	}

	reqURL := peerURL(peerAddr) + "/certs/" + url.PathEscape(domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, reqURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create push request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("push cert to %s: %w", peerAddr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("push cert to %s: status %d", peerAddr, resp.StatusCode)
	}
	return nil
}

func (d *HTTPDistributor) PullCert(ctx context.Context, peerAddr string, domain string) (*certstore.CertBundle, error) {
	reqURL := peerURL(peerAddr) + "/certs/" + url.PathEscape(domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create pull request: %w", err)
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("pull cert from %s: %w", peerAddr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, certstore.ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pull cert from %s: status %d", peerAddr, resp.StatusCode)
	}

	var payload certTransferPayload
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxCertPushSize)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode pull response: %w", err)
	}

	bundle := &certstore.CertBundle{
		CertPEM: []byte(payload.CertPEM),
		KeyPEM:  []byte(payload.KeyPEM),
	}
	if normDomain, err := certstore.ValidateDomain(domain); err != nil {
		return nil, fmt.Errorf("pull cert: %w", err)
	} else if err := certstore.VerifyBundleForDomain(normDomain, bundle); err != nil {
		return nil, fmt.Errorf("pull cert: %w", err)
	}
	return bundle, nil
}

// CertHandlerOption configures optional CertHandler behavior.
type CertHandlerOption func(*CertHandler)

// WithCertSovereignty enforces strict TLS private key residency on PUT/GET /certs/{domain}.
func WithCertSovereignty(localNodeID string, checker SovereigntyPolicyChecker) CertHandlerOption {
	return func(h *CertHandler) {
		h.localNodeID = localNodeID
		h.sovereignty = checker
	}
}

// CertHandler serves the HTTP endpoints for cert push/pull between peers.
type CertHandler struct {
	store       *certstore.Store
	localNodeID string
	sovereignty SovereigntyPolicyChecker
	mux         *http.ServeMux
}

func NewCertHandler(store *certstore.Store, opts ...CertHandlerOption) *CertHandler {
	h := &CertHandler{store: store}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	h.mux = http.NewServeMux()
	h.mux.HandleFunc("PUT /certs/{domain}", h.handlePush)
	h.mux.HandleFunc("GET /certs/{domain}", h.handlePull)
	h.mux.HandleFunc("GET /certs/{domain}/fingerprint", h.handleFingerprint)
	return h
}

func (h *CertHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

const maxCertPushSize = 1 << 20 // 1 MB

func (h *CertHandler) handlePush(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	normDomain, err := certstore.ValidateDomain(domain)
	if err != nil {
		http.Error(w, "invalid domain", http.StatusBadRequest)
		return
	}

	if h.sovereignty != nil && h.sovereignty.StrictCertResidency(normDomain) &&
		!h.sovereignty.AllowsCertNode(normDomain, h.localNodeID) {
		http.Error(w, "sovereignty policy excludes this edge node from holding certificate private key", http.StatusForbidden)
		return
	}

	var payload certTransferPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCertPushSize)).Decode(&payload); err != nil {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}

	bundle := &certstore.CertBundle{
		CertPEM: []byte(payload.CertPEM),
		KeyPEM:  []byte(payload.KeyPEM),
	}
	if err := certstore.VerifyBundleForDomain(normDomain, bundle); err != nil {
		http.Error(w, "invalid certificate bundle", http.StatusBadRequest)
		return
	}

	if _, err := h.store.Put(normDomain, bundle); err != nil {
		http.Error(w, "store failed", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func (h *CertHandler) handlePull(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")

	if h.sovereignty != nil {
		normDomain, err := certstore.ValidateDomain(domain)
		if err != nil {
			http.Error(w, "invalid domain", http.StatusBadRequest)
			return
		}
		if h.sovereignty.StrictCertResidency(normDomain) {
			peerID := PeerIDFromRequest(r)
			if peerID == "" || !h.sovereignty.AllowsCertNode(normDomain, peerID) {
				http.Error(w, "sovereignty policy excludes requesting peer from certificate private key", http.StatusForbidden)
				return
			}
		}
	}

	bundle, err := h.store.Get(domain)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	payload := certTransferPayload{
		Domain:  domain,
		CertPEM: string(bundle.CertPEM),
		KeyPEM:  string(bundle.KeyPEM),
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func (h *CertHandler) handleFingerprint(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")

	bundle, err := h.store.Get(domain)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	fp := bundle.Fingerprint()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"fingerprint": fmt.Sprintf("%x", fp),
	})
}
