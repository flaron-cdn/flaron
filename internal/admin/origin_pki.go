package admin

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/originpki"
	"google.golang.org/protobuf/proto"
)

// ManagedCAStatusResponse describes a Flaron-managed CA without exposing its private key.
type ManagedCAStatusResponse struct {
	Initialized     bool   `json:"initialized"`
	ID              string `json:"id,omitempty"`
	Kind            string `json:"kind,omitempty"`
	OriginName      string `json:"origin_name,omitempty"`
	CertPEM         string `json:"cert_pem,omitempty"`
	RetiringCertPEM string `json:"retiring_cert_pem,omitempty"`
	CreatedAt       string `json:"created_at,omitempty"`
	RotatedAt       string `json:"rotated_at,omitempty"`
	NotAfter        string `json:"not_after,omitempty"`
}

func managedCAStatus(ca *pb.ManagedCA) ManagedCAStatusResponse {
	if ca == nil {
		return ManagedCAStatusResponse{Initialized: false}
	}
	resp := ManagedCAStatusResponse{
		Initialized:     true,
		ID:              ca.Id,
		Kind:            ca.Kind,
		OriginName:      ca.OriginName,
		CertPEM:         ca.CertPem,
		RetiringCertPEM: ca.RetiringCertPem,
	}
	if ca.CreatedAt > 0 {
		resp.CreatedAt = time.Unix(ca.CreatedAt, 0).UTC().Format(time.RFC3339)
	}
	if ca.RotatedAt > 0 {
		resp.RotatedAt = time.Unix(ca.RotatedAt, 0).UTC().Format(time.RFC3339)
	}
	if ca.NotAfter > 0 {
		resp.NotAfter = time.Unix(ca.NotAfter, 0).UTC().Format(time.RFC3339)
	}
	return resp
}

func (h *Handler) pkiSecret() string {
	return h.originPKISecret
}

// --- Cluster Flaron Origin CA ---

func (h *Handler) handleGetOriginCAStatus(w http.ResponseWriter, _ *http.Request) {
	ca, _ := h.store.GetManagedCA(originpki.OriginCAID)
	writeJSON(w, http.StatusOK, managedCAStatus(ca))
}

func (h *Handler) handleGetOriginCARootPEM(w http.ResponseWriter, _ *http.Request) {
	ca, ok := h.store.GetManagedCA(originpki.OriginCAID)
	if !ok || ca == nil {
		writeError(w, http.StatusNotFound, "flaron origin ca is not initialized")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(ca.CertPem + ca.RetiringCertPem))
}

func (h *Handler) handleInitOriginCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	if existing, ok := h.store.GetManagedCA(originpki.OriginCAID); ok && existing != nil {
		writeJSON(w, http.StatusOK, managedCAStatus(existing))
		return
	}
	ca, err := h.ensureOriginCA()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, managedCAStatus(ca))
}

func (h *Handler) handleRotateOriginCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	existing, ok := h.store.GetManagedCA(originpki.OriginCAID)
	if !ok || existing == nil {
		ca, err := h.ensureOriginCA()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, managedCAStatus(ca))
		return
	}
	next, err := originpki.RotateCA(existing, h.pkiSecret())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_ORIGIN_PKI_UPSERT, next); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, managedCAStatus(next))
}

func (h *Handler) ensureOriginCA() (*pb.ManagedCA, error) {
	if existing, ok := h.store.GetManagedCA(originpki.OriginCAID); ok && existing != nil {
		return existing, nil
	}
	if h.pkiSecret() == "" {
		return nil, fmt.Errorf("cluster secret not configured")
	}
	ca, err := originpki.GenerateCA(originpki.KindOriginCA, "", "", h.pkiSecret())
	if err != nil {
		return nil, err
	}
	if err := h.propose(pb.EntryType_ORIGIN_PKI_UPSERT, ca); err != nil {
		return nil, err
	}
	return ca, nil
}

// MintOriginCertRequest configures POST /api/v1/origins/{name}/origin-cert.
type MintOriginCertRequest struct {
	SANs    []string `json:"sans,omitempty"`
	TTLDays int      `json:"ttl_days,omitempty"`
}

func (h *Handler) handleMintOriginCert(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	originName := strings.TrimSpace(r.PathValue("name"))
	origin, ok := h.store.GetOrigin(originName)
	if !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	var req MintOriginCertRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}
	sans := req.SANs
	if len(sans) == 0 {
		sans = h.defaultSANsForOrigin(origin)
	}
	if len(sans) == 0 {
		writeError(w, http.StatusBadRequest, "no sans provided and no domains reference this origin")
		return
	}
	ca, err := h.ensureOriginCA()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	issued, err := originpki.MintOriginServerCert(ca, h.pkiSecret(), sans, req.TTLDays)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, issued)
}

func (h *Handler) defaultSANsForOrigin(origin *pb.OriginServer) []string {
	seen := make(map[string]struct{})
	var sans []string
	add := func(s string) {
		s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		sans = append(sans, s)
	}
	for _, d := range h.store.ListDomains() {
		if d.Origin == origin.Name {
			add(d.Domain)
		}
	}
	if len(sans) == 0 && origin.SniHostname != "" {
		add(origin.SniHostname)
	}
	sort.Strings(sans)
	return sans
}

// --- Edge -> Origin mTLS CAs ---

func (h *Handler) handleGetOriginMTLSStatus(w http.ResponseWriter, _ *http.Request) {
	ca, _ := h.store.GetManagedCA(originpki.MTLSClusterID)
	writeJSON(w, http.StatusOK, managedCAStatus(ca))
}

func (h *Handler) handleGetOriginMTLSClusterCAPEM(w http.ResponseWriter, _ *http.Request) {
	ca, ok := h.store.GetManagedCA(originpki.MTLSClusterID)
	if !ok || ca == nil {
		writeError(w, http.StatusNotFound, "cluster mtls ca is not initialized")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(ca.CertPem + ca.RetiringCertPem))
}

func (h *Handler) handleInitOriginMTLSCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	if existing, ok := h.store.GetManagedCA(originpki.MTLSClusterID); ok && existing != nil {
		writeJSON(w, http.StatusOK, managedCAStatus(existing))
		return
	}
	if h.pkiSecret() == "" {
		writeError(w, http.StatusInternalServerError, "cluster secret not configured")
		return
	}
	ca, err := originpki.GenerateCA(originpki.KindMTLSCluster, "", "", h.pkiSecret())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_ORIGIN_PKI_UPSERT, ca); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, managedCAStatus(ca))
}

func (h *Handler) handleRotateOriginMTLSCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	existing, ok := h.store.GetManagedCA(originpki.MTLSClusterID)
	if !ok || existing == nil {
		h.handleInitOriginMTLSCA(w, r)
		return
	}
	next, err := originpki.RotateCA(existing, h.pkiSecret())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_ORIGIN_PKI_UPSERT, next); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, managedCAStatus(next))
}

func (h *Handler) handleGetPerOriginMTLSCAPEM(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if _, ok := h.store.GetOrigin(name); !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	ca, ok := h.store.GetManagedCA(originpki.MTLSOriginCAID(name))
	if !ok || ca == nil {
		writeError(w, http.StatusNotFound, "per-origin mtls ca is not initialized")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(ca.CertPem + ca.RetiringCertPem))
}

func (h *Handler) handleRotatePerOriginMTLSCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if _, ok := h.store.GetOrigin(name); !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	if h.pkiSecret() == "" {
		writeError(w, http.StatusInternalServerError, "cluster secret not configured")
		return
	}
	id := originpki.MTLSOriginCAID(name)
	existing, ok := h.store.GetManagedCA(id)
	var (
		next *pb.ManagedCA
		err  error
	)
	if ok && existing != nil {
		next, err = originpki.RotateCA(existing, h.pkiSecret())
	} else {
		next, err = originpki.GenerateCA(originpki.KindMTLSOrigin, name, "", h.pkiSecret())
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.propose(pb.EntryType_ORIGIN_PKI_UPSERT, next); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, managedCAStatus(next))
}

// --- manage-scoped Per-Origin CA Pinning ---

type PinOriginCARequest struct {
	Name              string `json:"name,omitempty"`
	PEM               string `json:"pem"`
	EnforcePinnedOnly bool   `json:"enforce_pinned_only,omitempty"`
}

func (h *Handler) handleListOriginPinnedCAs(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	origin, ok := h.store.GetOrigin(name)
	if !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	pinnedSet := make(map[string]struct{}, len(origin.TrustedCaIds))
	for _, id := range origin.TrustedCaIds {
		pinnedSet[id] = struct{}{}
	}
	items := make([]TrustedOriginCAResponse, 0, len(origin.TrustedCaIds))
	for _, ca := range h.store.ListTrustedOriginCAs() {
		if _, ok := pinnedSet[ca.Id]; ok {
			items = append(items, trustedOriginCAToResponse(ca))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"origin":          name,
		"ca_trust_policy": formatOriginCATrustPolicy(origin.CaTrustPolicy),
		"pinned_cas":      items,
	})
}

func (h *Handler) handlePinOriginCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	originName := strings.TrimSpace(r.PathValue("name"))
	origin, ok := h.store.GetOrigin(originName)
	if !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	var req PinOriginCARequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	cert, fp, normalizedPEM, err := parseAndValidateOriginCAPEM(req.PEM)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	caName := strings.TrimSpace(req.Name)
	if caName == "" {
		caName = defaultOriginCAName(cert)
	}
	if len(caName) > 128 {
		writeError(w, http.StatusBadRequest, "name exceeds 128 characters")
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	ca := &pb.TrustedOriginCA{
		Id:                generateOriginCAID(),
		Name:              caName,
		Pem:               normalizedPEM,
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		Sha256Fingerprint: fp,
		NotBefore:         cert.NotBefore.UTC().Unix(),
		NotAfter:          cert.NotAfter.UTC().Unix(),
		AddedAt:           time.Now().UTC().Unix(),
		AddedBy:           info.Username,
		ScopedOrigin:      originName,
	}
	if err := h.propose(pb.EntryType_TRUSTED_CA_ADD, ca); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updatedOrigin := proto.Clone(origin).(*pb.OriginServer)
	if !slices.Contains(updatedOrigin.TrustedCaIds, ca.Id) {
		updatedOrigin.TrustedCaIds = append(updatedOrigin.TrustedCaIds, ca.Id)
	}
	if req.EnforcePinnedOnly || updatedOrigin.CaTrustPolicy == pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_UNSPECIFIED {
		updatedOrigin.CaTrustPolicy = pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY
	}
	if err := h.propose(pb.EntryType_ORIGIN_UPDATE, updatedOrigin); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, trustedOriginCAToResponse(ca))
}

func (h *Handler) handleUnpinOriginCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	originName := strings.TrimSpace(r.PathValue("name"))
	caID := strings.TrimSpace(r.PathValue("id"))
	origin, ok := h.store.GetOrigin(originName)
	if !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	updatedOrigin := proto.Clone(origin).(*pb.OriginServer)
	filtered := make([]string, 0, len(updatedOrigin.TrustedCaIds))
	found := false
	for _, id := range updatedOrigin.TrustedCaIds {
		if id == caID {
			found = true
			continue
		}
		filtered = append(filtered, id)
	}
	if !found {
		writeError(w, http.StatusNotFound, "ca is not pinned to this origin")
		return
	}
	updatedOrigin.TrustedCaIds = filtered
	if updatedOrigin.CaTrustPolicy == pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY && len(filtered) == 0 {
		updatedOrigin.CaTrustPolicy = pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_AND_CLUSTER
	}
	if err := h.propose(pb.EntryType_ORIGIN_UPDATE, updatedOrigin); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ca, exists := h.store.GetTrustedOriginCA(caID); exists && ca.GetScopedOrigin() == originName {
		if err := h.propose(pb.EntryType_TRUSTED_CA_DELETE, &pb.TrustedOriginCA{Id: caID}); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "unpinned", "id": caID})
}

func (h *Handler) handlePinRejectedCAForOrigin(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	originName := strings.TrimSpace(r.PathValue("name"))
	fp := strings.ToLower(strings.TrimSpace(r.PathValue("fingerprint")))
	origin, ok := h.store.GetOrigin(originName)
	if !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	if len(fp) != 64 {
		writeError(w, http.StatusBadRequest, "invalid sha256 fingerprint")
		return
	}
	if h.originCAFanout == nil {
		writeError(w, http.StatusNotFound, "rejected origin ca discovery unavailable")
		return
	}
	rejected, _ := h.originCAFanout.QueryRejectedOriginCAs(r.Context())
	var match *RejectedOriginCAEntry
	for i := range rejected {
		if strings.ToLower(rejected[i].SHA256Fingerprint) == fp {
			match = &rejected[i]
			break
		}
	}
	if match == nil {
		writeError(w, http.StatusNotFound, "rejected origin certificate not found")
		return
	}
	cert, actualFP, normalizedPEM, err := parseAndValidateOriginCAPEM(match.PEM)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	ca := &pb.TrustedOriginCA{
		Id:                generateOriginCAID(),
		Name:              defaultOriginCAName(cert) + " (" + originName + ")",
		Pem:               normalizedPEM,
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		Sha256Fingerprint: actualFP,
		NotBefore:         cert.NotBefore.UTC().Unix(),
		NotAfter:          cert.NotAfter.UTC().Unix(),
		AddedAt:           time.Now().UTC().Unix(),
		AddedBy:           info.Username,
		ScopedOrigin:      originName,
	}
	if err := h.propose(pb.EntryType_TRUSTED_CA_ADD, ca); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updatedOrigin := proto.Clone(origin).(*pb.OriginServer)
	if !slices.Contains(updatedOrigin.TrustedCaIds, ca.Id) {
		updatedOrigin.TrustedCaIds = append(updatedOrigin.TrustedCaIds, ca.Id)
	}
	updatedOrigin.CaTrustPolicy = pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY
	if err := h.propose(pb.EntryType_ORIGIN_UPDATE, updatedOrigin); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, trustedOriginCAToResponse(ca))
}

// --- Internal ACME EAB Credentials ---

type OriginACMEEABResponse struct {
	KID            string   `json:"kid"`
	OriginName     string   `json:"origin_name"`
	Label          string   `json:"label,omitempty"`
	AllowedDomains []string `json:"allowed_domains"`
	CreatedAt      string   `json:"created_at,omitempty"`
	CreatedBy      string   `json:"created_by,omitempty"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	DirectoryURL   string   `json:"directory_url,omitempty"`
	HMACKey        string   `json:"hmac_key,omitempty"` // Only populated on creation
}

type CreateOriginACMEEABRequest struct {
	Label          string   `json:"label,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	TTLDays        int      `json:"ttl_days,omitempty"`
}

func (h *Handler) handleListOriginACMEEABs(w http.ResponseWriter, r *http.Request) {
	originName := strings.TrimSpace(r.PathValue("name"))
	if _, ok := h.store.GetOrigin(originName); !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	dirURL := h.acmeDirectoryURL()
	records := h.store.ListOriginACMEEABs(originName)
	out := make([]OriginACMEEABResponse, 0, len(records))
	for _, rec := range records {
		item := OriginACMEEABResponse{
			KID:            rec.Kid,
			OriginName:     rec.OriginName,
			Label:          rec.Label,
			AllowedDomains: rec.AllowedDomains,
			CreatedBy:      rec.CreatedBy,
			DirectoryURL:   dirURL,
		}
		if rec.CreatedAt > 0 {
			item.CreatedAt = time.Unix(rec.CreatedAt, 0).UTC().Format(time.RFC3339)
		}
		if rec.ExpiresAt > 0 {
			item.ExpiresAt = time.Unix(rec.ExpiresAt, 0).UTC().Format(time.RFC3339)
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleCreateOriginACMEEAB(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	originName := strings.TrimSpace(r.PathValue("name"))
	origin, ok := h.store.GetOrigin(originName)
	if !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}
	if h.pkiSecret() == "" {
		writeError(w, http.StatusInternalServerError, "cluster secret not configured")
		return
	}
	var req CreateOriginACMEEABRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}
	allowed := req.AllowedDomains
	if len(allowed) == 0 {
		allowed = h.defaultSANsForOrigin(origin)
	}
	if len(allowed) == 0 {
		writeError(w, http.StatusBadRequest, "allowed_domains required when no domains reference this origin")
		return
	}
	if _, err := h.ensureOriginCA(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var kidBytes [8]byte
	_, _ = rand.Read(kidBytes[:])
	kid := "feab_" + hex.EncodeToString(kidBytes[:])

	var hmacRaw [32]byte
	if _, err := rand.Read(hmacRaw[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate hmac key")
		return
	}
	hmacB64 := base64.RawURLEncoding.EncodeToString(hmacRaw[:])
	encHMAC, err := originpki.EncryptSecret(h.pkiSecret(), []byte(hmacB64))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	now := time.Now().UTC()
	var expiresAt int64
	if req.TTLDays > 0 {
		expiresAt = now.AddDate(0, 0, req.TTLDays).Unix()
	}
	info, _ := GetAuthInfoFromRequest(r)
	rec := &pb.OriginACMEEAB{
		Kid:              kid,
		OriginName:       originName,
		Label:            strings.TrimSpace(req.Label),
		EncryptedHmacKey: encHMAC,
		AllowedDomains:   allowed,
		CreatedAt:        now.Unix(),
		CreatedBy:        info.Username,
		ExpiresAt:        expiresAt,
	}
	if err := h.propose(pb.EntryType_ORIGIN_ACME_EAB_UPSERT, rec); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := OriginACMEEABResponse{
		KID:            rec.Kid,
		OriginName:     rec.OriginName,
		Label:          rec.Label,
		AllowedDomains: rec.AllowedDomains,
		CreatedAt:      now.Format(time.RFC3339),
		CreatedBy:      rec.CreatedBy,
		DirectoryURL:   h.acmeDirectoryURL(),
		HMACKey:        hmacB64,
	}
	if expiresAt > 0 {
		resp.ExpiresAt = time.Unix(expiresAt, 0).UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handler) handleDeleteOriginACMEEAB(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	originName := strings.TrimSpace(r.PathValue("name"))
	kid := strings.TrimSpace(r.PathValue("kid"))
	rec, ok := h.store.GetOriginACMEEAB(kid)
	if !ok || rec.OriginName != originName {
		writeError(w, http.StatusNotFound, "acme eab credential not found")
		return
	}
	if err := h.propose(pb.EntryType_ORIGIN_ACME_EAB_DELETE, &pb.OriginACMEEAB{Kid: kid}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "kid": kid})
}

func (h *Handler) acmeDirectoryURL() string {
	host := ""
	if h.store != nil {
		if g := h.store.GetGlobalSettings(); g != nil && strings.TrimSpace(g.AdminHost) != "" {
			host = strings.TrimSpace(g.AdminHost)
		}
	}
	if host == "" {
		return "/acme/origin/directory"
	}
	return "https://" + host + "/acme/origin/directory"
}
