package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// RejectedOriginCAEntry represents an observed untrusted or rejected origin
// certificate/issuer captured passively or actively during origin TLS handshakes.
type RejectedOriginCAEntry struct {
	SHA256Fingerprint string   `json:"sha256_fingerprint"`
	Subject           string   `json:"subject"`
	Issuer            string   `json:"issuer"`
	IsCA              bool     `json:"is_ca"`
	NotBefore         string   `json:"not_before,omitempty"`
	NotAfter          string   `json:"not_after,omitempty"`
	PEM               string   `json:"pem"`
	OriginHost        string   `json:"origin_host"`
	SNI               string   `json:"sni,omitempty"`
	ErrorReason       string   `json:"error_reason,omitempty"`
	Mode              string   `json:"mode"` // "rejected" | "permissive_warning"
	FirstSeen         string   `json:"first_seen,omitempty"`
	LastSeen          string   `json:"last_seen,omitempty"`
	HitCount          int64    `json:"hit_count"`
	NodeIDs           []string `json:"node_ids,omitempty"`
}

// OriginCAPeerError reports a non-fatal per-node failure during rejected-CA fan-out.
type OriginCAPeerError struct {
	NodeID string `json:"node_id"`
	Error  string `json:"error"`
}

// OriginCAFanout queries and clears observed rejected/untrusted origin issuers
// across the edge fleet.
type OriginCAFanout interface {
	QueryRejectedOriginCAs(ctx context.Context) ([]RejectedOriginCAEntry, []OriginCAPeerError)
	ClearRejectedOriginCA(ctx context.Context, fingerprint string)
}

// OriginTLSSummary summarizes cluster-wide and per-origin TLS verification posture.
type OriginTLSSummary struct {
	DefaultMode         string   `json:"default_mode"`
	PermissiveOrigins   []string `json:"permissive_origins"`
	InsecureOrigins     []string `json:"insecure_origins"`
	EnvInsecureFallback bool     `json:"env_insecure_fallback"`
}

type TrustedOriginCAResponse struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	PEM               string   `json:"pem"`
	Subject           string   `json:"subject"`
	Issuer            string   `json:"issuer"`
	SHA256Fingerprint string   `json:"sha256_fingerprint"`
	NotBefore         string   `json:"not_before,omitempty"`
	NotAfter          string   `json:"not_after,omitempty"`
	AddedAt           string   `json:"added_at,omitempty"`
	AddedBy           string   `json:"added_by,omitempty"`
	ScopedOrigin      string   `json:"scoped_origin,omitempty"`
	PinnedOrigins     []string `json:"pinned_origins,omitempty"`
}

type ListTrustedOriginCAsResponse struct {
	TrustedCAs         []TrustedOriginCAResponse `json:"trusted_cas"`
	InsecureSkipVerify bool                      `json:"insecure_skip_verify"`
	OriginTLSSummary   *OriginTLSSummary         `json:"origin_tls_summary,omitempty"`
}

type CreateTrustedOriginCARequest struct {
	Name string `json:"name,omitempty"`
	PEM  string `json:"pem"`
}

type ListRejectedOriginCAsResponse struct {
	Rejected           []RejectedOriginCAEntry `json:"rejected"`
	InsecureSkipVerify bool                    `json:"insecure_skip_verify"`
	PeerErrors         []OriginCAPeerError     `json:"peer_errors,omitempty"`
	OriginTLSSummary   *OriginTLSSummary       `json:"origin_tls_summary,omitempty"`
}

type TrustRejectedOriginCARequest struct {
	Name           string   `json:"name,omitempty"`
	PinOriginNames []string `json:"pin_origin_names,omitempty"`
}

func trustedOriginCAToResponse(ca *pb.TrustedOriginCA) TrustedOriginCAResponse {
	resp := TrustedOriginCAResponse{
		ID:                ca.GetId(),
		Name:              ca.GetName(),
		PEM:               ca.GetPem(),
		Subject:           ca.GetSubject(),
		Issuer:            ca.GetIssuer(),
		SHA256Fingerprint: ca.GetSha256Fingerprint(),
		AddedBy:           ca.GetAddedBy(),
		ScopedOrigin:      ca.GetScopedOrigin(),
	}
	if ca.GetNotBefore() > 0 {
		resp.NotBefore = time.Unix(ca.GetNotBefore(), 0).UTC().Format(time.RFC3339)
	}
	if ca.GetNotAfter() > 0 {
		resp.NotAfter = time.Unix(ca.GetNotAfter(), 0).UTC().Format(time.RFC3339)
	}
	if ca.GetAddedAt() > 0 {
		resp.AddedAt = time.Unix(ca.GetAddedAt(), 0).UTC().Format(time.RFC3339)
	}
	return resp
}

func parseAndValidateOriginCAPEM(rawPEM string) (*x509.Certificate, string, string, error) {
	trimmed := strings.TrimSpace(rawPEM)
	if trimmed == "" {
		return nil, "", "", errors.New("pem certificate is required")
	}
	block, _ := pem.Decode([]byte(trimmed))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, "", "", errors.New("pem must contain a valid CERTIFICATE block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, "", "", errors.New("invalid x509 certificate: " + err.Error())
	}
	if time.Now().After(cert.NotAfter) {
		return nil, "", "", errors.New("certificate has expired")
	}
	sum := sha256.Sum256(cert.Raw)
	fp := hex.EncodeToString(sum[:])
	normalizedPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	return cert, fp, normalizedPEM, nil
}

func generateOriginCAID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "ca_" + hex.EncodeToString(b[:])
}

func defaultOriginCAName(cert *x509.Certificate) string {
	if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
		return cn
	}
	if s := strings.TrimSpace(cert.Subject.String()); s != "" {
		return s
	}
	return "Private Origin CA"
}

func (h *Handler) findTrustedCAByFingerprint(fp string) (*pb.TrustedOriginCA, bool) {
	norm := strings.ToLower(strings.TrimSpace(fp))
	for _, ca := range h.store.ListTrustedOriginCAs() {
		if strings.ToLower(ca.GetSha256Fingerprint()) == norm {
			return ca, true
		}
	}
	return nil, false
}

func (h *Handler) buildOriginTLSSummary() *OriginTLSSummary {
	defaultMode := "strict"
	if g := h.store.GetGlobalSettings(); g != nil && g.DefaultOriginTlsVerifyMode != pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED {
		defaultMode = formatOriginTLSVerifyMode(g.DefaultOriginTlsVerifyMode)
	} else if h.originTLSInsecure {
		defaultMode = "insecure"
	}

	permissive := make([]string, 0)
	insecure := make([]string, 0)
	for _, o := range h.store.ListOrigins() {
		switch o.TlsVerifyMode {
		case pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN:
			permissive = append(permissive, o.Name)
		case pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_INSECURE:
			insecure = append(insecure, o.Name)
		}
	}
	sort.Strings(permissive)
	sort.Strings(insecure)

	return &OriginTLSSummary{
		DefaultMode:         defaultMode,
		PermissiveOrigins:   permissive,
		InsecureOrigins:     insecure,
		EnvInsecureFallback: h.originTLSInsecure,
	}
}

func (h *Handler) handleListOriginCAs(w http.ResponseWriter, r *http.Request) {
	cas := h.store.ListTrustedOriginCAs()
	pinnedByCA := make(map[string][]string)
	for _, o := range h.store.ListOrigins() {
		for _, caID := range o.TrustedCaIds {
			pinnedByCA[caID] = append(pinnedByCA[caID], o.Name)
		}
	}
	result := make([]TrustedOriginCAResponse, 0, len(cas))
	for _, ca := range cas {
		item := trustedOriginCAToResponse(ca)
		if origins := pinnedByCA[ca.GetId()]; len(origins) > 0 {
			sort.Strings(origins)
			item.PinnedOrigins = origins
		}
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name != result[j].Name {
			return result[i].Name < result[j].Name
		}
		return result[i].ID < result[j].ID
	})
	writeJSON(w, http.StatusOK, ListTrustedOriginCAsResponse{
		TrustedCAs:         result,
		InsecureSkipVerify: h.originTLSInsecure,
		OriginTLSSummary:   h.buildOriginTLSSummary(),
	})
}

func (h *Handler) handleCreateOriginCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req CreateTrustedOriginCARequest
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
	if _, exists := h.findTrustedCAByFingerprint(fp); exists {
		writeError(w, http.StatusConflict, "certificate with this fingerprint is already trusted")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = defaultOriginCAName(cert)
	}
	if len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name exceeds 128 characters")
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	ca := &pb.TrustedOriginCA{
		Id:                generateOriginCAID(),
		Name:              name,
		Pem:               normalizedPEM,
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		Sha256Fingerprint: fp,
		NotBefore:         cert.NotBefore.UTC().Unix(),
		NotAfter:          cert.NotAfter.UTC().Unix(),
		AddedAt:           time.Now().UTC().Unix(),
		AddedBy:           info.Username,
	}

	if err := h.propose(pb.EntryType_TRUSTED_CA_ADD, ca); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if h.originCAFanout != nil {
		h.originCAFanout.ClearRejectedOriginCA(r.Context(), fp)
	}

	writeJSON(w, http.StatusCreated, trustedOriginCAToResponse(ca))
}

func (h *Handler) handleDeleteOriginCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "origin ca id required")
		return
	}
	if _, ok := h.store.GetTrustedOriginCA(id); !ok {
		writeError(w, http.StatusNotFound, "trusted origin ca not found")
		return
	}

	if err := h.propose(pb.EntryType_TRUSTED_CA_DELETE, &pb.TrustedOriginCA{Id: id}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
}

func (h *Handler) handleListRejectedOriginCAs(w http.ResponseWriter, r *http.Request) {
	var (
		rejected []RejectedOriginCAEntry
		peerErrs []OriginCAPeerError
	)
	if h.originCAFanout != nil {
		rejected, peerErrs = h.originCAFanout.QueryRejectedOriginCAs(r.Context())
	}

	// Exclude any issuer whose fingerprint is globally trusted in Raft.
	// Origin-scoped CAs are excluded from this filter so other origins still
	// see the rejected cert until explicitly pinned or globally trusted.
	trustedFPs := make(map[string]struct{})
	for _, ca := range h.store.ListTrustedOriginCAs() {
		if strings.TrimSpace(ca.GetScopedOrigin()) != "" {
			continue
		}
		trustedFPs[strings.ToLower(ca.GetSha256Fingerprint())] = struct{}{}
	}
	filtered := make([]RejectedOriginCAEntry, 0, len(rejected))
	for _, item := range rejected {
		if _, alreadyTrusted := trustedFPs[strings.ToLower(item.SHA256Fingerprint)]; alreadyTrusted {
			continue
		}
		if item.NodeIDs == nil {
			item.NodeIDs = []string{}
		}
		filtered = append(filtered, item)
	}

	writeJSON(w, http.StatusOK, ListRejectedOriginCAsResponse{
		Rejected:           filtered,
		InsecureSkipVerify: h.originTLSInsecure,
		PeerErrors:         peerErrs,
		OriginTLSSummary:   h.buildOriginTLSSummary(),
	})
}

func (h *Handler) handleTrustRejectedOriginCA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	fp := strings.ToLower(strings.TrimSpace(r.PathValue("fingerprint")))
	if fp == "" {
		writeError(w, http.StatusBadRequest, "fingerprint is required")
		return
	}
	if _, exists := h.findTrustedCAByFingerprint(fp); exists {
		writeError(w, http.StatusConflict, "certificate with this fingerprint is already trusted")
		return
	}
	if h.originCAFanout == nil {
		writeError(w, http.StatusNotFound, "observed issuer not found")
		return
	}

	var req TrustRejectedOriginCARequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}

	rejected, _ := h.originCAFanout.QueryRejectedOriginCAs(r.Context())
	var found *RejectedOriginCAEntry
	for i := range rejected {
		if strings.ToLower(strings.TrimSpace(rejected[i].SHA256Fingerprint)) == fp {
			found = &rejected[i]
			break
		}
	}
	if found == nil {
		writeError(w, http.StatusNotFound, "observed issuer not found")
		return
	}

	cert, parsedFP, normalizedPEM, err := parseAndValidateOriginCAPEM(found.PEM)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, exists := h.findTrustedCAByFingerprint(parsedFP); exists {
		writeError(w, http.StatusConflict, "certificate with this fingerprint is already trusted")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = defaultOriginCAName(cert)
	}
	if len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name exceeds 128 characters")
		return
	}

	// Validate optional pin_origin_names before mutating Raft state.
	var pinOrigins []*pb.OriginServer
	if len(req.PinOriginNames) > 0 {
		seen := make(map[string]struct{}, len(req.PinOriginNames))
		for _, rawOrigin := range req.PinOriginNames {
			originName := strings.TrimSpace(rawOrigin)
			if originName == "" {
				continue
			}
			if _, dup := seen[originName]; dup {
				continue
			}
			origin, ok := h.store.GetOrigin(originName)
			if !ok {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("pin_origin_names: origin %q not found", originName))
				return
			}
			seen[originName] = struct{}{}
			pinOrigins = append(pinOrigins, origin)
		}
	}

	info, _ := GetAuthInfoFromRequest(r)
	ca := &pb.TrustedOriginCA{
		Id:                generateOriginCAID(),
		Name:              name,
		Pem:               normalizedPEM,
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		Sha256Fingerprint: parsedFP,
		NotBefore:         cert.NotBefore.UTC().Unix(),
		NotAfter:          cert.NotAfter.UTC().Unix(),
		AddedAt:           time.Now().UTC().Unix(),
		AddedBy:           info.Username,
	}

	if err := h.propose(pb.EntryType_TRUSTED_CA_ADD, ca); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.originCAFanout.ClearRejectedOriginCA(r.Context(), parsedFP)

	var pinnedNames []string
	for _, existingOrigin := range pinOrigins {
		updated := proto.Clone(existingOrigin).(*pb.OriginServer)
		alreadyPinned := false
		for _, existingID := range updated.TrustedCaIds {
			if existingID == ca.Id {
				alreadyPinned = true
				break
			}
		}
		if !alreadyPinned {
			updated.TrustedCaIds = append(updated.TrustedCaIds, ca.Id)
		}
		if err := h.propose(pb.EntryType_ORIGIN_UPDATE, updated); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("pin CA to origin %q: %v", updated.Name, err))
			return
		}
		pinnedNames = append(pinnedNames, updated.Name)
	}

	resp := trustedOriginCAToResponse(ca)
	if len(pinnedNames) > 0 {
		resp.PinnedOrigins = pinnedNames
	}
	writeJSON(w, http.StatusCreated, resp)
}
