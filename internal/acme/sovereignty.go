package acme

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	// InternalDelegatedIssuePath is the mTLS :4648 endpoint used by an excluded
	// Raft leader to delegate certificate issuance to a compliant edge peer.
	InternalDelegatedIssuePath = "/internal/certs/{domain}/issue"

	// InternalDNSChallengePath is the mTLS :4648 endpoint on the Raft leader used
	// by a compliant follower to publish/clean up public _acme-challenge TXT records
	// during delegated DNS-01 ACME issuance.
	InternalDNSChallengePath = "/internal/certs/dns-challenge"

	// InternalHTTP01ChallengePath is the mTLS :4648 endpoint on the Raft leader used
	// by a compliant follower to publish/clean up public HTTP-01 challenge tokens
	// during delegated HTTP-01 ACME issuance.
	InternalHTTP01ChallengePath = "/internal/certs/http01-challenge"
)

// PeerEndpoint identifies a cluster peer by both its Raft NodeID and internal :4648 address.
type PeerEndpoint struct {
	NodeID  string
	Address string
}

// SovereigntyPolicyChecker evaluates strict TLS private key residency rules.
type SovereigntyPolicyChecker interface {
	// StrictCertResidency reports whether domain enforces strict TLS private key residency.
	StrictCertResidency(domain string) bool
	// AllowsCertNode reports whether nodeID is permitted to hold the TLS private key for domain.
	AllowsCertNode(domain, nodeID string) bool
}

// NamedPeerLister lists cluster peers with their NodeIDs and internal :4648 addresses
// so strict cert residency can filter pushes, pulls, and delegated issuance accurately.
type NamedPeerLister interface {
	PeerEndpoints() []PeerEndpoint
}

// DelegatedIssueRequest asks a compliant edge peer to issue and distribute a certificate
// for a domain whose strict residency policy excludes the Raft leader.
type DelegatedIssueRequest struct {
	Domain   string   `json:"domain"`
	SANs     []string `json:"sans,omitempty"`
	Fallback bool     `json:"fallback,omitempty"`
}

// DelegatedIssueResponse carries ONLY public certificate metadata back to the Raft leader.
// No private key bytes are ever returned.
type DelegatedIssueResponse struct {
	Domain            string   `json:"domain"`
	SANs              []string `json:"sans,omitempty"`
	NotBefore         int64    `json:"not_before"`
	NotAfter          int64    `json:"not_after"`
	Sha256Fingerprint string   `json:"sha256_fingerprint"`
	Issuer            string   `json:"issuer"`
}

// DelegatedIssuerClient invokes delegated issuance on a compliant peer over mTLS :4648.
type DelegatedIssuerClient interface {
	DelegateIssue(ctx context.Context, peerAddr string, req DelegatedIssueRequest) (*pb.CertMetadata, error)
}

// DNSChallengeRelayRequest relays public ACME DNS-01 challenge TXT mutations from a
// compliant follower to the Raft leader.
type DNSChallengeRelayRequest struct {
	Action  string `json:"action"` // "present" | "cleanup"
	Domain  string `json:"domain"`
	Token   string `json:"token,omitempty"`
	KeyAuth string `json:"key_auth,omitempty"`
}

// LeaderAddressFunc returns the current Raft leader's internal :4648 HTTP address.
type LeaderAddressFunc func() string

// StripFlaronPeerCN strips the standard ".flaron.internal" suffix from a peer cert CN.
func StripFlaronPeerCN(cn string) string {
	return strings.TrimSuffix(strings.TrimSpace(cn), ".flaron.internal")
}

// PeerIDFromRequest extracts the authenticated cluster peer NodeID from the mTLS
// client certificate's CommonName. Returns "" if no verified peer certificate is present.
func PeerIDFromRequest(r *http.Request) string {
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return StripFlaronPeerCN(r.TLS.PeerCertificates[0].Subject.CommonName)
}

// BuildCertMetadata constructs public CertMetadata from a certificate bundle.
func BuildCertMetadata(domain string, sans []string, bundle *certstore.CertBundle, fingerprint []byte) *pb.CertMetadata {
	notBefore := time.Now()
	notAfter := notBefore.Add(90 * 24 * time.Hour)
	issuer := "unknown"

	if bundle != nil {
		if block, _ := pem.Decode(bundle.CertPEM); block != nil {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				notBefore = cert.NotBefore
				notAfter = cert.NotAfter
				issuer = cert.Issuer.CommonName
				if issuer == "" && len(cert.Issuer.Organization) > 0 {
					issuer = cert.Issuer.Organization[0]
				}
			}
		}
	}

	return &pb.CertMetadata{
		Domain:            domain,
		Sans:              sans,
		NotBefore:         timestamppb.New(notBefore),
		NotAfter:          timestamppb.New(notAfter),
		Sha256Fingerprint: fingerprint,
		Issuer:            issuer,
	}
}

// DelegateIssue asks peerAddr to generate/issue the certificate locally, store it,
// distribute it only to compliant peers, and return public CertMetadata.
func (d *HTTPDistributor) DelegateIssue(ctx context.Context, peerAddr string, req DelegatedIssueRequest) (*pb.CertMetadata, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal delegated issue request: %w", err)
	}
	reqURL := peerURL(peerAddr) + "/internal/certs/" + url.PathEscape(req.Domain) + "/issue"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create delegated issue request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := d.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("delegate issue to %s: %w", peerAddr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("delegate issue to %s: status %d: %s", peerAddr, resp.StatusCode, strings.TrimSpace(string(msg)))
	}

	var out DelegatedIssueResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode delegated issue response: %w", err)
	}
	fp, err := hex.DecodeString(strings.TrimSpace(out.Sha256Fingerprint))
	if err != nil {
		return nil, fmt.Errorf("decode delegated cert fingerprint: %w", err)
	}
	return &pb.CertMetadata{
		Domain:            out.Domain,
		Sans:              out.SANs,
		NotBefore:         timestamppb.New(time.Unix(out.NotBefore, 0).UTC()),
		NotAfter:          timestamppb.New(time.Unix(out.NotAfter, 0).UTC()),
		Sha256Fingerprint: fp,
		Issuer:            out.Issuer,
	}, nil
}

// NewDelegatedIssueHandler returns an mTLS :4648 handler for POST /internal/certs/{domain}/issue.
// When an excluded Raft leader delegates issuance to this compliant peer, the peer generates
// the private key locally, runs issuance, stores it locally, pushes it ONLY to compliant peers,
// and returns ONLY public CertMetadata (never the private key).
func (m *Manager) NewDelegatedIssueHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req DelegatedIssueRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			http.Error(w, "invalid payload", http.StatusBadRequest)
			return
		}
		if req.Domain == "" {
			req.Domain = r.PathValue("domain")
		}
		normDomain, err := certstore.ValidateDomain(req.Domain)
		if err != nil {
			http.Error(w, "invalid domain", http.StatusBadRequest)
			return
		}

		// Defense-in-depth: refuse to issue if this node is excluded under strict cert residency.
		if m.sovereignty != nil && m.sovereignty.StrictCertResidency(normDomain) &&
			!m.sovereignty.AllowsCertNode(normDomain, m.nodeID) {
			http.Error(w, "sovereignty policy excludes this edge node from holding certificate private key", http.StatusForbidden)
			return
		}

		iss := m.currentIssuer()
		if req.Fallback {
			iss = m.fallback
		}
		if iss == nil {
			http.Error(w, "issuer not configured", http.StatusServiceUnavailable)
			return
		}

		bundle, err := iss.Issue(r.Context(), normDomain, req.SANs)
		if err != nil {
			m.logger.Error("delegated cert issuance failed", "domain", normDomain, "error", err)
			http.Error(w, fmt.Sprintf("issue cert: %v", err), http.StatusBadGateway)
			return
		}

		fingerprint, err := m.certStore.Put(normDomain, bundle)
		if err != nil {
			m.logger.Error("delegated cert store failed", "domain", normDomain, "error", err)
			http.Error(w, "store cert failed", http.StatusInternalServerError)
			return
		}

		// Push ONLY to compliant peers (never to excluded leader or excluded peers).
		m.distributeToPeers(r.Context(), normDomain, bundle)

		meta := BuildCertMetadata(normDomain, req.SANs, bundle, fingerprint)
		resp := DelegatedIssueResponse{
			Domain:            meta.Domain,
			SANs:              meta.Sans,
			NotBefore:         meta.NotBefore.AsTime().Unix(),
			NotAfter:          meta.NotAfter.AsTime().Unix(),
			Sha256Fingerprint: hex.EncodeToString(meta.Sha256Fingerprint),
			Issuer:            meta.Issuer,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
}

func (m *Manager) compliantPeerEndpoints(domain string) []PeerEndpoint {
	if m.namedPeers == nil {
		return nil
	}
	all := m.namedPeers.PeerEndpoints()
	strict := m.sovereignty != nil && m.sovereignty.StrictCertResidency(domain)
	out := make([]PeerEndpoint, 0, len(all))
	for _, p := range all {
		if p.Address == "" || p.NodeID == m.nodeID {
			continue
		}
		if strict && !m.sovereignty.AllowsCertNode(domain, p.NodeID) {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

func (m *Manager) peerAddressesForDomain(domain string) []string {
	strict := m.sovereignty != nil && m.sovereignty.StrictCertResidency(domain)
	if !strict {
		if m.peers != nil {
			return m.peers.PeerAddresses()
		}
		return nil
	}
	// Under strict cert residency, only compliant peers identified by NodeID may receive or serve keys.
	// Fail closed (empty slice) if NamedPeers is not configured rather than leaking to unknown peers.
	endpoints := m.compliantPeerEndpoints(domain)
	addrs := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		addrs = append(addrs, ep.Address)
	}
	return addrs
}

func (m *Manager) delegateIssueToCompliantPeer(ctx context.Context, domain string, sans []string, useFallback bool) error {
	if m.delegator == nil {
		return fmt.Errorf("strict cert residency excludes leader %q for %s and no delegated issuer client is configured", m.nodeID, domain)
	}
	compliant := m.compliantPeerEndpoints(domain)
	if len(compliant) == 0 {
		return fmt.Errorf("strict cert residency excludes leader %q for %s and no compliant edge peers are available", m.nodeID, domain)
	}

	var lastErr error
	for _, peer := range compliant {
		m.logger.Info("delegating certificate issuance to compliant peer",
			"domain", domain,
			"leader", m.nodeID,
			"peer", peer.NodeID,
			"fallback", useFallback,
		)
		meta, err := m.delegator.DelegateIssue(ctx, peer.Address, DelegatedIssueRequest{
			Domain:   domain,
			SANs:     sans,
			Fallback: useFallback,
		})
		if err != nil {
			m.logger.Warn("delegated certificate issuance failed on peer, trying next",
				"domain", domain,
				"peer", peer.NodeID,
				"error", err,
			)
			lastErr = err
			continue
		}
		if err := m.publishCertMetadataProto(meta); err != nil {
			return fmt.Errorf("publish delegated cert metadata for %s: %w", domain, err)
		}
		return nil
	}
	return fmt.Errorf("delegated issuance for %s failed across %d compliant peer(s): %w", domain, len(compliant), lastErr)
}

func (m *Manager) publishCertMetadataProto(meta *pb.CertMetadata) error {
	payload, err := proto.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_CERT_METADATA,
		Payload: payload,
	}
	return m.raft.Apply(entry, raftTimeout)
}

// RelayingChallengeProvider wraps RaftChallengeProvider so that when a compliant follower
// runs delegated ACME DNS-01 issuance, public _acme-challenge TXT record updates are relayed
// over mTLS :4648 to the Raft leader (while private keys stay strictly on the compliant follower).
type RelayingChallengeProvider struct {
	local      *RaftChallengeProvider
	raft       RaftProposer
	leaderAddr LeaderAddressFunc
	client     *http.Client
}

// NewRelayingChallengeProvider creates a ChallengeProvider that applies DNS-01 TXT changes
// locally when leader, or relays them to the leader via POST /internal/certs/dns-challenge.
func NewRelayingChallengeProvider(local *RaftChallengeProvider, raft RaftProposer, leaderAddr LeaderAddressFunc, client *http.Client) *RelayingChallengeProvider {
	return &RelayingChallengeProvider{
		local:      local,
		raft:       raft,
		leaderAddr: leaderAddr,
		client:     client,
	}
}

func (p *RelayingChallengeProvider) SetChallenge(ctx context.Context, domain, token, keyAuth string) error {
	if p.raft != nil && p.raft.IsLeader() {
		return p.local.SetChallenge(ctx, domain, token, keyAuth)
	}
	return p.relay(ctx, DNSChallengeRelayRequest{
		Action:  "present",
		Domain:  domain,
		Token:   token,
		KeyAuth: keyAuth,
	})
}

func (p *RelayingChallengeProvider) CleanupChallenge(ctx context.Context, domain, token, value string) error {
	if p.raft != nil && p.raft.IsLeader() {
		return p.local.CleanupChallenge(ctx, domain, token, value)
	}
	return p.relay(ctx, DNSChallengeRelayRequest{
		Action:  "cleanup",
		Domain:  domain,
		Token:   token,
		KeyAuth: value,
	})
}

func (p *RelayingChallengeProvider) relay(ctx context.Context, req DNSChallengeRelayRequest) error {
	if p.leaderAddr == nil || p.client == nil {
		return fmt.Errorf("not raft leader and DNS-01 challenge relay is not configured")
	}
	addr := strings.TrimSpace(p.leaderAddr())
	if addr == "" {
		return fmt.Errorf("raft leader address unknown for DNS-01 challenge relay")
	}
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshal dns challenge relay: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, peerURL(addr)+InternalDNSChallengePath, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build dns challenge relay request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("relay dns challenge to leader %s: %w", addr, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("relay dns challenge to leader %s: status %d: %s", addr, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// NewDNSChallengeRelayHandler serves POST /internal/certs/dns-challenge on the Raft leader
// so compliant followers performing delegated ACME DNS-01 issuance can publish/clean up
// public _acme-challenge TXT records without private keys ever touching the leader.
func NewDNSChallengeRelayHandler(cp *RaftChallengeProvider, raft RaftProposer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if raft == nil || !raft.IsLeader() {
			http.Error(w, "not raft leader", http.StatusConflict)
			return
		}
		var req DNSChallengeRelayRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
			http.Error(w, "invalid payload", http.StatusBadRequest)
			return
		}
		if _, err := certstore.ValidateDomain(req.Domain); err != nil {
			http.Error(w, "invalid domain", http.StatusBadRequest)
			return
		}
		switch req.Action {
		case "present":
			if strings.TrimSpace(req.KeyAuth) == "" {
				http.Error(w, "key_auth required", http.StatusBadRequest)
				return
			}
			if err := cp.SetChallenge(r.Context(), req.Domain, req.Token, req.KeyAuth); err != nil {
				http.Error(w, fmt.Sprintf("set challenge: %v", err), http.StatusInternalServerError)
				return
			}
		case "cleanup":
			if err := cp.CleanupChallenge(r.Context(), req.Domain, req.Token, req.KeyAuth); err != nil {
				http.Error(w, fmt.Sprintf("cleanup challenge: %v", err), http.StatusInternalServerError)
				return
			}
		default:
			http.Error(w, "invalid action", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

// HTTP01ChallengeRelayRequest relays public ACME HTTP-01 challenge updates from a
// compliant follower to the Raft leader.
type HTTP01ChallengeRelayRequest struct {
	Action  string `json:"action"` // "present" | "cleanup"
	Domain  string `json:"domain"`
	Token   string `json:"token"`
	KeyAuth string `json:"key_auth,omitempty"`
}

// RelayingHTTP01ChallengeProvider wraps RaftHTTP01ChallengeProvider so that when
// a compliant follower runs delegated ACME HTTP-01 issuance, public challenge
// tokens are relayed over mTLS :4648 to the Raft leader (while private keys stay
// strictly on the compliant follower).
type RelayingHTTP01ChallengeProvider struct {
	local      *RaftHTTP01ChallengeProvider
	raft       RaftProposer
	leaderAddr LeaderAddressFunc
	client     *http.Client
}

// NewRelayingHTTP01ChallengeProvider creates an HTTP01ChallengeSetter that applies
// HTTP-01 challenge changes locally when leader, or relays them to the leader via
// POST /internal/certs/http01-challenge.
func NewRelayingHTTP01ChallengeProvider(local *RaftHTTP01ChallengeProvider, raft RaftProposer, leaderAddr LeaderAddressFunc, client *http.Client) *RelayingHTTP01ChallengeProvider {
	return &RelayingHTTP01ChallengeProvider{
		local:      local,
		raft:       raft,
		leaderAddr: leaderAddr,
		client:     client,
	}
}

func (p *RelayingHTTP01ChallengeProvider) SetHTTP01Challenge(ctx context.Context, domain, token, keyAuth string) error {
	if p.raft != nil && p.raft.IsLeader() {
		return p.local.SetHTTP01Challenge(ctx, domain, token, keyAuth)
	}
	return p.relay(ctx, HTTP01ChallengeRelayRequest{
		Action:  "present",
		Domain:  domain,
		Token:   token,
		KeyAuth: keyAuth,
	})
}

func (p *RelayingHTTP01ChallengeProvider) CleanupHTTP01Challenge(ctx context.Context, domain, token string) error {
	if p.raft != nil && p.raft.IsLeader() {
		return p.local.CleanupHTTP01Challenge(ctx, domain, token)
	}
	return p.relay(ctx, HTTP01ChallengeRelayRequest{
		Action: "cleanup",
		Domain: domain,
		Token:  token,
	})
}

func (p *RelayingHTTP01ChallengeProvider) relay(ctx context.Context, req HTTP01ChallengeRelayRequest) error {
	if p.leaderAddr == nil || p.client == nil {
		return fmt.Errorf("not raft leader and http01 challenge relay is not configured")
	}
	addr := strings.TrimSpace(p.leaderAddr())
	if addr == "" {
		return fmt.Errorf("raft leader address unknown for http01 challenge relay")
	}
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshal http01 challenge relay: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, peerURL(addr)+InternalHTTP01ChallengePath, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build http01 challenge relay request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("relay http01 challenge to leader %s: %w", addr, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("relay http01 challenge to leader %s: status %d: %s", addr, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// HTTP01RelayOption configures optional validation on NewHTTP01ChallengeRelayHandler.
type HTTP01RelayOption func(*http01RelayConfig)

type http01RelayConfig struct {
	domainAllowed func(domain string) bool
	sovereignty   SovereigntyPolicyChecker
}

// WithHTTP01RelayDomainCheck restricts relayed HTTP-01 challenges to domains
// configured in the cluster (or matched by a configured domain).
func WithHTTP01RelayDomainCheck(fn func(domain string) bool) HTTP01RelayOption {
	return func(c *http01RelayConfig) {
		c.domainAllowed = fn
	}
}

// WithHTTP01RelaySovereignty ensures only peers permitted to hold a domain's
// certificate private key may publish or clean up its HTTP-01 challenge tokens.
func WithHTTP01RelaySovereignty(s SovereigntyPolicyChecker) HTTP01RelayOption {
	return func(c *http01RelayConfig) {
		c.sovereignty = s
	}
}

// NewHTTP01ChallengeRelayHandler serves POST /internal/certs/http01-challenge on
// the Raft leader so compliant followers performing delegated ACME HTTP-01 issuance
// can publish/clean up public challenge tokens without private keys ever touching
// the leader.
func NewHTTP01ChallengeRelayHandler(cp *RaftHTTP01ChallengeProvider, raft RaftProposer, opts ...HTTP01RelayOption) http.Handler {
	var cfg http01RelayConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if raft == nil || !raft.IsLeader() {
			http.Error(w, "not raft leader", http.StatusConflict)
			return
		}
		var req HTTP01ChallengeRelayRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
			http.Error(w, "invalid payload", http.StatusBadRequest)
			return
		}
		normDomain, err := validateHTTP01Domain(req.Domain)
		if err != nil {
			http.Error(w, "invalid domain", http.StatusBadRequest)
			return
		}
		if cfg.domainAllowed != nil && !cfg.domainAllowed(normDomain) {
			http.Error(w, "domain not configured", http.StatusForbidden)
			return
		}
		if cfg.sovereignty != nil && cfg.sovereignty.StrictCertResidency(normDomain) {
			peerID := PeerIDFromRequest(r)
			if peerID == "" || !cfg.sovereignty.AllowsCertNode(normDomain, peerID) {
				http.Error(w, "sovereignty policy excludes requesting peer from certificate challenge", http.StatusForbidden)
				return
			}
		}
		if !ValidateHTTP01Token(req.Token) {
			http.Error(w, "invalid token", http.StatusBadRequest)
			return
		}
		switch req.Action {
		case "present":
			if !ValidateHTTP01KeyAuth(req.Token, req.KeyAuth) {
				http.Error(w, "invalid key_auth", http.StatusBadRequest)
				return
			}
			if err := cp.SetHTTP01Challenge(r.Context(), normDomain, req.Token, req.KeyAuth); err != nil {
				http.Error(w, fmt.Sprintf("set http01 challenge: %v", err), http.StatusInternalServerError)
				return
			}
		case "cleanup":
			if err := cp.CleanupHTTP01Challenge(r.Context(), normDomain, req.Token); err != nil {
				http.Error(w, fmt.Sprintf("cleanup http01 challenge: %v", err), http.StatusInternalServerError)
				return
			}
		default:
			http.Error(w, "invalid action", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}
