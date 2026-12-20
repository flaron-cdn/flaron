package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// FlaronCNSuffix is the DNS suffix used for mTLS peer certificates issued to
// flaron cluster nodes. When present on a peer certificate CN, it is stripped
// before comparing to the node_id in a registration request.
const FlaronCNSuffix = ".flaron.internal"

// maxRegisterBodyBytes caps the size of a register request body. A register
// payload is a handful of short strings — 4KiB is generous headroom while
// still bounding memory on a malformed or adversarial client.
const maxRegisterBodyBytes = 4096

// Per-field length caps. These keep individual fields from consuming the
// whole body budget and prevent log-injection / FSM bloat from misconfigured
// env vars (e.g. a multi-line FLARON_LOCATION).
const (
	maxNodeIDLen    = 64
	maxIPLen        = 45 // max length of an IPv4-mapped IPv6 textual form
	maxTextFieldLen = 128
)

// maxRegisterRespBytes caps the size of a response body SelfRegister will
// buffer. A well-behaved leader returns a ~30-byte JSON object; a broken or
// hostile peer returning megabytes would otherwise pin memory per attempt.
const maxRegisterRespBytes = 64 * 1024

// ErrNoLeader is returned when no leader is known and registration cannot
// proceed. Clients can use errors.Is to detect this specific condition.
var ErrNoLeader = errors.New("no leader")

// StripFlaronCN removes the .flaron.internal suffix from a TLS peer CN if
// present. If the CN does not end with the suffix, it is returned unchanged.
func StripFlaronCN(cn string) string {
	if strings.HasSuffix(cn, FlaronCNSuffix) {
		return strings.TrimSuffix(cn, FlaronCNSuffix)
	}
	return cn
}

// RegisterRequest is the JSON body sent by a follower to the leader's
// /internal/cluster/register endpoint to insert or refresh its EdgeNode entry.
// AutoLocation/AutoContinent/AutoCountry mark fields populated automatically
// via GeoIP (rather than explicit operator env vars) so an existing Raft/admin
// edit is preserved on restart while still filling blank fields.
type RegisterRequest struct {
	NodeID        string `json:"node_id"`
	Location      string `json:"location,omitempty"`
	PublicIP      string `json:"public_ip"`
	PublicIPv6    string `json:"public_ipv6,omitempty"`
	Continent     string `json:"continent,omitempty"`
	Country       string `json:"country,omitempty"`
	RaftAddress   string `json:"raft_address,omitempty"`
	AutoLocation  bool   `json:"auto_location,omitempty"`
	AutoContinent bool   `json:"auto_continent,omitempty"`
	AutoCountry   bool   `json:"auto_country,omitempty"`
}

// MergeExistingRegion reconciles req's Location/Continent/Country with an
// existing Raft EdgeNode record. Explicit operator-configured values always
// win; empty or GeoIP auto-filled values preserve existing non-empty admin
// edits while still populating previously blank fields.
func (r RegisterRequest) MergeExistingRegion(existing *pb.EdgeNode) RegisterRequest {
	if existing == nil {
		return r
	}
	if existing.Location != "" && (r.Location == "" || r.AutoLocation) {
		r.Location = existing.Location
	}
	if existing.Continent != "" && (r.Continent == "" || r.AutoContinent) {
		r.Continent = existing.Continent
	}
	if existing.Country != "" && (r.Country == "" || r.AutoCountry) {
		r.Country = existing.Country
	}
	return r
}

// MergeExistingNodeConfig constructs the final *pb.EdgeNode for Raft apply
// by preserving ALL admin-managed per-node Raft settings (draining, cache
// limits/toggle, log level, IPv6 egress, probe/RUM/fetch-proxy toggles,
// joined_at) and reconciling Location/Continent/Country via MergeExistingRegion.
func (r RegisterRequest) MergeExistingNodeConfig(existing *pb.EdgeNode, certCN string) *pb.EdgeNode {
	merged := r.MergeExistingRegion(existing)
	out := merged.ToEdgeNode(certCN)
	if existing != nil {
		out.JoinedAt = existing.JoinedAt
		out.Draining = existing.Draining
		out.CacheMaxBytes = existing.CacheMaxBytes
		out.CacheMaxEntryBytes = existing.CacheMaxEntryBytes
		out.CacheEnabled = existing.CacheEnabled
		out.LogLevel = existing.LogLevel
		out.Ipv6EgressCapable = existing.Ipv6EgressCapable
		out.SpeedProbesEnabled = existing.SpeedProbesEnabled
		out.WebrtcProbesEnabled = existing.WebrtcProbesEnabled
		out.RumCollectionEnabled = existing.RumCollectionEnabled
		out.FetchProxyEnabled = existing.FetchProxyEnabled
		out.CometCacheMaxBytes = existing.CometCacheMaxBytes
		out.CometCacheMaxFiles = existing.CometCacheMaxFiles
		out.CometEnabled = existing.CometEnabled
		out.CometShieldEligible = existing.CometShieldEligible
		out.TorOnionEligible = existing.TorOnionEligible
	}
	return out
}

// ToEdgeNode builds a *pb.EdgeNode from a RegisterRequest, stamping the given
// cert CN into the CertCn field. Used by both the HTTP leader path and the
// in-process fast-path so the EdgeNode shape stays consistent.
func (r RegisterRequest) ToEdgeNode(certCN string) *pb.EdgeNode {
	return &pb.EdgeNode{
		Id:          r.NodeID,
		Location:    r.Location,
		PublicIp:    r.PublicIP,
		PublicIpv6:  r.PublicIPv6,
		Continent:   r.Continent,
		Country:     r.Country,
		RaftAddress: r.RaftAddress,
		CertCn:      certCN,
	}
}

// RegisterResponse is the JSON response returned on a successful registration.
type RegisterResponse struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// RegisterNode is the subset of *Node behaviour needed by RegisterHandler.
// Defined as an interface to keep the handler unit-testable without a live
// Raft instance.
type RegisterNode interface {
	IsLeader() bool
	LeaderAddress() string
	GetEdgeNode(id string) (*pb.EdgeNode, bool)
	RegisterEdgeNode(e *pb.EdgeNode) error
}

// RegisterHandler serves POST /internal/cluster/register on each node. On the
// leader it validates the peer certificate, checks for node_id/CN conflicts
// against the existing edge-node registry, and applies a NODE_JOIN entry via
// Raft. On a follower it 307-redirects the caller to the current leader's
// internal HTTP address (port+1 of the raft port).
type RegisterHandler struct {
	node   RegisterNode
	logger *slog.Logger
}

// NewRegisterHandler wraps a RegisterNode as an http.Handler. If logger is
// nil, slog.Default() is used — the handler logs structural apply failures
// rather than leaking internal raft state in response bodies.
func NewRegisterHandler(node RegisterNode) *RegisterHandler {
	return &RegisterHandler{node: node, logger: slog.Default()}
}

// WithLogger returns a copy of the handler using the given structured logger.
// Used by main to pipe register-failure logs into the cluster logger chain.
func (h *RegisterHandler) WithLogger(logger *slog.Logger) *RegisterHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &RegisterHandler{node: h.node, logger: logger}
}

func (h *RegisterHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeRegisterError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	peerCN, ok := validatePeerCert(w, r)
	if !ok {
		return
	}

	req, ok := decodeRegisterRequest(w, r)
	if !ok {
		return
	}

	// Peer CN (post-strip) must match the node_id the caller claims. This
	// prevents edge-alpha's cert from being used to (re-)register edge-beta.
	if peerCN != req.NodeID {
		writeRegisterError(w, http.StatusForbidden, "cn_node_id_mismatch")
		return
	}

	if !h.node.IsLeader() {
		h.redirectToLeader(w, r)
		return
	}

	h.applyRegistration(w, req, peerCN)
}

// validatePeerCert extracts and strips the peer certificate CN from the
// request's TLS state. Writes a 403 and returns ok=false when TLS or the
// peer cert chain is absent.
func validatePeerCert(w http.ResponseWriter, r *http.Request) (peerCN string, ok bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		writeRegisterError(w, http.StatusForbidden, "client_certificate_required")
		return "", false
	}
	return StripFlaronCN(r.TLS.PeerCertificates[0].Subject.CommonName), true
}

// decodeRegisterRequest reads and validates the JSON body. Writes a 400 and
// returns ok=false on parse error, missing required fields, oversized field,
// or invalid IP literal.
func decodeRegisterRequest(w http.ResponseWriter, r *http.Request) (RegisterRequest, bool) {
	var req RegisterRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRegisterBodyBytes)).Decode(&req); err != nil {
		writeRegisterError(w, http.StatusBadRequest, "invalid_json")
		return req, false
	}
	if code := req.NormalizeAndValidate(); code != "" {
		writeRegisterError(w, http.StatusBadRequest, code)
		return req, false
	}
	return req, true
}

// NormalizeAndValidate mutates req in place to trim whitespace on all string
// fields, then checks required fields, per-field length caps, and IP literal
// format. Returns a short error code string on violation, or "" on success.
// Shared by the HTTP handler and the leader fast-path so both entry points
// enforce the same contract on what lands in the FSM.
func (req *RegisterRequest) NormalizeAndValidate() string {
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.Location = strings.TrimSpace(req.Location)
	req.PublicIP = strings.TrimSpace(req.PublicIP)
	req.PublicIPv6 = strings.TrimSpace(req.PublicIPv6)
	req.Continent = strings.ToUpper(strings.TrimSpace(req.Continent))
	req.Country = strings.ToUpper(strings.TrimSpace(req.Country))
	req.RaftAddress = strings.TrimSpace(req.RaftAddress)

	if req.NodeID == "" || req.PublicIP == "" {
		return "node_id_and_public_ip_required"
	}
	if code := validateFieldLengths(req); code != "" {
		return code
	}
	return validateIPFields(req)
}

// validateFieldLengths enforces per-field caps so no single field can eat the
// whole body budget or bloat FSM state. Returns a short error code on
// violation, or "" when all lengths are within bounds.
func validateFieldLengths(req *RegisterRequest) string {
	if len(req.NodeID) > maxNodeIDLen {
		return "node_id_too_long"
	}
	if len(req.PublicIP) > maxIPLen || len(req.PublicIPv6) > maxIPLen {
		return "ip_field_too_long"
	}
	if len(req.Location) > maxTextFieldLen ||
		len(req.Continent) > maxTextFieldLen ||
		len(req.Country) > maxTextFieldLen ||
		len(req.RaftAddress) > maxTextFieldLen {
		return "text_field_too_long"
	}
	return ""
}

// validateIPFields ensures public_ip parses as an IP literal (non-unspecified,
// non-multicast), public_ipv6 (when non-empty) parses as an IPv6 address, and
// raft_address (when non-empty) is a valid ip:port literal (rejecting DNS
// hostnames that could poison PeerFilter allowlists).
func validateIPFields(req *RegisterRequest) string {
	ip4 := net.ParseIP(req.PublicIP)
	if ip4 == nil || ip4.IsUnspecified() || ip4.IsMulticast() {
		return "invalid_public_ip"
	}
	if req.PublicIPv6 != "" {
		ip6 := net.ParseIP(req.PublicIPv6)
		if ip6 == nil || ip6.To4() != nil || ip6.IsUnspecified() || ip6.IsMulticast() {
			return "invalid_public_ipv6"
		}
	}
	if req.RaftAddress != "" {
		if !isValidIPPortLiteral(req.RaftAddress) {
			return "invalid_raft_address"
		}
	}
	return ""
}

func isValidIPPortLiteral(addr string) bool {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	return true
}

// redirectToLeader 307-redirects the caller to the leader's internal HTTP
// address, or writes a 503 if no leader is known.
func (h *RegisterHandler) redirectToLeader(w http.ResponseWriter, r *http.Request) {
	leaderRaft := h.node.LeaderAddress()
	if leaderRaft == "" {
		writeRegisterError(w, http.StatusServiceUnavailable, "no_leader")
		return
	}
	leaderInternal := InternalAddrFromRaft(leaderRaft)
	http.Redirect(w, r, "https://"+leaderInternal+"/internal/cluster/register", http.StatusTemporaryRedirect)
}

// applyRegistration is the leader-side path: CN-conflict guard, then Raft
// apply. Callers must have already confirmed h.node.IsLeader() is true.
func (h *RegisterHandler) applyRegistration(w http.ResponseWriter, req RegisterRequest, peerCN string) {
	// CN conflict on an existing registration. A legacy entry (empty cert_cn)
	// or an entry with a matching cert_cn may be re-registered. A mismatching
	// cert_cn is a conflict — a different cert is trying to seize an existing
	// node_id.
	var existingNode *pb.EdgeNode
	if existing, ok := h.node.GetEdgeNode(req.NodeID); ok {
		if existing.CertCn != "" && existing.CertCn != peerCN {
			writeRegisterError(w, http.StatusConflict, "node_id_cn_conflict")
			return
		}
		existingNode = existing
	}

	if err := h.node.RegisterEdgeNode(req.MergeExistingNodeConfig(existingNode, peerCN)); err != nil {
		// Log the full error for operators, return a generic code to the
		// client so we don't leak raft/bolt internals on the wire.
		h.logger.Error("register edge node apply failed",
			"node_id", req.NodeID,
			"cert_cn", peerCN,
			"error", err,
		)
		writeRegisterError(w, http.StatusInternalServerError, "apply_failed")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(RegisterResponse{Status: "registered"})
}

func writeRegisterError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(RegisterResponse{Error: msg})
}

// SelfRegister POSTs a RegisterRequest to the given URL and follows any
// 307 redirects the follower emits (up to the client's default redirect
// policy). Returns an error for any non-2xx response, embedding the server's
// error message if one was returned.
func SelfRegister(ctx context.Context, client *http.Client, url string, req RegisterRequest) (*RegisterResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("post register: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Cap response body — a broken or hostile peer could return a huge
	// payload and pin memory per registration attempt otherwise.
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxRegisterRespBytes))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp RegisterResponse
		if jsonErr := json.Unmarshal(respBody, &errResp); jsonErr == nil && errResp.Error != "" {
			return nil, fmt.Errorf("register failed: status=%d error=%s", resp.StatusCode, errResp.Error)
		}
		return nil, fmt.Errorf("register failed: status=%d body=%s", resp.StatusCode, truncate(string(respBody), 256))
	}

	var out RegisterResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &out, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
