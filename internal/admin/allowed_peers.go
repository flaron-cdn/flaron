package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	minAllowedPeerIPv4Prefix = 16
	minAllowedPeerIPv6Prefix = 48
	maxAllowedPeerLabelLen   = 128
)

// AllowedPeerRequest is the JSON payload for authorizing (or revoking via body)
// a peer IP/CIDR on cluster ports.
type AllowedPeerRequest struct {
	IP    string `json:"ip"`
	Label string `json:"label,omitempty"`
}

// AllowedPeerResponse is the JSON representation of an explicitly authorized
// peer IP/CIDR stored in Raft.
type AllowedPeerResponse struct {
	IP      string `json:"ip"`
	Label   string `json:"label,omitempty"`
	AddedAt string `json:"added_at,omitempty"`
	AddedBy string `json:"added_by,omitempty"`
}

// AllowedPeersListResponse is returned by GET /api/v1/cluster/allowed-peers.
type AllowedPeersListResponse struct {
	AllowedPeers      []AllowedPeerResponse `json:"allowed_peers"`
	EffectiveIPs      []string              `json:"effective_ips"`
	LeaderRaftAddress string                `json:"leader_raft_address,omitempty"`
}

func allowedPeerToResponse(p *pb.AllowedPeer) AllowedPeerResponse {
	resp := AllowedPeerResponse{
		IP:      p.Ip,
		Label:   p.Label,
		AddedBy: p.AddedBy,
	}
	if p.AddedAt > 0 {
		resp.AddedAt = time.Unix(p.AddedAt, 0).UTC().Format(time.RFC3339)
	}
	return resp
}

// validateAllowedPeerIP parses, normalizes, and checks that raw represents a
// valid single IP or reasonably scoped CIDR prefix (rejecting unspecified
// addresses and overly broad ranges like /0 or /8).
func validateAllowedPeerIP(raw string) (string, error) {
	canonical, prefix, err := config.NormalizePeerIP(raw)
	if err != nil {
		return "", err
	}

	addr := prefix.Addr()
	if addr.IsUnspecified() {
		return "", fmt.Errorf("unspecified address %q is not allowed", canonical)
	}
	if addr.Is4() && prefix.Bits() < minAllowedPeerIPv4Prefix {
		return "", fmt.Errorf("IPv4 prefix /%d is too broad (minimum /%d)", prefix.Bits(), minAllowedPeerIPv4Prefix)
	}
	if addr.Is6() && prefix.Bits() < minAllowedPeerIPv6Prefix {
		return "", fmt.Errorf("IPv6 prefix /%d is too broad (minimum /%d)", prefix.Bits(), minAllowedPeerIPv6Prefix)
	}
	if prefix.Addr().Zone() != "" {
		return "", fmt.Errorf("scoped IPv6 zone addresses are not allowed")
	}
	return canonical, nil
}

// computeEffectivePeerIPs collects all normalized peer IPs/prefixes that are
// active in the cluster allowlist from Raft state: explicitly authorized peers
// plus registered EdgeNode public IPv4, public IPv6, and Raft host IPs.
func (h *Handler) computeEffectivePeerIPs() []string {
	seen := make(map[string]struct{})
	add := func(raw string) {
		if raw == "" {
			return
		}
		if canonical, _, err := config.NormalizePeerIP(raw); err == nil {
			seen[canonical] = struct{}{}
		}
	}

	for _, p := range h.store.ListAllowedPeers() {
		add(p.Ip)
	}
	for _, n := range h.store.ListEdgeNodes() {
		add(n.PublicIp)
		add(n.PublicIpv6)
		if n.RaftAddress != "" {
			if host, _, err := net.SplitHostPort(n.RaftAddress); err == nil {
				add(host)
			} else {
				add(n.RaftAddress)
			}
		}
	}

	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func (h *Handler) handleListAllowedPeers(w http.ResponseWriter, r *http.Request) {
	peers := h.store.ListAllowedPeers()
	respPeers := make([]AllowedPeerResponse, 0, len(peers))
	for _, p := range peers {
		respPeers = append(respPeers, allowedPeerToResponse(p))
	}

	var leaderAddr string
	if h.proposer != nil {
		leaderAddr = h.proposer.LeaderAddress()
	}

	writeJSON(w, http.StatusOK, AllowedPeersListResponse{
		AllowedPeers:      respPeers,
		EffectiveIPs:      h.computeEffectivePeerIPs(),
		LeaderRaftAddress: leaderAddr,
	})
}

func (h *Handler) handleAddAllowedPeer(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req AllowedPeerRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	canonical, err := validateAllowedPeerIP(req.IP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	label := strings.TrimSpace(req.Label)
	if len(label) > maxAllowedPeerLabelLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("label exceeds maximum length (%d)", maxAllowedPeerLabelLen))
		return
	}

	info, _ := GetAuthInfoFromRequest(r)
	addedBy := info.Username
	if addedBy == "" {
		addedBy = "admin"
	}

	peer := &pb.AllowedPeer{
		Ip:      canonical,
		Label:   label,
		AddedAt: time.Now().UTC().Unix(),
		AddedBy: addedBy,
	}

	if err := h.propose(pb.EntryType_ALLOWED_PEER_ADD, peer); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, allowedPeerToResponse(peer))
}

func (h *Handler) handleUpdateAllowedPeer(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req AllowedPeerRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	canonical, err := validateAllowedPeerIP(req.IP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	existing, ok := h.store.GetAllowedPeer(canonical)
	if !ok {
		writeError(w, http.StatusNotFound, "allowed peer not found")
		return
	}

	label := strings.TrimSpace(req.Label)
	if len(label) > maxAllowedPeerLabelLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("label exceeds maximum length (%d)", maxAllowedPeerLabelLen))
		return
	}

	// Pass AddedAt: 0, AddedBy: "" so the Raft FSM preserves the original
	// audit timestamps while updating the label.
	peer := &pb.AllowedPeer{
		Ip:    canonical,
		Label: label,
	}
	if err := h.propose(pb.EntryType_ALLOWED_PEER_ADD, peer); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	respPeer := &pb.AllowedPeer{
		Ip:      canonical,
		Label:   label,
		AddedAt: existing.AddedAt,
		AddedBy: existing.AddedBy,
	}
	writeJSON(w, http.StatusOK, allowedPeerToResponse(respPeer))
}

func (h *Handler) handleDeleteAllowedPeer(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	rawIP := strings.TrimSpace(r.URL.Query().Get("ip"))
	if rawIP == "" {
		rawIP = strings.TrimSpace(r.PathValue("ip"))
	}
	if rawIP == "" && r.Body != nil {
		var req AllowedPeerRequest
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		rawIP = strings.TrimSpace(req.IP)
	}
	if rawIP == "" {
		writeError(w, http.StatusBadRequest, "ip is required")
		return
	}

	canonical, _, err := config.NormalizePeerIP(rawIP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := h.store.GetAllowedPeer(canonical); !ok {
		writeError(w, http.StatusNotFound, "allowed peer not found")
		return
	}

	if err := h.propose(pb.EntryType_ALLOWED_PEER_REMOVE, &pb.AllowedPeer{Ip: canonical}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "removed", "ip": canonical})
}

// ensure netip import is always referenced for type clarity.
var _ = netip.Prefix{}
