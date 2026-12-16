package admin

import (
	"net/http"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

type EdgeResponse struct {
	ID          string `json:"id"`
	Location    string `json:"location,omitempty"`
	PublicIP    string `json:"public_ip,omitempty"`
	PublicIPv6  string `json:"public_ipv6,omitempty"`
	RaftAddress string `json:"raft_address,omitempty"`
	Continent   string `json:"continent,omitempty"`
	Country     string `json:"country,omitempty"`
	JoinedAt    string `json:"joined_at,omitempty"`
}

func edgeToResponse(n *pb.EdgeNode) EdgeResponse {
	resp := EdgeResponse{
		ID:          n.Id,
		Location:    n.Location,
		PublicIP:    n.PublicIp,
		PublicIPv6:  n.PublicIpv6,
		RaftAddress: n.RaftAddress,
		Continent:   n.Continent,
		Country:     n.Country,
	}
	if n.JoinedAt != nil {
		resp.JoinedAt = n.JoinedAt.AsTime().Format(time.RFC3339)
	}
	return resp
}

func (h *Handler) handleListEdges(w http.ResponseWriter, r *http.Request) {
	nodes := h.store.ListEdgeNodes()
	result := make([]EdgeResponse, 0, len(nodes))
	for _, n := range nodes {
		result = append(result, edgeToResponse(n))
	}
	writeJSON(w, http.StatusOK, result)
}
