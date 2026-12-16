package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// NodeDrainController reads and toggles health-drain state for any cluster node
// (typically by fanning out over internal mTLS :4648 when nodeID != local node).
type NodeDrainController interface {
	GetNodeDrain(ctx context.Context, nodeID string) (bool, error)
	SetNodeDrain(ctx context.Context, nodeID string, draining bool) error
}

type EdgeResponse struct {
	ID          string `json:"id"`
	Location    string `json:"location,omitempty"`
	PublicIP    string `json:"public_ip,omitempty"`
	PublicIPv6  string `json:"public_ipv6,omitempty"`
	RaftAddress string `json:"raft_address,omitempty"`
	Continent   string `json:"continent,omitempty"`
	Country     string `json:"country,omitempty"`
	JoinedAt    string `json:"joined_at,omitempty"`
	Draining    bool   `json:"draining,omitempty"`
}

func (h *Handler) edgeToResponse(ctx context.Context, n *pb.EdgeNode) EdgeResponse {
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
		resp.JoinedAt = n.JoinedAt.AsTime().UTC().Format(time.RFC3339)
	}
	if h != nil && h.nodeDrainController != nil {
		dCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if draining, err := h.nodeDrainController.GetNodeDrain(dCtx, n.Id); err == nil {
			resp.Draining = draining
		}
		cancel()
	}
	return resp
}

func (h *Handler) handleListEdges(w http.ResponseWriter, r *http.Request) {
	nodes := h.store.ListEdgeNodes()
	result := make([]EdgeResponse, 0, len(nodes))
	for _, n := range nodes {
		result = append(result, h.edgeToResponse(r.Context(), n))
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetEdge(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	n, ok := h.store.GetEdgeNode(id)
	if !ok {
		writeError(w, http.StatusNotFound, "edge node not found")
		return
	}
	writeJSON(w, http.StatusOK, h.edgeToResponse(r.Context(), n))
}

func (h *Handler) handleDeleteEdge(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	id := r.PathValue("id")
	if _, ok := h.store.GetEdgeNode(id); !ok {
		writeError(w, http.StatusNotFound, "edge node not found")
		return
	}

	if err := h.propose(pb.EntryType_NODE_LEAVE, &pb.EdgeNode{Id: id}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "removed", "id": id})
}

func (h *Handler) handleGetNodeDrain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "node id is required")
		return
	}
	if h.nodeDrainController == nil {
		writeError(w, http.StatusNotImplemented, "node drain controller is not configured")
		return
	}

	draining, err := h.nodeDrainController.GetNodeDrain(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("query drain state for %s: %v", id, err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "draining": draining})
}

func (h *Handler) handleSetNodeDrain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "node id is required")
		return
	}

	var req NodeDrainRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if h.nodeDrainController != nil {
		if err := h.nodeDrainController.SetNodeDrain(r.Context(), id, req.Draining); err != nil {
			writeError(w, http.StatusBadGateway, fmt.Sprintf("set drain state for %s: %v", id, err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "draining": req.Draining})
		return
	}

	if h.drainFunc != nil && (h.nodeID == "" || h.nodeID == id) {
		h.drainFunc(req.Draining)
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "draining": req.Draining})
		return
	}

	writeError(w, http.StatusNotImplemented, "node drain controller is not configured")
}
