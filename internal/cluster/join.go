package cluster

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/hashicorp/raft"
)

// JoinRequest is the payload for a cluster join request.
type JoinRequest struct {
	NodeID  string `json:"node_id"`
	Address string `json:"address"`
}

// ValidateJoinCN checks that the TLS peer certificate CN matches the
// node_id in the request body. Returns an error if TLS is absent or
// the CN does not match.
func ValidateJoinCN(r *http.Request, nodeID string) error {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return fmt.Errorf("client certificate required")
	}
	peerCN := r.TLS.PeerCertificates[0].Subject.CommonName
	if peerCN != nodeID {
		return fmt.Errorf("certificate CN %q does not match node_id %q", peerCN, nodeID)
	}
	return nil
}

// JoinHandler serves HTTP POST /internal/join requests.
// It calls AddVoter on the Raft instance to admit new nodes.
type JoinHandler struct {
	node *Node
}

func NewJoinHandler(node *Node) *JoinHandler {
	return &JoinHandler{node: node}
}

func (h *JoinHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req JoinRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	if req.NodeID == "" || req.Address == "" {
		http.Error(w, "node_id and address are required", http.StatusBadRequest)
		return
	}

	if err := ValidateJoinCN(r, req.NodeID); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	if err := h.node.AddVoter(req.NodeID, raft.ServerAddress(req.Address)); err != nil {
		http.Error(w, fmt.Sprintf("add voter failed: %v", err), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "joined"})
}
