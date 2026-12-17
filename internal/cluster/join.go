package cluster

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/hashicorp/raft"
)

// JoinRequest is the payload for a cluster join request.
type JoinRequest struct {
	NodeID    string `json:"node_id"`
	Address   string `json:"address"`
	JoinToken string `json:"join_token,omitempty"`
}

// ValidateJoinCN checks that the TLS peer certificate CN (after stripping the
// optional .flaron.internal suffix) matches the node_id in the request body.
// Returns an error if TLS is absent or the CN does not match.
func ValidateJoinCN(r *http.Request, nodeID string) error {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return fmt.Errorf("client certificate required")
	}
	peerCN := StripFlaronCN(r.TLS.PeerCertificates[0].Subject.CommonName)
	if peerCN != nodeID {
		return fmt.Errorf("certificate CN %q does not match node_id %q", peerCN, nodeID)
	}
	return nil
}

// JoinHandler serves HTTP POST /internal/join requests.
// It calls AddVoter on the Raft instance to admit new nodes.
type JoinHandler struct {
	node      *Node
	joinToken string
	logger    *slog.Logger
}

func NewJoinHandler(node *Node) *JoinHandler {
	return &JoinHandler{node: node, logger: slog.Default()}
}

// WithJoinToken configures a required shared join token on /internal/join so
// revoked cluster-CA certs cannot re-admit themselves as Raft voters.
func (h *JoinHandler) WithJoinToken(token string) *JoinHandler {
	h.joinToken = strings.TrimSpace(token)
	return h
}

// WithLogger configures a structured logger for join errors.
func (h *JoinHandler) WithLogger(logger *slog.Logger) *JoinHandler {
	if logger != nil {
		h.logger = logger
	}
	return h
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

	req.NodeID = strings.TrimSpace(req.NodeID)
	req.Address = strings.TrimSpace(req.Address)
	if req.NodeID == "" || req.Address == "" {
		http.Error(w, "node_id and address are required", http.StatusBadRequest)
		return
	}
	if !isValidIPPortLiteral(req.Address) {
		http.Error(w, "address must be a valid ip:port literal", http.StatusBadRequest)
		return
	}

	if err := ValidateJoinCN(r, req.NodeID); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	if h.joinToken != "" {
		supplied := strings.TrimSpace(req.JoinToken)
		if supplied == "" {
			supplied = strings.TrimSpace(r.Header.Get("X-Flaron-Join-Token"))
		}
		if subtle.ConstantTimeCompare([]byte(supplied), []byte(h.joinToken)) != 1 {
			http.Error(w, "invalid join token", http.StatusForbidden)
			return
		}
	}

	if err := h.node.AddVoter(req.NodeID, raft.ServerAddress(req.Address)); err != nil {
		h.logger.Error("add voter failed", "node_id", req.NodeID, "address", req.Address, "error", err)
		http.Error(w, "add voter failed", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "joined"})
}
