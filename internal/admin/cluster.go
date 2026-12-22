package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// ErrVoterNotFound is returned when a targeted leadership transfer names an
// unknown or non-voting Raft server ID.
var ErrVoterNotFound = errors.New("voter not found")

func (h *Handler) handleTransferLeadership(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	if h.cluster == nil {
		writeError(w, http.StatusNotImplemented, "cluster management not configured")
		return
	}

	var targetID string
	if r.Body != nil {
		var req struct {
			TargetID string `json:"target_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		targetID = strings.TrimSpace(req.TargetID)
	}
	if targetID == "" {
		targetID = strings.TrimSpace(r.URL.Query().Get("target_id"))
	}

	if err := h.cluster.LeadershipTransfer(targetID); err != nil {
		if errors.Is(err, ErrVoterNotFound) {
			writeError(w, http.StatusBadRequest, "target voter not found")
			return
		}
		h.logger.Error("leadership transfer failed", "target_id", targetID, "error", err)
		writeError(w, http.StatusInternalServerError, "leadership transfer failed")
		return
	}

	resp := map[string]string{"status": "leadership transferred"}
	if targetID != "" {
		resp["target_id"] = targetID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleRemoveVoter(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	if h.cluster == nil {
		writeError(w, http.StatusNotImplemented, "cluster management not configured")
		return
	}

	nodeID := r.URL.Query().Get("id")
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "id query parameter is required")
		return
	}

	if err := h.cluster.RemoveServer(nodeID); err != nil {
		h.logger.Error("remove voter failed", "id", nodeID, "error", err)
		writeError(w, http.StatusInternalServerError, "remove voter failed")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "voter removed", "id": nodeID})
}
