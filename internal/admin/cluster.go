package admin

import (
	"net/http"
)

func (h *Handler) handleTransferLeadership(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	if h.cluster == nil {
		writeError(w, http.StatusNotImplemented, "cluster management not configured")
		return
	}

	if err := h.cluster.LeadershipTransfer(); err != nil {
		h.logger.Error("leadership transfer failed", "error", err)
		writeError(w, http.StatusInternalServerError, "leadership transfer failed")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "leadership transferred"})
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
