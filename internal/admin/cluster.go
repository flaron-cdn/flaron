package admin

import (
	"fmt"
	"net/http"
)

func (h *Handler) handleTransferLeadership(w http.ResponseWriter, r *http.Request) {
	if h.cluster == nil {
		writeError(w, http.StatusNotImplemented, "cluster management not configured")
		return
	}

	if err := h.cluster.LeadershipTransfer(); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("leadership transfer: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "leadership transferred"})
}

func (h *Handler) handleRemoveVoter(w http.ResponseWriter, r *http.Request) {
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
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("remove voter %s: %v", nodeID, err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "voter removed", "id": nodeID})
}
