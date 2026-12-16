package admin

import (
	"net/http"
)

// ClusterInfoProvider gives read-only access to Raft cluster state.
type ClusterInfoProvider interface {
	LocalID() string
	RaftState() string
	LeaderID() string
	LeaderAddress() string
	RaftTerm() uint64
	VoterCount() int
	PeerAddresses() []string
}

type ClusterStatusResponse struct {
	LocalID    string   `json:"local_id"`
	State      string   `json:"state"`
	Leader     string   `json:"leader"`
	LeaderAddr string   `json:"leader_addr"`
	Term       uint64   `json:"term"`
	Voters     int      `json:"voters"`
	Peers      []string `json:"peers"`
}

func (h *Handler) handleClusterStatus(w http.ResponseWriter, r *http.Request) {
	if h.clusterInfo == nil {
		writeError(w, http.StatusNotImplemented, "cluster info not configured")
		return
	}

	resp := ClusterStatusResponse{
		LocalID:    h.clusterInfo.LocalID(),
		State:      h.clusterInfo.RaftState(),
		Leader:     h.clusterInfo.LeaderID(),
		LeaderAddr: h.clusterInfo.LeaderAddress(),
		Term:       h.clusterInfo.RaftTerm(),
		Voters:     h.clusterInfo.VoterCount(),
		Peers:      h.clusterInfo.PeerAddresses(),
	}
	if resp.Peers == nil {
		resp.Peers = make([]string, 0)
	}
	writeJSON(w, http.StatusOK, resp)
}
