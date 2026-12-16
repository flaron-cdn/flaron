package health

import (
	"encoding/json"
	"net/http"
	"time"
)

const certExpiryWarningDays = 14

type RaftChecker interface {
	RaftState() string
	IsLeader() bool
}

type CertChecker interface {
	CertStatuses() []CertStatus
}

type UpstreamChecker interface {
	UpstreamStatuses() map[string]bool
}

type CertStatus struct {
	Domain          string    `json:"domain"`
	ExpiresAt       time.Time `json:"expires_at"`
	DaysUntilExpiry int       `json:"days_until_expiry"`
	Warning         bool      `json:"warning"`
}

type RaftStatus struct {
	State    string `json:"state"`
	IsLeader bool   `json:"is_leader"`
}

type UpstreamStatus struct {
	Name    string `json:"name"`
	Healthy bool   `json:"healthy"`
}

type Response struct {
	Status    string           `json:"status"`
	Raft      RaftStatus       `json:"raft"`
	Certs     []CertStatusResp `json:"certs,omitempty"`
	Upstreams []UpstreamStatus `json:"upstreams,omitempty"`
}

type CertStatusResp struct {
	Domain          string `json:"domain"`
	ExpiresAt       string `json:"expires_at"`
	DaysUntilExpiry int    `json:"days_until_expiry"`
	Warning         bool   `json:"warning"`
}

type Handler struct {
	raft      RaftChecker
	certs     CertChecker
	upstreams UpstreamChecker
}

func NewHandler(raft RaftChecker, certs CertChecker, upstreams UpstreamChecker) *Handler {
	return &Handler{
		raft:      raft,
		certs:     certs,
		upstreams: upstreams,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	raftState := h.raft.RaftState()
	resp := Response{
		Status: "healthy",
		Raft: RaftStatus{
			State:    raftState,
			IsLeader: h.raft.IsLeader(),
		},
	}

	if raftState != "Leader" && raftState != "Follower" {
		resp.Status = "degraded"
	}

	for _, cs := range h.certs.CertStatuses() {
		warning := cs.DaysUntilExpiry <= certExpiryWarningDays
		resp.Certs = append(resp.Certs, CertStatusResp{
			Domain:          cs.Domain,
			ExpiresAt:       cs.ExpiresAt.UTC().Format(time.RFC3339),
			DaysUntilExpiry: cs.DaysUntilExpiry,
			Warning:         warning,
		})
	}

	for name, healthy := range h.upstreams.UpstreamStatuses() {
		resp.Upstreams = append(resp.Upstreams, UpstreamStatus{
			Name:    name,
			Healthy: healthy,
		})
		if !healthy {
			resp.Status = "degraded"
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
