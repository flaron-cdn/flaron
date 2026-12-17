package admin

import (
	"encoding/json"
	"net/http"

	"github.com/flaron-cdn/flaron/internal/aurora"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// auroraProposer bridges admin.RaftProposer to aurora.Proposer.
type auroraProposer struct {
	h *Handler
}

func (p *auroraProposer) ProposeAuroraRuleSet(rs *aurora.RuleSet) error {
	protoRS := aurora.RuleSetToProto(rs)
	payload, err := proto.Marshal(protoRS)
	if err != nil {
		return err
	}
	return p.h.proposer.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_AURORA_DEPLOY,
		Payload: payload,
	}, raftTimeout)
}

func (p *auroraProposer) ProposeAuroraDelete(domain, _ string) error {
	protoRS := &pb.AuroraRuleSet{Domain: domain}
	payload, err := proto.Marshal(protoRS)
	if err != nil {
		return err
	}
	return p.h.proposer.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_AURORA_DELETE,
		Payload: payload,
	}, raftTimeout)
}

func (h *Handler) auroraAPI() *aurora.APIHandler {
	return aurora.NewAPIHandler(h.auroraStore, &auroraProposer{h: h})
}

func (h *Handler) requireAuroraDomainAccess(w http.ResponseWriter, r *http.Request) bool {
	domain := r.PathValue("domain")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return false
	}
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return false
	}
	return true
}

func (h *Handler) handleListAuroras(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuroraDomainAccess(w, r) {
		return
	}
	h.auroraAPI().HandleListRules(w, r)
}

func (h *Handler) handleGetAurora(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuroraDomainAccess(w, r) {
		return
	}
	h.auroraAPI().HandleGetRule(w, r)
}

func (h *Handler) handleCreateAurora(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuroraDomainAccess(w, r) {
		return
	}
	if !h.requireLeader(w, r) {
		return
	}
	h.auroraAPI().HandleCreateRule(w, r)
}

func (h *Handler) handleUpdateAurora(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuroraDomainAccess(w, r) {
		return
	}
	if !h.requireLeader(w, r) {
		return
	}
	h.auroraAPI().HandleUpdateRule(w, r)
}

func (h *Handler) handleDeleteAurora(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuroraDomainAccess(w, r) {
		return
	}
	if !h.requireLeader(w, r) {
		return
	}
	h.auroraAPI().HandleDeleteRule(w, r)
}

func (h *Handler) handleSimulateAurora(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuroraDomainAccess(w, r) {
		return
	}
	domain := r.PathValue("domain")

	var req aurora.SimulateRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	if req.Path == "" {
		writeError(w, http.StatusBadRequest, "path required")
		return
	}

	resp, err := aurora.Simulate(h.auroraStore, domain, &req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, resp)
}
