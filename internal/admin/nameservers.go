package admin

import (
	"encoding/json"
	"fmt"
	"net/http"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// NameserverGroupResponse is the JSON representation of a nameserver group.
type NameserverGroupResponse struct {
	Name        string   `json:"name"`
	Nameservers []string `json:"nameservers"`
	Warnings    []string `json:"warnings,omitempty"`
}

// NameserverGroupDetailResponse includes the group plus zones that reference it.
type NameserverGroupDetailResponse struct {
	Name        string   `json:"name"`
	Nameservers []string `json:"nameservers"`
	Zones       []string `json:"zones"`
}

// NameserverGroupRequest is the JSON input for creating/updating a nameserver group.
type NameserverGroupRequest struct {
	Name        string   `json:"name"`
	Nameservers []string `json:"nameservers"`
}

func nsGroupToResponse(g *pb.NameserverGroup) NameserverGroupResponse {
	return NameserverGroupResponse{
		Name:        g.Name,
		Nameservers: g.Nameservers,
	}
}

func (h *Handler) handleListNameserverGroups(w http.ResponseWriter, r *http.Request) {
	groups := h.store.ListNameserverGroups()
	result := make([]NameserverGroupResponse, 0, len(groups))
	for _, g := range groups {
		result = append(result, nsGroupToResponse(g))
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleCreateNameserverGroup(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req NameserverGroupRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Name == "" || len(req.Nameservers) == 0 {
		writeError(w, http.StatusBadRequest, "name and nameservers are required")
		return
	}

	if _, ok := h.store.GetNameserverGroup(req.Name); ok {
		writeError(w, http.StatusConflict, "nameserver group already exists")
		return
	}

	group := &pb.NameserverGroup{
		Name:        req.Name,
		Nameservers: req.Nameservers,
	}
	if err := h.propose(pb.EntryType_NAMESERVER_GROUP_CHANGE, group); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, nsGroupToResponse(group))
}

func (h *Handler) handleGetNameserverGroup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	group, ok := h.store.GetNameserverGroup(name)
	if !ok {
		writeError(w, http.StatusNotFound, "nameserver group not found")
		return
	}

	zones := h.zonesUsingGroup(name)
	writeJSON(w, http.StatusOK, NameserverGroupDetailResponse{
		Name:        group.Name,
		Nameservers: group.Nameservers,
		Zones:       zones,
	})
}

func (h *Handler) handleUpdateNameserverGroup(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	name := r.PathValue("name")
	if _, ok := h.store.GetNameserverGroup(name); !ok {
		writeError(w, http.StatusNotFound, "nameserver group not found")
		return
	}

	var req NameserverGroupRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(req.Nameservers) == 0 {
		writeError(w, http.StatusBadRequest, "nameservers are required")
		return
	}

	group := &pb.NameserverGroup{Name: name, Nameservers: req.Nameservers}
	if err := h.propose(pb.EntryType_NAMESERVER_GROUP_CHANGE, group); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	resp := nsGroupToResponse(group)
	memberZones := h.zonesUsingGroup(name)
	for _, zoneName := range memberZones {
		zone, ok := h.store.GetDNSZone(zoneName)
		if !ok {
			continue
		}
		updated := proto.Clone(zone).(*pb.ZoneConfig)
		updated.Nameservers = req.Nameservers
		updated.Serial = zone.Serial + 1
		if err := h.propose(pb.EntryType_DNS_ZONE_CHANGE, updated); err != nil {
			h.logger.Error("failed to propagate NS update to zone", "zone", zoneName, "error", err)
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("failed to update zone %s", zoneName))
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleDeleteNameserverGroup(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	name := r.PathValue("name")
	if _, ok := h.store.GetNameserverGroup(name); !ok {
		writeError(w, http.StatusNotFound, "nameserver group not found")
		return
	}

	if zones := h.zonesUsingGroup(name); len(zones) > 0 {
		writeError(w, http.StatusConflict, "nameserver group is in use by zones")
		return
	}

	// Empty nameservers signals deletion in the FSM.
	if err := h.propose(pb.EntryType_NAMESERVER_GROUP_CHANGE, &pb.NameserverGroup{Name: name}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) zonesUsingGroup(name string) []string {
	zones := h.store.ListDNSZones()
	var result []string
	for _, z := range zones {
		if z.NameserverGroup == name {
			result = append(result, z.Zone)
		}
	}
	return result
}
