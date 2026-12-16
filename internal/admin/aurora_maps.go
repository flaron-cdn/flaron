package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

var auroraMapNameRe = regexp.MustCompile(`^[a-zA-Z0-9._\-]{1,128}$`)

type AuroraMapRequest struct {
	Name    string            `json:"name"`
	Entries map[string]string `json:"entries"`
}

type AuroraMapResponse struct {
	ID      string            `json:"id"`
	Domain  string            `json:"domain"`
	Name    string            `json:"name"`
	Entries map[string]string `json:"entries"`
}

func auroraMapToResponse(m *pb.AuroraMapEntry) AuroraMapResponse {
	entries := m.Entries
	if entries == nil {
		entries = map[string]string{}
	}
	return AuroraMapResponse{
		ID:      m.Id,
		Domain:  m.Domain,
		Name:    m.Name,
		Entries: entries,
	}
}

func (h *Handler) handleListAuroraMaps(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	maps := h.store.ListAuroraMapsForDomain(domain)
	result := make([]AuroraMapResponse, 0, len(maps))
	for _, m := range maps {
		result = append(result, auroraMapToResponse(m))
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleGetAuroraMap(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	name := r.PathValue("name")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	m, ok := h.store.GetAuroraMap(domain, name)
	if !ok {
		writeError(w, http.StatusNotFound, "aurora map not found")
		return
	}
	writeJSON(w, http.StatusOK, auroraMapToResponse(m))
}

func (h *Handler) handleCreateAuroraMap(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var req AuroraMapRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	name := strings.TrimSpace(req.Name)
	if !auroraMapNameRe.MatchString(name) {
		writeError(w, http.StatusBadRequest, "invalid map name: must match [a-zA-Z0-9._-]{1,128}")
		return
	}
	if _, exists := h.store.GetAuroraMap(domain, name); exists {
		writeError(w, http.StatusConflict, fmt.Sprintf("aurora map %q already exists", name))
		return
	}

	entries := req.Entries
	if entries == nil {
		entries = map[string]string{}
	}
	entry := &pb.AuroraMapEntry{
		Id:      domain + ":" + name,
		Domain:  domain,
		Name:    name,
		Entries: entries,
	}
	if err := h.propose(pb.EntryType_AURORA_MAP_SET, entry); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, auroraMapToResponse(entry))
}

func (h *Handler) handleUpdateAuroraMap(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	name := r.PathValue("name")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	if _, exists := h.store.GetAuroraMap(domain, name); !exists {
		writeError(w, http.StatusNotFound, "aurora map not found")
		return
	}

	var req AuroraMapRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	entries := req.Entries
	if entries == nil {
		entries = map[string]string{}
	}
	entry := &pb.AuroraMapEntry{
		Id:      domain + ":" + name,
		Domain:  domain,
		Name:    name,
		Entries: entries,
	}
	if err := h.propose(pb.EntryType_AURORA_MAP_SET, entry); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, auroraMapToResponse(entry))
}

func (h *Handler) handleDeleteAuroraMap(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	domain := r.PathValue("domain")
	name := r.PathValue("name")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	if _, exists := h.store.GetAuroraMap(domain, name); !exists {
		writeError(w, http.StatusNotFound, "aurora map not found")
		return
	}

	if err := h.propose(pb.EntryType_AURORA_MAP_DELETE, &pb.AuroraMapEntry{Domain: domain, Name: name}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "name": name})
}
