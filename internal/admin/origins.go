package admin

import (
	"encoding/json"
	"net/http"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// OriginResponse is the JSON representation of an origin server.
type OriginResponse struct {
	Name          string   `json:"name"`
	Address       string   `json:"address"`
	Port          int32    `json:"port,omitempty"`
	TLS           bool     `json:"tls,omitempty"`
	SNIHostname   string   `json:"sni_hostname,omitempty"`
	IPv4Addresses []string `json:"ipv4_addresses,omitempty"`
	IPv6Addresses []string `json:"ipv6_addresses,omitempty"`
}

// OriginDetailResponse includes the origin plus domains that reference it.
type OriginDetailResponse struct {
	Name          string   `json:"name"`
	Address       string   `json:"address"`
	Port          int32    `json:"port,omitempty"`
	TLS           bool     `json:"tls,omitempty"`
	SNIHostname   string   `json:"sni_hostname,omitempty"`
	IPv4Addresses []string `json:"ipv4_addresses,omitempty"`
	IPv6Addresses []string `json:"ipv6_addresses,omitempty"`
	Domains       []string `json:"domains"`
}

// OriginRequest is the JSON input for creating/updating an origin server.
type OriginRequest struct {
	Name          string   `json:"name"`
	Address       string   `json:"address"`
	Port          int32    `json:"port,omitempty"`
	TLS           bool     `json:"tls,omitempty"`
	SNIHostname   string   `json:"sni_hostname,omitempty"`
	IPv4Addresses []string `json:"ipv4_addresses,omitempty"`
	IPv6Addresses []string `json:"ipv6_addresses,omitempty"`
}

func originToResponse(o *pb.OriginServer) OriginResponse {
	return OriginResponse{
		Name:          o.Name,
		Address:       o.Address,
		Port:          o.Port,
		TLS:           o.Tls,
		SNIHostname:   o.SniHostname,
		IPv4Addresses: o.Ipv4Addresses,
		IPv6Addresses: o.Ipv6Addresses,
	}
}

func (h *Handler) handleListOrigins(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	origins := h.store.ListOrigins()
	result := make([]OriginResponse, 0, len(origins))
	if info.IsAdmin() {
		for _, o := range origins {
			result = append(result, originToResponse(o))
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	// Non-admin operators only see origins referenced by their permitted domains (HIGH-02).
	allowedOrigins := make(map[string]struct{})
	for _, d := range h.store.ListDomains() {
		if info.CanAccessDomain(d.Domain) && d.Origin != "" {
			allowedOrigins[d.Origin] = struct{}{}
		}
	}
	for _, o := range origins {
		if _, ok := allowedOrigins[o.Name]; ok {
			result = append(result, originToResponse(o))
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleCreateOrigin(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req OriginRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Name == "" || req.Address == "" {
		writeError(w, http.StatusBadRequest, "name and address are required")
		return
	}

	if _, ok := h.store.GetOrigin(req.Name); ok {
		writeError(w, http.StatusConflict, "origin already exists")
		return
	}

	origin := &pb.OriginServer{
		Name:          req.Name,
		Address:       req.Address,
		Port:          req.Port,
		Tls:           req.TLS,
		SniHostname:   req.SNIHostname,
		Ipv4Addresses: req.IPv4Addresses,
		Ipv6Addresses: req.IPv6Addresses,
	}
	if err := h.propose(pb.EntryType_ORIGIN_UPDATE, origin); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, originToResponse(origin))
}

func (h *Handler) handleGetOrigin(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	name := r.PathValue("name")
	origin, ok := h.store.GetOrigin(name)
	if !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}

	domains := h.domainsUsingOrigin(name)
	if !info.IsAdmin() {
		filtered := info.FilterDomains(domains)
		if len(filtered) == 0 {
			writeError(w, http.StatusNotFound, "origin not found")
			return
		}
		domains = filtered
	}
	writeJSON(w, http.StatusOK, OriginDetailResponse{
		Name:          origin.Name,
		Address:       origin.Address,
		Port:          origin.Port,
		TLS:           origin.Tls,
		SNIHostname:   origin.SniHostname,
		IPv4Addresses: origin.Ipv4Addresses,
		IPv6Addresses: origin.Ipv6Addresses,
		Domains:       domains,
	})
}

func (h *Handler) handleUpdateOrigin(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	name := r.PathValue("name")
	if _, ok := h.store.GetOrigin(name); !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}

	var req OriginRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Address == "" {
		writeError(w, http.StatusBadRequest, "address is required")
		return
	}

	origin := &pb.OriginServer{
		Name:          name,
		Address:       req.Address,
		Port:          req.Port,
		Tls:           req.TLS,
		SniHostname:   req.SNIHostname,
		Ipv4Addresses: req.IPv4Addresses,
		Ipv6Addresses: req.IPv6Addresses,
	}
	if err := h.propose(pb.EntryType_ORIGIN_UPDATE, origin); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, originToResponse(origin))
}

func (h *Handler) handleDeleteOrigin(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	name := r.PathValue("name")
	if _, ok := h.store.GetOrigin(name); !ok {
		writeError(w, http.StatusNotFound, "origin not found")
		return
	}

	if domains := h.domainsUsingOrigin(name); len(domains) > 0 {
		writeError(w, http.StatusConflict, "origin is in use by domains")
		return
	}

	if err := h.propose(pb.EntryType_ORIGIN_UPDATE, &pb.OriginServer{Name: name}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) domainsUsingOrigin(name string) []string {
	domains := h.store.ListDomains()
	var result []string
	for _, d := range domains {
		if d.Origin == name {
			result = append(result, d.Domain)
		}
	}
	return result
}
