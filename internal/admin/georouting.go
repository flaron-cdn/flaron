package admin

import (
	"encoding/json"
	"net/http"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const GeoRoutingEntryType = pb.EntryType_GEO_ROUTING_UPDATE

type GeoRoutingRuleResponse struct {
	Continent  string `json:"continent,omitempty"`
	Country    string `json:"country,omitempty"`
	Datacenter string `json:"datacenter"`
	Priority   int32  `json:"priority,omitempty"`
}

type GeoRoutingResponse struct {
	Rules             []GeoRoutingRuleResponse `json:"rules"`
	DefaultDatacenter string                   `json:"default_datacenter,omitempty"`
}

type GeoRoutingRuleRequest struct {
	Continent  string `json:"continent,omitempty"`
	Country    string `json:"country,omitempty"`
	Datacenter string `json:"datacenter"`
	Priority   int32  `json:"priority,omitempty"`
}

type GeoRoutingRequest struct {
	Rules             []GeoRoutingRuleRequest `json:"rules"`
	DefaultDatacenter string                  `json:"default_datacenter"`
}

func geoRoutingToResponse(g *pb.GeoRoutingConfig) GeoRoutingResponse {
	resp := GeoRoutingResponse{
		DefaultDatacenter: g.DefaultDatacenter,
		Rules:             make([]GeoRoutingRuleResponse, 0, len(g.Rules)),
	}
	for _, r := range g.Rules {
		resp.Rules = append(resp.Rules, GeoRoutingRuleResponse{
			Continent:  r.Continent,
			Country:    r.Country,
			Datacenter: r.Datacenter,
			Priority:   r.Priority,
		})
	}
	return resp
}

func (h *Handler) handleGetGeoRouting(w http.ResponseWriter, r *http.Request) {
	cfg := h.store.GetGeoRouting()
	if cfg == nil {
		cfg = &pb.GeoRoutingConfig{}
	}
	writeJSON(w, http.StatusOK, geoRoutingToResponse(cfg))
}

func (h *Handler) handleUpdateGeoRouting(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}

	var req GeoRoutingRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	cfg := &pb.GeoRoutingConfig{
		DefaultDatacenter: req.DefaultDatacenter,
	}
	if len(req.Rules) > 0 {
		cfg.Rules = make([]*pb.GeoRoutingRule, len(req.Rules))
		for i, rule := range req.Rules {
			cfg.Rules[i] = &pb.GeoRoutingRule{
				Continent:  rule.Continent,
				Country:    rule.Country,
				Datacenter: rule.Datacenter,
				Priority:   rule.Priority,
			}
		}
	}

	if err := h.propose(GeoRoutingEntryType, cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, geoRoutingToResponse(cfg))
}
