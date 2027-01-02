package admin

import (
	"context"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/probes/speed"
)

// SpeedProbeFanout queries speed probe results across the local node and cluster peers.
type SpeedProbeFanout interface {
	QuerySpeedProbes(ctx context.Context) ([]speed.ResultsOutput, []SpeedProbePeerError)
}

// SpeedProbePeerError reports a non-fatal per-peer failure during speed probe aggregation.
type SpeedProbePeerError struct {
	NodeID string `json:"node_id"`
	Error  string `json:"error"`
}

// SpeedEdgeSample captures a single edge PoP's reachability measurement for a country.
type SpeedEdgeSample struct {
	LatencyMS  *float64 `json:"latency_ms"`
	PacketLoss float64  `json:"packet_loss_pct"`
	Quality    *float64 `json:"quality"`
	Target     string   `json:"target,omitempty"`
}

// SpeedCountryEntry summarizes fleet-wide reachability for one country.
type SpeedCountryEntry struct {
	Code           string                     `json:"code"`
	Name           string                     `json:"name"`
	Capital        string                     `json:"capital,omitempty"`
	Lat            float64                    `json:"lat"`
	Lon            float64                    `json:"lon"`
	Continent      string                     `json:"continent"`
	BestEdge       string                     `json:"best_edge,omitempty"`
	BestLatencyMS  *float64                   `json:"best_latency_ms"`
	BestQuality    *float64                   `json:"best_quality"`
	ReachableEdges int                        `json:"reachable_edges"`
	TotalEdges     int                        `json:"total_edges"`
	ByEdge         map[string]SpeedEdgeSample `json:"by_edge"`
}

// SpeedEdgeSummary summarizes one edge PoP's latest speed probe run.
type SpeedEdgeSummary struct {
	Edge            string  `json:"edge"`
	GeneratedAt     string  `json:"generated_at,omitempty"`
	Total           int     `json:"total"`
	Reachable       int     `json:"reachable"`
	Excellent       int     `json:"excellent"`
	Good            int     `json:"good"`
	Poor            int     `json:"poor"`
	MedianLatencyMS float64 `json:"median_latency_ms,omitempty"`
}

// SpeedFleetSummary captures high-level fleet reachability KPIs.
type SpeedFleetSummary struct {
	TotalCountries     int     `json:"total_countries"`
	ReachableCountries int     `json:"reachable_countries"`
	TotalEdges         int     `json:"total_edges"`
	ReportingEdges     int     `json:"reporting_edges"`
	GlobalMedianMS     float64 `json:"global_median_ms,omitempty"`
	CoverageGaps       int     `json:"coverage_gaps"`
}

// FleetSpeedReport is the JSON response for GET /api/v1/probes/speed.
type FleetSpeedReport struct {
	GeneratedAt        string                `json:"generated_at"`
	Domain             string                `json:"domain,omitempty"`
	SovereigntyApplied bool                  `json:"sovereignty_applied,omitempty"`
	ExcludedEdges      []string              `json:"excluded_edges,omitempty"`
	Edges              []SpeedEdgeSummary    `json:"edges"`
	Countries          []SpeedCountryEntry   `json:"countries"`
	Summary            SpeedFleetSummary     `json:"summary"`
	PeerErrors         []SpeedProbePeerError `json:"peer_errors,omitempty"`
}

func isBetterSpeedCandidate(candLat float64, candQual, curLat, curQual *float64) bool {
	if curLat == nil {
		return true
	}
	if candQual != nil && curQual != nil {
		diff := *candQual - *curQual
		if math.Abs(diff) > 2.0 {
			return diff > 0
		}
	}
	if candLat != *curLat {
		return candLat < *curLat
	}
	if candQual != nil && curQual != nil {
		return *candQual > *curQual
	}
	return candQual != nil && curQual == nil
}

func medianFloat64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	n := len(cp)
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2.0
}

func aggregateFleetSpeedReport(outputs []speed.ResultsOutput, peerErrs []SpeedProbePeerError, totalEdges int) FleetSpeedReport {
	countryMap := make(map[string]*SpeedCountryEntry)
	edges := make([]SpeedEdgeSummary, 0, len(outputs))
	var bestLatencies []float64

	for _, out := range outputs {
		edgeID := strings.TrimSpace(out.Edge)
		if edgeID == "" {
			continue
		}
		var edgeLats []float64
		for _, c := range out.Countries {
			code := strings.ToUpper(strings.TrimSpace(c.Code))
			if code == "" {
				continue
			}
			entry, ok := countryMap[code]
			if !ok {
				entry = &SpeedCountryEntry{
					Code:      code,
					Name:      c.Name,
					Capital:   c.Capital,
					Lat:       c.Lat,
					Lon:       c.Lon,
					Continent: analytics.ContinentCodeForCountry(code),
					ByEdge:    make(map[string]SpeedEdgeSample),
				}
				countryMap[code] = entry
			}
			if entry.Name == "" && c.Name != "" {
				entry.Name = c.Name
			}
			if entry.Capital == "" && c.Capital != "" {
				entry.Capital = c.Capital
			}
			if entry.Lat == 0 && entry.Lon == 0 && (c.Lat != 0 || c.Lon != 0) {
				entry.Lat = c.Lat
				entry.Lon = c.Lon
			}

			sample := SpeedEdgeSample{
				LatencyMS:  c.LatencyMS,
				PacketLoss: c.PacketLoss,
				Quality:    c.Quality,
				Target:     c.Target,
			}
			entry.ByEdge[edgeID] = sample

			if c.LatencyMS != nil {
				edgeLats = append(edgeLats, *c.LatencyMS)
				entry.ReachableEdges++
				if isBetterSpeedCandidate(*c.LatencyMS, c.Quality, entry.BestLatencyMS, entry.BestQuality) {
					lat := *c.LatencyMS
					entry.BestLatencyMS = &lat
					entry.BestEdge = edgeID
					if c.Quality != nil {
						q := *c.Quality
						entry.BestQuality = &q
					} else {
						entry.BestQuality = nil
					}
				}
			}
		}

		edges = append(edges, SpeedEdgeSummary{
			Edge:            edgeID,
			GeneratedAt:     out.GeneratedAtISO,
			Total:           out.Summary.Total,
			Reachable:       out.Summary.Reachable,
			Excellent:       out.Summary.Excellent,
			Good:            out.Summary.Good,
			Poor:            out.Summary.Poor,
			MedianLatencyMS: medianFloat64(edgeLats),
		})
	}

	sort.Slice(edges, func(i, j int) bool {
		return edges[i].Edge < edges[j].Edge
	})

	countries := make([]SpeedCountryEntry, 0, len(countryMap))
	reportingEdges := len(edges)
	if totalEdges < reportingEdges {
		totalEdges = reportingEdges
	}
	reachableCountries := 0
	coverageGaps := 0
	for _, entry := range countryMap {
		entry.TotalEdges = reportingEdges
		if entry.BestLatencyMS != nil {
			reachableCountries++
			bestLatencies = append(bestLatencies, *entry.BestLatencyMS)
			if *entry.BestLatencyMS > 150 {
				coverageGaps++
			}
		} else {
			coverageGaps++
		}
		countries = append(countries, *entry)
	}
	sort.Slice(countries, func(i, j int) bool {
		return countries[i].Code < countries[j].Code
	})

	return FleetSpeedReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Edges:       edges,
		Countries:   countries,
		Summary: SpeedFleetSummary{
			TotalCountries:     len(countries),
			ReachableCountries: reachableCountries,
			TotalEdges:         totalEdges,
			ReportingEdges:     reportingEdges,
			GlobalMedianMS:     medianFloat64(bestLatencies),
			CoverageGaps:       coverageGaps,
		},
		PeerErrors: peerErrs,
	}
}

func (h *Handler) handleGetSpeedProbes(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	info, _ := GetAuthInfoFromRequest(r)
	if domain != "" && !info.CanAccessDomain(domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	var (
		outputs  []speed.ResultsOutput
		peerErrs []SpeedProbePeerError
	)
	if h.speedProbeFanout != nil {
		outputs, peerErrs = h.speedProbeFanout.QuerySpeedProbes(r.Context())
	}

	var (
		excludedEdges      []string
		sovereigntyApplied bool
		totalEdges         = len(outputs)
	)

	if domain != "" && h.store != nil {
		excludedSet := make(map[string]bool)
		compliantRegistered := 0
		isCompliant := func(edgeID string) bool {
			id := strings.TrimSpace(edgeID)
			if id == "" {
				return false
			}
			ok, _ := h.store.IsNodeIDCompliantForDomain(domain, id)
			if !ok {
				excludedSet[id] = true
			}
			return ok
		}

		for _, n := range h.store.ListEdgeNodes() {
			if isCompliant(n.Id) {
				compliantRegistered++
			}
		}

		filteredOutputs := make([]speed.ResultsOutput, 0, len(outputs))
		for _, out := range outputs {
			if isCompliant(out.Edge) {
				filteredOutputs = append(filteredOutputs, out)
			}
		}
		outputs = filteredOutputs

		filteredErrs := make([]SpeedProbePeerError, 0, len(peerErrs))
		for _, pe := range peerErrs {
			if isCompliant(pe.NodeID) {
				filteredErrs = append(filteredErrs, pe)
			}
		}
		peerErrs = filteredErrs

		if len(excludedSet) > 0 {
			sovereigntyApplied = true
			excludedEdges = make([]string, 0, len(excludedSet))
			for id := range excludedSet {
				excludedEdges = append(excludedEdges, id)
			}
			sort.Strings(excludedEdges)
		}

		totalEdges = compliantRegistered
		if len(outputs) > totalEdges {
			totalEdges = len(outputs)
		}
	} else if h.store != nil {
		if n := len(h.store.ListEdgeNodes()); n > totalEdges {
			totalEdges = n
		}
	}

	rep := aggregateFleetSpeedReport(outputs, peerErrs, totalEdges)
	if domain != "" {
		rep.Domain = domain
		rep.SovereigntyApplied = sovereigntyApplied
		rep.ExcludedEdges = excludedEdges
	}
	writeJSON(w, http.StatusOK, rep)
}
