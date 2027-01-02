package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/probes/speed"
)

type mockSpeedProbeFanout struct {
	outputs  []speed.ResultsOutput
	peerErrs []admin.SpeedProbePeerError
}

func (m *mockSpeedProbeFanout) QuerySpeedProbes(_ context.Context) ([]speed.ResultsOutput, []admin.SpeedProbePeerError) {
	return m.outputs, m.peerErrs
}

func floatPtr(v float64) *float64 { return &v }

func TestGetSpeedProbes_AggregationAndAuth(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-syd"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-fra"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-yyz"})

	fanout := &mockSpeedProbeFanout{
		outputs: []speed.ResultsOutput{
			{
				Edge:           "edge-syd",
				GeneratedAtISO: "2027-01-02T12:00:00Z",
				Summary:        speed.Summary{Total: 3, Reachable: 2, Excellent: 1, Good: 1},
				Countries: []speed.CountryResult{
					{Code: "AU", Name: "Australia", Capital: "Canberra", Lat: -35.28, Lon: 149.13, LatencyMS: floatPtr(12), Quality: floatPtr(95)},
					{Code: "DE", Name: "Germany", Capital: "Berlin", Lat: 52.52, Lon: 13.40, LatencyMS: floatPtr(220), Quality: floatPtr(60)},
					{Code: "AQ", Name: "Antarctica", Lat: -75.0, Lon: 0.0, LatencyMS: nil, PacketLoss: 100},
				},
			},
			{
				Edge:           "edge-fra",
				GeneratedAtISO: "2027-01-02T12:00:05Z",
				Summary:        speed.Summary{Total: 3, Reachable: 2, Excellent: 1, Poor: 1},
				Countries: []speed.CountryResult{
					{Code: "AU", Name: "Australia", Capital: "Canberra", Lat: -35.28, Lon: 149.13, LatencyMS: floatPtr(210), Quality: floatPtr(55)},
					{Code: "DE", Name: "Germany", Capital: "Berlin", Lat: 52.52, Lon: 13.40, LatencyMS: floatPtr(8), Quality: floatPtr(97)},
					{Code: "AQ", Name: "Antarctica", Lat: -75.0, Lon: 0.0, LatencyMS: nil, PacketLoss: 100},
				},
			},
		},
		peerErrs: []admin.SpeedProbePeerError{{NodeID: "edge-yyz", Error: "timeout"}},
	}

	h := admin.NewHandler(store, &mockRaftProposer{isLeader: true}, admin.WithSpeedProbeFanout(fanout))
	mux := h.Routes()

	// Unauthenticated -> 401
	if w := doRequest(t, mux, "GET", "/api/v1/probes/speed", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/v1/probes/speed: status=%d want 401", w.Code)
	}

	// Read-only / operator auth allowed -> 200
	w := doRequest(t, mux, "GET", "/api/v1/probes/speed", "", operatorAuth("example.com"))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/probes/speed: status=%d body=%s", w.Code, w.Body.String())
	}

	var rep admin.FleetSpeedReport
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rep.Summary.TotalCountries != 3 || rep.Summary.ReachableCountries != 2 || rep.Summary.CoverageGaps != 1 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	if rep.Summary.TotalEdges != 3 || rep.Summary.ReportingEdges != 2 {
		t.Fatalf("unexpected edge counts: %+v", rep.Summary)
	}
	if rep.Summary.GlobalMedianMS != 10 {
		t.Fatalf("GlobalMedianMS = %v, want 10 (median of [8, 12])", rep.Summary.GlobalMedianMS)
	}
	if len(rep.PeerErrors) != 1 || rep.PeerErrors[0].NodeID != "edge-yyz" {
		t.Fatalf("unexpected peer_errors: %+v", rep.PeerErrors)
	}
	if len(rep.Edges) != 2 || rep.Edges[0].Edge != "edge-fra" || rep.Edges[0].MedianLatencyMS != 109 {
		t.Fatalf("unexpected edges: %+v", rep.Edges)
	}

	byCode := map[string]admin.SpeedCountryEntry{}
	for _, c := range rep.Countries {
		byCode[c.Code] = c
	}
	if byCode["AU"].BestEdge != "edge-syd" || byCode["AU"].Continent != "OC" || byCode["AU"].ReachableEdges != 2 {
		t.Fatalf("unexpected AU entry: %+v", byCode["AU"])
	}
	if byCode["DE"].BestEdge != "edge-fra" || byCode["DE"].Continent != "EU" || byCode["DE"].BestLatencyMS == nil || *byCode["DE"].BestLatencyMS != 8 {
		t.Fatalf("unexpected DE entry: %+v", byCode["DE"])
	}
	if byCode["AQ"].BestEdge != "" || byCode["AQ"].BestLatencyMS != nil || byCode["AQ"].ReachableEdges != 0 {
		t.Fatalf("unexpected AQ entry: %+v", byCode["AQ"])
	}
}

func TestGetSpeedProbes_BestEdgeQualityThresholdAndTieBreak(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-a"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-b"})

	fanout := &mockSpeedProbeFanout{
		outputs: []speed.ResultsOutput{
			{
				Edge: "edge-a",
				Countries: []speed.CountryResult{
					// JP: lower latency (20ms) but much lower quality (70 vs 75, diff > 2) -> edge-b wins
					{Code: "JP", Name: "Japan", LatencyMS: floatPtr(20), Quality: floatPtr(70)},
					// GB: slightly higher latency (25ms) and quality within 2 pts (82 vs 80.5) -> edge-b (18ms) wins
					{Code: "GB", Name: "United Kingdom", LatencyMS: floatPtr(25), Quality: floatPtr(82)},
					// NZ: quality absent on edge-b -> lower latency wins (edge-b 15ms vs edge-a 22ms)
					{Code: "NZ", Name: "New Zealand", LatencyMS: floatPtr(22), Quality: floatPtr(90)},
				},
			},
			{
				Edge: "edge-b",
				Countries: []speed.CountryResult{
					{Code: "JP", Name: "Japan", LatencyMS: floatPtr(35), Quality: floatPtr(75)},
					{Code: "GB", Name: "United Kingdom", LatencyMS: floatPtr(18), Quality: floatPtr(80.5)},
					{Code: "NZ", Name: "New Zealand", LatencyMS: floatPtr(15), Quality: nil},
				},
			},
		},
	}

	h := admin.NewHandler(store, &mockRaftProposer{isLeader: true}, admin.WithSpeedProbeFanout(fanout))
	w := doRequest(t, h.Routes(), "GET", "/api/v1/probes/speed", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/probes/speed: status=%d body=%s", w.Code, w.Body.String())
	}

	var rep admin.FleetSpeedReport
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	byCode := map[string]admin.SpeedCountryEntry{}
	for _, c := range rep.Countries {
		byCode[c.Code] = c
	}

	if byCode["JP"].BestEdge != "edge-b" {
		t.Fatalf("JP BestEdge = %q, want edge-b (quality diff 5 > 2)", byCode["JP"].BestEdge)
	}
	if byCode["GB"].BestEdge != "edge-b" {
		t.Fatalf("GB BestEdge = %q, want edge-b (quality diff 1.5 <= 2, lower latency wins)", byCode["GB"].BestEdge)
	}
	if byCode["NZ"].BestEdge != "edge-b" {
		t.Fatalf("NZ BestEdge = %q, want edge-b (quality absent, lower latency wins)", byCode["NZ"].BestEdge)
	}
}
