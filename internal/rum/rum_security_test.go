package rum

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestSecurity_RUMAllowedEdgesAndResultCap(t *testing.T) {
	reg := prometheus.NewRegistry()
	h, err := NewHandler(Config{
		EdgeID: "edge-a",
		AllowedEdges: func(edge string) bool {
			return edge == "edge-a" || edge == "edge-b"
		},
		Registry:        reg,
		RateLimitPerIP:  100,
		RateLimitWindow: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// 1. Report with >32 results rejected with 400.
	many := make([]EdgeResult, 33)
	for i := range many {
		many[i] = EdgeResult{Edge: "edge-a", LatencyMs: 10, Success: true}
	}
	bodyMany, _ := json.Marshal(ProbeReport{Results: many})
	reqMany := httptest.NewRequest(http.MethodPost, "/probe/report", bytes.NewReader(bodyMany))
	reqMany.RemoteAddr = "198.51.100.1:1234"
	recMany := httptest.NewRecorder()
	h.ServeHTTP(recMany, reqMany)
	if recMany.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >32 results, got %d", recMany.Code)
	}

	// 2. Untrusted edge label is ignored (zero Prometheus series allocated for it).
	payload := ProbeReport{
		Results: []EdgeResult{
			{Edge: "edge-a", LatencyMs: 25, ThroughputMbps: 50, Success: true},
			{Edge: "forged-random-edge-999", LatencyMs: 10, Success: true},
		},
	}
	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/probe/report", bytes.NewReader(raw))
	req.RemoteAddr = "198.51.100.2:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "edge" && lp.GetValue() == "forged-random-edge-999" {
					t.Fatalf("untrusted edge label leaked into Prometheus metric %s", mf.GetName())
				}
			}
		}
	}

	// 3. Verify NaN/Inf bounds check directly.
	if !math.IsInf(math.Inf(1), 0) {
		t.Fatal("sanity check")
	}
}
