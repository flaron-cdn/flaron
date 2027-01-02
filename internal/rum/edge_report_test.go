package rum

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type stubEdgeGeo struct {
	byIP map[string][2]string
}

func (g *stubEdgeGeo) Lookup(ip net.IP) (string, string) {
	if v, ok := g.byIP[ip.String()]; ok {
		return v[0], v[1]
	}
	return "XX", "Unknown"
}

type recordedPageRUM struct {
	domain     string
	edge       string
	country    string
	rttMs      float64
	ttfbMs     float64
	domLoadMs  float64
	pageLoadMs float64
}

type stubPageRecorder struct {
	mu      sync.Mutex
	records []recordedPageRUM
}

func (s *stubPageRecorder) RecordPageRUM(domain, edge, country string, rttMs, ttfbMs, domLoadMs, pageLoadMs float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, recordedPageRUM{
		domain:     domain,
		edge:       edge,
		country:    country,
		rttMs:      rttMs,
		ttfbMs:     ttfbMs,
		domLoadMs:  domLoadMs,
		pageLoadMs: pageLoadMs,
	})
}

type stubLegacyRecorder struct {
	mu      sync.Mutex
	records []struct {
		edge, country, city string
		lat, tp             float64
	}
}

func (s *stubLegacyRecorder) RecordRUM(edge, country, city string, latencyMs, throughputMbps float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, struct {
		edge, country, city string
		lat, tp             float64
	}{edge, country, city, latencyMs, throughputMbps})
}

func newTestEdgeRUMHandler(t *testing.T, limit int, rec Recorder, pageRec PageRUMRecorder) *Handler {
	t.Helper()
	h, err := NewHandler(Config{
		Geo: &stubEdgeGeo{byIP: map[string][2]string{
			"198.51.100.10": {"AU", "Sydney"},
			"203.0.113.50":  {"DE", "Frankfurt"},
		}},
		Recorder:        rec,
		PageRecorder:    pageRec,
		EdgeID:          "edge-test-1",
		Registry:        prometheus.NewRegistry(),
		RateLimitPerIP:  limit,
		RateLimitWindow: time.Minute,
	})
	if err != nil {
		t.Fatalf("new rum handler: %v", err)
	}
	return h
}

func TestServeEdgeReport_ValidationAndSuccess(t *testing.T) {
	legacy := &stubLegacyRecorder{}
	pageRec := &stubPageRecorder{}
	h := newTestEdgeRUMHandler(t, 10, legacy, pageRec)

	// Method check: GET -> 405 + Allow: POST.
	reqGet := httptest.NewRequest(http.MethodGet, "https://example.com/.edge/probe-report", nil)
	reqGet.RemoteAddr = "198.51.100.10:1234"
	recGet := httptest.NewRecorder()
	h.ServeEdgeReport(recGet, reqGet, "example.com")
	if recGet.Code != http.StatusMethodNotAllowed || recGet.Header().Get("Allow") != "POST" {
		t.Fatalf("GET status=%d Allow=%q, want 405 POST", recGet.Code, recGet.Header().Get("Allow"))
	}

	// Bad payloads rejected with 400.
	badBodies := []struct {
		name string
		body string
	}{
		{name: "invalid json", body: `{bad`},
		{name: "oversized >4KiB", body: `{"rtt_ms":10,"pad":"` + strings.Repeat("a", maxEdgeReportBody+10) + `"}`},
		{name: "negative rtt", body: `{"rtt_ms":-1}`},
		{name: "rtt over 60000", body: `{"rtt_ms":60001}`},
		{name: "ttfb over 60000", body: `{"ttfb_ms":60001}`},
		{name: "dom load over 120000", body: `{"dom_load_ms":120001}`},
		{name: "page load over 120000", body: `{"page_load_ms":120001}`},
		{name: "inf float", body: `{"rtt_ms":1e400}`},
		{name: "all zeros", body: `{"rtt_ms":0,"ttfb_ms":0,"dom_load_ms":0,"page_load_ms":0}`},
	}
	for _, tc := range badBodies {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/probe-report", strings.NewReader(tc.body))
			req.RemoteAddr = "198.51.100.10:1234"
			rec := httptest.NewRecorder()
			h.ServeEdgeReport(rec, req, "example.com")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s: status = %d body=%q, want 400", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// Valid payload uses r.RemoteAddr (ignoring spoofed X-Forwarded-For) and authoritative edgeID/domain.
	reqOK := httptest.NewRequest(http.MethodPost, "https://evil.example.net/.edge/probe-report", strings.NewReader(`{"rtt_ms":18.5,"ttfb_ms":42.2,"dom_load_ms":180,"page_load_ms":390}`))
	reqOK.RemoteAddr = "198.51.100.10:5555"
	reqOK.Header.Set("X-Forwarded-For", "203.0.113.50")
	recOK := httptest.NewRecorder()
	h.ServeEdgeReport(recOK, reqOK, "example.com")

	if recOK.Code != http.StatusNoContent {
		t.Fatalf("valid POST status = %d body=%q, want 204", recOK.Code, recOK.Body.String())
	}
	if recOK.Header().Get("Cache-Control") != "no-store" || recOK.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected headers: %v", recOK.Header())
	}
	if len(pageRec.records) != 1 {
		t.Fatalf("expected 1 page RUM record, got %d", len(pageRec.records))
	}
	got := pageRec.records[0]
	if got.domain != "example.com" || got.edge != "edge-test-1" || got.country != "AU" || got.rttMs != 18.5 || got.ttfbMs != 42.2 || got.domLoadMs != 180 || got.pageLoadMs != 390 {
		t.Fatalf("unexpected page RUM record: %+v", got)
	}
	if len(legacy.records) != 1 || legacy.records[0].country != "AU" || legacy.records[0].edge != "edge-test-1" || legacy.records[0].lat != 18.5 {
		t.Fatalf("unexpected legacy RUM record: %+v", legacy.records)
	}
}

func TestServeEdgeReport_RateLimitAndSetPageRecorder(t *testing.T) {
	h := newTestEdgeRUMHandler(t, 1, nil, nil)
	alt := &stubPageRecorder{}
	h.SetPageRecorder(alt)

	req1 := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/probe-report", strings.NewReader(`{"rtt_ms":10}`))
	req1.RemoteAddr = "198.51.100.10:1234"
	rec1 := httptest.NewRecorder()
	h.ServeEdgeReport(rec1, req1, "example.com")
	if rec1.Code != http.StatusNoContent {
		t.Fatalf("first POST status = %d, want 204", rec1.Code)
	}
	if len(alt.records) != 1 {
		t.Fatalf("expected SetPageRecorder receiver to get 1 record, got %d", len(alt.records))
	}

	req2 := httptest.NewRequest(http.MethodPost, "https://example.com/.edge/probe-report", strings.NewReader(`{"rtt_ms":10}`))
	req2.RemoteAddr = "198.51.100.10:1234"
	rec2 := httptest.NewRecorder()
	h.ServeEdgeReport(rec2, req2, "example.com")
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second POST status = %d, want 429", rec2.Code)
	}
}
