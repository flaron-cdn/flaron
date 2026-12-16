package rum

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

type mockGeo struct {
	results map[string]geoResult
}

type geoResult struct {
	country string
	city    string
}

func (m *mockGeo) Lookup(ip net.IP) (string, string) {
	if r, ok := m.results[ip.String()]; ok {
		return r.country, r.city
	}
	return "XX", "Unknown"
}

type recordedMetric struct {
	Edge           string
	Country        string
	City           string
	LatencyMs      float64
	ThroughputMbps float64
}

type mockRecorder struct {
	records []recordedMetric
}

func (m *mockRecorder) RecordRUM(edge, country, city string, latencyMs, throughputMbps float64) {
	m.records = append(m.records, recordedMetric{
		Edge: edge, Country: country, City: city,
		LatencyMs: latencyMs, ThroughputMbps: throughputMbps,
	})
}

func newTestHandler(t *testing.T, geo GeoResolver, rec Recorder) (*Handler, *prometheus.Registry) {
	t.Helper()
	reg := prometheus.NewRegistry()
	h, err := NewHandler(Config{
		Geo:             geo,
		Recorder:        rec,
		EdgeID:          "syd",
		Registry:        reg,
		RateLimitPerIP:  100,
		RateLimitWindow: time.Second,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h, reg
}

func postBeacon(handler http.Handler, body string, remoteAddr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/probe/report", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func TestHandler_ValidBeacon(t *testing.T) {
	rec := &mockRecorder{}
	geo := &mockGeo{results: map[string]geoResult{
		"1.2.3.4": {country: "AU", city: "Sydney"},
	}}
	h, _ := newTestHandler(t, geo, rec)

	beacon := ProbeReport{
		Results: []EdgeResult{
			{Edge: "syd", LatencyMs: 42.5, ThroughputMbps: 100, Success: true},
			{Edge: "yyz", LatencyMs: 180, ThroughputMbps: 50, Success: true},
		},
	}
	body, _ := json.Marshal(beacon)

	w := postBeacon(h, string(body), "1.2.3.4:12345")

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	if len(rec.records) != 2 {
		t.Fatalf("expected 2 recorded metrics, got %d", len(rec.records))
	}

	if rec.records[0].Edge != "syd" || rec.records[0].Country != "AU" || rec.records[0].LatencyMs != 42.5 {
		t.Errorf("unexpected first record: %+v", rec.records[0])
	}
	if rec.records[1].Edge != "yyz" || rec.records[1].LatencyMs != 180 {
		t.Errorf("unexpected second record: %+v", rec.records[1])
	}
}

func TestHandler_MalformedBeacon(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "empty body", body: ""},
		{name: "invalid json", body: "{not json"},
		{name: "wrong type", body: `{"results": "not an array"}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newTestHandler(t, &mockGeo{results: map[string]geoResult{}}, nil)
			w := postBeacon(h, tc.body, "1.2.3.4:12345")
			if w.Code != http.StatusBadRequest {
				t.Errorf("expected 400, got %d", w.Code)
			}
		})
	}
}

func TestHandler_GeoIPEnrichment(t *testing.T) {
	tests := []struct {
		name            string
		ip              string
		expectedCountry string
		expectedCity    string
	}{
		{name: "known AU IP", ip: "1.2.3.4", expectedCountry: "AU", expectedCity: "Sydney"},
		{name: "known DE IP", ip: "5.6.7.8", expectedCountry: "DE", expectedCity: "Frankfurt"},
		{name: "unknown IP", ip: "9.9.9.9", expectedCountry: "XX", expectedCity: "Unknown"},
	}

	geo := &mockGeo{results: map[string]geoResult{
		"1.2.3.4": {country: "AU", city: "Sydney"},
		"5.6.7.8": {country: "DE", city: "Frankfurt"},
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &mockRecorder{}
			h, _ := newTestHandler(t, geo, rec)

			beacon := ProbeReport{
				Results: []EdgeResult{
					{Edge: "syd", LatencyMs: 10, Success: true},
				},
			}
			body, _ := json.Marshal(beacon)
			w := postBeacon(h, string(body), tc.ip+":12345")

			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", w.Code)
			}
			if len(rec.records) != 1 {
				t.Fatalf("expected 1 record, got %d", len(rec.records))
			}
			if rec.records[0].Country != tc.expectedCountry {
				t.Errorf("expected country %s, got %s", tc.expectedCountry, rec.records[0].Country)
			}
			if rec.records[0].City != tc.expectedCity {
				t.Errorf("expected city %s, got %s", tc.expectedCity, rec.records[0].City)
			}
		})
	}
}

func TestHandler_RateLimit(t *testing.T) {
	geo := &mockGeo{results: map[string]geoResult{}}
	reg := prometheus.NewRegistry()
	h, err := NewHandler(Config{
		Geo:             geo,
		EdgeID:          "syd",
		Registry:        reg,
		RateLimitPerIP:  3,
		RateLimitWindow: time.Second,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	beacon := ProbeReport{
		Results: []EdgeResult{{Edge: "syd", LatencyMs: 10, Success: true}},
	}
	body, _ := json.Marshal(beacon)

	// First 3 requests should succeed
	for i := 0; i < 3; i++ {
		w := postBeacon(h, string(body), "10.0.0.1:12345")
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, w.Code)
		}
	}

	// 4th request from same IP should be rate limited
	w := postBeacon(h, string(body), "10.0.0.1:12345")
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429, got %d", w.Code)
	}

	// Different IP should still succeed
	w = postBeacon(h, string(body), "10.0.0.2:12345")
	if w.Code != http.StatusOK {
		t.Errorf("different IP: expected 200, got %d", w.Code)
	}
}

func TestHandler_PrometheusMetrics(t *testing.T) {
	geo := &mockGeo{results: map[string]geoResult{
		"1.2.3.4": {country: "AU", city: "Sydney"},
	}}
	rec := &mockRecorder{}
	h, reg := newTestHandler(t, geo, rec)

	beacon := ProbeReport{
		Results: []EdgeResult{
			{Edge: "syd", LatencyMs: 42, ThroughputMbps: 100, Success: true},
			{Edge: "syd", LatencyMs: 55, ThroughputMbps: 200, Success: true},
		},
	}
	body, _ := json.Marshal(beacon)
	w := postBeacon(h, string(body), "1.2.3.4:12345")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Gather all metrics from the registry
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}

	metricMap := make(map[string]*dto.MetricFamily, len(families))
	for _, f := range families {
		metricMap[f.GetName()] = f
	}

	// Verify latency histogram exists and has correct count
	latency, ok := metricMap["flaron_rum_latency_ms"]
	if !ok {
		t.Fatal("missing flaron_rum_latency_ms metric")
	}
	if latency.GetType() != dto.MetricType_HISTOGRAM {
		t.Fatalf("expected histogram, got %s", latency.GetType())
	}
	found := false
	for _, m := range latency.GetMetric() {
		if hasLabel(m, "edge", "syd") && hasLabel(m, "country", "AU") {
			if m.GetHistogram().GetSampleCount() != 2 {
				t.Errorf("expected 2 latency samples, got %d", m.GetHistogram().GetSampleCount())
			}
			found = true
		}
	}
	if !found {
		t.Error("no latency metric with edge=syd, country=AU")
	}

	// Verify throughput histogram
	tp, ok := metricMap["flaron_rum_throughput_mbps"]
	if !ok {
		t.Fatal("missing flaron_rum_throughput_mbps metric")
	}
	for _, m := range tp.GetMetric() {
		if hasLabel(m, "edge", "syd") && hasLabel(m, "country", "AU") {
			if m.GetHistogram().GetSampleCount() != 2 {
				t.Errorf("expected 2 throughput samples, got %d", m.GetHistogram().GetSampleCount())
			}
		}
	}

	// Verify reports counter
	reports, ok := metricMap["flaron_rum_reports_total"]
	if !ok {
		t.Fatal("missing flaron_rum_reports_total metric")
	}
	for _, m := range reports.GetMetric() {
		if m.GetCounter().GetValue() != 1 {
			t.Errorf("expected 1 report, got %f", m.GetCounter().GetValue())
		}
	}

	// Verify unique users gauge
	users, ok := metricMap["flaron_rum_unique_users"]
	if !ok {
		t.Fatal("missing flaron_rum_unique_users metric")
	}
	for _, m := range users.GetMetric() {
		if hasLabel(m, "edge", "syd") && hasLabel(m, "country", "AU") {
			if m.GetGauge().GetValue() != 1 {
				t.Errorf("expected 1 unique user, got %f", m.GetGauge().GetValue())
			}
		}
	}
}

func TestHandler_SkipsFailedResults(t *testing.T) {
	rec := &mockRecorder{}
	h, _ := newTestHandler(t, &mockGeo{results: map[string]geoResult{}}, rec)

	beacon := ProbeReport{
		Results: []EdgeResult{
			{Edge: "syd", LatencyMs: 10, Success: false},
			{Edge: "yyz", LatencyMs: 20, Success: true},
		},
	}
	body, _ := json.Marshal(beacon)
	w := postBeacon(h, string(body), "1.2.3.4:12345")

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if len(rec.records) != 1 {
		t.Fatalf("expected 1 recorded (skipping failed), got %d", len(rec.records))
	}
	if rec.records[0].Edge != "yyz" {
		t.Errorf("expected yyz, got %s", rec.records[0].Edge)
	}
}

func TestHandler_MethodNotAllowed(t *testing.T) {
	h, _ := newTestHandler(t, &mockGeo{results: map[string]geoResult{}}, nil)

	req := httptest.NewRequest(http.MethodGet, "/probe/report", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 for GET, got %d", w.Code)
	}
}

func TestHandler_CORS_Preflight(t *testing.T) {
	h, _ := newTestHandler(t, &mockGeo{results: map[string]geoResult{}}, nil)

	req := httptest.NewRequest(http.MethodOptions, "/probe/report", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("expected 204 for OPTIONS, got %d", w.Code)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("missing CORS origin header")
	}
}

func TestHandler_ClientIP_UsesRemoteAddrOnly(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		xRealIP    string
		xff        string
		expectIP   string
	}{
		{name: "from RemoteAddr", remoteAddr: "1.2.3.4:12345", expectIP: "1.2.3.4"},
		{name: "ignores X-Real-IP", remoteAddr: "5.5.5.5:1", xRealIP: "9.9.9.9", expectIP: "5.5.5.5"},
		{name: "ignores X-Forwarded-For", remoteAddr: "6.6.6.6:1", xff: "9.8.7.6, 10.0.0.1", expectIP: "6.6.6.6"},
		{name: "ignores both headers", remoteAddr: "7.7.7.7:1", xRealIP: "1.1.1.1", xff: "2.2.2.2", expectIP: "7.7.7.7"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &mockRecorder{}
			geo := &mockGeo{results: map[string]geoResult{
				tc.expectIP: {country: "TEST", city: "Test"},
			}}
			h, _ := newTestHandler(t, geo, rec)

			beacon := ProbeReport{
				Results: []EdgeResult{{Edge: "syd", LatencyMs: 10, Success: true}},
			}
			body, _ := json.Marshal(beacon)

			req := httptest.NewRequest(http.MethodPost, "/probe/report", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = tc.remoteAddr
			if tc.xRealIP != "" {
				req.Header.Set("X-Real-IP", tc.xRealIP)
			}
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", w.Code)
			}
			if len(rec.records) != 1 {
				t.Fatalf("expected 1 record, got %d", len(rec.records))
			}
			if rec.records[0].Country != "TEST" {
				t.Errorf("expected country TEST (IP %s resolved), got %s", tc.expectIP, rec.records[0].Country)
			}
		})
	}
}

func TestHandler_UniqueUsers_Dedup(t *testing.T) {
	rec := &mockRecorder{}
	geo := &mockGeo{results: map[string]geoResult{
		"1.2.3.4": {country: "AU", city: "Sydney"},
	}}
	h, reg := newTestHandler(t, geo, rec)

	beacon := ProbeReport{
		Results: []EdgeResult{{Edge: "syd", LatencyMs: 10, Success: true}},
	}
	body, _ := json.Marshal(beacon)

	// Send 3 beacons from the same IP
	for i := 0; i < 3; i++ {
		w := postBeacon(h, string(body), "1.2.3.4:12345")
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, w.Code)
		}
	}

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}

	for _, f := range families {
		if f.GetName() == "flaron_rum_unique_users" {
			for _, m := range f.GetMetric() {
				if hasLabel(m, "edge", "syd") && hasLabel(m, "country", "AU") {
					if m.GetGauge().GetValue() != 1 {
						t.Errorf("expected 1 unique user after 3 beacons from same IP, got %f", m.GetGauge().GetValue())
					}
					return
				}
			}
		}
	}
	t.Error("unique users metric not found")
}

func TestHandler_UniqueUsers_PeriodicReset(t *testing.T) {
	rec := &mockRecorder{}
	geo := &mockGeo{results: map[string]geoResult{
		"1.2.3.4": {country: "AU", city: "Sydney"},
	}}
	reg := prometheus.NewRegistry()
	h, err := NewHandler(Config{
		Geo:             geo,
		Recorder:        rec,
		EdgeID:          "syd",
		Registry:        reg,
		RateLimitPerIP:  100,
		RateLimitWindow: time.Second,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	// Override reset TTL to something tiny for testing
	h.SetUniqueResetTTL(50 * time.Millisecond)

	beacon := ProbeReport{
		Results: []EdgeResult{{Edge: "syd", LatencyMs: 10, Success: true}},
	}
	body, _ := json.Marshal(beacon)

	w := postBeacon(h, string(body), "1.2.3.4:12345")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Verify 1 unique user
	h.UniqueIPCount(func(count int) {
		if count != 1 {
			t.Errorf("expected 1 unique IP before reset, got %d", count)
		}
	})

	// Wait for reset window
	time.Sleep(60 * time.Millisecond)

	// Send another beacon — should trigger reset
	w = postBeacon(h, string(body), "1.2.3.4:12345")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// After reset, should still show 1 (re-added after reset)
	h.UniqueIPCount(func(count int) {
		if count != 1 {
			t.Errorf("expected 1 unique IP after reset, got %d", count)
		}
	})
}

func TestHandler_EmptyResults(t *testing.T) {
	rec := &mockRecorder{}
	h, _ := newTestHandler(t, &mockGeo{results: map[string]geoResult{}}, rec)

	beacon := ProbeReport{Results: []EdgeResult{}}
	body, _ := json.Marshal(beacon)
	w := postBeacon(h, string(body), "1.2.3.4:12345")

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for empty results, got %d", w.Code)
	}
	if len(rec.records) != 0 {
		t.Errorf("expected 0 records, got %d", len(rec.records))
	}
}

func TestHandler_HashedIP_NoPII(t *testing.T) {
	ip1 := hashIP("1.2.3.4")
	ip2 := hashIP("1.2.3.4")
	ip3 := hashIP("5.6.7.8")

	if ip1 != ip2 {
		t.Error("same IP should produce same hash")
	}
	if ip1 == ip3 {
		t.Error("different IPs should produce different hashes")
	}
	if ip1 == "1.2.3.4" {
		t.Error("hash should not be the raw IP")
	}
	if len(ip1) < 16 {
		t.Error("hash should be at least 16 bytes")
	}
}

func hasLabel(m *dto.Metric, name, value string) bool {
	for _, l := range m.GetLabel() {
		if l.GetName() == name && l.GetValue() == value {
			return true
		}
	}
	return false
}

// Verify rate limiter window expiry allows requests again
func TestHandler_RateLimit_WindowExpiry(t *testing.T) {
	limiter := newIPRateLimiter(2, 50*time.Millisecond)

	if !limiter.allow("10.0.0.1") {
		t.Fatal("first request should be allowed")
	}
	if !limiter.allow("10.0.0.1") {
		t.Fatal("second request should be allowed")
	}
	if limiter.allow("10.0.0.1") {
		t.Fatal("third request should be denied")
	}

	// Wait for window to expire
	time.Sleep(60 * time.Millisecond)

	if !limiter.allow("10.0.0.1") {
		t.Fatal("request after window expiry should be allowed")
	}
}

// Benchmark the hot path
func BenchmarkHandler_ValidBeacon(b *testing.B) {
	reg := prometheus.NewRegistry()
	h, err := NewHandler(Config{
		Geo:             &mockGeo{results: map[string]geoResult{"1.2.3.4": {country: "AU", city: "Sydney"}}},
		EdgeID:          "syd",
		Registry:        reg,
		RateLimitPerIP:  1000000,
		RateLimitWindow: time.Second,
	})
	if err != nil {
		b.Fatalf("NewHandler: %v", err)
	}

	beacon := ProbeReport{
		Results: []EdgeResult{
			{Edge: "syd", LatencyMs: 42, ThroughputMbps: 100, Success: true},
		},
	}
	body, _ := json.Marshal(beacon)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/probe/report", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = fmt.Sprintf("1.2.3.%d:12345", i%256)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
	}
}
