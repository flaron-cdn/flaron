package metrics_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

func TestNewCollector_RegistersWithoutError(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := metrics.NewCollector(reg)
	if c == nil {
		t.Fatal("NewCollector returned nil")
	}
}

func TestCollector_GoldenSignalsExist(t *testing.T) {
	reg := prometheus.NewRegistry()
	_ = metrics.NewCollector(reg)

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("failed to gather metrics: %v", err)
	}

	required := map[string]bool{
		"flaron_requests_total":           false,
		"flaron_request_errors_total":     false,
		"flaron_request_duration_seconds": false,
		"flaron_active_connections":       false,
	}

	for _, f := range families {
		if _, ok := required[f.GetName()]; ok {
			required[f.GetName()] = true
		}
	}

	for name, found := range required {
		if !found {
			t.Errorf("required metric %q not registered", name)
		}
	}
}

func TestCollector_SubsystemLabels(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := metrics.NewCollector(reg)

	subsystems := []string{"dns", "proxy", "admin", "raft"}
	for _, sub := range subsystems {
		c.IncRequests(sub)
		c.IncErrors(sub)
		c.ObserveLatency(sub, 0.001)
	}

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("failed to gather: %v", err)
	}

	for _, f := range families {
		if f.GetName() == "flaron_requests_total" {
			found := make(map[string]bool)
			for _, m := range f.GetMetric() {
				for _, lp := range m.GetLabel() {
					if lp.GetName() == "subsystem" {
						found[lp.GetValue()] = true
					}
				}
			}
			for _, sub := range subsystems {
				if !found[sub] {
					t.Errorf("subsystem label %q missing from flaron_requests_total", sub)
				}
			}
		}
	}
}

func TestHandler_ReturnsValidPrometheus(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := metrics.NewCollector(reg)
	c.IncRequests("dns")
	c.ObserveLatency("proxy", 0.05)

	handler := metrics.Handler(reg)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	text := string(body)
	if !strings.Contains(text, "flaron_requests_total") {
		t.Error("response missing flaron_requests_total")
	}
	if !strings.Contains(text, "flaron_request_duration_seconds") {
		t.Error("response missing flaron_request_duration_seconds")
	}
	if !strings.Contains(text, "# HELP") {
		t.Error("response missing # HELP lines (not valid Prometheus format)")
	}
	if !strings.Contains(text, "# TYPE") {
		t.Error("response missing # TYPE lines (not valid Prometheus format)")
	}
}

func TestCollector_SetActiveConnections(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := metrics.NewCollector(reg)

	c.SetActiveConnections("proxy", 42)

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}

	for _, f := range families {
		if f.GetName() == "flaron_active_connections" {
			for _, m := range f.GetMetric() {
				if m.GetGauge().GetValue() == 42 {
					return
				}
			}
		}
	}
	t.Error("active_connections gauge not set to 42")
}

func TestCollector_ShieldMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := metrics.NewCollector(reg)

	c.IncShieldRequests("pass")
	c.IncShieldRequests("drop")
	c.IncShieldRequests("ratelimit")
	c.IncShieldRequests("challenge")
	c.IncShieldRequests("auth_bypass")
	c.IncShieldAuthVerify("valid")
	c.IncShieldAuthVerify("invalid")
	c.IncShieldPoW("issued")
	c.IncShieldPoW("passed")
	c.IncShieldPoW("failed")

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}

	seen := map[string]bool{
		"flaron_shield_requests_total":    false,
		"flaron_shield_auth_verify_total": false,
		"flaron_shield_pow_total":         false,
	}
	for _, f := range families {
		if _, ok := seen[f.GetName()]; ok {
			seen[f.GetName()] = true
		}
	}
	for name, ok := range seen {
		if !ok {
			t.Errorf("expected Shield metric %q to be registered and gathered", name)
		}
	}
}
