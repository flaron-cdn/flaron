package health_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/health"
)

type mockRaftChecker struct {
	state    string
	isLeader bool
}

func (m *mockRaftChecker) RaftState() string { return m.state }
func (m *mockRaftChecker) IsLeader() bool    { return m.isLeader }

type mockCertChecker struct {
	certs []health.CertStatus
}

func (m *mockCertChecker) CertStatuses() []health.CertStatus { return m.certs }

type mockUpstreamChecker struct {
	statuses map[string]bool
}

func (m *mockUpstreamChecker) UpstreamStatuses() map[string]bool { return m.statuses }

func TestHealthHandler_ReturnsJSON(t *testing.T) {
	h := health.NewHandler(
		&mockRaftChecker{state: "Leader", isLeader: true},
		&mockCertChecker{},
		&mockUpstreamChecker{statuses: map[string]bool{}},
	)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	ct := rec.Header().Get("Content-Type")
	if ct != "application/json" {
		t.Fatalf("expected application/json, got %q", ct)
	}

	var resp health.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
}

func TestHealthHandler_ReportsRaftState(t *testing.T) {
	tests := []struct {
		name     string
		state    string
		isLeader bool
	}{
		{"leader", "Leader", true},
		{"follower", "Follower", false},
		{"candidate", "Candidate", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := health.NewHandler(
				&mockRaftChecker{state: tc.state, isLeader: tc.isLeader},
				&mockCertChecker{},
				&mockUpstreamChecker{statuses: map[string]bool{}},
			)

			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			var resp health.Response
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}

			if resp.Raft.State != tc.state {
				t.Errorf("expected raft state %q, got %q", tc.state, resp.Raft.State)
			}
			if resp.Raft.IsLeader != tc.isLeader {
				t.Errorf("expected isLeader=%v, got %v", tc.isLeader, resp.Raft.IsLeader)
			}
		})
	}
}

func TestHealthHandler_CertExpiryWarnings(t *testing.T) {
	soon := time.Now().Add(48 * time.Hour)
	far := time.Now().Add(60 * 24 * time.Hour)

	h := health.NewHandler(
		&mockRaftChecker{state: "Leader", isLeader: true},
		&mockCertChecker{certs: []health.CertStatus{
			{Domain: "expiring.example.com", ExpiresAt: soon, DaysUntilExpiry: 2},
			{Domain: "ok.example.com", ExpiresAt: far, DaysUntilExpiry: 60},
		}},
		&mockUpstreamChecker{statuses: map[string]bool{}},
	)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var resp health.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if len(resp.Certs) != 2 {
		t.Fatalf("expected 2 cert statuses, got %d", len(resp.Certs))
	}

	var foundWarning bool
	for _, c := range resp.Certs {
		if c.Domain == "expiring.example.com" && c.Warning {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Error("expected warning for cert expiring in 2 days")
	}
}

func TestHealthHandler_UpstreamHealth(t *testing.T) {
	h := health.NewHandler(
		&mockRaftChecker{state: "Follower", isLeader: false},
		&mockCertChecker{},
		&mockUpstreamChecker{statuses: map[string]bool{
			"origin-a": true,
			"origin-b": false,
		}},
	)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var resp health.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if len(resp.Upstreams) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(resp.Upstreams))
	}

	if resp.Status != "degraded" {
		t.Errorf("expected status 'degraded' when upstream is down, got %q", resp.Status)
	}
}

func TestHealthHandler_HealthyStatus(t *testing.T) {
	h := health.NewHandler(
		&mockRaftChecker{state: "Leader", isLeader: true},
		&mockCertChecker{},
		&mockUpstreamChecker{statuses: map[string]bool{"origin-a": true}},
	)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var resp health.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if resp.Status != "healthy" {
		t.Errorf("expected 'healthy', got %q", resp.Status)
	}
}

func TestHealthHandler_NoUpstreams_Healthy(t *testing.T) {
	h := health.NewHandler(
		&mockRaftChecker{state: "Leader", isLeader: true},
		&mockCertChecker{},
		&mockUpstreamChecker{statuses: map[string]bool{}},
	)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var resp health.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if resp.Status != "healthy" {
		t.Errorf("expected 'healthy' with no upstreams, got %q", resp.Status)
	}
}

func TestHealthHandler_DegradedOnCandidateOrShutdown(t *testing.T) {
	tests := []struct {
		name       string
		state      string
		wantStatus string
	}{
		{"leader is healthy", "Leader", "healthy"},
		{"follower is healthy", "Follower", "healthy"},
		{"candidate is degraded", "Candidate", "degraded"},
		{"shutdown is degraded", "Shutdown", "degraded"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := health.NewHandler(
				&mockRaftChecker{state: tc.state, isLeader: tc.state == "Leader"},
				&mockCertChecker{},
				&mockUpstreamChecker{statuses: map[string]bool{}},
			)

			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			var resp health.Response
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}

			if resp.Status != tc.wantStatus {
				t.Errorf("raft state %q: expected status %q, got %q", tc.state, tc.wantStatus, resp.Status)
			}
		})
	}
}
