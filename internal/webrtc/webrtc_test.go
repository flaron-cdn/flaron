package webrtc_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/webrtc"
	pionwebrtc "github.com/pion/webrtc/v4"
)

func newTestSubsystem(t *testing.T) *webrtc.Subsystem {
	t.Helper()
	s, err := webrtc.New(webrtc.Config{
		EdgeID:  "test-edge",
		UDPPort: 0, // OS-assigned port for test isolation
		Logger:  slog.Default(),
	})
	if err != nil {
		t.Fatalf("webrtc.New: %v", err)
	}
	return s
}

func createOffer(t *testing.T) pionwebrtc.SessionDescription {
	t.Helper()
	pc, err := pionwebrtc.NewPeerConnection(pionwebrtc.Configuration{})
	if err != nil {
		t.Fatalf("create client peer connection: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	// DataChannel required to generate a valid SDP with media sections
	_, err = pc.CreateDataChannel("latency", nil)
	if err != nil {
		t.Fatalf("create data channel: %v", err)
	}

	offer, err := pc.CreateOffer(nil)
	if err != nil {
		t.Fatalf("create offer: %v", err)
	}

	return offer
}

func TestSignalingValidOffer(t *testing.T) {
	s := newTestSubsystem(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = s.Start(ctx) }()
	t.Cleanup(func() { cancel() })
	time.Sleep(50 * time.Millisecond) // let UDP listener bind

	offer := createOffer(t)
	body, err := json.Marshal(webrtc.SignalRequest{
		SDP:  offer.SDP,
		Type: offer.Type.String(),
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/webrtc/probe", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	s.SignalingHandler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	var resp webrtc.SignalResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if resp.Type != "answer" {
		t.Errorf("expected type 'answer', got %q", resp.Type)
	}

	if resp.SDP == "" {
		t.Error("expected non-empty SDP in response")
	}
}

func TestSignalingInvalidSDP(t *testing.T) {
	s := newTestSubsystem(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = s.Start(ctx) }()
	t.Cleanup(func() { cancel() })
	time.Sleep(50 * time.Millisecond)

	tests := []struct {
		name string
		body string
		code int
	}{
		{
			name: "garbage JSON",
			body: `not json at all`,
			code: http.StatusBadRequest,
		},
		{
			name: "empty SDP",
			body: `{"sdp":"","type":"offer"}`,
			code: http.StatusBadRequest,
		},
		{
			name: "invalid SDP content",
			body: `{"sdp":"this is not valid SDP","type":"offer"}`,
			code: http.StatusBadRequest,
		},
		{
			name: "wrong method GET",
			body: "",
			code: http.StatusMethodNotAllowed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			method := http.MethodPost
			if tc.name == "wrong method GET" {
				method = http.MethodGet
			}

			req := httptest.NewRequest(method, "/webrtc/probe", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()

			s.SignalingHandler().ServeHTTP(rr, req)

			if rr.Code != tc.code {
				t.Errorf("expected %d, got %d: %s", tc.code, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestHealthEndpoint(t *testing.T) {
	s := newTestSubsystem(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = s.Start(ctx) }()
	t.Cleanup(func() { cancel() })
	time.Sleep(50 * time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/webrtc/health", nil)
	rr := httptest.NewRecorder()

	s.HealthHandler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	var resp map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode health response: %v", err)
	}

	if resp["status"] != "ok" {
		t.Errorf("expected status 'ok', got %v", resp["status"])
	}
	if resp["edge"] != "test-edge" {
		t.Errorf("expected edge 'test-edge', got %v", resp["edge"])
	}
	if _, ok := resp["active"]; !ok {
		t.Error("expected 'active' field in health response")
	}
	if _, ok := resp["total"]; !ok {
		t.Error("expected 'total' field in health response")
	}
}

func TestHealthAfterProbe(t *testing.T) {
	s := newTestSubsystem(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = s.Start(ctx) }()
	t.Cleanup(func() { cancel() })
	time.Sleep(50 * time.Millisecond)

	// Make a probe request to increment counters
	offer := createOffer(t)
	body, _ := json.Marshal(webrtc.SignalRequest{
		SDP:  offer.SDP,
		Type: offer.Type.String(),
	})

	probeReq := httptest.NewRequest(http.MethodPost, "/webrtc/probe", strings.NewReader(string(body)))
	probeReq.Header.Set("Content-Type", "application/json")
	probeRR := httptest.NewRecorder()
	s.SignalingHandler().ServeHTTP(probeRR, probeReq)

	if probeRR.Code != http.StatusOK {
		t.Fatalf("probe failed: %d", probeRR.Code)
	}

	// Check health shows the probe
	healthReq := httptest.NewRequest(http.MethodGet, "/webrtc/health", nil)
	healthRR := httptest.NewRecorder()
	s.HealthHandler().ServeHTTP(healthRR, healthReq)

	var resp map[string]any
	if err := json.NewDecoder(healthRR.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}

	total, ok := resp["total"].(float64)
	if !ok || total < 1 {
		t.Errorf("expected total >= 1, got %v", resp["total"])
	}
}

func TestGracefulShutdown(t *testing.T) {
	s := newTestSubsystem(t)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- s.Start(ctx)
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return within 5s after context cancellation")
	}
}

func TestConnectionTimeout(t *testing.T) {
	// Use a short timeout for testing
	s, err := webrtc.New(webrtc.Config{
		EdgeID:            "test-edge",
		UDPPort:           0,
		Logger:            slog.Default(),
		ConnectionTimeout: 500 * time.Millisecond, // short for testing
	})
	if err != nil {
		t.Fatalf("webrtc.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = s.Start(ctx) }()
	time.Sleep(50 * time.Millisecond)

	offer := createOffer(t)
	body, _ := json.Marshal(webrtc.SignalRequest{
		SDP:  offer.SDP,
		Type: offer.Type.String(),
	})

	req := httptest.NewRequest(http.MethodPost, "/webrtc/probe", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	s.SignalingHandler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	// After the short timeout, active connections should drop back to 0
	var active int64
	deadline := time.After(3 * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-deadline:
			t.Fatalf("active connections did not reach 0 within deadline (still %d)", active)
		case <-ticker.C:
			active = s.ActiveConnections()
			if active == 0 {
				return
			}
		}
	}
}

func TestCORSHeaders(t *testing.T) {
	s := newTestSubsystem(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = s.Start(ctx) }()
	t.Cleanup(func() { cancel() })
	time.Sleep(50 * time.Millisecond)

	// OPTIONS preflight
	req := httptest.NewRequest(http.MethodOptions, "/webrtc/probe", nil)
	rr := httptest.NewRecorder()
	s.SignalingHandler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("OPTIONS expected 200, got %d", rr.Code)
	}

	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("expected CORS origin '*', got %q", got)
	}
	if got := rr.Header().Get("Access-Control-Allow-Methods"); got != "POST, OPTIONS" {
		t.Errorf("expected CORS methods 'POST, OPTIONS', got %q", got)
	}
}

func TestConcurrentProbes(t *testing.T) {
	s := newTestSubsystem(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = s.Start(ctx) }()
	time.Sleep(50 * time.Millisecond)

	const concurrency = 5
	var successes atomic.Int32

	done := make(chan struct{}, concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer func() { done <- struct{}{} }()

			offer := createOffer(t)
			body, _ := json.Marshal(webrtc.SignalRequest{
				SDP:  offer.SDP,
				Type: offer.Type.String(),
			})

			req := httptest.NewRequest(http.MethodPost, "/webrtc/probe", strings.NewReader(string(body)))
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			s.SignalingHandler().ServeHTTP(rr, req)

			if rr.Code == http.StatusOK {
				successes.Add(1)
			}
		}()
	}

	for i := 0; i < concurrency; i++ {
		<-done
	}

	if got := successes.Load(); got != concurrency {
		t.Errorf("expected %d successful probes, got %d", concurrency, got)
	}
}

func TestSignalingBodySizeLimit(t *testing.T) {
	s := newTestSubsystem(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = s.Start(ctx) }()
	time.Sleep(50 * time.Millisecond)

	// Send a body larger than 64KB
	largeBody := strings.Repeat("X", 128<<10)
	req := httptest.NewRequest(http.MethodPost, "/webrtc/probe", strings.NewReader(largeBody))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	s.SignalingHandler().ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for oversized body, got %d", rr.Code)
	}
}
