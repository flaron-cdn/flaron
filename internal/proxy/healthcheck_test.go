package proxy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/proxy"
)

func TestHealthChecker_HealthyOrigin(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	hc := proxy.NewHealthChecker(proxy.HealthCheckConfig{
		Interval:         50 * time.Millisecond,
		Timeout:          1 * time.Second,
		FailureThreshold: 3,
	})

	hc.AddOrigin("test-origin", origin.URL+"/health")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go hc.Start(ctx)

	time.Sleep(200 * time.Millisecond)

	if !hc.IsHealthy("test-origin") {
		t.Error("expected origin to be healthy")
	}
}

func TestHealthChecker_UnreachableOrigin_UnhealthyAfterThreshold(t *testing.T) {
	hc := proxy.NewHealthChecker(proxy.HealthCheckConfig{
		Interval:         50 * time.Millisecond,
		Timeout:          100 * time.Millisecond,
		FailureThreshold: 3,
	})

	hc.AddOrigin("dead-origin", "http://127.0.0.1:1/health")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go hc.Start(ctx)

	// Wait for at least 3 failed checks + margin
	time.Sleep(400 * time.Millisecond)

	if hc.IsHealthy("dead-origin") {
		t.Error("expected unreachable origin to be unhealthy after threshold")
	}
}

func TestHealthChecker_Recovery(t *testing.T) {
	var healthy atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if healthy.Load() {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer origin.Close()

	hc := proxy.NewHealthChecker(proxy.HealthCheckConfig{
		Interval:         50 * time.Millisecond,
		Timeout:          1 * time.Second,
		FailureThreshold: 2,
	})

	hc.AddOrigin("flaky-origin", origin.URL+"/health")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go hc.Start(ctx)

	// Wait for unhealthy
	time.Sleep(250 * time.Millisecond)
	if hc.IsHealthy("flaky-origin") {
		t.Error("expected origin to be unhealthy while returning 503")
	}

	// Recover
	healthy.Store(true)
	time.Sleep(200 * time.Millisecond)

	if !hc.IsHealthy("flaky-origin") {
		t.Error("expected origin to recover to healthy")
	}
}

func TestHealthChecker_UnknownOrigin_DefaultsHealthy(t *testing.T) {
	hc := proxy.NewHealthChecker(proxy.HealthCheckConfig{
		Interval:         time.Minute,
		Timeout:          time.Second,
		FailureThreshold: 3,
	})

	if !hc.IsHealthy("nonexistent") {
		t.Error("unknown origin should default to healthy")
	}
}

func TestHealthChecker_Statuses(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	hc := proxy.NewHealthChecker(proxy.HealthCheckConfig{
		Interval:         50 * time.Millisecond,
		Timeout:          1 * time.Second,
		FailureThreshold: 3,
	})

	hc.AddOrigin("origin-a", origin.URL+"/health")
	hc.AddOrigin("origin-b", "http://127.0.0.1:1/health")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go hc.Start(ctx)

	time.Sleep(400 * time.Millisecond)

	statuses := hc.Statuses()
	if len(statuses) != 2 {
		t.Fatalf("expected 2 statuses, got %d", len(statuses))
	}

	if !statuses["origin-a"] {
		t.Error("origin-a should be healthy")
	}
	if statuses["origin-b"] {
		t.Error("origin-b should be unhealthy")
	}
}

func TestHealthChecker_StopsOnContextCancel(t *testing.T) {
	hc := proxy.NewHealthChecker(proxy.HealthCheckConfig{
		Interval:         50 * time.Millisecond,
		Timeout:          1 * time.Second,
		FailureThreshold: 3,
	})

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		hc.Start(ctx)
		close(done)
	}()

	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("health checker did not stop after context cancel")
	}
}
