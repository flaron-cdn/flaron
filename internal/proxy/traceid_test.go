package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/flaron-cdn/flaron/internal/proxy"
)

func TestTraceID_GeneratesWhenMissing(t *testing.T) {
	var captured string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r.Header.Get("X-Trace-ID")
		w.WriteHeader(http.StatusOK)
	})

	handler := proxy.TraceID(inner)
	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if captured == "" {
		t.Fatal("expected X-Trace-ID to be set on request")
	}
	if len(captured) != 32 {
		t.Fatalf("expected 32-char hex trace ID, got %d chars: %q", len(captured), captured)
	}

	respID := w.Header().Get("X-Trace-ID")
	if respID != captured {
		t.Fatalf("response X-Trace-ID %q != request X-Trace-ID %q", respID, captured)
	}
}

func TestTraceID_PreservesExisting(t *testing.T) {
	existing := "abc123def456"
	var captured string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r.Header.Get("X-Trace-ID")
		w.WriteHeader(http.StatusOK)
	})

	handler := proxy.TraceID(inner)
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Trace-ID", existing)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if captured != existing {
		t.Fatalf("expected preserved trace ID %q, got %q", existing, captured)
	}

	respID := w.Header().Get("X-Trace-ID")
	if respID != existing {
		t.Fatalf("response X-Trace-ID should be %q, got %q", existing, respID)
	}
}

func TestTraceID_UniquePerRequest(t *testing.T) {
	ids := make(map[string]struct{}, 100)
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ids[r.Header.Get("X-Trace-ID")] = struct{}{}
	})

	handler := proxy.TraceID(inner)
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest("GET", "/", nil)
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	if len(ids) != 100 {
		t.Fatalf("expected 100 unique trace IDs, got %d", len(ids))
	}
}
