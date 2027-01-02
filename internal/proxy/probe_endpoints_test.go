package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/probe"
	"github.com/flaron-cdn/flaron/internal/rum"
	"github.com/prometheus/client_golang/prometheus"
)

type stubProxyPageRUM struct {
	lastDomain string
	lastEdge   string
	lastRTT    float64
	calls      int
}

func (s *stubProxyPageRUM) RecordPageRUM(domain, edge, _ string, rttMs, _, _, _ float64) {
	s.calls++
	s.lastDomain = domain
	s.lastEdge = edge
	s.lastRTT = rttMs
}

func TestProbeEndpointsMiddleware(t *testing.T) {
	st := config.NewStore()
	st.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "198.51.100.1:443"})
	st.SetDomain(&pb.DomainConfig{Domain: "*.sub.example.com", Origin: "198.51.100.2:443", Wildcard: true})

	pageRec := &stubProxyPageRUM{}
	rumHandler, err := rum.NewHandler(rum.Config{
		PageRecorder:    pageRec,
		EdgeID:          "edge-syd-1",
		Registry:        prometheus.NewRegistry(),
		RateLimitPerIP:  10,
		RateLimitWindow: time.Minute,
	})
	if err != nil {
		t.Fatalf("new rum handler: %v", err)
	}

	var gate atomic.Bool
	gate.Store(true)

	h := ProbeEndpointsMiddleware(st, "edge-syd-1", &gate, rumHandler, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))

	// Unrelated path passes through untouched.
	reqPass := httptest.NewRequest(http.MethodGet, "https://example.com/hello", nil)
	recPass := httptest.NewRecorder()
	h.ServeHTTP(recPass, reqPass)
	if recPass.Code != http.StatusTeapot {
		t.Fatalf("passthrough status = %d, want 418", recPass.Code)
	}

	// Unknown host returns 404 for all probe endpoints.
	for _, p := range []string{probe.EndpointProbeJS, probe.EndpointPing, probe.EndpointProbeReport} {
		req := httptest.NewRequest(http.MethodGet, "https://unknown.example.net"+p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unknown host %s status = %d, want 404", p, rec.Code)
		}
	}

	// /.edge/probe.js GET, HEAD, and 405.
	reqJS := httptest.NewRequest(http.MethodGet, "https://example.com"+probe.EndpointProbeJS, nil)
	recJS := httptest.NewRecorder()
	h.ServeHTTP(recJS, reqJS)
	if recJS.Code != http.StatusOK ||
		recJS.Header().Get("Content-Type") != probe.ScriptContentType ||
		recJS.Header().Get("Cache-Control") != "public, max-age=3600" ||
		recJS.Header().Get("X-Content-Type-Options") != "nosniff" ||
		recJS.Body.Len() == 0 {
		t.Fatalf("probe.js GET unexpected response: code=%d hdr=%v len=%d", recJS.Code, recJS.Header(), recJS.Body.Len())
	}

	reqJSHead := httptest.NewRequest(http.MethodHead, "https://example.com"+probe.EndpointProbeJS, nil)
	recJSHead := httptest.NewRecorder()
	h.ServeHTTP(recJSHead, reqJSHead)
	if recJSHead.Code != http.StatusOK || recJSHead.Body.Len() != 0 {
		t.Fatalf("probe.js HEAD unexpected response: code=%d len=%d", recJSHead.Code, recJSHead.Body.Len())
	}

	reqJSPost := httptest.NewRequest(http.MethodPost, "https://example.com"+probe.EndpointProbeJS, nil)
	recJSPost := httptest.NewRecorder()
	h.ServeHTTP(recJSPost, reqJSPost)
	if recJSPost.Code != http.StatusMethodNotAllowed || recJSPost.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("probe.js POST status=%d Allow=%q, want 405 GET, HEAD", recJSPost.Code, recJSPost.Header().Get("Allow"))
	}

	// /.edge/ping HEAD and 405.
	reqPing := httptest.NewRequest(http.MethodHead, "https://example.com"+probe.EndpointPing, nil)
	reqPing.RemoteAddr = "198.51.100.20:1234"
	recPing := httptest.NewRecorder()
	h.ServeHTTP(recPing, reqPing)
	if recPing.Code != http.StatusNoContent ||
		recPing.Header().Get("Cache-Control") != "no-store" ||
		recPing.Header().Get("Timing-Allow-Origin") != "*" ||
		recPing.Header().Get("X-Flaron-Edge") != "edge-syd-1" ||
		recPing.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("ping HEAD unexpected response: code=%d hdr=%v", recPing.Code, recPing.Header())
	}

	reqPingPost := httptest.NewRequest(http.MethodPost, "https://example.com"+probe.EndpointPing, nil)
	reqPingPost.RemoteAddr = "198.51.100.20:1234"
	recPingPost := httptest.NewRecorder()
	h.ServeHTTP(recPingPost, reqPingPost)
	if recPingPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("ping POST status=%d, want 405", recPingPost.Code)
	}

	// /.edge/probe-report forwards with canonical wildcard domain when gate is open.
	reqRep := httptest.NewRequest(http.MethodPost, "https://a.sub.example.com"+probe.EndpointProbeReport, strings.NewReader(`{"rtt_ms":14.2}`))
	reqRep.RemoteAddr = "198.51.100.21:1234"
	recRep := httptest.NewRecorder()
	h.ServeHTTP(recRep, reqRep)
	if recRep.Code != http.StatusNoContent {
		t.Fatalf("probe-report POST status=%d body=%q, want 204", recRep.Code, recRep.Body.String())
	}
	if pageRec.calls != 1 || pageRec.lastDomain != "*.sub.example.com" || pageRec.lastEdge != "edge-syd-1" || pageRec.lastRTT != 14.2 {
		t.Fatalf("unexpected recorded RUM: %+v", pageRec)
	}

	// Gate closed returns 404.
	gate.Store(false)
	reqClosed := httptest.NewRequest(http.MethodPost, "https://example.com"+probe.EndpointProbeReport, strings.NewReader(`{"rtt_ms":14.2}`))
	reqClosed.RemoteAddr = "198.51.100.21:1234"
	recClosed := httptest.NewRecorder()
	h.ServeHTTP(recClosed, reqClosed)
	if recClosed.Code != http.StatusNotFound {
		t.Fatalf("probe-report with closed gate status=%d, want 404", recClosed.Code)
	}
}
