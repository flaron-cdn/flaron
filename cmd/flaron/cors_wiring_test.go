package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/cors"
	"github.com/flaron-cdn/flaron/internal/shield"
)

func TestCORSPipeline_PreflightLearningAndShield418Injection(t *testing.T) {
	const testDomain = "api.example.com"
	const originURL = "https://app.example.com"

	cfgStore := config.NewStore()
	cfgStore.SetDomain(&pb.DomainConfig{
		Domain: testDomain,
		Shield: &pb.ShieldConfig{
			Enabled: true,
			Mode:    "enforce",
			Pow: &pb.ShieldPoWConfig{
				Enabled:              true,
				Difficulty:           16,
				ChallengeHttpCode:    http.StatusTeapot,
				ChallengeBeforeCache: true,
			},
		},
		CorsPolicy: &pb.DomainCORSPolicy{
			Enabled:      true,
			LearningMode: true,
			Rules: []*pb.CORSRule{
				{
					Id:                 "api-cors",
					PathPrefix:         "/api/",
					AllowOrigins:       []string{originURL},
					AllowMethods:       []string{"GET", "POST"},
					AllowHeaders:       []string{"Authorization", "Content-Type"},
					AllowCredentials:   true,
					MaxAgeSeconds:      600,
					HandlePreflight:    true,
					InjectOnEdgeErrors: true,
				},
			},
		},
	})

	shieldStore := shield.NewStore()
	dc, _ := cfgStore.GetDomain(testDomain)
	shieldStore.Sync(testDomain, dc.Shield)
	shieldMW := shield.New(shield.Config{
		Store:         shieldStore,
		Themes:        shield.MustNewThemeManager(),
		ClusterSecret: deriveKey("cors-wiring-test-secret", "shield"),
		Logger:        slog.Default(),
	})

	learner := cors.NewLearner("edge-test")
	provider := &storeCORSPolicyProvider{store: cfgStore}
	corsMW := cors.NewMiddleware(provider, learner)

	originCalls := 0
	terminal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls++
		if r.Method == http.MethodOptions && r.URL.Path == "/learn/v2/items" {
			w.Header().Set("Access-Control-Allow-Origin", originURL)
			w.Header().Set("Access-Control-Allow-Methods", "GET, DELETE")
			w.Header().Set("Access-Control-Allow-Headers", "X-Custom")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Max-Age", "900")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	handler := buildEdgePipelineWithTor(
		nil, nil, nil,
		corsMW,
		nil, nil, nil, nil,
		shieldMW,
		nil, nil, nil, nil, nil, nil,
		nil, false,
		terminal,
		slog.Default(),
	)

	// 1. Preflight OPTIONS handled at edge (204) before Shield and origin
	reqPre := httptest.NewRequest(http.MethodOptions, "https://"+testDomain+"/api/items", nil)
	reqPre.Host = testDomain
	reqPre.RemoteAddr = "198.51.100.10:1234"
	reqPre.Header.Set("Origin", originURL)
	reqPre.Header.Set("Access-Control-Request-Method", "POST")
	reqPre.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type")
	recPre := httptest.NewRecorder()
	handler.ServeHTTP(recPre, reqPre)

	if recPre.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", recPre.Code)
	}
	if recPre.Header().Get("X-Flaron-CORS") != "edge-preflight" {
		t.Fatalf("X-Flaron-CORS = %q, want edge-preflight", recPre.Header().Get("X-Flaron-CORS"))
	}
	if originCalls != 0 {
		t.Fatalf("originCalls = %d, want 0 for edge preflight", originCalls)
	}

	// 2. Shield PoW 418 response receives CORS headers injected by outer CORS stage
	req418 := httptest.NewRequest(http.MethodGet, "https://"+testDomain+"/api/items", nil)
	req418.Host = testDomain
	req418.RemoteAddr = "198.51.100.11:1234"
	req418.Header.Set("Accept", "text/html")
	req418.Header.Set("User-Agent", "Mozilla/5.0 Chrome/125.0")
	req418.Header.Set("Origin", originURL)
	rec418 := httptest.NewRecorder()
	handler.ServeHTTP(rec418, req418)

	if rec418.Code != http.StatusTeapot {
		t.Fatalf("shield challenge status = %d, want 418", rec418.Code)
	}
	if rec418.Header().Get("Access-Control-Allow-Origin") != originURL {
		t.Fatalf("418 ACAO = %q, want %q", rec418.Header().Get("Access-Control-Allow-Origin"), originURL)
	}
	if rec418.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("418 ACAC = %q, want true", rec418.Header().Get("Access-Control-Allow-Credentials"))
	}
	if !strings.Contains(strings.ToLower(strings.Join(rec418.Header().Values("Vary"), ",")), "origin") {
		t.Fatalf("418 Vary missing Origin: %v", rec418.Header().Values("Vary"))
	}

	// 3. Learning mode records origin OPTIONS response when no edge rule handles preflight
	reqLearn := httptest.NewRequest(http.MethodOptions, "https://"+testDomain+"/learn/v2/items", nil)
	reqLearn.Host = testDomain
	reqLearn.RemoteAddr = "198.51.100.12:1234"
	reqLearn.Header.Set("Origin", originURL)
	reqLearn.Header.Set("Access-Control-Request-Method", "GET")
	// Use a clean pipeline without Shield challenge so OPTIONS reaches terminal origin
	learnHandler := buildEdgePipelineWithTor(
		nil, nil, nil,
		corsMW,
		nil, nil, nil, nil, nil,
		nil, nil, nil, nil, nil, nil,
		nil, false,
		terminal,
		slog.Default(),
	)
	recLearn := httptest.NewRecorder()
	learnHandler.ServeHTTP(recLearn, reqLearn)
	if recLearn.Code != http.StatusNoContent {
		t.Fatalf("learn OPTIONS status = %d, want 204", recLearn.Code)
	}

	// 4. Internal mTLS GET /internal/cors/learned returns learned observation
	getH := newInternalCORSLearnedHandler(learner)
	recGet := httptest.NewRecorder()
	getH.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, internalCORSLearnedPath+"?domain="+testDomain, nil))
	if recGet.Code != http.StatusOK {
		t.Fatalf("internal GET status = %d, want 200", recGet.Code)
	}
	var payload internalCORSLearnedPayload
	if err := json.Unmarshal(recGet.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if len(payload.Observations) != 1 || payload.Observations[0].PathPrefix != "/learn/v2/" {
		t.Fatalf("unexpected learned payload: %+v", payload.Observations)
	}

	// 5. corsFanoutAdapter returns local observations and clears them
	fanout := &corsFanoutAdapter{localNodeID: "edge-test", learner: learner}
	obs, errs := fanout.ListLearnedCORS(context.Background(), testDomain)
	if len(errs) != 0 || len(obs) != 1 {
		t.Fatalf("fanout ListLearnedCORS = (%+v, %+v)", obs, errs)
	}

	// 6. Internal mTLS DELETE /internal/cors/learned clears observations
	delH := newInternalCORSClearHandler(learner)
	recDel := httptest.NewRecorder()
	delH.ServeHTTP(recDel, httptest.NewRequest(http.MethodDelete, internalCORSLearnedPath+"?domain="+testDomain, nil))
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("internal DELETE status = %d, want 204", recDel.Code)
	}
	if remaining := learner.List(testDomain); len(remaining) != 0 {
		t.Fatalf("expected learned observations cleared, got %+v", remaining)
	}

	// 7. Wildcard lookup via storeCORSPolicyProvider
	cfgStore.SetDomain(&pb.DomainConfig{
		Domain:     "*.example.net",
		CorsPolicy: &pb.DomainCORSPolicy{Enabled: true},
	})
	dom, pol, ok := provider.LookupDomainCORSPolicy("sub.example.net")
	if !ok || dom != "*.example.net" || pol == nil || !pol.Enabled {
		t.Fatalf("wildcard lookup = (%q, %+v, %v)", dom, pol, ok)
	}
}
