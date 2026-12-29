package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestDomains_ACMEChallengeModeValidationAndTrigger(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	triggers := 0
	admin.WithCertCheckTrigger(func() { triggers++ })(h)
	routes := h.Routes()

	store.SetOrigin(&pb.OriginServer{Name: "app", Address: "198.51.100.10", Port: 443, Tls: true})
	store.SetDomain(&pb.DomainConfig{Domain: "site.example.org", Origin: "app"})
	store.SetDomain(&pb.DomainConfig{Domain: "*.wild.example.org", Origin: "app", Wildcard: true})

	// Valid http01 triggers immediate cert check.
	w := doRequest(t, routes, http.MethodPut, "/api/v1/domains/site.example.org", `{"origin":"app","acme_challenge_mode":"http01"}`, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("http01 update status = %d: %s", w.Code, w.Body.String())
	}
	var resp admin.DomainResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.AcmeChallengeMode != "http01" {
		t.Fatalf("AcmeChallengeMode = %q, want http01", resp.AcmeChallengeMode)
	}
	if triggers != 1 {
		t.Fatalf("expected certCheckTrigger to fire once, got %d", triggers)
	}

	// Mirror committed state into store (mock proposer does not mutate store).
	store.SetDomain(&pb.DomainConfig{Domain: "site.example.org", Origin: "app", AcmeChallengeMode: "http01"})

	// Saving again with same mode does not re-trigger.
	w = doRequest(t, routes, http.MethodPut, "/api/v1/domains/site.example.org", `{"origin":"app","acme_challenge_mode":"http01"}`, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("repeat update status = %d: %s", w.Code, w.Body.String())
	}
	if triggers != 1 {
		t.Fatalf("expected certCheckTrigger to stay at 1, got %d", triggers)
	}

	// Auto normalizes to empty string and triggers.
	w = doRequest(t, routes, http.MethodPut, "/api/v1/domains/site.example.org", `{"origin":"app","acme_challenge_mode":"auto"}`, adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("auto update status = %d: %s", w.Code, w.Body.String())
	}
	resp = admin.DomainResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode auto response: %v", err)
	}
	if resp.AcmeChallengeMode != "" {
		t.Fatalf("auto should normalize to empty, got %q", resp.AcmeChallengeMode)
	}
	if triggers != 2 {
		t.Fatalf("expected certCheckTrigger to fire on change back to auto, got %d", triggers)
	}

	// Wildcard + http01 must be rejected with 400.
	w = doRequest(t, routes, http.MethodPut, "/api/v1/domains/*.wild.example.org", `{"origin":"app","acme_challenge_mode":"http01"}`, adminAuth())
	if w.Code != http.StatusBadRequest {
		t.Fatalf("wildcard+http01 status = %d, want 400: %s", w.Code, w.Body.String())
	}

	// Unknown challenge mode must be rejected with 400.
	w = doRequest(t, routes, http.MethodPut, "/api/v1/domains/site.example.org", `{"origin":"app","acme_challenge_mode":"bogus"}`, adminAuth())
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bogus mode status = %d, want 400: %s", w.Code, w.Body.String())
	}
}
