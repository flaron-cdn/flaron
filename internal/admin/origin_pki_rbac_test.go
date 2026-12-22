package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/originpki"
	"google.golang.org/protobuf/proto"
)

func TestOriginPKI_RBACAndIsolation(t *testing.T) {
	const secret = "admin-test-secret-0123456789abcdef"
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer, admin.WithOriginPKISecret(secret))
	store.SetOrigin(&pb.OriginServer{Name: "origin-a", Address: "198.51.100.1", Port: 443, Tls: true})
	store.SetOrigin(&pb.OriginServer{Name: "origin-b", Address: "198.51.100.2", Port: 443, Tls: true})
	store.SetDomain(&pb.DomainConfig{Domain: "a.example.com", Origin: "origin-a"})

	routes := h.Routes()

	readAuth := &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
		KeyID:          "k-read",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ},
	}
	writeAuth := &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
		KeyID:          "k-write",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE},
	}
	manageAuth := &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
		KeyID:          "k-manage",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE, pb.APIKeyScope_SCOPE_MANAGE},
	}

	// 1. Edge CIDRs readable with read scope.
	if rec := doRequest(t, routes, http.MethodGet, "/api/v1/edges/cidrs", "", readAuth); rec.Code != http.StatusOK {
		t.Fatalf("read key should access edges/cidrs, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Write-only key MUST get 403 on origin-cert mint, pinned-cas, tunnel-tokens, acme-eab, mtls rotate.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/origins/origin-a/origin-cert"},
		{http.MethodPost, "/api/v1/origins/origin-a/pinned-cas"},
		{http.MethodPost, "/api/v1/origins/origin-a/mtls-ca/rotate"},
		{http.MethodPost, "/api/v1/origins/origin-a/acme-eab"},
		{http.MethodPost, "/api/v1/origins/origin-a/tunnel-tokens"},
	} {
		if rec := doRequest(t, routes, tc.method, tc.path, "{}", writeAuth); rec.Code != http.StatusForbidden {
			t.Fatalf("write key expected 403 on %s %s, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// 3. Manage key CAN mint origin cert, rotate per-origin mTLS, create EAB, create tunnel token, pin scoped CA.
	if rec := doRequest(t, routes, http.MethodPost, "/api/v1/origins/origin-a/origin-cert", `{"sans":["a.example.com"],"ttl_days":30}`, manageAuth); rec.Code != http.StatusCreated {
		t.Fatalf("manage key should mint origin cert, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doRequest(t, routes, http.MethodPost, "/api/v1/origins/origin-a/mtls-ca/rotate", "", manageAuth); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("manage key should init/rotate per-origin mtls ca, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doRequest(t, routes, http.MethodPost, "/api/v1/origins/origin-a/acme-eab", `{"label":"caddy"}`, manageAuth); rec.Code != http.StatusCreated {
		t.Fatalf("manage key should create acme eab, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doRequest(t, routes, http.MethodPost, "/api/v1/origins/origin-a/tunnel-tokens", `{"label":"main"}`, manageAuth); rec.Code != http.StatusCreated {
		t.Fatalf("manage key should create tunnel token, got %d: %s", rec.Code, rec.Body.String())
	}

	// Scoped CA pinned to origin-a cannot be attached to origin-b.
	caA, err := originpki.GenerateCA(originpki.KindOriginCA, "", "Origin A Private", secret)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	bodyBytes, _ := json.Marshal(map[string]any{"name": "A CA", "pem": caA.CertPem})
	pinRec := doRequest(t, routes, http.MethodPost, "/api/v1/origins/origin-a/pinned-cas", string(bodyBytes), manageAuth)
	if pinRec.Code != http.StatusCreated {
		t.Fatalf("manage key should pin scoped ca to origin-a, got %d: %s", pinRec.Code, pinRec.Body.String())
	}
	var pinned admin.TrustedOriginCAResponse
	_ = json.Unmarshal(pinRec.Body.Bytes(), &pinned)
	if pinned.ScopedOrigin != "origin-a" {
		t.Fatalf("expected scoped_origin=origin-a, got %q", pinned.ScopedOrigin)
	}
	// Apply the proposed TRUSTED_CA_ADD entry to mock store so origin-b sees it.
	proposer.mu.Lock()
	for _, entry := range proposer.entries {
		if entry.Type == pb.EntryType_TRUSTED_CA_ADD {
			var ca pb.TrustedOriginCA
			if err := proto.Unmarshal(entry.Payload, &ca); err == nil {
				store.SetTrustedOriginCA(&ca)
			}
		}
	}
	proposer.mu.Unlock()

	crossBody, _ := json.Marshal(map[string]any{
		"address":         "198.51.100.2",
		"port":            443,
		"tls":             true,
		"ca_trust_policy": "pinned_only",
		"trusted_ca_ids":  []string{pinned.ID},
	})
	crossRec := doRequest(t, routes, http.MethodPut, "/api/v1/origins/origin-b", string(crossBody), manageAuth)
	if crossRec.Code != http.StatusBadRequest {
		t.Fatalf("cross-origin reuse of scoped CA must fail with 400, got %d: %s", crossRec.Code, crossRec.Body.String())
	}

	// 4. Manage key CANNOT rotate cluster-wide Origin CA / cluster mTLS CA or create global CA.
	for _, path := range []string{"/api/v1/origin-ca/rotate", "/api/v1/origin-mtls/ca/rotate", "/api/v1/origin-cas"} {
		if rec := doRequest(t, routes, http.MethodPost, path, "{}", manageAuth); rec.Code != http.StatusForbidden {
			t.Fatalf("manage key expected 403 on cluster-wide POST %s, got %d", path, rec.Code)
		}
	}
}
