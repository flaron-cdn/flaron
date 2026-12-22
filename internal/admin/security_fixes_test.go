package admin_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/aurora"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
)

type mockOriginCAFanout struct {
	mu       sync.Mutex
	rejected []admin.RejectedOriginCAEntry
	peerErrs []admin.OriginCAPeerError
	cleared  []string
}

func (m *mockOriginCAFanout) QueryRejectedOriginCAs(_ context.Context) ([]admin.RejectedOriginCAEntry, []admin.OriginCAPeerError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]admin.RejectedOriginCAEntry(nil), m.rejected...)
	errs := append([]admin.OriginCAPeerError(nil), m.peerErrs...)
	return out, errs
}

func (m *mockOriginCAFanout) ClearRejectedOriginCA(_ context.Context, fp string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleared = append(m.cleared, fp)
}

func generateTestCAPEM(t *testing.T, cn string, notAfter time.Time) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	sum := sha256.Sum256(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(pemBytes), hex.EncodeToString(sum[:])
}

// --- Trusted Origin CAs & Observed Rejected Issuers ---

func TestOriginCAs_CRUDAndPromoteRejected(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}

	caPEM, caFP := generateTestCAPEM(t, "Internal Origin Root CA", time.Now().Add(365*24*time.Hour))
	rejPEM, rejFP := generateTestCAPEM(t, "Edge Observed Private CA", time.Now().Add(30*24*time.Hour))
	expiredPEM, _ := generateTestCAPEM(t, "Expired CA", time.Now().Add(-time.Hour))

	fanout := &mockOriginCAFanout{
		rejected: []admin.RejectedOriginCAEntry{
			{
				SHA256Fingerprint: rejFP,
				Subject:           "CN=Edge Observed Private CA",
				Issuer:            "CN=Edge Observed Private CA",
				IsCA:              true,
				PEM:               rejPEM,
				OriginHost:        "10.0.0.5:443",
				SNI:               "app.example.com",
				ErrorReason:       "unknown authority",
				Mode:              "permissive_warning",
				HitCount:          12,
				NodeIDs:           []string{"edge-syd"},
			},
		},
		peerErrs: []admin.OriginCAPeerError{{NodeID: "edge-fra", Error: "timeout"}},
	}

	h := admin.NewHandler(store, proposer,
		admin.WithOriginTLSInsecure(true),
		admin.WithOriginCAFanout(fanout),
	)
	routes := h.Routes()

	// Operator forbidden
	if w := doRequest(t, routes, "GET", "/api/v1/origin-cas", "", operatorAuth("example.com")); w.Code != http.StatusForbidden {
		t.Fatalf("operator GET origin-cas: want 403, got %d", w.Code)
	}

	// POST invalid / expired PEM rejected
	if w := doRequest(t, routes, "POST", "/api/v1/origin-cas", `{"pem":"not-a-pem"}`, adminAuth()); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid pem: want 400, got %d", w.Code)
	}
	expPayload, _ := json.Marshal(admin.CreateTrustedOriginCARequest{PEM: expiredPEM})
	if w := doRequest(t, routes, "POST", "/api/v1/origin-cas", string(expPayload), adminAuth()); w.Code != http.StatusBadRequest {
		t.Fatalf("expired pem: want 400, got %d", w.Code)
	}

	// POST valid PEM -> 201 Created + TRUSTED_CA_ADD
	createPayload, _ := json.Marshal(admin.CreateTrustedOriginCARequest{PEM: caPEM})
	wCreate := doRequest(t, routes, "POST", "/api/v1/origin-cas", string(createPayload), adminAuth())
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST origin-cas: want 201, got %d: %s", wCreate.Code, wCreate.Body.String())
	}
	var created admin.TrustedOriginCAResponse
	_ = json.Unmarshal(wCreate.Body.Bytes(), &created)
	if created.Name != "Internal Origin Root CA" || created.SHA256Fingerprint != caFP {
		t.Errorf("unexpected created CA: %+v", created)
	}

	// Persist in store and verify duplicate fingerprint returns 409
	store.SetTrustedOriginCA(&pb.TrustedOriginCA{
		Id:                created.ID,
		Name:              created.Name,
		Pem:               created.PEM,
		Sha256Fingerprint: caFP,
	})
	if wDup := doRequest(t, routes, "POST", "/api/v1/origin-cas", string(createPayload), adminAuth()); wDup.Code != http.StatusConflict {
		t.Fatalf("duplicate CA fingerprint: want 409, got %d", wDup.Code)
	}

	// GET /api/v1/origin-cas returns trusted list + insecure_skip_verify=true
	wList := doRequest(t, routes, "GET", "/api/v1/origin-cas", "", adminAuth())
	var listResp admin.ListTrustedOriginCAsResponse
	_ = json.Unmarshal(wList.Body.Bytes(), &listResp)
	if !listResp.InsecureSkipVerify || len(listResp.TrustedCAs) != 1 {
		t.Errorf("unexpected list response: %+v", listResp)
	}

	// GET /api/v1/origin-cas/rejected returns observed issuer + peer error
	wRej := doRequest(t, routes, "GET", "/api/v1/origin-cas/rejected", "", adminAuth())
	if wRej.Code != http.StatusOK {
		t.Fatalf("GET rejected: want 200, got %d: %s", wRej.Code, wRej.Body.String())
	}
	var rejResp admin.ListRejectedOriginCAsResponse
	_ = json.Unmarshal(wRej.Body.Bytes(), &rejResp)
	if len(rejResp.Rejected) != 1 || rejResp.Rejected[0].SHA256Fingerprint != rejFP || len(rejResp.PeerErrors) != 1 {
		t.Errorf("unexpected rejected response: %+v", rejResp)
	}

	// POST /api/v1/origin-cas/rejected/{fp}/trust promotes issuer and clears cache
	wTrust := doRequest(t, routes, "POST", "/api/v1/origin-cas/rejected/"+rejFP+"/trust", `{"name":"Promoted CA"}`, adminAuth())
	if wTrust.Code != http.StatusCreated {
		t.Fatalf("POST trust rejected: want 201, got %d: %s", wTrust.Code, wTrust.Body.String())
	}
	var promoted admin.TrustedOriginCAResponse
	_ = json.Unmarshal(wTrust.Body.Bytes(), &promoted)
	if promoted.Name != "Promoted CA" || promoted.SHA256Fingerprint != rejFP {
		t.Errorf("unexpected promoted CA: %+v", promoted)
	}
	if len(fanout.cleared) == 0 || fanout.cleared[len(fanout.cleared)-1] != rejFP {
		t.Errorf("expected rejected cache to be cleared for %s, got %v", rejFP, fanout.cleared)
	}

	// DELETE /api/v1/origin-cas/{id}
	wDel := doRequest(t, routes, "DELETE", "/api/v1/origin-cas/"+created.ID, "", adminAuth())
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE origin-cas: want 200, got %d: %s", wDel.Code, wDel.Body.String())
	}
	entries := proposer.appliedEntries()
	if entries[len(entries)-1].Type != pb.EntryType_TRUSTED_CA_DELETE {
		t.Errorf("expected TRUSTED_CA_DELETE, got %v", entries[len(entries)-1].Type)
	}
}

// --- CRIT-03: Operator deploy_sites restrictions ---

func TestSecurity_CRIT03_OperatorDeployKeyRestrictions(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "allowed.example.com", Origin: "web"})
	store.SetDomain(&pb.DomainConfig{Domain: "victim.example.com", Origin: "web"})
	routes := h.Routes()

	op := operatorAuth("allowed.example.com")

	// Empty allowed_sites rejected for non-admin deploy_sites key
	if w := doRequest(t, routes, "POST", "/api/v1/keys", `{"scopes":["deploy_sites"],"allowed_sites":[]}`, op); w.Code != http.StatusBadRequest {
		t.Errorf("operator empty allowed_sites: want 400, got %d (%s)", w.Code, w.Body.String())
	}
	// Wildcard "*" rejected for non-admin
	if w := doRequest(t, routes, "POST", "/api/v1/keys", `{"scopes":["deploy_sites"],"allowed_sites":["*"]}`, op); w.Code != http.StatusForbidden {
		t.Errorf("operator wildcard allowed_sites: want 403, got %d", w.Code)
	}
	// Unpermitted site rejected
	if w := doRequest(t, routes, "POST", "/api/v1/keys", `{"scopes":["deploy_sites"],"allowed_sites":["victim.example.com"]}`, op); w.Code != http.StatusForbidden {
		t.Errorf("operator victim allowed_sites: want 403, got %d", w.Code)
	}
	// Permitted site succeeds
	if w := doRequest(t, routes, "POST", "/api/v1/keys", `{"scopes":["deploy_sites"],"allowed_sites":["allowed.example.com"]}`, op); w.Code != http.StatusCreated {
		t.Errorf("operator valid deploy_sites key: want 201, got %d (%s)", w.Code, w.Body.String())
	}

	// CanDeploySite enforces AllowedDomains even if AllowedSites is empty or stale
	staleKeyAuth := admin.AuthInfo{
		Username:       "op",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"allowed.example.com"},
		KeyID:          "k1",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_DEPLOY_SITES},
		AllowedSites:   []string{"victim.example.com"},
	}
	if staleKeyAuth.CanDeploySite("victim.example.com") {
		t.Error("CanDeploySite must deny site outside operator's AllowedDomains")
	}
}

// --- CRIT-04: Aurora domain authorization ---

func TestSecurity_CRIT04_AuroraDomainIsolation(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	as := aurora.NewStore()
	h := admin.NewHandler(store, proposer, admin.WithAuroraStore(as))
	routes := h.Routes()

	op := operatorAuth("allowed.example.com")
	calls := []struct {
		method, path, body string
	}{
		{"GET", "/api/v1/domains/victim.example.com/auroras", ""},
		{"POST", "/api/v1/domains/victim.example.com/auroras", `{}`},
		{"GET", "/api/v1/domains/victim.example.com/auroras/r1", ""},
		{"PUT", "/api/v1/domains/victim.example.com/auroras/r1", `{}`},
		{"DELETE", "/api/v1/domains/victim.example.com/auroras/r1", ""},
		{"POST", "/api/v1/domains/victim.example.com/auroras/simulate", `{"path":"/"}`},
	}
	for _, tc := range calls {
		w := doRequest(t, routes, tc.method, tc.path, tc.body, op)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s %s as unauthorized operator: want 404, got %d (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

// --- CRIT-09: Domain overwrite 409, bucket_bindings, raw-origin SSRF, protected delete ---

func TestSecurity_CRIT09_DomainHardening(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web", Address: "10.0.0.1", Port: 443, Tls: true})
	store.SetDomain(&pb.DomainConfig{
		Domain: "allowed.example.com",
		Origin: "web",
		Shield: &pb.ShieldConfig{Enabled: true, Mode: "enforce"},
	})
	routes := h.Routes()
	op := operatorAuth("allowed.example.com")

	// Duplicate POST returns 409 Conflict (cannot wipe Shield/Halo)
	if w := doRequest(t, routes, "POST", "/api/v1/domains", `{"domain":"allowed.example.com","origin":"web"}`, adminAuth()); w.Code != http.StatusConflict {
		t.Errorf("duplicate POST domain: want 409, got %d", w.Code)
	}
	// Operator cannot attach bucket_bindings
	if w := doRequest(t, routes, "PUT", "/api/v1/domains/allowed.example.com",
		`{"origin":"web","bucket_bindings":[{"name":"s","bucket_id":"secret-bucket"}]}`, op); w.Code != http.StatusForbidden {
		t.Errorf("operator bucket_bindings: want 403, got %d", w.Code)
	}
	// Operator cannot point domain to raw metadata IP
	if w := doRequest(t, routes, "PUT", "/api/v1/domains/allowed.example.com",
		`{"origin":"169.254.169.254"}`, op); w.Code != http.StatusBadRequest {
		t.Errorf("operator raw-IP origin: want 400, got %d", w.Code)
	}
	// Operator cannot delete domain with active Shield
	if w := doRequest(t, routes, "DELETE", "/api/v1/domains/allowed.example.com", "", op); w.Code != http.StatusForbidden {
		t.Errorf("operator delete Shield-protected domain: want 403, got %d", w.Code)
	}
}

// --- HIGH-01: DNS PATCH zone cannot trigger deletion sentinel ---

func TestSecurity_HIGH01_PatchZoneBlocksDeletionSentinel(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetDNSZone(&pb.ZoneConfig{
		Zone:        "example.com",
		PrimaryNs:   "ns1.example.com.",
		Serial:      10,
		Nameservers: []string{"ns1.example.com."},
	})
	routes := h.Routes()

	w := doRequest(t, routes, "PATCH", "/api/v1/dns/zones/example.com",
		`{"primary_ns":"","serial":0,"nameservers":[]}`, operatorAuth("example.com"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PATCH zone deletion sentinel: want 400, got %d (%s)", w.Code, w.Body.String())
	}
}

// --- HIGH-02: Operator scoping on Flares & Origins ---

func TestSecurity_HIGH02_OperatorScopingFlaresAndOrigins(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "origin-a", Address: "10.0.0.1"})
	store.SetOrigin(&pb.OriginServer{Name: "origin-b", Address: "10.0.0.2"})
	store.SetDomain(&pb.DomainConfig{Domain: "a.example.com", Origin: "origin-a"})
	store.SetDomain(&pb.DomainConfig{Domain: "b.example.com", Origin: "origin-b"})
	store.SetDomain(&pb.DomainConfig{Domain: "secret.example.com", Origin: "origin-a"})
	store.SetFlare(&pb.FlareConfig{Id: "f-a", Name: "fa", Domain: "a.example.com"})
	store.SetFlare(&pb.FlareConfig{Id: "f-b", Name: "fb", Domain: "b.example.com"})
	routes := h.Routes()
	op := operatorAuth("a.example.com")

	// Flares list returns only a.example.com
	wFlares := doRequest(t, routes, "GET", "/api/v1/flares", "", op)
	if strings.Contains(wFlares.Body.String(), "f-b") || !strings.Contains(wFlares.Body.String(), "f-a") {
		t.Errorf("operator flares leak: %s", wFlares.Body.String())
	}
	if w := doRequest(t, routes, "GET", "/api/v1/flares/f-b", "", op); w.Code != http.StatusNotFound {
		t.Errorf("operator GET other flare: want 404, got %d", w.Code)
	}

	// Origins list omits origin-b; origin-a detail omits secret.example.com
	wOrig := doRequest(t, routes, "GET", "/api/v1/origins", "", op)
	if strings.Contains(wOrig.Body.String(), "origin-b") || !strings.Contains(wOrig.Body.String(), "origin-a") {
		t.Errorf("operator origins leak: %s", wOrig.Body.String())
	}
	wOrigA := doRequest(t, routes, "GET", "/api/v1/origins/origin-a", "", op)
	if strings.Contains(wOrigA.Body.String(), "secret.example.com") {
		t.Errorf("operator origin-a leaked other tenant domain: %s", wOrigA.Body.String())
	}
	if wOrigB := doRequest(t, routes, "GET", "/api/v1/origins/origin-b", "", op); wOrigB.Code != http.StatusNotFound {
		t.Errorf("operator GET unrelated origin-b: want 404, got %d", wOrigB.Code)
	}
}

// --- HIGH-03 & BUG-03: Live Session Validation + Bearer/X-API-Key + CSRF Bypass ---

func TestSecurity_HIGH03_And_BUG03_SessionRevocationAndAPIKeyAuth(t *testing.T) {
	store := config.NewStore()
	pwHash, _ := bcrypt.GenerateFromPassword([]byte("initial-password-12"), bcrypt.MinCost)
	store.SetUser(&pb.User{
		Username:       "alice",
		PasswordHash:   pwHash,
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	})
	keySecret := "super-secret-api-key-value"
	keyHash, _ := bcrypt.GenerateFromPassword([]byte(keySecret), bcrypt.MinCost)
	store.SetAPIKey(&pb.APIKey{
		KeyId:   "k123",
		KeyHash: keyHash,
		Owner:   "alice",
		Scopes:  []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE},
	})

	authSvc := admin.NewService(store, store, admin.ServiceConfig{LockoutThreshold: 5, LockoutDuration: time.Minute})
	sm := admin.NewSessionManager(testSigningKey(), time.Hour)
	mw := admin.NewMiddleware(authSvc, sm, admin.MiddlewareConfig{RateLimit: 100})

	// Login -> get session cookie with PasswordFingerprint
	info, err := authSvc.Login("alice", "initial-password-12")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	cookie, err := sm.Create(info)
	if err != nil {
		t.Fatalf("create cookie: %v", err)
	}

	okHandler := mw.RequireCSRF(mw.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ai, _ := admin.GetAuthInfoFromRequest(r)
		writeJSON := map[string]any{"role": ai.Role.String(), "key_id": ai.KeyID}
		_ = json.NewEncoder(w).Encode(writeJSON)
	})))

	// Valid session works
	req := httptest.NewRequest("GET", "/api/v1/me", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	okHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid session: want 200, got %d", rec.Code)
	}

	// Demote user in store -> session reflects OPERATOR immediately (HIGH-03)
	store.SetUser(&pb.User{
		Username:       "alice",
		PasswordHash:   pwHash,
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com"},
	})
	recDemote := httptest.NewRecorder()
	okHandler.ServeHTTP(recDemote, req)
	if !strings.Contains(recDemote.Body.String(), `"OPERATOR"`) {
		t.Errorf("expected live role demotion to OPERATOR, got %s", recDemote.Body.String())
	}

	// Change password -> old session cookie immediately rejected with 401 (HIGH-03)
	newHash, _ := bcrypt.GenerateFromPassword([]byte("rotated-password-99"), bcrypt.MinCost)
	store.SetUser(&pb.User{
		Username:       "alice",
		PasswordHash:   newHash,
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	})
	recRotated := httptest.NewRecorder()
	okHandler.ServeHTTP(recRotated, req)
	if recRotated.Code != http.StatusUnauthorized {
		t.Errorf("session after password change: want 401, got %d", recRotated.Code)
	}

	// BUG-03: Authorization: Bearer <key> works on POST without X-Flaron-Admin header
	reqBearer := httptest.NewRequest("POST", "/api/v1/sites/example.com/deployments", nil)
	reqBearer.Header.Set("Authorization", "Bearer k123."+keySecret)
	recBearer := httptest.NewRecorder()
	okHandler.ServeHTTP(recBearer, reqBearer)
	if recBearer.Code != http.StatusOK {
		t.Errorf("Bearer API key POST without CSRF header: want 200, got %d (%s)", recBearer.Code, recBearer.Body.String())
	}

	// BUG-03: X-API-Key also works on POST without X-Flaron-Admin header
	reqXKey := httptest.NewRequest("POST", "/api/v1/sites/example.com/deployments", nil)
	reqXKey.Header.Set("X-API-Key", "k123."+keySecret)
	recXKey := httptest.NewRecorder()
	okHandler.ServeHTTP(recXKey, reqXKey)
	if recXKey.Code != http.StatusOK {
		t.Errorf("X-API-Key POST without CSRF header: want 200, got %d", recXKey.Code)
	}

	// Browser session POST without X-Flaron-Admin is STILL blocked by CSRF (403)
	reqCookiePost := httptest.NewRequest("POST", "/api/v1/domains", nil)
	reqCookiePost.AddCookie(cookie)
	recCookiePost := httptest.NewRecorder()
	okHandler.ServeHTTP(recCookiePost, reqCookiePost)
	if recCookiePost.Code != http.StatusForbidden {
		t.Errorf("session cookie POST without CSRF header: want 403, got %d", recCookiePost.Code)
	}
}

// --- HIGH-07 / CN-03: Leader Proxy Loop Guard & Cluster RequireLeader ---

func TestSecurity_HIGH07_LeaderProxyLoopAndClusterLeaderCheck(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: false, leaderAddr: "10.0.0.2:4647"}
	h := admin.NewHandler(store, proposer, admin.WithInternalClient(&http.Client{Timeout: time.Second}))
	routes := h.Routes()

	// Request carrying X-Flaron-Leader-Proxy: 1 hits loop guard instead of forwarding
	req := httptest.NewRequest("POST", "/api/v1/domains", strings.NewReader(`{"domain":"a.example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Flaron-Leader-Proxy", "1")
	req = req.WithContext(admin.SetAuthInfo(req.Context(), *adminAuth()))
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("leader proxy loop guard: want 503, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Follower transfer-leadership & remove-voter require leader (redirect 307 when no internal client)
	hNoClient := admin.NewHandler(store, proposer)
	for _, path := range []string{"/api/v1/cluster/transfer-leadership", "/api/v1/cluster/remove-voter?id=node-2"} {
		w := doRequest(t, hNoClient.Routes(), "POST", path, "", adminAuth())
		if w.Code != http.StatusTemporaryRedirect {
			t.Errorf("follower POST %s: want 307, got %d", path, w.Code)
		}
	}
}

// --- MED-01, MED-16, LOW-01, LOW-05, LOW-08 Regressions ---

func TestSecurity_MED01_ScopedAPIKeyCannotEscalateOrRevokeSibling(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetAPIKey(&pb.APIKey{KeyId: "k-write", Owner: "admin", Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE}})
	store.SetAPIKey(&pb.APIKey{KeyId: "k-admin", Owner: "admin", Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_ADMIN}})
	routes := h.Routes()

	writeKeyAuth := &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
		KeyID:          "k-write",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE},
	}

	// Write-only key cannot mint deploy_sites scope it does not hold
	if w := doRequest(t, routes, "POST", "/api/v1/keys", `{"scopes":["deploy_sites"],"allowed_sites":["example.com"]}`, writeKeyAuth); w.Code != http.StatusForbidden {
		t.Errorf("write key minting deploy_sites: want 403, got %d (%s)", w.Code, w.Body.String())
	}
	// Write-only key cannot revoke sibling admin key owned by same user
	if w := doRequest(t, routes, "DELETE", "/api/v1/keys/k-admin", "", writeKeyAuth); w.Code != http.StatusForbidden {
		t.Errorf("write key revoking sibling admin key: want 403, got %d (%s)", w.Code, w.Body.String())
	}
	// Write-only key CAN revoke itself
	if w := doRequest(t, routes, "DELETE", "/api/v1/keys/k-write", "", writeKeyAuth); w.Code != http.StatusOK {
		t.Errorf("write key self-revoke: want 200, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestSecurity_MED16_WAFConfigValidation(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)
	routes := h.Routes()

	badWAF := []string{
		`{"global_enabled":true,"default_paranoia_level":9}`,
		`{"global_enabled":true,"custom_rules":["Include /etc/passwd"]}`,
		`{"global_enabled":true,"custom_rules":["SecRule ARGS \"@pmFromFile /etc/shadow\" \"id:1\""]}`,
		`{"global_enabled":true,"exclusions":[{"domain":"bad domain!","rule_ids":[942100]}]}`,
		`{"global_enabled":true,"exclusions":[{"domain":"example.com","rule_ids":[]}]}`,
	}
	for _, body := range badWAF {
		if w := doRequest(t, routes, "PUT", "/api/v1/waf", body, adminAuth()); w.Code != http.StatusBadRequest {
			t.Errorf("bad WAF payload %s: want 400, got %d (%s)", body, w.Code, w.Body.String())
		}
	}
}

func TestSecurity_LOW01_LOW05_LOW08_CSP_ShieldURL_AutoDYNA(t *testing.T) {
	// LOW-01: Admin CSP contains base-uri 'none', object-src 'none', form-action 'self'
	srv := newTestUIServer(t)
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	csp := rec.Header().Get("Content-Security-Policy")
	for _, dir := range []string{"base-uri 'none'", "object-src 'none'", "form-action 'self'", "frame-src 'self';"} {
		if !strings.Contains(csp, dir) {
			t.Errorf("CSP missing %q: %s", dir, csp)
		}
	}

	// LOW-05 / MED-11: Shield URL validation rejects control chars / javascript: / protocol-relative //
	h, store, proposer := newTestAPIHandler(true)
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "web"})
	store.SetOrigin(&pb.OriginServer{Name: "web", Address: "10.0.0.1", Port: 443, Tls: true})
	routes := h.Routes()
	for _, badURL := range []string{"javascript:alert(1)", "//evil.example/x", "https://ok.example\t/bad"} {
		payload, _ := json.Marshal(map[string]any{
			"enabled": true,
			"theme":   map[string]any{"login_url": badURL},
		})
		if w := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/shield", string(payload), adminAuth()); w.Code != http.StatusBadRequest {
			t.Errorf("bad shield login_url %q: want 400, got %d", badURL, w.Code)
		}
	}

	// LOW-08: Operator allowed on sub.parent.example only (NOT parent.example) must NOT auto-create DYNA in parent.example
	store.SetDNSZone(&pb.ZoneConfig{Zone: "parent.example", PrimaryNs: "ns1.parent.example.", Serial: 1})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-1", PublicIp: "198.51.100.1", Continent: "OC", Country: "AU"})
	wSub := doRequest(t, routes, "POST", "/api/v1/domains",
		`{"domain":"sub.parent.example","origin":"web"}`, operatorAuth("sub.parent.example"))
	if wSub.Code != http.StatusCreated {
		t.Fatalf("operator create sub.parent.example: want 201, got %d (%s)", wSub.Code, wSub.Body.String())
	}
	for _, e := range proposer.appliedEntries() {
		if e.Type == pb.EntryType_DNS_RECORD_CHANGE {
			t.Errorf("LOW-08 violation: operator without parent zone access triggered autoCreateDYNA")
		}
	}
}

func TestRBAC_ManageScopeTier(t *testing.T) {
	h, store, _ := newTestAPIHandler(true)
	store.SetOrigin(&pb.OriginServer{Name: "web", Address: "198.51.100.10", Port: 443, Tls: true})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", PublicIp: "198.51.100.20", Continent: "EU", Country: "DE"})
	store.SetSovereigntyGroup(&pb.SovereigntyPolicyGroup{
		Id:   "eu-only",
		Name: "EU Only",
		Policy: &pb.EdgeSovereigntyPolicy{
			Mode:       pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Continents: []string{"EU"},
		},
	})
	store.SetDomain(&pb.DomainConfig{Domain: "example.com", Origin: "web"})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com", PrimaryNs: "ns1.example.com.", Serial: 1})
	store.SetAPIKey(&pb.APIKey{KeyId: "k-manage", Owner: "admin", Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_MANAGE}})
	store.SetAPIKey(&pb.APIKey{KeyId: "k-write", Owner: "admin", Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE}})
	store.SetAPIKey(&pb.APIKey{KeyId: "k-admin", Owner: "admin", Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_ADMIN}})
	store.SetAPIKey(&pb.APIKey{KeyId: "k-op-manage", Owner: "op", Scopes: []pb.APIKeyScope{pb.APIKeyScope_SCOPE_MANAGE}})

	routes := h.Routes()

	manageAuth := &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
		KeyID:          "k-manage",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_MANAGE},
	}
	writeAuth := &admin.AuthInfo{
		Username:       "admin",
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
		KeyID:          "k-write",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_READ, pb.APIKeyScope_SCOPE_WRITE},
	}
	opManageAuth := &admin.AuthInfo{
		Username:       "op",
		Role:           pb.UserRole_OPERATOR,
		AllowedDomains: []string{"example.com"},
		KeyID:          "k-op-manage",
		Scopes:         []pb.APIKeyScope{pb.APIKeyScope_SCOPE_MANAGE},
	}

	// 1. /api/v1/me reports can_manage=true, is_admin=false for manage key.
	wMe := doRequest(t, routes, "GET", "/api/v1/me", "", manageAuth)
	if wMe.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me (manage): want 200, got %d (%s)", wMe.Code, wMe.Body.String())
	}
	var me admin.MeResponse
	if err := json.Unmarshal(wMe.Body.Bytes(), &me); err != nil {
		t.Fatalf("decode me: %v", err)
	}
	if !me.CanManage || me.IsAdmin {
		t.Fatalf("GET /api/v1/me (manage): want can_manage=true is_admin=false, got %+v", me)
	}

	// 2. OPERATOR user CANNOT hold CanManage even if SCOPE_MANAGE were present.
	if opManageAuth.CanManage() {
		t.Fatal("OPERATOR with SCOPE_MANAGE must return CanManage() == false")
	}
	if w := doRequest(t, routes, "POST", "/api/v1/origins", `{"name":"op-orig","address":"198.51.100.30","port":443,"tls":true}`, opManageAuth); w.Code != http.StatusForbidden {
		t.Errorf("OPERATOR+SCOPE_MANAGE POST /api/v1/origins: want 403, got %d", w.Code)
	}
	if w := doRequest(t, routes, "POST", "/api/v1/keys", `{"scopes":["manage"]}`, operatorAuth("example.com")); w.Code != http.StatusForbidden {
		t.Errorf("OPERATOR minting manage key: want 403, got %d", w.Code)
	}

	// 3. write key remains blocked on origins, minting manage, and Shield/Cache/Halo.
	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/api/v1/origins", `{"name":"w-orig","address":"198.51.100.31","port":443,"tls":true}`},
		{"POST", "/api/v1/keys", `{"scopes":["manage"]}`},
		{"PUT", "/api/v1/domains/example.com/shield", `{"enabled":true,"mode":"enforce"}`},
		{"PUT", "/api/v1/domains/example.com/cache-policy", `{"cache_unauth_html":true}`},
		{"PUT", "/api/v1/domains/example.com/halo", `{"enabled":false}`},
	} {
		if w := doRequest(t, routes, tc.method, tc.path, tc.body, writeAuth); w.Code != http.StatusForbidden {
			t.Errorf("write key %s %s: want 403, got %d (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// 4. manage key SUCCEEDS on operational endpoints.
	if w := doRequest(t, routes, "POST", "/api/v1/origins", `{"name":"managed-orig","address":"198.51.100.40","port":443,"tls":true}`, manageAuth); w.Code != http.StatusCreated {
		t.Errorf("manage POST /api/v1/origins: want 201, got %d (%s)", w.Code, w.Body.String())
	}
	// The mock proposer records entries without mutating store directly; seed it for GET/PUT/DELETE.
	store.SetOrigin(&pb.OriginServer{Name: "managed-orig", Address: "198.51.100.40", Port: 443, Tls: true})
	if w := doRequest(t, routes, "GET", "/api/v1/origins/managed-orig", "", manageAuth); w.Code != http.StatusOK {
		t.Errorf("manage GET /api/v1/origins/managed-orig: want 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "PUT", "/api/v1/origins/managed-orig", `{"name":"managed-orig","address":"198.51.100.41","port":443,"tls":true}`, manageAuth); w.Code != http.StatusOK {
		t.Errorf("manage PUT /api/v1/origins/managed-orig: want 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "POST", "/api/v1/domains", `{"domain":"managed.example.com","origin":"managed-orig","sovereignty_group_id":"eu-only"}`, manageAuth); w.Code != http.StatusCreated {
		t.Errorf("manage POST /api/v1/domains with sovereignty_group_id: want 201, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/shield", `{"enabled":true,"mode":"enforce"}`, manageAuth); w.Code != http.StatusOK {
		t.Errorf("manage PUT shield: want 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/cache-policy", `{"cache_unauth_html":true}`, manageAuth); w.Code != http.StatusOK {
		t.Errorf("manage PUT cache-policy: want 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "POST", "/api/v1/domains/example.com/cache/purge", "", manageAuth); w.Code == http.StatusForbidden {
		t.Errorf("manage POST cache/purge must not be 403, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "PUT", "/api/v1/domains/example.com/halo", `{"enabled":false}`, manageAuth); w.Code != http.StatusOK {
		t.Errorf("manage PUT halo: want 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w := doRequest(t, routes, "DELETE", "/api/v1/origins/managed-orig", "", manageAuth); w.Code != http.StatusOK {
		t.Errorf("manage DELETE /api/v1/origins/managed-orig: want 200, got %d (%s)", w.Code, w.Body.String())
	}
	if !manageAuth.CanDeploySite("example.com") {
		t.Error("manage key should satisfy CanDeploySite")
	}

	// 5. manage key is strictly 403 Forbidden on full admin endpoints.
	adminOnly := []struct{ method, path, body string }{
		{"GET", "/api/v1/users", ""},
		{"POST", "/api/v1/users", `{"username":"u2","password":"long-password-12345","role":"operator"}`},
		{"POST", "/api/v1/keys", `{"scopes":["admin"]}`},
		{"DELETE", "/api/v1/keys/k-admin", ""},
		{"PUT", "/api/v1/settings", `{}`},
		{"POST", "/api/v1/settings/rotate-session-key", ""},
		{"POST", "/api/v1/cluster/transfer-leadership", ""},
		{"PUT", "/api/v1/waf", `{"global_enabled":true}`},
		{"POST", "/api/v1/origin-cas", `{}`},
		{"POST", "/api/v1/shield/privacypass/rotate", ""},
		{"GET", "/api/v1/domains/example.com/secrets", ""},
		{"POST", "/api/v1/flares", `{}`},
		{"POST", "/api/v1/halo/realms", `{"id":"r2"}`},
		{"POST", "/api/v1/halo/realms/r1/keys/rotate", ""},
		{"GET", "/api/v1/halo/email-providers", ""},
		{"GET", "/api/v1/halo/audit", ""},
		{"GET", "/api/v1/audit", ""},
		{"DELETE", "/api/v1/dns/zones/example.com", ""},
		{"POST", "/api/v1/domains", `{"domain":"bad1.example.com","origin":"web","bucket_bindings":[{"logical_name":"b","bucket_id":"b1"}]}`},
		{"POST", "/api/v1/domains", `{"domain":"bad2.example.com","origin":"web","waf_custom_rules":["SecAction \"id:1,phase:1,pass\""]}`},
	}
	for _, tc := range adminOnly {
		if w := doRequest(t, routes, tc.method, tc.path, tc.body, manageAuth); w.Code != http.StatusForbidden {
			t.Errorf("manage key %s %s: want 403, got %d (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}
