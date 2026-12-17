package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/dns"
)

type testFSMProposer struct {
	fsm *cluster.FSM
}

func (p *testFSMProposer) Apply(entry *pb.RaftLogEntry, _ time.Duration) error {
	raw, err := proto.Marshal(entry)
	if err != nil {
		return err
	}
	res := p.fsm.Apply(&raft.Log{Data: raw})
	if err, ok := res.(error); ok {
		return err
	}
	return nil
}

func (p *testFSMProposer) IsLeader() bool        { return true }
func (p *testFSMProposer) LeaderAddress() string { return "127.0.0.1:4648" }

func TestAdvancedDNSWiring_PoolHealthAndRRLFanout(t *testing.T) {
	store := config.NewStore()
	store.SetGlobalSettings(&pb.GlobalSettings{
		DnsRrl: &pb.DNSRRLConfig{
			Enabled:            pb.TriState_TRI_STATE_ENABLED,
			ResponsesPerSecond: 50,
			ErrorsPerSecond:    10,
			WindowSeconds:      5,
			SlipRatio:          2,
		},
	})
	store.SetDNSPool(&pb.DNSPool{
		Name:     "api-pool",
		Strategy: pb.DNSPoolStrategy_DNS_POOL_FAILOVER,
		Endpoints: []*pb.DNSPoolEndpoint{
			{Id: "ep1", Address: "198.51.100.1", Priority: 1, Enabled: true},
		},
	})

	mon := dns.NewPoolHealthMonitor(store, nil, slog.Default())
	poolAdapter := &dnsPoolHealthAdapter{mon: mon}
	healthDTO := poolAdapter.PoolHealth("api-pool")
	if healthDTO.TotalCount != 1 || len(healthDTO.Endpoints) != 1 || healthDTO.Endpoints[0].ID != "ep1" {
		t.Fatalf("unexpected PoolHealth DTO: %+v", healthDTO)
	}

	dnsHandler := dns.NewHandler(store, nil, slog.Default(), dns.WithPoolHealthMonitor(mon))
	// Internal :4648 handler serves JSON RRLStats.
	rrlHTTP := newInternalDNSRRLStatsHandler(dnsHandler)
	rec := httptest.NewRecorder()
	rrlHTTP.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, internalDNSRRLStatsPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: expected 200, got %d", internalDNSRRLStatsPath, rec.Code)
	}
	var st dns.RRLStats
	if err := json.NewDecoder(rec.Body).Decode(&st); err != nil {
		t.Fatalf("decode internal RRLStats: %v", err)
	}
	if !st.Enabled {
		t.Fatalf("expected RRLStats.Enabled=true")
	}

	// Fanout adapter returns local stats cleanly.
	fanout := buildDNSRRLFanout(nil, "edge-1", dnsHandler, nil, nil)
	nodes, peerErrs := fanout.QueryDNSRRLStats(context.Background(), "all")
	if len(peerErrs) != 0 || len(nodes) != 1 || nodes[0].NodeID != "edge-1" || !nodes[0].Enabled {
		t.Fatalf("unexpected QueryDNSRRLStats: nodes=%+v errs=%+v", nodes, peerErrs)
	}
}

func TestAdvancedDNSWiring_PublicDDNSAndACMERouting(t *testing.T) {
	store := config.NewStore()
	fsm := cluster.NewFSM(store, slog.Default())
	store.SetDNSZone(&pb.ZoneConfig{Zone: "example.com"})

	rawSecret := "flr_ddns_test_secret_token_0123456789abcdef"
	sum := sha256.Sum256([]byte(rawSecret))
	store.SetDNSToken(&pb.DNSToken{
		Id:           "tok-1",
		Zone:         "example.com",
		Name:         "home-and-acme",
		TokenHash:    hex.EncodeToString(sum[:]),
		AllowedNames: []string{"home", "_acme-challenge"},
		AllowedTypes: []string{"A", "TXT"},
		Enabled:      true,
	})

	apiHandler := admin.NewHandler(store, &testFSMProposer{fsm: fsm})
	sess := admin.NewSessionManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	mw := admin.NewMiddleware(nil, sess, admin.MiddlewareConfig{})

	setup := &adminSetup{
		mux:        http.NewServeMux(),
		apiMux:     apiHandler.Routes(),
		middleware: mw,
		uiRoutes:   http.NotFoundHandler(),
	}
	setup.finalize()

	// 1. Admin routes remain strictly protected by admin RequireAuth.
	recAdmin := httptest.NewRecorder()
	setup.publicHandler.ServeHTTP(recAdmin, httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil))
	if recAdmin.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/domains without admin auth: expected 401, got %d", recAdmin.Code)
	}

	// 2. DDNS endpoint without a DNS token reaches the DDNS handler and fails closed with 401.
	recNoTok := httptest.NewRecorder()
	setup.publicHandler.ServeHTTP(recNoTok, httptest.NewRequest(http.MethodGet, "/api/v1/ddns/update?hostname=home.example.com&ip=198.51.100.42", nil))
	if recNoTok.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/ddns/update without token: expected 401, got %d", recNoTok.Code)
	}
	if recNoTok.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected security headers on /api/v1/ddns/ responses")
	}

	// 3. Public POST /api/v1/ddns/update succeeds with Bearer DNS token and no admin CSRF header.
	reqDDNS := httptest.NewRequest(http.MethodPost, "/api/v1/ddns/update", strings.NewReader(`{"hostname":"home.example.com","ip":"198.51.100.42"}`))
	reqDDNS.Header.Set("Authorization", "Bearer "+rawSecret)
	reqDDNS.Header.Set("Content-Type", "application/json")
	recDDNS := httptest.NewRecorder()
	setup.publicHandler.ServeHTTP(recDDNS, reqDDNS)
	if recDDNS.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/ddns/update with scoped token: expected 200, got %d: %s", recDDNS.Code, recDDNS.Body.String())
	}

	// 4. Public POST /api/v1/ddns/acme/present succeeds with query token and no admin CSRF header.
	reqACME := httptest.NewRequest(http.MethodPost, "/api/v1/ddns/acme/present?token="+rawSecret, strings.NewReader(`{"fqdn":"_acme-challenge.example.com.","value":"acme-proof-token"}`))
	reqACME.Header.Set("Content-Type", "application/json")
	recACME := httptest.NewRecorder()
	setup.publicHandler.ServeHTTP(recACME, reqACME)
	if recACME.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/ddns/acme/present with query token: expected 200, got %d: %s", recACME.Code, recACME.Body.String())
	}
	if recs := store.GetDNSRecords("example.com", "_acme-challenge", pb.DNSRecordType_TXT); len(recs) != 1 {
		t.Fatalf("expected 1 _acme-challenge TXT record, got %d", len(recs))
	}
}
