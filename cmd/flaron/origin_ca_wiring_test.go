package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/proxy"
)

func TestSecurity_AuroraDomainResolverNormalizesAndMatchesWildcard(t *testing.T) {
	store := config.NewStore()
	store.SetDomain(&pb.DomainConfig{Domain: "app.example.com"})
	store.SetDomain(&pb.DomainConfig{Domain: "*.wild.example.com", Wildcard: true})

	r := &auroraDomainResolver{store: store}

	cases := []struct {
		in       string
		wantDom  string
		wantOkay bool
	}{
		{"APP.EXAMPLE.COM:443", "app.example.com", true},
		{"app.example.com.", "app.example.com", true},
		{"sub.wild.example.com:8443", "*.wild.example.com", true},
		{"unknown.example.net", "", false},
	}
	for _, tc := range cases {
		gotDom, ok := r.ResolveDomain(tc.in)
		if ok != tc.wantOkay || gotDom != tc.wantDom {
			t.Errorf("ResolveDomain(%q) = (%q, %v), want (%q, %v)", tc.in, gotDom, ok, tc.wantDom, tc.wantOkay)
		}
	}
}

func TestSecurity_ResolveGossipSecretNeverUsesCACert(t *testing.T) {
	t.Setenv("FLARON_GOSSIP_SECRET", "")
	t.Setenv("FLARON_ADMIN_SECRET", "")
	t.Setenv("FLARON_CA_CERT", "/nonexistent/public-ca.pem")

	got := resolveGossipSecret("node-secret-value")
	if len(got) != 32 {
		t.Fatalf("expected 32-byte derived gossip key, got %d", len(got))
	}
	t.Setenv("FLARON_GOSSIP_SECRET", "explicit-gossip-secret")
	gotExplicit := resolveGossipSecret("node-secret-value")
	if string(got) == string(gotExplicit) {
		t.Fatalf("expected FLARON_GOSSIP_SECRET to override FLARON_NODE_SECRET derivation")
	}
}

func TestOriginCAInternalHandlersAndFanout(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Observed Private CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	localStore := proxy.NewOriginCATrustStore("edge-1")
	if err := localStore.VerifyConnection("10.0.0.1:443", "origin.example.test", true)(tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
	}); err != nil {
		t.Fatalf("expected permissive VerifyConnection to succeed, got %v", err)
	}

	// Verify GET /internal/origin-cas/rejected returns the captured issuer.
	mux := http.NewServeMux()
	mux.Handle("GET "+internalOriginCAsRejectedPath, newInternalOriginCAsRejectedHandler(localStore))
	mux.Handle("DELETE "+internalOriginCAsRejectedPath+"/{fingerprint}", newInternalOriginCAsClearHandler(localStore))

	reqGet := httptest.NewRequest(http.MethodGet, internalOriginCAsRejectedPath, nil)
	recGet := httptest.NewRecorder()
	mux.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET rejected: expected 200, got %d", recGet.Code)
	}
	var payload internalRejectedOriginCAsPayload
	if err := json.NewDecoder(recGet.Body).Decode(&payload); err != nil {
		t.Fatalf("decode rejected payload: %v", err)
	}
	if len(payload.Rejected) != 1 {
		t.Fatalf("expected 1 rejected CA, got %d", len(payload.Rejected))
	}
	fp := payload.Rejected[0].SHA256Fingerprint

	// Verify originCAFanoutAdapter returns local entry and clears it.
	fanout := &originCAFanoutAdapter{
		localNodeID: "edge-1",
		trustStore:  localStore,
	}
	entries, peerErrs := fanout.QueryRejectedOriginCAs(context.Background())
	if len(peerErrs) != 0 || len(entries) != 1 || entries[0].SHA256Fingerprint != fp {
		t.Fatalf("QueryRejectedOriginCAs = (%+v, %+v), want 1 entry with fp %s", entries, peerErrs, fp)
	}
	if len(entries[0].NodeIDs) != 1 || entries[0].NodeIDs[0] != "edge-1" {
		t.Fatalf("expected NodeIDs=[edge-1], got %+v", entries[0].NodeIDs)
	}

	// Verify DELETE /internal/origin-cas/rejected/{fingerprint} clears the entry.
	reqDel := httptest.NewRequest(http.MethodDelete, internalOriginCAsRejectedPath+"/"+fp, nil)
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("DELETE rejected: expected 204, got %d", recDel.Code)
	}
	if got := localStore.ListRejected(); len(got) != 0 {
		t.Fatalf("expected 0 rejected CAs after DELETE, got %d", len(got))
	}
}
