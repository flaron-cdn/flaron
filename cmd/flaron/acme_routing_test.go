package main

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/certstore"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

type stubIssuer struct {
	mu      sync.Mutex
	domains []string
}

func (s *stubIssuer) Issue(_ context.Context, domain string, _ []string) (*certstore.CertBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.domains = append(s.domains, domain)
	return &certstore.CertBundle{}, nil
}

func TestDomainRoutingACMEIssuer_RoutesDNS01AndHTTP01(t *testing.T) {
	node := startTestRaftNode(t)
	store := node.Store()
	store.SetDNSZone(&pb.ZoneConfig{Zone: "primary.example"})
	store.SetDNSZone(&pb.ZoneConfig{Zone: "secondary.example", Secondary: &pb.ZoneSecondaryConfig{Enabled: true}})
	store.SetDomain(&pb.DomainConfig{Domain: "app.primary.example"})
	store.SetDomain(&pb.DomainConfig{Domain: "app.secondary.example"})
	store.SetDomain(&pb.DomainConfig{Domain: "external.example.org"})
	store.SetDomain(&pb.DomainConfig{Domain: "forced-http.primary.example", AcmeChallengeMode: acme.ChallengeModeHTTP01})
	store.SetDomain(&pb.DomainConfig{Domain: "*.external.example.org"})

	dnsStub := &stubIssuer{}
	httpStub := &stubIssuer{}

	router := newDomainRoutingACMEIssuer(node, t.TempDir(), "admin@example.com", false, dnsStub, nil, nil)
	router.issuers[acmeIssuerKey{staging: false, challengeMode: acme.ChallengeModeHTTP01}] = httpStub

	for _, d := range []string{
		"app.primary.example",
		"app.secondary.example",
		"external.example.org",
		"forced-http.primary.example",
		"*.external.example.org",
	} {
		if _, err := router.Issue(context.Background(), d, nil); err != nil {
			t.Fatalf("Issue(%s): %v", d, err)
		}
	}

	gotDNS := strings.Join(dnsStub.domains, ",")
	if gotDNS != "app.primary.example,*.external.example.org" {
		t.Fatalf("dns01 domains = %q, want app.primary.example,*.external.example.org", gotDNS)
	}
	gotHTTP := strings.Join(httpStub.domains, ",")
	if gotHTTP != "app.secondary.example,external.example.org,forced-http.primary.example" {
		t.Fatalf("http01 domains = %q, want app.secondary.example,external.example.org,forced-http.primary.example", gotHTTP)
	}
}
