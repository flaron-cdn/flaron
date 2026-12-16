package admin_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type mockCertRenewer struct {
	renewedDomain string
	renewErr      error
}

func (m *mockCertRenewer) RenewDomain(_ context.Context, domain string, _ []string) error {
	m.renewedDomain = domain
	return m.renewErr
}

func TestListCerts_AdminSeesAll(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)

	now := time.Now()
	store.SetCertMeta(&pb.CertMetadata{
		Domain:   "example.com",
		Issuer:   "Let's Encrypt",
		NotAfter: timestamppb.New(now.Add(90 * 24 * time.Hour)),
	})
	store.SetCertMeta(&pb.CertMetadata{
		Domain:   "other.net",
		Issuer:   "Self-Signed",
		NotAfter: timestamppb.New(now.Add(365 * 24 * time.Hour)),
	})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/certs", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var certs []admin.CertResponse
	if err := json.Unmarshal(w.Body.Bytes(), &certs); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("expected 2 certs, got %d", len(certs))
	}
}

func TestListCerts_OperatorFilteredByDomain(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	h := admin.NewHandler(store, proposer)

	store.SetCertMeta(&pb.CertMetadata{Domain: "allowed.com", Issuer: "LE"})
	store.SetCertMeta(&pb.CertMetadata{Domain: "forbidden.com", Issuer: "LE"})

	w := doRequest(t, h.Routes(), "GET", "/api/v1/certs", "", operatorAuth("allowed.com"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var certs []admin.CertResponse
	if err := json.Unmarshal(w.Body.Bytes(), &certs); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(certs))
	}
	if certs[0].Domain != "allowed.com" {
		t.Errorf("expected allowed.com, got %q", certs[0].Domain)
	}
}

func TestRenewCert_Success(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	cr := &mockCertRenewer{}
	h := admin.NewHandler(store, proposer, admin.WithCertRenewer(cr))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/certs/example.com/renew", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if cr.renewedDomain != "example.com" {
		t.Errorf("expected renewed domain 'example.com', got %q", cr.renewedDomain)
	}
}

func TestRenewCert_NotConfigured_Returns501(t *testing.T) {
	h, _, _ := newTestAPIHandler(true)

	w := doRequest(t, h.Routes(), "POST", "/api/v1/certs/example.com/renew", "", adminAuth())
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501, got %d", w.Code)
	}
}

func TestRenewCert_RenewerError(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	cr := &mockCertRenewer{renewErr: fmt.Errorf("ACME rate limit")}
	h := admin.NewHandler(store, proposer, admin.WithCertRenewer(cr))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/certs/example.com/renew", "", adminAuth())
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Code)
	}
}

func TestRenewCert_OperatorDenied(t *testing.T) {
	store := config.NewStore()
	proposer := &mockRaftProposer{isLeader: true}
	cr := &mockCertRenewer{}
	h := admin.NewHandler(store, proposer, admin.WithCertRenewer(cr))

	w := doRequest(t, h.Routes(), "POST", "/api/v1/certs/example.com/renew", "", operatorAuth("*"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}
