package config

import (
	"bytes"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestOriginPKIAndTunnelStoreRoundTrip(t *testing.T) {
	s := NewStore()
	s.SetManagedCA(&pb.ManagedCA{
		Id:              "origin_ca",
		Kind:            "origin_ca",
		CertPem:         "CERT-PEM",
		EncryptedKeyPem: []byte{1, 2, 3},
		NotAfter:        1900000000,
	})
	s.SetManagedCA(&pb.ManagedCA{
		Id:         "mtls_origin:chat",
		Kind:       "mtls_origin",
		OriginName: "chat",
		CertPem:    "MTLS-CERT",
	})
	s.SetOriginACMEEAB(&pb.OriginACMEEAB{
		Kid:              "eab_1",
		OriginName:       "chat",
		Label:            "caddy",
		EncryptedHmacKey: []byte{4, 5, 6},
		AllowedDomains:   []string{"chat.example.com"},
		ExpiresAt:        1900000000,
	})
	s.SetOriginTunnelToken(&pb.OriginTunnelToken{
		Id:         "tok_1",
		OriginName: "chat",
		Label:      "primary",
		TokenHash:  []byte{7, 8, 9},
	})
	s.SetTrustedOriginCA(&pb.TrustedOriginCA{
		Id:           "ca_scoped",
		Name:         "Chat Local CA",
		Pem:          "SCOPED-PEM",
		ScopedOrigin: "chat",
	})

	snap := s.Snapshot()
	s2 := NewStore()
	s2.Restore(snap)

	if ca, ok := s2.GetManagedCA("origin_ca"); !ok || ca.CertPem != "CERT-PEM" || !bytes.Equal(ca.EncryptedKeyPem, []byte{1, 2, 3}) {
		t.Fatalf("restored origin_ca mismatch: ok=%v ca=%+v", ok, ca)
	}
	if len(s2.ListManagedCAs()) != 2 {
		t.Fatalf("expected 2 managed CAs, got %d", len(s2.ListManagedCAs()))
	}
	if eab, ok := s2.GetOriginACMEEAB("eab_1"); !ok || eab.OriginName != "chat" || len(eab.AllowedDomains) != 1 {
		t.Fatalf("restored eab mismatch: ok=%v eab=%+v", ok, eab)
	}
	if len(s2.ListOriginACMEEABs("other")) != 0 || len(s2.ListOriginACMEEABs("chat")) != 1 {
		t.Fatalf("unexpected filtered eab list counts")
	}
	if tok, ok := s2.GetOriginTunnelToken("tok_1"); !ok || !bytes.Equal(tok.TokenHash, []byte{7, 8, 9}) {
		t.Fatalf("restored tunnel token mismatch: ok=%v tok=%+v", ok, tok)
	}
	if len(s2.ListOriginTunnelTokens("chat")) != 1 || len(s2.ListOriginTunnelTokens("other")) != 0 {
		t.Fatalf("unexpected filtered tunnel token list counts")
	}
	if tca, ok := s2.GetTrustedOriginCA("ca_scoped"); !ok || tca.ScopedOrigin != "chat" {
		t.Fatalf("restored scoped TrustedOriginCA lost scoped_origin: ok=%v tca=%+v", ok, tca)
	}

	s2.DeleteManagedCA("mtls_origin:chat")
	s2.DeleteOriginACMEEAB("eab_1")
	s2.DeleteOriginTunnelToken("tok_1")
	if _, ok := s2.GetManagedCA("mtls_origin:chat"); ok {
		t.Fatal("expected mtls_origin:chat to be deleted")
	}
	if _, ok := s2.GetOriginACMEEAB("eab_1"); ok {
		t.Fatal("expected eab_1 to be deleted")
	}
	if _, ok := s2.GetOriginTunnelToken("tok_1"); ok {
		t.Fatal("expected tok_1 to be deleted")
	}
}
