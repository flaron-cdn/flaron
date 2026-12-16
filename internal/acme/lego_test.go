package acme_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/go-acme/lego/v4/lego"
	"google.golang.org/protobuf/proto"
)

func TestLegoDNSProvider_Present_DelegatesToRaftChallenge(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	cp := acme.NewRaftChallengeProvider(raft)
	provider := acme.NewLegoDNSProvider(cp)

	keyAuth := "tok123.thumbprint456"
	sum := sha256.Sum256([]byte(keyAuth))
	wantDigest := base64.RawURLEncoding.EncodeToString(sum[:])

	err := provider.Present("example.com", "tok123", keyAuth)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	entries := raft.entriesOfType(pb.EntryType_DNS_RECORD_CHANGE)
	if len(entries) != 1 {
		t.Fatalf("expected 1 DNS_RECORD_CHANGE, got %d", len(entries))
	}

	var rec pb.DNSRecord
	if err := proto.Unmarshal(entries[0].Payload, &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rec.Name != "_acme-challenge" {
		t.Errorf("name = %q, want _acme-challenge", rec.Name)
	}
	if rec.GetValue() != wantDigest {
		t.Errorf("value = %q (len %d), want RFC 8555 SHA-256 digest %q (len %d)", rec.GetValue(), len(rec.GetValue()), wantDigest, len(wantDigest))
	}
	if len(rec.GetValue()) != 43 {
		t.Errorf("digest length = %d, want 43", len(rec.GetValue()))
	}
}

func TestLegoDNSProvider_CleanUp_DelegatesToRaftChallengeExact(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	cp := acme.NewRaftChallengeProvider(raft)
	provider := acme.NewLegoDNSProvider(cp)

	keyAuth := "tok123.thumbprint456"
	sum := sha256.Sum256([]byte(keyAuth))
	wantDigest := base64.RawURLEncoding.EncodeToString(sum[:])

	err := provider.CleanUp("example.com", "tok123", keyAuth)
	if err != nil {
		t.Fatalf("CleanUp: %v", err)
	}

	entries := raft.entriesOfType(pb.EntryType_DNS_RECORD_DELETE_EXACT)
	if len(entries) != 1 {
		t.Fatalf("expected 1 DNS_RECORD_DELETE_EXACT, got %d", len(entries))
	}
	var rec pb.DNSRecord
	if err := proto.Unmarshal(entries[0].Payload, &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rec.GetValue() != wantDigest {
		t.Errorf("cleanup value = %q, want RFC 8555 SHA-256 digest %q", rec.GetValue(), wantDigest)
	}
}

func TestLegoDNSProvider_ConcurrentWildcardAndApexExactCleanup(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	store := config.NewStore()
	cp := acme.NewRaftChallengeProvider(raft)
	provider := acme.NewLegoDNSProvider(cp)

	keyAuthApex := "apex-token.account-thumbprint"
	keyAuthWild := "wild-token.account-thumbprint"
	sumApex := sha256.Sum256([]byte(keyAuthApex))
	digestApex := base64.RawURLEncoding.EncodeToString(sumApex[:])
	sumWild := sha256.Sum256([]byte(keyAuthWild))
	digestWild := base64.RawURLEncoding.EncodeToString(sumWild[:])

	applyAll := func(start int) int {
		raft.mu.Lock()
		entries := append([]*pb.RaftLogEntry(nil), raft.entries[start:]...)
		raft.mu.Unlock()
		for _, e := range entries {
			var rec pb.DNSRecord
			if err := proto.Unmarshal(e.Payload, &rec); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			switch e.Type {
			case pb.EntryType_DNS_RECORD_CHANGE:
				store.SetDNSRecord(&rec)
			case pb.EntryType_DNS_RECORD_DELETE_EXACT:
				store.DeleteDNSRecordExact(&rec)
			default:
				t.Fatalf("unexpected entry type: %v", e.Type)
			}
		}
		return start + len(entries)
	}

	// Present both apex and wildcard DNS-01 challenges concurrently (same _acme-challenge owner).
	if err := provider.Present("example.com", "apex-token", keyAuthApex); err != nil {
		t.Fatalf("Present apex: %v", err)
	}
	if err := provider.Present("*.example.com", "wild-token", keyAuthWild); err != nil {
		t.Fatalf("Present wildcard: %v", err)
	}
	idx := applyAll(0)

	recs := store.GetDNSRecords("example.com", "_acme-challenge", pb.DNSRecordType_TXT)
	if len(recs) != 2 {
		t.Fatalf("expected 2 concurrent TXT digests, got %d", len(recs))
	}

	// Clean up ONLY the apex challenge — wildcard digest MUST remain intact!
	if err := provider.CleanUp("example.com", "apex-token", keyAuthApex); err != nil {
		t.Fatalf("CleanUp apex: %v", err)
	}
	idx = applyAll(idx)

	recs = store.GetDNSRecords("example.com", "_acme-challenge", pb.DNSRecordType_TXT)
	if len(recs) != 1 || recs[0].GetValue() != digestWild {
		t.Fatalf("expected only wildcard digest %q to survive apex cleanup, got %+v (apex=%q)", digestWild, recs, digestApex)
	}

	// Clean up wildcard challenge — RRset is now empty.
	if err := provider.CleanUp("*.example.com", "wild-token", keyAuthWild); err != nil {
		t.Fatalf("CleanUp wildcard: %v", err)
	}
	_ = applyAll(idx)

	if recs = store.GetDNSRecords("example.com", "_acme-challenge", pb.DNSRecordType_TXT); len(recs) != 0 {
		t.Fatalf("expected 0 TXT records after cleaning up both challenges, got %d", len(recs))
	}
}

func TestLegoDNSProvider_Timeout(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	cp := acme.NewRaftChallengeProvider(raft)
	provider := acme.NewLegoDNSProvider(cp)

	timeout, interval := provider.Timeout()
	if timeout <= 0 {
		t.Errorf("timeout should be positive, got %v", timeout)
	}
	if interval <= 0 {
		t.Errorf("interval should be positive, got %v", interval)
	}
}

func TestLegoIssuerConfig_StagingEndpoint(t *testing.T) {
	cfg := acme.LegoIssuerConfig{
		Email:   "admin@example.com",
		Staging: true,
	}

	if cfg.DirectoryURL() != lego.LEDirectoryStaging {
		t.Errorf("staging URL = %q, want %q", cfg.DirectoryURL(), lego.LEDirectoryStaging)
	}
}

func TestLegoIssuerConfig_ProductionEndpoint(t *testing.T) {
	cfg := acme.LegoIssuerConfig{
		Email:   "admin@example.com",
		Staging: false,
	}

	if cfg.DirectoryURL() != lego.LEDirectoryProduction {
		t.Errorf("production URL = %q, want %q", cfg.DirectoryURL(), lego.LEDirectoryProduction)
	}
}

func TestNewLegoIssuer_NilProvider(t *testing.T) {
	cfg := acme.LegoIssuerConfig{
		Email:   "admin@example.com",
		Staging: true,
	}
	_, err := acme.NewLegoIssuer(cfg, nil)
	if err == nil {
		t.Fatal("expected error for nil DNS provider")
	}
}

func TestNewLegoIssuer_EmptyEmail(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	cp := acme.NewRaftChallengeProvider(raft)
	provider := acme.NewLegoDNSProvider(cp)

	cfg := acme.LegoIssuerConfig{
		Email:   "",
		Staging: true,
	}
	_, err := acme.NewLegoIssuer(cfg, provider)
	if err == nil {
		t.Fatal("expected error for empty email")
	}
}

func TestNewLegoIssuer_ValidConfig(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	cp := acme.NewRaftChallengeProvider(raft)
	provider := acme.NewLegoDNSProvider(cp)

	cfg := acme.LegoIssuerConfig{
		Email:   "admin@example.com",
		Staging: true,
	}

	issuer, err := acme.NewLegoIssuer(cfg, provider)
	if err != nil {
		t.Fatalf("NewLegoIssuer: %v", err)
	}

	// Verify it implements the Issuer interface
	var _ acme.Issuer = issuer
}

func TestLegoIssuer_Issue_FailsWithUnreachableServer(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	cp := acme.NewRaftChallengeProvider(raft)
	provider := acme.NewLegoDNSProvider(cp)

	cfg := acme.LegoIssuerConfig{
		Email:             "admin@example.com",
		Staging:           true,
		DirectoryOverride: "https://127.0.0.1:1/directory",
	}

	issuer, err := acme.NewLegoIssuer(cfg, provider)
	if err != nil {
		t.Fatalf("NewLegoIssuer should succeed with lazy init: %v", err)
	}

	_, err = issuer.Issue(context.Background(), "example.com", nil)
	if err == nil {
		t.Fatal("expected error when ACME server is unreachable")
	}
}

func TestLegoIssuer_Issue_RetriesAfterInitFailure(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	cp := acme.NewRaftChallengeProvider(raft)
	provider := acme.NewLegoDNSProvider(cp)

	cfg := acme.LegoIssuerConfig{
		Email:             "admin@example.com",
		Staging:           true,
		DirectoryOverride: "https://127.0.0.1:1/directory",
	}

	issuer, err := acme.NewLegoIssuer(cfg, provider)
	if err != nil {
		t.Fatalf("NewLegoIssuer: %v", err)
	}

	// First call — init fails (unreachable server).
	_, err1 := issuer.Issue(context.Background(), "example.com", nil)
	if err1 == nil {
		t.Fatal("first Issue should fail")
	}

	// Second call — must retry init (not return cached error).
	// With sync.Once the second call would return the exact same error
	// pointer. With mutex+bool it creates a fresh error from a fresh attempt.
	_, err2 := issuer.Issue(context.Background(), "example.com", nil)
	if err2 == nil {
		t.Fatal("second Issue should also fail (server still unreachable)")
	}

	// Both should fail with init-related errors, but they must be
	// distinct error values proving a fresh init attempt was made.
	if err1 == err2 {
		t.Fatal("second Issue returned same error pointer as first — init was not retried")
	}
}
