package acme_test

import (
	"context"
	"testing"

	"github.com/flaron-cdn/flaron/internal/acme"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestRaftChallengeProvider_SetChallenge(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	provider := acme.NewRaftChallengeProvider(raft)

	err := provider.SetChallenge(context.Background(), "example.com", "token123", "keyauth456")
	if err != nil {
		t.Fatalf("set challenge: %v", err)
	}

	entries := raft.entriesOfType(pb.EntryType_DNS_RECORD_CHANGE)
	if len(entries) != 1 {
		t.Fatalf("expected 1 DNS_RECORD_CHANGE entry, got %d", len(entries))
	}

	var record pb.DNSRecord
	if err := proto.Unmarshal(entries[0].Payload, &record); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if record.Zone != "example.com" {
		t.Fatalf("zone: got %s, want example.com", record.Zone)
	}
	if record.Name != "_acme-challenge" {
		t.Fatalf("name: got %s, want _acme-challenge", record.Name)
	}
	if record.Type != pb.DNSRecordType_TXT {
		t.Fatalf("type: got %v, want TXT", record.Type)
	}
	if record.GetValue() != "keyauth456" {
		t.Fatalf("value: got %s, want keyauth456", record.GetValue())
	}
	if record.Ttl != 60 {
		t.Fatalf("ttl: got %d, want 60", record.Ttl)
	}
}

func TestRaftChallengeProvider_CleanupChallenge(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	provider := acme.NewRaftChallengeProvider(raft)

	err := provider.CleanupChallenge(context.Background(), "example.com", "token123", "digest456")
	if err != nil {
		t.Fatalf("cleanup: %v", err)
	}

	entries := raft.entriesOfType(pb.EntryType_DNS_RECORD_DELETE_EXACT)
	if len(entries) != 1 {
		t.Fatalf("expected 1 DNS_RECORD_DELETE_EXACT entry, got %d", len(entries))
	}

	var record pb.DNSRecord
	if err := proto.Unmarshal(entries[0].Payload, &record); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if record.Zone != "example.com" {
		t.Fatalf("zone: got %s, want example.com", record.Zone)
	}
	if record.Name != "_acme-challenge" {
		t.Fatalf("name: got %s, want _acme-challenge", record.Name)
	}
	if record.Type != pb.DNSRecordType_TXT {
		t.Fatalf("type: got %v, want TXT", record.Type)
	}
	if record.GetValue() != "digest456" {
		t.Fatalf("value: got %q, want digest456", record.GetValue())
	}
}

func TestRaftChallengeProvider_SubdomainChallenge(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	provider := acme.NewRaftChallengeProvider(raft)

	err := provider.SetChallenge(context.Background(), "sub.example.com", "token", "auth")
	if err != nil {
		t.Fatalf("set challenge: %v", err)
	}

	entries := raft.entriesOfType(pb.EntryType_DNS_RECORD_CHANGE)
	var record pb.DNSRecord
	_ = proto.Unmarshal(entries[0].Payload, &record)

	if record.Zone != "example.com" {
		t.Fatalf("zone: got %s, want example.com", record.Zone)
	}
	if record.Name != "_acme-challenge.sub" {
		t.Fatalf("name: got %s, want _acme-challenge.sub", record.Name)
	}
}

func TestRaftChallengeProvider_WildcardChallenge(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	provider := acme.NewRaftChallengeProvider(raft)

	// Wildcard certs: challenge is for the base domain, not *.domain
	err := provider.SetChallenge(context.Background(), "*.example.com", "token", "auth")
	if err != nil {
		t.Fatalf("set challenge: %v", err)
	}

	entries := raft.entriesOfType(pb.EntryType_DNS_RECORD_CHANGE)
	var record pb.DNSRecord
	_ = proto.Unmarshal(entries[0].Payload, &record)

	// Wildcard stripped — challenge goes on base domain
	if record.Zone != "example.com" {
		t.Fatalf("zone: got %s, want example.com (wildcard stripped)", record.Zone)
	}
}

func TestRaftChallengeProvider_CancelledContext(t *testing.T) {
	raft := &mockRaftProposer{leader: true}
	provider := acme.NewRaftChallengeProvider(raft)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := provider.SetChallenge(ctx, "example.com", "token", "auth")
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
}
