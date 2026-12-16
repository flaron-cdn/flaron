package acme_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/acme"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestLoadOrCreateAccountKey_PersistsAndReuses(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "acme", "account.key")

	k1, reused1, err := acme.LoadOrCreateAccountKey(keyPath)
	if err != nil {
		t.Fatalf("first LoadOrCreateAccountKey: %v", err)
	}
	if reused1 {
		t.Fatal("expected reused=false on initial creation")
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file perm = %o, want 0600", perm)
	}

	k2, reused2, err := acme.LoadOrCreateAccountKey(keyPath)
	if err != nil {
		t.Fatalf("second LoadOrCreateAccountKey: %v", err)
	}
	if !reused2 {
		t.Fatal("expected reused=true on reload")
	}
	if !k1.Equal(k2) {
		t.Fatal("reloaded ACME account key does not match persisted key")
	}
}

func TestLoadOrCreateAccountKey_CorruptFileErrors(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "corrupt.key")
	if err := os.WriteFile(keyPath, []byte("not-valid-pem"), 0o600); err != nil {
		t.Fatalf("write corrupt key: %v", err)
	}

	if _, _, err := acme.LoadOrCreateAccountKey(keyPath); err == nil {
		t.Fatal("expected error when reading corrupt ACME account key file")
	}
}

func TestLegoIssuer_PersistsAccountKeyAcrossRestarts(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "acme-account.key")
	raft := &mockRaftProposer{leader: true}
	provider := acme.NewLegoDNSProvider(acme.NewRaftChallengeProvider(raft))

	cfg := acme.LegoIssuerConfig{
		Email:             "admin@example.com",
		Staging:           true,
		AccountKeyPath:    keyPath,
		DirectoryOverride: "https://127.0.0.1:1/directory",
	}

	issuer1, err := acme.NewLegoIssuer(cfg, provider)
	if err != nil {
		t.Fatalf("NewLegoIssuer 1: %v", err)
	}
	// Issue fails against unreachable directory AFTER creating/persisting the key.
	_, _ = issuer1.Issue(context.Background(), "example.com", nil)

	pemBefore, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("expected account key persisted at %s: %v", keyPath, err)
	}

	// Simulate restart with a fresh LegoIssuer pointing to the same AccountKeyPath.
	issuer2, err := acme.NewLegoIssuer(cfg, provider)
	if err != nil {
		t.Fatalf("NewLegoIssuer 2: %v", err)
	}
	_, _ = issuer2.Issue(context.Background(), "example.com", nil)

	pemAfter, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key after restart: %v", err)
	}
	if string(pemBefore) != string(pemAfter) {
		t.Fatal("ACME account key changed across restart instead of being reused")
	}
}

func TestManager_CheckAndRenew_AutoUpgradesSelfSignedCert(t *testing.T) {
	d := newTestManager(t)

	// Issue a 365-day self-signed cert via SelfSignedIssuer and store it.
	ss := acme.NewSelfSignedIssuer(365 * 24 * time.Hour)
	bundle, err := ss.Issue(context.Background(), "boot.example.com", nil)
	if err != nil {
		t.Fatalf("issue self-signed: %v", err)
	}
	fp, err := d.cs.Put("boot.example.com", bundle)
	if err != nil {
		t.Fatalf("store self-signed: %v", err)
	}

	d.meta.set("boot.example.com", &pb.CertMetadata{
		Domain:            "boot.example.com",
		NotBefore:         timestamppb.New(time.Now()),
		NotAfter:          timestamppb.New(time.Now().Add(365 * 24 * time.Hour)),
		Sha256Fingerprint: fp,
		Issuer:            "boot.example.com",
	})
	// Also add a healthy CA-issued cert that must NOT be renewed.
	d.meta.set("ca.example.com", &pb.CertMetadata{
		Domain:    "ca.example.com",
		NotBefore: timestamppb.New(time.Now()),
		NotAfter:  timestamppb.New(time.Now().Add(60 * 24 * time.Hour)),
		Issuer:    "R10",
	})

	d.mgr.CheckAndRenew(context.Background())

	got := d.issuer.issuedDomains()
	if len(got) != 1 || got[0] != "boot.example.com" {
		t.Fatalf("expected primary issuer to upgrade [boot.example.com] immediately, got %v", got)
	}
}

func TestManager_CheckAndRenew_DoesNotUpgradeWhenPrimaryIsSelfSigned(t *testing.T) {
	d := newTestManager(t)
	ss := acme.NewSelfSignedIssuer(365 * 24 * time.Hour)

	bundle, err := ss.Issue(context.Background(), "local.example.com", nil)
	if err != nil {
		t.Fatalf("issue self-signed: %v", err)
	}
	fp, err := d.cs.Put("local.example.com", bundle)
	if err != nil {
		t.Fatalf("store self-signed: %v", err)
	}
	d.meta.set("local.example.com", &pb.CertMetadata{
		Domain:            "local.example.com",
		NotBefore:         timestamppb.New(time.Now()),
		NotAfter:          timestamppb.New(time.Now().Add(365 * 24 * time.Hour)),
		Sha256Fingerprint: fp,
		Issuer:            "local.example.com",
	})

	// Primary issuer is ALSO SelfSignedIssuer (no ACME email configured).
	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:        "test-node",
		Raft:          d.raft,
		CertMeta:      d.meta,
		RenewalLocks:  d.locks,
		CertStore:     d.cs,
		Issuer:        ss,
		Fallback:      ss,
		Domains:       d.domains,
		PeerTransport: d.transport,
		PeerLister:    &mockPeerLister{},
	})

	mgr.CheckAndRenew(context.Background())

	// Should NOT propose any renewal entries (avoids infinite self-signed re-issue loop).
	if entries := d.raft.entriesOfType(pb.EntryType_CERT_METADATA); len(entries) != 0 {
		t.Fatalf("expected 0 renewals when primary issuer is SelfSignedIssuer, got %d", len(entries))
	}
}

type mockZoneResolver struct {
	zones map[string]bool
}

func (m *mockZoneResolver) HasZone(zone string) bool {
	return m.zones[zone]
}

func TestRaftChallengeProvider_SubdomainAndWildcardSplitting(t *testing.T) {
	cases := []struct {
		name     string
		domain   string
		zones    map[string]bool
		wantZone string
		wantName string
	}{
		{
			name:     "apex domain",
			domain:   "example.com",
			wantZone: "example.com",
			wantName: "_acme-challenge",
		},
		{
			name:     "apex wildcard",
			domain:   "*.example.com",
			wantZone: "example.com",
			wantName: "_acme-challenge",
		},
		{
			name:     "single subdomain",
			domain:   "chat.example.com",
			wantZone: "example.com",
			wantName: "_acme-challenge.chat",
		},
		{
			name:     "deep subdomain",
			domain:   "a.b.example.com",
			wantZone: "example.com",
			wantName: "_acme-challenge.a.b",
		},
		{
			name:     "subdomain wildcard",
			domain:   "*.sub.example.com",
			wantZone: "example.com",
			wantName: "_acme-challenge.sub",
		},
		{
			name:     "2-label public suffix apex",
			domain:   "example.com.au",
			wantZone: "example.com.au",
			wantName: "_acme-challenge",
		},
		{
			name:     "2-label public suffix subdomain",
			domain:   "app.example.com.au",
			wantZone: "example.com.au",
			wantName: "_acme-challenge.app",
		},
		{
			name:     "uppercase and trailing dot",
			domain:   "CHAT.Example.COM.",
			wantZone: "example.com",
			wantName: "_acme-challenge.chat",
		},
		{
			name:     "delegated subzone via ZoneResolver",
			domain:   "api.sub.example.com",
			zones:    map[string]bool{"example.com": true, "sub.example.com": true},
			wantZone: "sub.example.com",
			wantName: "_acme-challenge.api",
		},
		{
			name:     "custom zone via ZoneResolver",
			domain:   "app.example.internal.lan",
			zones:    map[string]bool{"example.internal.lan": true},
			wantZone: "example.internal.lan",
			wantName: "_acme-challenge.app",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raft := &mockRaftProposer{leader: true}
			var opts []acme.ChallengeOption
			if tc.zones != nil {
				opts = append(opts, acme.WithZoneResolver(&mockZoneResolver{zones: tc.zones}))
			}
			provider := acme.NewRaftChallengeProvider(raft, opts...)

			if err := provider.SetChallenge(context.Background(), tc.domain, "tok", "keyauth"); err != nil {
				t.Fatalf("SetChallenge: %v", err)
			}
			if err := provider.CleanupChallenge(context.Background(), tc.domain, "tok", "keyauth"); err != nil {
				t.Fatalf("CleanupChallenge: %v", err)
			}

			setEntries := raft.entriesOfType(pb.EntryType_DNS_RECORD_CHANGE)
			if len(setEntries) != 1 {
				t.Fatalf("expected 1 DNS_RECORD_CHANGE entry for set, got %d", len(setEntries))
			}
			cleanEntries := raft.entriesOfType(pb.EntryType_DNS_RECORD_DELETE_EXACT)
			if len(cleanEntries) != 1 {
				t.Fatalf("expected 1 DNS_RECORD_DELETE_EXACT entry for cleanup, got %d", len(cleanEntries))
			}

			var setRec, cleanRec pb.DNSRecord
			_ = proto.Unmarshal(setEntries[0].Payload, &setRec)
			_ = proto.Unmarshal(cleanEntries[0].Payload, &cleanRec)

			if setRec.Zone != tc.wantZone || setRec.Name != tc.wantName {
				t.Errorf("SetChallenge(%q) = (%q, %q), want (%q, %q)",
					tc.domain, setRec.Zone, setRec.Name, tc.wantZone, tc.wantName)
			}
			if cleanRec.Zone != tc.wantZone || cleanRec.Name != tc.wantName {
				t.Errorf("CleanupChallenge(%q) = (%q, %q), want (%q, %q)",
					tc.domain, cleanRec.Zone, cleanRec.Name, tc.wantZone, tc.wantName)
			}
			if cleanRec.GetValue() != "keyauth" {
				t.Errorf("CleanupChallenge value = %q, want keyauth", cleanRec.GetValue())
			}
		})
	}
}
