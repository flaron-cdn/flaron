package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/go-acme/lego/v4/lego"
	"google.golang.org/protobuf/proto"
)

type fakeHTTP01Raft struct {
	mu      sync.Mutex
	leader  bool
	entries []*pb.RaftLogEntry
}

func (f *fakeHTTP01Raft) Apply(entry *pb.RaftLogEntry, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = append(f.entries, entry)
	return nil
}

func (f *fakeHTTP01Raft) IsLeader() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.leader
}

func (f *fakeHTTP01Raft) snapshotEntries() []*pb.RaftLogEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*pb.RaftLogEntry, len(f.entries))
	copy(out, f.entries)
	return out
}

func TestResolveChallengeMode(t *testing.T) {
	primaryZones := map[string]bool{
		"hosted.example": true,
		"sub.hosted.net": true,
	}
	hasPrimary := func(zone string) bool { return primaryZones[zone] }

	cases := []struct {
		name    string
		mode    string
		domain  string
		sans    []string
		want    string
		wantErr bool
	}{
		{"auto primary apex", "", "hosted.example", nil, ChallengeModeDNS01, false},
		{"auto primary subdomain", "auto", "app.hosted.example", nil, ChallengeModeDNS01, false},
		{"auto primary + external SAN", "auto", "hosted.example", []string{"ext.other.example"}, ChallengeModeHTTP01, false},
		{"auto external domain", "auto", "external.example.org", nil, ChallengeModeHTTP01, false},
		{"auto secondary/unknown domain", "", "secondary.example.net", nil, ChallengeModeHTTP01, false},
		{"auto wildcard external", "auto", "*.external.example.org", nil, ChallengeModeDNS01, false},
		{"auto wildcard SAN", "", "external.example.org", []string{"*.external.example.org"}, ChallengeModeDNS01, false},
		{"forced dns01 external", "dns01", "external.example.org", nil, ChallengeModeDNS01, false},
		{"forced http01 primary", "http01", "hosted.example", nil, ChallengeModeHTTP01, false},
		{"forced http01 wildcard err", "http01", "*.external.example.org", nil, "", true},
		{"forced http01 wildcard SAN err", "http01", "external.example.org", []string{"*.external.example.org"}, "", true},
		{"invalid mode err", "tlsalpn01", "external.example.org", nil, "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveChallengeMode(tc.mode, tc.domain, tc.sans, hasPrimary)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (mode=%q)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRaftHTTP01ChallengeProviderAndLegoProvider(t *testing.T) {
	raft := &fakeHTTP01Raft{leader: true}
	cp := NewRaftHTTP01ChallengeProvider(raft)
	provider := NewLegoHTTP01Provider(cp, WithHTTP01PropagationDelay(0))

	tok := "acme_http01_token_123456"
	keyAuth := tok + ".abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"

	if err := provider.Present("app.example.org", tok, keyAuth); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if err := provider.CleanUp("app.example.org", tok, keyAuth); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}

	entries := raft.snapshotEntries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 raft entries, got %d", len(entries))
	}
	if entries[0].Type != pb.EntryType_ACME_HTTP01_CHALLENGE_SET {
		t.Fatalf("entry 0 type = %v, want ACME_HTTP01_CHALLENGE_SET", entries[0].Type)
	}
	var setMsg pb.ACMEHTTP01Challenge
	if err := proto.Unmarshal(entries[0].Payload, &setMsg); err != nil {
		t.Fatalf("unmarshal set: %v", err)
	}
	if setMsg.Domain != "app.example.org" || setMsg.Token != tok || setMsg.KeyAuth != keyAuth || setMsg.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("unexpected set payload: %+v", &setMsg)
	}
	if entries[1].Type != pb.EntryType_ACME_HTTP01_CHALLENGE_DELETE {
		t.Fatalf("entry 1 type = %v, want ACME_HTTP01_CHALLENGE_DELETE", entries[1].Type)
	}

	// Reject invalid token or mismatched keyAuth.
	if err := cp.SetHTTP01Challenge(context.Background(), "app.example.org", "bad", "bad.thumbprint012345678901234567890123456789"); err == nil {
		t.Fatal("expected error for short token")
	}
	if err := cp.SetHTTP01Challenge(context.Background(), "app.example.org", tok, "wrong.abcdefghijklmnopqrstuvwxyz0123456789"); err == nil {
		t.Fatal("expected error for mismatched keyAuth")
	}
}

func TestRelayingHTTP01ChallengeProviderAndHandler(t *testing.T) {
	leaderRaft := &fakeHTTP01Raft{leader: true}
	localCP := NewRaftHTTP01ChallengeProvider(leaderRaft)
	leaderSrv := httptest.NewServer(NewHTTP01ChallengeRelayHandler(localCP, leaderRaft))
	defer leaderSrv.Close()

	followerRaft := &fakeHTTP01Raft{leader: false}
	relay := NewRelayingHTTP01ChallengeProvider(
		NewRaftHTTP01ChallengeProvider(followerRaft),
		followerRaft,
		func() string { return leaderSrv.URL },
		leaderSrv.Client(),
	)

	tok := "relay_http01_token_123456"
	keyAuth := tok + ".abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"

	if err := relay.SetHTTP01Challenge(context.Background(), "ext.example.org", tok, keyAuth); err != nil {
		t.Fatalf("relay Present: %v", err)
	}
	if err := relay.CleanupHTTP01Challenge(context.Background(), "ext.example.org", tok); err != nil {
		t.Fatalf("relay CleanUp: %v", err)
	}

	if got := len(leaderRaft.snapshotEntries()); got != 2 {
		t.Fatalf("leader received %d raft entries, want 2", got)
	}
	if got := len(followerRaft.snapshotEntries()); got != 0 {
		t.Fatalf("follower should not apply locally, got %d", got)
	}

	// Handler rejects invalid payloads and non-leader state.
	body, _ := json.Marshal(HTTP01ChallengeRelayRequest{
		Action:  "present",
		Domain:  "ext.example.org",
		Token:   tok,
		KeyAuth: "invalid.keyauth",
	})
	resp, err := http.Post(leaderSrv.URL, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post invalid: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid key_auth status = %d, want 400", resp.StatusCode)
	}

	nonLeaderSrv := httptest.NewServer(NewHTTP01ChallengeRelayHandler(localCP, followerRaft))
	defer nonLeaderSrv.Close()
	body, _ = json.Marshal(HTTP01ChallengeRelayRequest{Action: "cleanup", Domain: "ext.example.org", Token: tok})
	resp, err = http.Post(nonLeaderSrv.URL, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post non-leader: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("non-leader status = %d, want 409", resp.StatusCode)
	}

	// Reject wildcard and unconfigured domain on relay handler.
	guardedSrv := httptest.NewServer(NewHTTP01ChallengeRelayHandler(
		localCP,
		leaderRaft,
		WithHTTP01RelayDomainCheck(func(d string) bool { return d == "ext.example.org" }),
	))
	defer guardedSrv.Close()
	for _, tc := range []struct {
		domain string
		want   int
	}{
		{"*.ext.example.org", http.StatusBadRequest},
		{"evil.example.net", http.StatusForbidden},
		{"ext.example.org", http.StatusOK},
	} {
		b, _ := json.Marshal(HTTP01ChallengeRelayRequest{Action: "present", Domain: tc.domain, Token: tok, KeyAuth: keyAuth})
		r, err := http.Post(guardedSrv.URL, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("post %s: %v", tc.domain, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != tc.want {
			t.Fatalf("relay domain %s status = %d, want %d", tc.domain, r.StatusCode, tc.want)
		}
	}
}

func TestNewLegoHTTP01IssuerValidationAndInit(t *testing.T) {
	if _, err := NewLegoHTTP01Issuer(LegoIssuerConfig{Email: "admin@example.com"}, nil); err == nil {
		t.Fatal("expected error for nil provider")
	}
	if _, err := NewLegoHTTP01Issuer(LegoIssuerConfig{}, NewLegoHTTP01Provider(NewRaftHTTP01ChallengeProvider(&fakeHTTP01Raft{leader: true}), WithHTTP01PropagationDelay(0))); err == nil {
		t.Fatal("expected error for empty email")
	}

	// Verify lego accepts our HTTP-01 provider via SetHTTP01Provider and that
	// LoadOrCreateAccountKey creates and reuses the same key across both issuers.
	keyPath := t.TempDir() + "/acme-account.key"
	raft := &fakeHTTP01Raft{leader: true}
	cfg := LegoIssuerConfig{
		Email:          "admin@example.com",
		AccountKeyPath: keyPath,
	}
	httpIss, err := NewLegoHTTP01Issuer(cfg, NewLegoHTTP01Provider(NewRaftHTTP01ChallengeProvider(raft), WithHTTP01PropagationDelay(0)))
	if err != nil {
		t.Fatalf("NewLegoHTTP01Issuer: %v", err)
	}
	dnsIss, err := NewLegoIssuer(cfg, NewLegoDNSProvider(NewRaftChallengeProvider(raft)))
	if err != nil {
		t.Fatalf("NewLegoIssuer: %v", err)
	}
	if httpIss.httpProvider == nil || dnsIss.provider == nil {
		t.Fatal("expected http01 and dns01 providers to be wired on respective issuers")
	}
	k1, reused1, err := LoadOrCreateAccountKey(keyPath)
	if err != nil || reused1 {
		t.Fatalf("first LoadOrCreateAccountKey: reused=%v err=%v", reused1, err)
	}
	k2, reused2, err := LoadOrCreateAccountKey(keyPath)
	if err != nil || !reused2 || !k1.Equal(k2) {
		t.Fatalf("second LoadOrCreateAccountKey: reused=%v equal=%v err=%v", reused2, k1.Equal(k2), err)
	}
	// Compile-time + runtime check that LegoHTTP01Provider satisfies lego challenge.Provider.
	var _ lego.Client
	if err := httpIss.httpProvider.Present("app.example.org", "valid_http01_token_123456", "valid_http01_token_123456.abcdefghijklmnopqrstuvwxyz0123456789"); err != nil {
		t.Fatalf("httpProvider.Present: %v", err)
	}
	if err := httpIss.httpProvider.CleanUp("app.example.org", "valid_http01_token_123456", ""); err != nil {
		t.Fatalf("httpProvider.CleanUp: %v", err)
	}
}
