package config

import (
	"fmt"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

func TestStore_ACMEHTTP01Challenge_CRUDExpiryCapAndSnapshot(t *testing.T) {
	s := NewStore()
	now := time.Now().Unix()

	// Expired entry should not be returned.
	s.SetACMEHTTP01Challenge(&pb.ACMEHTTP01Challenge{
		Domain:    "Example.COM.",
		Token:     "expiredtoken123456",
		KeyAuth:   "expiredtoken123456.abcdefghijklmnopqrstuvwxyz0123456789",
		ExpiresAt: now - 10,
	})
	if _, ok := s.GetACMEHTTP01Challenge("example.com", "expiredtoken123456"); ok {
		t.Fatal("expected expired challenge to be absent")
	}

	// Active entry should be normalized and returned.
	wantKeyAuth := "activetoken1234567.abcdefghijklmnopqrstuvwxyz0123456789"
	s.SetACMEHTTP01Challenge(&pb.ACMEHTTP01Challenge{
		Domain:    "App.Example.COM.",
		Token:     "activetoken1234567",
		KeyAuth:   wantKeyAuth,
		ExpiresAt: now + 300,
	})
	got, ok := s.GetACMEHTTP01Challenge("app.example.com", "activetoken1234567")
	if !ok || got != wantKeyAuth {
		t.Fatalf("GetACMEHTTP01Challenge = (%q, %v), want (%q, true)", got, ok, wantKeyAuth)
	}

	// Snapshot/restore should preserve active entries and drop expired ones.
	snapBytes, err := proto.Marshal(s.Snapshot())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var restoredSnap pb.Snapshot
	if err := proto.Unmarshal(snapBytes, &restoredSnap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	s2 := NewStore()
	s2.Restore(&restoredSnap)
	got, ok = s2.GetACMEHTTP01Challenge("app.example.com", "activetoken1234567")
	if !ok || got != wantKeyAuth {
		t.Fatalf("restored GetACMEHTTP01Challenge = (%q, %v), want (%q, true)", got, ok, wantKeyAuth)
	}

	// Delete removes the entry.
	s2.DeleteACMEHTTP01Challenge("APP.example.com.", "activetoken1234567")
	if _, ok := s2.GetACMEHTTP01Challenge("app.example.com", "activetoken1234567"); ok {
		t.Fatal("expected deleted challenge to be absent")
	}

	// Hard cap evicts earliest-expiring entry across distinct domains.
	s3 := NewStore()
	for i := 0; i < maxACMEHTTP01Challenges+5; i++ {
		tok := fmt.Sprintf("token_%012d", i)
		s3.SetACMEHTTP01Challenge(&pb.ACMEHTTP01Challenge{
			Domain:    fmt.Sprintf("d%d.example.com", i),
			Token:     tok,
			KeyAuth:   tok + ".abcdefghijklmnopqrstuvwxyz0123456789",
			ExpiresAt: now + int64(60+i),
		})
	}
	s3.mu.RLock()
	count := len(s3.acmeHTTP01Challenges)
	s3.mu.RUnlock()
	if count != maxACMEHTTP01Challenges {
		t.Fatalf("challenge count = %d, want cap %d", count, maxACMEHTTP01Challenges)
	}
	if _, ok := s3.GetACMEHTTP01Challenge("d0.example.com", "token_000000000000"); ok {
		t.Fatal("expected earliest-expiring token to be evicted")
	}
	if _, ok := s3.GetACMEHTTP01Challenge(fmt.Sprintf("d%d.example.com", maxACMEHTTP01Challenges+4), fmt.Sprintf("token_%012d", maxACMEHTTP01Challenges+4)); !ok {
		t.Fatal("expected newest token to remain")
	}

	// Per-domain cap prevents one domain from holding more than maxACMEHTTP01PerDomain.
	s4 := NewStore()
	for i := 0; i < maxACMEHTTP01PerDomain+3; i++ {
		tok := fmt.Sprintf("pdomtok_%010d", i)
		s4.SetACMEHTTP01Challenge(&pb.ACMEHTTP01Challenge{
			Domain:    "busy.example.com",
			Token:     tok,
			KeyAuth:   tok + ".abcdefghijklmnopqrstuvwxyz0123456789",
			ExpiresAt: now + int64(60+i),
		})
	}
	s4.mu.RLock()
	perDomain := s4.countACMEHTTP01ForDomainLocked("busy.example.com")
	s4.mu.RUnlock()
	if perDomain != maxACMEHTTP01PerDomain {
		t.Fatalf("per-domain count = %d, want %d", perDomain, maxACMEHTTP01PerDomain)
	}

	// Far-future ExpiresAt is clamped to maxACMEHTTP01TTLSecond.
	tokClamp := "clamptoken_012345678"
	s4.SetACMEHTTP01Challenge(&pb.ACMEHTTP01Challenge{
		Domain:    "clamp.example.com",
		Token:     tokClamp,
		KeyAuth:   tokClamp + ".abcdefghijklmnopqrstuvwxyz0123456789",
		ExpiresAt: now + 365*24*3600,
	})
	s4.mu.RLock()
	clamped := s4.acmeHTTP01Challenges[acmeHTTP01Key("clamp.example.com", tokClamp)]
	s4.mu.RUnlock()
	if clamped == nil || clamped.ExpiresAt > time.Now().Unix()+maxACMEHTTP01TTLSecond+2 {
		t.Fatalf("expected ExpiresAt clamped to <= +%ds, got %+v", maxACMEHTTP01TTLSecond, clamped)
	}

	// Zero ExpiresAt is rejected on read.
	s4.mu.Lock()
	s4.acmeHTTP01Challenges[acmeHTTP01Key("zero.example.com", tokClamp)] = &pb.ACMEHTTP01Challenge{
		Domain:    "zero.example.com",
		Token:     tokClamp,
		KeyAuth:   tokClamp + ".abcdefghijklmnopqrstuvwxyz0123456789",
		ExpiresAt: 0,
	}
	s4.mu.Unlock()
	if _, ok := s4.GetACMEHTTP01Challenge("zero.example.com", tokClamp); ok {
		t.Fatal("expected ExpiresAt=0 challenge to be rejected as expired")
	}
}
