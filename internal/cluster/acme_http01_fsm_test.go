package cluster

import (
	"log/slog"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
)

func TestFSM_ACMEHTTP01Challenge_SetDeleteAndValidation(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.Default())

	tok := "validtoken_0123456789"
	keyAuth := tok + ".abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"

	// Valid SET without expires_at defaults to ~10m TTL.
	applyEntry(t, fsm, pb.EntryType_ACME_HTTP01_CHALLENGE_SET, &pb.ACMEHTTP01Challenge{
		Domain:  "External.Example.COM.",
		Token:   tok,
		KeyAuth: keyAuth,
	}, 1)

	got, ok := store.GetACMEHTTP01Challenge("external.example.com", tok)
	if !ok || got != keyAuth {
		t.Fatalf("GetACMEHTTP01Challenge = (%q, %v), want (%q, true)", got, ok, keyAuth)
	}

	// Malformed SET payloads must fail.
	badCases := []*pb.ACMEHTTP01Challenge{
		{Domain: "", Token: tok, KeyAuth: keyAuth},
		{Domain: "bad/domain.com", Token: tok, KeyAuth: keyAuth},
		{Domain: "*.example.com", Token: tok, KeyAuth: keyAuth},
		{Domain: "has_underscore.example.com", Token: tok, KeyAuth: keyAuth},
		{Domain: "example..com", Token: tok, KeyAuth: keyAuth},
		{Domain: "example.com", Token: "short", KeyAuth: "short.abcdefghijklmnopqrstuvwxyz0123456789"},
		{Domain: "example.com", Token: tok, KeyAuth: "other." + "abcdefghijklmnopqrstuvwxyz0123456789"},
		{Domain: "example.com", Token: tok, KeyAuth: tok + ".short"},
	}
	for i, tc := range badCases {
		if err := applyEntryErr(t, fsm, pb.EntryType_ACME_HTTP01_CHALLENGE_SET, tc, uint64(2+i)); err == nil {
			t.Fatalf("bad case %d (%+v): expected error, got nil", i, tc)
		}
	}

	// Valid DELETE removes challenge.
	if err := applyEntryErr(t, fsm, pb.EntryType_ACME_HTTP01_CHALLENGE_DELETE, &pb.ACMEHTTP01Challenge{
		Domain: "external.example.com",
		Token:  tok,
	}, 20); err != nil {
		t.Fatalf("delete challenge: %v", err)
	}
	if _, ok := store.GetACMEHTTP01Challenge("external.example.com", tok); ok {
		t.Fatal("expected challenge to be deleted")
	}

	// Already expired SET is ignored on read.
	if err := applyEntryErr(t, fsm, pb.EntryType_ACME_HTTP01_CHALLENGE_SET, &pb.ACMEHTTP01Challenge{
		Domain:    "external.example.com",
		Token:     tok,
		KeyAuth:   keyAuth,
		ExpiresAt: time.Now().Add(-time.Minute).Unix(),
	}, 21); err != nil {
		t.Fatalf("expired set should not error on apply: %v", err)
	}
	if _, ok := store.GetACMEHTTP01Challenge("external.example.com", tok); ok {
		t.Fatal("expected expired challenge not to be returned")
	}
}

func applyEntryErr(t *testing.T, fsm *FSM, typ pb.EntryType, msg *pb.ACMEHTTP01Challenge, idx uint64) error {
	t.Helper()
	payload, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	entryBytes, err := proto.Marshal(&pb.RaftLogEntry{Type: typ, Payload: payload})
	if err != nil {
		t.Fatalf("marshal entry: %v", err)
	}
	res := fsm.Apply(&raft.Log{Index: idx, Data: entryBytes})
	if resErr, ok := res.(error); ok {
		return resErr
	}
	return nil
}
