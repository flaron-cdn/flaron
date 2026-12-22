package cluster

import (
	"io"
	"log/slog"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
)

func applyOriginPKIEntry(t *testing.T, fsm *FSM, idx uint64, typ pb.EntryType, msg proto.Message) {
	t.Helper()
	payload, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	raw, err := proto.Marshal(&pb.RaftLogEntry{Type: typ, Payload: payload})
	if err != nil {
		t.Fatalf("marshal raft entry: %v", err)
	}
	res := fsm.Apply(&raft.Log{Index: idx, Data: raw})
	if err, ok := res.(error); ok && err != nil {
		t.Fatalf("fsm.Apply(%v) error: %v", typ, err)
	}
}

func TestFSM_OriginPKIACMEAndTunnel(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.New(slog.NewTextHandler(io.Discard, nil)))

	var pkiCalls int
	var tunnelCalls []string
	fsm.SetOriginPKIChangeFunc(func() { pkiCalls++ })
	fsm.SetOriginTunnelChangeFunc(func(deletedTokenID string) { tunnelCalls = append(tunnelCalls, deletedTokenID) })

	applyOriginPKIEntry(t, fsm, 1, pb.EntryType_ORIGIN_PKI_UPSERT, &pb.ManagedCA{
		Id:      "origin_ca",
		Kind:    "origin_ca",
		CertPem: "CA-PEM",
	})
	if pkiCalls != 1 {
		t.Fatalf("expected 1 pki callback, got %d", pkiCalls)
	}
	if _, ok := store.GetManagedCA("origin_ca"); !ok {
		t.Fatal("origin_ca missing after upsert")
	}

	applyOriginPKIEntry(t, fsm, 2, pb.EntryType_ORIGIN_ACME_EAB_UPSERT, &pb.OriginACMEEAB{
		Kid:            "kid1",
		OriginName:     "chat",
		AllowedDomains: []string{"chat.example.com"},
	})
	if _, ok := store.GetOriginACMEEAB("kid1"); !ok {
		t.Fatal("eab missing after upsert")
	}

	applyOriginPKIEntry(t, fsm, 3, pb.EntryType_ORIGIN_TUNNEL_TOKEN_UPSERT, &pb.OriginTunnelToken{
		Id:         "t1",
		OriginName: "chat",
		TokenHash:  []byte{1, 2, 3},
	})
	if _, ok := store.GetOriginTunnelToken("t1"); !ok {
		t.Fatal("tunnel token missing after upsert")
	}

	applyOriginPKIEntry(t, fsm, 4, pb.EntryType_ORIGIN_TUNNEL_TOKEN_DELETE, &pb.OriginTunnelToken{Id: "t1"})
	if _, ok := store.GetOriginTunnelToken("t1"); ok {
		t.Fatal("tunnel token still present after delete")
	}
	if len(tunnelCalls) != 2 || tunnelCalls[1] != "t1" {
		t.Fatalf("unexpected tunnel callbacks: %v", tunnelCalls)
	}

	applyOriginPKIEntry(t, fsm, 5, pb.EntryType_ORIGIN_ACME_EAB_DELETE, &pb.OriginACMEEAB{Kid: "kid1"})
	if _, ok := store.GetOriginACMEEAB("kid1"); ok {
		t.Fatal("eab still present after delete")
	}

	applyOriginPKIEntry(t, fsm, 6, pb.EntryType_ORIGIN_PKI_DELETE, &pb.ManagedCA{Id: "origin_ca"})
	if _, ok := store.GetManagedCA("origin_ca"); ok {
		t.Fatal("origin_ca still present after delete")
	}
	if pkiCalls != 2 {
		t.Fatalf("expected 2 pki callbacks, got %d", pkiCalls)
	}
}
