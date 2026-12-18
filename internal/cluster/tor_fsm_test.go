package cluster

import (
	"bytes"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestFSM_OnionService_LifecycleSnapshotAndNodeMerge(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.Default())

	var onionCalls atomic.Int32
	var sovCalls atomic.Int32
	fsm.SetOnionServiceChangeFunc(func() { onionCalls.Add(1) })
	fsm.SetSovereigntyChangeFunc(func() { sovCalls.Add(1) })

	applyMsg := func(idx uint64, typ pb.EntryType, msg proto.Message) {
		t.Helper()
		payload, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		raw, err := proto.Marshal(&pb.RaftLogEntry{Type: typ, Payload: payload})
		if err != nil {
			t.Fatalf("marshal entry: %v", err)
		}
		if res := fsm.Apply(&raft.Log{Index: idx, Term: 1, Data: raw}); res != nil {
			t.Fatalf("fsm.Apply(%v): %v", typ, res)
		}
	}

	applyMsg(1, pb.EntryType_ONION_SERVICE_UPSERT, &pb.OnionServiceConfig{
		Id:                     "main-onion",
		Name:                   "Example Onion",
		Enabled:                true,
		OnionAddress:           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
		BaseDomain:             "example.com",
		DomainAliases:          map[string]string{"media": "media.example.com"},
		AdvertiseOnionLocation: true,
		IncludeSubdomains:      true,
		KeyVersion:             1,
	})

	got, ok := store.GetOnionService("main-onion")
	if !ok || got.BaseDomain != "example.com" || !got.Enabled || got.KeyVersion != 1 {
		t.Fatalf("unexpected stored onion service: ok=%v got=%+v", ok, got)
	}
	if byAddr, ok := store.GetOnionServiceByAddress("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.onion."); !ok || byAddr.Id != "main-onion" {
		t.Fatalf("GetOnionServiceByAddress failed: ok=%v got=%+v", ok, byAddr)
	}
	if onionCalls.Load() != 1 || sovCalls.Load() != 1 {
		t.Fatalf("expected 1 onion + 1 sov callback, got onion=%d sov=%d", onionCalls.Load(), sovCalls.Load())
	}

	// Snapshot + Restore preserves OnionServices.
	snap, err := fsm.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	sink := &cometMemSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("Persist: %v", err)
	}

	store2 := config.NewStore()
	fsm2 := NewFSM(store2, slog.Default())
	var restoreOnion atomic.Int32
	fsm2.SetOnionServiceChangeFunc(func() { restoreOnion.Add(1) })
	if err := fsm2.Restore(io.NopCloser(bytes.NewReader(sink.buf.Bytes()))); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restored, ok := store2.GetOnionService("main-onion"); !ok || restored.BaseDomain != "example.com" {
		t.Fatalf("expected main-onion restored from snapshot, got ok=%v %+v", ok, restored)
	}
	if restoreOnion.Load() != 1 {
		t.Fatalf("expected 1 restore onion callback, got %d", restoreOnion.Load())
	}

	// Delete OnionService.
	applyMsg(2, pb.EntryType_ONION_SERVICE_DELETE, &pb.OnionServiceConfig{Id: "main-onion"})
	if _, ok := store.GetOnionService("main-onion"); ok {
		t.Fatalf("expected main-onion deleted")
	}

	// MergeExistingNodeConfig preserves admin-managed TorOnionEligible across re-registration.
	existing := &pb.EdgeNode{
		Id:               "edge-eu-1",
		TorOnionEligible: pb.TriState_TRI_STATE_ENABLED,
	}
	req := RegisterRequest{NodeID: "edge-eu-1", PublicIP: "198.51.100.10", RaftAddress: "198.51.100.10:4647"}
	merged := req.MergeExistingNodeConfig(existing, "edge-eu-1")
	if merged.TorOnionEligible != pb.TriState_TRI_STATE_ENABLED {
		t.Fatalf("expected TorOnionEligible preserved across re-registration, got %v", merged.TorOnionEligible)
	}
}
