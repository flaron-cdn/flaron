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

func TestFSM_SovereigntyGroup_LifecycleAndSnapshotRestore(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.Default())

	var sovCalls atomic.Int32
	fsm.SetSovereigntyChangeFunc(func() {
		sovCalls.Add(1)
	})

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

	applyMsg(1, pb.EntryType_SOVEREIGNTY_GROUP_UPSERT, &pb.SovereigntyPolicyGroup{
		Id:          "eu-gdpr",
		Name:        "EU-Only (GDPR)",
		Description: "Restrict to EU edge nodes",
		Policy: &pb.EdgeSovereigntyPolicy{
			Mode:                 pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_ALLOW,
			Continents:           []string{"eu"},
			StrictCertResidency:  true,
			StrictCacheResidency: true,
			FailClosedUnknownGeo: true,
		},
	})

	got, ok := store.GetSovereigntyGroup("eu-gdpr")
	if !ok || got.Name != "EU-Only (GDPR)" || len(got.Policy.Continents) != 1 || got.Policy.Continents[0] != "EU" {
		t.Fatalf("unexpected stored sovereignty group: ok=%v got=%+v", ok, got)
	}
	if sovCalls.Load() != 1 {
		t.Fatalf("expected 1 sovereignty callback, got %d", sovCalls.Load())
	}

	// Snapshot + Restore preserves sovereignty groups.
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
	var restoreCalls atomic.Int32
	fsm2.SetSovereigntyChangeFunc(func() { restoreCalls.Add(1) })
	if err := fsm2.Restore(io.NopCloser(bytes.NewReader(sink.buf.Bytes()))); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restored, ok := store2.GetSovereigntyGroup("eu-gdpr"); !ok || restored.Name != "EU-Only (GDPR)" {
		t.Fatalf("expected eu-gdpr restored from snapshot, got ok=%v %+v", ok, restored)
	}
	if restoreCalls.Load() != 1 {
		t.Fatalf("expected 1 restore callback, got %d", restoreCalls.Load())
	}

	// Delete group.
	applyMsg(2, pb.EntryType_SOVEREIGNTY_GROUP_DELETE, &pb.SovereigntyPolicyGroup{Id: "eu-gdpr"})
	if _, ok := store.GetSovereigntyGroup("eu-gdpr"); ok {
		t.Fatalf("expected eu-gdpr deleted")
	}
	if sovCalls.Load() != 2 {
		t.Fatalf("expected 2 sovereignty callbacks, got %d", sovCalls.Load())
	}
}
