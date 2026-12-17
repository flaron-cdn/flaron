package cluster

import (
	"bytes"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
)

type cometMemSnapshotSink struct {
	buf bytes.Buffer
}

func (s *cometMemSnapshotSink) Write(p []byte) (int, error) { return s.buf.Write(p) }
func (s *cometMemSnapshotSink) Close() error                { return nil }
func (s *cometMemSnapshotSink) ID() string                  { return "comet-mem" }
func (s *cometMemSnapshotSink) Cancel() error               { return nil }

func TestFSM_CometProfileCRUDAndSnapshotRestore(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.Default())

	var callbacks atomic.Int32
	fsm.SetCometChangeFunc(func() {
		callbacks.Add(1)
	})

	profile := &pb.CometProfile{
		Name:                    "media-main",
		Description:             "Primary media cache",
		Enabled:                 true,
		UpstreamUrls:            []string{"origin://media/files", "https://backup.example.com/files"},
		PathPrefix:              "/files",
		StripQuery:              true,
		MaxObjectBytes:          128 << 20,
		MaxAgeSeconds:           86400,
		ClientCacheTtlSeconds:   3600,
		NegativeCacheTtlSeconds: 120,
		PeerShieldEnabled:       true,
		ShieldNodeIds:           []string{"edge-1"},
		AllowedContentTypes:     []string{"image/", "video/"},
		CustomErrorBodies:       map[int32]string{404: "missing media"},
		UpstreamTimeoutSeconds:  20,
	}

	payload, err := proto.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	entryBytes, err := proto.Marshal(&pb.RaftLogEntry{
		Type:    pb.EntryType_COMET_PROFILE_ADD,
		Payload: payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res := fsm.Apply(&raft.Log{Index: 1, Data: entryBytes}); res != nil {
		t.Fatalf("apply comet profile add: %v", res)
	}

	got, ok := store.GetCometProfile("media-main")
	if !ok || !got.Enabled || len(got.UpstreamUrls) != 2 || got.CreatedAt == 0 || got.UpdatedAt == 0 {
		t.Fatalf("unexpected stored comet profile: ok=%v got=%+v", ok, got)
	}
	if callbacks.Load() != 1 {
		t.Fatalf("expected 1 comet callback, got %d", callbacks.Load())
	}

	// Snapshot + restore into a fresh store preserves CometProfile cleanly.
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
	var restoredCalls atomic.Int32
	fsm2.SetCometChangeFunc(func() { restoredCalls.Add(1) })
	if err := fsm2.Restore(io.NopCloser(bytes.NewReader(sink.buf.Bytes()))); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got2, ok2 := store2.GetCometProfile("media-main")
	if !ok2 || got2.PathPrefix != "/files" || got2.CustomErrorBodies[404] != "missing media" {
		t.Fatalf("unexpected restored comet profile: ok=%v got=%+v", ok2, got2)
	}
	if restoredCalls.Load() != 1 {
		t.Fatalf("expected comet callback on restore, got %d", restoredCalls.Load())
	}

	// Delete fires callback and removes profile.
	delPayload, _ := proto.Marshal(&pb.CometProfile{Name: "media-main"})
	delEntry, _ := proto.Marshal(&pb.RaftLogEntry{Type: pb.EntryType_COMET_PROFILE_DELETE, Payload: delPayload})
	if res := fsm.Apply(&raft.Log{Index: 2, Data: delEntry}); res != nil {
		t.Fatalf("apply comet profile delete: %v", res)
	}
	if _, exists := store.GetCometProfile("media-main"); exists {
		t.Fatalf("expected comet profile deleted")
	}
	if callbacks.Load() != 2 {
		t.Fatalf("expected 2 comet callbacks after delete, got %d", callbacks.Load())
	}
}

func TestRegisterRequest_MergeExistingNodeConfigPreservesCometFields(t *testing.T) {
	existing := &pb.EdgeNode{
		Id:                  "edge-1",
		CometCacheMaxBytes:  5 << 30,
		CometCacheMaxFiles:  50000,
		CometEnabled:        pb.TriState_TRI_STATE_DISABLED,
		CometShieldEligible: pb.TriState_TRI_STATE_ENABLED,
	}
	req := RegisterRequest{
		NodeID:      "edge-1",
		PublicIP:    "198.51.100.42",
		RaftAddress: "198.51.100.42:4647",
	}
	merged := req.MergeExistingNodeConfig(existing, "edge-1")
	if merged.CometCacheMaxBytes != 5<<30 ||
		merged.CometCacheMaxFiles != 50000 ||
		merged.CometEnabled != pb.TriState_TRI_STATE_DISABLED ||
		merged.CometShieldEligible != pb.TriState_TRI_STATE_ENABLED {
		t.Fatalf("expected Comet EdgeNode fields preserved across restart, got %+v", merged)
	}
}
