package cluster

import (
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestRegisterRequest_MergeExistingNodeConfigPreservesPerNodeFields(t *testing.T) {
	joinedAt := timestamppb.Now()
	existing := &pb.EdgeNode{
		Id:                   "edge-1",
		Location:             "sydney",
		Continent:            "OC",
		Country:              "AU",
		PublicIp:             "198.51.100.1",
		RaftAddress:          "198.51.100.1:4647",
		JoinedAt:             joinedAt,
		Draining:             true,
		CacheMaxBytes:        128 << 20,
		CacheMaxEntryBytes:   4 << 20,
		CacheEnabled:         pb.TriState_TRI_STATE_DISABLED,
		LogLevel:             "debug",
		Ipv6EgressCapable:    pb.TriState_TRI_STATE_DISABLED,
		SpeedProbesEnabled:   pb.TriState_TRI_STATE_DISABLED,
		WebrtcProbesEnabled:  pb.TriState_TRI_STATE_ENABLED,
		RumCollectionEnabled: pb.TriState_TRI_STATE_DISABLED,
		FetchProxyEnabled:    pb.TriState_TRI_STATE_ENABLED,
	}

	req := RegisterRequest{
		NodeID:        "edge-1",
		PublicIP:      "203.0.113.10",
		PublicIPv6:    "2001:db8::10",
		RaftAddress:   "203.0.113.10:4647",
		AutoLocation:  true,
		AutoContinent: true,
		AutoCountry:   true,
	}

	merged := req.MergeExistingNodeConfig(existing, "edge-1")
	if merged.PublicIp != "203.0.113.10" || merged.PublicIpv6 != "2001:db8::10" || merged.RaftAddress != "203.0.113.10:4647" {
		t.Errorf("expected refreshed network fields, got %+v", merged)
	}
	if merged.Location != "sydney" || merged.Continent != "OC" || merged.Country != "AU" {
		t.Errorf("expected preserved region fields, got loc=%q cont=%q country=%q", merged.Location, merged.Continent, merged.Country)
	}
	if !merged.Draining {
		t.Errorf("expected Draining=true to be preserved across restart")
	}
	if merged.CacheMaxBytes != 128<<20 || merged.CacheMaxEntryBytes != 4<<20 || merged.CacheEnabled != pb.TriState_TRI_STATE_DISABLED {
		t.Errorf("expected cache overrides to be preserved, got max=%d entry=%d enabled=%v", merged.CacheMaxBytes, merged.CacheMaxEntryBytes, merged.CacheEnabled)
	}
	if merged.LogLevel != "debug" || merged.Ipv6EgressCapable != pb.TriState_TRI_STATE_DISABLED {
		t.Errorf("expected log_level and ipv6_egress_capable preserved, got %q / %v", merged.LogLevel, merged.Ipv6EgressCapable)
	}
	if merged.SpeedProbesEnabled != pb.TriState_TRI_STATE_DISABLED ||
		merged.WebrtcProbesEnabled != pb.TriState_TRI_STATE_ENABLED ||
		merged.RumCollectionEnabled != pb.TriState_TRI_STATE_DISABLED ||
		merged.FetchProxyEnabled != pb.TriState_TRI_STATE_ENABLED {
		t.Errorf("expected capability toggles preserved, got speed=%v webrtc=%v rum=%v fetch=%v",
			merged.SpeedProbesEnabled, merged.WebrtcProbesEnabled, merged.RumCollectionEnabled, merged.FetchProxyEnabled)
	}
	if merged.JoinedAt == nil || !merged.JoinedAt.AsTime().Equal(joinedAt.AsTime()) {
		t.Errorf("expected original JoinedAt preserved")
	}
}

func TestFSM_OriginAndEdgeNodeCallbacksFire(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.Default())

	var originCalls atomic.Int32
	var edgeCalls atomic.Int32
	fsm.SetOriginChangeFunc(func(name string, origin *pb.OriginServer) {
		if name == "origin-a" && origin != nil {
			originCalls.Add(1)
		}
	})
	fsm.SetEdgeNodeChangeFunc(func(node *pb.EdgeNode) {
		if node != nil && node.Id == "edge-1" {
			edgeCalls.Add(1)
		}
	})

	originPayload, err := proto.Marshal(&pb.OriginServer{
		Name:          "origin-a",
		Ipv4Addresses: []string{"198.51.100.1"},
		Port:          443,
		Tls:           true,
	})
	if err != nil {
		t.Fatal(err)
	}
	entryOrigin, err := proto.Marshal(&pb.RaftLogEntry{Type: pb.EntryType_ORIGIN_UPDATE, Payload: originPayload})
	if err != nil {
		t.Fatal(err)
	}
	if res := fsm.Apply(&raft.Log{Index: 1, Data: entryOrigin}); res != nil {
		t.Fatalf("apply origin update: %v", res)
	}

	edgePayload, err := proto.Marshal(&pb.EdgeNode{Id: "edge-1", Draining: true, LogLevel: "debug"})
	if err != nil {
		t.Fatal(err)
	}
	entryEdge, err := proto.Marshal(&pb.RaftLogEntry{Type: pb.EntryType_NODE_JOIN, Payload: edgePayload})
	if err != nil {
		t.Fatal(err)
	}
	if res := fsm.Apply(&raft.Log{Index: 2, Data: entryEdge}); res != nil {
		t.Fatalf("apply node join: %v", res)
	}

	if originCalls.Load() != 1 {
		t.Fatalf("expected 1 origin callback, got %d", originCalls.Load())
	}
	if edgeCalls.Load() != 1 {
		t.Fatalf("expected 1 edge node callback, got %d", edgeCalls.Load())
	}
}
