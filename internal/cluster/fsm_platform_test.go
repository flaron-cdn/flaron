package cluster

import (
	"bytes"
	"io"
	"log/slog"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
)

func applyEntry(t *testing.T, fsm *FSM, et pb.EntryType, msg proto.Message, idx uint64) {
	t.Helper()
	payload, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	raw, err := proto.Marshal(&pb.RaftLogEntry{Type: et, Payload: payload})
	if err != nil {
		t.Fatalf("marshal raft log entry: %v", err)
	}
	if res := fsm.Apply(&raft.Log{Index: idx, Data: raw}); res != nil {
		t.Fatalf("fsm.Apply(%v) failed: %v", et, res)
	}
}

func TestFSMPlatformEntriesAndCallbacks(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.New(slog.NewTextHandler(io.Discard, nil)))

	var mapEvents []pb.EntryType
	var wafUpdates int
	var globalUpdates int
	var domainEvents []string
	var quasarCfgUpdates int

	fsm.SetAuroraMapChangeFunc(func(et pb.EntryType, m *pb.AuroraMapEntry) {
		mapEvents = append(mapEvents, et)
	})
	fsm.SetWAFConfigChangeFunc(func(cfg *pb.WAFConfig) {
		wafUpdates++
	})
	fsm.SetGlobalSettingsChangeFunc(func(cfg *pb.GlobalSettings) {
		globalUpdates++
	})
	fsm.SetDomainConfigChangeFunc(func(domain string, cfg *pb.DomainConfig) {
		domainEvents = append(domainEvents, domain)
	})
	fsm.SetQuasarClusterConfigChangeFunc(func(cfg *pb.QuasarClusterConfig) {
		quasarCfgUpdates++
	})

	// 1. Aurora Map Set & Delete
	applyEntry(t, fsm, pb.EntryType_AURORA_MAP_SET, &pb.AuroraMapEntry{
		Id:      "m1",
		Domain:  "example.com",
		Name:    "tokens",
		Entries: map[string]string{"abc": "1"},
	}, 1)
	if m, ok := store.GetAuroraMap("example.com", "tokens"); !ok || m.Entries["abc"] != "1" {
		t.Fatalf("expected aurora map stored, got %+v %v", m, ok)
	}
	if len(mapEvents) != 1 || mapEvents[0] != pb.EntryType_AURORA_MAP_SET {
		t.Fatalf("unexpected mapEvents: %+v", mapEvents)
	}

	// 2. Quasar Cluster Config
	applyEntry(t, fsm, pb.EntryType_QUASAR_CLUSTER_CONFIG_SET, &pb.QuasarClusterConfig{
		DefaultReplicationLevel: pb.ReplicationLevel_REPLICATION_TWO,
		MaxUploadBytes:          10485760,
		GcIntervalSeconds:       3600,
	}, 2)
	if qcfg := store.GetQuasarClusterConfig(); qcfg == nil || qcfg.MaxUploadBytes != 10485760 {
		t.Fatalf("expected quasar cluster config stored, got %+v", qcfg)
	}
	if quasarCfgUpdates != 1 {
		t.Fatalf("expected 1 quasarCfgUpdates, got %d", quasarCfgUpdates)
	}

	// 3. DomainConfig created_at/updated_at auto-populated and preserved
	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain: "example.com",
		Origin: "origin-1",
	}, 3)
	dc1, ok := store.GetDomain("example.com")
	if !ok || dc1.CreatedAt == nil || dc1.UpdatedAt == nil {
		t.Fatalf("expected CreatedAt and UpdatedAt set, got %+v", dc1)
	}
	origCreated := dc1.CreatedAt.AsTime()
	applyEntry(t, fsm, pb.EntryType_CONFIG_UPDATE, &pb.DomainConfig{
		Domain:       "example.com",
		Origin:       "origin-2",
		CacheEnabled: true,
	}, 4)
	dc2, _ := store.GetDomain("example.com")
	if !dc2.CreatedAt.AsTime().Equal(origCreated) {
		t.Fatalf("expected CreatedAt preserved across update: %v vs %v", dc2.CreatedAt.AsTime(), origCreated)
	}

	// 4. AllowedPeer label update preserves AddedAt/AddedBy
	applyEntry(t, fsm, pb.EntryType_ALLOWED_PEER_ADD, &pb.AllowedPeer{
		Ip:      "203.0.113.50",
		Label:   "edge-old",
		AddedAt: 1700000000,
		AddedBy: "alice",
	}, 5)
	applyEntry(t, fsm, pb.EntryType_ALLOWED_PEER_ADD, &pb.AllowedPeer{
		Ip:    "203.0.113.50",
		Label: "edge-new",
	}, 6)
	peer, ok := store.GetAllowedPeer("203.0.113.50")
	if !ok || peer.Label != "edge-new" || peer.AddedAt != 1700000000 || peer.AddedBy != "alice" {
		t.Fatalf("expected label update to preserve AddedAt/AddedBy, got %+v", peer)
	}

	// 5. Exact DNS update & delete via FSM
	recA1 := &pb.DNSRecord{Zone: "example.com", Name: "www", Type: pb.DNSRecordType_A, Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "203.0.113.1"}}
	recA2 := &pb.DNSRecord{Zone: "example.com", Name: "www", Type: pb.DNSRecordType_A, Ttl: 300, Rdata: &pb.DNSRecord_Value{Value: "203.0.113.2"}}
	applyEntry(t, fsm, pb.EntryType_DNS_RECORD_CHANGE, recA1, 7)
	applyEntry(t, fsm, pb.EntryType_DNS_RECORD_CHANGE, recA2, 8)
	recA1New := &pb.DNSRecord{Zone: "example.com", Name: "www", Type: pb.DNSRecordType_A, Ttl: 600, Rdata: &pb.DNSRecord_Value{Value: "203.0.113.9"}}
	applyEntry(t, fsm, pb.EntryType_DNS_RECORD_UPDATE_EXACT, &pb.DNSRecordUpdate{OldRecord: recA1, NewRecord: recA1New}, 9)
	applyEntry(t, fsm, pb.EntryType_DNS_RECORD_DELETE_EXACT, recA2, 10)
	recs := store.GetDNSRecords("example.com", "www", pb.DNSRecordType_A)
	if len(recs) != 1 || recs[0].GetValue() != "203.0.113.9" || recs[0].Ttl != 600 {
		t.Fatalf("expected only updated A record 203.0.113.9, got %+v", recs)
	}

	// 6. WAF & GlobalSettings callbacks
	applyEntry(t, fsm, pb.EntryType_WAF_RULE_UPDATE, &pb.WAFConfig{GlobalEnabled: true, DefaultParanoiaLevel: 2}, 11)
	applyEntry(t, fsm, pb.EntryType_GLOBAL_SETTINGS_UPDATE, &pb.GlobalSettings{DefaultTtl: 120}, 12)
	if wafUpdates != 1 || globalUpdates != 1 {
		t.Fatalf("expected wafUpdates=1 globalUpdates=1, got %d %d", wafUpdates, globalUpdates)
	}

	// 7. Snapshot -> Restore round-trip invokes callbacks
	snap, err := fsm.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	var buf bytes.Buffer
	if err := snap.Persist(&memSnapshotSink{Buffer: &buf}); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	store2 := config.NewStore()
	fsm2 := NewFSM(store2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	restoredMaps, restoredWAF, restoredGlobal, restoredQuasarCfg := 0, 0, 0, 0
	fsm2.SetAuroraMapChangeFunc(func(et pb.EntryType, m *pb.AuroraMapEntry) { restoredMaps++ })
	fsm2.SetWAFConfigChangeFunc(func(cfg *pb.WAFConfig) { restoredWAF++ })
	fsm2.SetGlobalSettingsChangeFunc(func(cfg *pb.GlobalSettings) { restoredGlobal++ })
	fsm2.SetQuasarClusterConfigChangeFunc(func(cfg *pb.QuasarClusterConfig) { restoredQuasarCfg++ })

	if err := fsm2.Restore(io.NopCloser(&buf)); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restoredMaps != 1 || restoredWAF != 1 || restoredGlobal != 1 || restoredQuasarCfg != 1 {
		t.Fatalf("restore callbacks mismatch: maps=%d waf=%d global=%d quasarCfg=%d",
			restoredMaps, restoredWAF, restoredGlobal, restoredQuasarCfg)
	}

	// 8. Aurora Map Delete
	applyEntry(t, fsm, pb.EntryType_AURORA_MAP_DELETE, &pb.AuroraMapEntry{Domain: "example.com", Name: "tokens"}, 13)
	if _, ok := store.GetAuroraMap("example.com", "tokens"); ok {
		t.Fatal("expected aurora map deleted")
	}
}

type memSnapshotSink struct {
	*bytes.Buffer
}

func (m *memSnapshotSink) ID() string    { return "mem" }
func (m *memSnapshotSink) Cancel() error { return nil }
func (m *memSnapshotSink) Close() error  { return nil }
