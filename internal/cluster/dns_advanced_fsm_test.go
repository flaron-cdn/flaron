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

func TestFSM_AdvancedDNS_PoolsTokensZoneSyncAndSnapshot(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.Default())

	var poolCalls, tokenCalls, zoneCalls atomic.Int32
	fsm.SetDNSPoolChangeFunc(func() { poolCalls.Add(1) })
	fsm.SetDNSTokenChangeFunc(func() { tokenCalls.Add(1) })
	fsm.SetDNSZoneChangeFunc(func(string) { zoneCalls.Add(1) })

	applyMsg := func(idx uint64, typ pb.EntryType, msg proto.Message) {
		t.Helper()
		payload, err := proto.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		data, err := proto.Marshal(&pb.RaftLogEntry{Type: typ, Payload: payload})
		if err != nil {
			t.Fatal(err)
		}
		if res := fsm.Apply(&raft.Log{Index: idx, Data: data}); res != nil {
			t.Fatalf("apply %s: %v", typ, res)
		}
	}

	// 1. DNSPool upsert.
	applyMsg(1, pb.EntryType_DNS_POOL_UPSERT, &pb.DNSPool{
		Name:        "eu-pool",
		Description: "EU origins",
		Strategy:    pb.DNSPoolStrategy_DNS_POOL_WEIGHTED,
		Endpoints: []*pb.DNSPoolEndpoint{
			{Id: "ep1", Address: "198.51.100.1", Weight: 100, Enabled: true},
		},
		HealthCheck: &pb.DNSPoolHealthCheck{
			Protocol:        "https",
			Path:            "/health",
			Port:            443,
			IntervalSeconds: 15,
		},
	})
	if got, ok := store.GetDNSPool("eu-pool"); !ok || len(got.Endpoints) != 1 || got.CreatedAt == 0 {
		t.Fatalf("unexpected pool: ok=%v got=%+v", ok, got)
	}
	if poolCalls.Load() != 1 {
		t.Fatalf("expected 1 pool callback, got %d", poolCalls.Load())
	}

	// 2. DNSToken upsert + lookup by hash and TSIG key name.
	applyMsg(2, pb.EntryType_DNS_TOKEN_UPSERT, &pb.DNSToken{
		Id:            "tok-1",
		Name:          "home-ddns",
		Zone:          "example.test",
		AllowedNames:  []string{"home"},
		AllowedTypes:  []string{"A", "AAAA"},
		TokenHash:     "deadbeef01234567",
		TsigKeyName:   "home.example.test.",
		TsigAlgorithm: "hmac-sha256",
		TsigSecret:    "c2VjcmV0",
		Enabled:       true,
	})
	if tok, ok := store.GetDNSTokenByHash("deadbeef01234567"); !ok || tok.Id != "tok-1" {
		t.Fatalf("GetDNSTokenByHash failed: ok=%v tok=%+v", ok, tok)
	}
	if tok, ok := store.GetDNSTokenByTSIGName("HOME.EXAMPLE.TEST"); !ok || tok.Id != "tok-1" {
		t.Fatalf("GetDNSTokenByTSIGName failed: ok=%v tok=%+v", ok, tok)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected 1 token callback, got %d", tokenCalls.Load())
	}

	// 3. Secondary zone + atomic DNS_ZONE_SYNC_RECORDS replacement with new record types.
	applyMsg(3, pb.EntryType_DNS_ZONE_CHANGE, &pb.ZoneConfig{
		Zone:            "example.test",
		PrimaryNs:       "ns1.example.test.",
		AdminEmail:      "admin.example.test.",
		Serial:          1,
		CnameFlattening: true,
		Secondary: &pb.ZoneSecondaryConfig{
			Enabled:        true,
			PrimaryServers: []string{"198.51.100.2:53"},
		},
	})
	applyMsg(4, pb.EntryType_DNS_ZONE_SYNC_RECORDS, &pb.DNSZoneSyncPayload{
		Zone:   "example.test",
		Serial: 42,
		Records: []*pb.DNSRecord{
			{Zone: "example.test", Name: "@", Type: pb.DNSRecordType_CAA, Ttl: 300, Rdata: &pb.DNSRecord_Caa{Caa: &pb.CAARecord{Flags: 0, Tag: "issue", Value: "letsencrypt.org"}}},
			{Zone: "example.test", Name: "@", Type: pb.DNSRecordType_HTTPS, Ttl: 300, Rdata: &pb.DNSRecord_Svcb{Svcb: &pb.SVCBRecord{Priority: 1, Target: ".", Params: map[string]string{"alpn": "h2,h3"}}}},
			{Zone: "example.test", Name: "www", Type: pb.DNSRecordType_POOL, Ttl: 60, Rdata: &pb.DNSRecord_Value{Value: "eu-pool"}},
		},
	})
	if z, ok := store.GetDNSZone("example.test"); !ok || z.Serial != 42 || z.Secondary.LastSyncSerial != 42 {
		t.Fatalf("unexpected synced zone: ok=%v z=%+v", ok, z)
	}
	if recs := store.GetDNSRecords("example.test", "@", pb.DNSRecordType_CAA); len(recs) != 1 || recs[0].GetCaa().Tag != "issue" {
		t.Fatalf("unexpected CAA records: %+v", recs)
	}
	if recs := store.GetDNSRecords("example.test", "@", pb.DNSRecordType_HTTPS); len(recs) != 1 || recs[0].GetSvcb().Params["alpn"] != "h2,h3" {
		t.Fatalf("unexpected HTTPS records: %+v", recs)
	}
	if zoneCalls.Load() != 2 {
		t.Fatalf("expected 2 zone callbacks, got %d", zoneCalls.Load())
	}

	// 4. Snapshot + Restore preserves pools, tokens, and synced records.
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
	if err := fsm2.Restore(io.NopCloser(bytes.NewReader(sink.buf.Bytes()))); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if _, ok := store2.GetDNSPool("eu-pool"); !ok {
		t.Fatalf("expected eu-pool restored from snapshot")
	}
	if _, ok := store2.GetDNSToken("tok-1"); !ok {
		t.Fatalf("expected tok-1 restored from snapshot")
	}

	// 5. Delete pool and token cleanly.
	applyMsg(5, pb.EntryType_DNS_POOL_DELETE, &pb.DNSPool{Name: "eu-pool"})
	applyMsg(6, pb.EntryType_DNS_TOKEN_DELETE, &pb.DNSToken{Id: "tok-1"})
	if _, ok := store.GetDNSPool("eu-pool"); ok {
		t.Fatalf("expected eu-pool deleted")
	}
	if _, ok := store.GetDNSToken("tok-1"); ok {
		t.Fatalf("expected tok-1 deleted")
	}
}

func TestFSM_AdvancedDNS_RecordChangePreservesStructuredRdata(t *testing.T) {
	store := config.NewStore()
	fsm := NewFSM(store, slog.Default())

	applyRec := func(idx uint64, rec *pb.DNSRecord) {
		t.Helper()
		raw, err := proto.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal record: %v", err)
		}
		entry, err := proto.Marshal(&pb.RaftLogEntry{Type: pb.EntryType_DNS_RECORD_CHANGE, Payload: raw})
		if err != nil {
			t.Fatalf("marshal entry: %v", err)
		}
		if res := fsm.Apply(&raft.Log{Index: idx, Term: 1, Data: entry}); res != nil {
			t.Fatalf("fsm.Apply(%d): %v", idx, res)
		}
	}

	cases := []struct {
		name string
		rec  *pb.DNSRecord
	}{
		{
			name: "CAA",
			rec: &pb.DNSRecord{
				Zone: "example.test", Name: "@", Type: pb.DNSRecordType_CAA, Ttl: 300,
				Rdata: &pb.DNSRecord_Caa{Caa: &pb.CAARecord{Flags: 0, Tag: "issue", Value: "letsencrypt.org"}},
			},
		},
		{
			name: "HTTPS",
			rec: &pb.DNSRecord{
				Zone: "example.test", Name: "@", Type: pb.DNSRecordType_HTTPS, Ttl: 300,
				Rdata: &pb.DNSRecord_Svcb{Svcb: &pb.SVCBRecord{Priority: 1, Target: ".", Params: map[string]string{"alpn": "h2,h3"}}},
			},
		},
		{
			name: "SVCB",
			rec: &pb.DNSRecord{
				Zone: "example.test", Name: "_dns", Type: pb.DNSRecordType_SVCB, Ttl: 300,
				Rdata: &pb.DNSRecord_Svcb{Svcb: &pb.SVCBRecord{Priority: 1, Target: "ns1.example.test."}},
			},
		},
		{
			name: "TLSA",
			rec: &pb.DNSRecord{
				Zone: "example.test", Name: "_443._tcp", Type: pb.DNSRecordType_TLSA, Ttl: 300,
				Rdata: &pb.DNSRecord_Tlsa{Tlsa: &pb.TLSARecord{Usage: 3, Selector: 1, MatchingType: 1, Certificate: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
			},
		},
		{
			name: "SSHFP",
			rec: &pb.DNSRecord{
				Zone: "example.test", Name: "host", Type: pb.DNSRecordType_SSHFP, Ttl: 300,
				Rdata: &pb.DNSRecord_Sshfp{Sshfp: &pb.SSHFPRecord{Algorithm: 4, FpType: 2, Fingerprint: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}},
			},
		},
	}

	for i, tc := range cases {
		applyRec(uint64(i+1), tc.rec)
		got := store.GetDNSRecords(tc.rec.Zone, tc.rec.Name, tc.rec.Type)
		if len(got) != 1 {
			t.Fatalf("%s: expected 1 record stored after DNS_RECORD_CHANGE, got %d", tc.name, len(got))
		}
	}

	// Empty rdata still deletes matching RRset (ACME challenge cleanup semantics).
	applyRec(100, &pb.DNSRecord{Zone: "example.test", Name: "@", Type: pb.DNSRecordType_CAA})
	if got := store.GetDNSRecords("example.test", "@", pb.DNSRecordType_CAA); len(got) != 0 {
		t.Fatalf("expected CAA deleted on empty rdata, got %d", len(got))
	}
}
