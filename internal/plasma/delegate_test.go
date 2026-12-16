package plasma

import (
	"bytes"
	"io"
	"log/slog"
	"testing"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestDelegate_LocalStateMergeRemoteState(t *testing.T) {
	storeA := newTestStore("node-a")
	storeB := newTestStore("node-b")

	_ = storeA.Set("f1", "k1", []byte("from-a"))
	_ = storeB.Set("f1", "k2", []byte("from-b"))

	delegateA := NewDelegate(storeA, "node-a", testLogger())
	delegateB := NewDelegate(storeB, "node-b", testLogger())

	stateA := delegateA.LocalState(false)
	stateB := delegateB.LocalState(false)

	delegateA.MergeRemoteState(stateB, false)
	delegateB.MergeRemoteState(stateA, false)

	v1, ok := storeA.Get("f1", "k2")
	if !ok || !bytes.Equal(v1, []byte("from-b")) {
		t.Errorf("node-a missing k2: got %q/%v", v1, ok)
	}

	v2, ok := storeB.Get("f1", "k1")
	if !ok || !bytes.Equal(v2, []byte("from-a")) {
		t.Errorf("node-b missing k1: got %q/%v", v2, ok)
	}
}

func TestDelegate_NotifyMsg(t *testing.T) {
	store := newTestStore("node-a")
	delegate := NewDelegate(store, "node-a", testLogger())

	delta := &Delta{
		SiteID: "f",
		Key:    "remote-key",
		Value: &Value{
			Base:      []byte("remote-val"),
			BaseTime:  99999,
			BaseNode:  "node-b",
			UpdatedAt: 99999,
		},
	}

	encoded, err := EncodeDelta(delta)
	if err != nil {
		t.Fatalf("EncodeDelta: %v", err)
	}

	delegate.NotifyMsg(encoded)

	val, ok := store.Get("f", "remote-key")
	if !ok || !bytes.Equal(val, []byte("remote-val")) {
		t.Errorf("after NotifyMsg: got %q/%v, want remote-val/true", val, ok)
	}
}

func TestDelegate_NotifyMsg_InvalidJSON(t *testing.T) {
	store := newTestStore("node-a")
	delegate := NewDelegate(store, "node-a", testLogger())

	delegate.NotifyMsg([]byte("not json"))

	if store.TotalKeys() != 0 {
		t.Error("invalid message should not create keys")
	}
}

func TestDelegate_NotifyMsg_InvalidKey(t *testing.T) {
	store := newTestStore("node-a")
	delegate := NewDelegate(store, "node-a", testLogger())

	delta := &Delta{
		SiteID: "f",
		Key:    "bad key!",
		Value:  &Value{Base: []byte("x"), UpdatedAt: 1},
	}
	encoded, _ := EncodeDelta(delta)
	delegate.NotifyMsg(encoded)

	if store.TotalKeys() != 0 {
		t.Error("invalid key should be rejected")
	}
}

func TestEncodeDecode_RoundTrip(t *testing.T) {
	original := &Delta{
		SiteID: "my-site.example.com",
		Key:    "my-key",
		Value: &Value{
			Base:      []byte("hello"),
			BaseTime:  12345,
			BaseNode:  "node-x",
			PCounters: map[string]int64{"node-x": 10},
			UpdatedAt: 12345,
		},
	}

	data, err := EncodeDelta(original)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	decoded, err := DecodeDelta(data)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if decoded.SiteID != original.SiteID {
		t.Errorf("SiteID: %q != %q", decoded.SiteID, original.SiteID)
	}
	if decoded.Key != original.Key {
		t.Errorf("Key: %q != %q", decoded.Key, original.Key)
	}
	if !bytes.Equal(decoded.Value.Base, original.Value.Base) {
		t.Errorf("Base: %q != %q", decoded.Value.Base, original.Value.Base)
	}
	if decoded.Value.PCounters["node-x"] != 10 {
		t.Errorf("PCounters: %v", decoded.Value.PCounters)
	}
}

func TestDelegate_NodeMeta(t *testing.T) {
	d := NewDelegate(newTestStore("n"), "n", testLogger())
	if meta := d.NodeMeta(256); meta != nil {
		t.Errorf("expected nil metadata, got %v", meta)
	}
}

func TestDelegate_GetBroadcasts(t *testing.T) {
	d := NewDelegate(newTestStore("n"), "n", testLogger())
	if msgs := d.GetBroadcasts(0, 1024); msgs != nil {
		t.Errorf("expected nil broadcasts, got %v", msgs)
	}
}
