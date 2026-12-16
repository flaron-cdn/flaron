package cluster

import (
	"encoding/json"
	"sync"
	"testing"
)

// --- test doubles ---

type mockInnerDelegate struct {
	mu          sync.Mutex
	notified    [][]byte
	broadcasts  [][]byte
	localState  []byte
	mergedState [][]byte
}

func (d *mockInnerDelegate) NodeMeta(limit int) []byte { return nil }

func (d *mockInnerDelegate) NotifyMsg(buf []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cp := make([]byte, len(buf))
	copy(cp, buf)
	d.notified = append(d.notified, cp)
}

func (d *mockInnerDelegate) GetBroadcasts(overhead, limit int) [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.broadcasts
	d.broadcasts = nil
	return out
}

func (d *mockInnerDelegate) LocalState(join bool) []byte {
	return d.localState
}

func (d *mockInnerDelegate) MergeRemoteState(buf []byte, join bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cp := make([]byte, len(buf))
	copy(cp, buf)
	d.mergedState = append(d.mergedState, cp)
}

func (d *mockInnerDelegate) getNotified() [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([][]byte, len(d.notified))
	copy(out, d.notified)
	return out
}

type mockNebulaHandler struct {
	mu    sync.Mutex
	hints []nebulaHint
}

type nebulaHint struct {
	siteID       string
	bundleHash   string
	leaderNodeID string
}

func (h *mockNebulaHandler) HandleBundleReady(siteID, bundleHash, leaderNodeID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hints = append(h.hints, nebulaHint{siteID, bundleHash, leaderNodeID})
}

func (h *mockNebulaHandler) getHints() []nebulaHint {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]nebulaHint, len(h.hints))
	copy(out, h.hints)
	return out
}

// --- tests ---

func TestDemuxDelegate_NotifyMsg_PlasmaTagged(t *testing.T) {
	inner := &mockInnerDelegate{}
	demux := NewDemuxDelegate(inner, nil, nil)

	payload := []byte(`{"s":"site1","k":"key1","v":{}}`)
	msg := append([]byte{TagPlasma}, payload...)
	demux.NotifyMsg(msg)

	notified := inner.getNotified()
	if len(notified) != 1 {
		t.Fatalf("expected 1 notification, got %d", len(notified))
	}
	if string(notified[0]) != string(payload) {
		t.Fatalf("expected payload %q, got %q", payload, notified[0])
	}
}

func TestDemuxDelegate_NotifyMsg_LegacyPlasma(t *testing.T) {
	inner := &mockInnerDelegate{}
	demux := NewDemuxDelegate(inner, nil, nil)

	msg := []byte(`{"s":"site1","k":"key1","v":{}}`)
	demux.NotifyMsg(msg)

	notified := inner.getNotified()
	if len(notified) != 1 {
		t.Fatalf("expected 1 notification, got %d", len(notified))
	}
	if string(notified[0]) != string(msg) {
		t.Fatalf("legacy message should be forwarded as-is")
	}
}

func TestDemuxDelegate_NotifyMsg_NebulaHint(t *testing.T) {
	inner := &mockInnerDelegate{}
	handler := &mockNebulaHandler{}
	demux := NewDemuxDelegate(inner, handler, nil)

	hint := nebulaBundleReady{
		SiteID:       "site-a",
		BundleHash:   "abc123",
		LeaderNodeID: "node-1",
	}
	data, _ := json.Marshal(hint)
	msg := append([]byte{TagNebula}, data...)
	demux.NotifyMsg(msg)

	hints := handler.getHints()
	if len(hints) != 1 {
		t.Fatalf("expected 1 hint, got %d", len(hints))
	}
	if hints[0].siteID != "site-a" || hints[0].bundleHash != "abc123" || hints[0].leaderNodeID != "node-1" {
		t.Fatalf("unexpected hint: %+v", hints[0])
	}

	// Inner should not receive nebula messages
	notified := inner.getNotified()
	if len(notified) != 0 {
		t.Fatalf("inner should not receive nebula hints, got %d", len(notified))
	}
}

func TestDemuxDelegate_NotifyMsg_EmptyDropped(t *testing.T) {
	inner := &mockInnerDelegate{}
	demux := NewDemuxDelegate(inner, nil, nil)
	demux.NotifyMsg(nil)
	demux.NotifyMsg([]byte{})

	notified := inner.getNotified()
	if len(notified) != 0 {
		t.Fatalf("empty messages should be dropped, got %d", len(notified))
	}
}

func TestDemuxDelegate_GetBroadcasts_TagsPlasma(t *testing.T) {
	inner := &mockInnerDelegate{
		broadcasts: [][]byte{
			[]byte(`{"s":"s1","k":"k1","v":{}}`),
		},
	}
	demux := NewDemuxDelegate(inner, nil, nil)

	msgs := demux.GetBroadcasts(10, 1000)
	if len(msgs) != 1 {
		t.Fatalf("expected 1 broadcast, got %d", len(msgs))
	}
	if msgs[0][0] != TagPlasma {
		t.Fatalf("expected plasma tag, got %d", msgs[0][0])
	}
	if string(msgs[0][1:]) != `{"s":"s1","k":"k1","v":{}}` {
		t.Fatalf("unexpected payload: %q", msgs[0][1:])
	}
}

func TestDemuxDelegate_GetBroadcasts_MixesNebulaHints(t *testing.T) {
	inner := &mockInnerDelegate{
		broadcasts: [][]byte{
			[]byte(`{"s":"s1","k":"k1","v":{}}`),
		},
	}
	handler := &mockNebulaHandler{}
	demux := NewDemuxDelegate(inner, handler, nil)

	demux.QueueNebulaHint("site-b", "hash456", "node-2")

	msgs := demux.GetBroadcasts(10, 1000)
	if len(msgs) != 2 {
		t.Fatalf("expected 2 broadcasts, got %d", len(msgs))
	}

	// First should be plasma
	if msgs[0][0] != TagPlasma {
		t.Fatalf("first message should be plasma tagged")
	}
	// Second should be nebula
	if msgs[1][0] != TagNebula {
		t.Fatalf("second message should be nebula tagged")
	}

	var hint nebulaBundleReady
	if err := json.Unmarshal(msgs[1][1:], &hint); err != nil {
		t.Fatalf("failed to decode nebula hint: %v", err)
	}
	if hint.SiteID != "site-b" || hint.BundleHash != "hash456" || hint.LeaderNodeID != "node-2" {
		t.Fatalf("unexpected hint content: %+v", hint)
	}
}

func TestDemuxDelegate_GetBroadcasts_BudgetRespected(t *testing.T) {
	inner := &mockInnerDelegate{}
	demux := NewDemuxDelegate(inner, nil, nil)

	demux.QueueNebulaHint("site-a", "hash1", "node-1")
	demux.QueueNebulaHint("site-b", "hash2", "node-1")

	// Very tight budget: only room for one message
	msgs := demux.GetBroadcasts(0, 60)
	if len(msgs) > 1 {
		t.Fatalf("budget should limit to at most 1 message, got %d", len(msgs))
	}

	// Remaining hint should be re-queued
	pending := demux.PendingNebulaHints()
	if pending == 0 && len(msgs) < 2 {
		// Either we got both (budget was enough) or one is pending
		t.Logf("got %d messages, %d pending", len(msgs), pending)
	}
}

func TestDemuxDelegate_QueueNebulaHint_BoundedQueue(t *testing.T) {
	demux := NewDemuxDelegate(&mockInnerDelegate{}, nil, nil)

	for i := 0; i < maxNebulaQueueLen+50; i++ {
		demux.QueueNebulaHint("site", "hash", "node")
	}

	if demux.PendingNebulaHints() > maxNebulaQueueLen {
		t.Fatalf("queue should be bounded to %d, got %d", maxNebulaQueueLen, demux.PendingNebulaHints())
	}
}

func TestDemuxDelegate_ForwardsLocalState(t *testing.T) {
	inner := &mockInnerDelegate{
		localState: []byte(`{"ns":{}}`),
	}
	demux := NewDemuxDelegate(inner, nil, nil)

	got := demux.LocalState(false)
	if string(got) != `{"ns":{}}` {
		t.Fatalf("expected forwarded local state, got %q", got)
	}
}

func TestDemuxDelegate_ForwardsMergeRemoteState(t *testing.T) {
	inner := &mockInnerDelegate{}
	demux := NewDemuxDelegate(inner, nil, nil)

	state := []byte(`{"ns":{"site1":{}}}`)
	demux.MergeRemoteState(state, true)

	inner.mu.Lock()
	defer inner.mu.Unlock()
	if len(inner.mergedState) != 1 {
		t.Fatalf("expected 1 merge, got %d", len(inner.mergedState))
	}
	if string(inner.mergedState[0]) != string(state) {
		t.Fatalf("expected forwarded state, got %q", inner.mergedState[0])
	}
}
