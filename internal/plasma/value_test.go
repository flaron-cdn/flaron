package plasma

import (
	"bytes"
	"testing"
)

func TestValue_IsDeleted(t *testing.T) {
	tests := []struct {
		name     string
		v        Value
		expected bool
	}{
		{"not deleted", Value{}, false},
		{"deleted after set", Value{BaseTime: 10, Deleted: true, DeletedTime: 20}, true},
		{"set after delete (resurrect)", Value{BaseTime: 30, Deleted: true, DeletedTime: 20}, false},
		{"same time (delete wins on tie)", Value{BaseTime: 10, Deleted: true, DeletedTime: 10}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.v.IsDeleted(); got != tc.expected {
				t.Errorf("IsDeleted() = %v, want %v", got, tc.expected)
			}
		})
	}
}

func TestValue_Merge_LWW(t *testing.T) {
	local := &Value{
		Base:     []byte("old"),
		BaseTime: 10,
		BaseNode: "node-a",
	}
	remote := &Value{
		Base:     []byte("new"),
		BaseTime: 20,
		BaseNode: "node-b",
	}

	local.Merge(remote)

	if !bytes.Equal(local.Base, []byte("new")) {
		t.Errorf("Base = %q, want %q", local.Base, "new")
	}
	if local.BaseTime != 20 {
		t.Errorf("BaseTime = %d, want 20", local.BaseTime)
	}
}

func TestValue_Merge_LWW_Tiebreak(t *testing.T) {
	local := &Value{
		Base:     []byte("from-a"),
		BaseTime: 10,
		BaseNode: "node-a",
	}
	remote := &Value{
		Base:     []byte("from-b"),
		BaseTime: 10,
		BaseNode: "node-b",
	}

	local.Merge(remote)

	// node-b > node-a, so remote wins
	if !bytes.Equal(local.Base, []byte("from-b")) {
		t.Errorf("Base = %q, want %q (tiebreak by node ID)", local.Base, "from-b")
	}
}

func TestValue_Merge_PNCounter(t *testing.T) {
	local := &Value{
		PCounters: map[string]int64{"node-a": 5, "node-b": 3},
		NCounters: map[string]int64{"node-a": 1},
	}
	remote := &Value{
		PCounters: map[string]int64{"node-a": 4, "node-b": 7, "node-c": 2},
		NCounters: map[string]int64{"node-a": 3, "node-c": 1},
	}

	local.Merge(remote)

	// PCounters: max per node
	if local.PCounters["node-a"] != 5 {
		t.Errorf("PCounters[node-a] = %d, want 5", local.PCounters["node-a"])
	}
	if local.PCounters["node-b"] != 7 {
		t.Errorf("PCounters[node-b] = %d, want 7", local.PCounters["node-b"])
	}
	if local.PCounters["node-c"] != 2 {
		t.Errorf("PCounters[node-c] = %d, want 2", local.PCounters["node-c"])
	}

	// NCounters: max per node
	if local.NCounters["node-a"] != 3 {
		t.Errorf("NCounters[node-a] = %d, want 3", local.NCounters["node-a"])
	}
	if local.NCounters["node-c"] != 1 {
		t.Errorf("NCounters[node-c] = %d, want 1", local.NCounters["node-c"])
	}
}

func TestValue_Merge_Tombstone(t *testing.T) {
	local := &Value{
		Base:     []byte("alive"),
		BaseTime: 10,
	}
	remote := &Value{
		Deleted:     true,
		DeletedTime: 20,
		DeletedNode: "node-b",
	}

	local.Merge(remote)

	if !local.IsDeleted() {
		t.Error("expected deleted after merge")
	}
}

func TestValue_Merge_Resurrect(t *testing.T) {
	local := &Value{
		Deleted:     true,
		DeletedTime: 10,
		DeletedNode: "node-a",
	}
	remote := &Value{
		Base:     []byte("alive again"),
		BaseTime: 20,
		BaseNode: "node-b",
	}

	local.Merge(remote)

	if local.IsDeleted() {
		t.Error("expected alive after resurrection (BaseTime > DeletedTime)")
	}
	if !bytes.Equal(local.Base, []byte("alive again")) {
		t.Errorf("Base = %q, want %q", local.Base, "alive again")
	}
}

func TestValue_Merge_Idempotent(t *testing.T) {
	a := &Value{
		Base:      []byte("v1"),
		BaseTime:  10,
		BaseNode:  "node-a",
		PCounters: map[string]int64{"node-a": 5},
		UpdatedAt: 10,
	}
	b := a.Clone()

	a.Merge(b)
	a.Merge(b)
	a.Merge(b)

	if !bytes.Equal(a.Base, []byte("v1")) {
		t.Errorf("idempotent merge changed Base")
	}
	if a.PCounters["node-a"] != 5 {
		t.Errorf("idempotent merge changed PCounter")
	}
}

func TestValue_Merge_Commutative(t *testing.T) {
	makeA := func() *Value {
		return &Value{
			Base:      []byte("a"),
			BaseTime:  10,
			BaseNode:  "node-a",
			PCounters: map[string]int64{"node-a": 5},
			UpdatedAt: 10,
		}
	}
	makeB := func() *Value {
		return &Value{
			Base:      []byte("b"),
			BaseTime:  20,
			BaseNode:  "node-b",
			PCounters: map[string]int64{"node-b": 3},
			UpdatedAt: 20,
		}
	}

	// a.Merge(b)
	ab := makeA()
	ab.Merge(makeB())

	// b.Merge(a)
	ba := makeB()
	ba.Merge(makeA())

	if !bytes.Equal(ab.Base, ba.Base) {
		t.Errorf("not commutative: ab.Base=%q, ba.Base=%q", ab.Base, ba.Base)
	}
	if ab.PCounters["node-a"] != ba.PCounters["node-a"] {
		t.Error("PCounters not commutative")
	}
}

func TestValue_EffectiveCounter(t *testing.T) {
	v := &Value{
		Base:      encodeInt64(100),
		PCounters: map[string]int64{"node-a": 10, "node-b": 5},
		NCounters: map[string]int64{"node-a": 3},
	}

	got, ok := v.EffectiveCounter()
	if !ok {
		t.Fatal("expected ok")
	}
	// 100 + 10 + 5 - 3 = 112
	if got != 112 {
		t.Errorf("EffectiveCounter() = %d, want 112", got)
	}
}

func TestValue_EffectiveCounter_Deleted(t *testing.T) {
	v := &Value{
		Base:        encodeInt64(100),
		BaseTime:    10,
		Deleted:     true,
		DeletedTime: 20,
	}

	_, ok := v.EffectiveCounter()
	if ok {
		t.Error("expected not-ok for deleted key")
	}
}

func TestValue_Clone(t *testing.T) {
	original := &Value{
		Base:      []byte("original"),
		BaseTime:  42,
		BaseNode:  "node-x",
		PCounters: map[string]int64{"node-a": 5},
		NCounters: map[string]int64{"node-b": 2},
	}

	clone := original.Clone()

	// Mutate clone — original must not change
	clone.Base[0] = 'X'
	clone.PCounters["node-a"] = 999

	if original.Base[0] == 'X' {
		t.Error("Clone shares Base slice")
	}
	if original.PCounters["node-a"] == 999 {
		t.Error("Clone shares PCounters map")
	}
}
