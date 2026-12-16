package admin_test

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/plasma"
	"github.com/flaron-cdn/flaron/internal/spark"
)

func newSparkTestHandler(t *testing.T, isLeader bool) (*admin.Handler, *spark.Store) {
	t.Helper()
	store := newTestStore()
	dbPath := filepath.Join(t.TempDir(), "spark_test.db")
	ss, err := spark.Open(dbPath, spark.WithMinTTL(1))
	if err != nil {
		t.Fatalf("open spark: %v", err)
	}
	t.Cleanup(func() { ss.Close() })

	proposer := &mockRaftProposer{
		isLeader:   isLeader,
		leaderAddr: "10.0.0.1:4647",
	}
	h := admin.NewHandler(store, proposer, admin.WithSparkStore(ss))
	return h, ss
}

func newPlasmaTestHandler(isLeader bool) (*admin.Handler, *plasma.Store) {
	store := newTestStore()
	ps := plasma.NewStore(plasma.StoreConfig{NodeID: "node-a"})

	proposer := &mockRaftProposer{
		isLeader:   isLeader,
		leaderAddr: "10.0.0.1:4647",
	}
	h := admin.NewHandler(store, proposer, admin.WithPlasmaStore(ps))
	return h, ps
}

// --- Spark list ---

func TestListSparkKeys_Empty(t *testing.T) {
	h, _ := newSparkTestHandler(t, true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/spark/keys", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var keys []admin.SparkKeyListItem
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("expected empty list, got %d items", len(keys))
	}
}

func TestListSparkKeys_WithData(t *testing.T) {
	h, ss := newSparkTestHandler(t, true)
	if err := ss.Set("example.com", "session.abc", []byte("user123"), 3600); err != nil {
		t.Fatalf("set: %v", err)
	}

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/spark/keys", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var keys []admin.SparkKeyListItem
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Key != "session.abc" {
		t.Errorf("key = %q, want session.abc", keys[0].Key)
	}
	if keys[0].ValueSize != 7 {
		t.Errorf("value_size = %d, want 7", keys[0].ValueSize)
	}
	if keys[0].TTLRemaining <= 0 {
		t.Errorf("ttl_remaining = %f, want > 0", keys[0].TTLRemaining)
	}
}

func TestListSparkKeys_NoStore_Returns503(t *testing.T) {
	store := newTestStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/spark/keys", "", adminAuth())
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", w.Code)
	}
}

// --- Spark get ---

func TestGetSparkKey_Found(t *testing.T) {
	h, ss := newSparkTestHandler(t, true)
	if err := ss.Set("example.com", "mykey", []byte("myvalue"), 3600); err != nil {
		t.Fatalf("set: %v", err)
	}

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/spark/keys/mykey", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var detail admin.SparkKeyDetail
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if detail.Key != "mykey" {
		t.Errorf("key = %q, want mykey", detail.Key)
	}
	if detail.Value != "myvalue" {
		t.Errorf("value = %q, want myvalue", detail.Value)
	}
	if detail.ValueSize != 7 {
		t.Errorf("value_size = %d, want 7", detail.ValueSize)
	}
}

func TestGetSparkKey_NotFound(t *testing.T) {
	h, _ := newSparkTestHandler(t, true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/spark/keys/nope", "", adminAuth())
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

// --- Spark delete ---

func TestDeleteSparkKey_Leader(t *testing.T) {
	h, ss := newSparkTestHandler(t, true)
	if err := ss.Set("example.com", "delme", []byte("val"), 3600); err != nil {
		t.Fatalf("set: %v", err)
	}

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/domains/example.com/spark/keys/delme", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	_, ok := ss.Get("example.com", "delme")
	if ok {
		t.Error("key should be deleted")
	}
}

func TestDeleteSparkKey_Follower_DeletesLocally(t *testing.T) {
	h, ss := newSparkTestHandler(t, false)
	if err := ss.Set("example.com", "k", []byte("local-val"), 3600); err != nil {
		t.Fatalf("set: %v", err)
	}

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/domains/example.com/spark/keys/k", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for local spark delete on follower, got %d: %s", w.Code, w.Body.String())
	}
	if _, ok := ss.Get("example.com", "k"); ok {
		t.Error("expected local spark key to be deleted on follower")
	}
}

// --- Plasma list ---

func TestListPlasmaKeys_Empty(t *testing.T) {
	h, _ := newPlasmaTestHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/plasma/keys", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var keys []admin.PlasmaKeyListItem
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("expected empty list, got %d items", len(keys))
	}
}

func TestListPlasmaKeys_LWW(t *testing.T) {
	h, ps := newPlasmaTestHandler(true)
	if err := ps.Set("example.com", "session", []byte("abc123")); err != nil {
		t.Fatalf("set: %v", err)
	}

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/plasma/keys", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var keys []admin.PlasmaKeyListItem
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Key != "session" {
		t.Errorf("key = %q, want session", keys[0].Key)
	}
}

func TestListPlasmaKeys_Counter(t *testing.T) {
	h, ps := newPlasmaTestHandler(true)
	if _, err := ps.Increment("example.com", "hits", 42); err != nil {
		t.Fatalf("increment: %v", err)
	}

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/plasma/keys", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var keys []admin.PlasmaKeyListItem
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if keys[0].Key != "hits" {
		t.Errorf("key = %q, want hits", keys[0].Key)
	}
}

func TestListPlasmaKeys_NoStore_Returns503(t *testing.T) {
	store := newTestStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/plasma/keys", "", adminAuth())
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", w.Code)
	}
}

// --- Plasma get ---

func TestGetPlasmaKey_LWW(t *testing.T) {
	h, ps := newPlasmaTestHandler(true)
	if err := ps.Set("example.com", "config", []byte("enabled=true")); err != nil {
		t.Fatalf("set: %v", err)
	}

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/plasma/keys/config", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var detail admin.PlasmaKeyDetail
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if detail.Key != "config" {
		t.Errorf("key = %q, want config", detail.Key)
	}
	if detail.Type != "lww" {
		t.Errorf("type = %q, want lww", detail.Type)
	}
	if detail.Value != "enabled=true" {
		t.Errorf("value = %q, want enabled=true", detail.Value)
	}
	if detail.BaseNode != "node-a" {
		t.Errorf("base_node = %q, want node-a", detail.BaseNode)
	}
	if detail.UpdatedAt == 0 {
		t.Error("updated_at should be non-zero")
	}
}

func TestGetPlasmaKey_Counter(t *testing.T) {
	h, ps := newPlasmaTestHandler(true)
	if _, err := ps.Increment("example.com", "views", 100); err != nil {
		t.Fatalf("increment: %v", err)
	}
	if _, err := ps.Decrement("example.com", "views", 10); err != nil {
		t.Fatalf("decrement: %v", err)
	}

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/plasma/keys/views", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var detail admin.PlasmaKeyDetail
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if detail.Type != "counter" {
		t.Errorf("type = %q, want counter", detail.Type)
	}
	if detail.CounterValue == nil || *detail.CounterValue != 90 {
		t.Errorf("counter_value = %v, want 90", detail.CounterValue)
	}
	if detail.PCounters["node-a"] != 100 {
		t.Errorf("p_counters[node-a] = %d, want 100", detail.PCounters["node-a"])
	}
	if detail.NCounters["node-a"] != 10 {
		t.Errorf("n_counters[node-a] = %d, want 10", detail.NCounters["node-a"])
	}
}

func TestGetPlasmaKey_NotFound(t *testing.T) {
	h, _ := newPlasmaTestHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/plasma/keys/nope", "", adminAuth())
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

// --- Plasma delete ---

func TestDeletePlasmaKey_Leader(t *testing.T) {
	h, ps := newPlasmaTestHandler(true)
	if err := ps.Set("example.com", "delme", []byte("val")); err != nil {
		t.Fatalf("set: %v", err)
	}

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/domains/example.com/plasma/keys/delme", "", adminAuth())
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	_, ok := ps.Get("example.com", "delme")
	if ok {
		t.Error("key should be deleted")
	}
}

func TestDeletePlasmaKey_Follower_Redirects(t *testing.T) {
	h, _ := newPlasmaTestHandler(false)

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/domains/example.com/plasma/keys/k", "", adminAuth())
	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", w.Code)
	}
}

// --- Auth ---

func TestSparkKeys_RequiresAdmin(t *testing.T) {
	h, _ := newSparkTestHandler(t, true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/spark/keys", "", operatorAuth("example.com"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator, got %d", w.Code)
	}
}

func TestPlasmaKeys_RequiresAdmin(t *testing.T) {
	h, _ := newPlasmaTestHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/plasma/keys", "", operatorAuth("example.com"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator, got %d", w.Code)
	}
}

func TestSparkKeys_RequiresAuth(t *testing.T) {
	h, _ := newSparkTestHandler(t, true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/spark/keys", "", nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", w.Code)
	}
}
