package spark

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type mockNodeValidator struct {
	known map[string]bool
}

func (m *mockNodeValidator) IsNodeKnown(nodeID string) bool {
	return m.known[nodeID]
}

func newTestSparkStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "spark_migrate_test.db")
	s, err := Open(dbPath, WithMinTTL(1))
	if err != nil {
		t.Fatalf("open spark: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func newMigrateHandler(t *testing.T) (*MigrateHandler, *Store) {
	t.Helper()
	store := newTestSparkStore(t)
	validator := &mockNodeValidator{known: map[string]bool{"edge-syd": true, "edge-sgp": true}}
	h := NewMigrateHandler(store, "edge-nyc", validator)
	return h, store
}

func tlsRequestWithCN(t *testing.T, cn string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/internal/spark/migrate", nil)
	r.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{
			{Subject: pkix.Name{CommonName: cn}},
		},
	}
	return r
}

func doMigrateRequest(t *testing.T, h *MigrateHandler, cn string, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/internal/spark/migrate", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if cn != "" {
		r.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{
				{Subject: pkix.Name{CommonName: cn}},
			},
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestMigrateHandler_Success(t *testing.T) {
	h, store := newMigrateHandler(t)

	if err := store.Set("example.com", "session.abc", []byte("user-data"), 3600); err != nil {
		t.Fatalf("set: %v", err)
	}

	body := `{"site_id":"example.com","keys":["session.abc","missing.key"]}`
	w := doMigrateRequest(t, h, "edge-syd", body)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp MigrateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if resp.SourceNode != "edge-nyc" {
		t.Errorf("source_node = %q, want edge-nyc", resp.SourceNode)
	}

	entry, ok := resp.Entries["session.abc"]
	if !ok {
		t.Fatal("expected session.abc in entries")
	}

	decoded, err := base64.StdEncoding.DecodeString(entry.Value)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	if !bytes.Equal(decoded, []byte("user-data")) {
		t.Errorf("value = %q, want user-data", decoded)
	}
	if entry.TTLRemainingSecs <= 0 {
		t.Errorf("ttl_remaining_secs = %d, want > 0", entry.TTLRemainingSecs)
	}

	if _, ok := resp.Entries["missing.key"]; ok {
		t.Error("missing.key should not be in response")
	}
}

func TestMigrateHandler_NoCert(t *testing.T) {
	h, _ := newMigrateHandler(t)

	body := `{"site_id":"example.com","keys":["k"]}`
	w := doMigrateRequest(t, h, "", body)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestMigrateHandler_UnknownNode(t *testing.T) {
	h, _ := newMigrateHandler(t)

	body := `{"site_id":"example.com","keys":["k"]}`
	w := doMigrateRequest(t, h, "evil-node", body)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown node, got %d", w.Code)
	}
}

func TestMigrateHandler_MethodNotAllowed(t *testing.T) {
	h, _ := newMigrateHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/internal/spark/migrate", nil)
	r.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{
			{Subject: pkix.Name{CommonName: "edge-syd"}},
		},
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

func TestMigrateHandler_EmptySiteID(t *testing.T) {
	h, _ := newMigrateHandler(t)

	body := `{"site_id":"","keys":["k"]}`
	w := doMigrateRequest(t, h, "edge-syd", body)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestMigrateHandler_EmptyKeys(t *testing.T) {
	h, _ := newMigrateHandler(t)

	body := `{"site_id":"example.com","keys":[]}`
	w := doMigrateRequest(t, h, "edge-syd", body)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty keys, got %d", w.Code)
	}
}

func TestMigrateHandler_TooManyKeys(t *testing.T) {
	h, _ := newMigrateHandler(t)

	keys := make([]string, maxMigrateKeys+1)
	for i := range keys {
		keys[i] = "k"
	}
	reqBody, _ := json.Marshal(MigrateRequest{SiteID: "example.com", Keys: keys})
	w := doMigrateRequest(t, h, "edge-syd", string(reqBody))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for too many keys, got %d", w.Code)
	}
}

func TestMigrateHandler_RateLimit(t *testing.T) {
	h, _ := newMigrateHandler(t)

	body := `{"site_id":"example.com","keys":["k"]}`
	for i := 0; i < migrateRateLimit; i++ {
		w := doMigrateRequest(t, h, "edge-syd", body)
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i, w.Code)
		}
	}

	w := doMigrateRequest(t, h, "edge-syd", body)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after rate limit, got %d", w.Code)
	}

	// Different node should still pass
	w = doMigrateRequest(t, h, "edge-sgp", body)
	if w.Code != http.StatusOK {
		t.Fatalf("different node should not be rate-limited, got %d", w.Code)
	}
}

func TestMigrateHandler_FlaronCNSuffix(t *testing.T) {
	h, _ := newMigrateHandler(t)

	body := `{"site_id":"example.com","keys":["k"]}`
	w := doMigrateRequest(t, h, "edge-syd.flaron.internal", body)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 with .flaron.internal CN suffix, got %d: %s", w.Code, w.Body.String())
	}
}

func TestMigrateHandler_InvalidJSON(t *testing.T) {
	h, _ := newMigrateHandler(t)

	w := doMigrateRequest(t, h, "edge-syd", "not json")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestMigrateHandler_AllKeysMissing(t *testing.T) {
	h, _ := newMigrateHandler(t)

	body := `{"site_id":"example.com","keys":["a","b","c"]}`
	w := doMigrateRequest(t, h, "edge-syd", body)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 even with all keys missing, got %d", w.Code)
	}

	var resp MigrateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Entries) != 0 {
		t.Errorf("expected 0 entries, got %d", len(resp.Entries))
	}
}

func TestPull_LocalWins(t *testing.T) {
	localStore := newTestSparkStore(t)

	if err := localStore.Set("site.com", "existing", []byte("local-value"), 3600); err != nil {
		t.Fatalf("local set: %v", err)
	}

	// Mock remote returns entries without requiring mutual TLS auth.
	// MigrateHandler's cert validation is tested separately above.
	mockRemote := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := MigrateResponse{
			SourceNode: "remote-node",
			Entries: map[string]MigrateEntryResponse{
				"existing": {
					Value:            base64.StdEncoding.EncodeToString([]byte("remote-value")),
					ExpiresAt:        time.Now().Unix() + 3600,
					TTLRemainingSecs: 3600,
				},
				"newkey": {
					Value:            base64.StdEncoding.EncodeToString([]byte("remote-only")),
					ExpiresAt:        time.Now().Unix() + 3600,
					TTLRemainingSecs: 3600,
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	ts := httptest.NewTLSServer(mockRemote)
	defer ts.Close()

	clientTLS := ts.Client().Transport.(*http.Transport).TLSClientConfig
	addr := strings.TrimPrefix(ts.URL, "https://")
	written, err := Pull(
		t.Context(),
		localStore,
		addr,
		"site.com",
		[]string{"existing", "newkey"},
		clientTLS,
	)
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}

	if _, ok := written["existing"]; ok {
		t.Error("existing key should not be overwritten (local wins)")
	}

	entry, ok := written["newkey"]
	if !ok {
		t.Fatal("expected newkey to be written")
	}
	if !bytes.Equal(entry.Value, []byte("remote-only")) {
		t.Errorf("newkey value = %q, want remote-only", entry.Value)
	}

	val, ok := localStore.Get("site.com", "existing")
	if !ok || !bytes.Equal(val, []byte("local-value")) {
		t.Errorf("existing = %q, want local-value (unchanged)", val)
	}

	val, ok = localStore.Get("site.com", "newkey")
	if !ok || !bytes.Equal(val, []byte("remote-only")) {
		t.Errorf("newkey = %q, want remote-only", val)
	}
}

func TestPull_EmptyKeys(t *testing.T) {
	store := newTestSparkStore(t)
	result, err := Pull(t.Context(), store, "localhost:9999", "site.com", nil, nil)
	if err != nil {
		t.Fatalf("Pull with nil keys: %v", err)
	}
	if result != nil {
		t.Errorf("expected nil result, got %v", result)
	}
}

func TestPull_TooManyKeys(t *testing.T) {
	store := newTestSparkStore(t)
	keys := make([]string, maxMigrateKeys+1)
	for i := range keys {
		keys[i] = "k"
	}
	_, err := Pull(t.Context(), store, "localhost:9999", "site.com", keys, nil)
	if err == nil {
		t.Error("expected error for too many keys")
	}
}
