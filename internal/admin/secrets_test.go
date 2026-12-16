package admin_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/secrets"
)

func newSecretsTestHandler(isLeader bool) (*admin.Handler, *secrets.Store) {
	store := newTestStore()
	ss, err := secrets.NewStore(make([]byte, 32))
	if err != nil {
		panic(err)
	}
	proposer := &mockRaftProposer{
		isLeader:   isLeader,
		leaderAddr: "10.0.0.1:4647",
	}
	h := admin.NewHandler(store, proposer,
		admin.WithSecretStore(ss),
	)
	return h, ss
}

func TestListSecrets_ReadsFromFollower(t *testing.T) {
	h, ss := newSecretsTestHandler(false)
	ss.Set("example.com", "API_KEY", "secret-value")

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/secrets", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("GET secrets on follower: status %d, want 200; body: %s", w.Code, w.Body.String())
	}

	var keys []admin.SecretKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 1 || keys[0].Key != "API_KEY" {
		t.Errorf("expected [API_KEY], got %+v", keys)
	}
}

func TestListSecrets_EmptyDomain(t *testing.T) {
	h, _ := newSecretsTestHandler(true)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/secrets", "", adminAuth())

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var keys []admin.SecretKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("expected empty list, got %+v", keys)
	}
}

func TestListSecrets_NoSecretStore_Returns503(t *testing.T) {
	store := newTestStore()
	proposer := &mockRaftProposer{isLeader: true, leaderAddr: "10.0.0.1:4647"}
	h := admin.NewHandler(store, proposer)

	w := doRequest(t, h.Routes(), "GET", "/api/v1/domains/example.com/secrets", "", adminAuth())

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when secret store not configured, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateSecret_Success(t *testing.T) {
	h, ss := newSecretsTestHandler(true)

	body := `{"key":"MY_TOKEN","value":"supersecret"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains/example.com/secrets", body, adminAuth())

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp admin.SecretKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Key != "MY_TOKEN" {
		t.Errorf("key = %q, want MY_TOKEN", resp.Key)
	}

	val, ok := ss.GetSecret("example.com", "MY_TOKEN")
	if !ok || val != "supersecret" {
		t.Errorf("secret not stored: ok=%v val=%q", ok, val)
	}
}

func TestCreateSecret_ProxiesToLeader(t *testing.T) {
	h, _ := newSecretsTestHandler(false)

	body := `{"key":"K","value":"V"}`
	w := doRequest(t, h.Routes(), "POST", "/api/v1/domains/example.com/secrets", body, adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 on follower, got %d", w.Code)
	}
}

func TestDeleteSecret_ProxiesToLeader(t *testing.T) {
	h, _ := newSecretsTestHandler(false)

	w := doRequest(t, h.Routes(), "DELETE", "/api/v1/domains/example.com/secrets/API_KEY", "", adminAuth())

	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 on follower, got %d", w.Code)
	}
}
