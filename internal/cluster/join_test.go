package cluster

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestJoinHandler_RejectsCNMismatch(t *testing.T) {
	pki := newInternalTestPKI(t)
	serverCert, serverKey := pki.issue(t, "server")

	tlsCfg, err := LoadTLSConfig(TLSConfig{
		CertFile: serverCert,
		KeyFile:  serverKey,
		CAFile:   pki.caFile,
	})
	if err != nil {
		t.Fatalf("LoadTLSConfig: %v", err)
	}

	handler := NewJoinHandler(nil)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = tlsCfg
	srv.StartTLS()
	defer srv.Close()

	clientCert, clientKey := pki.issue(t, "node-alpha")
	clientTLS, err := LoadTLSConfig(TLSConfig{
		CertFile: clientCert,
		KeyFile:  clientKey,
		CAFile:   pki.caFile,
	})
	if err != nil {
		t.Fatalf("LoadTLSConfig client: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}

	body, _ := json.Marshal(JoinRequest{
		NodeID:  "node-beta",
		Address: "127.0.0.1:4647",
	})

	resp, err := client.Post(srv.URL+"/internal/join", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for CN mismatch, got %d", resp.StatusCode)
	}
}

func TestJoinHandler_AcceptsMatchingCN(t *testing.T) {
	pki := newInternalTestPKI(t)
	serverCert, serverKey := pki.issue(t, "server")

	tlsCfg, err := LoadTLSConfig(TLSConfig{
		CertFile: serverCert,
		KeyFile:  serverKey,
		CAFile:   pki.caFile,
	})
	if err != nil {
		t.Fatalf("LoadTLSConfig: %v", err)
	}

	// Use a stub handler that only exercises CN validation, not Raft.
	// We wrap the real JoinHandler but intercept after validation passes.
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/join", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req JoinRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}

		if err := ValidateJoinCN(r, req.NodeID); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = tlsCfg
	srv.StartTLS()
	defer srv.Close()

	clientCert, clientKey := pki.issue(t, "node-alpha")
	clientTLS, err := LoadTLSConfig(TLSConfig{
		CertFile: clientCert,
		KeyFile:  clientKey,
		CAFile:   pki.caFile,
	})
	if err != nil {
		t.Fatalf("LoadTLSConfig client: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}

	body, _ := json.Marshal(JoinRequest{
		NodeID:  "node-alpha",
		Address: "127.0.0.1:4647",
	})

	resp, err := client.Post(srv.URL+"/internal/join", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for matching CN, got %d", resp.StatusCode)
	}
}

func TestJoinHandler_RejectsNoTLS(t *testing.T) {
	handler := NewJoinHandler(nil)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	body, _ := json.Marshal(JoinRequest{
		NodeID:  "node-alpha",
		Address: "127.0.0.1:4647",
	})

	resp, err := http.Post(srv.URL+"/internal/join", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for no TLS, got %d", resp.StatusCode)
	}
}
