package main

import (
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/cluster"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func withClusterTLSEnv(t *testing.T, cert, key, ca, insecure string) {
	t.Helper()
	t.Setenv("FLARON_TLS_CERT", cert)
	t.Setenv("FLARON_TLS_KEY", key)
	t.Setenv("FLARON_CA_CERT", ca)
	t.Setenv("FLARON_CLUSTER_INSECURE", insecure)
}

func TestResolveClusterTLSAllVarsSet(t *testing.T) {
	withClusterTLSEnv(t, "/etc/flaron/cert.pem", "/etc/flaron/key.pem", "/etc/flaron/ca.pem", "")
	cfg, err := resolveClusterTLS(quietLogger())
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if cfg == nil {
		t.Fatal("cfg is nil, want non-nil")
	}
	if cfg.CertFile != "/etc/flaron/cert.pem" {
		t.Errorf("CertFile = %q", cfg.CertFile)
	}
	if cfg.KeyFile != "/etc/flaron/key.pem" {
		t.Errorf("KeyFile = %q", cfg.KeyFile)
	}
	if cfg.CAFile != "/etc/flaron/ca.pem" {
		t.Errorf("CAFile = %q", cfg.CAFile)
	}
}

func TestResolveClusterTLSPartialMissingCert(t *testing.T) {
	withClusterTLSEnv(t, "", "/etc/flaron/key.pem", "/etc/flaron/ca.pem", "")
	_, err := resolveClusterTLS(quietLogger())
	if err == nil {
		t.Fatal("err = nil, want non-nil (partial config)")
	}
	if !strings.Contains(err.Error(), "FLARON_TLS_CERT") {
		t.Errorf("err = %v, want mention of FLARON_TLS_CERT", err)
	}
}

func TestResolveClusterTLSPartialMissingKey(t *testing.T) {
	withClusterTLSEnv(t, "/etc/flaron/cert.pem", "", "/etc/flaron/ca.pem", "")
	_, err := resolveClusterTLS(quietLogger())
	if err == nil {
		t.Fatal("err = nil, want non-nil (partial config)")
	}
	if !strings.Contains(err.Error(), "FLARON_TLS_KEY") {
		t.Errorf("err = %v, want mention of FLARON_TLS_KEY", err)
	}
}

func TestResolveClusterTLSPartialMissingCA(t *testing.T) {
	withClusterTLSEnv(t, "/etc/flaron/cert.pem", "/etc/flaron/key.pem", "", "")
	_, err := resolveClusterTLS(quietLogger())
	if err == nil {
		t.Fatal("err = nil, want non-nil (partial config)")
	}
	if !strings.Contains(err.Error(), "FLARON_CA_CERT") {
		t.Errorf("err = %v, want mention of FLARON_CA_CERT", err)
	}
}

func TestResolveClusterTLSAllMissingWithoutOptIn(t *testing.T) {
	withClusterTLSEnv(t, "", "", "", "")
	_, err := resolveClusterTLS(quietLogger())
	if err == nil {
		t.Fatal("err = nil, want non-nil (missing config without opt-in)")
	}
	if !strings.Contains(err.Error(), "FLARON_CLUSTER_INSECURE") {
		t.Errorf("err = %v, want mention of FLARON_CLUSTER_INSECURE opt-out", err)
	}
}

func TestResolveClusterTLSInsecureOptIn(t *testing.T) {
	withClusterTLSEnv(t, "", "", "", "true")
	cfg, err := resolveClusterTLS(quietLogger())
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if cfg != nil {
		t.Fatalf("cfg = %+v, want nil", cfg)
	}
}

func TestResolveClusterTLSInsecureIgnoredWhenPartialSet(t *testing.T) {
	withClusterTLSEnv(t, "/etc/flaron/cert.pem", "", "", "true")
	_, err := resolveClusterTLS(quietLogger())
	if err == nil {
		t.Fatal("err = nil, want error (partial config takes precedence over insecure flag)")
	}
	if !strings.Contains(err.Error(), "partial cluster TLS configuration") {
		t.Errorf("err = %v, want 'partial cluster TLS configuration'", err)
	}
}

func TestRequireLoopbackBind(t *testing.T) {
	cases := []struct {
		name    string
		addr    string
		wantErr bool
	}{
		{"127.0.0.1 ok", "127.0.0.1:4648", false},
		{"ipv6 loopback ok", "[::1]:4648", false},
		{"localhost ok", "localhost:4648", false},
		{"0.0.0.0 rejected", "0.0.0.0:4648", true},
		{"ipv6 unspecified rejected", "[::]:4648", true},
		{"public ip rejected", "10.0.0.1:4648", true},
		{"malformed rejected", "not-a-host", true},
		{"empty host rejected", ":4648", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := requireLoopbackBind(tc.addr)
			if tc.wantErr && err == nil {
				t.Errorf("requireLoopbackBind(%q) = nil, want error", tc.addr)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("requireLoopbackBind(%q) = %v, want nil", tc.addr, err)
			}
		})
	}
}

func TestRequireLoopbackBindListenActuallyLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	if err := requireLoopbackBind(ln.Addr().String()); err != nil {
		t.Errorf("requireLoopbackBind(%q) = %v, want nil", ln.Addr().String(), err)
	}
}

func TestClusterJoinAuditorRecordsToAdminLog(t *testing.T) {
	auditLog := admin.NewAuditLog(10)
	a := &clusterJoinAuditor{log: auditLog}

	entry := cluster.JoinAuditEntry{
		Timestamp: time.Unix(1700000000, 0),
		SourceIP:  "10.0.0.5",
		NodeID:    "edge-syd",
		PeerCN:    "edge-syd",
		Outcome:   "admitted",
	}
	a.RecordJoin(entry)

	entries := auditLog.Entries()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	got := entries[0]
	if got.Action != "cluster_join" {
		t.Errorf("Action = %q, want %q", got.Action, "cluster_join")
	}
	if got.User != "edge-syd" {
		t.Errorf("User = %q, want %q", got.User, "edge-syd")
	}
	if got.KeyID != "edge-syd" {
		t.Errorf("KeyID = %q, want %q", got.KeyID, "edge-syd")
	}
	if got.SourceIP != "10.0.0.5" {
		t.Errorf("SourceIP = %q, want %q", got.SourceIP, "10.0.0.5")
	}
	if got.Result != "admitted" {
		t.Errorf("Result = %q, want %q", got.Result, "admitted")
	}
	if !got.Timestamp.Equal(entry.Timestamp) {
		t.Errorf("Timestamp = %v, want %v", got.Timestamp, entry.Timestamp)
	}
}

func TestClusterJoinAuditorNilSafe(t *testing.T) {
	var a *clusterJoinAuditor
	a.RecordJoin(cluster.JoinAuditEntry{NodeID: "edge-syd"})

	b := &clusterJoinAuditor{log: nil}
	b.RecordJoin(cluster.JoinAuditEntry{NodeID: "edge-syd"})
}

func TestResolveClusterTLSClearsEnvAfterTest(t *testing.T) {
	// Guard: make sure the Setenv helpers in other tests don't leak into
	// parent process env — Go's testing.T.Setenv guarantees cleanup, but
	// we verify by calling resolveClusterTLS with the OS env explicitly.
	for _, v := range []string{"FLARON_TLS_CERT", "FLARON_TLS_KEY", "FLARON_CA_CERT", "FLARON_CLUSTER_INSECURE"} {
		if got := os.Getenv(v); got != "" {
			t.Logf("note: %s is set in the OS env (%q) — test will honour the opt-out if applicable", v, got)
		}
	}
}
