package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/cluster"
)

func TestBootstrapNode_ApplyFailsBeforeLeaderElection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:    "test-init",
		BindAddr:  "127.0.0.1:0",
		DataDir:   t.TempDir(),
		Bootstrap: true,
		Logger:    logger,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	t.Cleanup(func() { _ = node.Shutdown() })

	configYAML := `
admin_email: test@example.com
origin_servers:
  testbox:
    v4: 1.2.3.4
proxy_domains:
  test:
    - domain: test.example.com
      origin: 1.2.3.4
      websocket: false
`
	configFile := filepath.Join(t.TempDir(), "import.yaml")
	if err := os.WriteFile(configFile, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Immediately after bootstrap, node has not yet elected itself leader.
	// importConfig calls node.Apply which requires leadership.
	if node.IsLeader() {
		// On very fast machines the election may complete instantly.
		// Skip the "fails before" assertion but still verify "succeeds after."
		t.Log("node became leader immediately, skipping pre-election failure test")
	} else {
		err = importConfig(node, configFile, logger)
		if err == nil {
			t.Fatal("expected importConfig to fail before leader election, but it succeeded")
		}
		t.Logf("correctly failed before election: %v", err)
	}

	// Now wait for leadership and verify importConfig succeeds.
	deadline := time.Now().Add(10 * time.Second)
	for !node.IsLeader() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for Raft leadership")
		}
		time.Sleep(100 * time.Millisecond)
	}

	if err := importConfig(node, configFile, logger); err != nil {
		t.Fatalf("importConfig after leadership: %v", err)
	}

	// Verify the data was applied.
	if _, ok := node.Store().GetOrigin("testbox"); !ok {
		t.Fatal("origin 'testbox' not found after import")
	}
	domains := node.Store().ListDomains()
	if len(domains) == 0 {
		t.Fatal("expected at least one domain after import")
	}
}

func TestBootstrapNode_WaitForLeadershipThenImport(t *testing.T) {
	// This test exercises the exact pattern that runInit should use:
	// bootstrap -> wait for leader -> import config.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:    "test-init-wait",
		BindAddr:  "127.0.0.1:0",
		DataDir:   t.TempDir(),
		Bootstrap: true,
		Logger:    logger,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	t.Cleanup(func() { _ = node.Shutdown() })

	configYAML := `
admin_email: test@example.com
origin_servers:
  box1:
    v4: 10.0.0.1
    v6: "2001:db8::1"
proxy_domains:
  web:
    - domain: app.example.com
      origin: 10.0.0.1
      websocket: true
    - domain: api.example.com
      origin: 10.0.0.1
      websocket: false
`
	configFile := filepath.Join(t.TempDir(), "import.yaml")
	if err := os.WriteFile(configFile, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Wait for leadership (the fix pattern)
	deadline := time.Now().Add(10 * time.Second)
	for !node.IsLeader() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for Raft leadership after bootstrap")
		}
		time.Sleep(100 * time.Millisecond)
	}

	if err := importConfig(node, configFile, logger); err != nil {
		t.Fatalf("importConfig: %v", err)
	}

	// Verify origins
	if _, ok := node.Store().GetOrigin("box1"); !ok {
		t.Fatal("origin 'box1' not found after import")
	}

	// Verify domains
	domains := node.Store().ListDomains()
	domainNames := make(map[string]bool, len(domains))
	for _, d := range domains {
		domainNames[d.Domain] = true
	}
	for _, want := range []string{"app.example.com", "api.example.com"} {
		if !domainNames[want] {
			t.Errorf("domain %q not found after import", want)
		}
	}
}
