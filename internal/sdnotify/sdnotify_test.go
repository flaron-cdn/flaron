package sdnotify_test

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/flaron-cdn/flaron/internal/sdnotify"
)

func TestReady_SendsToSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "notify.sock")

	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	t.Setenv("NOTIFY_SOCKET", sock)

	if err := sdnotify.Ready(); err != nil {
		t.Fatalf("Ready: %v", err)
	}

	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	got := string(buf[:n])
	if got != "READY=1" {
		t.Fatalf("expected READY=1, got %q", got)
	}
}

func TestReady_NoSocket_Noop(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if err := os.Unsetenv("NOTIFY_SOCKET"); err != nil {
		t.Fatalf("unsetenv: %v", err)
	}

	if err := sdnotify.Ready(); err != nil {
		t.Fatalf("Ready without socket should be no-op, got: %v", err)
	}
}

func TestStopping_SendsToSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "notify.sock")

	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	t.Setenv("NOTIFY_SOCKET", sock)

	if err := sdnotify.Stopping(); err != nil {
		t.Fatalf("Stopping: %v", err)
	}

	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	got := string(buf[:n])
	if got != "STOPPING=1" {
		t.Fatalf("expected STOPPING=1, got %q", got)
	}
}
