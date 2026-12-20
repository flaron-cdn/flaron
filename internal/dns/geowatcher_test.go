package dns_test

import (
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/dns"
)

type fakeReloader struct {
	calls atomic.Int32
	err   error
}

func (f *fakeReloader) Reload(path string) error {
	f.calls.Add(1)
	return f.err
}

func TestGeoWatcher_ReloadsOnWrite(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "GeoLite2-City.mmdb")

	if err := os.WriteFile(dbPath, []byte("initial"), 0644); err != nil {
		t.Fatal(err)
	}

	reloader := &fakeReloader{}
	w, err := dns.NewGeoWatcher(dbPath, reloader, slog.Default())
	if err != nil {
		t.Fatalf("new watcher: %v", err)
	}
	defer func() { _ = w.Close() }()

	if err := os.WriteFile(dbPath, []byte("updated-content"), 0644); err != nil {
		t.Fatal(err)
	}

	deadline := time.After(3 * time.Second)
	for reloader.calls.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for reload")
		default:
			time.Sleep(50 * time.Millisecond)
		}
	}

	if got := reloader.calls.Load(); got < 1 {
		t.Fatalf("expected at least 1 reload call, got %d", got)
	}
}

func TestGeoWatcher_NoReloadOnUnrelatedFile(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "GeoLite2-City.mmdb")

	if err := os.WriteFile(dbPath, []byte("data"), 0644); err != nil {
		t.Fatal(err)
	}

	reloader := &fakeReloader{}
	w, err := dns.NewGeoWatcher(dbPath, reloader, slog.Default())
	if err != nil {
		t.Fatalf("new watcher: %v", err)
	}
	defer func() { _ = w.Close() }()

	otherPath := filepath.Join(dir, "other.txt")
	if err := os.WriteFile(otherPath, []byte("noise"), 0644); err != nil {
		t.Fatal(err)
	}

	time.Sleep(500 * time.Millisecond)

	if got := reloader.calls.Load(); got != 0 {
		t.Fatalf("expected 0 reload calls for unrelated file, got %d", got)
	}
}

func TestGeoWatcher_Close(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "GeoLite2-City.mmdb")

	if err := os.WriteFile(dbPath, []byte("data"), 0644); err != nil {
		t.Fatal(err)
	}

	reloader := &fakeReloader{}
	w, err := dns.NewGeoWatcher(dbPath, reloader, slog.Default())
	if err != nil {
		t.Fatal(err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Writing after close should not panic or trigger reload.
	_ = os.WriteFile(dbPath, []byte("post-close"), 0644)
	time.Sleep(200 * time.Millisecond)
}
