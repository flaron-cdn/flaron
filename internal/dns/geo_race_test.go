package dns

import (
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubGeoReloader struct {
	calls atomic.Int32
}

func (s *stubGeoReloader) Reload(string) error {
	s.calls.Add(1)
	return nil
}

func TestGeoReaderAndWatcherCloseRaceFree(t *testing.T) {
	// Verify concurrent Lookup + Close on nil/initialized GeoReader never races.
	gr := &GeoReader{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip := net.ParseIP("198.51.100.1")
			for j := 0; j < 200; j++ {
				_ = gr.Lookup(ip)
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				gr.Close()
			}
		}()
	}
	wg.Wait()

	// Verify GeoWatcher debounced reload + idempotent Close never races.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "GeoLite2-City.mmdb")
	if err := os.WriteFile(dbPath, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	reloader := &stubGeoReloader{}
	gw, err := NewGeoWatcher(dbPath, reloader, slog.Default())
	if err != nil {
		t.Fatalf("NewGeoWatcher: %v", err)
	}
	// Trigger a write and close shortly after to exercise timer cleanup vs Close.
	if err := os.WriteFile(dbPath, []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := gw.Close(); err != nil {
		t.Fatalf("GeoWatcher.Close: %v", err)
	}
	// Calling Close a second time must be safe/idempotent.
	if err := gw.Close(); err != nil {
		t.Fatalf("second GeoWatcher.Close: %v", err)
	}
}
