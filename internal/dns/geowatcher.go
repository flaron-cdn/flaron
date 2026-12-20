package dns

import (
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// GeoReloader can reload a GeoIP database from a file path.
type GeoReloader interface {
	Reload(path string) error
}

// GeoWatcher watches a GeoIP database file for changes and triggers a reload.
// Some updaters (geoipupdate) write atomically via rename, so we watch the
// directory and filter events by filename.
type GeoWatcher struct {
	watcher   *fsnotify.Watcher
	done      chan struct{}
	loopDone  chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// NewGeoWatcher starts watching dbPath for writes/creates/renames and calls
// reloader.Reload on change. Debounces rapid events to avoid reloading
// multiple times during atomic file replacement.
func NewGeoWatcher(dbPath string, reloader GeoReloader, logger *slog.Logger) (*GeoWatcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	dir := filepath.Dir(dbPath)
	base := filepath.Base(dbPath)

	if err := w.Add(dir); err != nil {
		_ = w.Close()
		return nil, err
	}

	gw := &GeoWatcher{
		watcher:  w,
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
	}

	go gw.loop(dbPath, base, reloader, logger)

	return gw, nil
}

func (gw *GeoWatcher) loop(dbPath, baseName string, reloader GeoReloader, logger *slog.Logger) {
	const debounce = 500 * time.Millisecond
	var timer *time.Timer
	var timerC <-chan time.Time

	defer func() {
		if timer != nil {
			timer.Stop()
		}
		close(gw.loopDone)
	}()

	for {
		select {
		case event, ok := <-gw.watcher.Events:
			if !ok {
				return
			}
			if filepath.Base(event.Name) != baseName {
				continue
			}
			if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
				continue
			}

			if timer == nil {
				timer = time.NewTimer(debounce)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(debounce)
			}
			timerC = timer.C

		case <-timerC:
			timerC = nil
			if err := reloader.Reload(dbPath); err != nil {
				logger.Error("geoip reload failed", "path", dbPath, "error", err)
			} else {
				logger.Info("geoip database reloaded", "path", dbPath)
			}

		case err, ok := <-gw.watcher.Errors:
			if !ok {
				return
			}
			logger.Error("geoip watcher error", "error", err)

		case <-gw.done:
			return
		}
	}
}

func (gw *GeoWatcher) Close() error {
	gw.closeOnce.Do(func() {
		close(gw.done)
		gw.closeErr = gw.watcher.Close()
		<-gw.loopDone
	})
	return gw.closeErr
}
