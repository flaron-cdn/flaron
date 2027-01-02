package handoff

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestHandoffChild_HelperProcess(t *testing.T) {
	if !IsChild() {
		return
	}
	if os.Getenv("FLARON_TEST_HANDOFF_FAIL_PREWARM") == "1" {
		os.Exit(17)
	}

	sess, err := AdoptChild()
	if err != nil {
		fmt.Fprintf(os.Stderr, "adopt child: %v\n", err)
		os.Exit(2)
	}
	defer sess.Close()

	ln := sess.Listeners.TakeTCP("http")
	if ln == nil {
		fmt.Fprintln(os.Stderr, "missing inherited http listener")
		os.Exit(3)
	}
	version := string(sess.Snapshot)

	if err := sess.SendPrewarmReady(); err != nil {
		fmt.Fprintf(os.Stderr, "send prewarm ready: %v\n", err)
		os.Exit(4)
	}
	if err := sess.WaitLocksReleased(10 * time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "wait locks released: %v\n", err)
		os.Exit(5)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Version", version)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, version)
		}),
	}
	go func() { _ = srv.Serve(ln) }()

	// Acquire the exclusive bbolt lock released by the parent.
	dbPath := os.Getenv("FLARON_TEST_HANDOFF_DB")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		fmt.Fprintf(os.Stderr, "child open bbolt: %v\n", err)
		os.Exit(6)
	}
	if err := sess.SendCutoverComplete(); err != nil {
		fmt.Fprintf(os.Stderr, "send cutover complete: %v\n", err)
		os.Exit(7)
	}

	// Stay alive until test signals shutdown via stdin EOF or timeout.
	time.Sleep(1500 * time.Millisecond)
	_ = srv.Shutdown(context.Background())
	_ = db.Close()
	os.Exit(0)
}

func TestResolveExecutablePath_StripsDeleted(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "flaron-bin")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}
	got, err := ResolveExecutablePath(bin + " (deleted)")
	if err != nil {
		t.Fatalf("ResolveExecutablePath: %v", err)
	}
	if got != bin {
		t.Fatalf("got %q, want %q", got, bin)
	}
}

func TestHandoff_ZeroDowntimeCutoverAndFailedPrewarmAbort(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "exclusive.db")
	parentDB, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open parent bbolt: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = parentDB.Close()
		t.Fatalf("listen tcp: %v", err)
	}
	addr := ln.Addr().String()

	slowStarted := make(chan struct{})
	var slowDone atomic.Bool
	parentSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow" {
				close(slowStarted)
				time.Sleep(250 * time.Millisecond)
				slowDone.Store(true)
			}
			w.Header().Set("X-Version", "v1")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "v1")
		}),
	}
	tracker := NewHTTPDrainTracker()
	tracker.Attach(parentSrv)
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = parentSrv.Serve(ln)
	}()

	// 1. Failed child pre-warm aborts cleanly with zero disruption.
	coord := &Coordinator{}
	lnDupFail, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatalf("dup ln for fail test: %v", err)
	}
	err = coord.InitiateReload(ParentConfig{
		ExecutablePath: os.Args[0],
		Args:           []string{"-test.run=TestHandoffChild_HelperProcess"},
		Env: append(os.Environ(),
			"FLARON_TEST_HANDOFF_FAIL_PREWARM=1",
			"FLARON_TEST_HANDOFF_DB="+dbPath,
		),
		Listeners:      []ExportedListener{{Name: "http", File: lnDupFail}},
		Snapshot:       []byte("v2"),
		PrewarmTimeout: 5 * time.Second,
	})
	_ = lnDupFail.Close()
	if err == nil {
		t.Fatal("expected failed child pre-warm to return an error")
	}

	resp, err := http.Get("http://" + addr + "/check")
	if err != nil {
		t.Fatalf("parent should still serve after aborted reload: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.Header.Get("X-Version") != "v1" {
		t.Fatalf("expected v1 after aborted reload, got %q", resp.Header.Get("X-Version"))
	}

	// 2. Start a slow in-flight request on parent and hammer every 5ms across cutover.
	var wg sync.WaitGroup
	wg.Add(1)
	var slowErr error
	go func() {
		defer wg.Done()
		r, e := http.Get("http://" + addr + "/slow")
		if e != nil {
			slowErr = e
			return
		}
		_, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}()
	<-slowStarted

	stopHammer := make(chan struct{})
	var (
		totalReqs atomic.Int64
		failReqs  atomic.Int64
		sawV2     atomic.Bool
		errMu     sync.Mutex
		firstErr  string
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cli := &http.Client{
			Timeout:   3 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopHammer:
				return
			case <-ticker.C:
				totalReqs.Add(1)
				r, e := cli.Get("http://" + addr + "/fast")
				if e != nil {
					failReqs.Add(1)
					errMu.Lock()
					if firstErr == "" {
						firstErr = e.Error()
					}
					errMu.Unlock()
					continue
				}
				_, _ = io.ReadAll(r.Body)
				_ = r.Body.Close()
				if r.StatusCode != http.StatusOK {
					failReqs.Add(1)
					errMu.Lock()
					if firstErr == "" {
						firstErr = fmt.Sprintf("status=%d", r.StatusCode)
					}
					errMu.Unlock()
					continue
				}
				if r.Header.Get("X-Version") == "v2" {
					sawV2.Store(true)
				}
			}
		}
	}()

	lnDup, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatalf("dup listener: %v", err)
	}
	drainDone := make(chan struct{})
	err = coord.InitiateReload(ParentConfig{
		ExecutablePath: os.Args[0],
		Args:           []string{"-test.run=TestHandoffChild_HelperProcess"},
		Env: append(os.Environ(),
			"FLARON_TEST_HANDOFF_DB="+dbPath,
		),
		Listeners:      []ExportedListener{{Name: "http", File: lnDup}},
		Snapshot:       []byte("v2"),
		PrewarmTimeout: 10 * time.Second,
		CutoverTimeout: 10 * time.Second,
		OnPrewarmReady: func() error {
			go func() {
				_ = tracker.Drain(parentSrv, ln, serveDone, 5*time.Second)
				close(drainDone)
			}()
			return parentDB.Close()
		},
		OnCutoverComplete: func() {
			<-drainDone
		},
	})
	_ = lnDup.Close()
	if err != nil {
		t.Fatalf("InitiateReload failed: %v", err)
	}

	time.Sleep(150 * time.Millisecond)
	close(stopHammer)
	wg.Wait()

	if slowErr != nil || !slowDone.Load() {
		t.Fatalf("in-flight slow request did not drain cleanly: err=%v done=%v", slowErr, slowDone.Load())
	}
	if failReqs.Load() != 0 {
		t.Fatalf("expected 0 failed requests during cutover, got %d/%d (firstErr=%q)", failReqs.Load(), totalReqs.Load(), firstErr)
	}
	if !sawV2.Load() {
		t.Fatal("expected replacement child to serve X-Version: v2")
	}
}
