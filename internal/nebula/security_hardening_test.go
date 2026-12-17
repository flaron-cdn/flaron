package nebula

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"testing"

	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
)

type noopPlasma struct {
	calls int
}

func (n *noopPlasma) Increment(siteID, key string, delta int64) (int64, error) {
	n.calls++
	return delta, nil
}

func TestSecurity_HitCounterBoundedAndPrunesZeroedEntries(t *testing.T) {
	p := &noopPlasma{}
	hc := NewHitCounter(p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	hc.maxEntries = 50

	for i := 0; i < 200; i++ {
		hc.Record("site.example.com", fmt.Sprintf("/missing/%d", i))
	}
	if got := hc.entryCount.Load(); got > 50 {
		t.Fatalf("HitCounter exceeded cap: got %d, want <= 50", got)
	}

	// First rollup drains counts to 0; second rollup prunes idle zeroed entries.
	hc.rollup()
	hc.rollup()
	if got := hc.entryCount.Load(); got != 0 {
		t.Fatalf("expected idle zeroed entries pruned, remaining=%d", got)
	}
}

func TestSecurity_IngestTarballCapsSkippedHeadersAndRollsBackOrphans(t *testing.T) {
	st, err := nebulastore.New(t.TempDir())
	if err != nil {
		t.Fatalf("nebulastore.New: %v", err)
	}

	// 1. Build a tar with 1 valid file followed by a path-traversal entry ->
	// must fail AND roll back the first file's blob so no orphan remains on disk!
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	content := []byte("first-file-should-rollback")
	_ = tw.WriteHeader(&tar.Header{Name: "index.html", Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(content)
	_ = tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("bad"))
	_ = tw.Close()

	if _, err := IngestTarball(&buf, st, IngestOptions{}); err == nil {
		t.Fatal("expected path traversal tar to fail")
	}
	sum := sha256.Sum256(content)
	if has, _ := st.Has(hex.EncodeToString(sum[:])); has {
		t.Fatal("expected rolled-back blob store to remove uncommitted blob on failed ingest")
	}

	// 2. Build a tar with >4096 directory headers -> must reject with ErrTooManyFiles.
	var dirTar bytes.Buffer
	tw2 := tar.NewWriter(&dirTar)
	for i := 0; i < 4100; i++ {
		_ = tw2.WriteHeader(&tar.Header{Name: fmt.Sprintf("d%d/", i), Mode: 0o755, Typeflag: tar.TypeDir})
	}
	_ = tw2.Close()

	if _, err := IngestTarball(&dirTar, st, IngestOptions{}); err == nil {
		t.Fatal("expected excessive skipped tar headers to be rejected")
	}
}
