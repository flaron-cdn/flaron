package proxy

import (
	"errors"
	"io"
	"strings"
	"testing"
)

type failReader struct{}

func (failReader) Read([]byte) (int, error) {
	return 0, errors.New("entropy source unavailable")
}

func TestGenerateTraceID_FallbackOnRandFailure(t *testing.T) {
	orig := randReader
	randReader = failReader{}
	t.Cleanup(func() { randReader = orig })

	id := generateTraceID()
	if !strings.HasPrefix(id, "t-") {
		t.Fatalf("expected timestamp fallback prefix 't-', got %q", id)
	}
	if len(id) != 18 { // "t-" + 16 hex chars
		t.Fatalf("expected 18-char fallback ID, got %d: %q", len(id), id)
	}
}

func TestGenerateTraceID_NormalPath(t *testing.T) {
	// Use a deterministic reader for reproducibility.
	orig := randReader
	randReader = io.LimitReader(
		&repeatingByte{b: 0xAB},
		16,
	)
	t.Cleanup(func() { randReader = orig })

	id := generateTraceID()
	if id != "abababababababababababababababab" {
		t.Fatalf("expected deterministic hex output, got %q", id)
	}
}

type repeatingByte struct{ b byte }

func (r *repeatingByte) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}
