package edgeops

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
)

var uuidRegex = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func TestGenerateUUID(t *testing.T) {
	tests := []struct {
		name        string
		version     string
		wantVersion byte
		wantErr     bool
	}{
		{name: "v4", version: "v4", wantVersion: '4'},
		{name: "v7", version: "v7", wantVersion: '7'},
		{name: "default", version: "", wantVersion: '4'},
		{name: "unsupported", version: "v1", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, err := GenerateUUID(tc.version)
			if tc.wantErr {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if !uuidRegex.MatchString(id) {
				t.Errorf("invalid UUID format: %q", id)
			}
			if id[14] != tc.wantVersion {
				t.Errorf("version nibble = %c, want %c", id[14], tc.wantVersion)
			}
		})
	}

	t.Run("unique", func(t *testing.T) {
		a, _ := GenerateUUID("v4")
		b, _ := GenerateUUID("v4")
		if a == b {
			t.Error("UUIDs should be unique")
		}
	})
}

func TestGenerateULID(t *testing.T) {
	id, err := GenerateULID()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(id) != 26 {
		t.Errorf("ULID length = %d, want 26", len(id))
	}
	for _, c := range id {
		if !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", c) {
			t.Errorf("invalid ULID character: %c", c)
		}
	}

	t.Run("ordered", func(t *testing.T) {
		a, _ := GenerateULID()
		b, _ := GenerateULID()
		if a > b {
			t.Errorf("ULIDs should be ordered: %s > %s", a, b)
		}
	})
}

func TestGenerateNanoid(t *testing.T) {
	tests := []struct {
		name    string
		length  int
		wantLen int
		wantErr bool
	}{
		{name: "default", length: 0, wantLen: 21},
		{name: "custom", length: 10, wantLen: 10},
		{name: "min", length: 1, wantLen: 1},
		{name: "max", length: 256, wantLen: 256},
		{name: "too long", length: 257, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, err := GenerateNanoid(tc.length)
			if tc.wantErr {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if len(id) != tc.wantLen {
				t.Errorf("length = %d, want %d", len(id), tc.wantLen)
			}
			for _, c := range id {
				if !strings.ContainsRune(nanoidAlphabet, c) {
					t.Errorf("invalid character: %c", c)
				}
			}
		})
	}

	t.Run("unique", func(t *testing.T) {
		a, _ := GenerateNanoid(21)
		b, _ := GenerateNanoid(21)
		if a == b {
			t.Error("Nanoids should be unique")
		}
	})
}

func TestGenerateKSUID(t *testing.T) {
	id, err := GenerateKSUID()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(id) != 27 {
		t.Errorf("KSUID length = %d, want 27", len(id))
	}

	t.Run("unique", func(t *testing.T) {
		a, _ := GenerateKSUID()
		b, _ := GenerateKSUID()
		if a == b {
			t.Error("KSUIDs should be unique")
		}
	})
}

func TestSnowflakeGenerator(t *testing.T) {
	gen, err := NewSnowflakeGenerator(1)
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	id, err := GenerateSnowflake(gen)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if n <= 0 {
		t.Errorf("snowflake should be positive, got %d", n)
	}
}

func TestSnowflakeGenerator_InvalidNode(t *testing.T) {
	tests := []struct {
		name   string
		nodeID int64
	}{
		{name: "negative", nodeID: -1},
		{name: "too large", nodeID: 1024},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewSnowflakeGenerator(tc.nodeID)
			if err == nil {
				t.Error("expected error")
			}
		})
	}
}

func TestSnowflakeGenerator_Unique(t *testing.T) {
	gen, _ := NewSnowflakeGenerator(0)

	seen := make(map[string]bool, 1000)
	for i := range 1000 {
		id, err := GenerateSnowflake(gen)
		if err != nil {
			t.Fatalf("generate %d: %v", i, err)
		}
		if seen[id] {
			t.Fatalf("duplicate snowflake at iteration %d: %s", i, id)
		}
		seen[id] = true
	}
}

func TestSnowflakeGenerator_Monotonic(t *testing.T) {
	gen, _ := NewSnowflakeGenerator(0)

	var prev int64
	for i := range 100 {
		idStr, _ := GenerateSnowflake(gen)
		id, _ := strconv.ParseInt(idStr, 10, 64)
		if id <= prev {
			t.Fatalf("snowflake not monotonic at %d: %d <= %d", i, id, prev)
		}
		prev = id
	}
}

func TestSnowflakeGenerator_Concurrent(t *testing.T) {
	gen, _ := NewSnowflakeGenerator(42)

	const goroutines = 10
	const perGoroutine = 100

	results := make(chan string, goroutines*perGoroutine)
	var wg sync.WaitGroup

	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perGoroutine {
				id, err := GenerateSnowflake(gen)
				if err != nil {
					t.Errorf("generate: %v", err)
					return
				}
				results <- id
			}
		}()
	}

	wg.Wait()
	close(results)

	seen := make(map[string]bool, goroutines*perGoroutine)
	for id := range results {
		if seen[id] {
			t.Fatalf("duplicate snowflake: %s", id)
		}
		seen[id] = true
	}
}

func BenchmarkGenerateUUID(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = GenerateUUID("v4")
	}
}

func BenchmarkGenerateNanoid(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = GenerateNanoid(21)
	}
}

func BenchmarkGenerateSnowflake(b *testing.B) {
	gen, _ := NewSnowflakeGenerator(1)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = GenerateSnowflake(gen)
	}
}
