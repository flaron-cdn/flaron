package breachedpw

import "testing"

func TestIsBreachedAndSize(t *testing.T) {
	if Size() < 50_000 {
		t.Fatalf("expected large breached list, got %d", Size())
	}
	if !IsBreached("password") {
		t.Fatal("expected 'password' to be breached")
	}
	if !IsBreached("PASSWORD") {
		t.Fatal("expected case-insensitive breached match")
	}
	if IsBreached("flaron-totally-unique-passphrase-2026-xyz!") {
		t.Fatal("unexpected breached match for unique passphrase")
	}
}

func TestRank(t *testing.T) {
	r1, ok := Rank("123456")
	if !ok || r1 < 1 || r1 > 10 {
		t.Fatalf("Rank(123456) = (%d, %v), expected top-10 hit", r1, ok)
	}
	r2, ok := Rank("PASSWORD")
	if !ok || r2 < 1 || r2 > 100 {
		t.Fatalf("Rank(PASSWORD) = (%d, %v), expected top-100 hit", r2, ok)
	}
	r2Lower, ok := Rank("password")
	if !ok || r2Lower != r2 {
		t.Fatalf("Rank case-insensitive mismatch: %d vs %d", r2, r2Lower)
	}
	if r, ok := Rank("zz-no-such-passphrase-9911-qq!"); ok || r != 0 {
		t.Fatalf("expected miss from Rank, got (%d, %v)", r, ok)
	}
}
