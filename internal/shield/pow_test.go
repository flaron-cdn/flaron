package shield

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func solveTestPoW(t *testing.T, challengeHex string, difficulty uint8) string {
	t.Helper()
	prefix, err := hex.DecodeString(challengeHex)
	if err != nil {
		t.Fatalf("decode challenge hex: %v", err)
	}
	buf := make([]byte, len(prefix)+8)
	copy(buf, prefix)
	for counter := uint64(0); counter < 1<<24; counter++ {
		binary.BigEndian.PutUint64(buf[len(prefix):], counter)
		sum := sha256.Sum256(buf)
		if LeadingZeroBits(sum[:]) >= int(difficulty) {
			return hex.EncodeToString(buf)
		}
	}
	t.Fatalf("failed to solve difficulty %d", difficulty)
	return ""
}

func TestPoWMakeAndVerify(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	engine := NewPoWEngine(PoWConfig{
		Secret:  []byte("test-cluster-secret-key"),
		NowFunc: func() time.Time { return now },
	})

	payload, err := engine.MakeChallenge("forum.example.org", "203.0.113.10", "firefox-125", 10)
	if err != nil {
		t.Fatalf("MakeChallenge: %v", err)
	}
	if len(payload.Challenge) != 64 {
		t.Fatalf("expected 64-char hex challenge, got %d", len(payload.Challenge))
	}
	if payload.Difficulty != 10 {
		t.Fatalf("expected difficulty 10, got %d", payload.Difficulty)
	}
	if payload.ExpiresAt != now.Unix()+300 {
		t.Fatalf("expected 5m TTL (%d), got %d", now.Unix()+300, payload.ExpiresAt)
	}
	if engine.ReplayCacheLen() != 0 {
		t.Fatalf("pending challenges must consume zero replay-cache memory, got %d", engine.ReplayCacheLen())
	}

	sol := solveTestPoW(t, payload.Challenge, payload.Difficulty)

	ok, err := engine.VerifySolution("forum.example.org", "203.0.113.10", "firefox-125", sol, payload.ChallengeToken)
	if err != nil || !ok {
		t.Fatalf("VerifySolution failed: ok=%v err=%v", ok, err)
	}
	if engine.ReplayCacheLen() != 1 {
		t.Fatalf("expected 1 replay entry after verify, got %d", engine.ReplayCacheLen())
	}

	// Replaying the same solved challenge must fail.
	ok, err = engine.VerifySolution("forum.example.org", "203.0.113.10", "firefox-125", sol, payload.ChallengeToken)
	if ok || !errors.Is(err, ErrChallengeReplayed) {
		t.Fatalf("expected ErrChallengeReplayed, got ok=%v err=%v", ok, err)
	}
}

func TestPoWStatelessAcrossEdges(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	secret := []byte("shared-flaron-node-secret")
	edgeA := NewPoWEngine(PoWConfig{Secret: secret, NowFunc: func() time.Time { return now }})
	edgeB := NewPoWEngine(PoWConfig{Secret: secret, NowFunc: func() time.Time { return now }})

	payload, err := edgeA.MakeChallenge("community.example.org", "2001:db8::1", "chrome-124", 8)
	if err != nil {
		t.Fatalf("MakeChallenge: %v", err)
	}
	sol := solveTestPoW(t, payload.Challenge, payload.Difficulty)

	// Edge B verifies challenge minted by Edge A with zero shared RAM.
	ok, err := edgeB.VerifySolution("community.example.org", "2001:db8::1", "chrome-124", sol, payload.ChallengeToken)
	if err != nil || !ok {
		t.Fatalf("cross-edge verification failed: ok=%v err=%v", ok, err)
	}

	// Different secret must reject.
	edgeWrongKey := NewPoWEngine(PoWConfig{Secret: []byte("different-secret"), NowFunc: func() time.Time { return now }})
	ok, err = edgeWrongKey.VerifySolution("community.example.org", "2001:db8::1", "chrome-124", sol, payload.ChallengeToken)
	if ok || !errors.Is(err, ErrInvalidChallengeToken) {
		t.Fatalf("expected ErrInvalidChallengeToken with wrong secret, got ok=%v err=%v", ok, err)
	}
}

func TestPoWContextBindingAndExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	engine := NewPoWEngine(PoWConfig{
		Secret:  []byte("secret"),
		TTL:     5 * time.Minute,
		NowFunc: func() time.Time { return now },
	})

	payload, err := engine.MakeChallenge("app.example.org", "198.51.100.7", "safari-17", 8)
	if err != nil {
		t.Fatalf("MakeChallenge: %v", err)
	}
	sol := solveTestPoW(t, payload.Challenge, payload.Difficulty)

	// Wrong IP -> HMAC mismatch
	if ok, err := engine.VerifySolution("app.example.org", "198.51.100.8", "safari-17", sol, payload.ChallengeToken); ok || !errors.Is(err, ErrInvalidChallengeToken) {
		t.Fatalf("expected ErrInvalidChallengeToken on IP mismatch, got ok=%v err=%v", ok, err)
	}
	// Wrong domain -> mismatch
	if ok, err := engine.VerifySolution("other.example.com", "198.51.100.7", "safari-17", sol, payload.ChallengeToken); ok || !errors.Is(err, ErrChallengeMismatch) {
		t.Fatalf("expected ErrChallengeMismatch on domain mismatch, got ok=%v err=%v", ok, err)
	}
	// Wrong UA family -> mismatch
	if ok, err := engine.VerifySolution("app.example.org", "198.51.100.7", "chrome-120", sol, payload.ChallengeToken); ok || !errors.Is(err, ErrChallengeMismatch) {
		t.Fatalf("expected ErrChallengeMismatch on UA mismatch, got ok=%v err=%v", ok, err)
	}
	// Tampered token
	tampered := payload.ChallengeToken[:len(payload.ChallengeToken)-2] + "AA"
	if ok, err := engine.VerifySolution("app.example.org", "198.51.100.7", "safari-17", sol, tampered); ok || !errors.Is(err, ErrInvalidChallengeToken) {
		t.Fatalf("expected ErrInvalidChallengeToken on tampered token, got ok=%v err=%v", ok, err)
	}

	// Advance past 5m TTL -> expired
	now = now.Add(5*time.Minute + time.Second)
	if ok, err := engine.VerifySolution("app.example.org", "198.51.100.7", "safari-17", sol, payload.ChallengeToken); ok || !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("expected ErrChallengeExpired, got ok=%v err=%v", ok, err)
	}
}

func TestPoWInvalidSolutionsDoNotBurnChallenge(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	engine := NewPoWEngine(PoWConfig{
		Secret:  []byte("secret"),
		NowFunc: func() time.Time { return now },
	})

	payload, err := engine.MakeChallenge("example.com", "1.2.3.4", "firefox", 12)
	if err != nil {
		t.Fatalf("MakeChallenge: %v", err)
	}

	// Too short (< 8 bytes)
	if ok, err := engine.VerifySolution("example.com", "1.2.3.4", "firefox", "deadbeef", payload.ChallengeToken); ok || !errors.Is(err, ErrInvalidSolution) {
		t.Fatalf("expected ErrInvalidSolution for short token, got ok=%v err=%v", ok, err)
	}
	// Wrong prefix
	wrongPrefix := strings.Repeat("aa", 40)
	if ok, err := engine.VerifySolution("example.com", "1.2.3.4", "firefox", wrongPrefix, payload.ChallengeToken); ok || !errors.Is(err, ErrInvalidSolution) {
		t.Fatalf("expected ErrInvalidSolution for wrong prefix, got ok=%v err=%v", ok, err)
	}
	// Insufficient work (find a suffix that fails difficulty 12)
	prefixBytes, _ := hex.DecodeString(payload.Challenge)
	badBuf := make([]byte, len(prefixBytes)+8)
	copy(badBuf, prefixBytes)
	for i := uint64(0); i < 1000; i++ {
		binary.BigEndian.PutUint64(badBuf[len(prefixBytes):], i)
		sum := sha256.Sum256(badBuf)
		if LeadingZeroBits(sum[:]) < 12 {
			break
		}
	}
	if ok, err := engine.VerifySolution("example.com", "1.2.3.4", "firefox", hex.EncodeToString(badBuf), payload.ChallengeToken); ok || !errors.Is(err, ErrInsufficientWork) {
		t.Fatalf("expected ErrInsufficientWork, got ok=%v err=%v", ok, err)
	}

	// Real solution should still succeed because invalid attempts didn't burn replay cache.
	sol := solveTestPoW(t, payload.Challenge, 12)
	if ok, err := engine.VerifySolution("example.com", "1.2.3.4", "firefox", sol, payload.ChallengeToken); !ok || err != nil {
		t.Fatalf("expected valid solution to succeed after failed attempts: ok=%v err=%v", ok, err)
	}
}

func TestPoWConcurrentReplayRace(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	engine := NewPoWEngine(PoWConfig{
		Secret:  []byte("race-secret"),
		NowFunc: func() time.Time { return now },
	})

	payload, err := engine.MakeChallenge("web.example.org", "192.0.2.5", "chrome", 8)
	if err != nil {
		t.Fatalf("MakeChallenge: %v", err)
	}
	sol := solveTestPoW(t, payload.Challenge, 8)

	const workers = 16
	var successes atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ok, err := engine.VerifySolution("web.example.org", "192.0.2.5", "chrome", sol, payload.ChallengeToken); ok && err == nil {
				successes.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := successes.Load(); got != 1 {
		t.Fatalf("expected exactly 1 concurrent solve to succeed, got %d", got)
	}
}

func TestPoWReplayCacheEvictionAndBounds(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	engine := NewPoWEngine(PoWConfig{
		Secret:           []byte("bound-secret"),
		TTL:              10 * time.Second,
		MaxReplayEntries: 5,
		NowFunc:          func() time.Time { return now },
	})

	for i := 0; i < 8; i++ {
		p, err := engine.MakeChallenge("example.com", "1.1.1.1", "ua", 4)
		if err != nil {
			t.Fatalf("MakeChallenge: %v", err)
		}
		sol := solveTestPoW(t, p.Challenge, 4)
		if ok, err := engine.VerifySolution("example.com", "1.1.1.1", "ua", sol, p.ChallengeToken); !ok || err != nil {
			t.Fatalf("VerifySolution %d failed: %v", i, err)
		}
		if engine.ReplayCacheLen() > 5 {
			t.Fatalf("replay cache exceeded max bound: %d > 5", engine.ReplayCacheLen())
		}
	}

	// Advance time past TTL and verify sweep clears expired entries.
	now = now.Add(45 * time.Second)
	p, _ := engine.MakeChallenge("example.com", "1.1.1.1", "ua", 4)
	sol := solveTestPoW(t, p.Challenge, 4)
	if ok, err := engine.VerifySolution("example.com", "1.1.1.1", "ua", sol, p.ChallengeToken); !ok || err != nil {
		t.Fatalf("VerifySolution after sweep failed: %v", err)
	}
	if engine.ReplayCacheLen() != 1 {
		t.Fatalf("expected 1 entry after expiry sweep, got %d", engine.ReplayCacheLen())
	}
}

func TestPoWAdaptiveDifficulty(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	engine := NewPoWEngine(PoWConfig{
		Secret:            []byte("adaptive-secret"),
		DefaultDifficulty: 20,
		MaxDifficulty:     24,
		NowFunc:           func() time.Time { return now },
	})

	// Low load -> base difficulty
	if d := engine.AdaptiveDifficulty("app.example.org", 20, 24, 100); d != 20 {
		t.Fatalf("expected base difficulty 20 under 0 load, got %d", d)
	}

	// Issue 75 challenges from distinct client IPs (75% of threshold=100 -> midpoint between 20 and 24 => 22)
	for i := 0; i < 75; i++ {
		_, err := engine.MakeChallenge("app.example.org", fmt.Sprintf("198.51.100.%d", i+1), "ua", 20)
		if err != nil {
			t.Fatalf("MakeChallenge: %v", err)
		}
	}
	if d := engine.AdaptiveDifficulty("app.example.org", 20, 24, 100); d != 22 {
		t.Fatalf("expected adaptive difficulty 22 at 75%% load, got %d", d)
	}

	// Issue 50 more from distinct client IPs -> 125% of threshold => capped at max 24
	for i := 0; i < 50; i++ {
		_, _ = engine.MakeChallenge("app.example.org", fmt.Sprintf("203.0.113.%d", i+1), "ua", 20)
	}
	if d := engine.AdaptiveDifficulty("app.example.org", 20, 24, 100); d != 24 {
		t.Fatalf("expected max difficulty 24 at >100%% load, got %d", d)
	}

	// Unrelated domain stays at base difficulty
	if d := engine.AdaptiveDifficulty("other.example.com", 20, 24, 100); d != 20 {
		t.Fatalf("expected unrelated domain to stay at 20, got %d", d)
	}

	// Advance 2 minutes -> window resets back to base
	now = now.Add(2 * time.Minute)
	if d := engine.AdaptiveDifficulty("app.example.org", 20, 24, 100); d != 20 {
		t.Fatalf("expected difficulty to return to 20 after quiet window, got %d", d)
	}
}

func TestLeadingZeroBits(t *testing.T) {
	cases := []struct {
		in   []byte
		want int
	}{
		{[]byte{0x80}, 0},
		{[]byte{0x40}, 1},
		{[]byte{0x01}, 7},
		{[]byte{0x00, 0x80}, 8},
		{[]byte{0x00, 0x00, 0x0f}, 20},
		{[]byte{0x00, 0x00, 0x00}, 24},
	}
	for _, tc := range cases {
		if got := LeadingZeroBits(tc.in); got != tc.want {
			t.Errorf("LeadingZeroBits(%x) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// Verify target < equivalence explicitly: hash < target <=> LeadingZeroBits(hash) >= diff.
func TestTargetMatchesLeadingZeroBits(t *testing.T) {
	for _, diff := range []uint8{1, 4, 7, 8, 9, 15, 16, 20, 24, 31, 32} {
		targetBytes, err := hex.DecodeString(DifficultyTargetHex(diff))
		if err != nil {
			t.Fatalf("decode target: %v", err)
		}
		// Construct maxHash = target - 1 (largest hash strictly less than target).
		maxHash := append([]byte(nil), targetBytes...)
		for i := len(maxHash) - 1; i >= 0; i-- {
			if maxHash[i] > 0 {
				maxHash[i]--
				break
			}
			maxHash[i] = 0xff
		}
		if bytes.Compare(maxHash, targetBytes) >= 0 {
			t.Fatalf("maxHash not < target for diff %d", diff)
		}
		if got := LeadingZeroBits(maxHash); got != int(diff) {
			t.Errorf("diff=%d: maxHash (%x) has %d leading zeros, want %d (target=%x)", diff, maxHash[:5], got, diff, targetBytes[:5])
		}
		if got := LeadingZeroBits(targetBytes); got != int(diff)-1 {
			t.Errorf("diff=%d: target (%x) should have %d leading zeros, got %d", diff, targetBytes[:5], int(diff)-1, got)
		}
	}
}

func TestPoWInteropWithLoadMJS(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS interop test")
	}

	engine := NewPoWEngine(PoWConfig{Secret: []byte("interop-secret")})
	payload, err := engine.MakeChallenge("interop.example.org", "203.0.113.55", "firefox-125", 12)
	if err != nil {
		t.Fatalf("MakeChallenge: %v", err)
	}

	js := "import { workerMain } from \"./assets/load.mjs\"; " +
		"const eng = workerMain(); " +
		"const res = eng.solveFastSingleBlock(process.argv[1], Number(process.argv[2]), 0, 1); " +
		"process.stdout.write(res.result);"

	cmd := exec.Command(nodeBin, "--input-type=module", "-e", js, payload.Challenge, "12")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node load.mjs solver failed: %v\noutput: %s", err, string(out))
	}
	solution := strings.TrimSpace(string(out))

	ok, err := engine.VerifySolution("interop.example.org", "203.0.113.55", "firefox-125", solution, payload.ChallengeToken)
	if err != nil || !ok {
		t.Fatalf("VerifySolution rejected load.mjs solution %q: ok=%v err=%v", solution, ok, err)
	}
}
