package pwstrength

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHIBPClient_PrefixPaddingCacheRedirectAndFailOpen(t *testing.T) {
	pw := "unique-test-password-for-hibp-check!"
	sum := sha1.Sum([]byte(pw))
	fullHex := strings.ToUpper(hex.EncodeToString(sum[:]))
	wantPrefix, wantSuffix := fullHex[:5], fullHex[5:]

	paddedPW := "padded-zero-entry-test-pw!"
	padSum := sha1.Sum([]byte(paddedPW))
	padHex := strings.ToUpper(hex.EncodeToString(padSum[:]))

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotPrefix := strings.TrimPrefix(r.URL.Path, "/range/")
		if len(gotPrefix) != 5 {
			t.Errorf("HIBP request must send only 5-char prefix, got %q", gotPrefix)
		}
		if r.Header.Get("Add-Padding") != "true" {
			t.Errorf("missing Add-Padding: true header")
		}
		if gotPrefix == wantPrefix {
			_, _ = w.Write([]byte("00000000000000000000000000000000000:0\r\n" + wantSuffix + ":42\r\n"))
			return
		}
		if gotPrefix == padHex[:5] {
			// Padded :0 entry must be ignored.
			_, _ = w.Write([]byte(padHex[5:] + ":0\r\n"))
			return
		}
		_, _ = w.Write([]byte("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n"))
	}))
	defer srv.Close()

	client := NewHIBPClient(WithHIBPBaseURL(srv.URL + "/range/"))
	ctx := context.Background()

	// Hit returns exact count 42.
	cnt, err := client.Check(ctx, pw)
	if err != nil || cnt != 42 {
		t.Fatalf("HIBP Check(pw) = (%d, %v), want (42, nil)", cnt, err)
	}
	// Second lookup hits prefix cache (no extra HTTP request).
	cnt2, err := client.Check(ctx, pw)
	if err != nil || cnt2 != 42 || hits.Load() != 1 {
		t.Fatalf("expected cache hit with hits=1, got cnt=%d err=%v hits=%d", cnt2, err, hits.Load())
	}

	// Padded :0 entry returns 0.
	padCnt, err := client.Check(ctx, paddedPW)
	if err != nil || padCnt != 0 {
		t.Fatalf("expected :0 padded entry ignored, got (%d, %v)", padCnt, err)
	}

	// Redirect is refused (returns error, never follows).
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/range/"+wantPrefix, http.StatusFound)
	}))
	defer redirSrv.Close()
	redirClient := NewHIBPClient(WithHIBPBaseURL(redirSrv.URL + "/range/"))
	if _, err := redirClient.Check(ctx, pw); err == nil {
		t.Fatal("expected redirect refusal error from HIBPClient")
	}

	// CheckPassword with hibp_min_count threshold: count=42 < threshold=50 -> allowed; count=42 >= 10 -> rejected.
	pAllow := Policy{MinLength: 12, CheckHIBP: true, HIBPMinCount: 50}
	if _, err := CheckPassword(ctx, pw, pAllow, nil, client); err != nil {
		t.Fatalf("expected count 42 < threshold 50 allowed, got %v", err)
	}
	pBlock := Policy{MinLength: 12, CheckHIBP: true, HIBPMinCount: 10}
	if _, err := CheckPassword(ctx, pw, pBlock, nil, client); err == nil {
		t.Fatal("expected count 42 >= threshold 10 rejected")
	}

	// Server 500 & timeout fail open in CheckPassword.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	failClient := NewHIBPClient(WithHIBPBaseURL(errSrv.URL+"/range/"), WithHIBPTimeout(25*time.Millisecond))
	pFailOpen := Policy{MinLength: 12, CheckHIBP: true, HIBPMinCount: 1}
	if _, err := CheckPassword(ctx, "cobalt-timber-quartz-lantern-74", pFailOpen, nil, failClient); err != nil {
		t.Fatalf("expected fail-open on HIBP error/timeout, got %v", err)
	}
}

func TestHIBPClient_FetchRangeRaw_And_EvaluateDetailed(t *testing.T) {
	var hits atomic.Int32
	oversized := strings.Repeat("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\n", (maxHIBPBodyBytes/38)+10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Add-Padding") != "true" {
			t.Errorf("missing Add-Padding: true header on raw fetch")
		}
		pfx := strings.TrimPrefix(r.URL.Path, "/range/")
		switch pfx {
		case "ABCDE":
			_, _ = w.Write([]byte("00000000000000000000000000000000000:0\n11111111111111111111111111111111111:7\n"))
		case "BBBBB":
			_, _ = w.Write([]byte(oversized))
		case "CCCCC":
			http.Redirect(w, r, "https://example.com/nope", http.StatusFound)
		default:
			_, _ = w.Write([]byte("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n"))
		}
	}))
	defer srv.Close()

	client := NewHIBPClient(WithHIBPBaseURL(srv.URL + "/range/"))
	ctx := context.Background()

	// Invalid prefixes rejected without hitting upstream.
	for _, bad := range []string{"", "ABCD", "ABCDEF", "ABCD/", "ZZZZZ", "12 34"} {
		if _, err := client.FetchRangeRaw(ctx, bad); err == nil {
			t.Errorf("FetchRangeRaw(%q) expected error", bad)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("invalid prefixes should not hit upstream, got %d hits", hits.Load())
	}

	// Lowercase normalized to uppercase and cached.
	b1, err := client.FetchRangeRaw(ctx, "abcde")
	if err != nil || !strings.Contains(string(b1), ":7") {
		t.Fatalf("FetchRangeRaw(abcde) = (%q, %v)", string(b1), err)
	}
	b2, err := client.FetchRangeRaw(ctx, "ABCDE")
	if err != nil || string(b2) != string(b1) || hits.Load() != 1 {
		t.Fatalf("expected raw cache hit (hits=1), got hits=%d err=%v", hits.Load(), err)
	}
	// Mutating returned slice must not corrupt cache.
	b1[0] = 'X'
	b3, _ := client.FetchRangeRaw(ctx, "ABCDE")
	if b3[0] == 'X' {
		t.Fatal("FetchRangeRaw returned non-defensive cached slice")
	}

	// Oversized (>256 KiB) rejected.
	if _, err := client.FetchRangeRaw(ctx, "BBBBB"); err == nil {
		t.Fatal("expected oversized raw range response rejected")
	}

	// Redirect blocked.
	if _, err := client.FetchRangeRaw(ctx, "CCCCC"); err == nil {
		t.Fatal("expected redirect blocked on FetchRangeRaw")
	}

	// EvaluateDetailed structured output.
	res := EvaluateDetailed(ctx, "password12345", Policy{MinLength: 12, CheckBreachedOffline: true, RejectUserContext: true}, []string{"alice"}, client)
	if res.Valid || !res.BreachedOffline || res.Error == "" || len(res.Reasons) == 0 {
		t.Fatalf("unexpected EvaluateDetailed result for breached password: %+v", res)
	}
	okRes := EvaluateDetailed(ctx, "cobalt-timber-quartz-lantern-74", Policy{MinLength: 12, MinStrength: 3, CheckHIBP: true}, []string{"alice"}, client)
	if !okRes.Valid || okRes.HIBPBreached || okRes.Score < 3 || okRes.Error != "" {
		t.Fatalf("unexpected EvaluateDetailed result for strong password: %+v", okRes)
	}
}

func TestPWMeterJS_NodeSuite(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed; skipping pw_meter_test.mjs")
	}
	cmd := exec.Command("node", "--test", "assets/pw_meter_test.mjs")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node --test assets/pw_meter_test.mjs failed: %v\n%s", err, string(out))
	}
}
