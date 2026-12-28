package pwstrength

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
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
