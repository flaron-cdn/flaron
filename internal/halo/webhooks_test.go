package halo

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestWebhooks_EventAndURLValidation(t *testing.T) {
	for _, ev := range []string{
		WebhookEventUserCreated,
		WebhookEventUserUpdated,
		WebhookEventUserDisabled,
		WebhookEventUserDeleted,
		WebhookEventUserRolesChanged,
		WebhookEventUserSessionRevoked,
	} {
		if !IsValidWebhookEvent(ev) {
			t.Errorf("expected %q to be valid", ev)
		}
	}
	if IsValidWebhookEvent(WebhookEventTest) || IsValidWebhookEvent("user.unknown") {
		t.Fatal("webhook.test and unknown events must not be subscribable")
	}

	good := "https://hooks.example.com/halo"
	if got, err := ValidateWebhookURL(good); err != nil || got != good {
		t.Fatalf("ValidateWebhookURL(%q) = (%q, %v)", good, got, err)
	}

	badURLs := []string{
		"",
		"http://hooks.example.com/halo",
		"https://user:pass@hooks.example.com/halo",
		"https://hooks.example.com/\nbad",
		"https://localhost/hook",
		"https://sub.localhost/hook",
		"https://127.0.0.1/hook",
		"https://10.0.0.1/hook",
		"https://192.168.1.10/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://100.64.0.1/hook",
		"https://0.1.2.3/hook",
		"https://240.0.0.1/hook",
		"https://192.0.0.1/hook",
		"https://[::1]/hook",
		"https://[100::1]/hook",
		"https://[64:ff9b::127.0.0.1]/hook",
		"https://[64:ff9b:1::1]/hook",
		"https://[fd00::1]/hook",
		"https://[::ffff:127.0.0.1]/hook",
		"https://hooks.example.com/" + strings.Repeat("a", webhookMaxURLBytes),
	}
	for _, raw := range badURLs {
		if _, err := ValidateWebhookURL(raw); err == nil {
			t.Errorf("ValidateWebhookURL should reject %q", raw)
		}
	}
}

func TestWebhooks_SSRFGuardBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store := NewStore()
	realm := &pb.HaloRealm{Id: "r1"}
	store.SyncRealm(realm)
	clusterSec := []byte("0123456789abcdef0123456789abcdef")
	encSec, err := EncryptWebhookSecret("whsec_test", realm, nil, clusterSec)
	if err != nil {
		t.Fatalf("EncryptWebhookSecret: %v", err)
	}

	// Production dispatcher (no loopback override) must refuse loopback target at dial time.
	d := NewWebhookDispatcher(store, nil, clusterSec, nil)
	defer d.Close()

	wh := &pb.HaloWebhook{
		Id:              "wh-1",
		RealmId:         "r1",
		Name:            "Loopback Hook",
		Url:             srv.URL,
		SecretEncrypted: encSec,
		Events:          []string{WebhookEventUserCreated},
		Enabled:         true,
	}
	del := d.SendTest(context.Background(), realm, wh)
	if del.OK || !strings.Contains(del.Error, "ssrf") {
		t.Fatalf("expected SSRF block error, got %+v", del)
	}
}

func TestWebhooks_DeliverySignatureRetryHistoryAndNoRedirect(t *testing.T) {
	var attempts atomic.Int32
	var gotBody []byte
	var gotSig, gotTS, gotEvent, gotDeliv string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		body, _ := io.ReadAll(r.Body)
		gotBody = body
		gotSig = r.Header.Get("X-Halo-Signature")
		gotTS = r.Header.Get("X-Halo-Timestamp")
		gotEvent = r.Header.Get("X-Halo-Event")
		gotDeliv = r.Header.Get("X-Halo-Delivery")
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL, http.StatusFound)
	}))
	defer redirectSrv.Close()

	store := NewStore()
	realm := &pb.HaloRealm{Id: "r1"}
	store.SyncRealm(realm)
	clusterSec := []byte("0123456789abcdef0123456789abcdef")
	secret := "whsec_verify_hmac_value"
	encSec, err := EncryptWebhookSecret(secret, realm, nil, clusterSec)
	if err != nil {
		t.Fatalf("EncryptWebhookSecret: %v", err)
	}
	wh := &pb.HaloWebhook{
		Id:              "wh-1",
		RealmId:         "r1",
		Name:            "Sync",
		Url:             srv.URL,
		SecretEncrypted: encSec,
		Events:          []string{WebhookEventUserCreated},
		Enabled:         true,
	}
	store.SyncWebhook(wh)

	d := NewWebhookDispatcher(store, nil, clusterSec, nil, WithAllowLoopbackWebhooksForTest())
	defer d.Close()

	// Test redirect is NOT followed.
	redirHook := &pb.HaloWebhook{
		Id:              "wh-redir",
		RealmId:         "r1",
		Url:             redirectSrv.URL,
		SecretEncrypted: encSec,
		Events:          []string{WebhookEventUserCreated},
		Enabled:         true,
	}
	redirDel := d.SendTest(context.Background(), realm, redirHook)
	if redirDel.OK || redirDel.StatusCode != http.StatusFound {
		t.Fatalf("expected non-followed 302, got %+v", redirDel)
	}

	// Emit async event: attempt 1 returns 502, attempt 2 returns 204.
	d.Emit("r1", WebhookEventUserCreated, map[string]any{"user_id": "u-42"})
	deadline := time.Now().Add(5 * time.Second)
	var hist []WebhookDelivery
	for time.Now().Before(deadline) {
		hist = d.RecentDeliveries("r1", "wh-1")
		if len(hist) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(hist) != 1 || !hist[0].OK || hist[0].Attempts != 2 || hist[0].StatusCode != http.StatusNoContent {
		t.Fatalf("unexpected delivery history: %+v", hist)
	}
	if gotEvent != WebhookEventUserCreated || gotDeliv == "" {
		t.Fatalf("missing event/delivery headers: event=%q deliv=%q", gotEvent, gotDeliv)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(gotTS + "."))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("signature mismatch: got %q, want %q", gotSig, wantSig)
	}

	// Verify ring buffer caps at 20 and orders newest first.
	for i := 0; i < 25; i++ {
		d.recordDelivery("r1", "wh-cap", WebhookDelivery{DeliveryID: strings.Repeat("x", i+1)})
	}
	capped := d.RecentDeliveries("r1", "wh-cap")
	if len(capped) != webhookHistoryLimit || len(capped[0].DeliveryID) != 25 {
		t.Fatalf("ring buffer mismatch: len=%d newestLen=%d", len(capped), len(capped[0].DeliveryID))
	}
}
