package halo

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/oklog/ulid/v2"
)

// Supported Halo lifecycle webhook events and test event constant.
const (
	WebhookEventUserCreated        = "user.created"
	WebhookEventUserUpdated        = "user.updated"
	WebhookEventUserDisabled       = "user.disabled"
	WebhookEventUserDeleted        = "user.deleted"
	WebhookEventUserRolesChanged   = "user.roles_changed"
	WebhookEventUserSessionRevoked = "user.session_revoked"
	WebhookEventTest               = "webhook.test"
)

const (
	webhookQueueCap       = 1024
	webhookWorkers        = 4
	webhookAttemptTimeout = 10 * time.Second
	webhookMaxAttempts    = 3
	webhookMaxRespBytes   = 64 * 1024
	webhookMaxURLBytes    = 2048
	webhookHistoryLimit   = 20
)

var (
	webhookBackoffs      = []time.Duration{time.Second, 4 * time.Second, 15 * time.Second}
	thisNetworkPrefix    = netip.MustParsePrefix("0.0.0.0/8")
	cgnatPrefix          = netip.MustParsePrefix("100.64.0.0/10")
	ietfProtoPrefix      = netip.MustParsePrefix("192.0.0.0/24")
	benchmarkPrefix      = netip.MustParsePrefix("198.18.0.0/15")
	reserved4Prefix      = netip.MustParsePrefix("240.0.0.0/4")
	discard6Prefix       = netip.MustParsePrefix("100::/64")
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
)

// IsValidWebhookEvent reports whether ev is a subscribable Halo lifecycle webhook event.
// WebhookEventTest is intentionally excluded from subscriptions.
func IsValidWebhookEvent(ev string) bool {
	switch ev {
	case WebhookEventUserCreated,
		WebhookEventUserUpdated,
		WebhookEventUserDisabled,
		WebhookEventUserDeleted,
		WebhookEventUserRolesChanged,
		WebhookEventUserSessionRevoked:
		return true
	default:
		return false
	}
}

func isBlockedWebhookIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		ip.IsInterfaceLocalMulticast() {
		return true
	}
	if ip.Is4() && (thisNetworkPrefix.Contains(ip) || cgnatPrefix.Contains(ip) ||
		ietfProtoPrefix.Contains(ip) || benchmarkPrefix.Contains(ip) ||
		reserved4Prefix.Contains(ip)) {
		return true
	}
	if ip.Is6() && (discard6Prefix.Contains(ip) || nat64WellKnownPrefix.Contains(ip) ||
		nat64LocalPrefix.Contains(ip)) {
		return true
	}
	return false
}

// ValidateWebhookURL validates that raw is an HTTPS URL (<= 2048 bytes, no userinfo,
// no control characters, and not targeting a literal private/loopback/link-local IP).
func ValidateWebhookURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("webhook url is required")
	}
	if len(s) > webhookMaxURLBytes {
		return "", fmt.Errorf("webhook url exceeds %d bytes", webhookMaxURLBytes)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", errors.New("webhook url contains control characters")
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid webhook url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("webhook url must use https")
	}
	if u.User != nil {
		return "", errors.New("webhook url must not contain userinfo")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("webhook url host is required")
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return "", errors.New("webhook url must not target localhost")
	}
	if addr, err := netip.ParseAddr(host); err == nil && isBlockedWebhookIP(addr) {
		return "", errors.New("webhook url must not target a private or reserved ip address")
	}
	return s, nil
}

// WebhookDelivery captures the outcome of a single webhook delivery attempt sequence.
type WebhookDelivery struct {
	DeliveryID    string `json:"delivery_id"`
	Event         string `json:"event"`
	StatusCode    int    `json:"status_code"`
	OK            bool   `json:"ok"`
	Error         string `json:"error,omitempty"`
	Attempts      int    `json:"attempts"`
	TimestampUnix int64  `json:"timestamp_unix"`
	DurationMs    int64  `json:"duration_ms"`
}

// WebhookOption configures optional WebhookDispatcher behavior.
type WebhookOption func(*WebhookDispatcher)

// WithAllowLoopbackWebhooksForTest permits loopback targets in unit tests only.
func WithAllowLoopbackWebhooksForTest() WebhookOption {
	return func(d *WebhookDispatcher) {
		d.allowLoopback = true
	}
}

type webhookJob struct {
	realm   *pb.HaloRealm
	webhook *pb.HaloWebhook
	event   string
	body    []byte
	delivID string
	tsUnix  int64
}

// WebhookDispatcher asynchronously delivers HMAC-SHA256 signed Halo lifecycle
// webhook events with bounded queues, SSRF connect-time guards, and delivery history.
type WebhookDispatcher struct {
	store         *Store
	dekMgr        *DEKManager
	clusterSecret []byte
	logger        *slog.Logger
	allowLoopback bool
	client        *http.Client

	queue  chan webhookJob
	stopCh chan struct{}
	once   sync.Once
	wg     sync.WaitGroup

	histMu  sync.RWMutex
	history map[string][]WebhookDelivery // "realm_id/webhook_id" -> last 20 deliveries
}

// NewWebhookDispatcher creates and starts a WebhookDispatcher with 4 background workers.
func NewWebhookDispatcher(store *Store, dekMgr *DEKManager, clusterSecret []byte, logger *slog.Logger, opts ...WebhookOption) *WebhookDispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	d := &WebhookDispatcher{
		store:         store,
		dekMgr:        dekMgr,
		clusterSecret: append([]byte(nil), clusterSecret...),
		logger:        logger,
		queue:         make(chan webhookJob, webhookQueueCap),
		stopCh:        make(chan struct{}),
		history:       make(map[string][]WebhookDelivery),
	}
	for _, o := range opts {
		if o != nil {
			o(d)
		}
	}

	dialer := &net.Dialer{
		Timeout:   webhookAttemptTimeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			if d.allowLoopback {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("invalid webhook target address: %w", err)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || isBlockedWebhookIP(addr) {
				return errors.New("webhook target ip blocked by ssrf policy")
			}
			return nil
		},
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   webhookAttemptTimeout,
		ResponseHeaderTimeout: webhookAttemptTimeout,
		MaxIdleConnsPerHost:   4,
		DisableKeepAlives:     false,
	}
	d.client = &http.Client{
		Transport: transport,
		Timeout:   webhookAttemptTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for i := 0; i < webhookWorkers; i++ {
		d.wg.Add(1)
		go d.worker()
	}
	return d
}

// Close stops webhook workers and waits for in-flight deliveries to exit.
func (d *WebhookDispatcher) Close() {
	d.once.Do(func() {
		close(d.stopCh)
	})
	d.wg.Wait()
}

// Emit enqueues event to every enabled webhook in realmID subscribed to event.
// Drops safely with a warning log if the bounded queue is full.
func (d *WebhookDispatcher) Emit(realmID, event string, data map[string]any) {
	if d == nil || d.store == nil || realmID == "" || event == "" {
		return
	}
	realm, ok := d.store.GetRealm(realmID)
	if !ok || realm == nil {
		return
	}
	hooks := d.store.ListWebhooks(realmID)
	if len(hooks) == 0 {
		return
	}
	ts := time.Now().Unix()
	for _, wh := range hooks {
		if wh == nil || !wh.Enabled || !webhookSubscribes(wh, event) {
			continue
		}
		delivID := ulid.Make().String()
		payload := map[string]any{
			"id":        delivID,
			"event":     event,
			"realm_id":  realmID,
			"timestamp": ts,
			"data":      data,
		}
		body, err := json.Marshal(payload)
		if err != nil {
			continue
		}
		job := webhookJob{
			realm:   realm,
			webhook: wh,
			event:   event,
			body:    body,
			delivID: delivID,
			tsUnix:  ts,
		}
		select {
		case d.queue <- job:
		default:
			d.logger.Warn("halo webhook queue full, dropping event", "realm_id", realmID, "webhook_id", wh.Id, "event", event)
		}
	}
}

// SendTest synchronously sends a single webhook.test event and records it in history.
func (d *WebhookDispatcher) SendTest(ctx context.Context, realm *pb.HaloRealm, wh *pb.HaloWebhook) WebhookDelivery {
	if realm == nil || wh == nil {
		return WebhookDelivery{
			DeliveryID:    ulid.Make().String(),
			Event:         WebhookEventTest,
			OK:            false,
			Error:         "realm and webhook are required",
			TimestampUnix: time.Now().Unix(),
		}
	}
	ts := time.Now().Unix()
	delivID := ulid.Make().String()
	body, _ := json.Marshal(map[string]any{
		"id":        delivID,
		"event":     WebhookEventTest,
		"realm_id":  realm.Id,
		"timestamp": ts,
		"data": map[string]any{
			"webhook_id": wh.Id,
			"name":       wh.Name,
			"test":       true,
		},
	})
	rec := d.deliverOnceOrRetry(ctx, webhookJob{
		realm:   realm,
		webhook: wh,
		event:   WebhookEventTest,
		body:    body,
		delivID: delivID,
		tsUnix:  ts,
	}, 1)
	d.recordDelivery(realm.Id, wh.Id, rec)
	return rec
}

// RecentDeliveries returns up to 20 most-recent delivery outcomes (newest first).
func (d *WebhookDispatcher) RecentDeliveries(realmID, webhookID string) []WebhookDelivery {
	if d == nil || realmID == "" || webhookID == "" {
		return nil
	}
	d.histMu.RLock()
	list := d.history[realmID+"/"+webhookID]
	out := make([]WebhookDelivery, len(list))
	for i := range list {
		out[i] = list[len(list)-1-i]
	}
	d.histMu.RUnlock()
	return out
}

func (d *WebhookDispatcher) recordDelivery(realmID, webhookID string, rec WebhookDelivery) {
	key := realmID + "/" + webhookID
	d.histMu.Lock()
	list := append(d.history[key], rec)
	if len(list) > webhookHistoryLimit {
		list = append([]WebhookDelivery(nil), list[len(list)-webhookHistoryLimit:]...)
	}
	d.history[key] = list
	d.histMu.Unlock()
}

func (d *WebhookDispatcher) worker() {
	defer d.wg.Done()
	for {
		select {
		case <-d.stopCh:
			return
		case job := <-d.queue:
			rec := d.deliverOnceOrRetry(context.Background(), job, webhookMaxAttempts)
			d.recordDelivery(job.realm.Id, job.webhook.Id, rec)
		}
	}
}

func (d *WebhookDispatcher) deliverOnceOrRetry(ctx context.Context, job webhookJob, maxAttempts int) WebhookDelivery {
	start := time.Now()
	rec := WebhookDelivery{
		DeliveryID:    job.delivID,
		Event:         job.event,
		TimestampUnix: job.tsUnix,
	}

	secret, err := DecryptWebhookSecret(job.webhook.SecretEncrypted, job.realm, d.dekMgr, d.clusterSecret)
	if err != nil {
		rec.Error = err.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		return rec
	}
	tsStr := strconv.FormatInt(job.tsUnix, 10)
	sig := computeWebhookSignature(secret, tsStr, job.body)

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		rec.Attempts = attempt
		attemptCtx, cancel := context.WithTimeout(ctx, webhookAttemptTimeout)
		req, reqErr := http.NewRequestWithContext(attemptCtx, http.MethodPost, job.webhook.Url, bytes.NewReader(job.body))
		if reqErr != nil {
			cancel()
			rec.Error = reqErr.Error()
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Flaron-Halo-Webhook/1.0")
		req.Header.Set("X-Halo-Event", job.event)
		req.Header.Set("X-Halo-Delivery", job.delivID)
		req.Header.Set("X-Halo-Timestamp", tsStr)
		req.Header.Set("X-Halo-Signature", "sha256="+sig)

		resp, doErr := d.client.Do(req)
		if doErr != nil {
			cancel()
			rec.StatusCode = 0
			rec.Error = doErr.Error()
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookMaxRespBytes))
			_ = resp.Body.Close()
			cancel()
			rec.StatusCode = resp.StatusCode
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				rec.OK = true
				rec.Error = ""
				break
			}
			rec.Error = fmt.Sprintf("http %d", resp.StatusCode)
			// Only retry on 5xx responses; 3xx/4xx are terminal.
			if resp.StatusCode < 500 {
				break
			}
		}

		if attempt < maxAttempts {
			backoff := webhookBackoffs[attempt-1]
			timer := time.NewTimer(backoff)
			select {
			case <-d.stopCh:
				timer.Stop()
				rec.DurationMs = time.Since(start).Milliseconds()
				return rec
			case <-ctx.Done():
				timer.Stop()
				rec.Error = ctx.Err().Error()
				rec.DurationMs = time.Since(start).Milliseconds()
				return rec
			case <-timer.C:
			}
		}
	}

	rec.DurationMs = time.Since(start).Milliseconds()
	return rec
}

func computeWebhookSignature(secret, tsStr string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(tsStr))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func webhookSubscribes(wh *pb.HaloWebhook, event string) bool {
	for _, ev := range wh.Events {
		if ev == event {
			return true
		}
	}
	return false
}
