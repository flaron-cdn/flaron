package email

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAWSV4_OfficialTestVector(t *testing.T) {
	// Official AWS Signature Version 4 documentation test vector:
	// https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html
	secretKey := "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	dateStamp := "20150830"
	amzDate := "20150830T123600Z"
	region := "us-east-1"
	service := "iam"

	signingKey := deriveAWSV4SigningKey(secretKey, dateStamp, region, service)
	wantKeyHex := "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
	if got := hex.EncodeToString(signingKey); got != wantKeyHex {
		t.Fatalf("signing key mismatch:\ngot:  %s\nwant: %s", got, wantKeyHex)
	}

	u, err := url.Parse("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08")
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	hdr.Set("X-Amz-Date", amzDate)

	emptyPayloadHash := sha256Hex(nil)
	canonReq, signedHeaders := buildAWSV4CanonicalRequest(http.MethodGet, u, "iam.amazonaws.com", hdr, emptyPayloadHash)
	if signedHeaders != "content-type;host;x-amz-date" {
		t.Fatalf("signedHeaders = %q, want content-type;host;x-amz-date", signedHeaders)
	}
	wantCanonHash := "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
	if got := sha256Hex([]byte(canonReq)); got != wantCanonHash {
		t.Fatalf("canonical request hash mismatch:\ngot:  %s\nwant: %s\ncanonReq:\n%s", got, wantCanonHash, canonReq)
	}

	credScope := "20150830/us-east-1/iam/aws4_request"
	stringToSign := fmt.Sprintf("%s\n%s\n%s\n%s", sesSigningAlgo, amzDate, credScope, sha256Hex([]byte(canonReq)))
	sig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	wantSig := "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if sig != wantSig {
		t.Fatalf("signature mismatch:\ngot:  %s\nwant: %s", sig, wantSig)
	}
}

func TestSES_SendAndError(t *testing.T) {
	fixedTime := time.Date(2026, 4, 15, 10, 30, 0, 0, time.UTC)

	var gotAuth, gotAmzDate, gotPayloadHash, gotPath string
	var gotReq sesSendRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotAmzDate = r.Header.Get("X-Amz-Date")
		gotPayloadHash = r.Header.Get("X-Amz-Content-Sha256")
		body, _ := io.ReadAll(r.Body)
		if sha256Hex(body) != gotPayloadHash {
			http.Error(w, `{"message":"payload hash mismatch"}`, http.StatusBadRequest)
			return
		}
		if err := json.Unmarshal(body, &gotReq); err != nil {
			http.Error(w, `{"message":"bad json"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"MessageId":"ses-msg-12345"}`)
	}))
	defer srv.Close()

	cfg := ProviderConfig{
		ID:                 "ses-prod",
		Name:               "AWS SES",
		Type:               ProviderSES,
		FromAddress:        "noreply@example.com",
		FromName:           "Example Auth",
		ReplyTo:            "support@example.com",
		AWSAccessKeyID:     "AKIAEXAMPLEKEY000001",
		AWSSecretAccessKey: "secret-example-key-value-for-unit-test",
		AWSRegion:          "ap-southeast-2",
	}
	if err := ValidateProviderConfig(cfg); err != nil {
		t.Fatalf("ValidateProviderConfig: %v", err)
	}

	sender, err := NewSender(cfg,
		WithAllowInsecureHTTPForTest(),
		WithEndpointOverrideForTest(srv.URL),
		WithClockForTest(func() time.Time { return fixedTime }),
	)
	if err != nil {
		t.Fatalf("NewSender(ses): %v", err)
	}
	if sender.Type() != ProviderSES {
		t.Fatalf("Type() = %q, want %q", sender.Type(), ProviderSES)
	}

	res, err := sender.Send(context.Background(), Message{
		To:       "alice@example.net",
		Subject:  "Verify your email",
		HTMLBody: "<p>Click here</p>",
		TextBody: "Click here",
		Tags:     map[string]string{"flow": "verify"},
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if res.ProviderMessageID != "ses-msg-12345" || res.ProviderType != ProviderSES || res.StatusCode != http.StatusOK {
		t.Fatalf("unexpected SendResult: %+v", res)
	}
	if gotPath != sesOutboundPath {
		t.Fatalf("path = %q, want %q", gotPath, sesOutboundPath)
	}
	if gotAmzDate != "20260415T103000Z" {
		t.Fatalf("X-Amz-Date = %q, want 20260415T103000Z", gotAmzDate)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY000001/20260415/ap-southeast-2/ses/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=") {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotReq.FromEmailAddress != `"Example Auth" <noreply@example.com>` {
		t.Fatalf("FromEmailAddress = %q", gotReq.FromEmailAddress)
	}
	if len(gotReq.ReplyToAddresses) != 1 || gotReq.ReplyToAddresses[0] != "support@example.com" {
		t.Fatalf("ReplyToAddresses = %v", gotReq.ReplyToAddresses)
	}
	if gotReq.Content.Simple.Subject.Data != "Verify your email" ||
		gotReq.Content.Simple.Body.HTML == nil || gotReq.Content.Simple.Body.Text == nil {
		t.Fatalf("unexpected SES content: %+v", gotReq.Content)
	}

	// Non-2xx error handling.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"message":"Account is in sandbox mode"}`)
	}))
	defer errSrv.Close()

	errSender, err := NewSender(cfg, WithAllowInsecureHTTPForTest(), WithEndpointOverrideForTest(errSrv.URL))
	if err != nil {
		t.Fatalf("NewSender(ses err): %v", err)
	}
	_, err = errSender.Send(context.Background(), Message{
		To:       "alice@example.net",
		Subject:  "Test",
		TextBody: "Body",
	})
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "sandbox mode") {
		t.Fatalf("expected 403 sandbox error, got: %v", err)
	}
}

func TestMailgun_SendAndError(t *testing.T) {
	var gotPath, gotAuth, gotCT string
	var gotForm url.Values

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		gotForm, _ = url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"<mg-id-42@mg.example.com>","message":"Queued. Thank you."}`)
	}))
	defer srv.Close()

	cfg := ProviderConfig{
		ID:             "mg-eu",
		Name:           "Mailgun EU",
		Type:           ProviderMailgun,
		FromAddress:    "auth@example.com",
		FromName:       "Example",
		ReplyTo:        "help@example.com",
		APIKey:         "key-test-mailgun-secret",
		MailgunDomain:  "mg.example.com",
		MailgunBaseURL: srv.URL,
	}

	sender, err := NewSender(cfg, WithAllowInsecureHTTPForTest())
	if err != nil {
		t.Fatalf("NewSender(mailgun): %v", err)
	}
	res, err := sender.Send(context.Background(), Message{
		To:       "bob@example.org",
		Subject:  "Magic login link",
		HTMLBody: "<a href='https://example.com'>Login</a>",
		TextBody: "Login: https://example.com",
		Headers:  map[string]string{"X-Flow": "magic"},
		Tags:     map[string]string{"realm": "primary"},
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if res.ProviderMessageID != "<mg-id-42@mg.example.com>" || res.ProviderType != ProviderMailgun {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotPath != "/v3/mg.example.com/messages" {
		t.Fatalf("path = %q, want /v3/mg.example.com/messages", gotPath)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("api:key-test-mailgun-secret"))
	if gotAuth != wantBasic {
		t.Fatalf("Authorization = %q, want %q", gotAuth, wantBasic)
	}
	if gotCT != "application/x-www-form-urlencoded" {
		t.Fatalf("Content-Type = %q", gotCT)
	}
	if gotForm.Get("to") != "bob@example.org" || gotForm.Get("h:Reply-To") != "help@example.com" ||
		gotForm.Get("h:X-Flow") != "magic" || gotForm.Get("v:realm") != "primary" {
		t.Fatalf("unexpected form fields: %v", gotForm)
	}

	// Verify EU HTTPS base URL passes production ValidateProviderConfig.
	prodCfg := cfg
	prodCfg.MailgunBaseURL = "https://api.eu.mailgun.net"
	if err := ValidateProviderConfig(prodCfg); err != nil {
		t.Fatalf("ValidateProviderConfig(EU mailgun): %v", err)
	}

	// Non-2xx error handling.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"message":"Forbidden"}`)
	}))
	defer errSrv.Close()
	badCfg := cfg
	badCfg.MailgunBaseURL = errSrv.URL
	badSender, err := NewSender(badCfg, WithAllowInsecureHTTPForTest())
	if err != nil {
		t.Fatalf("NewSender(mailgun err): %v", err)
	}
	if _, err := badSender.Send(context.Background(), Message{To: "bob@example.org", Subject: "Hi", TextBody: "Body"}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got %v", err)
	}
}

func TestResend_SendAndError(t *testing.T) {
	var gotPath, gotAuth string
	var gotReq resendSendRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &gotReq); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"re_987654321"}`)
	}))
	defer srv.Close()

	cfg := ProviderConfig{
		ID:          "resend-1",
		Name:        "Resend",
		Type:        ProviderResend,
		FromAddress: "noreply@example.com",
		ReplyTo:     "support@example.com",
		APIKey:      "re_test_api_key",
	}
	if err := ValidateProviderConfig(cfg); err != nil {
		t.Fatalf("ValidateProviderConfig(resend): %v", err)
	}

	sender, err := NewSender(cfg, WithAllowInsecureHTTPForTest(), WithEndpointOverrideForTest(srv.URL))
	if err != nil {
		t.Fatalf("NewSender(resend): %v", err)
	}
	res, err := sender.Send(context.Background(), Message{
		To:       "carol@example.org",
		Subject:  "Password reset",
		HTMLBody: "<p>Reset</p>",
		TextBody: "Reset",
		Tags:     map[string]string{"purpose": "reset"},
	})
	if err != nil {
		t.Fatalf("Send(resend): %v", err)
	}
	if res.ProviderMessageID != "re_987654321" || res.ProviderType != ProviderResend {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotPath != "/emails" || gotAuth != "Bearer re_test_api_key" {
		t.Fatalf("path=%q auth=%q", gotPath, gotAuth)
	}
	if len(gotReq.To) != 1 || gotReq.To[0] != "carol@example.org" || gotReq.ReplyTo != "support@example.com" {
		t.Fatalf("unexpected resend payload: %+v", gotReq)
	}

	// Error status check.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"message":"rate limit exceeded"}`)
	}))
	defer errSrv.Close()
	errSender, err := NewSender(cfg, WithAllowInsecureHTTPForTest(), WithEndpointOverrideForTest(errSrv.URL))
	if err != nil {
		t.Fatalf("NewSender(resend err): %v", err)
	}
	if _, err := errSender.Send(context.Background(), Message{To: "carol@example.org", Subject: "Hi", TextBody: "Body"}); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected 429 error, got %v", err)
	}
}

func TestCustom_SendJSONEscapingHeadersAndValidation(t *testing.T) {
	var gotToken string
	var gotPayload map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-API-Token")
		body, _ := io.ReadAll(r.Body)
		if !json.Valid(body) {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		_ = json.Unmarshal(body, &gotPayload)
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"message_id":"custom-777"}`)
	}))
	defer srv.Close()

	cfg := ProviderConfig{
		ID:          "custom-1",
		Name:        "Custom Webhook Mailer",
		Type:        ProviderCustom,
		FromAddress: "noreply@example.com",
		FromName:    "Example",
		ReplyTo:     "reply@example.com",
		CustomURL:   srv.URL + "/send",
		CustomHeaders: map[string]string{
			"X-API-Token": "tok-abc-123",
		},
		CustomBodyTemplate: `{"to":{{json .To}},"from":{{json .From}},"reply_to":{{json .ReplyTo}},"subject":{{json .Subject}},"html":{{json .HTML}},"text":{{json .Text}}}`,
	}

	sender, err := NewSender(cfg, WithAllowInsecureHTTPForTest())
	if err != nil {
		t.Fatalf("NewSender(custom): %v", err)
	}

	// Hostile quotes, backslashes, and newlines in HTML/Text/Subject must stay valid JSON via {{json ...}}.
	res, err := sender.Send(context.Background(), Message{
		To:       "dave@example.org",
		Subject:  `Quote "test" \ backslash`,
		HTMLBody: "<p class=\"hi\">line1\nline2</p>",
		TextBody: "plain \"text\"\nline2",
	})
	if err != nil {
		t.Fatalf("Send(custom): %v", err)
	}
	if res.ProviderMessageID != "custom-777" || res.StatusCode != http.StatusAccepted {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotToken != "tok-abc-123" {
		t.Fatalf("X-API-Token = %q, want tok-abc-123", gotToken)
	}
	if gotPayload["subject"] != `Quote "test" \ backslash` || gotPayload["html"] != "<p class=\"hi\">line1\nline2</p>" {
		t.Fatalf("unexpected parsed JSON payload: %+v", gotPayload)
	}

	// Non-JSON template rejected at config validation.
	badTmpl := cfg
	badTmpl.CustomURL = "https://mailer.example.com/send"
	badTmpl.CustomBodyTemplate = `not valid json {{.To}}`
	if err := ValidateProviderConfig(badTmpl); err == nil {
		t.Fatal("expected non-JSON custom template to fail validation")
	}

	// Hop-by-hop / Host custom headers rejected.
	for _, badHdr := range []string{"Host", "Content-Length", "Transfer-Encoding", "Connection"} {
		badHdrCfg := cfg
		badHdrCfg.CustomURL = "https://mailer.example.com/send"
		badHdrCfg.CustomHeaders = map[string]string{badHdr: "evil"}
		if err := ValidateProviderConfig(badHdrCfg); err == nil {
			t.Fatalf("expected forbidden custom header %q to be rejected", badHdr)
		}
	}
}

func TestHeaderInjectionRejected(t *testing.T) {
	baseCfg := ProviderConfig{
		Type:        ProviderResend,
		FromAddress: "noreply@example.com",
		APIKey:      "re_secret",
	}

	badConfigs := []struct {
		name   string
		mutate func(*ProviderConfig)
	}{
		{"from_address CRLF", func(c *ProviderConfig) { c.FromAddress = "a@example.com\r\nBcc: evil@example.org" }},
		{"from_name LF", func(c *ProviderConfig) { c.FromName = "Name\nBcc: evil@example.org" }},
		{"reply_to CRLF", func(c *ProviderConfig) { c.ReplyTo = "r@example.com\r\nX-Injected: 1" }},
		{"api_key CRLF", func(c *ProviderConfig) { c.APIKey = "key\r\nX-Injected: 1" }},
		{"multi-recipient from", func(c *ProviderConfig) { c.FromAddress = "a@example.com, b@example.com" }},
		{"bad ses region", func(c *ProviderConfig) {
			c.Type = ProviderSES
			c.AWSAccessKeyID = "AKIA"
			c.AWSSecretAccessKey = "SECRET"
			c.AWSRegion = "us-east-1.evil.com#"
		}},
		{"custom header CRLF", func(c *ProviderConfig) {
			c.Type = ProviderCustom
			c.CustomURL = "https://mailer.example.com/send"
			c.CustomBodyTemplate = `{"to":{{json .To}}}`
			c.CustomHeaders = map[string]string{"X-Test": "ok\r\nEvil: yes"}
		}},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			c := baseCfg
			tc.mutate(&c)
			if err := ValidateProviderConfig(c); err == nil {
				t.Fatalf("expected config %q to be rejected", tc.name)
			}
		})
	}

	// Message-level header injection checks.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream must not be called when message fails validation")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sender, err := NewSender(baseCfg, WithAllowInsecureHTTPForTest(), WithEndpointOverrideForTest(srv.URL))
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}

	badMsgs := []Message{
		{To: "a@example.com\r\nBcc: b@example.com", Subject: "Hi", TextBody: "Body"},
		{To: "a@example.com, b@example.com", Subject: "Hi", TextBody: "Body"},
		{To: "a@example.com", Subject: "Hi\r\nBcc: b@example.com", TextBody: "Body"},
		{To: "a@example.com", Subject: "Hi", TextBody: "Body", Headers: map[string]string{"X-A": "1\r\n2"}},
		{To: "a@example.com", Subject: "Hi", TextBody: "Body", Headers: map[string]string{"Host": "evil.example"}},
		{To: "a@example.com", Subject: "Hi", TextBody: "Body", Tags: map[string]string{"k\n": "v"}},
		{To: "a@example.com", Subject: "Hi"}, // missing body
	}
	for i, m := range badMsgs {
		if _, err := sender.Send(context.Background(), m); err == nil {
			t.Fatalf("bad message #%d unexpectedly succeeded", i)
		}
	}
}

func TestSSRF_BlockedURLsDialerAndRedirects(t *testing.T) {
	// 1. ValidateProviderConfig blocks HTTP and all non-global / internal / metadata URLs.
	blockedURLs := []string{
		"http://mailer.example.com/send",
		"https://localhost/send",
		"https://localhost./send",
		"https://sub.localhost/send",
		"https://box.local./send",
		"https://internal.service.internal/send",
		"https://127.0.0.1/send",
		"https://[::1]/send",
		"https://10.0.0.1/send",
		"https://172.16.0.1/send",
		"https://192.168.1.1/send",
		"https://169.254.169.254/latest/meta-data/",
		"https://0.0.0.1/send",
		"https://100.64.0.1/send",
		"https://224.0.0.1/send",
		"https://[fc00::1]/send",
		"https://[fe80::1]/send",
		"https://[::ffff:127.0.0.1]/send",
		"https://user:pass@mailer.example.com/send",
	}
	for _, u := range blockedURLs {
		cfg := ProviderConfig{
			Type:               ProviderCustom,
			FromAddress:        "noreply@example.com",
			CustomURL:          u,
			CustomBodyTemplate: `{"to":{{json .To}}}`,
		}
		if err := ValidateProviderConfig(cfg); err == nil {
			t.Fatalf("expected SSRF URL %q to be rejected", u)
		}
	}

	// Verify global public IP is allowed by isBlockedAddr.
	if isBlockedAddr(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("expected public IPv4 93.184.216.34 to be allowed")
	}

	// 2. Connect-time ssrfSafeDialer blocks dialing a real loopback listener (DNS-rebinding defense).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	dial := ssrfSafeDialer(2 * time.Second)
	if conn, dialErr := dial(context.Background(), "tcp", ln.Addr().String()); dialErr == nil {
		_ = conn.Close()
		t.Fatal("expected ssrfSafeDialer to block loopback connection")
	}

	// 3. Redirects are NOT followed (prevents redirect-to-metadata SSRF).
	redirectedTargetCalled := false
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectedTargetCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/secret", http.StatusFound)
	}))
	defer redirSrv.Close()

	sender, err := NewSender(ProviderConfig{
		Type:               ProviderCustom,
		FromAddress:        "noreply@example.com",
		CustomURL:          redirSrv.URL + "/send",
		CustomBodyTemplate: `{"to":{{json .To}}}`,
	}, WithAllowInsecureHTTPForTest())
	if err != nil {
		t.Fatalf("NewSender(redirect): %v", err)
	}
	_, err = sender.Send(context.Background(), Message{To: "eve@example.org", Subject: "Hi", TextBody: "Body"})
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected 302 non-followed redirect error, got: %v", err)
	}
	if redirectedTargetCalled {
		t.Fatal("redirect target must NOT be followed")
	}
}

func TestTimeoutAndResponseBodyLimit(t *testing.T) {
	// 1. Response body larger than 64 KiB is bounded cleanly without error on 200 or runaway RAM.
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, strings.Repeat("E", 256*1024))
	}))
	defer bigSrv.Close()

	sender, err := NewSender(ProviderConfig{
		Type:        ProviderResend,
		FromAddress: "noreply@example.com",
		APIKey:      "re_test",
	}, WithAllowInsecureHTTPForTest(), WithEndpointOverrideForTest(bigSrv.URL))
	if err != nil {
		t.Fatalf("NewSender(big): %v", err)
	}
	_, err = sender.Send(context.Background(), Message{To: "u@example.org", Subject: "Hi", TextBody: "Body"})
	if err == nil || !strings.Contains(err.Error(), "500") || len(err.Error()) > 1024 {
		t.Fatalf("expected bounded 500 error, got len=%d err=%v", len(fmt.Sprint(err)), err)
	}

	// 2. Context deadline aborts slow provider promptly.
	release := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(release)
		slowSrv.Close()
	}()

	slowSender, err := NewSender(ProviderConfig{
		Type:        ProviderResend,
		FromAddress: "noreply@example.com",
		APIKey:      "re_test",
	}, WithAllowInsecureHTTPForTest(), WithEndpointOverrideForTest(slowSrv.URL), WithHTTPClient(&http.Client{Timeout: 80 * time.Millisecond}))
	if err != nil {
		t.Fatalf("NewSender(slow): %v", err)
	}
	start := time.Now()
	_, err = slowSender.Send(context.Background(), Message{To: "u@example.org", Subject: "Hi", TextBody: "Body"})
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout took too long: %v", time.Since(start))
	}

	// 3. Query-parameter secrets in CustomURL are redacted from returned transport errors.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	secretSender, err := NewSender(ProviderConfig{
		Type:               ProviderCustom,
		FromAddress:        "noreply@example.com",
		CustomURL:          deadURL + "/send?api_key=super-secret-query-token-999",
		CustomBodyTemplate: `{"to":{{json .To}}}`,
	}, WithAllowInsecureHTTPForTest())
	if err != nil {
		t.Fatalf("NewSender(secret url): %v", err)
	}
	_, err = secretSender.Send(context.Background(), Message{To: "u@example.org", Subject: "Hi", TextBody: "Body"})
	if err == nil {
		t.Fatal("expected dial error for closed test server")
	}
	if strings.Contains(err.Error(), "super-secret-query-token-999") {
		t.Fatalf("URL query secret leaked into error string: %v", err)
	}
}
