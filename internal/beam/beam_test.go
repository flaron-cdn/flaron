package beam

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIsBlockedIP(t *testing.T) {
	tests := []struct {
		name    string
		ip      string
		blocked bool
	}{
		{"loopback v4", "127.0.0.1", true},
		{"loopback v4 alt", "127.0.0.2", true},
		{"loopback v6", "::1", true},
		{"private 10.x", "10.0.0.1", true},
		{"private 172.16.x", "172.16.0.1", true},
		{"private 172.31.x", "172.31.255.255", true},
		{"private 192.168.x", "192.168.1.1", true},
		{"link-local v4", "169.254.169.254", true},
		{"link-local v6", "fe80::1", true},
		{"unspecified v4", "0.0.0.0", true},
		{"unspecified v6", "::", true},
		{"cgnat", "100.64.0.1", true},
		{"cgnat upper", "100.127.255.255", true},
		{"public v4", "8.8.8.8", false},
		{"public v4 alt", "1.1.1.1", false},
		{"not private 172.32", "172.32.0.1", false},
		{"not cgnat 100.128", "100.128.0.1", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("invalid test IP: %s", tc.ip)
			}
			got := isBlockedIP(ip)
			if got != tc.blocked {
				t.Errorf("isBlockedIP(%s) = %v, want %v", tc.ip, got, tc.blocked)
			}
		})
	}
}

func TestFetch_HTTPSOnly(t *testing.T) {
	client := NewClient(Config{DisableSSRF: true})

	_, err := client.Fetch(context.Background(), "http://example.com", nil)
	if err == nil || !strings.Contains(err.Error(), "only HTTPS allowed") {
		t.Errorf("expected HTTPS-only error, got: %v", err)
	}
}

func TestFetch_InvalidURL(t *testing.T) {
	client := NewClient(Config{DisableSSRF: true})

	_, err := client.Fetch(context.Background(), "not-a-url", nil)
	if err == nil {
		t.Error("expected error for invalid URL")
	}
}

func TestFetch_ResponseSizeLimit(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Write 2MB — over the 1MB default limit
		w.WriteHeader(200)
		data := make([]byte, 2<<20)
		_, _ = w.Write(data)
	}))
	defer ts.Close()

	client := &Client{
		httpClient:      ts.Client(),
		maxResponseBody: DefaultMaxResponseBody,
		disableSSRF:     true,
	}

	// Override check redirect for test
	client.httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	_, err := client.Fetch(context.Background(), ts.URL, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("expected size limit error, got: %v", err)
	}
}

func TestFetch_Timeout(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	client := &Client{
		httpClient: &http.Client{
			Timeout:   100 * time.Millisecond,
			Transport: ts.Client().Transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxResponseBody: DefaultMaxResponseBody,
		disableSSRF:     true,
	}

	_, err := client.Fetch(context.Background(), ts.URL, nil)
	if err == nil {
		t.Error("expected timeout error")
	}
}

func TestFetch_NoRedirectFollowing(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.com/steal", http.StatusFound)
	}))
	defer ts.Close()

	client := &Client{
		httpClient: &http.Client{
			Transport: ts.Client().Transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxResponseBody: DefaultMaxResponseBody,
		disableSSRF:     true,
	}

	result, err := client.Fetch(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != http.StatusFound {
		t.Errorf("expected status %d, got %d", http.StatusFound, result.Status)
	}
}

func TestFetch_Success(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "beam-ok")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	client := &Client{
		httpClient: &http.Client{
			Transport: ts.Client().Transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxResponseBody: DefaultMaxResponseBody,
		disableSSRF:     true,
	}

	result, err := client.Fetch(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != 200 {
		t.Errorf("status = %d, want 200", result.Status)
	}
	if string(result.Body) != `{"ok":true}` {
		t.Errorf("body = %q, want %q", string(result.Body), `{"ok":true}`)
	}
	if result.Headers["X-Test"] != "beam-ok" {
		t.Errorf("header X-Test = %q, want %q", result.Headers["X-Test"], "beam-ok")
	}
}

func TestFetch_WithOptions(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.Header.Get("X-Custom") != "value" {
			t.Errorf("header X-Custom = %q, want %q", r.Header.Get("X-Custom"), "value")
		}
		w.WriteHeader(201)
	}))
	defer ts.Close()

	client := &Client{
		httpClient: &http.Client{
			Transport: ts.Client().Transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxResponseBody: DefaultMaxResponseBody,
		disableSSRF:     true,
	}

	opts := &FetchOptions{
		Method:  "POST",
		Headers: map[string]string{"X-Custom": "value"},
		Body:    []byte(`{"data":"test"}`),
	}

	result, err := client.Fetch(context.Background(), ts.URL, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != 201 {
		t.Errorf("status = %d, want 201", result.Status)
	}
}

func TestFetch_SSRFBlocksPrivateIPs(t *testing.T) {
	// Use a real client (not TLS test server) with SSRF checks enabled.
	// These URLs will fail at DNS resolution or IP check.
	client := NewClient(Config{Timeout: 2 * time.Second})

	blockedURLs := []string{
		"https://127.0.0.1/",
		"https://[::1]/",
		"https://10.0.0.1/",
		"https://192.168.1.1/",
		"https://169.254.169.254/latest/meta-data/",
	}

	for _, u := range blockedURLs {
		t.Run(u, func(t *testing.T) {
			_, err := client.Fetch(context.Background(), u, nil)
			if err == nil {
				t.Errorf("expected SSRF block for %s", u)
			}
			if !strings.Contains(err.Error(), "blocked") && !strings.Contains(err.Error(), "failed") {
				t.Errorf("expected SSRF error for %s, got: %v", u, err)
			}
		})
	}
}

// newTLSTestClient creates a beam Client that trusts the test server's TLS cert.
func newTLSTestClient(ts *httptest.Server) *Client {
	return &Client{
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true,
				},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxResponseBody: DefaultMaxResponseBody,
		disableSSRF:     true,
	}
}
