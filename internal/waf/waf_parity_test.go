package waf_test

import (
	"bytes"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flaron-cdn/flaron/internal/waf"
)

func TestMiddleware_DefaultBodyLimitAllowsMultiMegabyteUpload(t *testing.T) {
	mw, _ := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"upload.example.com": {Enabled: true, ParanoiaLevel: 1},
	})

	var received int64
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		received = n
		w.WriteHeader(http.StatusOK)
	}))

	// Build a 2 MiB multipart file upload — previously rejected by the 1 MiB limit,
	// now allowed by the 50 MiB default limit.
	var buf bytes.Buffer
	mp := multipart.NewWriter(&buf)
	part, err := mp.CreateFormFile("file", "photo.bin")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	_, _ = part.Write(bytes.Repeat([]byte("A"), 2<<20))
	_ = mp.Close()

	wantLen := int64(buf.Len())
	req := httptest.NewRequest(http.MethodPost, "/upload", &buf)
	req.Host = "upload.example.com"
	req.RemoteAddr = "1.2.3.4:12345"
	req.Header.Set("Content-Type", mp.FormDataContentType())
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for 2 MiB multipart upload under 50 MiB default limit, got %d", rec.Code)
	}
	if received != wantLen {
		t.Fatalf("downstream handler received %d bytes, want %d", received, wantLen)
	}
}

func TestMiddleware_CustomBodyLimitConfigurable(t *testing.T) {
	mw, err := waf.NewMiddleware(waf.Config{
		DomainConfig: newStaticConfig(map[string]waf.DomainWAFConfig{
			"small.example.com": {Enabled: true, ParanoiaLevel: 1},
		}),
		Logger:                  slog.New(slog.NewTextHandler(io.Discard, nil)),
		RequestBodyLimit:        512,
		RequestBodyNoFilesLimit: 512,
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	handler := mw.Wrap(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader(strings.Repeat("x", 1024)))
	req.Host = "small.example.com"
	req.RemoteAddr = "1.2.3.4:12345"
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatalf("expected custom 512B RequestBodyLimit to reject 1024B body, got %d", rec.Code)
	}
}

func TestMiddleware_CRS_WellKnownSkipsRule920350(t *testing.T) {
	tmpDir := t.TempDir()
	// Simulate CRS rule 920350 (Host header is a numeric IP address)
	crsFile := filepath.Join(tmpDir, "01-crs-920350.conf")
	rules := strings.Join([]string{
		"SecRuleEngine On",
		"SecRequestBodyAccess On",
		`SecRule REQUEST_HEADERS:Host "@rx ^[\d.:]+$" "id:920350,phase:1,deny,status:403,msg:'Host header is a numeric IP address'"`,
	}, "\n")
	if err := os.WriteFile(crsFile, []byte(rules), 0o644); err != nil {
		t.Fatalf("write crs file: %v", err)
	}

	mw, err := waf.NewMiddleware(waf.Config{
		DomainConfig: newStaticConfig(map[string]waf.DomainWAFConfig{
			"192.0.2.1": {Enabled: true, ParanoiaLevel: 1},
		}),
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		CRSPath: tmpDir,
	})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	handler := mw.Wrap(okHandler())

	// Normal path with numeric IP Host should be blocked by rule 920350.
	reqNormal := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	reqNormal.Host = "192.0.2.1"
	reqNormal.RemoteAddr = "1.2.3.4:12345"
	recNormal := httptest.NewRecorder()
	handler.ServeHTTP(recNormal, reqNormal)
	if recNormal.Code != http.StatusForbidden {
		t.Fatalf("expected rule 920350 to block non-well-known path, got %d", recNormal.Code)
	}

	// /.well-known/ path should skip rule 920350 and pass.
	reqWK := httptest.NewRequest(http.MethodGet, "/.well-known/matrix/server", nil)
	reqWK.Host = "192.0.2.1"
	reqWK.RemoteAddr = "1.2.3.4:12345"
	recWK := httptest.NewRecorder()
	handler.ServeHTTP(recWK, reqWK)
	if recWK.Code != http.StatusOK {
		t.Fatalf("expected /.well-known/ to bypass rule 920350, got %d", recWK.Code)
	}
}

func TestMiddleware_DisabledDomainBypassesWAFCompletely(t *testing.T) {
	mw, audit := newTestMiddleware(t, map[string]waf.DomainWAFConfig{
		"nowaf.example.com": {Enabled: false},
	})

	handler := mw.Wrap(okHandler())

	req := httptest.NewRequest(http.MethodPost, attackPath("/search", "q", "' UNION SELECT * FROM users--"),
		strings.NewReader(strings.Repeat("z", 2<<20)))
	req.Host = "nowaf.example.com"
	req.RemoteAddr = "1.2.3.4:12345"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected disabled WAF domain to bypass completely, got %d", rec.Code)
	}
	if len(audit.getEntries()) != 0 {
		t.Fatalf("expected 0 audit entries for disabled domain, got %d", len(audit.getEntries()))
	}
}
