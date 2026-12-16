package shield

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var clientConfigRe = regexp.MustCompile(`window\.__FLARON_SHIELD_CONFIG__=(\{.*?\});</script>`)

func extractClientConfigFromHTML(t *testing.T, html string) ClientShieldConfig {
	t.Helper()
	m := clientConfigRe.FindStringSubmatch(html)
	if len(m) != 2 {
		t.Fatalf("could not find window.__FLARON_SHIELD_CONFIG__ in HTML")
	}
	raw := strings.ReplaceAll(m[1], `<\/`, `</`)
	var cfg ClientShieldConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("unmarshal client config %q: %v", raw, err)
	}
	return cfg
}

func TestServeAssetStrictDomainScoping(t *testing.T) {
	tm := MustNewThemeManager()

	domainATheme := &ThemeConfig{
		Assets: map[string]AssetData{
			"theme.css":  {ContentType: "text/css; charset=utf-8", Data: []byte("body { --accent: #00aa99; }")},
			"logo.svg":   {ContentType: "image/svg+xml", Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)},
			"done.webp":  {ContentType: "image/webp", Data: []byte("RIFF\x00\x00\x00\x00WEBPVP8 ")},
			"font.woff2": {ContentType: "font/woff2", Data: []byte("wOF2\x00\x01\x00\x00")},
			"evil.html":  {ContentType: "text/html; charset=utf-8", Data: []byte("<script>alert(1)</script>")},
			"evil.js":    {ContentType: "application/javascript", Data: []byte("alert(1)")},
			"sniffed":    {Data: []byte("<!DOCTYPE html><html><script>alert(1)</script></html>")},
			"inferred":   {Data: []byte("plain bytes")},
		},
	}
	domainBTheme := &ThemeConfig{
		Assets: map[string]AssetData{
			"other.css": {ContentType: "text/css; charset=utf-8", Data: []byte("body{}")},
		},
	}

	// Domain A serves its own uploaded assets with proper Content-Type and security headers.
	for _, tc := range []struct {
		path   string
		wantCT string
		hasCSP bool
	}{
		{"/_edge/shield/assets/theme.css", "text/css", false},
		{"/_edge/shield/assets/logo.svg", "image/svg+xml", true},
		{"/_edge/shield/assets/done.webp", "image/webp", false},
		{"/_edge/shield/assets/font.woff2", "font/woff2", false},
		{"logo.svg", "image/svg+xml", true},
	} {
		req := httptest.NewRequest(http.MethodGet, "/_edge/shield/assets/asset", nil)
		rec := httptest.NewRecorder()
		tm.ServeAsset(rec, req, domainATheme, tc.path)
		if rec.Code != http.StatusOK {
			t.Errorf("domainA %q got %d, want 200", tc.path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.wantCT) {
			t.Errorf("domainA %q Content-Type = %q, want prefix %q", tc.path, ct, tc.wantCT)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("domainA %q missing nosniff header", tc.path)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("domainA %q missing CSP header", tc.path)
		}
		if tc.hasCSP && !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("domainA SVG %q unexpected CSP header %q", tc.path, rec.Header().Get("Content-Security-Policy"))
		}
	}

	// Disallowed uploaded asset MIME types (HTML/JS/text) MUST be rejected with 404.
	for _, disallowed := range []string{
		"/_edge/shield/assets/evil.html",
		"/_edge/shield/assets/evil.js",
		"/_edge/shield/assets/sniffed",
		"/_edge/shield/assets/inferred",
	} {
		req := httptest.NewRequest(http.MethodGet, disallowed, nil)
		rec := httptest.NewRecorder()
		tm.ServeAsset(rec, req, domainATheme, disallowed)
		if rec.Code != http.StatusNotFound {
			t.Errorf("disallowed asset %q got %d, want 404", disallowed, rec.Code)
		}
	}

	// Domain B and nil-theme domains MUST get 404 when requesting Domain A's assets.
	for _, otherTheme := range []*ThemeConfig{nil, domainBTheme} {
		for _, path := range []string{"/_edge/shield/assets/theme.css", "/_edge/shield/assets/logo.svg", "/_edge/shield/assets/done.webp"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			tm.ServeAsset(rec, req, otherTheme, path)
			if rec.Code != http.StatusNotFound {
				t.Errorf("other domain requesting %q got %d, want 404", path, rec.Code)
			}
		}
	}

	// Built-in neutral load.mjs is served regardless of theme.
	for _, th := range []*ThemeConfig{nil, domainATheme, domainBTheme} {
		req := httptest.NewRequest(http.MethodGet, "/_edge/shield/assets/load.mjs", nil)
		rec := httptest.NewRecorder()
		tm.ServeAsset(rec, req, th, req.URL.Path)
		if rec.Code != http.StatusOK {
			t.Fatalf("load.mjs got %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
			t.Errorf("load.mjs Content-Type = %q", ct)
		}
	}

	// Path traversal, test files, and empty names must return 404.
	for _, bad := range []string{
		"/_edge/shield/assets/load_test.mjs",
		"/_edge/shield/assets/../templates/challenge.html",
		"/_edge/shield/assets/sub/../logo.svg",
		"/_edge/shield/assets/logo.svg\x00",
		"/_edge/shield/assets/",
	} {
		req := httptest.NewRequest(http.MethodGet, "/_edge/shield/assets/bad", nil)
		rec := httptest.NewRecorder()
		tm.ServeAsset(rec, req, domainATheme, bad)
		if rec.Code != http.StatusNotFound {
			t.Errorf("bad asset path %q got %d, want 404", bad, rec.Code)
		}
	}

	// Non-GET/HEAD returns 405.
	{
		req := httptest.NewRequest(http.MethodPost, "/_edge/shield/assets/load.mjs", nil)
		rec := httptest.NewRecorder()
		tm.ServeAsset(rec, req, domainATheme, req.URL.Path)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST asset got %d, want 405", rec.Code)
		}
	}
}

func TestRenderChallengeNeutralAndCustomized(t *testing.T) {
	tm := MustNewThemeManager()

	// 1. Neutral default rendering (theme == nil)
	{
		rec := httptest.NewRecorder()
		err := tm.RenderChallenge(rec, http.StatusForbidden, nil, "trace-neutral-1", "/page", ClientShieldConfig{})
		if err != nil {
			t.Fatalf("RenderChallenge neutral: %v", err)
		}
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`<title>Checking your browser</title>`,
			`data-shield-mode="challenge"`,
			`id="pow-bar"`,
			`id="pow-stats"`,
			`id="pow-hint"`,
			`<noscript>`,
			`trace-neutral-1`,
			`src="/_edge/shield/assets/load.mjs"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("neutral challenge.html missing %q", want)
			}
		}
		if strings.Contains(body, `/_edge/shield/assets/theme.css`) {
			t.Errorf("neutral challenge.html should not link theme.css when not uploaded")
		}
		cfg := extractClientConfigFromHTML(t, body)
		if cfg.VerifyEndpoint != EndpointVerifySession || cfg.MakeChallengeEndpoint != EndpointMakeChallenge || cfg.VerifyChallengeEndpoint != EndpointVerifyChallenge {
			t.Errorf("unexpected default client config: %+v", cfg)
		}
	}

	// 2. Per-domain custom theme + localStorage extractors + CSS/script breakout safety
	{
		theme := &ThemeConfig{
			Title:            "Acme Gate",
			Subtitle:         "Hold tight while we verify your connection",
			ChallengeMessage: "Running cryptographic check...",
			ContactURL:       "mailto:ops@example.com",
			LogoURL:          "/_edge/shield/assets/logo.svg",
			DoneLogoURL:      "/_edge/shield/assets/done.webp",
			CustomCSS:        ":root{--accent:#12b886}</style><script>alert(1)</script>",
			Assets: map[string]AssetData{
				"theme.css": {ContentType: "text/css", Data: []byte("body{}")},
			},
		}
		clientCfg := ClientShieldConfig{
			LoginURL: "/auth/signin</script><script>x()</script>",
			LocalStorageExtractors: []LocalStorageExtractor{
				{RuleName: "spa-primary", Key: "session_store", JSONPath: "token|fallback_token", MinLength: 20},
			},
		}

		rec := httptest.NewRecorder()
		err := tm.RenderChallenge(rec, http.StatusTeapot, theme, "trace-custom-2", "/dashboard", clientCfg)
		if err != nil {
			t.Fatalf("RenderChallenge custom: %v", err)
		}
		if rec.Code != http.StatusTeapot {
			t.Fatalf("status = %d, want 418", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`<title>Acme Gate</title>`,
			`Hold tight while we verify your connection`,
			`Running cryptographic check...`,
			`href="/_edge/shield/assets/theme.css"`,
			`src="/_edge/shield/assets/logo.svg"`,
			`src="/_edge/shield/assets/done.webp"`,
			`class="has-done-logo"`,
			`mailto:ops@example.com`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("custom challenge.html missing %q", want)
			}
		}
		if strings.Contains(strings.ToLower(body), "</style><script>") {
			t.Errorf("CustomCSS was not sanitized against </style> breakout")
		}
		if strings.Contains(body, "</script><script>x()</script>") {
			t.Errorf("ClientConfigJSON was not escaped against </script> breakout")
		}
		parsedCfg := extractClientConfigFromHTML(t, body)
		if len(parsedCfg.LocalStorageExtractors) != 1 || parsedCfg.LocalStorageExtractors[0].Key != "session_store" {
			t.Errorf("unexpected serialized extractors: %+v", parsedCfg.LocalStorageExtractors)
		}
	}
}

func TestRenderRateLimitNeutralAndCustomized(t *testing.T) {
	tm := MustNewThemeManager()

	// 1. Neutral 429 without login URL
	{
		rec := httptest.NewRecorder()
		err := tm.RenderRateLimit(rec, nil, "trace-rl-1", "/items", 15, ClientShieldConfig{})
		if err != nil {
			t.Fatalf("RenderRateLimit neutral: %v", err)
		}
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", rec.Code)
		}
		if got := rec.Header().Get("Retry-After"); got != "15" {
			t.Errorf("Retry-After = %q, want 15", got)
		}
		body := rec.Body.String()
		if strings.Contains(body, `id="login-btn"`) {
			t.Errorf("login button should not render when LoginURL is empty")
		}
		if !strings.Contains(body, `data-shield-mode="ratelimit"`) || !strings.Contains(body, `Try again`) {
			t.Errorf("429.html missing expected rate-limit controls")
		}
	}

	// 2. Customized 429 with login URL, custom label, and localStorage extractors
	{
		theme := &ThemeConfig{
			RateLimitTitle:   "Slow down a moment",
			RateLimitMessage: "Sign in to skip rate limits, or retry shortly.",
			LoginURL:         "/auth/login",
			LoginLabel:       "Sign in",
			ContactURL:       "https://example.org/support",
		}
		clientCfg := ClientShieldConfig{
			LocalStorageExtractors: []LocalStorageExtractor{
				{RuleName: "jwt-spa", Key: "appState", JSONPath: "profiles[id=$.activeId].jwt", MinLength: 16},
			},
		}
		rec := httptest.NewRecorder()
		err := tm.RenderRateLimit(rec, theme, "trace-rl-2", "/feed?page=5", 30, clientCfg)
		if err != nil {
			t.Fatalf("RenderRateLimit custom: %v", err)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`<title>Slow down a moment</title>`,
			`Sign in to skip rate limits, or retry shortly.`,
			`href="/auth/login"`,
			`>Sign in</a>`,
			`href="/feed?page=5"`,
			`https://example.org/support`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("custom 429.html missing %q", want)
			}
		}
		cfg := extractClientConfigFromHTML(t, body)
		if cfg.LoginURL != "/auth/login" {
			t.Errorf("clientCfg.LoginURL = %q, want /auth/login", cfg.LoginURL)
		}
		if len(cfg.LocalStorageExtractors) != 1 || cfg.LocalStorageExtractors[0].JSONPath != "profiles[id=$.activeId].jwt" {
			t.Errorf("unexpected extractors: %+v", cfg.LocalStorageExtractors)
		}
	}
}

func TestRenderCustomHTMLOverrides(t *testing.T) {
	tm := MustNewThemeManager()

	theme := &ThemeConfig{
		Title:               "Custom Gate",
		LoginURL:            "/signin",
		CustomChallengeHTML: `<!DOCTYPE html><html><body><h1>{{ .Title }}</h1><p>{{ .TraceID }}</p><script type="module" src="/_edge/shield/assets/load.mjs"></script></body></html>`,
		Custom429HTML:       `<!DOCTYPE html><html><body><h1>429 {{ .Title }}</h1><a href="{{ .LoginURL }}">Login</a></body></html>`,
	}

	{
		rec := httptest.NewRecorder()
		if err := tm.RenderChallenge(rec, http.StatusForbidden, theme, "tid-custom-c", "/", ClientShieldConfig{}); err != nil {
			t.Fatalf("RenderChallenge custom HTML: %v", err)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "<h1>Custom Gate</h1>") || !strings.Contains(body, "tid-custom-c") {
			t.Errorf("custom challenge HTML did not render placeholders: %s", body)
		}
		// Auto-injected __FLARON_SHIELD_CONFIG__ before </body>
		if !strings.Contains(body, "window.__FLARON_SHIELD_CONFIG__=") {
			t.Errorf("custom challenge HTML missing auto-injected __FLARON_SHIELD_CONFIG__")
		}
	}

	{
		rec := httptest.NewRecorder()
		if err := tm.RenderRateLimit(rec, theme, "tid-custom-r", "/", 10, ClientShieldConfig{}); err != nil {
			t.Fatalf("RenderRateLimit custom HTML: %v", err)
		}
		body := rec.Body.String()
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", rec.Code)
		}
		if !strings.Contains(body, `href="/signin"`) || !strings.Contains(body, "window.__FLARON_SHIELD_CONFIG__=") {
			t.Errorf("custom 429 HTML missing login URL or client config: %s", body)
		}
	}
}

func TestNormalizeRetryURLBlocksOpenRedirects(t *testing.T) {
	tm := MustNewThemeManager()

	cases := []struct {
		in   string
		want string
	}{
		{"", "."},
		{"//evil.com/phish", "."},
		{`/\evil.com/phish`, "."},
		{"https://evil.com/phish", "."},
		{"http://evil.com", "."},
		{"javascript:alert(1)", "."},
		{"/ok\r\nLocation: //evil.com", "."},
		{"/", "/"},
		{"/post/123?sort=new", "/post/123?sort=new"},
	}
	for _, tc := range cases {
		if got := normalizeRetryURL(tc.in); got != tc.want {
			t.Errorf("normalizeRetryURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Verify rendered challenge and 429 pages neutralize protocol-relative open redirect.
	recC := httptest.NewRecorder()
	if err := tm.RenderChallenge(recC, http.StatusForbidden, nil, "tid", "//evil.com/phish", ClientShieldConfig{}); err != nil {
		t.Fatalf("RenderChallenge: %v", err)
	}
	if strings.Contains(recC.Body.String(), "//evil.com") {
		t.Errorf("challenge.html leaked open redirect RetryURL")
	}

	recR := httptest.NewRecorder()
	if err := tm.RenderRateLimit(recR, nil, "tid", "//evil.com/phish", 5, ClientShieldConfig{}); err != nil {
		t.Fatalf("RenderRateLimit: %v", err)
	}
	if strings.Contains(recR.Body.String(), "//evil.com") {
		t.Errorf("429.html leaked open redirect RetryURL")
	}
}
