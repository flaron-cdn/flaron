package shield

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWantsHTMLFetchMetadataAndChallengeJSONHeader(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "app.example.com",
		Enabled: true,
		Mode:    ModeEnforce,
		PoW: DomainPoWConfig{
			Enabled:              true,
			Difficulty:           8,
			ChallengeHTTPCode:    418,
			ChallengeBeforeCache: true,
		},
	})
	themes, err := NewThemeManager()
	if err != nil {
		t.Fatalf("new theme manager: %v", err)
	}
	s := New(Config{
		Store:         store,
		Themes:        themes,
		ClusterSecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		name     string
		headers  map[string]string
		wantHTML bool
	}{
		{
			name: "sec-fetch-dest empty returns json",
			headers: map[string]string{
				"Accept":         "*/*",
				"Sec-Fetch-Dest": "empty",
			},
			wantHTML: false,
		},
		{
			name: "sec-fetch-mode cors returns json",
			headers: map[string]string{
				"Accept":         "*/*",
				"Sec-Fetch-Mode": "cors",
			},
			wantHTML: false,
		},
		{
			name: "x-requested-with xmlhttprequest returns json",
			headers: map[string]string{
				"Accept":           "*/*",
				"X-Requested-With": "XMLHttpRequest",
			},
			wantHTML: false,
		},
		{
			name: "sec-fetch-mode navigate and dest document returns html",
			headers: map[string]string{
				"Accept":         "text/html,*/*",
				"Sec-Fetch-Mode": "navigate",
				"Sec-Fetch-Dest": "document",
			},
			wantHTML: true,
		},
		{
			name: "sec-fetch-dest iframe and mode navigate returns html",
			headers: map[string]string{
				"Accept":         "*/*",
				"Sec-Fetch-Mode": "navigate",
				"Sec-Fetch-Dest": "iframe",
			},
			wantHTML: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://app.example.com/data", nil)
			req.RemoteAddr = "198.51.100.40:44321"
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 418 {
				t.Fatalf("status = %d, want 418", rec.Code)
			}
			ct := rec.Header().Get("Content-Type")
			if tc.wantHTML {
				if !strings.Contains(ct, "text/html") {
					t.Fatalf("expected text/html content-type, got %q", ct)
				}
				return
			}
			if !strings.Contains(ct, "application/json") {
				t.Fatalf("expected application/json content-type, got %q", ct)
			}
			if got := rec.Header().Get("X-Flaron-Shield-Challenge"); got != "1" {
				t.Fatalf("X-Flaron-Shield-Challenge = %q, want %q", got, "1")
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode challenge json: %v", err)
			}
			if body["error"] != "verification_required" {
				t.Fatalf("unexpected json body: %v", body)
			}
		})
	}
}

func findClearanceCookie(res *http.Response) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == DefaultClearanceCookieName {
			return c
		}
	}
	return nil
}

func TestSlidingClearanceRenewal(t *testing.T) {
	baseNow := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	ttl := 10 * time.Hour
	ua := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
	uaFamily := ExtractUAFamily(ua)
	clientIP := "198.51.100.50"
	secret := []byte("0123456789abcdef0123456789abcdef")

	cases := []struct {
		name           string
		method         string
		path           string
		age            time.Duration
		underAttack    bool
		exemptStatic   bool
		headlessScore  int
		powBonus       uint8
		strictRL       bool
		torPolicy      string
		torHeader      string
		mitChallenge   bool
		powDisabled    bool
		wantRenewed    bool
		expectedDiff   uint8
		expectedSignal []string
	}{
		{
			name:           "renews when less than half TTL remains",
			method:         http.MethodGet,
			path:           "/home",
			age:            6 * time.Hour,
			wantRenewed:    true,
			expectedDiff:   16,
			expectedSignal: []string{"sig_a"},
		},
		{
			name:        "does not renew when half or more TTL remains",
			method:      http.MethodGet,
			path:        "/home",
			age:         4 * time.Hour,
			wantRenewed: false,
		},
		{
			name:        "does not renew under attack",
			method:      http.MethodGet,
			path:        "/home",
			age:         6 * time.Hour,
			underAttack: true,
			wantRenewed: false,
		},
		{
			name:         "does not renew for static asset",
			method:       http.MethodGet,
			path:         "/assets/app.js",
			age:          6 * time.Hour,
			exemptStatic: true,
			wantRenewed:  false,
		},
		{
			name:        "does not renew on POST",
			method:      http.MethodPost,
			path:        "/submit",
			age:         6 * time.Hour,
			wantRenewed: false,
		},
		{
			name:          "does not renew at or above headless threshold",
			method:        http.MethodGet,
			path:          "/home",
			age:           6 * time.Hour,
			headlessScore: 60,
			wantRenewed:   false,
		},
		{
			name:        "does not renew when suspicion powBonus active",
			method:      http.MethodGet,
			path:        "/home",
			age:         6 * time.Hour,
			powBonus:    4,
			wantRenewed: false,
		},
		{
			name:        "does not renew when strictRL active",
			method:      http.MethodGet,
			path:        "/home",
			age:         6 * time.Hour,
			strictRL:    true,
			wantRenewed: false,
		},
		{
			name:         "does not renew during MitigationChallenge forcePoW",
			method:       http.MethodGet,
			path:         "/home",
			age:          6 * time.Hour,
			mitChallenge: true,
			wantRenewed:  false,
		},
		{
			name:        "does not renew during TorPolicyChallenge forcePoW",
			method:      http.MethodGet,
			path:        "/home",
			age:         6 * time.Hour,
			torPolicy:   TorPolicyChallenge,
			torHeader:   "exit",
			wantRenewed: false,
		},
		{
			name:        "does not renew when PoW is disabled",
			method:      http.MethodGet,
			path:        "/home",
			age:         6 * time.Hour,
			powDisabled: true,
			wantRenewed: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore()
			store.SyncConfig(&DomainShieldConfig{
				Domain:             "app.example.com",
				Enabled:            true,
				Mode:               ModeEnforce,
				ExemptStaticAssets: tc.exemptStatic,
				UnderAttack:        tc.underAttack,
				TorExitPolicy:      tc.torPolicy,
				PoW: DomainPoWConfig{
					Enabled:              !tc.powDisabled,
					Difficulty:           12,
					ClearanceTTL:         ttl,
					HeadlessThreshold:    60,
					ChallengeBeforeCache: true,
				},
			})
			ms := NewMitigationStore()
			if tc.mitChallenge {
				ms.Upsert(MitigationRule{
					ID:         "mit-challenge-1",
					Domain:     "app.example.com",
					MatchType:  MatchIP,
					MatchValue: clientIP,
					Action:     MitigationChallenge,
				})
			}
			s := New(Config{
				Store:         store,
				Mitigations:   ms,
				ClusterSecret: secret,
				NowFunc:       func() time.Time { return baseNow },
			})
			if tc.powBonus > 0 || tc.strictRL {
				s.suspicion.Mark(suspicionKey("app.example.com", clientIP), tc.powBonus, tc.strictRL, 15*time.Minute, baseNow)
			}

			issuedAt := baseNow.Add(-tc.age)
			bindKey := CookieBindingKey(CookieBindNone, clientIP, "")
			diff := tc.expectedDiff
			if diff == 0 {
				diff = 16
			}
			initialCookie := s.signer.SignClearanceCookieWithMeta("app.example.com", uaFamily, bindKey, diff, tc.headlessScore, tc.expectedSignal, issuedAt, ttl)

			req := httptest.NewRequest(tc.method, "https://app.example.com"+tc.path, nil)
			req.RemoteAddr = clientIP + ":5555"
			req.Header.Set("User-Agent", ua)
			if tc.torHeader != "" {
				req.Header.Set(HeaderFlaronTor, tc.torHeader)
			}
			req.AddCookie(&http.Cookie{Name: DefaultClearanceCookieName, Value: initialCookie})

			h := s.IngressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			got := findClearanceCookie(rec.Result())
			if !tc.wantRenewed {
				if got != nil {
					t.Fatalf("expected no renewed clearance cookie, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatal("expected renewed clearance cookie, got none")
			}
			if got.MaxAge != int(ttl.Seconds()) {
				t.Fatalf("renewed cookie MaxAge = %d, want %d", got.MaxAge, int(ttl.Seconds()))
			}
			claims, err := s.signer.VerifyClearanceCookie(got.Value, "app.example.com", uaFamily, bindKey, false, baseNow)
			if err != nil {
				t.Fatalf("verify renewed cookie: %v", err)
			}
			if claims.Difficulty != tc.expectedDiff || claims.HeadlessScore != tc.headlessScore {
				t.Fatalf("renewed claims lost metadata: %+v", claims)
			}
			if len(claims.HeadlessSignals) != 1 || claims.HeadlessSignals[0] != "sig_a" {
				t.Fatalf("renewed signals = %v, want [sig_a]", claims.HeadlessSignals)
			}
			if gotExp, wantExp := claims.ExpiresAt.Unix(), baseNow.Add(ttl).Unix(); gotExp != wantExp {
				t.Fatalf("renewed ExpiresAt = %d, want %d", gotExp, wantExp)
			}
		})
	}
}

func TestNormalizeThemeAssetURLInChallengeAndRateLimit(t *testing.T) {
	tm, err := NewThemeManager()
	if err != nil {
		t.Fatalf("new theme manager: %v", err)
	}
	legacyPrefix := "/_edge/shield/assets/"
	theme := &ThemeConfig{
		Title:       "Check",
		LogoURL:     "  " + legacyPrefix + "logo.svg ",
		DoneLogoURL: legacyPrefix + "done.webp",
	}

	var chBuf bytes.Buffer
	chRec := httptest.NewRecorder()
	if err := tm.RenderChallenge(chRec, 418, theme, "tr-1", "/", ClientShieldConfig{VerifyEndpoint: EndpointVerifySession}); err != nil {
		t.Fatalf("render challenge: %v", err)
	}
	_, _ = chBuf.ReadFrom(chRec.Body)
	chHTML := chBuf.String()
	if strings.Contains(chHTML, legacyPrefix) {
		t.Fatalf("challenge html leaked legacy prefix %q", legacyPrefix)
	}
	if !strings.Contains(chHTML, "/.edge/assets/logo.svg") || !strings.Contains(chHTML, "/.edge/assets/done.webp") {
		t.Fatalf("challenge html missing normalized asset URLs: %s", chHTML)
	}

	rlRec := httptest.NewRecorder()
	if err := tm.RenderRateLimit(rlRec, theme, "tr-2", "/", 30, ClientShieldConfig{VerifyEndpoint: EndpointVerifySession}); err != nil {
		t.Fatalf("render rate limit: %v", err)
	}
	rlHTML := rlRec.Body.String()
	if strings.Contains(rlHTML, legacyPrefix) {
		t.Fatalf("rate limit html leaked legacy prefix %q", legacyPrefix)
	}
	if !strings.Contains(rlHTML, "/.edge/assets/logo.svg") || !strings.Contains(rlHTML, "/.edge/assets/done.webp") {
		t.Fatalf("rate limit html missing normalized asset URLs: %s", rlHTML)
	}
}
