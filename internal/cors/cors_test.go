package cors

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestValidateAndNormalizePolicy(t *testing.T) {
	valid := &pb.DomainCORSPolicy{
		Enabled: true,
		Rules: []*pb.CORSRule{
			{
				PathPrefix:         "/api/v1/",
				AllowOrigins:       []string{"https://app.example.com", "https://APP.EXAMPLE.COM", "https://*.example.org", "http://localhost:3000"},
				AllowMethods:       []string{"get", "POST", "post"},
				AllowHeaders:       []string{"Authorization", "authorization", "Content-Type"},
				ExposeHeaders:      []string{"X-Request-Id"},
				AllowCredentials:   true,
				MaxAgeSeconds:      600,
				HandlePreflight:    true,
				InjectOnEdgeErrors: true,
			},
		},
	}
	if err := ValidatePolicy(valid); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	norm := NormalizePolicy(valid)
	if len(norm.Rules) != 1 || norm.Rules[0].Id != "rule-1" {
		t.Fatalf("unexpected normalized rule: %+v", norm.Rules)
	}
	if len(norm.Rules[0].AllowOrigins) != 3 {
		t.Fatalf("expected 3 deduped origins, got %v", norm.Rules[0].AllowOrigins)
	}
	if len(norm.Rules[0].AllowMethods) != 2 || norm.Rules[0].AllowMethods[0] != "GET" || norm.Rules[0].AllowMethods[1] != "POST" {
		t.Fatalf("unexpected normalized methods: %v", norm.Rules[0].AllowMethods)
	}
	if len(norm.Rules[0].AllowHeaders) != 2 {
		t.Fatalf("expected 2 deduped allow_headers, got %v", norm.Rules[0].AllowHeaders)
	}

	invalidCases := []struct {
		name   string
		policy *pb.DomainCORSPolicy
	}{
		{
			name: "null origin",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", AllowOrigins: []string{"null"}}},
			},
		},
		{
			name: "wildcard origin with credentials",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", AllowOrigins: []string{"*"}, AllowCredentials: true}},
			},
		},
		{
			name: "wildcard allow_headers with credentials",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", AllowOrigins: []string{"https://app.example.com"}, AllowHeaders: []string{"*"}, AllowCredentials: true}},
			},
		},
		{
			name: "wildcard expose_headers",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", ExposeHeaders: []string{"*"}}},
			},
		},
		{
			name: "bad scheme",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", AllowOrigins: []string{"ftp://example.com"}}},
			},
		},
		{
			name: "origin with path",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", AllowOrigins: []string{"https://example.com/sub"}}},
			},
		},
		{
			name: "single label wildcard",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", AllowOrigins: []string{"https://*.com"}}},
			},
		},
		{
			name: "trailing dot single label wildcard",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", AllowOrigins: []string{"https://*.com."}}},
			},
		},
		{
			name: "wildcard double dot suffix",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", AllowOrigins: []string{"https://*.example..com"}}},
			},
		},
		{
			name: "wildcard allow_methods",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", AllowOrigins: []string{"https://app.example.com"}, AllowMethods: []string{"*"}}},
			},
		},
		{
			name: "max_age out of range",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/", MaxAgeSeconds: MaxAgeSecondsLimit + 1}},
			},
		},
		{
			name: "path traversal prefix",
			policy: &pb.DomainCORSPolicy{
				Enabled: true,
				Rules:   []*pb.CORSRule{{PathPrefix: "/api/../admin"}},
			},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidatePolicy(tc.policy); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestMatchOrigin(t *testing.T) {
	allowed := []string{
		"https://app.example.com",
		"https://*.example.org",
		"http://localhost:5173",
	}
	cases := []struct {
		origin string
		creds  bool
		want   string
		ok     bool
	}{
		{"https://app.example.com", true, "https://app.example.com", true},
		{"https://APP.EXAMPLE.COM", false, "https://app.example.com", true},
		{"http://app.example.com", false, "", false},
		{"https://sub.example.org", true, "https://sub.example.org", true},
		{"https://a.b.example.org", false, "https://a.b.example.org", true},
		{"https://example.org", false, "", false},
		{"https://evil-example.org", false, "", false},
		{"http://localhost:5173", false, "http://localhost:5173", true},
		{"http://localhost:3000", false, "", false},
		{"https://app.example.com.", false, "", false},
		{"https://app..example.com", false, "", false},
		{"null", false, "", false},
		{"", false, "", false},
	}
	for _, tc := range cases {
		got, ok := MatchOrigin(tc.origin, allowed, tc.creds)
		if ok != tc.ok || got != tc.want {
			t.Errorf("MatchOrigin(%q, creds=%v) = (%q, %v), want (%q, %v)", tc.origin, tc.creds, got, ok, tc.want, tc.ok)
		}
	}

	if got, ok := MatchOrigin("https://any.example.com", []string{"*"}, false); !ok || got != "*" {
		t.Fatalf("wildcard without creds = (%q, %v), want (*, true)", got, ok)
	}
	if _, ok := MatchOrigin("https://any.example.com", []string{"*"}, true); ok {
		t.Fatal("wildcard with creds must be rejected")
	}
}

func TestMatchRuleLongestPrefix(t *testing.T) {
	rules := []*pb.CORSRule{
		{Id: "root", PathPrefix: "/"},
		{Id: "api", PathPrefix: "/api/"},
		{Id: "v3", PathPrefix: "/api/v3/"},
		{Id: "exact", PathPrefix: "/api/v3/public"},
	}
	cases := map[string]string{
		"/":                    "root",
		"/health":              "root",
		"/api/users":           "api",
		"/api":                 "api",
		"/api/v3/posts":        "v3",
		"/api/v3/public":       "exact",
		"/api/v3/public/1":     "exact",
		"/api/v3/publich":      "v3",
		"/public/../api/users": "api",
		"//api/v3/posts":       "v3",
		"/./api/users":         "api",
	}
	for path, wantID := range cases {
		got := MatchRule(path, rules)
		if got == nil || got.Id != wantID {
			t.Errorf("MatchRule(%q) = %v, want %q", path, got, wantID)
		}
	}
	if got := MatchRule("/api\\secret", rules); got != nil {
		t.Errorf("expected nil for backslash path, got %v", got)
	}
	if got := MatchRule("/api/\x00secret", rules); got != nil {
		t.Errorf("expected nil for control-char path, got %v", got)
	}
}

type staticPolicyProvider struct {
	domain string
	policy *pb.DomainCORSPolicy
}

func (p staticPolicyProvider) LookupDomainCORSPolicy(_ string) (string, *pb.DomainCORSPolicy, bool) {
	if p.policy == nil {
		return "", nil, false
	}
	return p.domain, p.policy, true
}

func TestMiddleware_PreflightAndEdgeErrorInjection(t *testing.T) {
	policy := &pb.DomainCORSPolicy{
		Enabled: true,
		Rules: []*pb.CORSRule{
			{
				Id:                 "api",
				PathPrefix:         "/api/",
				AllowOrigins:       []string{"https://app.example.com"},
				AllowMethods:       []string{"GET", "POST", "OPTIONS"},
				AllowHeaders:       []string{"Authorization", "Content-Type"},
				AllowCredentials:   true,
				MaxAgeSeconds:      600,
				HandlePreflight:    true,
				InjectOnEdgeErrors: true,
			},
		},
	}

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		switch r.URL.Path {
		case "/api/teapot":
			w.WriteHeader(http.StatusTeapot)
		case "/api/ratelimit":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/api/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/api/large":
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	mw := NewMiddleware(staticPolicyProvider{domain: "api.example.com", policy: policy}, nil)
	handler := mw.Wrap(next)

	// 1. Edge preflight fast-path returns 204 without calling next
	req := httptest.NewRequest(http.MethodOptions, "https://api.example.com/api/items", nil)
	req.Host = "api.example.com"
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if nextCalled {
		t.Fatal("edge preflight must not invoke downstream handler")
	}
	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", rec.Code)
	}
	if rec.Header().Get("X-Flaron-CORS") != "edge-preflight" {
		t.Fatalf("X-Flaron-CORS = %q, want edge-preflight", rec.Header().Get("X-Flaron-CORS"))
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("ACAO = %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("ACAC = %q", rec.Header().Get("Access-Control-Allow-Credentials"))
	}
	if rec.Header().Get("Access-Control-Max-Age") != "600" {
		t.Fatalf("ACMA = %q", rec.Header().Get("Access-Control-Max-Age"))
	}
	vary := strings.ToLower(strings.Join(rec.Header().Values("Vary"), ","))
	for _, tok := range []string{"origin", "access-control-request-method", "access-control-request-headers"} {
		if !strings.Contains(vary, tok) {
			t.Errorf("Vary %q missing %q", vary, tok)
		}
	}

	// 2. Edge error injection on 418, 429, 403, 413
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/api/teapot", http.StatusTeapot},
		{"/api/ratelimit", http.StatusTooManyRequests},
		{"/api/forbidden", http.StatusForbidden},
		{"/api/large", http.StatusRequestEntityTooLarge},
	} {
		r := httptest.NewRequest(http.MethodGet, "https://api.example.com"+tc.path, nil)
		r.Host = "api.example.com"
		r.Header.Set("Origin", "https://app.example.com")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatalf("%s: status=%d want %d", tc.path, w.Code, tc.code)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
			t.Fatalf("%s: ACAO=%q, want injected origin", tc.path, w.Header().Get("Access-Control-Allow-Origin"))
		}
		if w.Header().Get("Access-Control-Allow-Credentials") != "true" {
			t.Fatalf("%s: ACAC=%q, want true", tc.path, w.Header().Get("Access-Control-Allow-Credentials"))
		}
		if !strings.Contains(strings.ToLower(strings.Join(w.Header().Values("Vary"), ",")), "origin") {
			t.Fatalf("%s: Vary missing Origin: %v", tc.path, w.Header().Values("Vary"))
		}
	}

	// 3. Disallowed origin does not get CORS headers
	rBad := httptest.NewRequest(http.MethodGet, "https://api.example.com/api/teapot", nil)
	rBad.Host = "api.example.com"
	rBad.Header.Set("Origin", "https://evil.example.net")
	wBad := httptest.NewRecorder()
	handler.ServeHTTP(wBad, rBad)
	if wBad.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unexpected ACAO for disallowed origin: %q", wBad.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestLearner_PrefixGroupingFilteringEvictionMergeAndBake(t *testing.T) {
	prefixCases := map[string]string{
		"/api/v3/post":         "/api/v3/",
		"/api/v3/comment/list": "/api/v3/",
		"/api/users":           "/api/",
		"/graphql":             "/",
		"/":                    "/",
		"/api/v3/post?foo=bar": "/api/v3/",
	}
	for in, want := range prefixCases {
		if got := NormalizeLearnedPrefix(in); got != want {
			t.Errorf("NormalizeLearnedPrefix(%q) = %q, want %q", in, got, want)
		}
	}

	now := time.Unix(1700000000, 0)
	l1 := NewLearner("edge-a")
	l1.nowFunc = func() time.Time { return now }

	goodHdr := http.Header{
		"Access-Control-Allow-Origin":      {"https://app.example.com"},
		"Access-Control-Allow-Methods":     {"GET, POST"},
		"Access-Control-Allow-Headers":     {"Authorization, Content-Type"},
		"Access-Control-Allow-Credentials": {"true"},
		"Access-Control-Max-Age":           {"900"},
	}
	l1.Observe("api.example.com", "/api/v3/post", "https://app.example.com", http.StatusNoContent, goodHdr)

	// Ignored observations: non-2xx, mismatched origin, null, wildcard+creds
	l1.Observe("api.example.com", "/api/v3/err", "https://app.example.com", http.StatusForbidden, goodHdr)
	l1.Observe("api.example.com", "/api/v3/mismatch", "https://other.example.com", http.StatusNoContent, goodHdr)
	l1.Observe("api.example.com", "/api/v3/null", "https://app.example.com", http.StatusNoContent, http.Header{
		"Access-Control-Allow-Origin": {"null"},
	})
	l1.Observe("api.example.com", "/api/v3/wc-creds", "https://app.example.com", http.StatusNoContent, http.Header{
		"Access-Control-Allow-Origin":      {"*"},
		"Access-Control-Allow-Credentials": {"true"},
	})
	// Invalid/oversized prefixes and wildcard methods are ignored/filtered
	l1.Observe("api.example.com", "/bad path/with space/item", "https://app.example.com", http.StatusNoContent, goodHdr)
	l1.Observe("api.example.com", "/bad\\slash/item/a", "https://app.example.com", http.StatusNoContent, goodHdr)
	l1.Observe("api.example.com", "/"+strings.Repeat("a", maxLearnedPrefixLen+10)+"/b/c", "https://app.example.com", http.StatusNoContent, goodHdr)
	l1.Observe("api.example.com", "/api/v3/wc-method", "https://app.example.com", http.StatusNoContent, http.Header{
		"Access-Control-Allow-Origin":      {"https://app.example.com"},
		"Access-Control-Allow-Methods":     {"*, GET"},
		"Access-Control-Allow-Credentials": {"true"},
	})

	obs1 := l1.List("api.example.com")
	if len(obs1) != 1 {
		t.Fatalf("expected 1 valid observation, got %d: %+v", len(obs1), obs1)
	}
	for _, m := range obs1[0].AllowMethods {
		if m == "*" {
			t.Fatalf("wildcard method '*' must not be learned: %+v", obs1[0].AllowMethods)
		}
	}
	if obs1[0].PathPrefix != "/api/v3/" || obs1[0].Hits != 2 || obs1[0].MaxAgeSeconds != 900 || !obs1[0].AllowCredentials {
		t.Fatalf("unexpected obs1: %+v", obs1[0])
	}

	// MergeObservations and BakeObservationsIntoPolicy skip invalid prefixes defensively
	badObs := []LearnedObservation{
		{PathPrefix: "/bad prefix/", AllowOrigins: []string{"https://app.example.com"}, AllowMethods: []string{"GET"}},
		{PathPrefix: "/" + strings.Repeat("x", maxLearnedPrefixLen+1) + "/", AllowOrigins: []string{"https://app.example.com"}, AllowMethods: []string{"GET"}},
	}
	if m := MergeObservations(badObs); len(m) != 0 {
		t.Fatalf("expected invalid prefixes skipped by MergeObservations, got %+v", m)
	}
	if _, cnt, err := BakeObservationsIntoPolicy(nil, badObs, nil, true); err != nil || cnt != 0 {
		t.Fatalf("expected invalid prefixes skipped by BakeObservationsIntoPolicy, got count=%d err=%v", cnt, err)
	}

	// Second node observation + MergeObservations
	l2 := NewLearner("edge-b")
	l2.nowFunc = func() time.Time { return now.Add(10 * time.Second) }
	hdr2 := http.Header{
		"Access-Control-Allow-Origin":      {"https://web.example.com"},
		"Access-Control-Allow-Methods":     {"DELETE"},
		"Access-Control-Allow-Headers":     {"X-Trace"},
		"Access-Control-Allow-Credentials": {"true"},
		"Access-Control-Max-Age":           {"1200"},
	}
	l2.Observe("api.example.com", "/api/v3/comment", "https://web.example.com", http.StatusOK, hdr2)
	obs2 := l2.List("api.example.com")

	merged := MergeObservations(obs1, obs2)
	if len(merged) != 1 {
		t.Fatalf("expected 1 merged observation, got %d", len(merged))
	}
	if merged[0].Hits != 3 || merged[0].MaxAgeSeconds != 1200 || len(merged[0].NodeIDs) != 2 || len(merged[0].AllowOrigins) != 2 {
		t.Fatalf("unexpected merged obs: %+v", merged[0])
	}

	// Bake into policy
	baked, count, err := BakeObservationsIntoPolicy(&pb.DomainCORSPolicy{LearningMode: true}, merged, nil, true)
	if err != nil {
		t.Fatalf("BakeObservationsIntoPolicy error: %v", err)
	}
	if count != 1 || !baked.Enabled || baked.LearningMode || len(baked.Rules) != 1 {
		t.Fatalf("unexpected baked policy (count=%d): %+v", count, baked)
	}
	r := baked.Rules[0]
	if r.PathPrefix != "/api/v3/" || !r.HandlePreflight || !r.InjectOnEdgeErrors || !r.AllowCredentials {
		t.Fatalf("unexpected baked rule: %+v", r)
	}

	// Selective prefix filter skips unmatched prefix
	_, skippedCount, err := BakeObservationsIntoPolicy(nil, merged, []string{"/other/"}, true)
	if err != nil || skippedCount != 0 {
		t.Fatalf("expected 0 baked for unmatched prefix, got count=%d err=%v", skippedCount, err)
	}

	// Cap eviction on domains and buckets
	ev := NewLearner("edge-cap")
	tUnix := int64(1700000000)
	ev.nowFunc = func() time.Time { tUnix++; return time.Unix(tUnix, 0) }
	for i := 0; i < maxLearnedDomains+5; i++ {
		dom := "d" + string(rune('a'+(i%26))) + "-" + time.Unix(int64(i), 0).UTC().Format("150405") + ".example.com"
		ev.Observe(dom, "/api/v1/item", "https://app.example.com", http.StatusOK, http.Header{
			"Access-Control-Allow-Origin": {"https://app.example.com"},
		})
	}
	if len(ev.domains) > maxLearnedDomains {
		t.Fatalf("domains exceeded cap: %d > %d", len(ev.domains), maxLearnedDomains)
	}

	ev.Clear("api.example.com")
	l1.Clear("api.example.com")
	if got := l1.List("api.example.com"); len(got) != 0 {
		t.Fatalf("expected cleared observations, got %+v", got)
	}
}

type fakeHijackFlushWriter struct {
	http.ResponseWriter
	hijacked bool
	flushed  bool
}

func (f *fakeHijackFlushWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	f.hijacked = true
	return nil, nil, nil
}

func (f *fakeHijackFlushWriter) Flush() {
	f.flushed = true
}

// nonHijackingUnwrapWrapper intentionally implements neither http.Hijacker
// nor http.Flusher, exposing the underlying writer solely via Unwrap().
type nonHijackingUnwrapWrapper struct {
	inner http.ResponseWriter
}

func (w *nonHijackingUnwrapWrapper) Header() http.Header         { return w.inner.Header() }
func (w *nonHijackingUnwrapWrapper) Write(p []byte) (int, error) { return w.inner.Write(p) }
func (w *nonHijackingUnwrapWrapper) WriteHeader(code int)        { w.inner.WriteHeader(code) }
func (w *nonHijackingUnwrapWrapper) Unwrap() http.ResponseWriter { return w.inner }

func TestMiddleware_UpgradeBypassesCORSResponseWriter(t *testing.T) {
	policy := &pb.DomainCORSPolicy{
		Enabled:      true,
		LearningMode: true,
		Rules: []*pb.CORSRule{
			{
				Id:                 "ws",
				PathPrefix:         "/",
				AllowOrigins:       []string{"https://app.example.com"},
				AllowMethods:       []string{"GET"},
				HandlePreflight:    true,
				InjectOnEdgeErrors: true,
			},
		},
	}

	raw := &fakeHijackFlushWriter{ResponseWriter: httptest.NewRecorder()}
	var received http.ResponseWriter
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received = w
		w.WriteHeader(http.StatusSwitchingProtocols)
	})

	mw := NewMiddleware(staticPolicyProvider{domain: "api.example.com", policy: policy}, NewLearner("edge-a"))
	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/ws", nil)
	req.Host = "api.example.com"
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")

	mw.Wrap(next).ServeHTTP(raw, req)
	if received != raw {
		t.Fatalf("upgrade request was wrapped (%T), want raw writer %T", received, raw)
	}
}

func TestCORSResponseWriter_HijackAndFlushUnwrapChain(t *testing.T) {
	base := &fakeHijackFlushWriter{ResponseWriter: httptest.NewRecorder()}
	wrapped := &nonHijackingUnwrapWrapper{inner: base}
	cw := &corsResponseWriter{ResponseWriter: wrapped}

	if _, _, err := cw.Hijack(); err != nil {
		t.Fatalf("Hijack() unexpected error: %v", err)
	}
	if !base.hijacked {
		t.Fatal("expected Hijack() to traverse Unwrap() to base writer")
	}

	cw.Flush()
	if !base.flushed {
		t.Fatal("expected Flush() to traverse Unwrap() to base writer")
	}
}
