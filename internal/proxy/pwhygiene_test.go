package proxy

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
)

func TestPasswordHygieneMiddleware_AllEndpoints(t *testing.T) {
	pwnedPW := "cobalt-pwned-proxy-8821"
	sum := sha1.Sum([]byte(pwnedPW))
	fullHex := strings.ToUpper(hex.EncodeToString(sum[:]))
	pfx, sfx := fullHex[:5], fullHex[5:]

	var hibpHits atomic.Int32
	hibpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hibpHits.Add(1)
		if r.Header.Get("Add-Padding") != "true" {
			t.Errorf("missing Add-Padding: true header")
		}
		if strings.TrimPrefix(r.URL.Path, "/range/") == pfx {
			_, _ = w.Write([]byte(sfx + ":15\n00000000000000000000000000000000000:0\n"))
			return
		}
		_, _ = w.Write([]byte("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n"))
	}))
	defer hibpSrv.Close()

	hibpClient := pwstrength.NewHIBPClient(pwstrength.WithHIBPBaseURL(hibpSrv.URL + "/range/"))
	st := config.NewStore()
	st.SetDomain(&pb.DomainConfig{
		Domain: "app.example.com",
		PasswordConfig: &pb.DomainPasswordConfig{
			Enabled:              true,
			CheckBreachedOffline: true,
			VerifySecret:         "super-secret-verify-key-123456",
			Policy: &pb.HaloPasswordPolicy{
				MinLength:         12,
				MinStrength:       3,
				CheckHibp:         true,
				HibpMinCount:      1,
				RejectUserContext: true,
			},
		},
	})
	st.SetHaloRealm(&pb.HaloRealm{
		Id: "realm-halo",
		AuthPolicy: &pb.HaloAuthPolicy{
			CheckBreachedPasswords: true,
			PasswordPolicy: &pb.HaloPasswordPolicy{
				MinLength:   14,
				MinStrength: 4,
			},
		},
	})
	st.SetDomain(&pb.DomainConfig{
		Domain: "halo.example.com",
		Halo: &pb.HaloConfig{
			Enabled: true,
			RealmId: "realm-halo",
		},
	})
	st.SetDomain(&pb.DomainConfig{
		Domain: "plain.example.com",
	})
	st.SetDomain(&pb.DomainConfig{
		Domain: "exampleonion12345678901234567890123456789012345678901234.onion",
	})

	mw := PasswordHygieneMiddleware(st, hibpClient, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))

	// 1. Unknown host returns 404 on all 4 endpoints.
	for _, path := range []string{EndpointPWMeterJS, EndpointPWPolicy, EndpointPWVerify, EndpointHIBPRangePrefix + pfx} {
		method := http.MethodGet
		if path == EndpointPWVerify {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "https://unknown.example.net"+path, nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unknown host %s %s = %d, want 404", method, path, rec.Code)
		}
	}

	// 2. Non-hygiene path passes through untouched.
	reqPass := httptest.NewRequest(http.MethodGet, "https://app.example.com/hello", nil)
	recPass := httptest.NewRecorder()
	mw.ServeHTTP(recPass, reqPass)
	if recPass.Code != http.StatusTeapot {
		t.Fatalf("pass-through path = %d, want 418", recPass.Code)
	}

	// 3. GET /.edge/pw-meter.js on non-Halo domain & Tor .onion.
	for _, host := range []string{"app.example.com", "plain.example.com", "exampleonion12345678901234567890123456789012345678901234.onion"} {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+EndpointPWMeterJS, nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/javascript; charset=utf-8" || rec.Body.Len() == 0 {
			t.Fatalf("pw-meter.js on %s = %d ct=%q len=%d", host, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
	}

	// 4. GET /.edge/pw-policy returns domain policy without leaking verify_secret, falls back to Halo realm & default.
	reqPol := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointPWPolicy, nil)
	recPol := httptest.NewRecorder()
	mw.ServeHTTP(recPol, reqPol)
	if recPol.Code != http.StatusOK || strings.Contains(recPol.Body.String(), "super-secret-verify-key") {
		t.Fatalf("pw-policy = %d body=%s", recPol.Code, recPol.Body.String())
	}
	var polResp struct {
		Policy       pwstrength.Policy `json:"policy"`
		HIBPRangeURL string            `json:"hibp_range_url"`
	}
	if err := json.Unmarshal(recPol.Body.Bytes(), &polResp); err != nil || polResp.Policy.MinLength != 12 || !polResp.Policy.CheckHIBP || polResp.HIBPRangeURL != EndpointHIBPRangePrefix {
		t.Fatalf("unexpected pw-policy JSON: %s", recPol.Body.String())
	}

	// Halo fallback.
	reqHaloPol := httptest.NewRequest(http.MethodGet, "https://halo.example.com"+EndpointPWPolicy, nil)
	recHaloPol := httptest.NewRecorder()
	mw.ServeHTTP(recHaloPol, reqHaloPol)
	var haloResp struct {
		Policy pwstrength.Policy `json:"policy"`
	}
	if err := json.Unmarshal(recHaloPol.Body.Bytes(), &haloResp); err != nil || haloResp.Policy.MinLength != 14 || haloResp.Policy.MinStrength != 4 {
		t.Fatalf("expected Halo realm fallback policy (14/4), got %s", recHaloPol.Body.String())
	}

	// 5. GET /.edge/hibp-range/{5-hex}: 400 on bad prefix, 200 + ETag + 304 + cache hit on valid prefix.
	for _, bad := range []string{"abcd", "abcdef", "ab/cd", "zzzzz"} {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointHIBPRangePrefix+bad, nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("hibp-range bad prefix %q = %d, want 400", bad, rec.Code)
		}
	}
	reqR1 := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointHIBPRangePrefix+strings.ToLower(pfx), nil)
	recR1 := httptest.NewRecorder()
	mw.ServeHTTP(recR1, reqR1)
	if recR1.Code != http.StatusOK || !strings.Contains(recR1.Body.String(), sfx+":15") {
		t.Fatalf("hibp-range = %d body=%q", recR1.Code, recR1.Body.String())
	}
	etag := recR1.Header().Get("ETag")
	if etag == "" || recR1.Header().Get("Cache-Control") != "public, max-age=86400" {
		t.Fatalf("hibp-range missing ETag/Cache-Control: %v", recR1.Header())
	}
	reqR2 := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointHIBPRangePrefix+pfx, nil)
	reqR2.Header.Set("If-None-Match", etag)
	recR2 := httptest.NewRecorder()
	mw.ServeHTTP(recR2, reqR2)
	if recR2.Code != http.StatusNotModified || hibpHits.Load() != 1 {
		t.Fatalf("expected 304 cache hit (hits=1), got %d hits=%d", recR2.Code, hibpHits.Load())
	}

	// Rate limit triggers 429 + Retry-After: 60 after burst=20.
	var got429 bool
	for i := 0; i < 25; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointHIBPRangePrefix+pfx, nil)
		req.RemoteAddr = "198.51.100.42:12345"
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			if rec.Header().Get("Retry-After") != "60" {
				t.Fatalf("expected Retry-After: 60, got %q", rec.Header().Get("Retry-After"))
			}
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected hibp-range rate limiter to return 429")
	}

	// 6. POST /.edge/pw-verify: 404 when disabled, 405 on GET, 401 missing, 403 wrong, 200 Bearer & X-Flaron-PW-Secret, no-store.
	reqDis := httptest.NewRequest(http.MethodPost, "https://plain.example.com"+EndpointPWVerify, strings.NewReader(`{"password":"x"}`))
	recDis := httptest.NewRecorder()
	mw.ServeHTTP(recDis, reqDis)
	if recDis.Code != http.StatusNotFound {
		t.Fatalf("pw-verify disabled domain = %d, want 404", recDis.Code)
	}
	reqGet := httptest.NewRequest(http.MethodGet, "https://app.example.com"+EndpointPWVerify, nil)
	recGet := httptest.NewRecorder()
	mw.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("pw-verify GET = %d, want 405", recGet.Code)
	}
	reqNoAuth := httptest.NewRequest(http.MethodPost, "https://app.example.com"+EndpointPWVerify, strings.NewReader(`{"password":"test"}`))
	recNoAuth := httptest.NewRecorder()
	mw.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized || recNoAuth.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("pw-verify missing secret = %d cc=%q", recNoAuth.Code, recNoAuth.Header().Get("Cache-Control"))
	}
	reqBad := httptest.NewRequest(http.MethodPost, "https://app.example.com"+EndpointPWVerify, strings.NewReader(`{"password":"test"}`))
	reqBad.Header.Set("Authorization", "Bearer wrong")
	recBad := httptest.NewRecorder()
	mw.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("pw-verify wrong secret = %d, want 403", recBad.Code)
	}

	reqOK1 := httptest.NewRequest(http.MethodPost, "https://app.example.com"+EndpointPWVerify, strings.NewReader(`{"password":"`+pwnedPW+`","user_inputs":["alice"]}`))
	reqOK1.Header.Set("Authorization", "Bearer super-secret-verify-key-123456")
	recOK1 := httptest.NewRecorder()
	mw.ServeHTTP(recOK1, reqOK1)
	var v1 pwstrength.VerifyResult
	if recOK1.Code != http.StatusOK || json.Unmarshal(recOK1.Body.Bytes(), &v1) != nil || v1.Valid || !v1.HIBPBreached || v1.HIBPCount != 15 {
		t.Fatalf("pw-verify breached Bearer = %d %s", recOK1.Code, recOK1.Body.String())
	}

	reqOK2 := httptest.NewRequest(http.MethodPost, "https://app.example.com"+EndpointPWVerify, strings.NewReader(`{"password":"cobalt-timber-quartz-lantern-74","user_inputs":["alice"]}`))
	reqOK2.Header.Set("X-Flaron-PW-Secret", "super-secret-verify-key-123456")
	recOK2 := httptest.NewRecorder()
	mw.ServeHTTP(recOK2, reqOK2)
	var v2 pwstrength.VerifyResult
	if recOK2.Code != http.StatusOK || json.Unmarshal(recOK2.Body.Bytes(), &v2) != nil || !v2.Valid || v2.HIBPBreached || v2.Score < 3 {
		t.Fatalf("pw-verify strong X-Flaron-PW-Secret = %d %s", recOK2.Code, recOK2.Body.String())
	}

	// Rate limit applies BEFORE secret verification so repeated wrong secrets hit 429 + Retry-After: 60.
	var gotVerify429 bool
	for i := 0; i < 35; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://app.example.com"+EndpointPWVerify, strings.NewReader(`{"password":"test"}`))
		req.RemoteAddr = "198.51.100.99:54321"
		req.Header.Set("Authorization", "Bearer wrong-secret")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			if rec.Header().Get("Retry-After") != "60" {
				t.Fatalf("expected Retry-After: 60 on pw-verify 429, got %q", rec.Header().Get("Retry-After"))
			}
			gotVerify429 = true
			break
		}
	}
	if !gotVerify429 {
		t.Fatal("expected pw-verify rate limiter to throttle repeated wrong secrets with 429")
	}
}
