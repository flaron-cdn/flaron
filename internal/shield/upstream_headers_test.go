package shield

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func solveTestChallenge(t *testing.T, challengeHex string, difficulty uint8) string {
	t.Helper()
	nonce, err := hex.DecodeString(challengeHex)
	if err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	buf := make([]byte, len(nonce)+8)
	copy(buf, nonce)
	for counter := uint64(0); counter < 1<<24; counter++ {
		for i := 0; i < 8; i++ {
			buf[len(nonce)+i] = byte(counter >> (8 * i))
		}
		sum := sha256.Sum256(buf)
		if LeadingZeroBits(sum[:]) >= int(difficulty) {
			return hex.EncodeToString(buf)
		}
	}
	t.Fatalf("failed to solve difficulty %d challenge", difficulty)
	return ""
}

func TestClearanceCookie_BackwardsCompatAndProvenanceMeta(t *testing.T) {
	signer := NewCookieSigner([]byte("test-cluster-secret-32-bytes-key!"))
	now := time.Unix(1_700_000_000, 0)

	// 1. Legacy 6-field cookie (SignClearanceCookie) verifies cleanly.
	legacy := signer.SignClearanceCookie("app.example.com", "firefox", "203.0.113.0/24", now, time.Hour)
	cLegacy, err := signer.VerifyClearanceCookie(legacy, "app.example.com", "firefox", "203.0.113.0/24", true, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifyClearanceCookie legacy: %v", err)
	}
	if cLegacy.Difficulty != 0 || cLegacy.HeadlessScore != 0 || len(cLegacy.HeadlessSignals) != 0 {
		t.Fatalf("expected zero metadata on legacy cookie, got %+v", cLegacy)
	}

	// 2. Extended 9-field cookie round-trips difficulty, headless score, and signals.
	ext := signer.SignClearanceCookieWithMeta("app.example.com", "chrome", "203.0.113.0/24", 20, 45, []string{"webdriver", "swiftshader"}, now, time.Hour)
	cExt, err := signer.VerifyClearanceCookie(ext, "app.example.com", "chrome", "203.0.113.0/24", true, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifyClearanceCookie extended: %v", err)
	}
	if cExt.Difficulty != 20 || cExt.HeadlessScore != 45 || len(cExt.HeadlessSignals) != 2 || cExt.HeadlessSignals[0] != "webdriver" {
		t.Fatalf("unexpected extended clearance claims: %+v", cExt)
	}
}

func TestShield_UpstreamAttributionHeaders_AndExemptCookieVerification(t *testing.T) {
	store := NewStore()
	store.SyncConfig(&DomainShieldConfig{
		Domain:              "app.example.com",
		Enabled:             true,
		Mode:                ModeEnforce,
		ExemptAPIFromPoW:    true,
		ExemptNonGetFromPoW: true,
		PoW: DomainPoWConfig{
			Enabled:       true,
			Difficulty:    8,
			MaxDifficulty: 12,
			CookieBinding: CookieBindSubnet,
			ClearanceTTL:  time.Hour,
		},
	})
	store.SyncConfig(&DomainShieldConfig{
		Domain:  "monitor.example.com",
		Enabled: true,
		Mode:    ModeMonitor,
		PoW: DomainPoWConfig{
			Enabled:       true,
			Difficulty:    8,
			CookieBinding: CookieBindNone,
			ClearanceTTL:  time.Hour,
		},
	})

	s := New(Config{
		Store:         store,
		ClusterSecret: []byte("test-cluster-secret-32-bytes-key!"),
	})

	var lastHeaders http.Header
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	})
	chain := s.IngressMiddleware(s.ChallengeMiddleware(origin))

	ua := "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"

	// 1. Obtain and solve a real PoW challenge with a suspicious signal (below drop threshold).
	mkReq := httptest.NewRequest(http.MethodPost, "https://app.example.com"+EndpointMakeChallenge, nil)
	mkReq.Host = "app.example.com"
	mkReq.RemoteAddr = "203.0.113.10:12345"
	mkReq.Header.Set("User-Agent", ua)
	mkRec := httptest.NewRecorder()
	chain.ServeHTTP(mkRec, mkReq)
	if mkRec.Code != http.StatusOK {
		t.Fatalf("make-challenge status=%d body=%s", mkRec.Code, mkRec.Body.String())
	}
	var payload ChallengePayload
	if err := json.Unmarshal(mkRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}
	sol := solveTestChallenge(t, payload.Challenge, payload.Difficulty)

	verifyBody, _ := json.Marshal(verifyChallengeRequest{
		Token:          sol,
		ChallengeToken: payload.ChallengeToken,
		Signals: &ClientPoWSignals{
			Webdriver: true,
			SolveMs:   150,
		},
	})
	vReq := httptest.NewRequest(http.MethodPost, "https://app.example.com"+EndpointVerifyChallenge, bytes.NewReader(verifyBody))
	vReq.Host = "app.example.com"
	vReq.RemoteAddr = "203.0.113.10:12345"
	vReq.Header.Set("User-Agent", ua)
	vRec := httptest.NewRecorder()
	chain.ServeHTTP(vRec, vReq)
	if vRec.Code != http.StatusOK {
		t.Fatalf("verify-challenge status=%d body=%s", vRec.Code, vRec.Body.String())
	}
	var clearanceCookie *http.Cookie
	for _, c := range vRec.Result().Cookies() {
		if c.Name == DefaultClearanceCookieName {
			clearanceCookie = c
		}
	}
	if clearanceCookie == nil {
		t.Fatal("expected clearance cookie after PoW verify")
	}

	// 2. PoW-exempt API POST WITH valid clearance cookie MUST stamp pow=pass + difficulty + headless score/signals!
	reqAPIWithCookie := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v3/user/register", nil)
	reqAPIWithCookie.Host = "app.example.com"
	reqAPIWithCookie.RemoteAddr = "203.0.113.10:54321"
	reqAPIWithCookie.Header.Set("User-Agent", ua)
	reqAPIWithCookie.AddCookie(clearanceCookie)
	recAPIWithCookie := httptest.NewRecorder()
	chain.ServeHTTP(recAPIWithCookie, reqAPIWithCookie)
	if recAPIWithCookie.Code != http.StatusOK {
		t.Fatalf("API POST with cookie status=%d", recAPIWithCookie.Code)
	}
	if got := lastHeaders.Get(HeaderShieldStatus); got != "pow=pass" {
		t.Fatalf("X-Flaron-Shield-Status = %q, want pow=pass", got)
	}
	if got := lastHeaders.Get(HeaderShieldDifficulty); got != "8" {
		t.Fatalf("X-Flaron-Shield-Difficulty = %q, want 8", got)
	}
	if got := lastHeaders.Get(HeaderHeadlessScore); got == "" || got == "0" {
		t.Fatalf("expected non-zero X-Flaron-Headless-Score for webdriver signal, got %q", got)
	}
	if got := lastHeaders.Get(HeaderHeadlessSignals); got == "" {
		t.Fatalf("expected non-empty X-Flaron-Headless-Signals, got %q", got)
	}

	// 3. Raw PoW-exempt API POST WITHOUT cookie (and with forged headers!) MUST scrub forged headers and stamp exempt=api!
	reqRawAPI := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v3/user/register", nil)
	reqRawAPI.Host = "app.example.com"
	reqRawAPI.RemoteAddr = "203.0.113.11:54321"
	reqRawAPI.Header.Set("User-Agent", ua)
	reqRawAPI.Header.Set(HeaderShieldStatus, "pow=pass")
	reqRawAPI.Header.Set(HeaderShieldDifficulty, "24")
	reqRawAPI.Header.Set(HeaderHeadlessScore, "0")
	reqRawAPI.Header.Set("X-Away-Challenge-Pow-Result", "pass")
	recRawAPI := httptest.NewRecorder()
	chain.ServeHTTP(recRawAPI, reqRawAPI)
	if recRawAPI.Code != http.StatusOK {
		t.Fatalf("raw API POST status=%d", recRawAPI.Code)
	}
	if got := lastHeaders.Get(HeaderShieldStatus); got != "exempt=api" {
		t.Fatalf("raw API POST X-Flaron-Shield-Status = %q, want exempt=api", got)
	}
	if got := lastHeaders.Get(HeaderShieldDifficulty); got != "" {
		t.Fatalf("forged X-Flaron-Shield-Difficulty leaked: %q", got)
	}
	if got := lastHeaders.Get("X-Away-Challenge-Pow-Result"); got != "" {
		t.Fatalf("forged X-Away-* leaked: %q", got)
	}

	// 4. Non-API POST without cookie stamps exempt=non_get.
	reqNonGet := httptest.NewRequest(http.MethodPost, "https://app.example.com/submit", nil)
	reqNonGet.Host = "app.example.com"
	reqNonGet.RemoteAddr = "203.0.113.12:54321"
	reqNonGet.Header.Set("User-Agent", ua)
	recNonGet := httptest.NewRecorder()
	chain.ServeHTTP(recNonGet, reqNonGet)
	if got := lastHeaders.Get(HeaderShieldStatus); got != "exempt=non_get" {
		t.Fatalf("non-GET POST X-Flaron-Shield-Status = %q, want exempt=non_get", got)
	}

	// 5. Monitor mode without cookie stamps monitor.
	reqMon := httptest.NewRequest(http.MethodGet, "https://monitor.example.com/", nil)
	reqMon.Host = "monitor.example.com"
	reqMon.RemoteAddr = "203.0.113.13:54321"
	reqMon.Header.Set("User-Agent", ua)
	recMon := httptest.NewRecorder()
	chain.ServeHTTP(recMon, reqMon)
	if recMon.Code != http.StatusOK {
		t.Fatalf("monitor GET status=%d", recMon.Code)
	}
	if got := lastHeaders.Get(HeaderShieldStatus); got != "monitor" {
		t.Fatalf("monitor GET X-Flaron-Shield-Status = %q, want monitor", got)
	}
}
