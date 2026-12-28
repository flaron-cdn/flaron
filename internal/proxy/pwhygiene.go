package proxy

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
)

const (
	// EndpointPWMeterJS serves the embedded progressive-enhancement password meter script.
	EndpointPWMeterJS = "/.edge/pw-meter.js"
	// EndpointHIBPRangePrefix proxies k-anonymity SHA-1 prefix lookups (5 hex chars).
	EndpointHIBPRangePrefix = "/.edge/hibp-range/"
	// EndpointPWPolicy returns the effective non-secret password policy JSON for a domain.
	EndpointPWPolicy = "/.edge/pw-policy"
	// EndpointPWVerify evaluates a candidate password server-side using a domain verify_secret.
	EndpointPWVerify = "/.edge/pw-verify"

	maxPWVerifyBodyBytes = 8 * 1024
	pwRateLimitMaxKeys   = 16384
)

type pwTokenBucket struct {
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

type pwRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*pwTokenBucket
	rate    float64 // tokens per second
	burst   float64
}

func newPWRateLimiter(perMin, burst int) *pwRateLimiter {
	return &pwRateLimiter{
		buckets: make(map[string]*pwTokenBucket),
		rate:    float64(perMin) / 60.0,
		burst:   float64(burst),
	}
}

func (l *pwRateLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) >= pwRateLimitMaxKeys {
		cutoff := now.Add(-5 * time.Minute)
		for k, b := range l.buckets {
			if b.lastSeen.Before(cutoff) {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= pwRateLimitMaxKeys {
			var oldestKey string
			var oldestAt time.Time
			for k, b := range l.buckets {
				if oldestKey == "" || b.lastSeen.Before(oldestAt) {
					oldestKey = k
					oldestAt = b.lastSeen
				}
			}
			if oldestKey != "" {
				delete(l.buckets, oldestKey)
			}
		}
	}

	b, ok := l.buckets[ip]
	if !ok {
		l.buckets[ip] = &pwTokenBucket{tokens: l.burst - 1, lastRef: now, lastSeen: now}
		return true
	}
	elapsed := now.Sub(b.lastRef).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.lastRef = now
	}
	b.lastSeen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type pwVerifyRequest struct {
	Password   string   `json:"password"`
	UserInputs []string `json:"user_inputs,omitempty"`
}

// PasswordHygieneMiddleware intercepts flat /.edge/pw-* and /.edge/hibp-range/*
// endpoints on configured domains inside SovereigntyMiddleware and before
// WAF/Halo/Shield so any app (Halo or non-Halo) can reuse Flaron's password
// policy, k-anonymity HIBP proxy, meter script, and server-side verifier.
func PasswordHygieneMiddleware(store *config.Store, hibp *pwstrength.HIBPClient, next http.Handler) http.Handler {
	if hibp == nil {
		hibp = pwstrength.NewHIBPClient()
	}
	hibpLimiter := newPWRateLimiter(60, 20)
	verifyLimiter := newPWRateLimiter(120, 30)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		isMeter := p == EndpointPWMeterJS
		isPolicy := p == EndpointPWPolicy
		isVerify := p == EndpointPWVerify
		isHIBP := strings.HasPrefix(p, EndpointHIBPRangePrefix)
		if !isMeter && !isPolicy && !isVerify && !isHIBP {
			next.ServeHTTP(w, r)
			return
		}

		host := myhttp.NormalizeHost(r.Host)
		var dom *pb.DomainConfig
		if store != nil {
			var ok bool
			dom, ok = store.LookupDomainWithWildcard(host)
			if !ok {
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
		}

		switch {
		case isMeter:
			handlePWMeterJS(w, r)
		case isHIBP:
			handleHIBPRangeProxy(w, r, hibp, hibpLimiter, strings.TrimPrefix(p, EndpointHIBPRangePrefix))
		case isPolicy:
			handlePWPolicy(w, r, store, dom)
		case isVerify:
			handlePWVerify(w, r, hibp, verifyLimiter, dom)
		}
	})
}

func handlePWMeterJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(pwstrength.MeterJS())
	}
}

func handleHIBPRangeProxy(w http.ResponseWriter, r *http.Request, hibp *pwstrength.HIBPClient, rl *pwRateLimiter, prefix string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !isStrictHex5(prefix) {
		http.Error(w, "invalid prefix: expected 5 hex characters", http.StatusBadRequest)
		return
	}
	if !rl.allow(pwClientIP(r), time.Now()) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}
	body, err := hibp.FetchRangeRaw(r.Context(), prefix)
	if err != nil {
		http.Error(w, "upstream breach lookup unavailable", http.StatusBadGateway)
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", etag)
	if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

func resolveEffectiveDomainPolicy(store *config.Store, dom *pb.DomainConfig) pwstrength.Policy {
	if dom != nil && dom.PasswordConfig != nil && dom.PasswordConfig.Enabled {
		return pwstrength.PolicyFromDomainConfig(dom.PasswordConfig)
	}
	if store != nil && dom != nil && dom.Halo != nil && dom.Halo.Enabled && dom.Halo.RealmId != "" {
		if realm, ok := store.GetHaloRealm(dom.Halo.RealmId); ok && realm != nil {
			return pwstrength.PolicyFromProto(realm.AuthPolicy)
		}
	}
	return pwstrength.PolicyFromProto(nil)
}

func handlePWPolicy(w http.ResponseWriter, r *http.Request, store *config.Store, dom *pb.DomainConfig) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	pol := resolveEffectiveDomainPolicy(store, dom)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"policy":         pol,
			"summary":        pwstrength.PolicySummary(pol),
			"hibp_range_url": EndpointHIBPRangePrefix,
		})
	}
}

func handlePWVerify(w http.ResponseWriter, r *http.Request, hibp *pwstrength.HIBPClient, rl *pwRateLimiter, dom *pb.DomainConfig) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePWJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if dom == nil || dom.PasswordConfig == nil || !dom.PasswordConfig.Enabled || strings.TrimSpace(dom.PasswordConfig.VerifySecret) == "" {
		writePWJSON(w, http.StatusNotFound, map[string]string{"error": "password verification endpoint not enabled"})
		return
	}
	if !rl.allow(pwClientIP(r), time.Now()) {
		w.Header().Set("Retry-After", "60")
		writePWJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many verification requests"})
		return
	}
	expected := strings.TrimSpace(dom.PasswordConfig.VerifySecret)
	provided := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		provided = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	} else if auth != "" && strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		provided = strings.TrimSpace(auth[7:])
	}
	if provided == "" {
		provided = strings.TrimSpace(r.Header.Get("X-Flaron-PW-Secret"))
	}
	if provided == "" {
		writePWJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing verification secret"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		writePWJSON(w, http.StatusForbidden, map[string]string{"error": "invalid verification secret"})
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPWVerifyBodyBytes+1))
	if err != nil || len(raw) > maxPWVerifyBodyBytes {
		writePWJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	var req pwVerifyRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writePWJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	pol := pwstrength.PolicyFromDomainConfig(dom.PasswordConfig)
	res := pwstrength.EvaluateDetailed(r.Context(), req.Password, pol, req.UserInputs, hibp)
	writePWJSON(w, http.StatusOK, res)
}

func writePWJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func pwClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func isStrictHex5(s string) bool {
	if len(s) != 5 {
		return false
	}
	for i := 0; i < 5; i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}
