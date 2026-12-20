package shield

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

const maxVerifySessionBodyBytes = 8 * 1024 // 8 KiB

type verifySessionRequest struct {
	Token string `json:"token"`
	Rule  string `json:"rule,omitempty"`
}

type verifySessionResponse struct {
	Authenticated bool   `json:"authenticated"`
	Rule          string `json:"rule,omitempty"`
	Error         string `json:"error,omitempty"`
}

// AuthenticateRequest determines whether the incoming request carries a verified
// authenticated session. Fast path checks the HMAC-signed edge auth cookie with zero
// origin calls. Otherwise, credentials matching configured AuthVerifierRules are
// extracted and verified against the origin (with LRU+TTL caching & singleflight).
//
// When a browser cookie session is freshly verified against origin on a GET/HEAD request,
// a signed edge auth cookie is set on w so subsequent requests take the zero-cost fast path.
func (s *Shield) AuthenticateRequest(w http.ResponseWriter, r *http.Request, host, clientIP string, cfg *DomainShieldConfig) AuthState {
	if cfg == nil || !cfg.Auth.Enabled {
		return AuthState{}
	}

	cookieName := cfg.Auth.CookieName
	if cookieName == "" {
		cookieName = DefaultAuthCookieName
	}

	// 1. Zero-cost fast path: verify signed edge auth cookie.
	if s.signer != nil {
		if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
			if claims, err := s.signer.VerifyAuthCookie(c.Value, host, s.now()); err == nil {
				return AuthState{
					Authenticated: true,
					Source:        "cookie",
					RuleName:      claims.RuleName,
					SubjectHash:   claims.SubjectHash,
				}
			}
		}
	}

	if s.verifier == nil || len(cfg.Auth.Rules) == 0 {
		return AuthState{}
	}

	// 2. Origin-verified path: extract credentials per declarative AuthVerifierRule.
	creds := ExtractCredentials(r, cfg.Auth.Rules)
	for _, cred := range creds {
		valid, err := s.verifier.Verify(
			r.Context(),
			host,
			clientIP,
			cred,
			cfg.Auth.CacheTTL,
			cfg.Auth.NegativeCacheTTL,
		)
		if err != nil {
			s.logger.Debug("shield auth verify error",
				"domain", host,
				"rule", cred.Rule.Name,
				"source", cred.Source,
				"error", err,
			)
			continue
		}
		if valid {
			subHash := SubjectHash(host, cred.Token)
			// Upgrade verified browser cookie sessions into a signed edge auth cookie
			// so subsequent navigations take the zero-origin fast path.
			if s.signer != nil && cred.Source == "origin_cookie" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				signed := s.signer.SignAuthCookie(host, subHash, cred.Rule.Name, s.now(), cfg.Auth.SessionTTL)
				SetSignedCookie(w, cookieName, signed, int(cfg.Auth.SessionTTL.Seconds()))
			}
			return AuthState{
				Authenticated: true,
				Source:        cred.Source,
				RuleName:      cred.Rule.Name,
				SubjectHash:   subHash,
			}
		}
	}

	return AuthState{}
}

// handleVerifySession implements the built-in /.edge/verify-session endpoint (zero sidecar).
//   - POST: accepts {"token":"...","rule":"optional"} from same-origin SPA clients, verifies
//     the token against matching AuthVerifierRules on the origin, and sets the signed auth cookie.
//   - DELETE: clears the signed auth cookie.
func (s *Shield) handleVerifySession(w http.ResponseWriter, r *http.Request, host, clientIP string, cfg *DomainShieldConfig) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	cookieName := DefaultAuthCookieName
	if cfg != nil && cfg.Auth.CookieName != "" {
		cookieName = cfg.Auth.CookieName
	}

	if r.Method == http.MethodDelete {
		if !isSameOriginRequest(r, host) {
			writeShieldJSON(w, http.StatusForbidden, verifySessionResponse{Authenticated: false, Error: "cross_origin_forbidden"})
			return
		}
		ClearSignedCookie(w, cookieName)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, DELETE")
		writeShieldJSON(w, http.StatusMethodNotAllowed, verifySessionResponse{Authenticated: false, Error: "method_not_allowed"})
		return
	}

	if !isSameOriginRequest(r, host) {
		writeShieldJSON(w, http.StatusForbidden, verifySessionResponse{Authenticated: false, Error: "cross_origin_forbidden"})
		return
	}

	if cfg == nil || !cfg.Auth.Enabled || s.verifier == nil || len(cfg.Auth.Rules) == 0 {
		writeShieldJSON(w, http.StatusNotFound, verifySessionResponse{Authenticated: false, Error: "auth_verification_not_configured"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxVerifySessionBodyBytes)
	var req verifySessionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeShieldJSON(w, http.StatusBadRequest, verifySessionResponse{Authenticated: false, Error: "invalid_json"})
		return
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		writeShieldJSON(w, http.StatusBadRequest, verifySessionResponse{Authenticated: false, Error: "token_required"})
		return
	}
	if strings.ContainsAny(token, ";\r\n\x00") {
		writeShieldJSON(w, http.StatusBadRequest, verifySessionResponse{Authenticated: false, Error: "invalid_token"})
		return
	}

	candidates := selectSessionRules(cfg.Auth.Rules, strings.TrimSpace(req.Rule))
	if len(candidates) == 0 {
		writeShieldJSON(w, http.StatusBadRequest, verifySessionResponse{Authenticated: false, Error: "unknown_rule"})
		return
	}

	var throttled bool
	for _, rule := range candidates {
		valid, err := s.verifier.Verify(
			r.Context(),
			host,
			clientIP,
			ExtractedCredential{
				Rule:   rule,
				Token:  token,
				Source: "verify_session",
			},
			cfg.Auth.CacheTTL,
			cfg.Auth.NegativeCacheTTL,
		)
		if err == ErrVerifyRateLimited {
			throttled = true
			continue
		}
		if err != nil {
			s.logger.Debug("verify-session origin error",
				"domain", host,
				"rule", rule.Name,
				"error", err,
			)
			continue
		}
		if valid {
			subHash := SubjectHash(host, token)
			if s.signer != nil {
				signed := s.signer.SignAuthCookie(host, subHash, rule.Name, s.now(), cfg.Auth.SessionTTL)
				SetSignedCookie(w, cookieName, signed, int(cfg.Auth.SessionTTL.Seconds()))
			}
			s.recordDecision(host, "verify_session", "ok")
			writeShieldJSON(w, http.StatusOK, verifySessionResponse{
				Authenticated: true,
				Rule:          rule.Name,
			})
			return
		}
	}

	if throttled {
		s.recordDecision(host, "verify_session", "throttled")
		w.Header().Set("Retry-After", "60")
		writeShieldJSON(w, http.StatusTooManyRequests, verifySessionResponse{
			Authenticated: false,
			Error:         "too_many_attempts",
		})
		return
	}

	s.recordDecision(host, "verify_session", "invalid")
	writeShieldJSON(w, http.StatusUnauthorized, verifySessionResponse{
		Authenticated: false,
		Error:         "invalid_session",
	})
}

func selectSessionRules(rules []AuthVerifierRule, ruleName string) []AuthVerifierRule {
	if ruleName != "" {
		for _, r := range rules {
			if r.Name == ruleName {
				if r.CredentialPlacement == PlacementForwardCookies {
					return nil
				}
				return []AuthVerifierRule{r}
			}
		}
		return nil
	}
	// Prefer rules explicitly declaring a localStorage key; fall back to all token-capable rules.
	var lsRules []AuthVerifierRule
	var otherRules []AuthVerifierRule
	for _, r := range rules {
		if r.CredentialPlacement == PlacementForwardCookies {
			continue
		}
		if r.LocalStorageKey != "" {
			lsRules = append(lsRules, r)
		} else {
			otherRules = append(otherRules, r)
		}
	}
	if len(lsRules) > 0 {
		return lsRules
	}
	return otherRules
}

func isSameOriginRequest(r *http.Request, host string) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	if r.TLS != nil && u.Scheme != "https" {
		return false
	}
	return strings.EqualFold(u.Hostname(), strings.ToLower(host))
}

func writeShieldJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
