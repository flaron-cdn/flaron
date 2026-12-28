package halo

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/golang-jwt/jwt/v5"
	"github.com/oklog/ulid/v2"
)

const (
	oidcCodeTTL             = 60 * time.Second
	oidcConsentTTL          = 5 * time.Minute
	defaultAccessTokenTTL   = 300
	defaultRefreshTokenDays = 30
	maxOIDCTokenBodyBytes   = 32 * 1024
	maxOIDCAuthorizeBody    = 16 * 1024
	minSigningKeyLen        = 16

	oidcPurposeCode    = "halo-oidc-code-v1"
	oidcPurposeRefresh = "halo-oidc-refresh-v1"
	oidcPurposeConsent = "halo-oidc-consent-v1"
)

var supportedOIDCScopes = map[string]string{
	"openid":         "Confirm your identity and sign you in",
	"profile":        "View your username, display name, locale, and time zone",
	"email":          "View your email address and whether it is verified",
	"groups":         "View the groups you belong to",
	"roles":          "View the roles assigned to your account",
	"offline_access": "Stay signed in and refresh access without asking you again",
}

type oidcAuthCodePayload struct {
	JTI                 string   `json:"jti"`
	RealmID             string   `json:"realm_id"`
	ClientID            string   `json:"client_id"`
	UserID              string   `json:"user_id"`
	SessionEpoch        uint64   `json:"session_epoch"`
	RedirectURI         string   `json:"redirect_uri"`
	Scopes              []string `json:"scopes"`
	Nonce               string   `json:"nonce,omitempty"`
	CodeChallenge       string   `json:"code_challenge,omitempty"`
	CodeChallengeMethod string   `json:"code_challenge_method,omitempty"`
	AuthTime            int64    `json:"auth_time"`
	IssuedAt            int64    `json:"iat"`
	ExpiresAt           int64    `json:"exp"`
}

type oidcRefreshTokenPayload struct {
	JTI          string   `json:"jti"`
	RealmID      string   `json:"realm_id"`
	ClientID     string   `json:"client_id"`
	UserID       string   `json:"user_id"`
	SessionEpoch uint64   `json:"session_epoch"`
	Scopes       []string `json:"scopes"`
	AuthTime     int64    `json:"auth_time"`
	IssuedAt     int64    `json:"iat"`
	ExpiresAt    int64    `json:"exp"`
}

type oidcConsentPayload struct {
	RealmID             string   `json:"realm_id"`
	ClientID            string   `json:"client_id"`
	UserID              string   `json:"user_id"`
	SessionEpoch        uint64   `json:"session_epoch"`
	RedirectURI         string   `json:"redirect_uri"`
	Scopes              []string `json:"scopes"`
	State               string   `json:"state,omitempty"`
	Nonce               string   `json:"nonce,omitempty"`
	CodeChallenge       string   `json:"code_challenge,omitempty"`
	CodeChallengeMethod string   `json:"code_challenge_method,omitempty"`
	AuthTime            int64    `json:"auth_time"`
	ExpiresAt           int64    `json:"exp"`
}

type oidcDiscoveryDoc struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
	RevocationEndpoint                string   `json:"revocation_endpoint"`
	EndSessionEndpoint                string   `json:"end_session_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	ClaimsSupported                   []string `json:"claims_supported"`
}

type oidcTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func effectiveOIDCIssuer(r *http.Request, host string, cfg *pb.HaloConfig, realm *pb.HaloRealm) string {
	if realm != nil {
		if iss := strings.TrimSpace(realm.JwtIssuer); iss != "" {
			return iss
		}
	}
	scheme := "https"
	if isOnionHTTPRequest(r, cfg) {
		scheme = "http"
	}
	return scheme + "://" + host
}

func effectiveOIDCBaseURL(r *http.Request, host string, cfg *pb.HaloConfig, realm *pb.HaloRealm) string {
	iss := effectiveOIDCIssuer(r, host, cfg, realm)
	if strings.HasPrefix(iss, "https://") || strings.HasPrefix(iss, "http://") {
		return strings.TrimRight(iss, "/")
	}
	scheme := "https"
	if isOnionHTTPRequest(r, cfg) {
		scheme = "http"
	}
	return scheme + "://" + host
}

func oidcActiveAlgorithms(realm *pb.HaloRealm, nowUnix int64) []string {
	seen := make(map[string]struct{})
	var algs []string
	if realm != nil {
		for _, k := range realm.SigningKeys {
			if k == nil || len(k.PrivateKeyDer) == 0 {
				continue
			}
			if k.RetireAtUnix > 0 && k.RetireAtUnix <= nowUnix {
				continue
			}
			alg := strings.TrimSpace(k.Algorithm)
			if alg == "" {
				alg = JWTAlgES256
			}
			if _, ok := seen[alg]; !ok {
				seen[alg] = struct{}{}
				algs = append(algs, alg)
			}
		}
	}
	if len(algs) == 0 {
		return []string{JWTAlgES256}
	}
	return algs
}

func (m *Middleware) serveOIDCDiscovery(w http.ResponseWriter, r *http.Request, host string, cfg *pb.HaloConfig, realm *pb.HaloRealm) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error":"method not allowed"}`))
		return
	}

	now := m.timeFn()
	issuer := effectiveOIDCIssuer(r, host, cfg, realm)
	base := effectiveOIDCBaseURL(r, host, cfg, realm)

	doc := oidcDiscoveryDoc{
		Issuer:                issuer,
		AuthorizationEndpoint: base + EndpointOIDCAuthorize,
		TokenEndpoint:         base + EndpointOIDCToken,
		UserInfoEndpoint:      base + EndpointOIDCUserInfo,
		RevocationEndpoint:    base + EndpointOIDCRevoke,
		EndSessionEndpoint:    base + EndpointOIDCLogout,
		JWKSURI:               base + EndpointWellKnownJWKS,
		ResponseTypesSupported: []string{
			"code",
		},
		GrantTypesSupported: []string{
			"authorization_code",
			"refresh_token",
		},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: oidcActiveAlgorithms(realm, now.Unix()),
		ScopesSupported: []string{
			"openid",
			"profile",
			"email",
			"groups",
			"roles",
			"offline_access",
		},
		TokenEndpointAuthMethodsSupported: []string{
			"client_secret_basic",
			"client_secret_post",
			"none",
		},
		CodeChallengeMethodsSupported: []string{"S256"},
		ClaimsSupported: []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "at_hash",
			"preferred_username", "name", "given_name", "family_name",
			"email", "email_verified", "locale", "zoneinfo",
			"groups", "roles",
		},
	}

	body, err := json.Marshal(doc)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"failed to build discovery document"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

// --- AEAD Sealing (AES-256-GCM with domain separation & realm AAD) ---

func deriveOIDCAEADAKey(purpose, realmID string, signingKey []byte) ([]byte, error) {
	if len(signingKey) < minSigningKeyLen {
		return nil, errors.New("halo signing key too short for oidc encryption")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(purpose))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(realmID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(signingKey)
	sum := h.Sum(nil)
	return sum, nil
}

func sealOIDCPayload(purpose, realmID string, signingKey []byte, v any) (string, error) {
	key, err := deriveOIDCAEADAKey(purpose, realmID, signingKey)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("marshal oidc payload: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init gcm cipher: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate oidc nonce: %w", err)
	}
	aad := []byte(purpose + "\x00" + realmID)
	sealed := gcm.Seal(nonce, nonce, plain, aad)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openOIDCPayload(purpose, realmID string, signingKey []byte, token string, out any) error {
	if token == "" {
		return errors.New("empty oidc token")
	}
	key, err := deriveOIDCAEADAKey(purpose, realmID, signingKey)
	if err != nil {
		return err
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return errors.New("invalid oidc token encoding")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return errors.New("cipher initialization failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return errors.New("gcm initialization failed")
	}
	if len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return errors.New("oidc token too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	aad := []byte(purpose + "\x00" + realmID)
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return errors.New("invalid oidc token signature")
	}
	if err := json.Unmarshal(plain, out); err != nil {
		return errors.New("malformed oidc token payload")
	}
	return nil
}

// --- Authorize Endpoint ---

func (m *Middleware) handleOIDCAuthorize(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if rc == nil || rc.Realm == nil || rc.Config == nil {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "oidc realm not configured"})
		return
	}
	if r.Method == http.MethodPost {
		m.handleOIDCAuthorizePost(w, r, rc)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := q.Get("redirect_uri")
	if clientID == "" || redirectURI == "" {
		m.renderOIDCErrorPage(w, r, rc, http.StatusBadRequest, "Invalid authorization request.", nil, "")
		return
	}

	client, ok := m.store.GetOIDCClient(rc.Realm.Id, clientID)
	if !ok || !client.Enabled {
		m.renderOIDCErrorPage(w, r, rc, http.StatusBadRequest, "This application is not available.", nil, "")
		return
	}

	// Strict exact match against registered redirect_uris — never redirect to an unvalidated URI.
	if !exactURIMatch(redirectURI, client.RedirectUris) {
		m.renderOIDCErrorPage(w, r, rc, http.StatusBadRequest, "The redirect URI is not registered for this application.", nil, "")
		return
	}

	state := q.Get("state")
	nonce := q.Get("nonce")
	responseType := strings.TrimSpace(q.Get("response_type"))
	if responseType != "code" {
		redirectOIDCError(w, r, redirectURI, "unsupported_response_type", "only response_type=code is supported", state)
		return
	}

	scopes, err := validateOIDCScopes(q.Get("scope"), client.AllowedScopes)
	if err != nil {
		redirectOIDCError(w, r, redirectURI, "invalid_scope", err.Error(), state)
		return
	}

	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	if client.Public || client.RequirePkce || codeChallenge != "" || codeChallengeMethod != "" {
		if codeChallenge == "" || codeChallengeMethod != "S256" || len(codeChallenge) < 43 || len(codeChallenge) > 128 {
			redirectOIDCError(w, r, redirectURI, "invalid_request", "pkce S256 code_challenge is required", state)
			return
		}
	}

	promptLogin, promptNone, err := parseOIDCPrompt(q.Get("prompt"))
	if err != nil {
		redirectOIDCError(w, r, redirectURI, "invalid_request", err.Error(), state)
		return
	}

	now := m.timeFn()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)

	if promptLogin {
		if !consumeOIDCReauthOKCookie(w, r, rc.Config, rc.Realm, signingKey, now) {
			if len(signingKey) < minSigningKeyLen {
				m.renderOIDCErrorPage(w, r, rc, http.StatusInternalServerError, "Authentication service is temporarily unavailable.", nil, "")
				return
			}
			setOIDCReauthReqCookie(w, r, rc.Config, signingKey, now)
			loginURL := resolveLoginActionPath(rc.Config) + "?prompt=login&next=" + url.QueryEscape(r.URL.RequestURI())
			http.Redirect(w, r, loginURL, http.StatusSeeOther)
			return
		}
	}

	if rc.User == nil {
		if promptNone {
			redirectOIDCError(w, r, redirectURI, "login_required", "authentication required", state)
			return
		}
		loginURL := resolveLoginActionPath(rc.Config) + "?next=" + url.QueryEscape(r.URL.RequestURI())
		http.Redirect(w, r, loginURL, http.StatusSeeOther)
		return
	}

	if !isUserAllowedForOIDCClient(rc.Realm, rc.User, client) {
		m.RecordAudit(AuditEvent{
			Event:     "oidc_access_denied",
			RealmID:   rc.Realm.Id,
			Domain:    rc.Host,
			UserID:    rc.User.Id,
			Username:  rc.User.Username,
			IPAddress: loginClientIP(r),
			UserAgent: r.UserAgent(),
			Outcome:   "denied",
			Detail:    "client_id=" + client.ClientId,
		})
		if promptNone {
			redirectOIDCError(w, r, redirectURI, "access_denied", "access denied", state)
			return
		}
		returnURL := appendOIDCQuery(redirectURI, url.Values{
			"error": {"access_denied"},
		})
		if state != "" {
			returnURL = appendOIDCQuery(redirectURI, url.Values{
				"error": {"access_denied"},
				"state": {state},
			})
		}
		m.renderOIDCErrorPage(w, r, rc, http.StatusForbidden, "Your account does not have permission to access this application.", rc.User, returnURL)
		return
	}

	authTime := now.Unix()
	if rc.Session != nil && !rc.Session.IssuedAt.IsZero() {
		authTime = rc.Session.IssuedAt.Unix()
	}

	if client.SkipConsent {
		m.issueAuthCodeAndRedirect(w, r, rc, client, rc.User, redirectURI, scopes, state, nonce, codeChallenge, codeChallengeMethod, authTime, now)
		return
	}

	if promptNone {
		redirectOIDCError(w, r, redirectURI, "consent_required", "user consent is required", state)
		return
	}

	consentToken, err := sealOIDCPayload(oidcPurposeConsent, rc.Realm.Id, signingKey, oidcConsentPayload{
		RealmID:             rc.Realm.Id,
		ClientID:            client.ClientId,
		UserID:              rc.User.Id,
		SessionEpoch:        rc.User.SessionEpoch,
		RedirectURI:         redirectURI,
		Scopes:              scopes,
		State:               state,
		Nonce:               nonce,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		AuthTime:            authTime,
		ExpiresAt:           now.Add(oidcConsentTTL).Unix(),
	})
	if err != nil {
		m.renderOIDCErrorPage(w, r, rc, http.StatusInternalServerError, "Unable to prepare authorization request.", nil, "")
		return
	}

	csrf := GenerateCSRFToken()
	SetCSRFCookie(w, r, rc.Config, csrf, int(oidcConsentTTL.Seconds()))

	switchURL := buildOIDCSwitchAccountURL(rc.Config, r.URL)
	m.renderOIDCConsentPage(w, r, rc, client, rc.User, scopes, redirectURI, consentToken, csrf, switchURL)
}

func (m *Middleware) handleOIDCAuthorizePost(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if rc.User == nil {
		m.renderOIDCErrorPage(w, r, rc, http.StatusUnauthorized, "Please sign in again to continue.", nil, "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOIDCAuthorizeBody)
	if err := r.ParseForm(); err != nil {
		m.renderOIDCErrorPage(w, r, rc, http.StatusBadRequest, "Invalid form submission.", rc.User, "")
		return
	}

	csrfCookie, err := ReadCSRFCookie(r, rc.Config)
	csrfForm := r.FormValue("csrf_token")
	if err != nil || csrfCookie == "" || csrfForm == "" || subtle.ConstantTimeCompare([]byte(csrfCookie), []byte(csrfForm)) != 1 {
		m.renderOIDCErrorPage(w, r, rc, http.StatusForbidden, "Your authorization session expired. Please try again from the application.", rc.User, "")
		return
	}

	now := m.timeFn()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	var consent oidcConsentPayload
	if err := openOIDCPayload(oidcPurposeConsent, rc.Realm.Id, signingKey, r.FormValue("consent_token"), &consent); err != nil {
		m.renderOIDCErrorPage(w, r, rc, http.StatusBadRequest, "Invalid or expired authorization request.", rc.User, "")
		return
	}
	if now.Unix() > consent.ExpiresAt || consent.RealmID != rc.Realm.Id ||
		consent.UserID != rc.User.Id || consent.SessionEpoch != rc.User.SessionEpoch {
		m.renderOIDCErrorPage(w, r, rc, http.StatusForbidden, "Your authorization session expired. Please try again.", rc.User, "")
		return
	}

	client, ok := m.store.GetOIDCClient(rc.Realm.Id, consent.ClientID)
	if !ok || !client.Enabled || !exactURIMatch(consent.RedirectURI, client.RedirectUris) {
		m.renderOIDCErrorPage(w, r, rc, http.StatusBadRequest, "This application is no longer available.", rc.User, "")
		return
	}

	SetCSRFCookie(w, r, rc.Config, "", -1)

	if !isUserAllowedForOIDCClient(rc.Realm, rc.User, client) {
		m.renderOIDCErrorPage(w, r, rc, http.StatusForbidden, "Your account does not have permission to access this application.", rc.User, "")
		return
	}

	revalidatedScopes, err := validateOIDCScopes(strings.Join(consent.Scopes, " "), client.AllowedScopes)
	if err != nil {
		m.renderOIDCErrorPage(w, r, rc, http.StatusBadRequest, "The requested permissions are no longer allowed for this application.", rc.User, "")
		return
	}
	if client.Public || client.RequirePkce || consent.CodeChallenge != "" || consent.CodeChallengeMethod != "" {
		if consent.CodeChallenge == "" || consent.CodeChallengeMethod != "S256" || len(consent.CodeChallenge) < 43 || len(consent.CodeChallenge) > 128 {
			m.renderOIDCErrorPage(w, r, rc, http.StatusBadRequest, "PKCE S256 is required for this application.", rc.User, "")
			return
		}
	}

	switch strings.TrimSpace(r.PostFormValue("decision")) {
	case "deny":
		m.RecordAudit(AuditEvent{
			Event:     "oidc_consent_denied",
			RealmID:   rc.Realm.Id,
			Domain:    rc.Host,
			UserID:    rc.User.Id,
			Username:  rc.User.Username,
			IPAddress: loginClientIP(r),
			UserAgent: r.UserAgent(),
			Outcome:   "denied",
			Detail:    "client_id=" + client.ClientId,
		})
		redirectOIDCError(w, r, consent.RedirectURI, "access_denied", "user denied authorization", consent.State)
	case "allow":
		m.issueAuthCodeAndRedirect(w, r, rc, client, rc.User, consent.RedirectURI, revalidatedScopes, consent.State, consent.Nonce, consent.CodeChallenge, consent.CodeChallengeMethod, consent.AuthTime, now)
	default:
		m.renderOIDCErrorPage(w, r, rc, http.StatusBadRequest, "Invalid consent decision.", rc.User, "")
	}
}

func (m *Middleware) issueAuthCodeAndRedirect(
	w http.ResponseWriter, r *http.Request, rc *RouteContext,
	client *pb.HaloOIDCClient, user *pb.HaloUserRecord,
	redirectURI string, scopes []string, state, nonce, codeChallenge, codeChallengeMethod string,
	authTime int64, now time.Time,
) {
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	code, err := sealOIDCPayload(oidcPurposeCode, rc.Realm.Id, signingKey, oidcAuthCodePayload{
		JTI:                 ulid.Make().String(),
		RealmID:             rc.Realm.Id,
		ClientID:            client.ClientId,
		UserID:              user.Id,
		SessionEpoch:        user.SessionEpoch,
		RedirectURI:         redirectURI,
		Scopes:              scopes,
		Nonce:               nonce,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		AuthTime:            authTime,
		IssuedAt:            now.Unix(),
		ExpiresAt:           now.Add(oidcCodeTTL).Unix(),
	})
	if err != nil {
		redirectOIDCError(w, r, redirectURI, "server_error", "failed to issue authorization code", state)
		return
	}

	m.RecordAudit(AuditEvent{
		Event:     "oidc_code_issued",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    user.Id,
		Username:  user.Username,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    "client_id=" + client.ClientId,
	})

	params := url.Values{"code": {code}}
	if state != "" {
		params.Set("state", state)
	}
	http.Redirect(w, r, appendOIDCQuery(redirectURI, params), http.StatusSeeOther)
}

// --- Token Endpoint ---

func (m *Middleware) handleOIDCToken(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if rc == nil || rc.Realm == nil || rc.Config == nil {
		writeOIDCError(w, http.StatusNotFound, "invalid_request", "oidc realm not configured")
		return
	}
	if r.Method != http.MethodPost {
		writeOIDCError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxOIDCTokenBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	client, usedBasic, err := m.authenticateOIDCClient(r, rc.Realm)
	if err != nil {
		if usedBasic {
			w.Header().Set("WWW-Authenticate", `Basic realm="oidc"`)
		}
		writeOIDCError(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}

	mut := m.Mutator()
	if mut == nil {
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "oidc state store unavailable")
		return
	}

	now := m.timeFn()
	grantType := strings.TrimSpace(r.PostFormValue("grant_type"))
	switch grantType {
	case "authorization_code":
		m.handleOIDCAuthCodeGrant(w, r, rc, client, mut, now)
	case "refresh_token":
		m.handleOIDCRefreshGrant(w, r, rc, client, mut, now)
	default:
		writeOIDCError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
	}
}

func (m *Middleware) handleOIDCAuthCodeGrant(w http.ResponseWriter, r *http.Request, rc *RouteContext, client *pb.HaloOIDCClient, mut Mutator, now time.Time) {
	rawCode := strings.TrimSpace(r.PostFormValue("code"))
	redirectURI := r.PostFormValue("redirect_uri")
	codeVerifier := strings.TrimSpace(r.PostFormValue("code_verifier"))
	if rawCode == "" {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "code is required")
		return
	}

	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	var code oidcAuthCodePayload
	if err := openOIDCPayload(oidcPurposeCode, rc.Realm.Id, signingKey, rawCode, &code); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "invalid authorization code")
		return
	}
	if now.Unix() > code.ExpiresAt || code.RealmID != rc.Realm.Id || code.ClientID != client.ClientId {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "authorization code expired or mismatched")
		return
	}
	if client.RevokedBeforeUnix > 0 && code.IssuedAt < client.RevokedBeforeUnix {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "authorization code has been revoked")
		return
	}
	if redirectURI != code.RedirectURI {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}

	scopes, err := validateOIDCScopes(strings.Join(code.Scopes, " "), client.AllowedScopes)
	if err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "authorization code scopes are no longer allowed")
		return
	}

	if code.CodeChallenge != "" || client.Public || client.RequirePkce {
		if code.CodeChallengeMethod != "S256" || len(codeVerifier) < 43 || len(codeVerifier) > 128 {
			writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "invalid pkce code_verifier")
			return
		}
		sum := sha256.Sum256([]byte(codeVerifier))
		computed := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(computed), []byte(code.CodeChallenge)) != 1 {
			writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "pkce verification failed")
			return
		}
	}

	user, ok := m.store.GetUserByID(rc.Realm.Id, code.UserID)
	if !ok || user == nil || user.Disabled || user.SessionEpoch != code.SessionEpoch {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "user session is no longer valid")
		return
	}
	if !isUserAllowedForOIDCClient(rc.Realm, user, client) {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "user is no longer authorized for this client")
		return
	}

	if err := mut.ConsumeOIDCCode(r.Context(), rc.Realm.Id, code.JTI, code.ExpiresAt); err != nil {
		if errors.Is(err, ErrMutatorConflict) {
			writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "authorization code already used")
			return
		}
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to validate authorization code")
		return
	}

	m.mintAndWriteOIDCTokens(w, r, rc, client, user, scopes, code.Nonce, code.AuthTime, now)
}

func (m *Middleware) handleOIDCRefreshGrant(w http.ResponseWriter, r *http.Request, rc *RouteContext, client *pb.HaloOIDCClient, mut Mutator, now time.Time) {
	rawRT := strings.TrimSpace(r.PostFormValue("refresh_token"))
	if rawRT == "" {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	var rt oidcRefreshTokenPayload
	if err := openOIDCPayload(oidcPurposeRefresh, rc.Realm.Id, signingKey, rawRT, &rt); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh token")
		return
	}
	if now.Unix() > rt.ExpiresAt || rt.RealmID != rc.Realm.Id || rt.ClientID != client.ClientId {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "refresh token expired or mismatched")
		return
	}
	if client.RevokedBeforeUnix > 0 && rt.IssuedAt < client.RevokedBeforeUnix {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "refresh token has been revoked")
		return
	}

	if !slices.Contains(client.AllowedScopes, "offline_access") {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "offline_access is no longer allowed for this client")
		return
	}
	allowedSet := make(map[string]struct{}, len(client.AllowedScopes))
	for _, s := range client.AllowedScopes {
		allowedSet[strings.TrimSpace(s)] = struct{}{}
	}
	var refreshedScopes []string
	for _, s := range rt.Scopes {
		if _, ok := allowedSet[s]; ok {
			refreshedScopes = append(refreshedScopes, s)
		}
	}
	if !slices.Contains(refreshedScopes, "offline_access") || len(refreshedScopes) == 0 {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "refresh token scopes are no longer allowed")
		return
	}

	revoked, err := mut.IsOIDCTokenRevoked(r.Context(), rc.Realm.Id, rt.JTI)
	if err != nil {
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to check token revocation")
		return
	}
	if revoked {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "refresh token has been revoked")
		return
	}

	user, ok := m.store.GetUserByID(rc.Realm.Id, rt.UserID)
	if !ok || user == nil || user.Disabled || user.SessionEpoch != rt.SessionEpoch {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "user session is no longer valid")
		return
	}
	if !isUserAllowedForOIDCClient(rc.Realm, user, client) {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "user is no longer authorized for this client")
		return
	}

	// Atomically rotate the refresh token so concurrent replays fail.
	if err := mut.ConsumeOIDCCode(r.Context(), rc.Realm.Id, "rt:"+rt.JTI, rt.ExpiresAt); err != nil {
		if errors.Is(err, ErrMutatorConflict) {
			writeOIDCError(w, http.StatusBadRequest, "invalid_grant", "refresh token already used")
			return
		}
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to rotate refresh token")
		return
	}

	m.mintAndWriteOIDCTokens(w, r, rc, client, user, refreshedScopes, "", rt.AuthTime, now)
}

func (m *Middleware) mintAndWriteOIDCTokens(
	w http.ResponseWriter, r *http.Request, rc *RouteContext,
	client *pb.HaloOIDCClient, user *pb.HaloUserRecord,
	scopes []string, nonce string, authTime int64, now time.Time,
) {
	key, err := selectActiveSigningKeyByAlg(rc.Realm, client.IdTokenAlg, now.Unix())
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	method, signer, err := parseSigningKey(key)
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to load signing key")
		return
	}

	ttlSec := int(client.AccessTokenTtlSeconds)
	if ttlSec <= 0 {
		ttlSec = defaultAccessTokenTTL
	}
	issuer := effectiveOIDCIssuer(r, rc.Host, rc.Config, rc.Realm)
	scopeStr := strings.Join(scopes, " ")

	atClaims := jwt.MapClaims{
		"iss":       issuer,
		"sub":       user.Id,
		"aud":       client.ClientId,
		"client_id": client.ClientId,
		"iat":       now.Unix(),
		"exp":       now.Add(time.Duration(ttlSec) * time.Second).Unix(),
		"jti":       ulid.Make().String(),
		"realm":     rc.Realm.Id,
		"scope":     scopeStr,
		"epoch":     user.SessionEpoch,
	}
	atTok := jwt.NewWithClaims(method, atClaims)
	atTok.Header["kid"] = key.Kid
	atTok.Header["typ"] = "at+jwt"
	accessToken, err := atTok.SignedString(signer)
	if err != nil {
		writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to sign access token")
		return
	}

	resp := oidcTokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   ttlSec,
		Scope:       scopeStr,
	}

	if slices.Contains(scopes, "openid") {
		idClaims := jwt.MapClaims{
			"iss":       issuer,
			"sub":       user.Id,
			"aud":       client.ClientId,
			"iat":       now.Unix(),
			"exp":       now.Add(time.Duration(ttlSec) * time.Second).Unix(),
			"auth_time": authTime,
			"jti":       ulid.Make().String(),
			"realm":     rc.Realm.Id,
			"at_hash":   computeATHash(accessToken, method.Alg()),
		}
		if nonce != "" {
			idClaims["nonce"] = nonce
		}
		applyOIDCScopedClaims(idClaims, rc.Realm, user, scopes)

		idTok := jwt.NewWithClaims(method, idClaims)
		idTok.Header["kid"] = key.Kid
		idTok.Header["typ"] = "JWT"
		signedID, err := idTok.SignedString(signer)
		if err != nil {
			writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to sign id token")
			return
		}
		resp.IDToken = signedID
	}

	if slices.Contains(scopes, "offline_access") {
		rtDays := int(client.RefreshTokenTtlDays)
		if rtDays <= 0 {
			rtDays = defaultRefreshTokenDays
		}
		signingKey := effectiveSigningKey(rc.Config, rc.Realm)
		rt, err := sealOIDCPayload(oidcPurposeRefresh, rc.Realm.Id, signingKey, oidcRefreshTokenPayload{
			JTI:          ulid.Make().String(),
			RealmID:      rc.Realm.Id,
			ClientID:     client.ClientId,
			UserID:       user.Id,
			SessionEpoch: user.SessionEpoch,
			Scopes:       scopes,
			AuthTime:     authTime,
			IssuedAt:     now.Unix(),
			ExpiresAt:    now.Add(time.Duration(rtDays) * 24 * time.Hour).Unix(),
		})
		if err != nil {
			writeOIDCError(w, http.StatusInternalServerError, "server_error", "failed to issue refresh token")
			return
		}
		resp.RefreshToken = rt
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func computeATHash(accessToken, alg string) string {
	switch alg {
	case JWTAlgEdDSA:
		sum := sha512.Sum512([]byte(accessToken))
		return base64.RawURLEncoding.EncodeToString(sum[:32])
	default: // ES256, RS256
		sum := sha256.Sum256([]byte(accessToken))
		return base64.RawURLEncoding.EncodeToString(sum[:16])
	}
}

func applyOIDCScopedClaims(claims jwt.MapClaims, realm *pb.HaloRealm, user *pb.HaloUserRecord, scopes []string) {
	if slices.Contains(scopes, "email") && user.Email != "" {
		claims["email"] = user.Email
		claims["email_verified"] = user.EmailVerified
	}
	if slices.Contains(scopes, "profile") {
		if user.Username != "" {
			claims["preferred_username"] = user.Username
		}
		if user.DisplayName != "" {
			claims["name"] = user.DisplayName
		}
		if user.GivenName != "" {
			claims["given_name"] = user.GivenName
		}
		if user.FamilyName != "" {
			claims["family_name"] = user.FamilyName
		}
		if user.Locale != "" {
			claims["locale"] = user.Locale
		}
		if user.Timezone != "" {
			claims["zoneinfo"] = user.Timezone
		}
	}
	effRoles, effGroups := ResolveEffectiveRolesAndGroups(realm, user.Roles, user.Groups)
	if slices.Contains(scopes, "groups") {
		if effGroups == nil {
			effGroups = []string{}
		}
		claims["groups"] = effGroups
	}
	if slices.Contains(scopes, "roles") {
		if effRoles == nil {
			effRoles = []string{}
		}
		claims["roles"] = effRoles
	}
}

// --- UserInfo Endpoint ---

func (m *Middleware) handleOIDCUserInfo(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if rc == nil || rc.Realm == nil || rc.Config == nil {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "oidc realm not configured"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	tokenStr := extractBearerToken(r)
	if tokenStr == "" && r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxOIDCTokenBodyBytes)
		_ = r.ParseForm()
		tokenStr = strings.TrimSpace(r.PostFormValue("access_token"))
	}
	if tokenStr == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="oidc"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "missing bearer access token")
		return
	}

	now := m.timeFn()
	issuer := effectiveOIDCIssuer(r, rc.Host, rc.Config, rc.Realm)
	claims, err := parseAndVerifyOIDCJWT(tokenStr, rc.Realm, issuer, "at+jwt", now, true)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "invalid access token")
		return
	}

	clientID, _ := claims["client_id"].(string)
	client, ok := m.store.GetOIDCClient(rc.Realm.Id, clientID)
	if !ok || !client.Enabled {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "client is unavailable")
		return
	}

	iatFloat, ok := claims["iat"].(float64)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "missing iat claim")
		return
	}
	if client.RevokedBeforeUnix > 0 && int64(iatFloat) < client.RevokedBeforeUnix {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "access token revoked")
		return
	}

	mut := m.Mutator()
	if mut == nil {
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "oidc state store unavailable")
		return
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "missing jti claim")
		return
	}
	revoked, err := mut.IsOIDCTokenRevoked(r.Context(), rc.Realm.Id, jti)
	if err != nil {
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to check token revocation")
		return
	}
	if revoked {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "access token revoked")
		return
	}

	sub, _ := claims["sub"].(string)
	epochFloat, ok := claims["epoch"].(float64)
	if !ok || sub == "" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "invalid token claims")
		return
	}
	user, ok := m.store.GetUserByID(rc.Realm.Id, sub)
	if !ok || user == nil || user.Disabled || uint64(epochFloat) != user.SessionEpoch {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOIDCError(w, http.StatusUnauthorized, "invalid_token", "user session invalid")
		return
	}
	if !isUserAllowedForOIDCClient(rc.Realm, user, client) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		writeOIDCError(w, http.StatusForbidden, "insufficient_scope", "user is no longer authorized for this client")
		return
	}

	scopeStr, _ := claims["scope"].(string)
	scopes := strings.Fields(scopeStr)
	out := jwt.MapClaims{
		"sub": user.Id,
	}
	applyOIDCScopedClaims(out, rc.Realm, user, scopes)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}

// --- Revocation Endpoint (RFC 7009) ---

func (m *Middleware) handleOIDCRevoke(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if rc == nil || rc.Realm == nil || rc.Config == nil {
		writeOIDCError(w, http.StatusNotFound, "invalid_request", "oidc realm not configured")
		return
	}
	if r.Method != http.MethodPost {
		writeOIDCError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxOIDCTokenBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	client, usedBasic, err := m.authenticateOIDCClient(r, rc.Realm)
	if err != nil {
		if usedBasic {
			w.Header().Set("WWW-Authenticate", `Basic realm="oidc"`)
		}
		writeOIDCError(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}

	mut := m.Mutator()
	if mut == nil {
		writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "oidc state store unavailable")
		return
	}

	tokenStr := strings.TrimSpace(r.PostFormValue("token"))
	if tokenStr != "" {
		now := m.timeFn()
		signingKey := effectiveSigningKey(rc.Config, rc.Realm)
		var rt oidcRefreshTokenPayload
		if err := openOIDCPayload(oidcPurposeRefresh, rc.Realm.Id, signingKey, tokenStr, &rt); err == nil {
			if rt.RealmID == rc.Realm.Id && rt.ClientID == client.ClientId && rt.JTI != "" {
				if err := mut.RevokeOIDCToken(r.Context(), rc.Realm.Id, rt.JTI, rt.ExpiresAt); err != nil {
					writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to revoke token")
					return
				}
			}
		} else {
			issuer := effectiveOIDCIssuer(r, rc.Host, rc.Config, rc.Realm)
			if claims, err := parseAndVerifyOIDCJWT(tokenStr, rc.Realm, issuer, "at+jwt", now, true); err == nil {
				cid, _ := claims["client_id"].(string)
				jti, _ := claims["jti"].(string)
				expFloat, _ := claims["exp"].(float64)
				if cid == client.ClientId && jti != "" {
					if err := mut.RevokeOIDCToken(r.Context(), rc.Realm.Id, jti, int64(expFloat)); err != nil {
						writeOIDCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to revoke token")
						return
					}
				}
			}
		}
	}

	// RFC 7009 §2.2: always return 200 OK regardless of whether token existed or matched client.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{}`))
}

// --- RP-Initiated Logout Endpoint ---

func (m *Middleware) handleOIDCLogout(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if rc == nil || rc.Realm == nil || rc.Config == nil {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "oidc realm not configured"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var idTokenHint, clientID, postLogoutURI, state string
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxOIDCAuthorizeBody)
		_ = r.ParseForm()
		idTokenHint = strings.TrimSpace(r.PostFormValue("id_token_hint"))
		clientID = strings.TrimSpace(r.PostFormValue("client_id"))
		postLogoutURI = r.PostFormValue("post_logout_redirect_uri")
		state = r.PostFormValue("state")
	} else {
		q := r.URL.Query()
		idTokenHint = strings.TrimSpace(q.Get("id_token_hint"))
		clientID = strings.TrimSpace(q.Get("client_id"))
		postLogoutURI = q.Get("post_logout_redirect_uri")
		state = q.Get("state")
	}

	resolvedClientID := clientID
	if idTokenHint != "" {
		issuer := effectiveOIDCIssuer(r, rc.Host, rc.Config, rc.Realm)
		claims, err := parseAndVerifyOIDCJWT(idTokenHint, rc.Realm, issuer, "JWT", m.timeFn(), false)
		if err != nil {
			resolvedClientID = ""
		} else {
			aud, err := claims.GetAudience()
			if err != nil || len(aud) == 0 {
				resolvedClientID = ""
			} else if resolvedClientID == "" {
				resolvedClientID = aud[0]
			} else if !slices.Contains(aud, resolvedClientID) {
				resolvedClientID = ""
			}
		}
	}

	var validatedRedirect string
	if postLogoutURI != "" && resolvedClientID != "" {
		if client, ok := m.store.GetOIDCClient(rc.Realm.Id, resolvedClientID); ok && client.Enabled && exactURIMatch(postLogoutURI, client.PostLogoutRedirectUris) {
			validatedRedirect = postLogoutURI
		}
	}

	ClearSessionCookie(w, r, rc.Config, rc.Realm)
	SetCSRFCookie(w, r, rc.Config, "", -1)
	ClearMFAPendingCookie(w, r, rc.Config)
	ClearWebAuthnChallengeCookie(w, r, rc.Config)
	ClearReAuthCookie(w, r, rc.Config, rc.Realm)
	ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
	ClearAdminPendingActionCookie(w, r, rc.Config, rc.Realm)
	clearOIDCReauthReqCookie(w, r, rc.Config)
	clearOIDCReauthOKCookie(w, r, rc.Config)
	acctClearPendingTOTPCookie(w, r, rc.Config)

	m.RecordAudit(AuditEvent{
		Event:     "oidc_logout",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    authUserID(authResult{user: rc.User}),
		Username:  authUsername(authResult{user: rc.User, legacyUser: rc.LegacyUser}),
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
	})

	if validatedRedirect != "" {
		params := url.Values{}
		if state != "" {
			params.Set("state", state)
		}
		http.Redirect(w, r, appendOIDCQuery(validatedRedirect, params), http.StatusSeeOther)
		return
	}

	m.renderOIDCLogoutPage(w, r, rc)
}

// --- Client Authentication & Token Verification Helpers ---

func (m *Middleware) authenticateOIDCClient(r *http.Request, realm *pb.HaloRealm) (*pb.HaloOIDCClient, bool, error) {
	var (
		basicID, basicSecret string
		hasBasic             bool
	)
	if authHdr := r.Header.Get("Authorization"); len(authHdr) >= 6 && strings.EqualFold(authHdr[:6], "Basic ") {
		hasBasic = true
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(authHdr[6:]))
		if err != nil {
			return nil, true, errors.New("malformed basic authorization header")
		}
		rawID, rawSecret, ok := strings.Cut(string(decoded), ":")
		if !ok {
			return nil, true, errors.New("malformed basic authorization credentials")
		}
		// RFC 6749 §2.3.1: client_id and client_secret are application/x-www-form-urlencoded.
		var err1, err2 error
		basicID, err1 = url.QueryUnescape(rawID)
		basicSecret, err2 = url.QueryUnescape(rawSecret)
		if err1 != nil || err2 != nil {
			return nil, true, errors.New("invalid url encoding in basic authorization header")
		}
	}

	formID := r.PostForm.Get("client_id")
	formSecret := r.PostForm.Get("client_secret")
	hasFormSecret := r.PostForm.Has("client_secret") && formSecret != ""

	if hasBasic && hasFormSecret {
		return nil, true, errors.New("multiple client authentication methods supplied")
	}
	if hasBasic && strings.TrimSpace(formID) != "" && strings.TrimSpace(formID) != strings.TrimSpace(basicID) {
		return nil, true, errors.New("conflicting client_id in basic auth and form body")
	}

	clientID := formID
	clientSecret := formSecret
	if hasBasic {
		clientID = basicID
		clientSecret = basicSecret
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, hasBasic, errors.New("client_id is required")
	}

	client, ok := m.store.GetOIDCClient(realm.Id, clientID)
	if !ok || !client.Enabled {
		return nil, hasBasic, errors.New("unknown or disabled client")
	}

	if client.Public {
		if clientSecret != "" {
			return nil, hasBasic, errors.New("public client must not send client_secret")
		}
		return client, hasBasic, nil
	}

	if clientSecret == "" || len(client.ClientSecretHash) != sha256.Size {
		return nil, hasBasic, errors.New("invalid client credentials")
	}
	sum := sha256.Sum256([]byte(clientSecret))
	if subtle.ConstantTimeCompare(sum[:], client.ClientSecretHash) != 1 {
		return nil, hasBasic, errors.New("invalid client credentials")
	}
	return client, hasBasic, nil
}

func parseAndVerifyOIDCJWT(tokenStr string, realm *pb.HaloRealm, expectedIssuer, expectedTyp string, now time.Time, requireExp bool) (jwt.MapClaims, error) {
	if realm == nil {
		return nil, errors.New("realm is required")
	}
	nowUnix := now.Unix()
	opts := []jwt.ParserOption{
		jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithValidMethods([]string{JWTAlgES256, JWTAlgRS256, JWTAlgEdDSA}),
		jwt.WithIssuer(expectedIssuer),
	}
	if requireExp {
		opts = append(opts, jwt.WithExpirationRequired())
	} else {
		opts = append(opts, jwt.WithoutClaimsValidation())
	}

	parsed, err := jwt.Parse(tokenStr, func(tok *jwt.Token) (any, error) {
		if expectedTyp != "" {
			typ, _ := tok.Header["typ"].(string)
			if typ != expectedTyp {
				return nil, fmt.Errorf("unexpected jwt typ %q", typ)
			}
		}
		kid, _ := tok.Header["kid"].(string)
		kid = strings.TrimSpace(kid)
		if kid == "" {
			return nil, errors.New("missing jwt kid header")
		}
		for _, k := range realm.SigningKeys {
			if k == nil || (k.RetireAtUnix > 0 && k.RetireAtUnix <= nowUnix) {
				continue
			}
			if k.Kid != kid {
				continue
			}
			method, signer, err := parseSigningKey(k)
			if err != nil {
				return nil, err
			}
			if tok.Method.Alg() != method.Alg() {
				return nil, fmt.Errorf("unexpected signing method %s", tok.Method.Alg())
			}
			return signer.Public(), nil
		}
		return nil, fmt.Errorf("no matching active signing key for kid %q", kid)
	}, opts...)
	if err != nil {
		return nil, err
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok || !parsed.Valid {
		return nil, errors.New("invalid jwt claims")
	}
	if !requireExp {
		// Still enforce issuer explicitly when WithoutClaimsValidation is used (logout id_token_hint).
		iss, _ := claims.GetIssuer()
		if iss != expectedIssuer {
			return nil, errors.New("jwt issuer mismatch")
		}
	}
	if realmClaim, _ := claims["realm"].(string); realmClaim != realm.Id {
		return nil, errors.New("jwt realm claim mismatch")
	}
	return claims, nil
}

// --- Zero-JS Template Rendering Helpers ---

func (m *Middleware) effectiveOIDCRenderer() *Renderer {
	if r, ok := m.TemplateRenderer().(*Renderer); ok && r != nil {
		return r
	}
	return NewRenderer()
}

func (m *Middleware) renderOIDCConsentPage(
	w http.ResponseWriter, r *http.Request, rc *RouteContext,
	client *pb.HaloOIDCClient, user *pb.HaloUserRecord,
	scopes []string, redirectURI, consentToken, csrf, switchURL string,
) {
	scopeViews := make([]PageOIDCScopeView, 0, len(scopes))
	for _, sc := range scopes {
		desc := supportedOIDCScopes[sc]
		if desc == "" {
			desc = sc
		}
		scopeViews = append(scopeViews, PageOIDCScopeView{Name: sc, Description: desc})
	}
	origin, formActionOrigin := oidcRedirectOrigin(redirectURI)
	data := PageData{
		Domain:    rc.Host,
		CSRFToken: csrf,
		ActionURL: EndpointOIDCAuthorize,
		OIDC: &PageOIDCView{
			AppName:        client.Name,
			RedirectOrigin: origin,
			UserDisplay:    oidcUserDisplay(user),
			UserEmail:      user.Email,
			SwitchURL:      switchURL,
			ConsentToken:   consentToken,
			Scopes:         scopeViews,
		},
		IsOnion: isOnionHTTPRequest(r, rc.Config),
	}
	body, err := m.effectiveOIDCRenderer().RenderPage("consent", rc.Realm.Theme, data)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	formAction := "'self'"
	if formActionOrigin != "" {
		formAction += " " + formActionOrigin
	}
	writeOIDCZeroJSHTML(w, http.StatusOK, body, formAction)
}

func (m *Middleware) renderOIDCErrorPage(
	w http.ResponseWriter, r *http.Request, rc *RouteContext,
	status int, message string, user *pb.HaloUserRecord, returnURL string,
) {
	var userDisplay, userEmail, switchURL string
	if user != nil {
		userDisplay = oidcUserDisplay(user)
		userEmail = user.Email
		switchURL = buildOIDCSwitchAccountURL(rc.Config, r.URL)
	}
	data := PageData{
		Domain: rc.Host,
		OIDC: &PageOIDCView{
			DeniedMessage: message,
			UserDisplay:   userDisplay,
			UserEmail:     userEmail,
			SwitchURL:     switchURL,
			ReturnURL:     returnURL,
		},
		IsOnion: isOnionHTTPRequest(r, rc.Config),
	}
	body, err := m.effectiveOIDCRenderer().RenderPage("oidc_denied", rc.Realm.Theme, data)
	if err != nil {
		http.Error(w, message, status)
		return
	}
	writeOIDCZeroJSHTML(w, status, body, "'none'")
}

func (m *Middleware) renderOIDCLogoutPage(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	data := PageData{
		Domain: rc.Host,
		Links: PageLinks{
			LoginURL: resolveLoginActionPath(rc.Config),
		},
		OIDC: &PageOIDCView{
			LoggedOutNotice: "You have been signed out of your session.",
		},
		IsOnion: isOnionHTTPRequest(r, rc.Config),
	}
	body, err := m.effectiveOIDCRenderer().RenderPage("oidc_logout", rc.Realm.Theme, data)
	if err != nil {
		http.Error(w, "Signed out", http.StatusOK)
		return
	}
	writeOIDCZeroJSHTML(w, http.StatusOK, body, "'none'")
}

func writeOIDCZeroJSHTML(w http.ResponseWriter, status int, body []byte, formAction string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; img-src 'self' data:; form-action "+formAction+"; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// --- Pure Helpers ---

func oidcUserDisplay(user *pb.HaloUserRecord) string {
	if user == nil {
		return ""
	}
	if user.DisplayName != "" {
		return user.DisplayName
	}
	if user.Username != "" {
		return user.Username
	}
	if user.Email != "" {
		return user.Email
	}
	return user.Id
}

func oidcRedirectOrigin(rawURI string) (display, cspSource string) {
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme == "" {
		return "", ""
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "https" || scheme == "http") && u.Host != "" {
		origin := scheme + "://" + u.Host
		if hasUnsafeCSPSourceChars(origin) {
			return origin, ""
		}
		return origin, origin
	}
	// Custom native application scheme (e.g. app.example://callback).
	src := scheme + ":"
	if hasUnsafeCSPSourceChars(src) {
		return scheme + "://", ""
	}
	return scheme + "://", src
}

func hasUnsafeCSPSourceChars(s string) bool {
	return strings.ContainsAny(s, " \t\r\n;,\"'")
}

func buildOIDCSwitchAccountURL(cfg *pb.HaloConfig, current *url.URL) string {
	q := url.Values{}
	for k, vals := range current.Query() {
		if k == "prompt" {
			continue
		}
		for _, v := range vals {
			q.Add(k, v)
		}
	}
	next := current.Path
	if encoded := q.Encode(); encoded != "" {
		next += "?" + encoded
	}
	return resolveLoginActionPath(cfg) + "?prompt=login&next=" + url.QueryEscape(next)
}

func exactURIMatch(target string, allowed []string) bool {
	if target == "" {
		return false
	}
	for _, a := range allowed {
		if a == target {
			return true
		}
	}
	return false
}

func validateOIDCScopes(rawScope string, allowed []string) ([]string, error) {
	parts := strings.Fields(rawScope)
	if len(parts) == 0 {
		return nil, errors.New("scope is required")
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		allowedSet[strings.TrimSpace(a)] = struct{}{}
	}
	seen := make(map[string]struct{}, len(parts))
	var out []string
	hasOpenID := false
	for _, s := range parts {
		if _, supported := supportedOIDCScopes[s]; !supported {
			return nil, fmt.Errorf("unsupported scope %q", s)
		}
		if _, ok := allowedSet[s]; !ok {
			return nil, fmt.Errorf("scope %q is not allowed for this client", s)
		}
		if s == "openid" {
			hasOpenID = true
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	if !hasOpenID {
		return nil, errors.New("scope must include openid")
	}
	return out, nil
}

func parseOIDCPrompt(raw string) (login, none bool, err error) {
	for _, tok := range strings.Fields(raw) {
		switch tok {
		case "login":
			login = true
		case "none":
			none = true
		}
	}
	if login && none {
		return false, false, errors.New("prompt cannot combine none and login")
	}
	return login, none, nil
}

func isUserAllowedForOIDCClient(realm *pb.HaloRealm, user *pb.HaloUserRecord, client *pb.HaloOIDCClient) bool {
	if user == nil || user.Disabled || client == nil || !client.Enabled {
		return false
	}
	effRoles, effGroups := ResolveEffectiveRolesAndGroups(realm, user.Roles, user.Groups)
	if len(client.RequiredRoles) > 0 && !hasAnyFold(effRoles, client.RequiredRoles) {
		return false
	}
	if len(client.RequiredGroups) > 0 && !hasAnyFold(effGroups, client.RequiredGroups) {
		return false
	}
	return true
}

func hasAnyFold(have, want []string) bool {
	set := make(map[string]struct{}, len(have))
	for _, h := range have {
		set[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	for _, w := range want {
		if _, ok := set[strings.ToLower(strings.TrimSpace(w))]; ok {
			return true
		}
	}
	return false
}

func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func appendOIDCQuery(base string, params url.Values) string {
	if len(params) == 0 {
		return base
	}
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	for k, vals := range params {
		for _, v := range vals {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func redirectOIDCError(w http.ResponseWriter, r *http.Request, redirectURI, code, desc, state string) {
	params := url.Values{
		"error":             {code},
		"error_description": {desc},
	}
	if state != "" {
		params.Set("state", state)
	}
	http.Redirect(w, r, appendOIDCQuery(redirectURI, params), http.StatusSeeOther)
}

func writeOIDCError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
