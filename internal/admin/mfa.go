package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

const (
	adminWAIssuer              = "Flaron Admin"
	adminWAMaxBodyBytes        = 64 * 1024
	adminMaxPasskeysPerUser    = 32
	adminDefaultPasskeyName    = "Passkey"
	headerAdminCurrentPassword = "X-Flaron-Current-Password"
	reauthWebAuthnMaxAge       = 15 * time.Minute
)

var errUINoLeader = errors.New("raft leader unavailable")

// PasskeyMetaDTO exposes non-secret metadata for an enrolled admin passkey.
type PasskeyMetaDTO struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	SignCount      uint32   `json:"sign_count"`
	BackupEligible bool     `json:"backup_eligible"`
	BackupState    bool     `json:"backup_state"`
	Transports     []string `json:"transports"`
	CreatedAt      string   `json:"created_at,omitempty"`
	LastUsedAt     string   `json:"last_used_at,omitempty"`
}

// MeSecurityResponse describes the caller's MFA posture and enrolled passkeys.
type MeSecurityResponse struct {
	Username               string           `json:"username"`
	MFAEnabled             bool             `json:"mfa_enabled"`
	TOTPEnabled            bool             `json:"totp_enabled"`
	PasskeyCount           int              `json:"passkey_count"`
	RecoveryCodesRemaining int              `json:"recovery_codes_remaining"`
	MFARequired            bool             `json:"mfa_required"`
	AMR                    []string         `json:"amr"`
	Passkeys               []PasskeyMetaDTO `json:"passkeys"`
}

// LoginMFAChallengeResponse is returned by POST /login when MFA verification or
// forced inline enrollment is required before issuing __Host-session.
type LoginMFAChallengeResponse struct {
	Username              string   `json:"username"`
	MFARequired           bool     `json:"mfa_required,omitempty"`
	MFAEnrollmentRequired bool     `json:"mfa_enrollment_required,omitempty"`
	Methods               []string `json:"methods,omitempty"`
}

type waCookieState struct {
	Kind      string               `json:"kind"` // "login" | "discoverable" | "mfa" | "register" | "totp_setup"
	Username  string               `json:"username,omitempty"`
	Name      string               `json:"name,omitempty"`
	SecretB32 string               `json:"secret_b32,omitempty"`
	Session   webauthn.SessionData `json:"session"`
}

func userHasMFA(u *pb.User) bool {
	if u == nil {
		return false
	}
	return u.TotpEnabled || len(u.Passkeys) > 0
}

func userMFAMethods(u *pb.User) []string {
	if u == nil {
		return []string{}
	}
	methods := make([]string, 0, 3)
	if len(u.Passkeys) > 0 {
		methods = append(methods, "passkey")
	}
	if u.TotpEnabled {
		methods = append(methods, "totp")
	}
	if len(u.RecoveryCodeHashes) > 0 {
		methods = append(methods, "recovery")
	}
	return methods
}

func userMFARequired(store SettingsReader, u *pb.User) bool {
	if store == nil || u == nil {
		return false
	}
	if u.Role != pb.UserRole_ADMIN {
		return false
	}
	g := store.GetGlobalSettings()
	return g != nil && g.AdminRequireMfa
}

func passkeyMetaFromProto(pk *pb.HaloPasskeyCredential) PasskeyMetaDTO {
	dto := PasskeyMetaDTO{
		ID:             pk.Id,
		Name:           pk.Name,
		SignCount:      pk.SignCount,
		BackupEligible: pk.BackupEligible,
		BackupState:    pk.BackupState,
		Transports:     nonNilStrings(pk.Transports),
	}
	if pk.CreatedAtUnix > 0 {
		dto.CreatedAt = time.Unix(pk.CreatedAtUnix, 0).UTC().Format(time.RFC3339)
	}
	if pk.LastUsedAtUnix > 0 {
		dto.LastUsedAt = time.Unix(pk.LastUsedAtUnix, 0).UTC().Format(time.RFC3339)
	}
	return dto
}

func passkeyMetasFromUser(u *pb.User) []PasskeyMetaDTO {
	if u == nil || len(u.Passkeys) == 0 {
		return []PasskeyMetaDTO{}
	}
	out := make([]PasskeyMetaDTO, 0, len(u.Passkeys))
	for _, pk := range u.Passkeys {
		if pk == nil {
			continue
		}
		out = append(out, passkeyMetaFromProto(pk))
	}
	return out
}

func populateMeResponseMFA(resp *MeResponse, u *pb.User, info AuthInfo, store SettingsReader) {
	resp.AMR = nonNilStrings(info.AMR)
	if u == nil {
		return
	}
	resp.MFAEnabled = userHasMFA(u)
	resp.TOTPEnabled = u.TotpEnabled
	resp.PasskeyCount = len(u.Passkeys)
	resp.RecoveryCodesRemaining = len(u.RecoveryCodeHashes)
	resp.MFARequired = userMFARequired(store, u)
	resp.MFAEnrollRequired = resp.MFARequired && !resp.MFAEnabled
}

func adminPasswordPolicy() pwstrength.Policy {
	return pwstrength.Policy{
		MinLength:            minPasswordLength,
		MinStrength:          2,
		CombinationMode:      "and",
		CheckBreachedOffline: true,
		CheckHIBP:            false,
		RejectUserContext:    true,
	}
}

func validateAdminPassword(password, username string) error {
	var inputs []string
	if strings.TrimSpace(username) != "" {
		inputs = []string{username}
	}
	res := pwstrength.EvaluateDetailed(context.Background(), password, adminPasswordPolicy(), inputs, nil)
	if !res.Valid {
		if res.Error != "" {
			return errors.New(res.Error)
		}
		return errors.New("password does not meet complexity requirements")
	}
	return nil
}

// adminWAUser adapts *pb.User to go-webauthn's webauthn.User interface.
type adminWAUser struct {
	u *pb.User
}

func (a adminWAUser) WebAuthnID() []byte {
	return []byte(a.u.Username)
}

func (a adminWAUser) WebAuthnName() string {
	return a.u.Username
}

func (a adminWAUser) WebAuthnDisplayName() string {
	return a.u.Username
}

func (a adminWAUser) WebAuthnCredentials() []webauthn.Credential {
	creds := make([]webauthn.Credential, 0, len(a.u.Passkeys))
	for _, pk := range a.u.Passkeys {
		if pk == nil || len(pk.RawId) == 0 || len(pk.PublicKey) == 0 {
			continue
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(pk.Transports))
		for _, t := range pk.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		creds = append(creds, webauthn.Credential{
			ID:              append([]byte(nil), pk.RawId...),
			PublicKey:       append([]byte(nil), pk.PublicKey...),
			AttestationType: pk.AttestationType,
			Transport:       transports,
			Flags: webauthn.CredentialFlags{
				UserPresent:    true,
				BackupEligible: pk.BackupEligible,
				BackupState:    pk.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    append([]byte(nil), pk.Aaguid...),
				SignCount: pk.SignCount,
			},
		})
	}
	return creds
}

func splitHostOnly(hostport string) string {
	h := strings.TrimSpace(hostport)
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(strings.Trim(host, "[]"))
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// resolveAdminWebAuthn builds a *webauthn.WebAuthn strictly bound to
// GlobalSettings.AdminHost when configured, or to r.Host / loopback origin
// when AdminHost is unset (local dev/tests).
func resolveAdminWebAuthn(store SettingsReader, r *http.Request) (*webauthn.WebAuthn, error) {
	var adminHost string
	if store != nil {
		if g := store.GetGlobalSettings(); g != nil {
			adminHost = strings.ToLower(strings.TrimSpace(g.AdminHost))
		}
	}

	reqHost := splitHostOnly(r.Host)
	originHeader := strings.TrimSpace(r.Header.Get("Origin"))

	var rpID string
	var rpOrigins []string

	if adminHost != "" {
		rpID = splitHostOnly(adminHost)
		if reqHost == "" || !strings.EqualFold(reqHost, rpID) {
			return nil, errors.New("request host does not match configured admin_host")
		}
		allowedOrigin := "https://" + adminHost
		if originHeader != "" && !strings.EqualFold(originHeader, allowedOrigin) {
			return nil, errors.New("origin does not match configured admin_host")
		}
		rpOrigins = []string{allowedOrigin}
	} else {
		if reqHost == "" {
			return nil, errors.New("missing request host")
		}
		rpID = reqHost
		httpsOrigin := "https://" + r.Host
		rpOrigins = append(rpOrigins, httpsOrigin)
		if isLoopbackHost(reqHost) {
			rpOrigins = append(rpOrigins, "http://"+r.Host)
		}
		if originHeader != "" {
			parsed, err := url.Parse(originHeader)
			if err != nil || parsed.Host == "" {
				return nil, errors.New("invalid origin header")
			}
			matched := false
			for _, allowed := range rpOrigins {
				if strings.EqualFold(originHeader, allowed) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, errors.New("origin does not match request host")
			}
		}
	}

	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: adminWAIssuer,
		RPOrigins:     rpOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		},
	})
}

func hasRecentWebAuthnAMR(info AuthInfo) bool {
	if !slices.Contains(info.AMR, "webauthn") || !slices.Contains(info.AMR, "uv") {
		return false
	}
	if info.IssuedAt.IsZero() {
		return false
	}
	return time.Since(info.IssuedAt) <= reauthWebAuthnMaxAge
}

func verifyReauth(authSvc *Service, u *pb.User, info AuthInfo, r *http.Request, bodyPassword string) (int, string) {
	if info.EnrollmentOnly {
		return 0, ""
	}
	if info.KeyID != "" {
		return http.StatusForbidden, "session login required"
	}
	if hasRecentWebAuthnAMR(info) {
		return 0, ""
	}
	if authSvc != nil && authSvc.LockoutStatus(u.Username).Locked {
		return http.StatusTooManyRequests, "account temporarily locked"
	}
	pw := bodyPassword
	if pw == "" {
		pw = r.Header.Get(headerAdminCurrentPassword)
	}
	if pw == "" {
		return http.StatusForbidden, "current password is required"
	}
	if err := bcrypt.CompareHashAndPassword(u.PasswordHash, []byte(pw)); err != nil {
		if authSvc != nil {
			authSvc.recordFailure(u.Username)
		}
		return http.StatusForbidden, "current password is incorrect"
	}
	return 0, ""
}

func generateAdminRecoveryCodes(count int) ([]string, [][]byte, error) {
	plain, err := halo.GenerateRecoveryCodes(count)
	if err != nil {
		return nil, nil, err
	}
	hashes := make([][]byte, 0, len(plain))
	for _, code := range plain {
		h, err := halo.HashRecoveryCode(code)
		if err != nil {
			return nil, nil, err
		}
		hashes = append(hashes, h)
	}
	return plain, hashes, nil
}

func setWACookieState(w http.ResponseWriter, sm *SessionManager, state waCookieState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	cookie, err := sm.CreateWAChallengeCookie(raw)
	if err != nil {
		return err
	}
	http.SetCookie(w, cookie)
	return nil
}

func readWACookieState(r *http.Request, sm *SessionManager) (waCookieState, error) {
	if sm == nil {
		return waCookieState{}, errors.New("session manager unavailable")
	}
	c, err := r.Cookie(WAChallengeCookieName)
	if err != nil {
		return waCookieState{}, errors.New("missing webauthn challenge cookie")
	}
	raw, err := sm.VerifyWAChallengeCookie(c.Value)
	if err != nil {
		return waCookieState{}, err
	}
	var state waCookieState
	if err := json.Unmarshal(raw, &state); err != nil {
		return waCookieState{}, errors.New("invalid webauthn challenge state")
	}
	return state, nil
}

func issueAdminSession(w http.ResponseWriter, sm *SessionManager, u *pb.User, amr []string) error {
	if sm == nil {
		return errors.New("session manager unavailable")
	}
	cookie, err := sm.Create(AuthInfo{
		Username:            u.Username,
		Role:                u.Role,
		AllowedDomains:      u.AllowedDomains,
		PasswordFingerprint: PasswordFingerprint(u.PasswordHash),
		SessionEpoch:        u.SessionEpoch,
		AMR:                 amr,
	})
	if err != nil {
		return err
	}
	http.SetCookie(w, cookie)
	return nil
}

func newAdminPasskeyID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "pk_" + hex.EncodeToString(raw[:]), nil
}

func storedAdminSignCount(u *pb.User, rawID []byte) uint32 {
	for _, pk := range u.Passkeys {
		if pk != nil && bytes.Equal(pk.RawId, rawID) {
			return pk.SignCount
		}
	}
	return 0
}

func isValidAdminPasskeyName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", errors.New("passkey name is required")
	}
	if len(trimmed) > 64 {
		return "", errors.New("passkey name must be at most 64 characters")
	}
	return trimmed, nil
}

// --- Handler self-service MFA & passkey endpoints ---

func (h *Handler) handleGetMeSecurity(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	var u *pb.User
	if h.store != nil {
		if found, ok := h.store.GetUser(info.Username); ok {
			u = found
		}
	}
	resp := MeSecurityResponse{
		Username:               info.Username,
		MFAEnabled:             userHasMFA(u),
		TOTPEnabled:            u != nil && u.TotpEnabled,
		PasskeyCount:           len(u.GetPasskeys()),
		RecoveryCodesRemaining: len(u.GetRecoveryCodeHashes()),
		MFARequired:            userMFARequired(h.store, u),
		AMR:                    nonNilStrings(info.AMR),
		Passkeys:               passkeyMetasFromUser(u),
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleTOTPBegin(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "mfa enrollment requires a session login")
		return
	}
	if h.sessionManager == nil {
		writeError(w, http.StatusServiceUnavailable, "session manager unavailable")
		return
	}
	u, ok := h.store.GetUser(info.Username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if u.TotpEnabled {
		writeError(w, http.StatusConflict, "totp is already enabled")
		return
	}
	bodyPW := decodeOptionalReauth(w, r)
	if status, msg := verifyReauth(h.authSvc, u, info, r, bodyPW); status != 0 {
		writeError(w, status, msg)
		return
	}

	secret, err := halo.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate totp secret")
		return
	}
	secretB32 := halo.EncodeTOTPSecretBase32(secret)
	otpauthURI := halo.BuildOTPAuthURI(adminWAIssuer, u.Username, secret)
	qrSVG, err := halo.GenerateQRSVG(otpauthURI)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to render qr code")
		return
	}

	if err := setWACookieState(w, h.sessionManager, waCookieState{
		Kind:      "totp_setup",
		Username:  u.Username,
		SecretB32: secretB32,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create setup cookie")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"secret":           secretB32,
		"secret_formatted": halo.FormatTOTPSecret(secret),
		"otpauth_uri":      otpauthURI,
		"qr_svg":           qrSVG,
	})
}

type totpConfirmRequest struct {
	Code            string `json:"code"`
	CurrentPassword string `json:"current_password"`
}

func (h *Handler) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "mfa enrollment requires a session login")
		return
	}
	state, err := readWACookieState(r, h.sessionManager)
	if err != nil || state.Kind != "totp_setup" || state.Username != info.Username || state.SecretB32 == "" {
		writeError(w, http.StatusBadRequest, "missing or expired totp setup session")
		return
	}

	var req totpConfirmRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	existing, exists := h.store.GetUser(info.Username)
	if !exists {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if existing.TotpEnabled {
		writeError(w, http.StatusConflict, "totp is already enabled")
		return
	}
	if status, msg := verifyReauth(h.authSvc, existing, info, r, req.CurrentPassword); status != 0 {
		writeError(w, status, msg)
		return
	}

	secret, err := halo.DecodeTOTPSecretBase32(state.SecretB32)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid totp setup secret")
		return
	}
	matchedStep, ok := halo.VerifyTOTP(secret, req.Code, time.Now(), 0)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid verification code")
		return
	}
	if !h.sessionManager.ConsumeChallenge("totp_setup:" + state.SecretB32) {
		writeError(w, http.StatusBadRequest, "totp setup challenge already used")
		return
	}

	updated := proto.Clone(existing).(*pb.User)
	updated.TotpSecret = secret
	updated.TotpEnabled = true
	updated.TotpLastStep = matchedStep

	plainCodes := []string{}
	if len(updated.RecoveryCodeHashes) == 0 {
		plain, hashes, err := generateAdminRecoveryCodes(halo.DefaultRecoveryCodeCount)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate recovery codes")
			return
		}
		plainCodes = plain
		updated.RecoveryCodeHashes = hashes
	}

	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	http.SetCookie(w, ClearWAChallengeCookie())
	if info.EnrollmentOnly {
		http.SetCookie(w, ClearMFAPendingCookie())
		if err := issueAdminSession(w, h.sessionManager, updated, []string{"pwd", "totp"}); err != nil {
			writeError(w, http.StatusInternalServerError, "session creation failed")
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":             true,
		"mfa_enabled":              true,
		"recovery_codes":           plainCodes,
		"recovery_codes_remaining": len(updated.RecoveryCodeHashes),
	})
}

type reauthRequest struct {
	CurrentPassword string `json:"current_password"`
}

func decodeOptionalReauth(w http.ResponseWriter, r *http.Request) string {
	if r.Body == nil || r.Body == http.NoBody {
		return ""
	}
	var req reauthRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	_ = json.NewDecoder(r.Body).Decode(&req)
	return req.CurrentPassword
}

func (h *Handler) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "session login required")
		return
	}
	existing, ok := h.store.GetUser(info.Username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if !existing.TotpEnabled {
		writeError(w, http.StatusBadRequest, "totp is not enabled")
		return
	}

	bodyPW := decodeOptionalReauth(w, r)
	if status, msg := verifyReauth(h.authSvc, existing, info, r, bodyPW); status != 0 {
		writeError(w, status, msg)
		return
	}

	if userMFARequired(h.store, existing) && len(existing.Passkeys) == 0 {
		writeError(w, http.StatusBadRequest, "cannot remove last mfa factor while admin_require_mfa is enabled")
		return
	}

	updated := proto.Clone(existing).(*pb.User)
	updated.TotpSecret = nil
	updated.TotpEnabled = false
	updated.TotpLastStep = 0
	if len(updated.Passkeys) == 0 {
		updated.RecoveryCodeHashes = nil
	}

	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":             false,
		"mfa_enabled":              userHasMFA(updated),
		"recovery_codes_remaining": len(updated.RecoveryCodeHashes),
	})
}

func (h *Handler) handleRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "session login required")
		return
	}
	existing, ok := h.store.GetUser(info.Username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if !userHasMFA(existing) {
		writeError(w, http.StatusBadRequest, "enable totp or a passkey before generating recovery codes")
		return
	}

	bodyPW := decodeOptionalReauth(w, r)
	if status, msg := verifyReauth(h.authSvc, existing, info, r, bodyPW); status != 0 {
		writeError(w, status, msg)
		return
	}

	plain, hashes, err := generateAdminRecoveryCodes(halo.DefaultRecoveryCodeCount)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate recovery codes")
		return
	}

	updated := proto.Clone(existing).(*pb.User)
	updated.RecoveryCodeHashes = hashes
	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_codes":           plain,
		"recovery_codes_remaining": len(hashes),
	})
}

type passkeyBeginRequest struct {
	Name            string `json:"name"`
	CurrentPassword string `json:"current_password"`
}

func (h *Handler) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "passkey registration requires a session login")
		return
	}
	if h.sessionManager == nil {
		writeError(w, http.StatusServiceUnavailable, "session manager unavailable")
		return
	}
	existing, ok := h.store.GetUser(info.Username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if len(existing.Passkeys) >= adminMaxPasskeysPerUser {
		writeError(w, http.StatusBadRequest, "maximum passkey limit reached")
		return
	}

	var req passkeyBeginRequest
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, adminWAMaxBodyBytes)
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	if status, msg := verifyReauth(h.authSvc, existing, info, r, req.CurrentPassword); status != 0 {
		writeError(w, status, msg)
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = adminDefaultPasskeyName
	}
	if len(name) > 64 {
		name = name[:64]
	}

	wa, err := resolveAdminWebAuthn(h.store, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	exclude := make([]protocol.CredentialDescriptor, 0, len(existing.Passkeys))
	for _, pk := range existing.Passkeys {
		if pk != nil && len(pk.RawId) > 0 {
			exclude = append(exclude, protocol.CredentialDescriptor{
				Type:         protocol.PublicKeyCredentialType,
				CredentialID: pk.RawId,
			})
		}
	}

	creation, session, err := wa.BeginRegistration(
		adminWAUser{u: existing},
		webauthn.WithExclusions(exclude),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to start passkey registration")
		return
	}

	if err := setWACookieState(w, h.sessionManager, waCookieState{
		Kind:     "register",
		Username: existing.Username,
		Name:     name,
		Session:  *session,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create passkey challenge cookie")
		return
	}

	writeJSON(w, http.StatusOK, creation)
}

func (h *Handler) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "passkey registration requires a session login")
		return
	}
	state, err := readWACookieState(r, h.sessionManager)
	http.SetCookie(w, ClearWAChallengeCookie())
	if err != nil || state.Kind != "register" || state.Username != info.Username {
		writeError(w, http.StatusBadRequest, "missing or expired passkey challenge")
		return
	}
	if !h.sessionManager.ConsumeChallenge(state.Session.Challenge) {
		writeError(w, http.StatusBadRequest, "webauthn challenge already used")
		return
	}

	existing, ok := h.store.GetUser(info.Username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	wa, err := resolveAdminWebAuthn(h.store, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, adminWAMaxBodyBytes)
	cred, err := wa.FinishRegistration(adminWAUser{u: existing}, state.Session, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "passkey verification failed")
		return
	}

	pkID, err := newAdminPasskeyID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate passkey id")
		return
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	now := time.Now().UTC().Unix()
	pk := &pb.HaloPasskeyCredential{
		Id:              pkID,
		Name:            state.Name,
		RawId:           append([]byte(nil), cred.ID...),
		PublicKey:       append([]byte(nil), cred.PublicKey...),
		AttestationType: cred.AttestationType,
		Aaguid:          append([]byte(nil), cred.Authenticator.AAGUID...),
		SignCount:       cred.Authenticator.SignCount,
		BackupEligible:  cred.Flags.BackupEligible,
		BackupState:     cred.Flags.BackupState,
		Transports:      transports,
		CreatedAtUnix:   now,
	}

	updated := proto.Clone(existing).(*pb.User)
	updated.Passkeys = append(updated.Passkeys, pk)

	plainCodes := []string{}
	if len(updated.RecoveryCodeHashes) == 0 {
		plain, hashes, err := generateAdminRecoveryCodes(halo.DefaultRecoveryCodeCount)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate recovery codes")
			return
		}
		plainCodes = plain
		updated.RecoveryCodeHashes = hashes
	}

	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if info.EnrollmentOnly {
		http.SetCookie(w, ClearMFAPendingCookie())
		if err := issueAdminSession(w, h.sessionManager, updated, []string{"pwd", "webauthn"}); err != nil {
			writeError(w, http.StatusInternalServerError, "session creation failed")
			return
		}
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"passkey":                  passkeyMetaFromProto(pk),
		"mfa_enabled":              true,
		"recovery_codes":           plainCodes,
		"recovery_codes_remaining": len(updated.RecoveryCodeHashes),
	})
}

type passkeyRenameRequest struct {
	Name string `json:"name"`
}

func (h *Handler) handlePasskeyRename(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "session login required")
		return
	}
	pkID := r.PathValue("id")
	var req passkeyRenameRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	name, err := isValidAdminPasskeyName(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, ok := h.store.GetUser(info.Username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	updated := proto.Clone(existing).(*pb.User)
	var renamed *pb.HaloPasskeyCredential
	for _, pk := range updated.Passkeys {
		if pk != nil && pk.Id == pkID {
			pk.Name = name
			renamed = pk
			break
		}
	}
	if renamed == nil {
		writeError(w, http.StatusNotFound, "passkey not found")
		return
	}

	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkey": passkeyMetaFromProto(renamed)})
}

func (h *Handler) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "session login required")
		return
	}
	pkID := r.PathValue("id")
	existing, ok := h.store.GetUser(info.Username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	bodyPW := decodeOptionalReauth(w, r)
	if status, msg := verifyReauth(h.authSvc, existing, info, r, bodyPW); status != 0 {
		writeError(w, status, msg)
		return
	}

	found := false
	kept := make([]*pb.HaloPasskeyCredential, 0, len(existing.Passkeys))
	for _, pk := range existing.Passkeys {
		if pk != nil && pk.Id == pkID {
			found = true
			continue
		}
		kept = append(kept, pk)
	}
	if !found {
		writeError(w, http.StatusNotFound, "passkey not found")
		return
	}
	if userMFARequired(h.store, existing) && !existing.TotpEnabled && len(kept) == 0 {
		writeError(w, http.StatusBadRequest, "cannot remove last mfa factor while admin_require_mfa is enabled")
		return
	}

	updated := proto.Clone(existing).(*pb.User)
	updated.Passkeys = kept
	if !updated.TotpEnabled && len(updated.Passkeys) == 0 {
		updated.RecoveryCodeHashes = nil
	}

	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":                  pkID,
		"mfa_enabled":              userHasMFA(updated),
		"recovery_codes_remaining": len(updated.RecoveryCodeHashes),
	})
}

func (h *Handler) handleRevokeOwnSessions(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	if info.KeyID != "" {
		writeError(w, http.StatusForbidden, "session login required")
		return
	}
	existing, ok := h.store.GetUser(info.Username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	updated := proto.Clone(existing).(*pb.User)
	updated.SessionEpoch++
	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if h.sessionManager != nil {
		_ = issueAdminSession(w, h.sessionManager, updated, info.AMR)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "revoked",
		"session_epoch": updated.SessionEpoch,
	})
}

// --- Admin user management MFA & session revocation endpoints ---

func (h *Handler) handleAdminResetMFA(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	username := r.PathValue("username")
	existing, ok := h.store.GetUser(username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	updated := proto.Clone(existing).(*pb.User)
	updated.TotpSecret = nil
	updated.TotpEnabled = false
	updated.TotpLastStep = 0
	updated.RecoveryCodeHashes = nil
	updated.Passkeys = nil
	updated.SessionEpoch++

	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.logger.Info("admin reset user mfa", "target_user", username)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "mfa_reset",
		"username":      username,
		"session_epoch": updated.SessionEpoch,
	})
}

func (h *Handler) handleAdminRevokeSessions(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	username := r.PathValue("username")
	existing, ok := h.store.GetUser(username)
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	updated := proto.Clone(existing).(*pb.User)
	updated.SessionEpoch++

	if err := h.propose(pb.EntryType_USER_UPDATE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.logger.Info("admin revoked user sessions", "target_user", username)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "revoked",
		"username":      username,
		"session_epoch": updated.SessionEpoch,
	})
}

// --- UIServer login MFA & passkey endpoints ---

func (s *UIServer) proposeUserUpdate(u *pb.User) error {
	if s.proposer == nil || !s.proposer.IsLeader() {
		return errUINoLeader
	}
	payload, err := proto.Marshal(u)
	if err != nil {
		return fmt.Errorf("marshal user update: %w", err)
	}
	return s.proposer.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_USER_UPDATE,
		Payload: payload,
	}, raftTimeout)
}

func (s *UIServer) requireMFAPending(w http.ResponseWriter, r *http.Request) (MFAPendingPayload, *pb.User, bool) {
	if s.session == nil || s.auth == nil || s.auth.users == nil {
		writeError(w, http.StatusServiceUnavailable, "authentication service unavailable")
		return MFAPendingPayload{}, nil, false
	}
	c, err := r.Cookie(MFAPendingCookieName)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "mfa session required")
		return MFAPendingPayload{}, nil, false
	}
	pending, err := s.session.VerifyMFAPending(c.Value)
	if err != nil || pending.Purpose != mfaPendingPurposeVerify {
		writeError(w, http.StatusUnauthorized, "mfa session expired or invalid")
		return MFAPendingPayload{}, nil, false
	}
	u, ok := s.auth.users.GetUser(pending.Username)
	if !ok {
		writeError(w, http.StatusUnauthorized, "mfa session invalid")
		return MFAPendingPayload{}, nil, false
	}
	curFP := PasswordFingerprint(u.PasswordHash)
	if pending.SessionEpoch != u.SessionEpoch || pending.PasswordFingerprint == "" || pending.PasswordFingerprint != curFP {
		http.SetCookie(w, ClearMFAPendingCookie())
		writeError(w, http.StatusUnauthorized, "mfa session invalidated")
		return MFAPendingPayload{}, nil, false
	}
	if s.auth.LockoutStatus(u.Username).Locked {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "account temporarily locked")
		return MFAPendingPayload{}, nil, false
	}
	return pending, u, true
}

func (s *UIServer) buildLoginMeResponse(u *pb.User, amr []string) MeResponse {
	info := AuthInfo{
		Username:       u.Username,
		Role:           u.Role,
		AllowedDomains: u.AllowedDomains,
		SessionEpoch:   u.SessionEpoch,
		AMR:            amr,
	}
	resp := MeResponse{
		Username:       u.Username,
		Role:           u.Role.String(),
		IsAdmin:        info.IsAdmin(),
		CanManage:      info.CanManage(),
		AllowedDomains: nonNilStrings(u.AllowedDomains),
	}
	populateMeResponseMFA(&resp, u, info, s.configStore)
	return resp
}

type mfaTOTPVerifyRequest struct {
	Code string `json:"code"`
}

func (s *UIServer) handleLoginMFATOTP(w http.ResponseWriter, r *http.Request) {
	if !s.allowLoginIP(r.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	_, u, ok := s.requireMFAPending(w, r)
	if !ok {
		return
	}
	if s.auth.LockoutStatus(u.Username).Locked {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "account temporarily locked")
		return
	}

	var req mfaTOTPVerifyRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		writeError(w, http.StatusBadRequest, "verification code is required")
		return
	}

	var updated *pb.User
	var method string
	var replayKey string

	if u.TotpEnabled && len(u.TotpSecret) > 0 {
		if matchedStep, matched := halo.VerifyTOTP(u.TotpSecret, code, time.Now(), u.TotpLastStep); matched {
			updated = proto.Clone(u).(*pb.User)
			updated.TotpLastStep = matchedStep
			method = "totp"
			replayKey = "totp:" + u.Username + ":" + strconv.FormatInt(matchedStep, 10)
		}
	}
	if method == "" && len(u.RecoveryCodeHashes) > 0 {
		if remaining, matched := halo.ConsumeRecoveryCode(u.RecoveryCodeHashes, code); matched {
			updated = proto.Clone(u).(*pb.User)
			updated.RecoveryCodeHashes = remaining
			method = "recovery"
			normCode := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(code, "-", ""), " ", ""))
			replayKey = "recovery:" + u.Username + ":" + normCode
		}
	}

	if method == "" {
		s.auth.recordFailure(u.Username)
		s.auth.recordLoginAudit(u.Username, "mfa_failed")
		writeError(w, http.StatusUnauthorized, "invalid verification code")
		return
	}
	if !s.session.ConsumeChallenge(replayKey) {
		s.auth.recordFailure(u.Username)
		s.auth.recordLoginAudit(u.Username, "mfa_replay")
		writeError(w, http.StatusUnauthorized, "verification code already used")
		return
	}

	if err := s.proposeUserUpdate(updated); err != nil {
		if errors.Is(err, errUINoLeader) {
			writeError(w, http.StatusServiceUnavailable, "no leader available")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.auth.UnlockUser(updated.Username)
	s.auth.recordLoginAudit(updated.Username, "success")
	amr := []string{"pwd", method}
	if err := issueAdminSession(w, s.session, updated, amr); err != nil {
		writeError(w, http.StatusInternalServerError, "session creation failed")
		return
	}
	http.SetCookie(w, ClearMFAPendingCookie())
	http.SetCookie(w, ClearWAChallengeCookie())

	writeJSON(w, http.StatusOK, s.buildLoginMeResponse(updated, amr))
}

func (s *UIServer) handleLoginMFAPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if !s.allowLoginIP(r.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	_, u, ok := s.requireMFAPending(w, r)
	if !ok {
		return
	}
	if len(u.Passkeys) == 0 {
		writeError(w, http.StatusBadRequest, "no passkeys registered")
		return
	}

	wa, err := resolveAdminWebAuthn(s.configStore, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	assertion, session, err := wa.BeginLogin(adminWAUser{u: u},
		webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to start passkey mfa")
		return
	}

	if err := setWACookieState(w, s.session, waCookieState{
		Kind:     "mfa",
		Username: u.Username,
		Session:  *session,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store challenge")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (s *UIServer) handleLoginMFAPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	if !s.allowLoginIP(r.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	pending, u, ok := s.requireMFAPending(w, r)
	if !ok {
		return
	}
	if s.auth.LockoutStatus(u.Username).Locked {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "account temporarily locked")
		return
	}
	state, err := readWACookieState(r, s.session)
	http.SetCookie(w, ClearWAChallengeCookie())
	if err != nil || state.Kind != "mfa" || state.Username != pending.Username {
		writeError(w, http.StatusBadRequest, "missing or expired passkey challenge")
		return
	}
	if !s.session.ConsumeChallenge(state.Session.Challenge) {
		writeError(w, http.StatusBadRequest, "webauthn challenge already used")
		return
	}

	wa, err := resolveAdminWebAuthn(s.configStore, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, adminWAMaxBodyBytes+1))
	if err != nil || len(bodyBytes) > adminWAMaxBodyBytes {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(bodyBytes))
	if err != nil {
		s.auth.recordFailure(u.Username)
		writeError(w, http.StatusBadRequest, "malformed passkey assertion")
		return
	}

	cred, err := wa.ValidateLogin(adminWAUser{u: u}, state.Session, parsed)
	if err != nil {
		s.auth.recordFailure(u.Username)
		s.auth.recordLoginAudit(u.Username, "mfa_failed")
		writeError(w, http.StatusUnauthorized, "passkey verification failed")
		return
	}

	updated, err := s.updatePasskeyAfterAssertion(u, cred)
	if err != nil {
		if errors.Is(err, errUINoLeader) {
			writeError(w, http.StatusServiceUnavailable, "no leader available")
			return
		}
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	s.auth.UnlockUser(updated.Username)
	s.auth.recordLoginAudit(updated.Username, "success")
	amr := []string{"pwd", "webauthn"}
	if parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		amr = append(amr, "uv")
	}
	if err := issueAdminSession(w, s.session, updated, amr); err != nil {
		writeError(w, http.StatusInternalServerError, "session creation failed")
		return
	}
	http.SetCookie(w, ClearMFAPendingCookie())
	writeJSON(w, http.StatusOK, s.buildLoginMeResponse(updated, amr))
}

type passkeyLoginBeginRequest struct {
	Username string `json:"username"`
}

func (s *UIServer) handleLoginPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if !s.allowLoginIP(r.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	if s.session == nil || s.auth == nil || s.auth.users == nil {
		writeError(w, http.StatusServiceUnavailable, "authentication service unavailable")
		return
	}

	var req passkeyLoginBeginRequest
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, adminWAMaxBodyBytes)
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	wa, err := resolveAdminWebAuthn(s.configStore, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Unconditionally use discoverable login with required user verification on the
	// unauthenticated endpoint to prevent username/passkey enumeration and ensure
	// passwordless login never accepts possession-only keys.
	assertion, session, err := wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to start passkey login")
		return
	}
	state := waCookieState{Kind: "discoverable", Session: *session}

	if err := setWACookieState(w, s.session, state); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store challenge")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (s *UIServer) handleLoginPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	if !s.allowLoginIP(r.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	if s.session == nil || s.auth == nil || s.auth.users == nil {
		writeError(w, http.StatusServiceUnavailable, "authentication service unavailable")
		return
	}

	state, err := readWACookieState(r, s.session)
	http.SetCookie(w, ClearWAChallengeCookie())
	if err != nil || (state.Kind != "login" && state.Kind != "discoverable") {
		writeError(w, http.StatusBadRequest, "missing or expired passkey challenge")
		return
	}
	if !s.session.ConsumeChallenge(state.Session.Challenge) {
		writeError(w, http.StatusBadRequest, "webauthn challenge already used")
		return
	}

	wa, err := resolveAdminWebAuthn(s.configStore, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, adminWAMaxBodyBytes+1))
	if err != nil || len(bodyBytes) > adminWAMaxBodyBytes {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(bodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed passkey assertion")
		return
	}

	var (
		user *pb.User
		cred *webauthn.Credential
	)

	if state.Kind == "login" && state.Username != "" {
		u, ok := s.auth.users.GetUser(state.Username)
		if !ok {
			writeError(w, http.StatusUnauthorized, "passkey verification failed")
			return
		}
		if s.auth.LockoutStatus(u.Username).Locked {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "account temporarily locked")
			return
		}
		cred, err = wa.ValidateLogin(adminWAUser{u: u}, state.Session, parsed)
		if err != nil {
			s.auth.recordFailure(u.Username)
			s.auth.recordLoginAudit(u.Username, "failed")
			writeError(w, http.StatusUnauthorized, "passkey verification failed")
			return
		}
		user = u
	} else {
		lookup := func(rawID, userHandle []byte) (webauthn.User, error) {
			if len(userHandle) > 0 {
				if u, ok := s.auth.users.GetUser(string(userHandle)); ok {
					return adminWAUser{u: u}, nil
				}
			}
			for _, u := range s.auth.users.ListUsers() {
				for _, pk := range u.Passkeys {
					if pk != nil && (bytes.Equal(pk.RawId, rawID) || (len(pk.Id) > 0 && pk.Id == base64.RawURLEncoding.EncodeToString(rawID))) {
						return adminWAUser{u: u}, nil
					}
				}
			}
			return nil, errors.New("unknown passkey user")
		}
		waUser, c, vErr := wa.ValidatePasskeyLogin(lookup, state.Session, parsed)
		if vErr != nil {
			s.auth.recordLoginAudit("", "failed")
			writeError(w, http.StatusUnauthorized, "passkey verification failed")
			return
		}
		au, ok := waUser.(adminWAUser)
		if !ok || au.u == nil {
			writeError(w, http.StatusUnauthorized, "passkey verification failed")
			return
		}
		user = au.u
		cred = c
		if s.auth.LockoutStatus(user.Username).Locked {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "account temporarily locked")
			return
		}
	}

	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		s.auth.recordLoginAudit(user.Username, "uv_required")
		writeError(w, http.StatusForbidden, "user verification required for passwordless passkey login")
		return
	}

	updated, err := s.updatePasskeyAfterAssertion(user, cred)
	if err != nil {
		if errors.Is(err, errUINoLeader) {
			writeError(w, http.StatusServiceUnavailable, "no leader available")
			return
		}
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	s.auth.UnlockUser(updated.Username)
	s.auth.recordLoginAudit(updated.Username, "success")
	s.auth.mu.Lock()
	hook := s.auth.lastLoginHook
	s.auth.mu.Unlock()
	if hook != nil {
		hook(updated.Username, time.Now().UTC())
	}

	amr := []string{"webauthn", "uv"}
	if err := issueAdminSession(w, s.session, updated, amr); err != nil {
		writeError(w, http.StatusInternalServerError, "session creation failed")
		return
	}
	http.SetCookie(w, ClearMFAPendingCookie())
	writeJSON(w, http.StatusOK, s.buildLoginMeResponse(updated, amr))
}

func (s *UIServer) updatePasskeyAfterAssertion(u *pb.User, cred *webauthn.Credential) (*pb.User, error) {
	oldCount := storedAdminSignCount(u, cred.ID)
	newCount := cred.Authenticator.SignCount
	if cred.Authenticator.CloneWarning || (oldCount > 0 && newCount <= oldCount) {
		return nil, errors.New("authenticator clone detected")
	}

	updated := proto.Clone(u).(*pb.User)
	now := time.Now().UTC().Unix()
	matched := false
	for _, pk := range updated.Passkeys {
		if pk != nil && bytes.Equal(pk.RawId, cred.ID) {
			pk.SignCount = newCount
			pk.LastUsedAtUnix = now
			matched = true
			break
		}
	}
	if !matched {
		return nil, errors.New("passkey not found")
	}
	if err := s.proposeUserUpdate(updated); err != nil {
		return nil, err
	}
	return updated, nil
}
