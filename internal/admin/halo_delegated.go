package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"sort"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo"
	haloemail "github.com/flaron-cdn/flaron/internal/halo/email"
	"google.golang.org/protobuf/proto"
)

const (
	minHaloInviteTTLHours  = 1
	maxHaloInviteTTLHours  = 168
	defaultHaloInviteTTL   = 72
	minHaloResetTTLMinutes = 5
	maxHaloResetTTLMinutes = 1440
	defaultHaloResetTTLMin = 30
)

type HaloInviteDTO struct {
	TokenHash     string   `json:"token_hash"`
	Username      string   `json:"username,omitempty"`
	LockUsername  bool     `json:"lock_username,omitempty"`
	DisplayName   string   `json:"display_name,omitempty"`
	Email         string   `json:"email,omitempty"`
	Roles         []string `json:"roles"`
	Groups        []string `json:"groups"`
	RealmRole     string   `json:"realm_role,omitempty"`
	CreatedBy     string   `json:"created_by,omitempty"`
	CreatedAtUnix int64    `json:"created_at_unix"`
	ExpiresAtUnix int64    `json:"expires_at_unix"`
}

type HaloInviteRequest struct {
	Username     string   `json:"username,omitempty"`
	LockUsername bool     `json:"lock_username,omitempty"`
	DisplayName  string   `json:"display_name,omitempty"`
	Email        string   `json:"email,omitempty"`
	Roles        []string `json:"roles,omitempty"`
	Groups       []string `json:"groups,omitempty"`
	RealmRole    string   `json:"realm_role,omitempty"`
	TTLHours     int      `json:"ttl_hours,omitempty"`
	BaseURL      string   `json:"base_url,omitempty"`
	ReturnTo     string   `json:"return_to,omitempty"`
	SendEmail    bool     `json:"send_email,omitempty"`
}

type HaloInviteCreateResponse struct {
	HaloInviteDTO
	InviteURL  string `json:"invite_url"`
	EmailSent  bool   `json:"email_sent"`
	EmailError string `json:"email_error,omitempty"`
}

type HaloResetLinkRequest struct {
	TTLMinutes int    `json:"ttl_minutes,omitempty"`
	ClearMFA   bool   `json:"clear_mfa,omitempty"`
	BaseURL    string `json:"base_url,omitempty"`
}

type HaloResetLinkResponse struct {
	TokenHash     string `json:"token_hash"`
	ResetURL      string `json:"reset_url"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
	MFACleared    bool   `json:"mfa_cleared"`
}

type HaloRoleUpsertRequest struct {
	Label       string `json:"label,omitempty"`
	Description string `json:"description,omitempty"`
}

type HaloGroupUpsertRequest struct {
	Label          string   `json:"label,omitempty"`
	Description    string   `json:"description,omitempty"`
	Roles          []string `json:"roles,omitempty"`
	IncludedGroups []string `json:"included_groups,omitempty"`
}

func haloRoleDefsToDTO(defs []*pb.HaloRoleDef) []HaloRoleDefDTO {
	if len(defs) == 0 {
		return nil
	}
	out := make([]HaloRoleDefDTO, 0, len(defs))
	for _, d := range defs {
		if d == nil {
			continue
		}
		out = append(out, HaloRoleDefDTO{
			Name:        d.Name,
			Label:       d.Label,
			Description: d.Description,
		})
	}
	return out
}

func haloGroupDefsToDTO(defs []*pb.HaloGroupDef) []HaloGroupDefDTO {
	if len(defs) == 0 {
		return nil
	}
	out := make([]HaloGroupDefDTO, 0, len(defs))
	for _, d := range defs {
		if d == nil {
			continue
		}
		out = append(out, HaloGroupDefDTO{
			Name:           d.Name,
			Label:          d.Label,
			Description:    d.Description,
			Roles:          nonNilStrings(d.Roles),
			IncludedGroups: nonNilStrings(d.IncludedGroups),
		})
	}
	return out
}

func haloRoleDefsFromDTO(defs []HaloRoleDefDTO) ([]*pb.HaloRoleDef, error) {
	if len(defs) == 0 {
		return nil, nil
	}
	raw := make([]*pb.HaloRoleDef, 0, len(defs))
	for _, d := range defs {
		raw = append(raw, &pb.HaloRoleDef{
			Name:        d.Name,
			Label:       d.Label,
			Description: d.Description,
		})
	}
	return halo.ValidateRoleDefinitions(raw)
}

func haloGroupDefsFromDTO(defs []HaloGroupDefDTO) ([]*pb.HaloGroupDef, error) {
	if len(defs) == 0 {
		return nil, nil
	}
	raw := make([]*pb.HaloGroupDef, 0, len(defs))
	for _, d := range defs {
		raw = append(raw, &pb.HaloGroupDef{
			Name:           d.Name,
			Label:          d.Label,
			Description:    d.Description,
			Roles:          d.Roles,
			IncludedGroups: d.IncludedGroups,
		})
	}
	return halo.ValidateGroupDefinitions(raw)
}

func normalizeRBACSlugList(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		slug, err := halo.ValidateRBACSlug(trimmed)
		if err != nil {
			return nil, err
		}
		if seen[slug] {
			continue
		}
		seen[slug] = true
		out = append(out, slug)
	}
	return out, nil
}

func (h *Handler) writeHaloRealm(ctx context.Context, realm *pb.HaloRealm) error {
	if !h.proposer.IsLeader() && h.haloMutator != nil {
		return h.haloMutator.ApplyRealm(ctx, realm)
	}
	return h.propose(pb.EntryType_HALO_REALM_UPSERT, realm)
}

func (h *Handler) ensureHaloRealmMetaWriteTarget(w http.ResponseWriter, r *http.Request, realm *pb.HaloRealm) bool {
	if realm.EncryptUsersAtRest && !h.proposer.IsLeader() && h.haloMutator != nil {
		return true
	}
	return h.requireLeader(w, r)
}

func (h *Handler) validateHaloActionBaseURL(raw string, realm *pb.HaloRealm) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if bound := h.boundDomainsForRealm(realm.Id); len(bound) > 0 {
			return "https://" + bound[0], nil
		}
		return "https://example.com", nil
	}
	if len(trimmed) > 2048 {
		return "", errors.New("base_url exceeds maximum length of 2048")
	}
	for _, ch := range trimmed {
		if ch <= 0x20 || ch == 0x7f || ch == '\\' {
			return "", errors.New("base_url contains invalid characters")
		}
	}
	if strings.Contains(trimmed, "#") || strings.Contains(trimmed, "?") {
		return "", errors.New("base_url must not contain query parameters or fragments")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("base_url is not a valid url")
	}
	if u.User != nil {
		return "", errors.New("base_url must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("base_url must not contain query parameters or fragments")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", errors.New("base_url must include a host")
	}
	switch scheme {
	case "https":
		// Allowed.
	case "http":
		isOnion := strings.HasSuffix(hostname, ".onion") && len(hostname) > len(".onion") && !strings.Contains(hostname, "*")
		isLoopback := hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
		if !isOnion && !isLoopback {
			return "", errors.New("base_url must use https unless targeting a .onion or registered loopback oidc client origin")
		}
		if isLoopback && !h.matchesEnabledOIDCOrigin(realm.Id, scheme, host) {
			return "", errors.New("http loopback base_url must match an enabled oidc client origin")
		}
	default:
		return "", errors.New("base_url scheme must be https or http for .onion/loopback")
	}
	return strings.TrimRight(trimmed, "/"), nil
}

func (h *Handler) matchesEnabledOIDCOrigin(realmID, scheme, host string) bool {
	if h.store == nil {
		return false
	}
	for _, c := range h.store.ListHaloOIDCClients(realmID) {
		if c == nil || !c.Enabled {
			continue
		}
		for _, raw := range append(c.RedirectUris, c.PostLogoutRedirectUris...) {
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			if strings.EqualFold(u.Scheme, scheme) && strings.EqualFold(u.Host, host) {
				return true
			}
		}
	}
	return false
}

func (h *Handler) recordHaloAdminAudit(r *http.Request, action, realmID, detail string) {
	if h.auditStore == nil {
		return
	}
	info, _ := GetAuthInfoFromRequest(r)
	h.auditStore.Record(AuditEntry{
		Timestamp: time.Now().UTC(),
		User:      info.Username,
		KeyID:     info.KeyID,
		Action:    action,
		Resource:  realmID,
		Result:    "success",
		Detail:    detail,
	})
}

func (h *Handler) fanoutEffectiveRolesChanged(oldRealm, newRealm *pb.HaloRealm) {
	if h.haloWebhooks == nil || newRealm == nil {
		return
	}
	if newRealm.EncryptUsersAtRest && h.nodeID != "" {
		if compliant, _ := h.store.IsNodeIDCompliantForHaloRealm(newRealm, h.nodeID); !compliant {
			return
		}
	}
	for _, u := range h.listDecryptedHaloUsers(newRealm) {
		oldRoles, oldGroups := halo.ResolveEffectiveRolesAndGroups(oldRealm, u.Roles, u.Groups)
		newRoles, newGroups := halo.ResolveEffectiveRolesAndGroups(newRealm, u.Roles, u.Groups)
		if stringSlicesEqualUnordered(oldRoles, newRoles) && stringSlicesEqualUnordered(oldGroups, newGroups) {
			continue
		}
		h.emitHaloUserWebhook(newRealm.Id, halo.WebhookEventUserRolesChanged, u, map[string]any{
			"previous_roles":   nonNilStrings(oldRoles),
			"previous_groups":  nonNilStrings(oldGroups),
			"effective_roles":  nonNilStrings(newRoles),
			"effective_groups": nonNilStrings(newGroups),
		})
	}
}

func (h *Handler) handleListHaloInvites(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	now := time.Now().Unix()
	tokens := h.listDecryptedHaloTokens(realm)
	out := make([]HaloInviteDTO, 0)
	for _, tok := range tokens {
		if tok.Purpose != "invite" || tok.ExpiresAtUnix <= now {
			continue
		}
		out = append(out, HaloInviteDTO{
			TokenHash:     tok.TokenHash,
			Username:      tok.Username,
			LockUsername:  tok.LockUsername,
			DisplayName:   tok.DisplayName,
			Email:         tok.Email,
			Roles:         nonNilStrings(tok.Roles),
			Groups:        nonNilStrings(tok.Groups),
			RealmRole:     tok.RealmRole,
			CreatedBy:     tok.CreatedBy,
			CreatedAtUnix: tok.CreatedAtUnix,
			ExpiresAtUnix: tok.ExpiresAtUnix,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAtUnix > out[j].CreatedAtUnix
	})
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleCreateHaloRealmInvite(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWriteTarget(w, r, realm) {
		return
	}

	var req HaloInviteRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	username := strings.TrimSpace(req.Username)
	emailAddr := strings.TrimSpace(req.Email)
	if emailAddr != "" {
		if _, err := mail.ParseAddress(emailAddr); err != nil {
			writeError(w, http.StatusBadRequest, "invalid email address")
			return
		}
		if _, dup := h.findDecryptedHaloUserByEmail(realm, emailAddr); dup {
			writeError(w, http.StatusConflict, "user with this email already exists in realm")
			return
		}
	}
	if username != "" {
		if _, dup := h.findDecryptedHaloUserByUsername(realm, username); dup {
			writeError(w, http.StatusConflict, "username already exists in realm")
			return
		}
	}
	realmRole, err := halo.ValidateRealmRole(req.RealmRole)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	roles, err := normalizeRBACSlugList(req.Roles)
	if err != nil {
		writeError(w, http.StatusBadRequest, "roles: "+err.Error())
		return
	}
	groups, err := normalizeRBACSlugList(req.Groups)
	if err != nil {
		writeError(w, http.StatusBadRequest, "groups: "+err.Error())
		return
	}

	ttlHours := req.TTLHours
	if ttlHours == 0 {
		if realm.AuthPolicy != nil && realm.AuthPolicy.InviteTokenTtlHours > 0 {
			ttlHours = int(realm.AuthPolicy.InviteTokenTtlHours)
		} else {
			ttlHours = defaultHaloInviteTTL
		}
	}
	if ttlHours < minHaloInviteTTLHours || ttlHours > maxHaloInviteTTLHours {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("ttl_hours must be between %d and %d", minHaloInviteTTLHours, maxHaloInviteTTLHours))
		return
	}

	baseURL, err := h.validateHaloActionBaseURL(req.BaseURL, realm)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var metadataJSON string
	if rawRT := strings.TrimSpace(req.ReturnTo); rawRT != "" {
		hs := h.haloStore
		if hs == nil {
			hs = halo.NewStore()
			hs.SyncRealm(realm)
			for _, d := range h.boundDomainsForRealm(realm.Id) {
				hs.Sync(d, &pb.HaloConfig{Enabled: true, RealmId: realm.Id})
			}
			hs.SyncOIDCClients(h.store.ListHaloOIDCClients(realm.Id))
		}
		validRT := halo.ValidateAccountReturnTo(rawRT, realm, hs, "")
		if validRT == "" {
			writeError(w, http.StatusBadRequest, "return_to must match an enabled oidc client origin, bound realm domain, or realm default_return_url")
			return
		}
		metaBytes, mErr := json.Marshal(map[string]string{"return_to": validRT})
		if mErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to encode invite metadata")
			return
		}
		metadataJSON = string(metaBytes)
	}
	now := time.Now()
	exp := now.Add(time.Duration(ttlHours) * time.Hour)
	if changed, updatedRealm, err := halo.EnsureAdHocDefinitions(realm, roles, groups); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	} else if changed {
		updatedRealm.UpdatedAtUnix = now.Unix()
		if err := h.writeHaloRealm(r.Context(), updatedRealm); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		realm = updatedRealm
	}

	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate invite token")
		return
	}
	plainToken := base64.RawURLEncoding.EncodeToString(rawTok[:])
	sum := sha256.Sum256([]byte(plainToken))
	tokHash := hex.EncodeToString(sum[:])

	info, _ := GetAuthInfoFromRequest(r)
	tok := &pb.HaloTokenRecord{
		RealmId:       realm.Id,
		TokenHash:     tokHash,
		Purpose:       "invite",
		Username:      username,
		LockUsername:  req.LockUsername,
		DisplayName:   strings.TrimSpace(req.DisplayName),
		Email:         emailAddr,
		Roles:         roles,
		Groups:        groups,
		RealmRole:     realmRole,
		CreatedBy:     info.Username,
		MetadataJson:  metadataJSON,
		ExpiresAtUnix: exp.Unix(),
		CreatedAtUnix: now.Unix(),
	}
	if err := h.writeHaloTokenRecord(r.Context(), realm, tok); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	inviteURL := baseURL + halo.EndpointRegister + "?invite=" + plainToken
	emailSent := false
	emailErr := ""

	if emailAddr != "" && req.SendEmail && realm.EmailProviderId != "" {
		if prov, ok := h.store.GetHaloEmailProvider(realm.EmailProviderId); ok {
			sender, sInitErr := haloemail.NewSender(haloEmailProviderToConfig(prov), h.haloEmailSenderOpts...)
			if sInitErr != nil {
				emailErr = sInitErr.Error()
			} else {
				subject, htmlBody, textBody, rErr := halo.NewRenderer().RenderEmail("invite", realm.Theme, halo.EmailData{
					BrandName: realm.DisplayName,
					Domain:    strings.TrimPrefix(strings.TrimPrefix(baseURL, "https://"), "http://"),
					ActionURL: inviteURL,
					Username:  username,
					Email:     emailAddr,
					ExpiresIn: fmt.Sprintf("%d hours", ttlHours),
				})
				if rErr != nil {
					emailErr = rErr.Error()
				} else if _, sErr := sender.Send(r.Context(), haloemail.Message{
					To:       emailAddr,
					Subject:  subject,
					HTMLBody: htmlBody,
					TextBody: textBody,
				}); sErr != nil {
					emailErr = sErr.Error()
				} else {
					emailSent = true
				}
			}
		}
	}

	h.recordHaloAdminAudit(r, "halo.invite_created", realm.Id, fmt.Sprintf("hash=%s realm_role=%s", tokHash[:min(12, len(tokHash))], realmRole))
	writeJSON(w, http.StatusCreated, HaloInviteCreateResponse{
		HaloInviteDTO: HaloInviteDTO{
			TokenHash:     tokHash,
			Username:      username,
			LockUsername:  req.LockUsername,
			DisplayName:   tok.DisplayName,
			Email:         emailAddr,
			Roles:         nonNilStrings(roles),
			Groups:        nonNilStrings(groups),
			RealmRole:     realmRole,
			CreatedBy:     info.Username,
			CreatedAtUnix: now.Unix(),
			ExpiresAtUnix: exp.Unix(),
		},
		InviteURL:  inviteURL,
		EmailSent:  emailSent,
		EmailError: emailErr,
	})
}

func (h *Handler) handleDeleteHaloRealmInvite(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	tokHash := r.PathValue("tokenHash")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWriteTarget(w, r, realm) {
		return
	}
	tok, ok := h.getDecryptedHaloToken(realm, tokHash)
	if !ok || tok.Purpose != "invite" {
		writeError(w, http.StatusNotFound, "halo invite not found")
		return
	}
	if err := h.deleteHaloTokenRecord(r.Context(), realm, tokHash); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.recordHaloAdminAudit(r, "halo.invite_revoked", realm.Id, "hash="+tokHash[:min(12, len(tokHash))])
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "token_hash": tokHash})
}

func (h *Handler) handleMintHaloUserResetLink(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	userID := r.PathValue("userId")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.checkHaloRealmCompliant(w, realm) {
		return
	}
	if !h.ensureHaloWriteTarget(w, r, realm) {
		return
	}
	user, ok := h.getDecryptedHaloUser(realm, userID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo user not found")
		return
	}
	if user.Disabled {
		writeError(w, http.StatusConflict, "cannot mint reset link for disabled user")
		return
	}

	var req HaloResetLinkRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if r.Body != nil && r.Body != http.NoBody {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}
	baseURL, err := h.validateHaloActionBaseURL(req.BaseURL, realm)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ttlMin := req.TTLMinutes
	if ttlMin == 0 {
		if realm.AuthPolicy != nil && realm.AuthPolicy.ResetTokenTtlMinutes > 0 {
			ttlMin = int(realm.AuthPolicy.ResetTokenTtlMinutes)
		} else {
			ttlMin = defaultHaloResetTTLMin
		}
	}
	if ttlMin < minHaloResetTTLMinutes || ttlMin > maxHaloResetTTLMinutes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("ttl_minutes must be between %d and %d", minHaloResetTTLMinutes, maxHaloResetTTLMinutes))
		return
	}

	now := time.Now()
	exp := now.Add(time.Duration(ttlMin) * time.Minute)
	info, _ := GetAuthInfoFromRequest(r)

	mfaCleared := false
	if req.ClearMFA {
		updated := proto.Clone(user).(*pb.HaloUserRecord)
		updated.Totp = nil
		updated.Passkeys = nil
		updated.SessionEpoch++
		updated.UpdatedAtUnix = now.Unix()
		if err := h.writeHaloUserRecord(r.Context(), realm, updated); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		mfaCleared = true
	}

	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate reset token")
		return
	}
	plainToken := base64.RawURLEncoding.EncodeToString(rawTok[:])
	sum := sha256.Sum256([]byte(plainToken))
	tokHash := hex.EncodeToString(sum[:])

	tok := &pb.HaloTokenRecord{
		RealmId:       realm.Id,
		TokenHash:     tokHash,
		Purpose:       halo.TokenPurposeReset,
		UserId:        user.Id,
		Email:         user.Email,
		CreatedBy:     info.Username,
		ExpiresAtUnix: exp.Unix(),
		CreatedAtUnix: now.Unix(),
	}
	if err := h.writeHaloTokenRecord(r.Context(), realm, tok); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	resetURL := baseURL + halo.EndpointReset + "?token=" + plainToken
	h.recordHaloAdminAudit(r, "halo.reset_link_minted", realm.Id, fmt.Sprintf("user_id=%s clear_mfa=%t", user.Id, mfaCleared))
	writeJSON(w, http.StatusCreated, HaloResetLinkResponse{
		TokenHash:     tokHash,
		ResetURL:      resetURL,
		ExpiresAtUnix: exp.Unix(),
		MFACleared:    mfaCleared,
	})
}

func (h *Handler) handleListHaloRoles(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	out := haloRoleDefsToDTO(realm.RoleDefinitions)
	if out == nil {
		out = []HaloRoleDefDTO{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleUpsertHaloRole(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.ensureHaloRealmMetaWriteTarget(w, r, realm) {
		return
	}
	slug, err := halo.ValidateRBACSlug(r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var req HaloRoleUpsertRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	updated := proto.Clone(realm).(*pb.HaloRealm)
	found := false
	for _, d := range updated.RoleDefinitions {
		if d != nil && d.Name == slug {
			d.Label = strings.TrimSpace(req.Label)
			d.Description = strings.TrimSpace(req.Description)
			found = true
			break
		}
	}
	def := &pb.HaloRoleDef{
		Name:        slug,
		Label:       strings.TrimSpace(req.Label),
		Description: strings.TrimSpace(req.Description),
	}
	if !found {
		updated.RoleDefinitions = append(updated.RoleDefinitions, def)
	}
	validated, err := halo.ValidateRoleDefinitions(updated.RoleDefinitions)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated.RoleDefinitions = validated
	updated.UpdatedAtUnix = time.Now().Unix()

	if err := h.writeHaloRealm(r.Context(), updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.recordHaloAdminAudit(r, "halo.role_upserted", realm.Id, "role="+slug)
	writeJSON(w, http.StatusOK, HaloRoleDefDTO{
		Name:        slug,
		Label:       def.Label,
		Description: def.Description,
	})
}

func (h *Handler) handleDeleteHaloRole(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.ensureHaloRealmMetaWriteTarget(w, r, realm) {
		return
	}
	slug, err := halo.ValidateRBACSlug(r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, deleted := halo.DeleteRoleDefinition(realm, slug)
	if !deleted {
		writeError(w, http.StatusNotFound, "halo role definition not found")
		return
	}
	updated.UpdatedAtUnix = time.Now().Unix()
	if err := h.writeHaloRealm(r.Context(), updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.fanoutEffectiveRolesChanged(realm, updated)
	h.recordHaloAdminAudit(r, "halo.role_deleted", realm.Id, "role="+slug)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "name": slug})
}

func (h *Handler) handleListHaloGroups(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	out := haloGroupDefsToDTO(realm.GroupDefinitions)
	if out == nil {
		out = []HaloGroupDefDTO{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleUpsertHaloGroup(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.ensureHaloRealmMetaWriteTarget(w, r, realm) {
		return
	}
	slug, err := halo.ValidateRBACSlug(r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var req HaloGroupUpsertRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	roles, err := normalizeRBACSlugList(req.Roles)
	if err != nil {
		writeError(w, http.StatusBadRequest, "roles: "+err.Error())
		return
	}
	incGroups, err := normalizeRBACSlugList(req.IncludedGroups)
	if err != nil {
		writeError(w, http.StatusBadRequest, "included_groups: "+err.Error())
		return
	}

	updated := proto.Clone(realm).(*pb.HaloRealm)
	def := &pb.HaloGroupDef{
		Name:           slug,
		Label:          strings.TrimSpace(req.Label),
		Description:    strings.TrimSpace(req.Description),
		Roles:          roles,
		IncludedGroups: incGroups,
	}
	found := false
	for i, d := range updated.GroupDefinitions {
		if d != nil && d.Name == slug {
			updated.GroupDefinitions[i] = def
			found = true
			break
		}
	}
	if !found {
		updated.GroupDefinitions = append(updated.GroupDefinitions, def)
	}
	validated, err := halo.ValidateGroupDefinitions(updated.GroupDefinitions)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated.GroupDefinitions = validated
	updated.UpdatedAtUnix = time.Now().Unix()

	if err := h.writeHaloRealm(r.Context(), updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.fanoutEffectiveRolesChanged(realm, updated)
	h.recordHaloAdminAudit(r, "halo.group_upserted", realm.Id, "group="+slug)
	writeJSON(w, http.StatusOK, HaloGroupDefDTO{
		Name:           slug,
		Label:          def.Label,
		Description:    def.Description,
		Roles:          nonNilStrings(def.Roles),
		IncludedGroups: nonNilStrings(def.IncludedGroups),
	})
}

func (h *Handler) handleDeleteHaloGroup(w http.ResponseWriter, r *http.Request) {
	realmID := r.PathValue("id")
	realm, ok := h.store.GetHaloRealm(realmID)
	if !ok {
		writeError(w, http.StatusNotFound, "halo realm not found")
		return
	}
	if !h.ensureHaloRealmMetaWriteTarget(w, r, realm) {
		return
	}
	slug, err := halo.ValidateRBACSlug(r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, deleted := halo.DeleteGroupDefinition(realm, slug)
	if !deleted {
		writeError(w, http.StatusNotFound, "halo group definition not found")
		return
	}
	updated.UpdatedAtUnix = time.Now().Unix()
	if err := h.writeHaloRealm(r.Context(), updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.fanoutEffectiveRolesChanged(realm, updated)
	h.recordHaloAdminAudit(r, "halo.group_deleted", realm.Id, "group="+slug)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "name": slug})
}
