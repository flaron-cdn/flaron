package halo

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

const (
	adminMaxFormBodyBytes = 64 * 1024
	adminRecentAuthWindow = 30 * time.Minute
	adminDefaultInviteHrs = 72
	adminMaxInviteHrs     = 168
	adminDefaultResetMins = 30
	adminMaxResetMins     = 1440
	adminMinResetMins     = 5
)

type adminExtras struct {
	errMsg         string
	successMsg     string
	noticeMsg      string
	oneTimeLabel   string
	oneTimeLink    string
	oneTimeExpires string
	viewOverride   string
	editUserID     string
	editRoleName   string
	editGroupName  string
	pendingAction  *PageAdminPendingAction
	reAuthFresh    bool
}

// HandleAdminPortal serves the zero-JS delegated realm management portal at /.edge/admin.
func (a *AccountService) HandleAdminPortal(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if rc == nil || rc.Realm == nil || rc.Middleware == nil {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "realm not configured"})
		return
	}
	if rc.User == nil || rc.User.Disabled {
		if wantsHTML(r) {
			loginTarget := resolveLoginActionPath(rc.Config)
			nextURI := r.URL.RequestURI()
			if rawRT := r.URL.Query().Get("return_to"); rawRT != "" {
				if rt := ValidateAccountReturnTo(rawRT, rc.Realm, rc.Middleware.Store(), rc.Host); rt != "" && explicitNonDefaultReturnTo(rt, rc.Realm) == "" {
					q := r.URL.Query()
					q.Del("return_to")
					if enc := q.Encode(); enc != "" {
						nextURI = r.URL.Path + "?" + enc
					} else {
						nextURI = r.URL.Path
					}
				}
			}
			http.Redirect(w, r, loginTarget+"?next="+url.QueryEscape(nextURI), http.StatusSeeOther)
			return
		}
		writeHaloJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}

	callerRole := EffectiveRealmRole(rc.Realm, rc.User)
	if callerRole == RealmRoleMember {
		a.renderAdminForbidden(w, r, rc)
		return
	}

	switch r.Method {
	case http.MethodGet:
		var ex adminExtras
		if r.URL.Query().Get("resume") == "1" {
			signingKey := effectiveSigningKey(rc.Config, rc.Realm)
			if pa, err := ReadAdminPendingActionCookie(r, rc.Config, rc.Realm, rc.Host, rc.User.Id, rc.User.SessionEpoch, signingKey, rc.Middleware.Now()); err == nil {
				ex.viewOverride = pa.View
				ex.pendingAction = &PageAdminPendingAction{
					Summary:       pa.Summary,
					ReadyToResume: adminHasRecentAuthReadOnly(r, rc),
				}
			}
		}
		a.renderAdminPortal(w, r, rc, http.StatusOK, ex)
	case http.MethodPost:
		a.handleAdminPost(w, r, rc, callerRole)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (a *AccountService) handleAdminPost(w http.ResponseWriter, r *http.Request, rc *RouteContext, callerRole string) {
	r.Body = http.MaxBytesReader(w, r.Body, adminMaxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{errMsg: "Invalid form submission."})
		return
	}
	if !waVerifyCSRF(r, rc.Config) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{errMsg: "Invalid or expired form token. Please reload and try again."})
		return
	}
	mut := rc.Middleware.Mutator()
	if mut == nil {
		a.renderAdminPortal(w, r, rc, http.StatusServiceUnavailable, adminExtras{errMsg: "Realm updates are temporarily unavailable."})
		return
	}

	action := strings.ToLower(strings.TrimSpace(r.PostFormValue("action")))
	callerIsOwner := callerRole == RealmRoleOwner
	now := rc.Middleware.Now()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)

	// Top-level step-up / pending-action control actions (never nested).
	switch action {
	case "reauth_password":
		a.adminHandleReAuthPassword(w, r, rc, now)
		return
	case "cancel_pending":
		ClearAdminPendingActionCookie(w, r, rc.Config, rc.Realm)
		a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{noticeMsg: "Pending action cancelled."})
		return
	case "confirm_pending_password":
		a.adminHandleConfirmPendingPassword(w, r, rc, mut, callerIsOwner, now, signingKey)
		return
	case "resume_pending":
		a.adminHandleResumePending(w, r, rc, mut, callerIsOwner, now, signingKey)
		return
	}

	needsStepUp := adminActionNeedsStepUp(r, rc, action)
	if needsStepUp && !adminHasRecentAuth(w, r, rc) {
		if !wantsHTML(r) {
			writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "recent authentication required"})
			return
		}
		pendingView := adminActionView(action)
		summary := adminActionSummary(action)
		vals := make(map[string][]string, len(r.PostForm))
		for k, vs := range r.PostForm {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "csrf_token" || lk == "current_password" || lk == "_csrf" {
				continue
			}
			vals[k] = append([]string(nil), vs...)
		}
		pa := AdminPendingAction{
			RealmID:      rc.Realm.Id,
			Host:         rc.Host,
			UserID:       rc.User.Id,
			SessionEpoch: rc.User.SessionEpoch,
			Action:       action,
			Summary:      summary,
			View:         pendingView,
			ReturnTo:     explicitNonDefaultReturnTo(extractPortalReturnTo(r, rc), rc.Realm),
			Values:       vals,
		}
		if err := SetAdminPendingActionCookie(w, r, rc.Config, rc.Realm, pa, signingKey, now); err != nil {
			a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{
				viewOverride: pendingView,
				errMsg:       "Please verify your identity above first — this form is too large to save temporarily.",
			})
			return
		}
		a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{
			viewOverride: pendingView,
			pendingAction: &PageAdminPendingAction{
				Summary:       summary,
				ReadyToResume: false,
			},
		})
		return
	}

	a.dispatchAdminAction(w, r, rc, mut, callerIsOwner, action)
}

func (a *AccountService) dispatchAdminAction(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool, action string) {
	switch action {
	case "update_user":
		a.adminUpdateUser(w, r, rc, mut, callerIsOwner)
	case "delete_user":
		a.adminDeleteUser(w, r, rc, mut, callerIsOwner)
	case "revoke_sessions":
		a.adminRevokeSessions(w, r, rc, mut, callerIsOwner)
	case "reset_mfa":
		a.adminResetMFA(w, r, rc, mut, callerIsOwner)
	case "mint_reset_link":
		a.adminMintResetLink(w, r, rc, mut, callerIsOwner)
	case "create_invite":
		a.adminCreateInvite(w, r, rc, mut, callerIsOwner)
	case "revoke_invite":
		a.adminRevokeInvite(w, r, rc, mut, callerIsOwner)
	case "upsert_role":
		a.adminUpsertRole(w, r, rc, mut, callerIsOwner)
	case "delete_role":
		a.adminDeleteRole(w, r, rc, mut, callerIsOwner)
	case "upsert_group":
		a.adminUpsertGroup(w, r, rc, mut, callerIsOwner)
	case "delete_group":
		a.adminDeleteGroup(w, r, rc, mut, callerIsOwner)
	default:
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{errMsg: "Unsupported action."})
	}
}

func adminActionNeedsStepUp(r *http.Request, rc *RouteContext, action string) bool {
	switch action {
	case "delete_user", "reset_mfa", "mint_reset_link", "delete_role", "delete_group":
		return true
	case "update_user":
		if target, ok := rc.Middleware.Store().GetUserByID(rc.Realm.Id, strings.TrimSpace(r.PostFormValue("user_id"))); ok && target != nil {
			oldTier := configuredTierForAccess(rc.Realm, target.RealmRole, target.Roles, target.Groups)
			wantRole, roleErr := ValidateRealmRole(r.PostFormValue("realm_role"))
			wantRoles, rErr := parseCombinedRBACSlugs(r.PostForm["roles"], r.PostFormValue("new_role"))
			wantGroups, gErr := parseCombinedRBACSlugs(r.PostForm["groups"], r.PostFormValue("new_group"))
			if roleErr == nil && rErr == nil && gErr == nil {
				if configuredTierForAccess(rc.Realm, wantRole, wantRoles, wantGroups) != oldTier {
					return true
				}
			}
		}
	case "create_invite":
		wantRole, roleErr := ValidateRealmRole(r.PostFormValue("realm_role"))
		wantRoles, rErr := parseCombinedRBACSlugs(r.PostForm["roles"], r.PostFormValue("new_role"))
		wantGroups, gErr := parseCombinedRBACSlugs(r.PostForm["groups"], r.PostFormValue("new_group"))
		if roleErr == nil && rErr == nil && gErr == nil {
			if configuredTierForAccess(rc.Realm, wantRole, wantRoles, wantGroups) != RealmRoleMember {
				return true
			}
		}
	case "upsert_group":
		if gName, err := ValidateRBACSlug(r.PostFormValue("name")); err == nil {
			if configuredTierForAccess(rc.Realm, "", nil, []string{gName}) != RealmRoleMember {
				return true
			}
			wantRoles, rErr := normalizeUniqueSlugs(r.PostForm["roles"])
			wantInc, iErr := normalizeUniqueSlugs(r.PostForm["included_groups"])
			if rErr == nil && iErr == nil && configuredTierForAccess(rc.Realm, "", wantRoles, wantInc) != RealmRoleMember {
				return true
			}
		}
	}
	return false
}

func adminActionView(action string) string {
	switch action {
	case "create_invite", "revoke_invite":
		return "invites"
	case "upsert_role", "delete_role", "upsert_group", "delete_group":
		return "roles"
	default:
		return "users"
	}
}

func adminActionSummary(action string) string {
	switch action {
	case "create_invite":
		return "Create invite link"
	case "update_user":
		return "Update account"
	case "delete_user":
		return "Delete account"
	case "reset_mfa":
		return "Reset 2FA & passkeys"
	case "mint_reset_link":
		return "Create password reset link"
	case "delete_role":
		return "Delete role"
	case "upsert_group":
		return "Update group"
	case "delete_group":
		return "Delete group"
	default:
		return "Sensitive realm change"
	}
}

func (a *AccountService) adminVerifyPasswordForReAuth(w http.ResponseWriter, r *http.Request, rc *RouteContext, now time.Time) (int, string) {
	ip := loginClientIP(r)
	acctKey := "reauth_acct|" + rc.Realm.Id + "|" + rc.User.Id
	ipKey := "reauth_ip|" + ip + "|" + rc.Realm.Id
	if rc.Middleware.limiter.check(acctKey, now) || rc.Middleware.limiter.check(ipKey, now) {
		w.Header().Set("Retry-After", "900")
		return http.StatusTooManyRequests, "Too many re-authentication attempts. Try again later."
	}
	if rc.User.PasswordDisabled || len(rc.User.PasswordHash) == 0 {
		return http.StatusBadRequest, "Password sign-in is not enabled on this account."
	}
	curPW := r.PostFormValue("current_password")
	if curPW == "" {
		curPW = r.Header.Get(headerCurrentPassword)
	}
	if curPW == "" || len(curPW) > acctMaxPasswordBytes || bcrypt.CompareHashAndPassword(rc.User.PasswordHash, []byte(curPW)) != nil {
		rc.Middleware.limiter.record(acctKey, now)
		rc.Middleware.limiter.record(ipKey, now)
		EmitAudit(rc.Middleware, r, rc, AuditEventPasswordReAuth, "failed", "admin_portal")
		return http.StatusForbidden, "Current password is incorrect."
	}
	SetReAuthCookie(w, r, rc.Config, rc.Realm, ReAuthState{
		RealmID:      rc.Realm.Id,
		Host:         rc.Host,
		UserID:       rc.User.Id,
		SessionEpoch: rc.User.SessionEpoch,
		AMR:          "pwd",
		IssuedAtUnix: now.Unix(),
	}, effectiveSigningKey(rc.Config, rc.Realm), now)
	EmitAudit(rc.Middleware, r, rc, AuditEventPasswordReAuth, "success", "admin_portal")
	return 0, ""
}

func (a *AccountService) adminHandleReAuthPassword(w http.ResponseWriter, r *http.Request, rc *RouteContext, now time.Time) {
	if status, msg := a.adminVerifyPasswordForReAuth(w, r, rc, now); status != 0 {
		a.renderAdminPortal(w, r, rc, status, adminExtras{errMsg: msg})
		return
	}
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{
		successMsg:  "Identity verified for 30 minutes.",
		reAuthFresh: true,
	})
}

func (a *AccountService) adminHandleConfirmPendingPassword(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool, now time.Time, signingKey []byte) {
	pa, perr := ReadAdminPendingActionCookie(r, rc.Config, rc.Realm, rc.Host, rc.User.Id, rc.User.SessionEpoch, signingKey, now)
	if perr != nil {
		ClearAdminPendingActionCookie(w, r, rc.Config, rc.Realm)
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{errMsg: "Your saved action expired. Please submit again."})
		return
	}
	if status, msg := a.adminVerifyPasswordForReAuth(w, r, rc, now); status != 0 {
		a.renderAdminPortal(w, r, rc, status, adminExtras{
			viewOverride:  pa.View,
			errMsg:        msg,
			pendingAction: &PageAdminPendingAction{Summary: pa.Summary, ReadyToResume: false},
		})
		return
	}
	ClearAdminPendingActionCookie(w, r, rc.Config, rc.Realm)
	r.PostForm = url.Values(pa.Values)
	a.dispatchAdminAction(w, r, rc, mut, callerIsOwner, pa.Action)
}

func (a *AccountService) adminHandleResumePending(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool, now time.Time, signingKey []byte) {
	pa, perr := ReadAdminPendingActionCookie(r, rc.Config, rc.Realm, rc.Host, rc.User.Id, rc.User.SessionEpoch, signingKey, now)
	if perr != nil {
		ClearAdminPendingActionCookie(w, r, rc.Config, rc.Realm)
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{errMsg: "Your saved action expired. Please submit again."})
		return
	}
	if !adminHasRecentAuth(w, r, rc) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{
			viewOverride:  pa.View,
			errMsg:        "Please confirm your identity before finishing this action.",
			pendingAction: &PageAdminPendingAction{Summary: pa.Summary, ReadyToResume: false},
		})
		return
	}
	ClearAdminPendingActionCookie(w, r, rc.Config, rc.Realm)
	r.PostForm = url.Values(pa.Values)
	a.dispatchAdminAction(w, r, rc, mut, callerIsOwner, pa.Action)
}

func adminHasRecentAuthReadOnly(r *http.Request, rc *RouteContext) bool {
	if rc == nil || rc.User == nil || rc.Realm == nil || rc.Middleware == nil {
		return false
	}
	now := rc.Middleware.Now()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	if len(signingKey) >= minSigningKeyLen && r != nil {
		if _, ok := ReadReAuthCookie(r, rc.Config, rc.Realm, rc.Host, rc.User.Id, rc.User.SessionEpoch, signingKey, now); ok {
			return true
		}
	}
	if rc.Session != nil && !rc.Session.IssuedAt.IsZero() {
		age := now.Sub(rc.Session.IssuedAt)
		return age >= 0 && age <= adminRecentAuthWindow
	}
	return false
}

func adminHasRecentAuth(w http.ResponseWriter, r *http.Request, rc *RouteContext) bool {
	now := rc.Middleware.Now()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	if len(signingKey) >= minSigningKeyLen && consumeOIDCReauthOKCookie(w, r, rc.Config, rc.Realm, signingKey, now) {
		return true
	}
	return adminHasRecentAuthReadOnly(r, rc)
}

func (a *AccountService) adminUpdateUser(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	store := rc.Middleware.Store()
	userID := strings.TrimSpace(r.PostFormValue("user_id"))
	target, ok := store.GetUserByID(rc.Realm.Id, userID)
	if !ok || target == nil {
		a.renderAdminPortal(w, r, rc, http.StatusNotFound, adminExtras{viewOverride: "users", errMsg: "User not found."})
		return
	}
	if !callerIsOwner && IsOwnerAccount(rc.Realm, target) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "users", errMsg: "Only realm owners can manage owner accounts."})
		return
	}

	wantRole, err := ValidateRealmRole(r.PostFormValue("realm_role"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "users", editUserID: userID, errMsg: err.Error()})
		return
	}
	if !callerIsOwner && wantRole == RealmRoleOwner {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "Only realm owners can assign the owner tier."})
		return
	}

	roles, err := parseCombinedRBACSlugs(r.PostForm["roles"], r.PostFormValue("new_role"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "users", editUserID: userID, errMsg: err.Error()})
		return
	}
	groups, err := parseCombinedRBACSlugs(r.PostForm["groups"], r.PostFormValue("new_group"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "users", editUserID: userID, errMsg: err.Error()})
		return
	}

	if !callerIsOwner && adminRoleOrGroupDiffTouchesOwner(rc.Realm, target.Roles, roles, target.Groups, groups) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "Only realm owners can modify owner-granting roles or groups."})
		return
	}

	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	if email != "" && !acctIsValidEmail(email) {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "Please enter a valid email address."})
		return
	}

	prevEffRoles, prevEffGroups := ResolveEffectiveRolesAndGroups(rc.Realm, target.Roles, target.Groups)
	updated := proto.Clone(target).(*pb.HaloUserRecord)
	updated.DisplayName = strings.TrimSpace(r.PostFormValue("display_name"))
	if email != strings.ToLower(strings.TrimSpace(target.Email)) {
		updated.Email = email
		updated.EmailVerified = false
	}
	updated.RealmRole = wantRole
	updated.Disabled = r.PostFormValue("disabled") == "1"
	updated.Roles = roles
	updated.Groups = groups
	updated.UpdatedAtUnix = rc.Middleware.Now().Unix()
	if updated.Disabled && !target.Disabled {
		updated.SessionEpoch++
	}

	if changed, newRealm, adHocErr := EnsureAdHocDefinitions(rc.Realm, roles, groups); adHocErr != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "users", editUserID: userID, errMsg: adHocErr.Error()})
		return
	} else if changed {
		if err := mut.ApplyRealm(r.Context(), newRealm); err != nil {
			a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "Failed to register new role or group definitions."})
			return
		}
		rc.Realm = newRealm
	}

	if err := mut.UpsertUser(r.Context(), updated); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusConflict, adminExtras{viewOverride: "users", editUserID: userID, errMsg: err.Error()})
		return
	}

	newEffRoles, newEffGroups := ResolveEffectiveRolesAndGroups(rc.Realm, updated.Roles, updated.Groups)
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "admin_user_updated",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    updated.Id,
		Username:  updated.Username,
		Email:     updated.Email,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("actor=%s(%s)", rc.User.Username, rc.User.Id),
	})
	rc.Middleware.EmitWebhook(rc.Realm.Id, WebhookEventUserUpdated, map[string]any{
		"user_id":  updated.Id,
		"username": updated.Username,
		"email":    updated.Email,
		"actor":    rc.User.Username,
	})
	if !target.Disabled && updated.Disabled {
		rc.Middleware.EmitWebhook(rc.Realm.Id, WebhookEventUserDisabled, map[string]any{
			"user_id":  updated.Id,
			"username": updated.Username,
			"actor":    rc.User.Username,
		})
	}
	if !equalStringSlices(prevEffRoles, newEffRoles) || !equalStringSlices(prevEffGroups, newEffGroups) {
		rc.Middleware.EmitWebhook(rc.Realm.Id, WebhookEventUserRolesChanged, map[string]any{
			"user_id":         updated.Id,
			"username":        updated.Username,
			"previous_roles":  prevEffRoles,
			"roles":           newEffRoles,
			"previous_groups": prevEffGroups,
			"groups":          newEffGroups,
			"actor":           rc.User.Username,
		})
	}
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{viewOverride: "users", editUserID: userID, successMsg: "User updated."})
}

func (a *AccountService) adminDeleteUser(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	if r.PostFormValue("confirm_delete") != "1" {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "users", editUserID: r.PostFormValue("user_id"), errMsg: "Please confirm deletion."})
		return
	}
	userID := strings.TrimSpace(r.PostFormValue("user_id"))
	target, ok := rc.Middleware.Store().GetUserByID(rc.Realm.Id, userID)
	if !ok || target == nil {
		a.renderAdminPortal(w, r, rc, http.StatusNotFound, adminExtras{viewOverride: "users", errMsg: "User not found."})
		return
	}
	if !callerIsOwner && IsOwnerAccount(rc.Realm, target) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "users", errMsg: "Only realm owners can delete owner accounts."})
		return
	}
	if err := mut.DeleteUser(r.Context(), rc.Realm.Id, userID); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "users", errMsg: "Failed to delete user."})
		return
	}
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "admin_user_deleted",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    target.Id,
		Username:  target.Username,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("actor=%s(%s)", rc.User.Username, rc.User.Id),
	})
	rc.Middleware.EmitWebhook(rc.Realm.Id, WebhookEventUserDeleted, map[string]any{
		"user_id":  target.Id,
		"username": target.Username,
		"actor":    rc.User.Username,
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{viewOverride: "users", successMsg: "User deleted."})
}

func (a *AccountService) adminRevokeSessions(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	userID := strings.TrimSpace(r.PostFormValue("user_id"))
	target, ok := rc.Middleware.Store().GetUserByID(rc.Realm.Id, userID)
	if !ok || target == nil {
		a.renderAdminPortal(w, r, rc, http.StatusNotFound, adminExtras{viewOverride: "users", errMsg: "User not found."})
		return
	}
	if !callerIsOwner && IsOwnerAccount(rc.Realm, target) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "users", errMsg: "Only realm owners can revoke sessions for owner accounts."})
		return
	}
	newEpoch, err := mut.BumpSessionEpoch(r.Context(), rc.Realm.Id, userID)
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "users", errMsg: "Failed to revoke sessions."})
		return
	}
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "admin_sessions_revoked",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    target.Id,
		Username:  target.Username,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("actor=%s(%s) epoch=%d", rc.User.Username, rc.User.Id, newEpoch),
	})
	rc.Middleware.EmitWebhook(rc.Realm.Id, WebhookEventUserSessionRevoked, map[string]any{
		"user_id":       target.Id,
		"username":      target.Username,
		"session_epoch": newEpoch,
		"actor":         rc.User.Username,
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{viewOverride: "users", successMsg: "All sessions revoked."})
}

func (a *AccountService) adminResetMFA(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	userID := strings.TrimSpace(r.PostFormValue("user_id"))
	target, ok := rc.Middleware.Store().GetUserByID(rc.Realm.Id, userID)
	if !ok || target == nil {
		a.renderAdminPortal(w, r, rc, http.StatusNotFound, adminExtras{viewOverride: "users", errMsg: "User not found."})
		return
	}
	if !callerIsOwner && IsOwnerAccount(rc.Realm, target) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "users", errMsg: "Only realm owners can reset MFA for owner accounts."})
		return
	}
	updated := proto.Clone(target).(*pb.HaloUserRecord)
	updated.Totp = nil
	updated.Passkeys = nil
	updated.SessionEpoch++
	updated.UpdatedAtUnix = rc.Middleware.Now().Unix()
	if err := mut.UpsertUser(r.Context(), updated); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "Failed to reset MFA."})
		return
	}
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "admin_mfa_reset",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    target.Id,
		Username:  target.Username,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("actor=%s(%s)", rc.User.Username, rc.User.Id),
	})
	rc.Middleware.EmitWebhook(rc.Realm.Id, WebhookEventUserSessionRevoked, map[string]any{
		"user_id":       updated.Id,
		"username":      updated.Username,
		"session_epoch": updated.SessionEpoch,
		"reason":        "mfa_reset",
		"actor":         rc.User.Username,
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{viewOverride: "users", editUserID: userID, successMsg: "MFA and passkeys cleared."})
}

func (a *AccountService) adminMintResetLink(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	userID := strings.TrimSpace(r.PostFormValue("user_id"))
	target, ok := rc.Middleware.Store().GetUserByID(rc.Realm.Id, userID)
	if !ok || target == nil {
		a.renderAdminPortal(w, r, rc, http.StatusNotFound, adminExtras{viewOverride: "users", errMsg: "User not found."})
		return
	}
	if !callerIsOwner && IsOwnerAccount(rc.Realm, target) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "users", errMsg: "Only realm owners can mint reset links for owner accounts."})
		return
	}
	if target.Disabled {
		a.renderAdminPortal(w, r, rc, http.StatusConflict, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "Cannot mint a reset link for a disabled user."})
		return
	}

	ttlMins := adminDefaultResetMins
	if raw := strings.TrimSpace(r.PostFormValue("ttl_minutes")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < adminMinResetMins || v > adminMaxResetMins {
			a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "TTL must be between 5 and 1440 minutes."})
			return
		}
		ttlMins = v
	}

	now := rc.Middleware.Now()
	clearMFA := r.PostFormValue("clear_mfa") == "1"
	if clearMFA {
		updated := proto.Clone(target).(*pb.HaloUserRecord)
		updated.Totp = nil
		updated.Passkeys = nil
		updated.SessionEpoch++
		updated.UpdatedAtUnix = now.Unix()
		if err := mut.UpsertUser(r.Context(), updated); err != nil {
			a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "Failed to clear MFA."})
			return
		}
		rc.Middleware.RecordAudit(AuditEvent{
			Event:     "admin_mfa_reset",
			RealmID:   rc.Realm.Id,
			Domain:    rc.Host,
			UserID:    updated.Id,
			Username:  updated.Username,
			IPAddress: loginClientIP(r),
			UserAgent: r.UserAgent(),
			Outcome:   "success",
			Detail:    fmt.Sprintf("actor=%s(%s) reason=reset_link_clear_mfa", rc.User.Username, rc.User.Id),
		})
		rc.Middleware.EmitWebhook(rc.Realm.Id, WebhookEventUserSessionRevoked, map[string]any{
			"user_id":       updated.Id,
			"username":      updated.Username,
			"session_epoch": updated.SessionEpoch,
			"reason":        "reset_link_clear_mfa",
			"actor":         rc.User.Username,
		})
	}

	ttl := time.Duration(ttlMins) * time.Minute
	rawTok, hashHex, err := acctGenerateToken()
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "Failed to generate reset token."})
		return
	}
	expiresAt := now.Add(ttl)
	rec := &pb.HaloTokenRecord{
		RealmId:       rc.Realm.Id,
		TokenHash:     hashHex,
		Purpose:       TokenPurposeReset,
		UserId:        target.Id,
		Email:         target.Email,
		CreatedBy:     rc.User.Username,
		CreatedAtUnix: now.Unix(),
		ExpiresAtUnix: expiresAt.Unix(),
	}
	if err := mut.UpsertToken(r.Context(), rec); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "users", editUserID: userID, errMsg: "Failed to save reset token."})
		return
	}

	resetURL := buildExternalURL(r, rc.Config, rc.Host, EndpointReset+"?token="+url.QueryEscape(rawTok))
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "reset_link_minted",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    target.Id,
		Username:  target.Username,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("actor=%s(%s) ttl_min=%d clear_mfa=%t", rc.User.Username, rc.User.Id, ttlMins, clearMFA),
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{
		viewOverride:   "users",
		editUserID:     userID,
		oneTimeLabel:   "Password reset link created — copy now (shown once)",
		oneTimeLink:    resetURL,
		oneTimeExpires: expiresAt.UTC().Format(time.RFC3339),
	})
}

func (a *AccountService) adminCreateInvite(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	username := strings.TrimSpace(r.PostFormValue("username"))
	lockUsername := r.PostFormValue("lock_username") == "1"
	if username != "" {
		if err := validateUsername(username); err != nil {
			a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "invites", errMsg: err.Error()})
			return
		}
	} else {
		lockUsername = false
	}

	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	if email != "" && !acctIsValidEmail(email) {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "invites", errMsg: "Please enter a valid email address."})
		return
	}

	wantRole, err := ValidateRealmRole(r.PostFormValue("realm_role"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "invites", errMsg: err.Error()})
		return
	}
	if !callerIsOwner && wantRole == RealmRoleOwner {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "invites", errMsg: "Only realm owners can invite owners."})
		return
	}

	roles, err := parseCombinedRBACSlugs(r.PostForm["roles"], r.PostFormValue("new_role"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "invites", errMsg: err.Error()})
		return
	}
	groups, err := parseCombinedRBACSlugs(r.PostForm["groups"], r.PostFormValue("new_group"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "invites", errMsg: err.Error()})
		return
	}
	if !callerIsOwner && GrantsOwnerRole(rc.Realm, roles, groups) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "invites", errMsg: "Only realm owners can create invites granting owner roles."})
		return
	}

	ttlHrs := adminDefaultInviteHrs
	if raw := strings.TrimSpace(r.PostFormValue("ttl_hours")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > adminMaxInviteHrs {
			a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "invites", errMsg: "Expiry must be between 1 and 168 hours."})
			return
		}
		ttlHrs = v
	}

	if changed, newRealm, adHocErr := EnsureAdHocDefinitions(rc.Realm, roles, groups); adHocErr != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "invites", errMsg: adHocErr.Error()})
		return
	} else if changed {
		if err := mut.ApplyRealm(r.Context(), newRealm); err != nil {
			a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "invites", errMsg: "Failed to register new role or group definitions."})
			return
		}
		rc.Realm = newRealm
	}

	now := rc.Middleware.Now()
	ttl := time.Duration(ttlHrs) * time.Hour
	expiresAt := now.Add(ttl)
	rawTok, hashHex, err := acctGenerateToken()
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "invites", errMsg: "Failed to generate invite token."})
		return
	}
	displayName := strings.TrimSpace(r.PostFormValue("display_name"))
	var metaJSON string
	if rt := explicitNonDefaultReturnTo(extractPortalReturnTo(r, rc), rc.Realm); rt != "" {
		if mb, merr := json.Marshal(struct {
			ReturnTo string `json:"return_to,omitempty"`
		}{ReturnTo: rt}); merr == nil {
			metaJSON = string(mb)
		}
	}
	rec := &pb.HaloTokenRecord{
		RealmId:       rc.Realm.Id,
		TokenHash:     hashHex,
		Purpose:       TokenPurposeInvite,
		Username:      username,
		LockUsername:  lockUsername,
		DisplayName:   displayName,
		Email:         email,
		RealmRole:     wantRole,
		Roles:         roles,
		Groups:        groups,
		CreatedBy:     rc.User.Username,
		MetadataJson:  metaJSON,
		CreatedAtUnix: now.Unix(),
		ExpiresAtUnix: expiresAt.Unix(),
	}
	if err := mut.UpsertToken(r.Context(), rec); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "invites", errMsg: "Failed to save invite."})
		return
	}

	inviteURL := buildExternalURL(r, rc.Config, rc.Host, EndpointRegister+"?invite="+url.QueryEscape(rawTok))
	notice := ""
	if email != "" && r.PostFormValue("send_email") == "1" {
		if prov := a.lookupEmailProvider(rc.Middleware.Store(), rc.Realm); prov != nil {
			if sendErr := a.sendEmail(r.Context(), prov, rc, &pb.HaloUserRecord{Username: username, Email: email}, "invite", email, inviteURL, formatDurationHuman(ttl), r); sendErr != nil {
				notice = "Invite created, but email delivery failed."
			} else {
				notice = "Invite emailed to " + email + "."
			}
		}
	}

	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "invite_created",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		Username:  username,
		Email:     email,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("actor=%s(%s) tier=%s", rc.User.Username, rc.User.Id, wantRole),
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{
		viewOverride:   "invites",
		noticeMsg:      notice,
		oneTimeLabel:   "Invite link created — copy now (shown once)",
		oneTimeLink:    inviteURL,
		oneTimeExpires: expiresAt.UTC().Format(time.RFC3339),
	})
}

func (a *AccountService) adminRevokeInvite(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	tokenHash := strings.TrimSpace(r.PostFormValue("token_hash"))
	tok, ok := rc.Middleware.Store().GetToken(rc.Realm.Id, tokenHash)
	if !ok || tok == nil || tok.Purpose != TokenPurposeInvite {
		a.renderAdminPortal(w, r, rc, http.StatusNotFound, adminExtras{viewOverride: "invites", errMsg: "Invite not found."})
		return
	}
	if !callerIsOwner && (tok.RealmRole == RealmRoleOwner || GrantsOwnerRole(rc.Realm, tok.Roles, tok.Groups)) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "invites", errMsg: "Only realm owners can revoke owner-granting invites."})
		return
	}
	if err := mut.DeleteToken(r.Context(), rc.Realm.Id, tokenHash); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "invites", errMsg: "Failed to revoke invite."})
		return
	}
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "invite_revoked",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		Username:  tok.Username,
		Email:     tok.Email,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("actor=%s(%s)", rc.User.Username, rc.User.Id),
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{viewOverride: "invites", successMsg: "Invite revoked."})
}

func (a *AccountService) adminUpsertRole(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	name, err := ValidateRBACSlug(r.PostFormValue("name"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", errMsg: err.Error()})
		return
	}
	if !callerIsOwner && hasAnyFold([]string{name}, rc.Realm.RealmOwnerRoles) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "roles", errMsg: "Only realm owners can modify owner roles."})
		return
	}

	cp := proto.Clone(rc.Realm).(*pb.HaloRealm)
	replaced := false
	for _, d := range cp.RoleDefinitions {
		if d != nil && strings.EqualFold(d.Name, name) {
			d.Name = name
			d.Label = strings.TrimSpace(r.PostFormValue("label"))
			d.Description = strings.TrimSpace(r.PostFormValue("description"))
			replaced = true
			break
		}
	}
	if !replaced {
		cp.RoleDefinitions = append(cp.RoleDefinitions, &pb.HaloRoleDef{
			Name:        name,
			Label:       strings.TrimSpace(r.PostFormValue("label")),
			Description: strings.TrimSpace(r.PostFormValue("description")),
		})
	}
	cleaned, err := ValidateRoleDefinitions(cp.RoleDefinitions)
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", editRoleName: name, errMsg: err.Error()})
		return
	}
	cp.RoleDefinitions = cleaned
	cp.UpdatedAtUnix = rc.Middleware.Now().Unix()
	if err := mut.ApplyRealm(r.Context(), cp); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "roles", editRoleName: name, errMsg: "Failed to save role."})
		return
	}
	rc.Realm = cp
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "admin_role_upserted",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("role=%s actor=%s(%s)", name, rc.User.Username, rc.User.Id),
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{viewOverride: "roles", successMsg: "Role saved."})
}

func (a *AccountService) adminDeleteRole(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	if r.PostFormValue("confirm_delete") != "1" {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", editRoleName: r.PostFormValue("name"), errMsg: "Please confirm deletion."})
		return
	}
	name, err := ValidateRBACSlug(r.PostFormValue("name"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", errMsg: err.Error()})
		return
	}
	if !callerIsOwner && hasAnyFold([]string{name}, rc.Realm.RealmOwnerRoles) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "roles", errMsg: "Only realm owners can delete owner roles."})
		return
	}
	oldRealm := rc.Realm
	newRealm, changed := DeleteRoleDefinition(oldRealm, name)
	if !changed {
		a.renderAdminPortal(w, r, rc, http.StatusNotFound, adminExtras{viewOverride: "roles", errMsg: "Role not found."})
		return
	}
	newRealm.UpdatedAtUnix = rc.Middleware.Now().Unix()
	if err := mut.ApplyRealm(r.Context(), newRealm); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "roles", errMsg: "Failed to delete role."})
		return
	}
	rc.Realm = newRealm
	fanOutRolesChangedWebhooks(rc, oldRealm, newRealm)
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "admin_role_deleted",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("role=%s actor=%s(%s)", name, rc.User.Username, rc.User.Id),
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{viewOverride: "roles", successMsg: "Role deleted."})
}

func (a *AccountService) adminUpsertGroup(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	name, err := ValidateRBACSlug(r.PostFormValue("name"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", errMsg: err.Error()})
		return
	}
	if !callerIsOwner && GroupGrantsOwnerTransitively(rc.Realm, name) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "roles", errMsg: "Only realm owners can modify owner-granting groups."})
		return
	}

	roles, err := normalizeUniqueSlugs(r.PostForm["roles"])
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", editGroupName: name, errMsg: err.Error()})
		return
	}
	included, err := normalizeUniqueSlugs(r.PostForm["included_groups"])
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", editGroupName: name, errMsg: err.Error()})
		return
	}

	oldRealm := rc.Realm
	cp := proto.Clone(oldRealm).(*pb.HaloRealm)
	replaced := false
	for _, g := range cp.GroupDefinitions {
		if g != nil && strings.EqualFold(g.Name, name) {
			g.Name = name
			g.Label = strings.TrimSpace(r.PostFormValue("label"))
			g.Description = strings.TrimSpace(r.PostFormValue("description"))
			g.Roles = roles
			g.IncludedGroups = included
			replaced = true
			break
		}
	}
	if !replaced {
		cp.GroupDefinitions = append(cp.GroupDefinitions, &pb.HaloGroupDef{
			Name:           name,
			Label:          strings.TrimSpace(r.PostFormValue("label")),
			Description:    strings.TrimSpace(r.PostFormValue("description")),
			Roles:          roles,
			IncludedGroups: included,
		})
	}
	cleaned, err := ValidateGroupDefinitions(cp.GroupDefinitions)
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", editGroupName: name, errMsg: err.Error()})
		return
	}
	cp.GroupDefinitions = cleaned

	if !callerIsOwner && GroupGrantsOwnerTransitively(cp, name) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "roles", editGroupName: name, errMsg: "Only realm owners can assign owner-granting roles or groups."})
		return
	}

	cp.UpdatedAtUnix = rc.Middleware.Now().Unix()
	if err := mut.ApplyRealm(r.Context(), cp); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "roles", editGroupName: name, errMsg: "Failed to save group."})
		return
	}
	rc.Realm = cp
	fanOutRolesChangedWebhooks(rc, oldRealm, cp)
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "admin_group_upserted",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("group=%s actor=%s(%s)", name, rc.User.Username, rc.User.Id),
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{viewOverride: "roles", successMsg: "Group saved."})
}

func (a *AccountService) adminDeleteGroup(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, callerIsOwner bool) {
	if r.PostFormValue("confirm_delete") != "1" {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", editGroupName: r.PostFormValue("name"), errMsg: "Please confirm deletion."})
		return
	}
	name, err := ValidateRBACSlug(r.PostFormValue("name"))
	if err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusBadRequest, adminExtras{viewOverride: "roles", errMsg: err.Error()})
		return
	}
	if !callerIsOwner && GroupGrantsOwnerTransitively(rc.Realm, name) {
		a.renderAdminPortal(w, r, rc, http.StatusForbidden, adminExtras{viewOverride: "roles", errMsg: "Only realm owners can delete owner-granting groups."})
		return
	}
	oldRealm := rc.Realm
	newRealm, changed := DeleteGroupDefinition(oldRealm, name)
	if !changed {
		a.renderAdminPortal(w, r, rc, http.StatusNotFound, adminExtras{viewOverride: "roles", errMsg: "Group not found."})
		return
	}
	newRealm.UpdatedAtUnix = rc.Middleware.Now().Unix()
	if err := mut.ApplyRealm(r.Context(), newRealm); err != nil {
		a.renderAdminPortal(w, r, rc, http.StatusInternalServerError, adminExtras{viewOverride: "roles", errMsg: "Failed to delete group."})
		return
	}
	rc.Realm = newRealm
	fanOutRolesChangedWebhooks(rc, oldRealm, newRealm)
	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "admin_group_deleted",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		IPAddress: loginClientIP(r),
		UserAgent: r.UserAgent(),
		Outcome:   "success",
		Detail:    fmt.Sprintf("group=%s actor=%s(%s)", name, rc.User.Username, rc.User.Id),
	})
	a.renderAdminPortal(w, r, rc, http.StatusOK, adminExtras{viewOverride: "roles", successMsg: "Group deleted."})
}

func fanOutRolesChangedWebhooks(rc *RouteContext, oldRealm, newRealm *pb.HaloRealm) {
	for _, u := range rc.Middleware.Store().ListUsersByRealm(newRealm.Id) {
		if u == nil {
			continue
		}
		oldR, oldG := ResolveEffectiveRolesAndGroups(oldRealm, u.Roles, u.Groups)
		newR, newG := ResolveEffectiveRolesAndGroups(newRealm, u.Roles, u.Groups)
		if !equalStringSlices(oldR, newR) || !equalStringSlices(oldG, newG) {
			rc.Middleware.EmitWebhook(newRealm.Id, WebhookEventUserRolesChanged, map[string]any{
				"user_id":         u.Id,
				"username":        u.Username,
				"previous_roles":  oldR,
				"roles":           newR,
				"previous_groups": oldG,
				"groups":          newG,
				"actor":           rc.User.Username,
			})
		}
	}
}

func adminRoleOrGroupDiffTouchesOwner(realm *pb.HaloRealm, oldRoles, newRoles, oldGroups, newGroups []string) bool {
	if len(realm.RealmOwnerRoles) == 0 {
		return false
	}
	for _, r := range symDiffSlugs(oldRoles, newRoles) {
		if hasAnyFold([]string{r}, realm.RealmOwnerRoles) {
			return true
		}
	}
	for _, g := range symDiffSlugs(oldGroups, newGroups) {
		if GroupGrantsOwnerTransitively(realm, g) {
			return true
		}
	}
	return false
}

func symDiffSlugs(a, b []string) []string {
	setA := make(map[string]struct{}, len(a))
	setB := make(map[string]struct{}, len(b))
	for _, s := range a {
		setA[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
	}
	for _, s := range b {
		setB[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
	}
	var out []string
	for s := range setA {
		if _, ok := setB[s]; !ok {
			out = append(out, s)
		}
	}
	for s := range setB {
		if _, ok := setA[s]; !ok {
			out = append(out, s)
		}
	}
	return out
}

func parseCombinedRBACSlugs(checked []string, csvRaw string) ([]string, error) {
	all := append([]string(nil), checked...)
	if strings.TrimSpace(csvRaw) != "" {
		for _, part := range strings.Split(csvRaw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				all = append(all, s)
			}
		}
	}
	return normalizeUniqueSlugs(all)
}

func (a *AccountService) renderAdminForbidden(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	if !wantsHTML(r) {
		writeHaloJSON(w, http.StatusForbidden, map[string]string{"error": "delegated admin access required"})
		return
	}
	nonce := GenerateCSPNonce()
	data := waBuildBasePageData(rc, r, nonce, "")
	data.Admin = &PageAdminView{Forbidden: true}
	renderer := waResolveRenderer(rc.Middleware, a.renderer)
	body, err := renderer.RenderPage("admin", rc.Realm.Theme, data)
	if err != nil {
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}
	waWriteHTMLPage(w, http.StatusForbidden, nonce, body)
}

func (a *AccountService) renderAdminPortal(w http.ResponseWriter, r *http.Request, rc *RouteContext, status int, ex adminExtras) {
	csrf := ensureCSRFCookie(w, r, rc.Config)
	nonce := GenerateCSPNonce()

	view := ex.viewOverride
	if view == "" {
		view = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("view")))
	}
	if view != "invites" && view != "roles" {
		view = "users"
	}

	returnTo := extractPortalReturnTo(r, rc)
	returnToHost := ""
	if returnTo != "" {
		if u, err := url.Parse(returnTo); err == nil {
			returnToHost = u.Host
		}
	}

	callerRole := EffectiveRealmRole(rc.Realm, rc.User)
	callerIsOwner := callerRole == RealmRoleOwner
	store := rc.Middleware.Store()
	allUsers := store.ListUsersByRealm(rc.Realm.Id)

	// Build role/group name lists and member counts.
	roleCounts := make(map[string]int)
	groupCounts := make(map[string]int)
	roleNameSet := make(map[string]struct{})
	groupNameSet := make(map[string]struct{})
	for _, d := range rc.Realm.RoleDefinitions {
		if d != nil && d.Name != "" {
			roleNameSet[d.Name] = struct{}{}
		}
	}
	for _, d := range rc.Realm.GroupDefinitions {
		if d != nil && d.Name != "" {
			groupNameSet[d.Name] = struct{}{}
		}
	}

	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	editUserID := ex.editUserID
	if editUserID == "" {
		editUserID = strings.TrimSpace(r.URL.Query().Get("edit"))
	}

	var userRows []PageAdminUserRow
	var editUserRow *PageAdminUserRow
	for _, u := range allUsers {
		if u == nil {
			continue
		}
		effR, effG := ResolveEffectiveRolesAndGroups(rc.Realm, u.Roles, u.Groups)
		for _, rn := range effR {
			roleCounts[rn]++
		}
		for _, gn := range effG {
			groupCounts[gn]++
		}
		for _, rn := range u.Roles {
			roleNameSet[strings.ToLower(strings.TrimSpace(rn))] = struct{}{}
		}
		for _, gn := range u.Groups {
			groupNameSet[strings.ToLower(strings.TrimSpace(gn))] = struct{}{}
		}
		effTier := EffectiveRealmRole(rc.Realm, u)
		isOwnerTarget := IsOwnerAccount(rc.Realm, u)
		row := PageAdminUserRow{
			ID:                 u.Id,
			Username:           u.Username,
			DisplayName:        u.DisplayName,
			Email:              u.Email,
			EmailVerified:      u.EmailVerified,
			Disabled:           u.Disabled,
			TOTPEnabled:        u.Totp != nil && u.Totp.Enabled,
			PasskeyCount:       len(u.Passkeys),
			RealmRole:          u.RealmRole,
			EffectiveRealmRole: effTier,
			Roles:              append([]string(nil), u.Roles...),
			Groups:             append([]string(nil), u.Groups...),
			InheritedRoles:     diffInherited(u.Roles, effR),
			InheritedGroups:    diffInherited(u.Groups, effG),
			ReadOnly:           !callerIsOwner && isOwnerTarget,
			IsSelf:             u.Id == rc.User.Id,
		}
		if editUserID != "" && u.Id == editUserID && !row.ReadOnly {
			cp := row
			editUserRow = &cp
		}
		if q != "" && !strings.Contains(strings.ToLower(u.Username), q) &&
			!strings.Contains(strings.ToLower(u.DisplayName), q) &&
			!strings.Contains(strings.ToLower(u.Email), q) {
			continue
		}
		userRows = append(userRows, row)
	}

	nowUnix := rc.Middleware.Now().Unix()
	var inviteRows []PageAdminInviteRow
	for _, tok := range store.ListTokensByRealm(rc.Realm.Id) {
		if tok == nil || tok.Purpose != TokenPurposeInvite {
			continue
		}
		if tok.ExpiresAtUnix > 0 && tok.ExpiresAtUnix <= nowUnix {
			continue
		}
		for _, rn := range tok.Roles {
			if norm := strings.ToLower(strings.TrimSpace(rn)); norm != "" {
				roleNameSet[norm] = struct{}{}
			}
		}
		for _, gn := range tok.Groups {
			if norm := strings.ToLower(strings.TrimSpace(gn)); norm != "" {
				groupNameSet[norm] = struct{}{}
			}
		}
		ro := !callerIsOwner && (tok.RealmRole == RealmRoleOwner || GrantsOwnerRole(rc.Realm, tok.Roles, tok.Groups))
		inviteRows = append(inviteRows, PageAdminInviteRow{
			TokenHash:    tok.TokenHash,
			Username:     tok.Username,
			LockUsername: tok.LockUsername,
			DisplayName:  tok.DisplayName,
			Email:        tok.Email,
			RealmRole:    tok.RealmRole,
			Roles:        append([]string(nil), tok.Roles...),
			Groups:       append([]string(nil), tok.Groups...),
			CreatedBy:    tok.CreatedBy,
			ExpiresAt:    time.Unix(tok.ExpiresAtUnix, 0).UTC().Format("2006-01-02 15:04 UTC"),
			ReadOnly:     ro,
		})
	}

	editRoleName := ex.editRoleName
	if editRoleName == "" {
		editRoleName = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("edit_role")))
	}
	var roleRows []PageAdminRoleRow
	var editRoleRow *PageAdminRoleRow
	definedRoles := make(map[string]bool)
	for _, d := range rc.Realm.RoleDefinitions {
		if d == nil {
			continue
		}
		definedRoles[strings.ToLower(strings.TrimSpace(d.Name))] = true
		deleg := ""
		if slices.ContainsFunc(rc.Realm.RealmOwnerRoles, func(s string) bool { return strings.EqualFold(s, d.Name) }) {
			deleg = RealmRoleOwner
		} else if slices.ContainsFunc(rc.Realm.RealmAdminRoles, func(s string) bool { return strings.EqualFold(s, d.Name) }) {
			deleg = RealmRoleAdmin
		}
		row := PageAdminRoleRow{
			Name:        d.Name,
			Label:       d.Label,
			Description: d.Description,
			MemberCount: roleCounts[d.Name],
			Delegation:  deleg,
			ReadOnly:    !callerIsOwner && deleg == RealmRoleOwner,
		}
		if editRoleName != "" && d.Name == editRoleName {
			cp := row
			editRoleRow = &cp
		}
		roleRows = append(roleRows, row)
	}

	allRoleNames := sortedKeys(roleNameSet)
	for _, rn := range allRoleNames {
		if definedRoles[rn] {
			continue
		}
		deleg := ""
		if slices.ContainsFunc(rc.Realm.RealmOwnerRoles, func(s string) bool { return strings.EqualFold(s, rn) }) {
			deleg = RealmRoleOwner
		} else if slices.ContainsFunc(rc.Realm.RealmAdminRoles, func(s string) bool { return strings.EqualFold(s, rn) }) {
			deleg = RealmRoleAdmin
		}
		row := PageAdminRoleRow{
			Name:        rn,
			MemberCount: roleCounts[rn],
			Delegation:  deleg,
			ReadOnly:    !callerIsOwner && deleg == RealmRoleOwner,
		}
		if editRoleName != "" && rn == editRoleName {
			cp := row
			editRoleRow = &cp
		}
		roleRows = append(roleRows, row)
	}

	editGroupName := ex.editGroupName
	if editGroupName == "" {
		editGroupName = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("edit_group")))
	}
	var groupRows []PageAdminGroupRow
	var editGroupRow *PageAdminGroupRow
	definedGroups := make(map[string]bool)
	for _, g := range rc.Realm.GroupDefinitions {
		if g == nil {
			continue
		}
		definedGroups[strings.ToLower(strings.TrimSpace(g.Name))] = true
		effR, _ := ResolveEffectiveRolesAndGroups(rc.Realm, nil, []string{g.Name})
		grantsOwner := GroupGrantsOwnerTransitively(rc.Realm, g.Name)
		row := PageAdminGroupRow{
			Name:           g.Name,
			Label:          g.Label,
			Description:    g.Description,
			Roles:          append([]string(nil), g.Roles...),
			IncludedGroups: append([]string(nil), g.IncludedGroups...),
			EffectiveRoles: effR,
			MemberCount:    groupCounts[g.Name],
			GrantsOwner:    grantsOwner,
			ReadOnly:       !callerIsOwner && grantsOwner,
		}
		if editGroupName != "" && g.Name == editGroupName {
			cp := row
			editGroupRow = &cp
		}
		groupRows = append(groupRows, row)
	}

	allGroupNames := sortedKeys(groupNameSet)
	for _, gn := range allGroupNames {
		if definedGroups[gn] {
			continue
		}
		effR, _ := ResolveEffectiveRolesAndGroups(rc.Realm, nil, []string{gn})
		grantsOwner := GroupGrantsOwnerTransitively(rc.Realm, gn)
		row := PageAdminGroupRow{
			Name:           gn,
			EffectiveRoles: effR,
			MemberCount:    groupCounts[gn],
			GrantsOwner:    grantsOwner,
			ReadOnly:       !callerIsOwner && grantsOwner,
		}
		if editGroupName != "" && gn == editGroupName {
			cp := row
			editGroupRow = &cp
		}
		groupRows = append(groupRows, row)
	}

	realmName := rc.Realm.DisplayName
	if realmName == "" {
		realmName = rc.Realm.Id
	}

	data := waBuildBasePageData(rc, r, nonce, csrf)
	data.ActionURL = EndpointAdmin
	data.Error = ex.errMsg
	data.Success = ex.successMsg
	data.Notice = ex.noticeMsg
	returnToParam := explicitNonDefaultReturnTo(returnTo, rc.Realm)
	data.ReturnTo = returnTo
	data.ReturnToParam = returnToParam
	data.ReturnToHost = returnToHost
	data.ReAuthFresh = ex.reAuthFresh || adminHasRecentAuthReadOnly(r, rc)
	data.DeviceApprovalEnabled = deviceApprovalEnabled(rc.Realm)
	data.Passkeys = acctBuildPasskeyViews(rc.User)
	data.UserProfile = acctBuildUserProfileView(rc.Realm, rc.User)
	data.AllowedMethods = buildAllowedMethods(rc.Realm.AuthPolicy)
	data.Links.DeviceURL = EndpointDevice
	if returnToParam != "" {
		data.Links.AccountURL = EndpointAccount + "?return_to=" + url.QueryEscape(returnToParam)
	}
	data.Admin = &PageAdminView{
		RealmName:        realmName,
		View:             view,
		Query:            r.URL.Query().Get("q"),
		CallerRole:       callerRole,
		CallerIsOwner:    callerIsOwner,
		HasEmailProvider: a.lookupEmailProvider(store, rc.Realm) != nil,
		OneTimeLabel:     ex.oneTimeLabel,
		OneTimeLink:      ex.oneTimeLink,
		OneTimeExpires:   ex.oneTimeExpires,
		PendingAction:    ex.pendingAction,
		Users:            userRows,
		EditUser:         editUserRow,
		Invites:          inviteRows,
		Roles:            roleRows,
		Groups:           groupRows,
		EditRole:         editRoleRow,
		EditGroup:        editGroupRow,
		AllRoleNames:     allRoleNames,
		AllGroupNames:    allGroupNames,
	}

	renderer := waResolveRenderer(rc.Middleware, a.renderer)
	body, err := renderer.RenderPage("admin", rc.Realm.Theme, data)
	if err != nil {
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	waWriteHTMLPage(w, status, nonce, body)
}

func extractPortalReturnTo(r *http.Request, rc *RouteContext) string {
	return resolveAccountReturnTo(r, rc)
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
