package halo

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
	"golang.org/x/crypto/bcrypt"
)

func (h *FlowHandler) handleRegister(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	now := rc.Middleware.Now()
	policy := rc.Realm.AuthPolicy
	regMode := "closed"
	if policy != nil && strings.TrimSpace(policy.RegistrationMode) != "" {
		regMode = strings.ToLower(strings.TrimSpace(policy.RegistrationMode))
	}

	inviteToken := strings.TrimSpace(r.URL.Query().Get("invite"))
	if inviteToken == "" && r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
		_ = r.ParseForm()
		inviteToken = strings.TrimSpace(r.FormValue("invite"))
	}

	var inviteRec *pb.HaloTokenRecord
	if inviteToken != "" {
		if rec, ok := lookupValidToken(rc.Middleware.Store(), rc.Realm.Id, TokenPurposeInvite, inviteToken, now); ok {
			inviteRec = rec
		} else {
			h.renderPage(w, r, rc, http.StatusForbidden, "register", PageData{
				ActionURL: registerActionURL(rc.Config, ""),
				Error:     "This invitation link is invalid or has expired.",
			})
			return
		}
	}

	// Enforce registration_mode: closed | invite_only | open.
	switch regMode {
	case "open":
		// Self-registration permitted.
	case "invite_only":
		if inviteRec == nil {
			h.renderPage(w, r, rc, http.StatusForbidden, "register", PageData{
				ActionURL: registerActionURL(rc.Config, ""),
				Error:     "Registration requires a valid invitation link.",
			})
			return
		}
	default: // "closed"
		if inviteRec == nil {
			h.renderPage(w, r, rc, http.StatusForbidden, "register", PageData{
				ActionURL: registerActionURL(rc.Config, ""),
				Error:     "New account registration is closed.",
			})
			return
		}
	}

	nextURL := sanitizeRealmRedirectTarget(r.URL.Query().Get("next"), rc.Realm, rc.Middleware.Store(), rc.Host)
	inviteReturnTo := ""
	if inviteRec != nil && strings.TrimSpace(inviteRec.MetadataJson) != "" {
		var im struct {
			ReturnTo string `json:"return_to,omitempty"`
		}
		if err := json.Unmarshal([]byte(inviteRec.MetadataJson), &im); err == nil {
			inviteReturnTo = ValidateAccountReturnTo(im.ReturnTo, rc.Realm, rc.Middleware.Store(), rc.Host)
		}
	}
	if inviteReturnTo == "" {
		inviteReturnTo = ValidateAccountReturnTo(r.URL.Query().Get("return_to"), rc.Realm, rc.Middleware.Store(), rc.Host)
	}
	fields := BuildProfileFieldDescriptors(policy, nil, false)
	prefillEmail := ""
	prefillUsername := ""
	lockUsername := false
	emailLocked := false
	if inviteRec != nil {
		if inviteRec.Email != "" {
			prefillEmail = inviteRec.Email
			emailLocked = true
		}
		if inviteRec.Username != "" {
			prefillUsername = inviteRec.Username
			lockUsername = inviteRec.LockUsername
		}
		if inviteRec.DisplayName != "" {
			for i := range fields {
				if fields[i].Key == "display_name" && fields[i].Value == "" {
					fields[i].Value = inviteRec.DisplayName
				}
			}
		}
	}

	if r.Method == http.MethodGet {
		h.renderPage(w, r, rc, http.StatusOK, "register", PageData{
			NextURL:       nextURL,
			ReturnTo:      inviteReturnTo,
			ReturnToParam: explicitNonDefaultReturnTo(inviteReturnTo, rc.Realm),
			Username:      prefillUsername,
			LockUsername:  lockUsername,
			Email:         prefillEmail,
			EmailLocked:   emailLocked,
			ActionURL:     registerActionURL(rc.Config, inviteToken),
			ProfileFields: fields,
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	ip := loginClientIP(r)
	limiterKey := "register|" + ip + "|" + rc.Realm.Id
	if h.limiter.check(limiterKey, now) {
		w.Header().Set("Retry-After", "900")
		h.renderPage(w, r, rc, http.StatusTooManyRequests, "register", PageData{
			NextURL:       nextURL,
			Email:         prefillEmail,
			ActionURL:     registerActionURL(rc.Config, inviteToken),
			ProfileFields: fields,
			Error:         "Too many registration attempts. Please try again later.",
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.renderPage(w, r, rc, http.StatusBadRequest, "register", PageData{
			ActionURL:     registerActionURL(rc.Config, inviteToken),
			ProfileFields: fields,
			Error:         "Invalid registration form submission.",
		})
		return
	}
	if formNext := r.FormValue("next"); formNext != "" {
		nextURL = sanitizeRealmRedirectTarget(formNext, rc.Realm, rc.Middleware.Store(), rc.Host)
	}
	if inviteReturnTo == "" {
		if formRT := r.FormValue("return_to"); formRT != "" {
			inviteReturnTo = ValidateAccountReturnTo(formRT, rc.Realm, rc.Middleware.Store(), rc.Host)
		}
	}

	renderErr := func(status int, username, emailVal, msg string) {
		h.renderPage(w, r, rc, status, "register", PageData{
			NextURL:       nextURL,
			ReturnTo:      inviteReturnTo,
			ReturnToParam: explicitNonDefaultReturnTo(inviteReturnTo, rc.Realm),
			Username:      username,
			LockUsername:  lockUsername,
			Email:         emailVal,
			EmailLocked:   emailLocked,
			ActionURL:     registerActionURL(rc.Config, inviteToken),
			ProfileFields: fields,
			Error:         msg,
		})
	}

	if !verifyFlowCSRF(r, rc.Config) {
		renderErr(http.StatusForbidden, r.FormValue("username"), prefillEmail, "Session expired. Please reload and try again.")
		return
	}
	if err := h.verifyFormGate(r, rc); err != nil {
		renderErr(http.StatusForbidden, r.FormValue("username"), prefillEmail, "Security verification failed. Please retry.")
		return
	}
	// Record every POST registration attempt to prevent signup floods and username/email enumeration.
	h.limiter.record(limiterKey, now)

	username := strings.TrimSpace(r.FormValue("username"))
	rawEmail := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	password := r.FormValue("password")

	if inviteRec != nil {
		if inviteRec.Email != "" {
			// Invited email is locked to the invitation recipient.
			rawEmail = strings.ToLower(strings.TrimSpace(inviteRec.Email))
		}
		if inviteRec.LockUsername && inviteRec.Username != "" {
			username = strings.TrimSpace(inviteRec.Username)
		}
	}

	if err := validateUsername(username); err != nil {
		renderErr(http.StatusBadRequest, username, rawEmail, err.Error())
		return
	}

	emailMode := effectiveEmailMode(policy)
	emailVerified := false
	switch emailMode {
	case "none":
		// Username-only signup; ignore any email input unless explicitly invited with email.
		if inviteRec == nil || inviteRec.Email == "" {
			rawEmail = ""
		}
	case "optional":
		if rawEmail != "" {
			if err := validateEmailAddress(rawEmail); err != nil {
				renderErr(http.StatusBadRequest, username, rawEmail, err.Error())
				return
			}
		}
	case "required_unverified", "required_verified":
		if rawEmail == "" {
			renderErr(http.StatusBadRequest, username, rawEmail, "Email address is required.")
			return
		}
		if err := validateEmailAddress(rawEmail); err != nil {
			renderErr(http.StatusBadRequest, username, rawEmail, err.Error())
			return
		}
		// Clicking an email-locked admin invite already proves possession of that inbox.
		if inviteRec != nil && inviteRec.Email != "" && strings.EqualFold(inviteRec.Email, rawEmail) {
			emailVerified = true
		}
	}

	pwCtxInputs := []string{username, rawEmail, r.FormValue("display_name"), r.FormValue("field_display_name"), rc.Realm.DisplayName, rc.Host}
	if inviteRec != nil && inviteRec.DisplayName != "" {
		pwCtxInputs = append(pwCtxInputs, inviteRec.DisplayName)
	}
	if err := validateNewPasswordWithContext(r.Context(), password, policy, pwCtxInputs, rc.Middleware.HIBPClient()); err != nil {
		renderErr(http.StatusBadRequest, username, rawEmail, err.Error())
		return
	}

	// Enforce uniqueness of username and email within the realm.
	store := rc.Middleware.Store()
	if _, exists := store.GetUserByUsername(rc.Realm.Id, username); exists {
		renderErr(http.StatusConflict, username, rawEmail, "That username is already taken.")
		return
	}
	if rawEmail != "" {
		if _, exists := store.GetUserByEmail(rc.Realm.Id, rawEmail); exists {
			renderErr(http.StatusConflict, username, rawEmail, "An account with that email already exists.")
			return
		}
	}

	user := &pb.HaloUserRecord{
		Id:            generateULID(now),
		RealmId:       rc.Realm.Id,
		Username:      username,
		Email:         rawEmail,
		EmailVerified: emailVerified,
		SessionEpoch:  1,
		CreatedAtUnix: now.Unix(),
		UpdatedAtUnix: now.Unix(),
	}
	if inviteRec != nil {
		user.Roles = append([]string(nil), inviteRec.Roles...)
		user.Groups = append([]string(nil), inviteRec.Groups...)
		if rr, err := ValidateRealmRole(inviteRec.RealmRole); err == nil {
			user.RealmRole = rr
		}
		if user.DisplayName == "" && inviteRec.DisplayName != "" {
			user.DisplayName = inviteRec.DisplayName
		}
	}

	if err := ApplyAndValidateProfileForm(r, policy, user, false); err != nil {
		renderErr(http.StatusBadRequest, username, rawEmail, err.Error())
		return
	}
	if inviteRec != nil && user.DisplayName == "" && inviteRec.DisplayName != "" {
		user.DisplayName = inviteRec.DisplayName
	}

	pwHash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptMinCost)
	if err != nil {
		renderErr(http.StatusInternalServerError, username, rawEmail, "Unable to create account right now.")
		return
	}
	user.PasswordHash = pwHash

	mut := rc.Middleware.Mutator()
	if mut == nil {
		renderErr(http.StatusServiceUnavailable, username, rawEmail, "Registration is temporarily unavailable.")
		return
	}

	// Consume invite token atomically before persisting the new account.
	if inviteRec != nil {
		if _, consumed := consumeValidToken(r.Context(), store, mut, rc.Realm.Id, TokenPurposeInvite, inviteToken, now); !consumed {
			renderErr(http.StatusForbidden, username, rawEmail, "This invitation link has already been used or expired.")
			return
		}
	}

	if err := mut.UpsertUser(r.Context(), user); err != nil {
		renderErr(http.StatusInternalServerError, username, rawEmail, "Failed to create account.")
		return
	}

	rc.Middleware.RecordAudit(AuditEvent{
		Event:     "register_success",
		RealmID:   rc.Realm.Id,
		Domain:    rc.Host,
		UserID:    user.Id,
		Username:  user.Username,
		Email:     user.Email,
		IPAddress: ip,
		UserAgent: r.UserAgent(),
		Outcome:   "success",
	})
	rc.Middleware.EmitWebhook(rc.Realm.Id, WebhookEventUserCreated, map[string]any{
		"user_id":  user.Id,
		"username": user.Username,
		"email":    user.Email,
		"roles":    user.Roles,
		"groups":   user.Groups,
		"source":   "self_service",
	})

	// When email verification is required and not yet verified, dispatch verify email and stop before issuing session.
	if emailMode == "required_verified" && !user.EmailVerified && user.Email != "" {
		ttl := defaultVerifyTokenTTL
		if policy != nil && policy.VerifyTokenTtlHours > 0 {
			ttl = time.Duration(policy.VerifyTokenTtlHours) * time.Hour
		}
		if rawTok, tokErr := issueToken(r.Context(), mut, rc.Realm.Id, TokenPurposeVerify, user.Id, user.Email, nil, nil, ttl, now); tokErr == nil {
			verifyURL := buildExternalURL(r, rc.Config, rc.Host, EndpointVerify+"?token="+url.QueryEscape(rawTok))
			_ = h.sendRealmEmail(r.Context(), rc, "verify", user.Email, EmailData{
				Domain:    rc.Host,
				ActionURL: verifyURL,
				Username:  user.Username,
				Email:     user.Email,
				ExpiresIn: formatDurationHuman(ttl),
			})
		}

		h.renderPage(w, r, rc, http.StatusOK, "login", PageData{
			NextURL:   nextURL,
			Username:  user.Username,
			ActionURL: resolveLoginActionPath(rc.Config),
			Success:   "Account created. Please check your email to verify your address before signing in.",
		})
		return
	}

	nextURL = resolvePostAuthDestination(nextURL, inviteReturnTo, rc.Realm, store, rc.Host, inviteRec != nil)
	h.completeFirstFactorSignIn(w, r, rc, user, "pwd", nextURL, parseRememberMe(r.FormValue("remember_me")))
}

func validateUsername(username string) error {
	if len(username) < 3 || len(username) > 64 {
		return fmt.Errorf("username must be between 3 and 64 characters")
	}
	for i := 0; i < len(username); i++ {
		c := username[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("username may only contain letters, numbers, dots, underscores, and hyphens")
		}
	}
	return nil
}

func validateEmailAddress(raw string) error {
	if strings.ContainsAny(raw, "\r\n\x00,") {
		return fmt.Errorf("please enter a valid email address")
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil || parsed.Address == "" || !strings.Contains(parsed.Address, "@") {
		return fmt.Errorf("please enter a valid email address")
	}
	return nil
}

func validateNewPassword(password string, policy *pb.HaloAuthPolicy) error {
	return validateNewPasswordWithContext(context.Background(), password, policy, nil, nil)
}

func validateNewPasswordWithContext(ctx context.Context, password string, policy *pb.HaloAuthPolicy, userInputs []string, hibp *pwstrength.HIBPClient) error {
	p := pwstrength.PolicyFromProto(policy)
	_, err := pwstrength.CheckPassword(ctx, password, p, userInputs, hibp)
	return err
}
