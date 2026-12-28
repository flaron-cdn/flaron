package halo

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	htmltmpl "html/template"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	TokenPurposeDevicePending  = "device_pending"
	TokenPurposeDeviceApproved = "device_approved"
	TokenPurposeDeviceDenied   = "device_denied"

	devicePendingTTL  = 3 * time.Minute
	deviceDecisionTTL = 60 * time.Second
	deviceMaxTokenLen = 64
	deviceMinTokenLen = 32
)

type deviceTokenMeta struct {
	Mode          string   `json:"mode"` // "login" | "reauth"
	Host          string   `json:"host"`
	ReqSecretHash string   `json:"req_secret_hash,omitempty"`
	VerifyCode    string   `json:"verify_code,omitempty"`
	Choices       []string `json:"choices,omitempty"`
	DeviceSummary string   `json:"device_summary,omitempty"`
	ClientIP      string   `json:"client_ip,omitempty"`
	TargetUserID  string   `json:"target_user_id,omitempty"`
	RememberMe    bool     `json:"remember_me,omitempty"`
}

func devicePendingHash(approvalToken string) string {
	sum := sha256.Sum256([]byte("flaron-device-pend-v1:" + approvalToken))
	return hex.EncodeToString(sum[:])
}

func deviceClaimHash(requesterSecret string) string {
	sum := sha256.Sum256([]byte("flaron-device-claim-v1:" + requesterSecret))
	return hex.EncodeToString(sum[:])
}

func deviceApprovalEnabled(realm *pb.HaloRealm) bool {
	return realm != nil && (realm.AuthPolicy == nil || !realm.AuthPolicy.DisableDeviceApproval)
}

func setDeviceSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}

func isValidDeviceToken(tok string) bool {
	if len(tok) < deviceMinTokenLen || len(tok) > deviceMaxTokenLen {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func generateDeviceSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomTwoDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(90))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%02d", n.Int64()+10), nil
}

func generateDeviceVerifyChoices() (verifyCode string, choices []string, err error) {
	verifyCode, err = randomTwoDigitCode()
	if err != nil {
		return "", nil, err
	}
	seen := map[string]struct{}{verifyCode: {}}
	choices = []string{verifyCode}
	for len(choices) < 3 {
		decoy, derr := randomTwoDigitCode()
		if derr != nil {
			return "", nil, derr
		}
		if _, dup := seen[decoy]; dup {
			continue
		}
		seen[decoy] = struct{}{}
		choices = append(choices, decoy)
	}
	// Fisher-Yates shuffle using crypto/rand.
	for i := len(choices) - 1; i > 0; i-- {
		jBig, jerr := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if jerr != nil {
			return "", nil, jerr
		}
		j := int(jBig.Int64())
		choices[i], choices[j] = choices[j], choices[i]
	}
	return verifyCode, choices, nil
}

func parseDeviceSummary(ua string) string {
	low := strings.ToLower(ua)
	browser := "Browser"
	switch {
	case strings.Contains(low, "tor browser"):
		browser = "Tor Browser"
	case strings.Contains(low, "edg/"):
		browser = "Edge"
	case strings.Contains(low, "firefox/"):
		browser = "Firefox"
	case strings.Contains(low, "chrome/") && !strings.Contains(low, "chromium/"):
		browser = "Chrome"
	case strings.Contains(low, "chromium/"):
		browser = "Chromium"
	case strings.Contains(low, "safari/"):
		browser = "Safari"
	}
	osName := "Unknown OS"
	switch {
	case strings.Contains(low, "android"):
		osName = "Android"
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipad"):
		osName = "iOS"
	case strings.Contains(low, "mac os x") || strings.Contains(low, "macintosh"):
		osName = "macOS"
	case strings.Contains(low, "windows"):
		osName = "Windows"
	case strings.Contains(low, "linux"):
		osName = "Linux"
	}
	summary := browser + " on " + osName
	if len(summary) > 80 {
		summary = summary[:80]
	}
	return summary
}

func deviceNextDefault(mode string) string {
	if mode == "reauth" {
		return EndpointAccount
	}
	return "/"
}

func sanitizeDeviceNextURL(mode, next string, realm *pb.HaloRealm, store *Store, host string) string {
	if mode == "reauth" {
		if isValidNextURL(next) {
			return next
		}
		return EndpointAccount
	}
	return sanitizeRealmRedirectTarget(next, realm, store, host)
}

func deviceScheme(r *http.Request, cfg *pb.HaloConfig) string {
	if isOnionHTTPRequest(r, cfg) {
		return "http"
	}
	return "https"
}

func (h *FlowHandler) renderDevicePage(w http.ResponseWriter, r *http.Request, rc *RouteContext, status int, pageName string, data PageData) {
	nonce := generateHexToken(16)
	csrfTok, err := ReadCSRFCookie(r, rc.Config)
	if err != nil || csrfTok == "" {
		csrfTok = generateHexToken(32)
		SetCSRFCookie(w, r, rc.Config, csrfTok, 3600)
	}

	data.CSPNonce = nonce
	data.CSRFToken = csrfTok
	if data.Domain == "" {
		data.Domain = rc.Host
	}
	data.IsOnion = isOnionHTTPRequest(r, rc.Config)
	data.Links = buildPageLinks(rc.Config, rc.Realm)
	data.AllowedMethods = buildAllowedMethods(rc.Realm.AuthPolicy)
	data.DeviceApprovalEnabled = deviceApprovalEnabled(rc.Realm)
	if rc.User != nil && !rc.User.Disabled {
		data.ReAuthFresh = acctHasFreshReAuth(r, rc, rc.Middleware.Now())
	}

	rendered, renderErr := h.effectiveRenderer(rc).RenderPage(pageName, rc.Realm.Theme, data)
	if renderErr != nil {
		http.Error(w, "failed to render page", http.StatusInternalServerError)
		return
	}

	setDeviceSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(status)
	_, _ = w.Write(rendered)
}

func (h *FlowHandler) handleDevice(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	setDeviceSecurityHeaders(w)
	if !deviceApprovalEnabled(rc.Realm) {
		if wantsHTML(r) {
			h.renderDevicePage(w, r, rc, http.StatusNotFound, "device", PageData{
				ActionURL: EndpointDevice,
				Error:     "Cross-device approval is disabled for this realm.",
			})
			return
		}
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "cross-device approval is disabled"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		if tok := strings.TrimSpace(r.URL.Query().Get("t")); tok != "" {
			h.handleDeviceApproverGET(w, r, rc, tok)
			return
		}
		h.handleDeviceRequesterGET(w, r, rc, "")
	case http.MethodPost:
		h.handleDevicePOST(w, r, rc)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (h *FlowHandler) handleDeviceApproverGET(w http.ResponseWriter, r *http.Request, rc *RouteContext, approvalTok string) {
	if !isValidDeviceToken(approvalTok) {
		h.renderDevicePage(w, r, rc, http.StatusBadRequest, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "This approval link is invalid.",
		})
		return
	}
	if rc.User == nil || rc.User.Disabled {
		next := EndpointDevice + "?t=" + approvalTok
		http.Redirect(w, r, resolveLoginActionPath(rc.Config)+"?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}

	now := rc.Middleware.Now()
	rec, ok := rc.Middleware.Store().GetToken(rc.Realm.Id, devicePendingHash(approvalTok))
	if !ok || rec == nil || rec.Purpose != TokenPurposeDevicePending || rec.ExpiresAtUnix <= now.Unix() {
		h.renderDevicePage(w, r, rc, http.StatusBadRequest, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "This approval request has expired or was already handled.",
		})
		return
	}
	var meta deviceTokenMeta
	if err := json.Unmarshal([]byte(rec.MetadataJson), &meta); err != nil || !strings.EqualFold(meta.Host, rc.Host) {
		h.renderDevicePage(w, r, rc, http.StatusBadRequest, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "This approval request is not valid for this host.",
		})
		return
	}
	if meta.Mode == "reauth" && meta.TargetUserID != rc.User.Id {
		h.renderDevicePage(w, r, rc, http.StatusForbidden, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "This approval request belongs to a different account.",
		})
		return
	}

	h.renderDevicePage(w, r, rc, http.StatusOK, "device_approve", PageData{
		ActionURL: EndpointDevice,
		DeviceApprove: &PageDeviceApproveView{
			Token:         approvalTok,
			Mode:          meta.Mode,
			DeviceSummary: meta.DeviceSummary,
			ClientIP:      meta.ClientIP,
			Choices:       meta.Choices,
			UserDisplay:   rc.User.Username,
		},
	})
}

func (h *FlowHandler) handleDeviceRequesterGET(w http.ResponseWriter, r *http.Request, rc *RouteContext, notice string) {
	mode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mode")))
	if mode != "reauth" {
		mode = "login"
	}
	nextURL := sanitizeDeviceNextURL(mode, r.URL.Query().Get("next"), rc.Realm, rc.Middleware.Store(), rc.Host)
	if mode == "reauth" && (rc.User == nil || rc.User.Disabled) {
		http.Redirect(w, r, resolveLoginActionPath(rc.Config)+"?next="+url.QueryEscape(EndpointDevice+"?mode=reauth"), http.StatusSeeOther)
		return
	}

	now := rc.Middleware.Now()
	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	if st, err := ReadDevicePendingCookie(r, rc.Config, rc.Realm, rc.Host, signingKey, now); err == nil && st.Mode == mode {
		pendHash := devicePendingHash(st.ApprovalToken)
		if rec, ok := rc.Middleware.Store().GetToken(rc.Realm.Id, pendHash); ok && rec != nil && rec.Purpose == TokenPurposeDevicePending && rec.ExpiresAtUnix > now.Unix() {
			var meta deviceTokenMeta
			if err := json.Unmarshal([]byte(rec.MetadataJson), &meta); err == nil && strings.EqualFold(meta.Host, rc.Host) {
				targetOK := mode != "reauth" || (rc.User != nil && meta.TargetUserID == rc.User.Id)
				if targetOK {
					link := deviceScheme(r, rc.Config) + "://" + rc.Host + EndpointDevice + "?t=" + st.ApprovalToken
					var qrSVG htmltmpl.HTML
					if len(link) <= 213 {
						if rawSVG, qerr := GenerateQRSVG(link); qerr == nil {
							qrSVG = htmltmpl.HTML(rawSVG)
						}
					}
					expiresIn := int(rec.ExpiresAtUnix - now.Unix())
					if expiresIn < 0 {
						expiresIn = 0
					}
					h.renderDevicePage(w, r, rc, http.StatusOK, "device", PageData{
						ActionURL: EndpointDevice,
						NextURL:   sanitizeDeviceNextURL(mode, st.NextURL, rc.Realm, rc.Middleware.Store(), rc.Host),
						Notice:    notice,
						Device: &PageDeviceView{
							Active:      true,
							Mode:        mode,
							VerifyCode:  meta.VerifyCode,
							ApprovalURL: link,
							QRSVG:       qrSVG,
							ExpiresIn:   expiresIn,
							BackURL:     deviceBackURL(mode),
							StatusURL:   EndpointDeviceStatus,
							ClaimURL:    EndpointDeviceClaim,
						},
					})
					return
				}
			}
		}
		ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
	}

	h.renderDevicePage(w, r, rc, http.StatusOK, "device", PageData{
		ActionURL: EndpointDevice,
		NextURL:   nextURL,
		Notice:    notice,
		Device: &PageDeviceView{
			Active:  false,
			Mode:    mode,
			BackURL: deviceBackURL(mode),
		},
	})
}

func deviceBackURL(mode string) string {
	if mode == "reauth" {
		return EndpointAccount
	}
	return EndpointLogin
}

func (h *FlowHandler) handleDevicePOST(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.renderDevicePage(w, r, rc, http.StatusBadRequest, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Invalid form submission.",
		})
		return
	}
	if !verifyFlowCSRF(r, rc.Config) {
		h.renderDevicePage(w, r, rc, http.StatusForbidden, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Session expired. Please reload and try again.",
		})
		return
	}

	mut := rc.Middleware.Mutator()
	if mut == nil {
		h.renderDevicePage(w, r, rc, http.StatusServiceUnavailable, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Device approval is temporarily unavailable.",
		})
		return
	}

	action := strings.ToLower(strings.TrimSpace(r.FormValue("action")))
	switch action {
	case "start":
		h.handleDeviceStart(w, r, rc, mut)
	case "cancel":
		h.handleDeviceCancel(w, r, rc, mut)
	case "approve", "deny":
		h.handleDeviceDecision(w, r, rc, mut, action)
	default:
		h.renderDevicePage(w, r, rc, http.StatusBadRequest, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Unsupported action.",
		})
	}
}

func (h *FlowHandler) handleDeviceStart(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator) {
	now := rc.Middleware.Now()
	ip := loginClientIP(r)
	if !h.limiter.allowWithMax("device_start|"+ip+"|"+rc.Realm.Id, now, 30) {
		w.Header().Set("Retry-After", "900")
		h.renderDevicePage(w, r, rc, http.StatusTooManyRequests, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Too many requests. Please wait before trying again.",
		})
		return
	}

	mode := strings.ToLower(strings.TrimSpace(r.FormValue("mode")))
	if mode != "reauth" {
		mode = "login"
	}
	nextURL := sanitizeDeviceNextURL(mode, r.FormValue("next"), rc.Realm, rc.Middleware.Store(), rc.Host)
	targetUserID := ""
	if mode == "reauth" {
		if rc.User == nil || rc.User.Disabled {
			http.Redirect(w, r, resolveLoginActionPath(rc.Config)+"?next="+url.QueryEscape(EndpointDevice+"?mode=reauth"), http.StatusSeeOther)
			return
		}
		targetUserID = rc.User.Id
	}

	approvalTok, err := generateDeviceSecret()
	if err != nil {
		h.renderDevicePage(w, r, rc, http.StatusInternalServerError, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Unable to start device approval right now.",
		})
		return
	}
	reqSecret, err := generateDeviceSecret()
	if err != nil {
		h.renderDevicePage(w, r, rc, http.StatusInternalServerError, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Unable to start device approval right now.",
		})
		return
	}
	verifyCode, choices, err := generateDeviceVerifyChoices()
	if err != nil {
		h.renderDevicePage(w, r, rc, http.StatusInternalServerError, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Unable to start device approval right now.",
		})
		return
	}

	clientIP := ip
	if isOnionHTTPRequest(r, rc.Config) {
		clientIP = "Tor .onion"
	}
	rememberMe := mode == "login" && parseRememberMe(r.FormValue("remember_me"))

	metaBytes, err := json.Marshal(deviceTokenMeta{
		Mode:          mode,
		Host:          rc.Host,
		ReqSecretHash: deviceClaimHash(reqSecret),
		VerifyCode:    verifyCode,
		Choices:       choices,
		DeviceSummary: parseDeviceSummary(r.UserAgent()),
		ClientIP:      clientIP,
		TargetUserID:  targetUserID,
		RememberMe:    rememberMe,
	})
	if err != nil {
		h.renderDevicePage(w, r, rc, http.StatusInternalServerError, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Unable to start device approval right now.",
		})
		return
	}

	// Best-effort cleanup of any prior pending Raft token superseded by this start.
	if prev, perr := ReadDevicePendingCookie(r, rc.Config, rc.Realm, rc.Host, effectiveSigningKey(rc.Config, rc.Realm), now); perr == nil {
		_ = mut.DeleteToken(r.Context(), rc.Realm.Id, devicePendingHash(prev.ApprovalToken))
	}

	if err := mut.UpsertToken(r.Context(), &pb.HaloTokenRecord{
		RealmId:       rc.Realm.Id,
		TokenHash:     devicePendingHash(approvalTok),
		Purpose:       TokenPurposeDevicePending,
		UserId:        targetUserID,
		MetadataJson:  string(metaBytes),
		ExpiresAtUnix: now.Add(devicePendingTTL).Unix(),
		CreatedAtUnix: now.Unix(),
	}); err != nil {
		h.renderDevicePage(w, r, rc, http.StatusInternalServerError, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     "Failed to create approval request.",
		})
		return
	}

	SetDevicePendingCookie(w, r, rc.Config, rc.Realm, DevicePendingState{
		RealmID:         rc.Realm.Id,
		Host:            rc.Host,
		ApprovalToken:   approvalTok,
		RequesterSecret: reqSecret,
		Mode:            mode,
		NextURL:         nextURL,
		RememberMe:      rememberMe,
		ExpiresAtUnix:   now.Add(devicePendingTTL).Unix(),
	}, effectiveSigningKey(rc.Config, rc.Realm), now)

	dest := EndpointDevice
	if mode == "reauth" {
		dest += "?mode=reauth"
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (h *FlowHandler) handleDeviceCancel(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator) {
	now := rc.Middleware.Now()
	mode := strings.ToLower(strings.TrimSpace(r.FormValue("mode")))
	if st, err := ReadDevicePendingCookie(r, rc.Config, rc.Realm, rc.Host, effectiveSigningKey(rc.Config, rc.Realm), now); err == nil {
		if mode == "" {
			mode = st.Mode
		}
		_ = mut.DeleteToken(r.Context(), rc.Realm.Id, devicePendingHash(st.ApprovalToken))
	}
	ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
	http.Redirect(w, r, deviceBackURL(mode), http.StatusSeeOther)
}

func (h *FlowHandler) handleDeviceDecision(w http.ResponseWriter, r *http.Request, rc *RouteContext, mut Mutator, action string) {
	if rc.User == nil || rc.User.Disabled {
		http.Redirect(w, r, resolveLoginActionPath(rc.Config), http.StatusSeeOther)
		return
	}
	now := rc.Middleware.Now()
	ip := loginClientIP(r)
	ipKey := "device_dec_ip|" + ip + "|" + rc.Realm.Id
	userKey := "device_dec_u|" + rc.Realm.Id + "|" + rc.User.Id
	if h.limiter.check(ipKey, now) || h.limiter.check(userKey, now) {
		w.Header().Set("Retry-After", "900")
		h.renderDevicePage(w, r, rc, http.StatusTooManyRequests, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "Too many attempts. Please wait before trying again.",
		})
		return
	}

	approvalTok := strings.TrimSpace(r.FormValue("t"))
	if !isValidDeviceToken(approvalTok) {
		h.limiter.record(ipKey, now)
		h.renderDevicePage(w, r, rc, http.StatusBadRequest, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "This approval link is invalid.",
		})
		return
	}

	// Atomically consume pending token (single-try guarantees wrong number destroys request).
	rec, err := mut.ConsumeToken(r.Context(), rc.Realm.Id, TokenPurposeDevicePending, devicePendingHash(approvalTok), now.Unix())
	if err != nil || rec == nil {
		h.limiter.record(ipKey, now)
		h.renderDevicePage(w, r, rc, http.StatusBadRequest, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "This approval request has expired or was already handled.",
		})
		return
	}

	var meta deviceTokenMeta
	if err := json.Unmarshal([]byte(rec.MetadataJson), &meta); err != nil || !strings.EqualFold(meta.Host, rc.Host) || meta.ReqSecretHash == "" {
		h.renderDevicePage(w, r, rc, http.StatusBadRequest, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "This approval request is invalid.",
		})
		return
	}

	writeDenied := func(reason string, status int, msg string) {
		denMeta, _ := json.Marshal(deviceTokenMeta{Mode: meta.Mode, Host: meta.Host})
		_ = mut.UpsertToken(r.Context(), &pb.HaloTokenRecord{
			RealmId:       rc.Realm.Id,
			TokenHash:     meta.ReqSecretHash,
			Purpose:       TokenPurposeDeviceDenied,
			UserId:        rc.User.Id,
			MetadataJson:  string(denMeta),
			ExpiresAtUnix: now.Add(deviceDecisionTTL).Unix(),
			CreatedAtUnix: now.Unix(),
		})
		EmitAudit(rc.Middleware, r, rc, AuditEventDeviceApprovalDenied, "denied", reason)
		h.renderDevicePage(w, r, rc, status, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     msg,
		})
	}

	if meta.Mode == "reauth" && meta.TargetUserID != rc.User.Id {
		h.limiter.record(ipKey, now)
		h.limiter.record(userKey, now)
		writeDenied("wrong_user", http.StatusForbidden, "This approval request belongs to a different account. It has been cancelled.")
		return
	}
	if action == "deny" {
		writeDenied("explicit_deny", http.StatusOK, "Request denied. The other device was not approved.")
		return
	}

	choice := strings.TrimSpace(r.FormValue("choice"))
	if len(choice) != 2 || subtle.ConstantTimeCompare([]byte(choice), []byte(meta.VerifyCode)) != 1 {
		h.limiter.record(ipKey, now)
		h.limiter.record(userKey, now)
		writeDenied("wrong_number", http.StatusBadRequest, "Wrong verification number. For your security, this request has been cancelled.")
		return
	}

	apprMeta, err := json.Marshal(deviceTokenMeta{
		Mode:          meta.Mode,
		Host:          meta.Host,
		TargetUserID:  meta.TargetUserID,
		RememberMe:    meta.RememberMe,
		DeviceSummary: meta.DeviceSummary,
	})
	if err != nil {
		h.renderDevicePage(w, r, rc, http.StatusInternalServerError, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "Unable to record approval right now.",
		})
		return
	}
	if err := mut.UpsertToken(r.Context(), &pb.HaloTokenRecord{
		RealmId:       rc.Realm.Id,
		TokenHash:     meta.ReqSecretHash,
		Purpose:       TokenPurposeDeviceApproved,
		UserId:        rc.User.Id,
		MetadataJson:  string(apprMeta),
		ExpiresAtUnix: now.Add(deviceDecisionTTL).Unix(),
		CreatedAtUnix: now.Unix(),
	}); err != nil {
		h.renderDevicePage(w, r, rc, http.StatusInternalServerError, "device_approve", PageData{
			ActionURL: EndpointDevice,
			Error:     "Unable to record approval right now.",
		})
		return
	}

	ev := AuditEventDeviceLoginApproved
	msg := "Sign-in approved. You can return to your other device and finish signing in."
	if meta.Mode == "reauth" {
		ev = AuditEventDeviceReAuthApproved
		msg = "Security verification approved. You can return to your other device."
	}
	EmitAudit(rc.Middleware, r, rc, ev, "success", "mode="+meta.Mode)
	h.renderDevicePage(w, r, rc, http.StatusOK, "device_approve", PageData{
		ActionURL: EndpointDevice,
		Success:   msg,
		DeviceApprove: &PageDeviceApproveView{
			Done: true,
			Mode: meta.Mode,
		},
	})
}

func (h *FlowHandler) handleDeviceStatus(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	setDeviceSecurityHeaders(w)
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeHaloJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !deviceApprovalEnabled(rc.Realm) {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"status": "disabled"})
		return
	}
	now := rc.Middleware.Now()
	st, err := ReadDevicePendingCookie(r, rc.Config, rc.Realm, rc.Host, effectiveSigningKey(rc.Config, rc.Realm), now)
	if err != nil {
		ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
		writeHaloJSON(w, http.StatusOK, map[string]any{"status": "expired"})
		return
	}

	store := rc.Middleware.Store()
	cHash := deviceClaimHash(st.RequesterSecret)
	if rec, ok := store.GetToken(rc.Realm.Id, cHash); ok && rec != nil && rec.ExpiresAtUnix > now.Unix() {
		switch rec.Purpose {
		case TokenPurposeDeviceApproved:
			writeHaloJSON(w, http.StatusOK, map[string]any{"status": "approved"})
			return
		case TokenPurposeDeviceDenied:
			writeHaloJSON(w, http.StatusOK, map[string]any{"status": "denied"})
			return
		}
	}

	pHash := devicePendingHash(st.ApprovalToken)
	if rec, ok := store.GetToken(rc.Realm.Id, pHash); ok && rec != nil && rec.Purpose == TokenPurposeDevicePending && rec.ExpiresAtUnix > now.Unix() {
		writeHaloJSON(w, http.StatusOK, map[string]any{
			"status":     "pending",
			"expires_in": rec.ExpiresAtUnix - now.Unix(),
		})
		return
	}

	ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
	writeHaloJSON(w, http.StatusOK, map[string]any{"status": "expired"})
}

func (h *FlowHandler) handleDeviceClaim(w http.ResponseWriter, r *http.Request, rc *RouteContext) {
	setDeviceSecurityHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeHaloJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !deviceApprovalEnabled(rc.Realm) {
		writeHaloJSON(w, http.StatusNotFound, map[string]string{"error": "cross-device approval is disabled"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	_ = r.ParseForm()
	if !verifyFlowCSRF(r, rc.Config) {
		h.deviceClaimError(w, r, rc, http.StatusForbidden, "Session expired. Please reload and try again.")
		return
	}

	now := rc.Middleware.Now()
	ip := loginClientIP(r)
	claimKey := "device_claim|" + ip + "|" + rc.Realm.Id
	if h.limiter.check(claimKey, now) {
		w.Header().Set("Retry-After", "900")
		h.deviceClaimError(w, r, rc, http.StatusTooManyRequests, "Too many attempts. Please wait before trying again.")
		return
	}

	mut := rc.Middleware.Mutator()
	if mut == nil {
		h.deviceClaimError(w, r, rc, http.StatusServiceUnavailable, "Device approval is temporarily unavailable.")
		return
	}

	signingKey := effectiveSigningKey(rc.Config, rc.Realm)
	st, err := ReadDevicePendingCookie(r, rc.Config, rc.Realm, rc.Host, signingKey, now)
	if err != nil {
		ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
		h.deviceClaimError(w, r, rc, http.StatusBadRequest, "Your device approval request expired. Please start a new one.")
		return
	}

	cHash := deviceClaimHash(st.RequesterSecret)
	pHash := devicePendingHash(st.ApprovalToken)
	store := rc.Middleware.Store()

	// Check explicit denial / mismatch cancellation first.
	if denRec, ok := store.GetToken(rc.Realm.Id, cHash); ok && denRec != nil && denRec.Purpose == TokenPurposeDeviceDenied {
		_, _ = mut.ConsumeToken(r.Context(), rc.Realm.Id, TokenPurposeDeviceDenied, cHash, now.Unix())
		ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
		h.deviceClaimError(w, r, rc, http.StatusForbidden, "This approval request was denied or cancelled.")
		return
	}

	tok, err := mut.ConsumeToken(r.Context(), rc.Realm.Id, TokenPurposeDeviceApproved, cHash, now.Unix())
	if err != nil || tok == nil {
		// Still pending? Re-render requester page with gentle waiting notice (no-JS friendly).
		if pendRec, ok := store.GetToken(rc.Realm.Id, pHash); ok && pendRec != nil && pendRec.Purpose == TokenPurposeDevicePending && pendRec.ExpiresAtUnix > now.Unix() {
			if wantsHTML(r) {
				h.handleDeviceRequesterGET(w, r, rc, "Waiting for approval from your other device...")
				return
			}
			writeHaloJSON(w, http.StatusAccepted, map[string]any{"status": "pending"})
			return
		}
		h.limiter.record(claimKey, now)
		ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
		h.deviceClaimError(w, r, rc, http.StatusBadRequest, "No approved request found or it has expired.")
		return
	}

	var meta deviceTokenMeta
	if err := json.Unmarshal([]byte(tok.MetadataJson), &meta); err != nil || !strings.EqualFold(meta.Host, rc.Host) || meta.Mode != st.Mode {
		ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
		h.deviceClaimError(w, r, rc, http.StatusBadRequest, "Approval metadata mismatch.")
		return
	}

	user, ok := store.GetUserByID(rc.Realm.Id, tok.UserId)
	if !ok || user == nil || user.Disabled {
		ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
		h.deviceClaimError(w, r, rc, http.StatusForbidden, "This account is no longer active.")
		return
	}

	nextURL := sanitizeDeviceNextURL(st.Mode, st.NextURL, rc.Realm, store, rc.Host)
	if st.Mode == "login" {
		nextURL = resolvePostAuthDestination(st.NextURL, "", rc.Realm, store, rc.Host, false)
	}
	if st.Mode == "reauth" {
		if rc.User == nil || rc.User.Disabled || rc.User.Id != user.Id {
			ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
			h.deviceClaimError(w, r, rc, http.StatusForbidden, "This verification belongs to a different signed-in account.")
			return
		}
		SetReAuthCookie(w, r, rc.Config, rc.Realm, ReAuthState{
			RealmID:      rc.Realm.Id,
			Host:         rc.Host,
			UserID:       user.Id,
			SessionEpoch: user.SessionEpoch,
			AMR:          "device",
			IssuedAtUnix: now.Unix(),
		}, signingKey, now)
		ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
		EmitAudit(rc.Middleware, r, waRouteCtxWithUser(rc, user), AuditEventDeviceReAuthClaimed, "success", "mode=reauth")
		if wantsHTML(r) {
			http.Redirect(w, r, nextURL, http.StatusSeeOther)
			return
		}
		writeHaloJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": nextURL})
		return
	}

	// mode == "login": mint fresh v2 session with AMR=["device"] and rotate pre-auth CSRF cookie.
	waIssueV2Session(w, r, rc, user, []string{"device"}, st.RememberMe, now)
	_ = mut.UpdateLastLogin(r.Context(), rc.Realm.Id, user.Id, now.Unix())
	ClearDevicePendingCookie(w, r, rc.Config, rc.Realm)
	SetCSRFCookie(w, r, rc.Config, "", -1)
	EmitAudit(rc.Middleware, r, waRouteCtxWithUser(rc, user), AuditEventDeviceLoginClaimed, "success", "mode=login")
	if wantsHTML(r) {
		http.Redirect(w, r, nextURL, http.StatusSeeOther)
		return
	}
	writeHaloJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": nextURL})
}

func (h *FlowHandler) deviceClaimError(w http.ResponseWriter, r *http.Request, rc *RouteContext, status int, msg string) {
	if wantsHTML(r) {
		h.renderDevicePage(w, r, rc, status, "device", PageData{
			ActionURL: EndpointDevice,
			Error:     msg,
			Device: &PageDeviceView{
				Active:  false,
				Mode:    "login",
				BackURL: EndpointLogin,
			},
		})
		return
	}
	writeHaloJSON(w, status, map[string]string{"error": msg})
}
