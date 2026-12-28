package halo

import (
	"bytes"
	"errors"
	"fmt"
	htmltmpl "html/template"
	"net/url"
	"regexp"
	"strings"
	texttmpl "text/template"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

const (
	// MaxThemeTemplateBytes caps each custom page or email template at 128 KiB.
	MaxThemeTemplateBytes = 128 << 10
	// MaxCustomCSSBytes caps custom theme CSS at 64 KiB.
	MaxCustomCSSBytes = 64 << 10
	// MaxEmailSubjectBytes caps custom email subject templates.
	MaxEmailSubjectBytes = 1024
	// maxRenderedOutputBytes caps rendered HTML/text output to prevent template bombs.
	maxRenderedOutputBytes = 1 << 20

	defaultAccentColor = "#2563eb"
	defaultColorMode   = "auto"
)

// Supported page and email template identifiers.
var (
	validPageTemplateNames = map[string]struct{}{
		"login":          {},
		"register":       {},
		"mfa":            {},
		"forgot":         {},
		"reset":          {},
		"magic":          {},
		"account":        {},
		"consent":        {},
		"oidc_denied":    {},
		"oidc_logout":    {},
		"admin":          {},
		"device":         {},
		"device_approve": {},
	}
	validEmailTemplateNames = map[string]struct{}{
		"invite":              {},
		"verify":              {},
		"reset":               {},
		"magic_link":          {},
		"email_change_verify": {},
		"security_alert":      {},
	}
)

// PageLinks holds relative navigation URLs for Halo self-service pages.
type PageLinks struct {
	LoginURL        string
	RegisterURL     string
	ForgotURL       string
	MagicURL        string
	LogoutURL       string
	AccountURL      string
	AdminURL        string
	DeviceURL       string
	DeviceReAuthURL string
}

// PageAllowedMethods controls which sign-in methods are offered in the UI.
type PageAllowedMethods struct {
	Password  bool
	Passkey   bool
	MagicLink bool
	TOTP      bool
}

// PageFormGate holds non-secret Form-Gate widget & honeypot metadata.
type PageFormGate struct {
	Enabled       bool
	SiteKey       string
	Mode          string
	HoneypotField string
	HoneypotToken string
	LoadedAtMS    int64
}

// PageProfileField describes a single profile field rendered on register/account pages.
type PageProfileField struct {
	Key       string
	Label     string
	FieldType string // "text" | "email" | "tel" | "url" | "select" | "boolean"
	Options   []string
	Required  bool
	Editable  bool
	Value     string
}

// PagePasskeyView is a safe public summary of a registered WebAuthn passkey.
type PagePasskeyView struct {
	ID         string
	Name       string
	CreatedAt  string
	LastUsedAt string
}

// PageUserProfile carries non-secret user profile fields for the account page.
type PageUserProfile struct {
	ID                 string
	Username           string
	Email              string
	EmailVerified      bool
	PendingEmail       string
	DisplayName        string
	GivenName          string
	FamilyName         string
	PhoneNumber        string
	Locale             string
	Timezone           string
	TOTPEnabled        bool
	HasPassword        bool
	PasswordDisabled   bool
	Roles              []string
	Groups             []string
	EffectiveRoles     []string
	EffectiveGroups    []string
	InheritedRoles     []string
	InheritedGroups    []string
	RealmRole          string
	EffectiveRealmRole string
	CustomFields       map[string]string
}

// PageAdminUserRow represents one user row inside /.edge/admin.
type PageAdminUserRow struct {
	ID                 string
	Username           string
	DisplayName        string
	Email              string
	EmailVerified      bool
	Disabled           bool
	TOTPEnabled        bool
	PasskeyCount       int
	RealmRole          string
	EffectiveRealmRole string
	Roles              []string
	Groups             []string
	InheritedRoles     []string
	InheritedGroups    []string
	ReadOnly           bool
	IsSelf             bool
}

// PageAdminInviteRow represents one pending invite row inside /.edge/admin.
type PageAdminInviteRow struct {
	TokenHash    string
	Username     string
	LockUsername bool
	DisplayName  string
	Email        string
	RealmRole    string
	Roles        []string
	Groups       []string
	CreatedBy    string
	ExpiresAt    string
	ReadOnly     bool
}

// PageAdminRoleRow represents one role definition row inside /.edge/admin.
type PageAdminRoleRow struct {
	Name        string
	Label       string
	Description string
	MemberCount int
	Delegation  string // "", "admin", "owner"
	ReadOnly    bool
}

// PageAdminGroupRow represents one group definition row inside /.edge/admin.
type PageAdminGroupRow struct {
	Name           string
	Label          string
	Description    string
	Roles          []string
	IncludedGroups []string
	EffectiveRoles []string
	MemberCount    int
	GrantsOwner    bool
	ReadOnly       bool
}

// PageAdminPendingAction describes a saved sensitive /.edge/admin submission
// awaiting inline step-up verification before execution.
type PageAdminPendingAction struct {
	Summary       string
	ReadyToResume bool
}

// PageAdminView holds safe view data for the delegated /.edge/admin portal.
type PageAdminView struct {
	RealmName        string
	View             string // "users" | "invites" | "roles"
	Query            string
	CallerRole       string
	CallerIsOwner    bool
	HasEmailProvider bool
	OneTimeLabel     string
	OneTimeLink      string
	OneTimeExpires   string
	PendingAction    *PageAdminPendingAction
	Users            []PageAdminUserRow
	EditUser         *PageAdminUserRow
	Invites          []PageAdminInviteRow
	Roles            []PageAdminRoleRow
	Groups           []PageAdminGroupRow
	EditRole         *PageAdminRoleRow
	EditGroup        *PageAdminGroupRow
	AllRoleNames     []string
	AllGroupNames    []string
	Forbidden        bool
}

// PageOIDCScopeView describes a single OAuth/OIDC scope in plain language.
type PageOIDCScopeView struct {
	Name        string
	Description string
}

// PageOIDCView carries safe view-only data for OIDC consent, denied, and logged-out pages.
type PageOIDCView struct {
	AppName         string
	RedirectOrigin  string
	UserDisplay     string
	UserEmail       string
	SwitchURL       string
	ConsentToken    string
	Scopes          []PageOIDCScopeView
	DeniedMessage   string
	ReturnURL       string
	LoggedOutNotice string
}

// PageDeviceView holds safe view-only data for the cross-device requester page.
type PageDeviceView struct {
	Active      bool
	Mode        string // "login" | "reauth"
	VerifyCode  string
	ApprovalURL string
	QRSVG       htmltmpl.HTML
	ExpiresIn   int
	BackURL     string
	StatusURL   string
	ClaimURL    string
}

// PageDeviceApproveView holds safe view-only data for the cross-device approver page.
type PageDeviceApproveView struct {
	Done          bool
	Token         string
	Mode          string
	DeviceSummary string
	ClientIP      string
	Choices       []string
	UserDisplay   string
}

// PageData is the strict value-only view model passed to Halo HTML page
// templates. It intentionally excludes *http.Request, secrets, and raw configs.
type PageData struct {
	BrandName             string
	Domain                string
	LogoURL               string
	AccentColor           string
	ColorMode             string
	CustomCSS             htmltmpl.CSS
	SupportURL            string
	PrivacyURL            string
	TermsURL              string
	CSPNonce              string
	CSRFToken             string
	NextURL               string
	Error                 string
	Success               string
	Notice                string
	Username              string
	LockUsername          bool
	Email                 string
	EmailLocked           bool
	ReturnTo              string
	ReturnToParam         string
	ReturnToHost          string
	SetupMode             bool
	PasswordPolicySummary string
	PasswordPolicyJSON    string
	ActionURL             string
	Links                 PageLinks
	AllowedMethods        PageAllowedMethods
	FormGate              PageFormGate
	ProfileFields         []PageProfileField
	QRSVG                 htmltmpl.HTML
	TOTPSecret            string
	RecoveryCodes         []string
	Passkeys              []PagePasskeyView
	UserProfile           *PageUserProfile
	Admin                 *PageAdminView
	OIDC                  *PageOIDCView
	ReAuthFresh           bool
	DeviceApprovalEnabled bool
	Device                *PageDeviceView
	DeviceApprove         *PageDeviceApproveView
	IsOnion               bool
}

// EmailData is the strict value-only view model passed to Halo email templates.
type EmailData struct {
	BrandName   string
	Domain      string
	LogoURL     string
	AccentColor string
	ActionURL   string
	Username    string
	Email       string
	ExpiresIn   string
	SupportURL  string
	IPAddress   string
	UserAgent   string
	OccurredAt  string
}

// Renderer compiles and executes default and per-realm customized Halo page and
// email templates safely.
type Renderer struct {
	defaultPages         map[string]*htmltmpl.Template
	defaultEmailHTML     map[string]*htmltmpl.Template
	defaultEmailText     map[string]*texttmpl.Template
	defaultEmailSubjects map[string]*texttmpl.Template
}

// NewRenderer constructs a Renderer with all built-in accessible page and email
// templates pre-compiled.
func NewRenderer() *Renderer {
	r := &Renderer{
		defaultPages:         make(map[string]*htmltmpl.Template, len(defaultPageTemplates)),
		defaultEmailHTML:     make(map[string]*htmltmpl.Template, len(defaultEmailHTMLTemplates)),
		defaultEmailText:     make(map[string]*texttmpl.Template, len(defaultEmailTextTemplates)),
		defaultEmailSubjects: make(map[string]*texttmpl.Template, len(defaultEmailSubjectTemplates)),
	}
	for name, src := range defaultPageTemplates {
		r.defaultPages[name] = htmltmpl.Must(htmltmpl.New(name).Parse(src))
	}
	for name, src := range defaultEmailHTMLTemplates {
		r.defaultEmailHTML[name] = htmltmpl.Must(htmltmpl.New(name).Parse(src))
	}
	for name, src := range defaultEmailTextTemplates {
		r.defaultEmailText[name] = texttmpl.Must(texttmpl.New(name).Parse(src))
	}
	for name, src := range defaultEmailSubjectTemplates {
		r.defaultEmailSubjects[name] = texttmpl.Must(texttmpl.New(name).Parse(src))
	}
	return r
}

// ValidateThemeTemplates validates every branding setting, CSS rule, and custom
// page/email/subject template on theme before persisting to Raft.
func ValidateThemeTemplates(theme *pb.HaloThemeConfig) error {
	if theme == nil {
		return nil
	}
	if accent := strings.TrimSpace(theme.AccentColor); accent != "" && !isValidHexColor(accent) {
		return fmt.Errorf("halo: invalid accent_color %q (must be #RGB or #RRGGBB)", accent)
	}
	switch strings.ToLower(strings.TrimSpace(theme.ColorMode)) {
	case "", "auto", "light", "dark":
	default:
		return fmt.Errorf("halo: invalid color_mode %q (must be auto, light, or dark)", theme.ColorMode)
	}
	for field, rawURL := range map[string]string{
		"logo_url":    theme.LogoUrl,
		"support_url": theme.SupportUrl,
		"privacy_url": theme.PrivacyUrl,
		"terms_url":   theme.TermsUrl,
	} {
		if strings.TrimSpace(rawURL) != "" && !isSafeTemplateURL(rawURL) {
			return fmt.Errorf("halo: unsafe %s %q", field, rawURL)
		}
	}
	if err := validateCustomCSS(theme.CustomCss); err != nil {
		return err
	}
	for name, src := range theme.PageTemplates {
		if _, ok := validPageTemplateNames[name]; !ok {
			return fmt.Errorf("halo: unknown page template %q", name)
		}
		if len(src) > MaxThemeTemplateBytes {
			return fmt.Errorf("halo: page template %q exceeds %d bytes", name, MaxThemeTemplateBytes)
		}
		if strings.TrimSpace(src) == "" {
			continue
		}
		if _, err := htmltmpl.New(name).Parse(src); err != nil {
			return fmt.Errorf("halo: invalid page template %q: %w", name, err)
		}
	}
	for name, src := range theme.EmailTemplates {
		if _, ok := validEmailTemplateNames[name]; !ok {
			return fmt.Errorf("halo: unknown email template %q", name)
		}
		if len(src) > MaxThemeTemplateBytes {
			return fmt.Errorf("halo: email template %q exceeds %d bytes", name, MaxThemeTemplateBytes)
		}
		if strings.TrimSpace(src) == "" {
			continue
		}
		if _, err := htmltmpl.New(name).Parse(src); err != nil {
			return fmt.Errorf("halo: invalid email template %q: %w", name, err)
		}
	}
	for name, src := range theme.EmailSubjects {
		if _, ok := validEmailTemplateNames[name]; !ok {
			return fmt.Errorf("halo: unknown email subject template %q", name)
		}
		if len(src) > MaxEmailSubjectBytes {
			return fmt.Errorf("halo: email subject template %q exceeds %d bytes", name, MaxEmailSubjectBytes)
		}
		if strings.ContainsAny(src, "\r\n\x00") {
			return fmt.Errorf("halo: email subject template %q contains illegal newline characters", name)
		}
		if strings.TrimSpace(src) == "" {
			continue
		}
		if _, err := texttmpl.New(name).Parse(src); err != nil {
			return fmt.Errorf("halo: invalid email subject template %q: %w", name, err)
		}
	}
	return nil
}

// RenderPage renders page name ("login", "register", "mfa", "forgot", "reset",
// "magic", "account") using theme's override when configured or the built-in
// accessible default template.
func (r *Renderer) RenderPage(name string, theme *pb.HaloThemeConfig, data PageData) ([]byte, error) {
	defTmpl, ok := r.defaultPages[name]
	if !ok {
		return nil, fmt.Errorf("halo: unknown page template %q", name)
	}

	data = applyThemeToPageData(theme, data)

	tmpl := defTmpl
	if theme != nil {
		if override := strings.TrimSpace(theme.PageTemplates[name]); override != "" {
			if len(override) > MaxThemeTemplateBytes {
				return nil, fmt.Errorf("halo: page template %q exceeds %d bytes", name, MaxThemeTemplateBytes)
			}
			parsed, err := htmltmpl.New(name).Parse(override)
			if err != nil {
				return nil, fmt.Errorf("halo: parse page template %q: %w", name, err)
			}
			tmpl = parsed
		}
	}

	out := &cappedBuffer{max: maxRenderedOutputBytes}
	if err := tmpl.Execute(out, data); err != nil {
		return nil, fmt.Errorf("halo: render page %q: %w", name, err)
	}
	return out.buf.Bytes(), nil
}

// RenderEmail renders an email's subject, HTML body, and plain-text body using
// theme's overrides when configured or built-in defaults.
func (r *Renderer) RenderEmail(name string, theme *pb.HaloThemeConfig, data EmailData) (subject, htmlBody, textBody string, err error) {
	defHTML, ok := r.defaultEmailHTML[name]
	if !ok {
		return "", "", "", fmt.Errorf("halo: unknown email template %q", name)
	}
	defText := r.defaultEmailText[name]
	defSubj := r.defaultEmailSubjects[name]

	data = applyThemeToEmailData(theme, data)

	// 1. Render subject via text/template (single line, CR/LF stripped).
	subjTmpl := defSubj
	if theme != nil {
		if override := strings.TrimSpace(theme.EmailSubjects[name]); override != "" {
			if len(override) > MaxEmailSubjectBytes {
				return "", "", "", fmt.Errorf("halo: email subject %q exceeds %d bytes", name, MaxEmailSubjectBytes)
			}
			parsed, parseErr := texttmpl.New(name + "_subj").Parse(override)
			if parseErr != nil {
				return "", "", "", fmt.Errorf("halo: parse email subject %q: %w", name, parseErr)
			}
			subjTmpl = parsed
		}
	}
	subjBuf := &cappedBuffer{max: MaxEmailSubjectBytes * 4}
	if err := subjTmpl.Execute(subjBuf, data); err != nil {
		return "", "", "", fmt.Errorf("halo: render email subject %q: %w", name, err)
	}
	subject = sanitizeSingleLine(subjBuf.buf.String())

	// 2. Render HTML body via html/template.
	htmlTmpl := defHTML
	if theme != nil {
		if override := strings.TrimSpace(theme.EmailTemplates[name]); override != "" {
			if len(override) > MaxThemeTemplateBytes {
				return "", "", "", fmt.Errorf("halo: email template %q exceeds %d bytes", name, MaxThemeTemplateBytes)
			}
			parsed, parseErr := htmltmpl.New(name + "_html").Parse(override)
			if parseErr != nil {
				return "", "", "", fmt.Errorf("halo: parse email template %q: %w", name, parseErr)
			}
			htmlTmpl = parsed
		}
	}
	htmlBuf := &cappedBuffer{max: maxRenderedOutputBytes}
	if err := htmlTmpl.Execute(htmlBuf, data); err != nil {
		return "", "", "", fmt.Errorf("halo: render email html %q: %w", name, err)
	}
	htmlBody = htmlBuf.buf.String()

	// 3. Render plain-text body via text/template.
	textBuf := &cappedBuffer{max: maxRenderedOutputBytes}
	if err := defText.Execute(textBuf, data); err != nil {
		return "", "", "", fmt.Errorf("halo: render email text %q: %w", name, err)
	}
	textBody = textBuf.buf.String()

	return subject, htmlBody, textBody, nil
}

func applyThemeToPageData(theme *pb.HaloThemeConfig, data PageData) PageData {
	if theme != nil {
		if data.BrandName == "" {
			data.BrandName = strings.TrimSpace(theme.BrandName)
		}
		if data.LogoURL == "" && isSafeTemplateURL(theme.LogoUrl) {
			data.LogoURL = strings.TrimSpace(theme.LogoUrl)
		}
		if data.AccentColor == "" && isValidHexColor(theme.AccentColor) {
			data.AccentColor = strings.TrimSpace(theme.AccentColor)
		}
		if data.ColorMode == "" {
			data.ColorMode = strings.ToLower(strings.TrimSpace(theme.ColorMode))
		}
		if data.CustomCSS == "" && validateCustomCSS(theme.CustomCss) == nil {
			data.CustomCSS = htmltmpl.CSS(theme.CustomCss)
		}
		if data.SupportURL == "" && isSafeTemplateURL(theme.SupportUrl) {
			data.SupportURL = strings.TrimSpace(theme.SupportUrl)
		}
		if data.PrivacyURL == "" && isSafeTemplateURL(theme.PrivacyUrl) {
			data.PrivacyURL = strings.TrimSpace(theme.PrivacyUrl)
		}
		if data.TermsURL == "" && isSafeTemplateURL(theme.TermsUrl) {
			data.TermsURL = strings.TrimSpace(theme.TermsUrl)
		}
	}
	if data.BrandName == "" {
		if data.Domain != "" {
			data.BrandName = data.Domain
		} else {
			data.BrandName = "Sign in"
		}
	}
	if !isValidHexColor(data.AccentColor) {
		data.AccentColor = defaultAccentColor
	}
	switch data.ColorMode {
	case "light", "dark", "auto":
	default:
		data.ColorMode = defaultColorMode
	}
	// Sanitize QRSVG strictly: only permit internally generated <svg ...>...</svg>.
	if data.QRSVG != "" && !isSafeInternalQRSVG(string(data.QRSVG)) {
		data.QRSVG = ""
	}
	return data
}

func applyThemeToEmailData(theme *pb.HaloThemeConfig, data EmailData) EmailData {
	if theme != nil {
		if data.BrandName == "" {
			data.BrandName = strings.TrimSpace(theme.BrandName)
		}
		if data.LogoURL == "" && isSafeTemplateURL(theme.LogoUrl) {
			data.LogoURL = strings.TrimSpace(theme.LogoUrl)
		}
		if data.AccentColor == "" && isValidHexColor(theme.AccentColor) {
			data.AccentColor = strings.TrimSpace(theme.AccentColor)
		}
		if data.SupportURL == "" && isSafeTemplateURL(theme.SupportUrl) {
			data.SupportURL = strings.TrimSpace(theme.SupportUrl)
		}
	}
	if data.BrandName == "" {
		if data.Domain != "" {
			data.BrandName = data.Domain
		} else {
			data.BrandName = "Account Security"
		}
	}
	if !isValidHexColor(data.AccentColor) {
		data.AccentColor = defaultAccentColor
	}
	return data
}

func isValidHexColor(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) != 4 && len(s) != 7 {
		return false
	}
	if s[0] != '#' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

var (
	cssURLCallRe = regexp.MustCompile(`(?i)url\s*\(([^)]*)\)`)
	safeQRSVGRe  = regexp.MustCompile(`^<svg xmlns="http://www\.w3\.org/2000/svg" viewBox="0 0 [0-9]+ [0-9]+" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="[0-9]+" height="[0-9]+" fill="#ffffff"/>(<rect x="[0-9]+" y="[0-9]+" width="[0-9]+" height="1" fill="#000000"/>)*</svg>$`)
)

func isSafeTemplateURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "\r\n\x00\\") {
		return false
	}
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") {
		return true
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == "https" || scheme == "http"
}

func validateCustomCSS(css string) error {
	if len(css) > MaxCustomCSSBytes {
		return fmt.Errorf("halo: custom_css exceeds %d bytes", MaxCustomCSSBytes)
	}
	// Reject CSS backslash escapes (blocks @\69mport, expr\65ssion, etc.).
	if strings.Contains(css, `\`) {
		return errors.New("halo: custom_css may not contain backslash escapes")
	}
	lower := strings.ToLower(css)
	for _, banned := range []string{"</style", "<script", "javascript:", "expression(", "@import", "behavior:", "-moz-binding"} {
		if strings.Contains(lower, banned) {
			return fmt.Errorf("halo: custom_css contains disallowed construct %q", banned)
		}
	}
	// Restrict any url(...) reference strictly to realm-hosted /.edge/halo-assets/.
	for _, match := range cssURLCallRe.FindAllStringSubmatch(css, -1) {
		arg := strings.TrimSpace(match[1])
		arg = strings.Trim(arg, `"'`)
		arg = strings.TrimSpace(arg)
		if !strings.HasPrefix(arg, "/.edge/halo-assets/") || strings.Contains(arg, "..") {
			return fmt.Errorf("halo: custom_css url(%q) must reference /.edge/halo-assets/", arg)
		}
	}
	return nil
}

func isSafeInternalQRSVG(raw string) bool {
	return safeQRSVGRe.MatchString(strings.TrimSpace(raw))
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.TrimSpace(s)
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		return 0, errors.New("rendered output exceeds maximum allowed size")
	}
	return c.buf.Write(p)
}

// --- Built-in Accessible, Calm, CSP-Nonce-Safe Default Templates ---

const haloBaseCSS = `
:root {
  --accent: {{.AccentColor}};
  --bg: #f8fafc;
  --card: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --input-bg: #ffffff;
  --danger-bg: #fef2f2;
  --danger-text: #b91c1c;
  --danger-border: #fecaca;
  --ok-bg: #f0fdf4;
  --ok-text: #15803d;
  --ok-border: #bbf7d0;
  --info-bg: #eff6ff;
  --info-text: #1d4ed8;
  --info-border: #bfdbfe;
  --warn-bg: #fffbeb;
  --warn-text: #b45309;
  --warn-border: #fde68a;
}
@media (prefers-color-scheme: dark) {
  [data-color-mode="auto"] {
    --bg: #0b1120;
    --card: #111827;
    --border: #1f2937;
    --text: #f8fafc;
    --muted: #94a3b8;
    --input-bg: #0f172a;
    --danger-bg: #450a0a;
    --danger-text: #fca5a5;
    --danger-border: #7f1d1d;
    --ok-bg: #052e16;
    --ok-text: #86efac;
    --ok-border: #166534;
    --info-bg: #172554;
    --info-text: #93c5fd;
    --info-border: #1e40af;
    --warn-bg: #451a03;
    --warn-text: #fcd34d;
    --warn-border: #92400e;
  }
}
[data-color-mode="dark"] {
  --bg: #0b1120;
  --card: #111827;
  --border: #1f2937;
  --text: #f8fafc;
  --muted: #94a3b8;
  --input-bg: #0f172a;
  --danger-bg: #450a0a;
  --danger-text: #fca5a5;
  --danger-border: #7f1d1d;
  --ok-bg: #052e16;
  --ok-text: #86efac;
  --ok-border: #166534;
  --info-bg: #172554;
  --info-text: #93c5fd;
  --info-border: #1e40af;
  --warn-bg: #451a03;
  --warn-text: #fcd34d;
  --warn-border: #92400e;
}
*, *::before, *::after { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 1.5rem;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.card {
  width: 100%;
  max-width: 420px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 2rem;
  box-shadow: 0 4px 24px rgba(15, 23, 42, 0.06);
}
.card.wide { max-width: 680px; }
.brand { display: flex; align-items: center; gap: 0.75rem; margin-bottom: 1.25rem; }
.brand img { height: 32px; width: auto; border-radius: 6px; }
h1 { margin: 0 0 0.25rem; font-size: 1.35rem; font-weight: 600; }
h2 { margin: 1.5rem 0 0.75rem; font-size: 1.05rem; font-weight: 600; }
.sub { margin: 0 0 1.25rem; font-size: 0.9rem; color: var(--muted); }
.alert { padding: 0.75rem 0.9rem; border-radius: 8px; font-size: 0.875rem; margin-bottom: 1rem; border: 1px solid transparent; }
.alert-err { background: var(--danger-bg); color: var(--danger-text); border-color: var(--danger-border); }
.alert-ok { background: var(--ok-bg); color: var(--ok-text); border-color: var(--ok-border); }
.alert-info { background: var(--info-bg); color: var(--info-text); border-color: var(--info-border); }
.field { margin-bottom: 1rem; }
label { display: block; font-size: 0.85rem; font-weight: 500; margin-bottom: 0.35rem; }
input[type="text"], input[type="email"], input[type="password"], input[type="tel"], input[type="url"], input[type="number"], select {
  width: 100%;
  padding: 0.6rem 0.75rem;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--input-bg);
  color: var(--text);
  font-size: 0.95rem;
}
input:focus-visible, select:focus-visible, button:focus-visible, a:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
.btn {
  width: 100%;
  padding: 0.65rem 1rem;
  border: none;
  border-radius: 8px;
  background: var(--accent);
  color: #ffffff;
  font-size: 0.95rem;
  font-weight: 500;
  cursor: pointer;
}
.btn-secondary {
  background: transparent;
  color: var(--text);
  border: 1px solid var(--border);
  margin-top: 0.6rem;
}
.links { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 0.5rem; margin-top: 1.25rem; font-size: 0.85rem; }
.check-row { display: flex; align-items: center; gap: 0.5rem; margin-bottom: 1rem; font-size: 0.875rem; font-weight: 400; cursor: pointer; }
.check-row input[type="checkbox"] { width: 1rem; height: 1rem; margin: 0; accent-color: var(--accent); cursor: pointer; }
.cookie-note { margin: 0.85rem 0 0; font-size: 0.8rem; color: var(--muted); text-align: center; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.footer { margin-top: 1.5rem; font-size: 0.8rem; color: var(--muted); display: flex; gap: 1rem; }
.hp-field { position: absolute; left: -9999px; width: 1px; height: 1px; overflow: hidden; }
.qr-wrap { display: flex; justify-content: center; margin: 1rem 0; }
.qr-wrap svg { width: 196px; height: 196px; border-radius: 8px; border: 1px solid var(--border); }
.mono-box { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; padding: 0.75rem; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); word-break: break-all; }
.codes-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.5rem; margin: 0.75rem 0; }
.section { padding-top: 1.25rem; margin-top: 1.25rem; border-top: 1px solid var(--border); }
.row { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; padding: 0.5rem 0; }
.oidc-card {
  width: 100%;
  max-width: 440px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 1.75rem;
}
.oidc-user-pill {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  padding: 0.55rem 0.75rem;
  margin-bottom: 1.25rem;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 5px;
  font-size: 0.85rem;
}
.oidc-user-id { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text); }
.oidc-user-email { color: var(--muted); font-size: 0.8rem; display: block; overflow: hidden; text-overflow: ellipsis; }
.oidc-switch { flex-shrink: 0; font-size: 0.8rem; font-weight: 500; color: var(--accent); text-decoration: none; white-space: nowrap; }
.oidc-switch:hover { text-decoration: underline; }
.oidc-scopes {
  list-style: none;
  margin: 0 0 1.15rem;
  padding: 0.25rem 0.85rem;
  border: 1px solid var(--border);
  border-radius: 5px;
  background: var(--bg);
}
.oidc-scopes li { padding: 0.6rem 0; font-size: 0.875rem; border-bottom: 1px solid var(--border); }
.oidc-scopes li:last-child { border-bottom: none; }
.oidc-scope-name { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; color: var(--muted); display: block; margin-top: 0.1rem; }
.oidc-redirect {
  margin: 0 0 1.25rem;
  padding: 0.55rem 0.75rem;
  border: 1px solid var(--border);
  border-radius: 5px;
  font-size: 0.8rem;
  color: var(--muted);
  word-break: break-all;
}
.oidc-redirect strong { color: var(--text); font-weight: 500; }
.oidc-alert {
  padding: 0.75rem 0.9rem;
  margin-bottom: 1rem;
  border: 1px solid var(--danger-border);
  border-radius: 5px;
  background: var(--danger-bg);
  color: var(--danger-text);
  font-size: 0.875rem;
}
.oidc-actions {
  display: flex;
  flex-direction: column;
  gap: 0.6rem;
}
@media (min-width: 420px) {
  .oidc-actions { flex-direction: row-reverse; }
  .oidc-actions > button { flex: 1 1 0; }
}
.oidc-btn-primary, .oidc-btn-secondary {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 100%;
  padding: 0.6rem 1rem;
  border-radius: 3px;
  font-size: 0.9rem;
  font-weight: 500;
  cursor: pointer;
  text-decoration: none;
  font-family: inherit;
}
.oidc-btn-primary {
  background: var(--accent);
  color: #ffffff;
  border: 1px solid var(--accent);
}
.oidc-btn-secondary {
  background: transparent;
  color: var(--text);
  border: 1px solid var(--border);
}
.oidc-btn-secondary:hover { text-decoration: none; background: var(--bg); }
.oidc-note { margin: 1rem 0 0; font-size: 0.78rem; color: var(--muted); text-align: center; }
.admin-card { max-width: 960px; border-radius: 5px; padding: 1.5rem; }
.admin-card input, .admin-card select { border-radius: 3px; }
.admin-card .alert { border-radius: 5px; }
.top-bar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1rem; }
.back-link { font-size: 0.85rem; color: var(--accent); text-decoration: none; }
.back-link:hover { text-decoration: underline; }
.btn-inline { display: inline-flex; align-items: center; justify-content: center; width: auto; padding: 0.4rem 0.75rem; border-radius: 3px; font-size: 0.82rem; font-weight: 500; cursor: pointer; text-decoration: none; font-family: inherit; border: 1px solid var(--border); background: transparent; color: var(--text); }
.btn-inline.btn-primary-sm { background: var(--accent); border-color: var(--accent); color: #ffffff; }
.btn-inline.btn-danger-sm { background: var(--danger-bg); border-color: var(--danger-border); color: var(--danger-text); }
.btn-inline:hover { text-decoration: none; }
.subnav { display: flex; flex-wrap: wrap; gap: 0.35rem; margin: 1rem 0 1.25rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }
.subnav a { padding: 0.35rem 0.75rem; border-radius: 3px; font-size: 0.85rem; font-weight: 500; color: var(--muted); text-decoration: none; border: 1px solid transparent; }
.subnav a[aria-current="page"] { background: var(--accent); color: #ffffff; }
.subnav a:hover:not([aria-current="page"]) { background: var(--bg); color: var(--text); border-color: var(--border); }
.pill { display: inline-block; padding: 0.12rem 0.45rem; border-radius: 3px; font-size: 0.75rem; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; border: 1px solid var(--border); background: var(--bg); color: var(--text); margin: 0.1rem 0.2rem 0.1rem 0; }
.pill-muted { color: var(--muted); }
.pill-owner { background: var(--info-bg); border-color: var(--info-border); color: var(--info-text); font-family: inherit; font-weight: 600; }
.pill-admin { background: var(--ok-bg); border-color: var(--ok-border); color: var(--ok-text); font-family: inherit; font-weight: 600; }
.pill-danger { background: var(--danger-bg); border-color: var(--danger-border); color: var(--danger-text); font-family: inherit; }
.table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: 5px; margin-bottom: 1rem; }
table.adm-tbl { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
table.adm-tbl th, table.adm-tbl td { padding: 0.6rem 0.75rem; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }
table.adm-tbl tr:last-child td { border-bottom: none; }
table.adm-tbl th { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); background: var(--bg); font-weight: 600; }
.panel { border: 1px solid var(--border); border-radius: 5px; padding: 1rem; margin: 1rem 0; background: var(--bg); }
.check-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 0.4rem; margin: 0.4rem 0 0.75rem; }
.check-item { display: flex; align-items: center; gap: 0.4rem; font-size: 0.82rem; font-weight: 400; margin: 0; }
.check-item input[type="checkbox"] { width: auto; }
.mono-input { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; width: 100%; padding: 0.45rem 0.6rem; border: 1px solid var(--border); border-radius: 3px; background: var(--input-bg); color: var(--text); }
.grid-2 { display: grid; grid-template-columns: 1fr; gap: 0.75rem; }
@media (min-width: 600px) { .grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.actions-row { display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; }
.muted { color: var(--muted); font-size: 0.8rem; }
.search-bar { display: flex; gap: 0.5rem; margin-bottom: 0.75rem; }
.search-bar input { flex: 1; padding: 0.45rem 0.65rem; border-radius: 3px; font-size: 0.85rem; }
details.adm-details summary { cursor: pointer; font-weight: 600; font-size: 0.9rem; margin-bottom: 0.5rem; }
.adm-section { border: 1px solid var(--border); border-radius: 5px; padding: 0.85rem 0.95rem; margin: 0 0 0.85rem; background: var(--card); }
.adm-section-title { margin: 0 0 0.2rem; font-size: 0.9rem; font-weight: 600; color: var(--text); }
.adm-hint { font-size: 0.78rem; color: var(--muted); margin: 0.2rem 0 0.55rem; }
.adm-num-input { width: 110px; padding: 0.4rem 0.55rem; border: 1px solid var(--border); border-radius: 3px; background: var(--input-bg); color: var(--text); font-size: 0.85rem; }
.tier-fieldset { border: none; margin: 0; padding: 0; }
.tier-fieldset legend { font-size: 0.85rem; font-weight: 600; color: var(--text); margin-bottom: 0.45rem; padding: 0; }
.tier-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 0.55rem; }
.tier-card { display: flex; align-items: flex-start; gap: 0.5rem; border: 1px solid var(--border); border-radius: 5px; padding: 0.65rem 0.75rem; background: var(--card); cursor: pointer; margin: 0; font-weight: 400; }
.tier-card input[type="radio"] { width: auto; margin: 0.2rem 0 0; accent-color: var(--accent); flex-shrink: 0; }
.tier-card:has(input:checked) { border-color: var(--accent); background: var(--info-bg); }
.tier-card:focus-within { outline: 2px solid var(--accent); outline-offset: 2px; }
.tier-title { display: block; font-size: 0.875rem; font-weight: 600; color: var(--text); }
.tier-desc { display: block; font-size: 0.78rem; color: var(--muted); margin-top: 0.1rem; line-height: 1.35; }
.pick-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 0.45rem; margin: 0.35rem 0 0.5rem; }
.pick-card { display: flex; align-items: flex-start; gap: 0.5rem; border: 1px solid var(--border); border-radius: 5px; padding: 0.55rem 0.65rem; background: var(--bg); cursor: pointer; margin: 0; font-weight: 400; }
.pick-card input[type="checkbox"] { width: auto; margin: 0.2rem 0 0; accent-color: var(--accent); flex-shrink: 0; }
.pick-card:has(input:checked) { border-color: var(--accent); background: var(--info-bg); }
.pick-card:focus-within { outline: 2px solid var(--accent); outline-offset: 2px; }
.pick-body { min-width: 0; flex: 1; }
.pick-title { display: flex; flex-wrap: wrap; align-items: center; gap: 0.3rem; font-size: 0.84rem; font-weight: 600; color: var(--text); }
.pick-desc { display: block; font-size: 0.75rem; color: var(--muted); margin-top: 0.15rem; line-height: 1.35; }
details.adm-disclosure { margin-top: 0.45rem; }
details.adm-disclosure summary { cursor: pointer; font-size: 0.82rem; font-weight: 500; color: var(--accent); list-style-position: inside; }
details.adm-disclosure[open] summary { margin-bottom: 0.45rem; }
details.adm-disclosure-danger summary { color: var(--danger-text); }
.pw-hint { margin: 0.35rem 0 0; font-size: 0.78rem; color: var(--muted); }
.pw-meter { margin-top: 0.45rem; }
.pw-bar { display: grid; grid-template-columns: repeat(4, 1fr); gap: 4px; margin: 0.45rem 0 0.35rem; }
.pw-seg { height: 5px; border-radius: 3px; background: var(--border); }
.pw-seg-err { background: var(--danger-text); }
.pw-seg-warn { background: var(--warn-text); }
.pw-seg-ok { background: var(--ok-text); }
.pw-status { font-size: 0.78rem; font-weight: 600; color: var(--text); }
.pw-chips { display: flex; flex-wrap: wrap; align-items: center; gap: 0.3rem; margin-top: 0.35rem; }
.pw-chip { display: inline-block; padding: 0.1rem 0.4rem; border: 1px solid var(--border); border-radius: 3px; font-size: 0.75rem; background: var(--bg); color: var(--muted); }
.pw-chip-ok { background: var(--ok-bg); border-color: var(--ok-border); color: var(--ok-text); }
.pw-chip-err { background: var(--danger-bg); border-color: var(--danger-border); color: var(--danger-text); }
.pw-or { font-size: 0.7rem; font-weight: 600; color: var(--muted); padding: 0 0.15rem; }
.pw-tip { margin: 0.3rem 0 0; font-size: 0.78rem; color: var(--muted); }
.acct-item { border: 1px solid var(--border); border-radius: 5px; padding: 0.75rem 0.9rem; margin-bottom: 0.65rem; background: var(--bg); }
.acct-item-head { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem; }
.acct-details { margin-top: 0.65rem; }
.acct-details summary { font-weight: 500; font-size: 0.85rem; color: var(--accent); margin-bottom: 0; }
.acct-details[open] summary { margin-bottom: 0.55rem; }
.acct-details-danger summary { color: var(--danger-text); }
.acct-inline-form { border: 1px solid var(--border); border-radius: 5px; padding: 0.85rem; background: var(--card); margin-top: 0.35rem; }
.acct-inline-form input[type="text"], .acct-inline-form input[type="password"] { border-radius: 3px; }
.acct-panel { border: 1px solid var(--border); border-radius: 5px; padding: 0.9rem; margin-top: 0.85rem; background: var(--bg); }
.acct-panel h3 { margin: 0 0 0.55rem; font-size: 0.95rem; font-weight: 600; }
.acct-panel input[type="text"], .acct-panel input[type="password"] { border-radius: 3px; }
.acct-panel .btn { border-radius: 3px; }
.acct-actions { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.65rem; }
.acct-status-row { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 0.5rem; }
.verify-card { border: 1px solid var(--info-border); background: var(--info-bg); border-radius: 5px; padding: 1rem; margin: 1rem 0; }
.verify-card .btn { border-radius: 3px; }
.verify-card h2 { margin: 0 0 0.3rem; font-size: 1rem; }
.verify-card .sub { margin-bottom: 0.85rem; }
.verified-banner { border: 1px solid var(--ok-border); background: var(--ok-bg); color: var(--ok-text); border-radius: 5px; padding: 0.65rem 0.85rem; margin: 1rem 0; font-size: 0.875rem; }
.device-qr-wrap { display: flex; justify-content: center; margin: 1rem 0; }
.device-qr { background: #ffffff; padding: 12px; border: 1px solid var(--border); border-radius: 5px; display: inline-flex; }
.device-qr svg { width: 196px; height: 196px; display: block; }
.device-code-box { border: 1px solid var(--border); background: var(--bg); border-radius: 5px; padding: 0.75rem; text-align: center; margin: 0.85rem 0; }
.device-code-label { font-size: 0.78rem; color: var(--muted); display: block; margin-bottom: 0.25rem; }
.device-code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 2rem; font-weight: 700; letter-spacing: 0.14em; color: var(--text); }
.device-choices { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0.5rem; margin: 0.9rem 0; }
.device-choice-btn { width: 100%; padding: 0.8rem 0.5rem; border: 1px solid var(--border); border-radius: 3px; background: var(--bg); color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 1.35rem; font-weight: 700; cursor: pointer; }
.device-choice-btn:hover { border-color: var(--accent); background: var(--card); }
.device-meta { border: 1px solid var(--border); border-radius: 5px; background: var(--bg); padding: 0.75rem 0.9rem; margin: 0.85rem 0; font-size: 0.875rem; }
.device-meta div { display: flex; justify-content: space-between; gap: 0.5rem; padding: 0.2rem 0; }
.device-meta span.k { color: var(--muted); }
.device-link-input { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; width: 100%; padding: 0.45rem 0.6rem; border: 1px solid var(--border); border-radius: 3px; background: var(--input-bg); color: var(--text); }
#passkey-err { margin-top: 0.6rem; margin-bottom: 0; }
`

const pageShellStart = `<!DOCTYPE html>
<html lang="en" data-color-mode="{{.ColorMode}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.BrandName}}</title>
<style>` + haloBaseCSS + `{{.CustomCSS}}</style>
</head>
<body>
`

const pageHeaderHTML = `<div class="brand">
  {{if .LogoURL}}<img src="{{.LogoURL}}" alt="{{.BrandName}}">{{end}}
  <span><strong>{{.BrandName}}</strong></span>
</div>
{{if .Error}}<div class="alert alert-err" role="alert">{{.Error}}</div>{{end}}
{{if .Success}}<div class="alert alert-ok" role="status">{{.Success}}</div>{{end}}
{{if .Notice}}<div class="alert alert-info" role="status">{{.Notice}}</div>{{end}}`

const pageFormGateHTML = `{{if .FormGate.HoneypotField}}
<div class="hp-field" aria-hidden="true">
  <label for="hp_input">Leave blank</label>
  <input id="hp_input" name="{{.FormGate.HoneypotField}}" type="text" tabindex="-1" autocomplete="off">
  <input type="hidden" name="_flaron_hp_token" value="{{.FormGate.HoneypotToken}}">
  <input type="hidden" name="_flaron_loaded_at" value="{{.FormGate.LoadedAtMS}}">
</div>
{{end}}
{{if .FormGate.Enabled}}
<div class="field">
  <div class="flaron-gate" data-sitekey="{{.FormGate.SiteKey}}" data-mode="{{.FormGate.Mode}}"></div>
</div>
{{end}}`

const oidcPageShellEnd = `{{if or .SupportURL .PrivacyURL .TermsURL}}
<footer class="footer">
  {{if .SupportURL}}<a href="{{.SupportURL}}" rel="noopener noreferrer">Support</a>{{end}}
  {{if .PrivacyURL}}<a href="{{.PrivacyURL}}" rel="noopener noreferrer">Privacy</a>{{end}}
  {{if .TermsURL}}<a href="{{.TermsURL}}" rel="noopener noreferrer">Terms</a>{{end}}
</footer>
{{end}}
</body>
</html>`

const pageShellEnd = `{{if or .SupportURL .PrivacyURL .TermsURL}}
<footer class="footer">
  {{if .SupportURL}}<a href="{{.SupportURL}}">Support</a>{{end}}
  {{if .PrivacyURL}}<a href="{{.PrivacyURL}}">Privacy</a>{{end}}
  {{if .TermsURL}}<a href="{{.TermsURL}}">Terms</a>{{end}}
</footer>
{{end}}
{{if .FormGate.Enabled}}<script src="/.edge/gate.js" nonce="{{.CSPNonce}}" defer></script>{{end}}
</body>
</html>`

var defaultPageTemplates = map[string]string{
	"login": pageShellStart + `<main class="card">
` + pageHeaderHTML + `
<h1>Sign in</h1>
<p class="sub">Continue to {{.Domain}}</p>
{{if .AllowedMethods.Password}}
<form method="post" action="{{.ActionURL}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  {{if .NextURL}}<input type="hidden" name="next" value="{{.NextURL}}">{{end}}
  <div class="field">
    <label for="username">Username or email</label>
    <input id="username" name="username" type="text" value="{{.Username}}" autocomplete="username webauthn" required autofocus>
  </div>
  <div class="field">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
  </div>
  <label class="check-row" for="remember_me">
    <input id="remember_me" name="remember_me" type="checkbox" value="1">
    <span>Remember me</span>
  </label>
` + pageFormGateHTML + `
  <button class="btn" type="submit">Sign in</button>
</form>
{{end}}
{{if .AllowedMethods.Passkey}}
{{if not .AllowedMethods.Password}}
<label class="check-row" for="remember_me">
  <input id="remember_me" name="remember_me" type="checkbox" value="1">
  <span>Remember me</span>
</label>
{{end}}
<div id="passkey-err" class="alert alert-err" role="alert" hidden></div>
<button id="passkey-login-btn" class="btn btn-secondary" style="border-radius:3px;margin-top:0.6rem;" type="button" data-begin="/.edge/webauthn/login/begin" data-finish="/.edge/webauthn/login/finish" data-next="{{.NextURL}}">Sign in with a passkey</button>
{{end}}
{{if and .DeviceApprovalEnabled .Links.DeviceURL}}
<form method="post" action="{{.Links.DeviceURL}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="action" value="start">
  <input type="hidden" name="mode" value="login">
  {{if .NextURL}}<input type="hidden" name="next" value="{{.NextURL}}">{{end}}
  <button class="btn btn-secondary" style="border-radius:3px;margin-top:0.6rem;" type="submit">Sign in with another device</button>
</form>
{{end}}
<p class="cookie-note">Signing in uses a cookie{{if .PrivacyURL}} (See <a href="{{.PrivacyURL}}" rel="noopener noreferrer">Privacy Notice</a>){{else}}.{{end}}</p>
<div class="links">
  {{if .Links.ForgotURL}}<a href="{{.Links.ForgotURL}}">Forgot password?</a>{{end}}
  {{if and .AllowedMethods.MagicLink .Links.MagicURL}}<a href="{{.Links.MagicURL}}">Email sign-in link</a>{{end}}
  {{if .Links.RegisterURL}}<a href="{{.Links.RegisterURL}}">Create account</a>{{end}}
</div>
</main>
{{if .AllowedMethods.Passkey}}
<script nonce="{{.CSPNonce}}">
(function(){
  var btn = document.getElementById("passkey-login-btn");
  var errBox = document.getElementById("passkey-err");
  if (!btn) return;
  function showErr(msg) {
    if (!errBox) return;
    errBox.textContent = msg || "Passkey sign-in failed. Please try again.";
    errBox.hidden = false;
  }
  function b64uToBuf(s) {
    var pad = s.replace(/-/g, "+").replace(/_/g, "/");
    while (pad.length % 4) pad += "=";
    var bin = atob(pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  if (!window.PublicKeyCredential) {
    btn.hidden = true;
    return;
  }
  btn.addEventListener("click", function() {
    if (errBox) { errBox.hidden = true; errBox.textContent = ""; }
    btn.disabled = true;
    var next = btn.dataset.next || "/";
    fetch(btn.dataset.begin, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: (document.getElementById("username") || {}).value || "", next: next, remember_me: !!(document.getElementById("remember_me") && document.getElementById("remember_me").checked) })
    })
      .then(function(r){
        return r.json().then(function(body){
          if (!r.ok) throw new Error((body && body.error) || "Passkey sign-in is unavailable.");
          return body;
        });
      })
      .then(function(opts){
        if (!opts || !opts.publicKey || !opts.publicKey.challenge) {
          throw new Error("Passkey challenge unavailable.");
        }
        var pk = opts.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        if (Array.isArray(pk.allowCredentials)) {
          pk.allowCredentials = pk.allowCredentials.map(function(c){
            return Object.assign({}, c, { id: b64uToBuf(c.id) });
          });
        }
        return navigator.credentials.get({ publicKey: pk });
      })
      .then(function(cred){
        if (!cred || !cred.response) throw new Error("Passkey verification cancelled.");
        var payload = {
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          type: cred.type,
          response: {
            authenticatorData: bufToB64u(cred.response.authenticatorData),
            clientDataJSON: bufToB64u(cred.response.clientDataJSON),
            signature: bufToB64u(cred.response.signature)
          }
        };
        if (cred.response.userHandle && cred.response.userHandle.byteLength) {
          payload.response.userHandle = bufToB64u(cred.response.userHandle);
        }
        return fetch(btn.dataset.finish, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
      })
      .then(function(r){
        return r.json().catch(function(){ return {}; }).then(function(body){
          if (!r.ok) throw new Error((body && body.error) || "Passkey authentication failed.");
          var dest = (body && body.redirect) || next;
          var isRel = typeof dest === "string" && dest.charAt(0) === "/" && dest.charAt(1) !== "/" && dest.indexOf("\\") === -1;
          var isHTTP = typeof dest === "string" && /^https?:\/\//i.test(dest) && dest.indexOf("\\") === -1;
          if (!isRel && !isHTTP) {
            dest = "/";
          }
          window.location.assign(dest);
        });
      })
      .catch(function(e){
        showErr(e && e.name === "NotAllowedError" ? "Passkey sign-in was cancelled or timed out." : (e && e.message));
        btn.disabled = false;
      });
  });
})();
</script>
{{end}}
` + pageShellEnd,

	"register": pageShellStart + `<main class="card">
` + pageHeaderHTML + `
<h1>Create account</h1>
<p class="sub">Register for {{.Domain}}</p>
<form method="post" action="{{.ActionURL}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  {{if .NextURL}}<input type="hidden" name="next" value="{{.NextURL}}">{{end}}
  {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
  <div class="field">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" value="{{.Username}}" autocomplete="username"{{if .LockUsername}} readonly{{end}} required autofocus>
  </div>
  <div class="field">
    <label for="email">Email address</label>
    <input id="email" name="email" type="email" value="{{.Email}}" autocomplete="email"{{if .EmailLocked}} readonly{{end}}>
  </div>
  <div class="field">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="new-password"{{if .PasswordPolicySummary}} aria-describedby="pw-policy-hint"{{end}} required>
    {{if .PasswordPolicySummary}}<p id="pw-policy-hint" class="pw-hint">{{.PasswordPolicySummary}}</p>{{end}}
    <div class="pw-meter" data-pw-meter data-input="password" data-policy="{{.PasswordPolicyJSON}}" data-context-inputs="username,email" hidden></div>
  </div>
  {{range .ProfileFields}}
  <div class="field">
    <label for="pf_{{.Key}}">{{.Label}}</label>
    {{if eq .FieldType "select"}}
    <select id="pf_{{.Key}}" name="field_{{.Key}}"{{if .Required}} required{{end}}>
      {{range .Options}}<option value="{{.}}">{{.}}</option>{{end}}
    </select>
    {{else if eq .FieldType "boolean"}}
    <input id="pf_{{.Key}}" name="field_{{.Key}}" type="checkbox" value="true">
    {{else}}
    <input id="pf_{{.Key}}" name="field_{{.Key}}" type="{{if .FieldType}}{{.FieldType}}{{else}}text{{end}}" value="{{.Value}}"{{if .Required}} required{{end}}>
    {{end}}
  </div>
  {{end}}
` + pageFormGateHTML + `
  <button class="btn" type="submit">Create account</button>
</form>
<div class="links">
  {{if .Links.LoginURL}}<a href="{{.Links.LoginURL}}">Back to sign in</a>{{end}}
</div>
</main>
<script src="/.edge/pw-meter.js" nonce="{{.CSPNonce}}" defer></script>
` + pageShellEnd,

	"mfa": pageShellStart + `<main class="card">
` + pageHeaderHTML + `
<h1>Two-factor verification</h1>
<p class="sub">Enter the 6-digit code from your authenticator app or a recovery code.</p>
<form method="post" action="{{.ActionURL}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  {{if .NextURL}}<input type="hidden" name="next" value="{{.NextURL}}">{{end}}
  <div class="field">
    <label for="code">Verification or recovery code</label>
    <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" required autofocus>
  </div>
  <button class="btn" type="submit">Verify</button>
</form>
<div class="links">
  {{if .Links.LoginURL}}<a href="{{.Links.LoginURL}}">Use another account</a>{{end}}
</div>
</main>
` + pageShellEnd,

	"forgot": pageShellStart + `<main class="card">
` + pageHeaderHTML + `
<h1>Reset your password</h1>
<p class="sub">Enter your email address and we will send a reset link if an account exists.</p>
<form method="post" action="{{.ActionURL}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <div class="field">
    <label for="email">Email address</label>
    <input id="email" name="email" type="email" value="{{.Email}}" autocomplete="email" required autofocus>
  </div>
` + pageFormGateHTML + `
  <button class="btn" type="submit">Send reset link</button>
</form>
<div class="links">
  {{if .Links.LoginURL}}<a href="{{.Links.LoginURL}}">Back to sign in</a>{{end}}
</div>
</main>
` + pageShellEnd,

	"reset": pageShellStart + `<main class="card">
` + pageHeaderHTML + `
<h1>Choose a new password</h1>
<p class="sub">Set a new password for your account on {{.Domain}}.</p>
<form method="post" action="{{.ActionURL}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <div class="field">
    <label for="password">New password</label>
    <input id="password" name="password" type="password" autocomplete="new-password"{{if .PasswordPolicySummary}} aria-describedby="pw-policy-hint"{{end}} required autofocus>
    {{if .PasswordPolicySummary}}<p id="pw-policy-hint" class="pw-hint">{{.PasswordPolicySummary}}</p>{{end}}
    <div class="pw-meter" data-pw-meter data-input="password" data-policy="{{.PasswordPolicyJSON}}" hidden></div>
  </div>
  <div class="field">
    <label for="password_confirm">Confirm new password</label>
    <input id="password_confirm" name="password_confirm" type="password" autocomplete="new-password" required>
  </div>
  <button class="btn" type="submit">Update password</button>
</form>
</main>
<script src="/.edge/pw-meter.js" nonce="{{.CSPNonce}}" defer></script>
` + pageShellEnd,

	"magic": pageShellStart + `<main class="card">
` + pageHeaderHTML + `
<h1>Email sign-in link</h1>
<p class="sub">We will email a one-time link to sign you in without a password.</p>
<form method="post" action="{{.ActionURL}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  {{if .NextURL}}<input type="hidden" name="next" value="{{.NextURL}}">{{end}}
  <div class="field">
    <label for="email">Email address</label>
    <input id="email" name="email" type="email" value="{{.Email}}" autocomplete="email" required autofocus>
  </div>
` + pageFormGateHTML + `
  <button class="btn" type="submit">Send sign-in link</button>
</form>
<div class="links">
  {{if .Links.LoginURL}}<a href="{{.Links.LoginURL}}">Back to sign in</a>{{end}}
</div>
</main>
` + pageShellEnd,

	"account": pageShellStart + `<main class="card wide">
` + pageHeaderHTML + `
{{if or .ReturnTo .Links.AdminURL}}
<div class="top-bar">
  {{if .ReturnTo}}<a class="back-link" href="{{.ReturnTo}}">&larr; Back to {{if .ReturnToHost}}{{.ReturnToHost}}{{else}}application{{end}}</a>{{else}}<span></span>{{end}}
  {{if .Links.AdminURL}}<a class="btn-inline" href="{{.Links.AdminURL}}">Manage Realm Users</a>{{end}}
</div>
{{end}}
<h1>Account</h1>
{{if .UserProfile}}
<p class="sub">Signed in as <strong>{{.UserProfile.Username}}</strong>{{if .UserProfile.Email}} ({{.UserProfile.Email}}){{end}}{{if eq .UserProfile.EffectiveRealmRole "owner"}} <span class="pill pill-owner">Owner</span>{{else if eq .UserProfile.EffectiveRealmRole "admin"}} <span class="pill pill-admin">Admin</span>{{end}}</p>
{{end}}
{{if .SetupMode}}
<div class="alert alert-info" role="status">Welcome! Your account is ready. Finish securing it by adding a Passkey or Authenticator App below.{{if .AllowedMethods.Passkey}} Once a passkey is added, you can optionally disable password sign-in.{{end}}{{if .ReturnTo}} <a href="{{.ReturnTo}}">Continue to {{if .ReturnToHost}}{{.ReturnToHost}}{{else}}application{{end}} &rarr;</a>{{end}}</div>
{{end}}
{{if and .UserProfile (or .UserProfile.Roles .UserProfile.Groups .UserProfile.InheritedRoles .UserProfile.InheritedGroups)}}
<section class="panel" aria-label="Roles and groups">
  {{if .UserProfile.Roles}}<div><span class="muted">Direct roles:</span> {{range .UserProfile.Roles}}<span class="pill">{{.}}</span>{{end}}</div>{{end}}
  {{if .UserProfile.InheritedRoles}}<div><span class="muted">Inherited roles:</span> {{range .UserProfile.InheritedRoles}}<span class="pill pill-muted">{{.}}</span>{{end}}</div>{{end}}
  {{if .UserProfile.Groups}}<div><span class="muted">Direct groups:</span> {{range .UserProfile.Groups}}<span class="pill">@{{.}}</span>{{end}}</div>{{end}}
  {{if .UserProfile.InheritedGroups}}<div><span class="muted">Inherited groups:</span> {{range .UserProfile.InheritedGroups}}<span class="pill pill-muted">@{{.}}</span>{{end}}</div>{{end}}
</section>
{{end}}

{{if .QRSVG}}
<section class="section">
  <h2>Set up authenticator app</h2>
  <p class="sub">Scan this QR code with your authenticator app or enter the setup key manually.</p>
  <div class="qr-wrap">{{.QRSVG}}</div>
  {{if .TOTPSecret}}<div class="mono-box">{{.TOTPSecret}}</div>{{end}}
  <form method="post" action="{{.ActionURL}}" style="margin-top:1rem;">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="confirm_totp">
    {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
    <div class="field">
      <label for="totp_code">6-digit code</label>
      <input id="totp_code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" required>
    </div>
    <button class="btn" type="submit">Enable authenticator app</button>
  </form>
</section>
{{end}}

{{if .RecoveryCodes}}
<section class="section">
  <h2>Save your recovery codes</h2>
  <p class="sub">Each code can be used once if you lose access to your authenticator app.</p>
  <div class="codes-grid">
    {{range .RecoveryCodes}}<div class="mono-box">{{.}}</div>{{end}}
  </div>
</section>
{{end}}

{{if .ReAuthFresh}}
<div class="verified-banner" role="status">Identity verified — security actions are unlocked.</div>
{{else if or (and .Passkeys .AllowedMethods.Passkey) .DeviceApprovalEnabled (and .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled))}}
<section class="verify-card" aria-label="Verify it is you">
  <h2>Verify it's you</h2>
  <p class="sub">Confirm your identity once to unlock security changes for 30 minutes.</p>
  {{if and .Passkeys .AllowedMethods.Passkey}}
  <div id="passkey-reauth-err" class="alert alert-err" role="alert" hidden></div>
  <button id="passkey-reauth-btn" class="btn" type="button" data-begin="/.edge/webauthn-reauth-begin" data-finish="/.edge/webauthn-reauth-finish" data-csrf="{{.CSRFToken}}">Verify with existing passkey</button>
  {{end}}
  {{if and .DeviceApprovalEnabled .Links.DeviceURL}}
  <form method="post" action="{{.Links.DeviceURL}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="start">
    <input type="hidden" name="mode" value="reauth">
    <input type="hidden" name="next" value="{{.ActionURL}}">
    <button class="btn btn-secondary" type="submit">Approve with another device</button>
  </form>
  {{end}}
  {{if and .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled)}}
  <form method="post" action="{{.ActionURL}}" style="margin-top:0.85rem;">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="reauth_password">
    {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
    <div class="field" style="margin-bottom:0.55rem;">
      <label for="reauth_current_password">Confirm with password</label>
      <input id="reauth_current_password" name="current_password" type="password" autocomplete="current-password" required style="border-radius:3px;">
    </div>
    <button class="btn-inline btn-primary-sm" type="submit">Unlock for 30 minutes</button>
  </form>
  {{end}}
</section>
{{end}}

{{if or .AllowedMethods.Passkey .Passkeys}}
<section class="section">
  <h2>Passkeys</h2>
  {{if .Passkeys}}
    {{range $i, $pk := .Passkeys}}
    <div class="acct-item">
      <div class="acct-item-head">
        <strong>{{$pk.Name}}</strong>
        {{if $pk.CreatedAt}}<span class="muted">Added {{$pk.CreatedAt}}</span>{{end}}
      </div>
      <details class="adm-details acct-details">
        <summary>Rename</summary>
        <form class="acct-inline-form" method="post" action="{{$.ActionURL}}">
          <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
          <input type="hidden" name="action" value="rename_passkey">
          <input type="hidden" name="passkey_id" value="{{$pk.ID}}">
          {{if $.ReturnToParam}}<input type="hidden" name="return_to" value="{{$.ReturnToParam}}">{{end}}
          <div class="field">
            <label for="pk_rename_{{$i}}">New name</label>
            <input id="pk_rename_{{$i}}" name="name" type="text" value="{{$pk.Name}}" maxlength="64" required>
          </div>
          <button class="btn-inline btn-primary-sm" type="submit">Save name</button>
        </form>
      </details>
      <details class="adm-details acct-details acct-details-danger">
        <summary>Remove</summary>
        <form class="acct-inline-form" method="post" action="{{$.ActionURL}}">
          <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
          <input type="hidden" name="action" value="delete_passkey">
          <input type="hidden" name="passkey_id" value="{{$pk.ID}}">
          {{if $.ReturnToParam}}<input type="hidden" name="return_to" value="{{$.ReturnToParam}}">{{end}}
          {{if and (not $.ReAuthFresh) $.UserProfile $.UserProfile.HasPassword (not $.UserProfile.PasswordDisabled)}}
          <div class="field">
            <label for="pk_del_pw_{{$i}}">Current password</label>
            <input id="pk_del_pw_{{$i}}" name="current_password" type="password" autocomplete="current-password" required>
          </div>
          {{end}}
          <button class="btn-inline btn-danger-sm" type="submit">Remove passkey</button>
        </form>
      </details>
    </div>
    {{end}}
  {{else}}
    <p class="sub">No passkeys registered yet.</p>
  {{end}}
  {{if .AllowedMethods.Passkey}}
  <div class="acct-panel">
    <h3>Add a passkey</h3>
    <div id="passkey-reg-err" class="alert alert-err" role="alert" hidden></div>
    <div class="field">
      <label for="passkey_name">Passkey name <span class="muted">(optional)</span></label>
      <input id="passkey_name" type="text" maxlength="64" placeholder="e.g. Laptop or Security Key">
    </div>
    {{if and (not .ReAuthFresh) .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled)}}
    <div class="field">
      <label for="passkey_current_password">Current password</label>
      <input id="passkey_current_password" type="password" autocomplete="current-password">
    </div>
    {{end}}
    <button id="passkey-register-btn" class="btn" type="button" data-begin="/.edge/webauthn/register/begin" data-finish="/.edge/webauthn/register/finish" data-csrf="{{.CSRFToken}}">Add passkey</button>
    <noscript><p class="sub" style="margin:0.6rem 0 0;">Adding a passkey requires a WebAuthn-capable browser with JavaScript enabled.</p></noscript>
  </div>
  {{end}}
</section>
{{end}}

{{if and (not .QRSVG) (or .AllowedMethods.TOTP (and .UserProfile .UserProfile.TOTPEnabled))}}
<section class="section">
  <h2>Authenticator app</h2>
  {{if and .UserProfile .UserProfile.TOTPEnabled (not .QRSVG)}}
  <div class="acct-status-row">
    <span class="pill pill-admin">Enabled</span>
    <span class="muted">6-digit verification codes are active on your account.</span>
  </div>
  <details class="adm-details acct-details">
    <summary>Regenerate recovery codes</summary>
    <form class="acct-inline-form" method="post" action="{{.ActionURL}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="regenerate_recovery">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
      <p class="sub" style="margin-bottom:0.75rem;">Generating new recovery codes invalidates your previous unused codes.</p>
      {{if and (not .ReAuthFresh) .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled)}}
      <div class="field">
        <label for="totp_regen_pw">Current password</label>
        <input id="totp_regen_pw" name="current_password" type="password" autocomplete="current-password" required>
      </div>
      {{end}}
      <button class="btn-inline btn-primary-sm" type="submit">Generate new codes</button>
    </form>
  </details>
  <details class="adm-details acct-details acct-details-danger">
    <summary>Disable authenticator app</summary>
    <form class="acct-inline-form" method="post" action="{{.ActionURL}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="disable_totp">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
      {{if and (not .ReAuthFresh) .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled)}}
      <div class="field">
        <label for="totp_disable_pw">Current password</label>
        <input id="totp_disable_pw" name="current_password" type="password" autocomplete="current-password" required>
      </div>
      {{end}}
      <button class="btn-inline btn-danger-sm" type="submit">Disable authenticator app</button>
    </form>
  </details>
  {{else if and .AllowedMethods.TOTP (not .QRSVG)}}
  <p class="sub">Protect your account with time-based 6-digit verification codes.</p>
  <form method="post" action="{{.ActionURL}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="start_totp">
    {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
    {{if and (not .ReAuthFresh) .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled)}}
    <div class="field">
      <label for="totp_start_pw">Current password</label>
      <input id="totp_start_pw" name="current_password" type="password" autocomplete="current-password" required>
    </div>
    {{end}}
    <button class="btn" type="submit">Set up authenticator app</button>
  </form>
  {{end}}
</section>
{{end}}

{{if .AllowedMethods.Password}}
<section class="section">
  <h2>Password</h2>
  <div class="acct-status-row">
    {{if and .UserProfile (or .UserProfile.PasswordDisabled (not .UserProfile.HasPassword))}}
    <span class="pill pill-muted">Disabled</span>
    <span class="muted">You sign in with passkeys or other methods.</span>
    {{else}}
    <span class="pill pill-admin">Enabled</span>
    <span class="muted">Password sign-in is active on your account.</span>
    {{end}}
  </div>
  <details class="adm-details acct-details">
    <summary>Change password</summary>
    <form class="acct-inline-form" method="post" action="{{.ActionURL}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="change_password">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
      {{if and (not .ReAuthFresh) .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled)}}
      <div class="field">
        <label for="current_password">Current password</label>
        <input id="current_password" name="current_password" type="password" autocomplete="current-password" required>
      </div>
      {{end}}
      <div class="field">
        <label for="new_password">New password</label>
        <input id="new_password" name="new_password" type="password" autocomplete="new-password"{{if .PasswordPolicySummary}} aria-describedby="pw-policy-hint"{{end}} required>
        {{if .PasswordPolicySummary}}<p id="pw-policy-hint" class="pw-hint">{{.PasswordPolicySummary}}</p>{{end}}
        <div class="pw-meter" data-pw-meter data-input="new_password" data-policy="{{.PasswordPolicyJSON}}" hidden></div>
      </div>
      <div class="field">
        <label for="password_confirm">Confirm new password</label>
        <input id="password_confirm" name="password_confirm" type="password" autocomplete="new-password" required>
      </div>
      <button class="btn-inline btn-primary-sm" type="submit">Update password</button>
    </form>
  </details>
  {{if and .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled) .Passkeys}}
  <details class="adm-details acct-details acct-details-danger">
    <summary>Disable password sign-in</summary>
    <form class="acct-inline-form" method="post" action="{{.ActionURL}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="disable_password">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
      <p class="sub" style="margin-bottom:0.75rem;">You will sign in using your passkey{{if .AllowedMethods.MagicLink}} or email sign-in link{{end}} instead.</p>
      {{if not .ReAuthFresh}}
      <div class="field">
        <label for="disable_pw_current_password">Current password</label>
        <input id="disable_pw_current_password" name="current_password" type="password" autocomplete="current-password" required>
      </div>
      {{end}}
      <button class="btn-inline btn-danger-sm" type="submit">Disable password</button>
    </form>
  </details>
  {{end}}
</section>
{{end}}

{{if .ProfileFields}}
<section class="section">
  <h2>Profile</h2>
  <form method="post" action="{{.ActionURL}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="update_profile">
    {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
    {{range .ProfileFields}}
    {{$val := .Value}}
    <div class="field">
      <label for="acct_{{.Key}}">{{.Label}}</label>
      {{if eq .FieldType "select"}}
      <select id="acct_{{.Key}}" name="field_{{.Key}}"{{if not .Editable}} disabled{{end}}{{if .Required}} required{{end}}>
        {{range .Options}}<option value="{{.}}"{{if eq $val .}} selected{{end}}>{{.}}</option>{{end}}
      </select>
      {{else if eq .FieldType "boolean"}}
      <input id="acct_{{.Key}}" name="field_{{.Key}}" type="checkbox" value="true"{{if eq $val "true"}} checked{{end}}{{if not .Editable}} disabled{{end}}{{if .Required}} required{{end}}>
      {{else}}
      <input id="acct_{{.Key}}" name="field_{{.Key}}" type="{{if .FieldType}}{{.FieldType}}{{else}}text{{end}}" value="{{.Value}}"{{if not .Editable}} disabled{{end}}{{if .Required}} required{{end}}>
      {{end}}
    </div>
    {{end}}
    <button class="btn" type="submit">Save profile</button>
  </form>
</section>
{{end}}

<section class="section">
  <h2>Sessions</h2>
  {{if .Links.LogoutURL}}
  <form method="post" action="{{.Links.LogoutURL}}?all=1">
    <input type="hidden" name="_csrf" value="{{.CSRFToken}}">
    <button class="btn btn-secondary" type="submit">Sign out all devices</button>
  </form>
  {{end}}
</section>
</main>
{{if .AllowedMethods.Password}}<script src="/.edge/pw-meter.js" nonce="{{.CSPNonce}}" defer></script>{{end}}
{{if .AllowedMethods.Passkey}}
<script nonce="{{.CSPNonce}}">
(function(){
  var btn = document.getElementById("passkey-register-btn");
  var errBox = document.getElementById("passkey-reg-err");
  var nameInput = document.getElementById("passkey_name");
  var pwInput = document.getElementById("passkey_current_password");
  if (!btn) return;
  function showErr(msg) {
    if (!errBox) return;
    errBox.textContent = msg || "Could not add passkey. Please try again.";
    errBox.hidden = false;
  }
  function clearPw() {
    if (pwInput) pwInput.value = "";
  }
  function b64uToBuf(s) {
    var pad = s.replace(/-/g, "+").replace(/_/g, "/");
    while (pad.length % 4) pad += "=";
    var bin = atob(pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.create) {
    btn.disabled = true;
    var earlyReauthBtn = document.getElementById("passkey-reauth-btn");
    if (earlyReauthBtn) earlyReauthBtn.disabled = true;
    showErr("This browser does not support WebAuthn passkey registration.");
    return;
  }
  btn.addEventListener("click", function() {
    if (errBox) { errBox.hidden = true; errBox.textContent = ""; }
    if (pwInput && !pwInput.value) {
      showErr("Please enter your current password to add a passkey.");
      pwInput.focus();
      return;
    }
    btn.disabled = true;
    var csrf = btn.dataset.csrf || "";
    var reqBody = {
      name: nameInput ? nameInput.value : "",
      current_password: pwInput ? pwInput.value : ""
    };
    fetch(btn.dataset.begin, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Halo-CSRF": csrf },
      body: JSON.stringify(reqBody)
    })
      .then(function(r){
        return r.json().catch(function(){ return {}; }).then(function(body){
          if (!r.ok) throw new Error((body && body.error) || "Could not start passkey registration.");
          return body;
        });
      })
      .then(function(opts){
        if (!opts || !opts.publicKey || !opts.publicKey.challenge || !opts.publicKey.user || !opts.publicKey.user.id) {
          throw new Error("Passkey registration options unavailable.");
        }
        var pk = opts.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        pk.user = Object.assign({}, pk.user, { id: b64uToBuf(pk.user.id) });
        if (Array.isArray(pk.excludeCredentials)) {
          pk.excludeCredentials = pk.excludeCredentials.map(function(c){
            return Object.assign({}, c, { id: b64uToBuf(c.id) });
          });
        }
        return navigator.credentials.create({ publicKey: pk });
      })
      .then(function(cred){
        if (!cred || !cred.response) throw new Error("Passkey creation was cancelled.");
        var transports = (cred.response.getTransports && cred.response.getTransports()) || [];
        var payload = {
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          type: cred.type,
          response: {
            attestationObject: bufToB64u(cred.response.attestationObject),
            clientDataJSON: bufToB64u(cred.response.clientDataJSON),
            transports: transports
          }
        };
        return fetch(btn.dataset.finish, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-Halo-CSRF": csrf },
          body: JSON.stringify(payload)
        });
      })
      .then(function(r){
        return r.json().catch(function(){ return {}; }).then(function(body){
          if (!r.ok) throw new Error((body && body.error) || "Passkey registration failed.");
          clearPw();
          var target = new URL(window.location.href);
          target.searchParams.delete("setup");
          window.location.assign(target.pathname + target.search);
        });
      })
      .catch(function(e){
        clearPw();
        showErr(e && e.name === "NotAllowedError" ? "Passkey registration was cancelled or timed out." : (e && e.message));
        btn.disabled = false;
      });
  });

  var reauthBtn = document.getElementById("passkey-reauth-btn");
  var reauthErr = document.getElementById("passkey-reauth-err");
  if (reauthBtn) {
    function showReauthErr(msg) {
      if (!reauthErr) return;
      reauthErr.textContent = msg || "Passkey verification failed. Please try again.";
      reauthErr.hidden = false;
    }
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
      reauthBtn.disabled = true;
    } else {
      reauthBtn.addEventListener("click", function() {
        if (reauthErr) { reauthErr.hidden = true; reauthErr.textContent = ""; }
        reauthBtn.disabled = true;
        var rcsrf = reauthBtn.dataset.csrf || "";
        fetch(reauthBtn.dataset.begin, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-Halo-CSRF": rcsrf },
          body: "{}"
        })
          .then(function(r){
            return r.json().catch(function(){ return {}; }).then(function(body){
              if (!r.ok) throw new Error((body && body.error) || "Could not start passkey verification.");
              return body;
            });
          })
          .then(function(opts){
            if (!opts || !opts.publicKey || !opts.publicKey.challenge) {
              throw new Error("Passkey verification challenge unavailable.");
            }
            var pk = opts.publicKey;
            pk.challenge = b64uToBuf(pk.challenge);
            if (Array.isArray(pk.allowCredentials)) {
              pk.allowCredentials = pk.allowCredentials.map(function(c){
                return Object.assign({}, c, { id: b64uToBuf(c.id) });
              });
            }
            return navigator.credentials.get({ publicKey: pk });
          })
          .then(function(cred){
            if (!cred || !cred.response) throw new Error("Passkey verification was cancelled.");
            var payload = {
              id: cred.id,
              rawId: bufToB64u(cred.rawId),
              type: cred.type,
              response: {
                authenticatorData: bufToB64u(cred.response.authenticatorData),
                clientDataJSON: bufToB64u(cred.response.clientDataJSON),
                signature: bufToB64u(cred.response.signature)
              }
            };
            if (cred.response.userHandle && cred.response.userHandle.byteLength) {
              payload.response.userHandle = bufToB64u(cred.response.userHandle);
            }
            return fetch(reauthBtn.dataset.finish, {
              method: "POST",
              credentials: "same-origin",
              headers: { "Content-Type": "application/json", "X-Halo-CSRF": rcsrf },
              body: JSON.stringify(payload)
            });
          })
          .then(function(r){
            return r.json().catch(function(){ return {}; }).then(function(body){
              if (!r.ok) throw new Error((body && body.error) || "Passkey verification failed.");
              window.location.reload();
            });
          })
          .catch(function(e){
            showReauthErr(e && e.name === "NotAllowedError" ? "Passkey verification was cancelled or timed out." : (e && e.message));
            reauthBtn.disabled = false;
          });
      });
    }
  }
})();
</script>
{{end}}
` + pageShellEnd,

	"device": pageShellStart + `<main class="card" style="border-radius:5px;">
` + pageHeaderHTML + `
{{if and .Device .Device.Active}}
  <h1>{{if eq .Device.Mode "reauth"}}Approve security verification{{else}}Sign in with another device{{end}}</h1>
  <p class="sub">Scan this QR code or open the link on a device where you are already signed in, then select the matching number below.</p>
  {{if .Device.QRSVG}}
  <div class="device-qr-wrap"><div class="device-qr">{{.Device.QRSVG}}</div></div>
  {{end}}
  <div class="device-code-box">
    <span class="device-code-label">Verification number</span>
    <span class="device-code">{{.Device.VerifyCode}}</span>
  </div>
  <div class="field">
    <label for="device-link">Or open this link on your other device</label>
    <input id="device-link" class="device-link-input" type="text" readonly value="{{.Device.ApprovalURL}}">
  </div>
  <p id="device-countdown" class="sub" style="text-align:center;margin-bottom:0.75rem;">Expires in {{.Device.ExpiresIn}} seconds.</p>
  <form id="device-claim-form" method="post" action="{{.Device.ClaimURL}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <button class="btn" style="border-radius:3px;" type="submit">Check approval</button>
  </form>
  <form method="post" action="{{.ActionURL}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="cancel">
    <input type="hidden" name="mode" value="{{.Device.Mode}}">
    <button class="btn btn-secondary" style="border-radius:3px;" type="submit">Cancel</button>
  </form>
  {{if not .IsOnion}}
  <script nonce="{{.CSPNonce}}">
  (function(){
    var statusURL = "{{.Device.StatusURL}}";
    var claimForm = document.getElementById("device-claim-form");
    var cdEl = document.getElementById("device-countdown");
    var remaining = {{.Device.ExpiresIn}};
    var stopped = false;
    function tick() {
      if (stopped) return;
      if (cdEl && remaining > 0) {
        cdEl.textContent = "Expires in " + remaining + " seconds.";
        remaining = Math.max(0, remaining - 2);
      }
      fetch(statusURL, { credentials: "same-origin", cache: "no-store" })
        .then(function(r){ return r.json(); })
        .then(function(body){
          if (!body || !body.status) return;
          if (body.status === "approved" && claimForm) {
            stopped = true;
            claimForm.submit();
          } else if (body.status === "denied") {
            stopped = true;
            if (cdEl) cdEl.textContent = "This request was denied or cancelled.";
          } else if (body.status === "expired") {
            stopped = true;
            if (cdEl) cdEl.textContent = "This request has expired. Please start a new one.";
          } else if (typeof body.expires_in === "number") {
            remaining = body.expires_in;
          }
        })
        .catch(function(){});
    }
    setInterval(tick, 2000);
  })();
  </script>
  {{end}}
{{else}}
  <h1>{{if and .Device (eq .Device.Mode "reauth")}}Approve with another device{{else}}Sign in with another device{{end}}</h1>
  <p class="sub">Generate a one-time QR code and link to approve this request from another device where you are already signed in.</p>
  <form method="post" action="{{.ActionURL}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="start">
    <input type="hidden" name="mode" value="{{if .Device}}{{.Device.Mode}}{{else}}login{{end}}">
    {{if .NextURL}}<input type="hidden" name="next" value="{{.NextURL}}">{{end}}
    <button class="btn" style="border-radius:3px;" type="submit">Generate QR code &amp; link</button>
  </form>
  <div class="links">
    <a href="{{if .Device}}{{.Device.BackURL}}{{else}}{{.Links.LoginURL}}{{end}}">Back</a>
  </div>
{{end}}
</main>
` + pageShellEnd,

	"device_approve": pageShellStart + `<main class="card" style="border-radius:5px;">
` + pageHeaderHTML + `
{{if and .DeviceApprove .DeviceApprove.Done}}
  <h1>{{if eq .DeviceApprove.Mode "reauth"}}Verification approved{{else}}Sign-in approved{{end}}</h1>
  <p class="sub">You may close this tab and return to your other device.</p>
  <div class="links">
    <a href="{{.Links.AccountURL}}">Go to account</a>
  </div>
{{else if .DeviceApprove}}
  <h1>{{if eq .DeviceApprove.Mode "reauth"}}Approve security verification?{{else}}Approve sign-in?{{end}}</h1>
  <p class="sub">Signed in as <strong>{{.DeviceApprove.UserDisplay}}</strong>. Select the matching 2-digit number shown on the other device.</p>
  <div class="device-meta">
    <div><span class="k">Device</span><strong>{{.DeviceApprove.DeviceSummary}}</strong></div>
    <div><span class="k">Origin</span><strong>{{.DeviceApprove.ClientIP}}</strong></div>
  </div>
  <form method="post" action="{{.ActionURL}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="approve">
    <input type="hidden" name="t" value="{{.DeviceApprove.Token}}">
    <div class="device-choices">
      {{range .DeviceApprove.Choices}}
      <button class="device-choice-btn" type="submit" name="choice" value="{{.}}">{{.}}</button>
      {{end}}
    </div>
  </form>
  <form method="post" action="{{.ActionURL}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="deny">
    <input type="hidden" name="t" value="{{.DeviceApprove.Token}}">
    <button class="btn btn-secondary" style="border-radius:3px;" type="submit">Deny request</button>
  </form>
{{else}}
  <h1>Device approval</h1>
  <div class="links">
    <a href="{{.Links.LoginURL}}">Back to sign in</a>
  </div>
{{end}}
</main>
` + pageShellEnd,

	"consent": pageShellStart + `<main class="oidc-card">
` + pageHeaderHTML + `
{{if .OIDC}}
<h1>Authorize {{.OIDC.AppName}}</h1>
<p class="sub">Review what this application is requesting before continuing.</p>
<div class="oidc-user-pill">
  <div class="oidc-user-id">
    <strong>{{.OIDC.UserDisplay}}</strong>
    {{if .OIDC.UserEmail}}<span class="oidc-user-email">{{.OIDC.UserEmail}}</span>{{end}}
  </div>
  {{if .OIDC.SwitchURL}}<a class="oidc-switch" href="{{.OIDC.SwitchURL}}">Switch account</a>{{end}}
</div>
{{if .OIDC.Scopes}}
<ul class="oidc-scopes" aria-label="Requested permissions">
  {{range .OIDC.Scopes}}
  <li>
    <span>{{.Description}}</span>
    <span class="oidc-scope-name">{{.Name}}</span>
  </li>
  {{end}}
</ul>
{{end}}
{{if .OIDC.RedirectOrigin}}
<p class="oidc-redirect">After your decision, you will be redirected to <strong>{{.OIDC.RedirectOrigin}}</strong>.</p>
{{end}}
<form method="post" action="{{.ActionURL}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="consent_token" value="{{.OIDC.ConsentToken}}">
  <div class="oidc-actions">
    <button class="oidc-btn-primary" type="submit" name="decision" value="allow">Allow</button>
    <button class="oidc-btn-secondary" type="submit" name="decision" value="deny">Deny</button>
  </div>
</form>
<p class="oidc-note">This page works without JavaScript.</p>
{{end}}
</main>
` + oidcPageShellEnd,

	"oidc_denied": pageShellStart + `<main class="oidc-card">
` + pageHeaderHTML + `
<h1>Access denied</h1>
<div class="oidc-alert" role="alert">{{if and .OIDC .OIDC.DeniedMessage}}{{.OIDC.DeniedMessage}}{{else}}Your account does not have permission to access this application.{{end}}</div>
{{if and .OIDC .OIDC.UserDisplay}}
<div class="oidc-user-pill">
  <div class="oidc-user-id">
    <strong>{{.OIDC.UserDisplay}}</strong>
    {{if .OIDC.UserEmail}}<span class="oidc-user-email">{{.OIDC.UserEmail}}</span>{{end}}
  </div>
  {{if .OIDC.SwitchURL}}<a class="oidc-switch" href="{{.OIDC.SwitchURL}}">Switch account</a>{{end}}
</div>
{{end}}
{{if and .OIDC .OIDC.ReturnURL}}
<a class="oidc-btn-secondary" href="{{.OIDC.ReturnURL}}">Return to application</a>
{{end}}
</main>
` + oidcPageShellEnd,

	"oidc_logout": pageShellStart + `<main class="oidc-card">
` + pageHeaderHTML + `
<h1>Signed out</h1>
<p class="sub">{{if and .OIDC .OIDC.LoggedOutNotice}}{{.OIDC.LoggedOutNotice}}{{else}}You have been signed out of your session.{{end}}</p>
{{if .Links.LoginURL}}<a class="oidc-btn-primary" href="{{.Links.LoginURL}}">Sign in again</a>{{end}}
</main>
` + oidcPageShellEnd,

	"admin": pageShellStart + `{{if and .Admin .Admin.Forbidden}}<main class="oidc-card">
` + pageHeaderHTML + `
<h1>Access denied</h1>
<div class="oidc-alert" role="alert">Your account does not have delegated admin permissions for this realm.</div>
<a class="oidc-btn-secondary" href="{{.Links.AccountURL}}">Back to Account</a>
</main>
{{else if .Admin}}<main class="card admin-card">
` + pageHeaderHTML + `
<div class="top-bar">
  <div class="actions-row">
    <a class="back-link" href="{{.Links.AccountURL}}">&larr; Back to Account</a>
    {{if .ReturnTo}}<a class="back-link" href="{{.ReturnTo}}">&larr; Back to {{if .ReturnToHost}}{{.ReturnToHost}}{{else}}application{{end}}</a>{{end}}
  </div>
  {{if .Admin.CallerIsOwner}}<span class="pill pill-owner">Owner</span>{{else}}<span class="pill pill-admin">Admin</span>{{end}}
</div>
<h1>{{.Admin.RealmName}}</h1>
<p class="sub">Manage accounts, invites, and access</p>

{{if .Admin.OneTimeLink}}
<div class="alert alert-ok" role="status">
  <strong>{{.Admin.OneTimeLabel}}</strong>
  <div class="actions-row" style="margin-top:0.5rem;">
    <input id="onetime-link" type="text" readonly class="mono-input" value="{{.Admin.OneTimeLink}}" aria-label="One-time link" style="flex:1;">
    <button type="button" class="btn-inline" data-copy-target="onetime-link" hidden>Copy</button>
  </div>
  {{if .Admin.OneTimeExpires}}<p class="muted" style="margin:0.35rem 0 0;">Expires: {{.Admin.OneTimeExpires}}</p>{{end}}
</div>
{{end}}

{{if .Admin.PendingAction}}
<section class="verify-card" aria-label="Confirm it is you">
  <h2>Confirm it's you</h2>
  <p class="sub">Your saved submission (<strong>{{.Admin.PendingAction.Summary}}</strong>) is ready &mdash; confirm once to finish without re-entering anything.</p>
  {{if .Admin.PendingAction.ReadyToResume}}
  <form id="resume-pending-form" method="post" action="{{.ActionURL}}?view={{.Admin.View}}{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="resume_pending">
    {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
    <button class="btn" type="submit">Finish now</button>
  </form>
  {{else}}
  <form id="resume-pending-form" method="post" action="{{.ActionURL}}?view={{.Admin.View}}{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}" hidden>
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="resume_pending">
    {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
  </form>
  {{if and .Passkeys .AllowedMethods.Passkey}}
  <div id="passkey-reauth-err" class="alert alert-err" role="alert" hidden></div>
  <button id="passkey-reauth-btn" class="btn" type="button" data-begin="/.edge/webauthn-reauth-begin" data-finish="/.edge/webauthn-reauth-finish" data-csrf="{{.CSRFToken}}">Verify with existing passkey</button>
  {{end}}
  {{if and .DeviceApprovalEnabled .Links.DeviceURL}}
  <form method="post" action="{{.Links.DeviceURL}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="start">
    <input type="hidden" name="mode" value="reauth">
    <input type="hidden" name="next" value="{{.ActionURL}}?resume=1">
    <button class="btn btn-secondary" type="submit">Approve with another device</button>
  </form>
  {{end}}
  {{if and .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled)}}
  <form method="post" action="{{.ActionURL}}?view={{.Admin.View}}{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}" style="margin-top:0.85rem;">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="confirm_pending_password">
    {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
    <div class="field" style="margin-bottom:0.55rem;">
      <label for="pending_current_password">Confirm with password</label>
      <input id="pending_current_password" name="current_password" type="password" autocomplete="current-password" required style="border-radius:3px;">
    </div>
    <button class="btn-inline btn-primary-sm" type="submit">Confirm &amp; finish</button>
  </form>
  {{end}}
  {{end}}
  <form method="post" action="{{.ActionURL}}?view={{.Admin.View}}{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}" style="margin-top:0.75rem;">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="cancel_pending">
    {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
    <button class="btn-inline" type="submit">Cancel</button>
  </form>
</section>
{{else}}
<nav class="subnav" aria-label="Realm management">
  <a href="{{.ActionURL}}?view=users{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}"{{if eq .Admin.View "users"}} aria-current="page"{{end}}>Users</a>
  <a href="{{.ActionURL}}?view=invites{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}"{{if eq .Admin.View "invites"}} aria-current="page"{{end}}>Invites</a>
  <a href="{{.ActionURL}}?view=roles{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}"{{if eq .Admin.View "roles"}} aria-current="page"{{end}}>Roles &amp; Groups</a>
</nav>

{{if not .ReAuthFresh}}
<div class="verify-card" style="padding:0.75rem 0.9rem;margin:0 0 1rem;" aria-label="Unlock sensitive actions">
  <div class="actions-row" style="justify-content:space-between;gap:0.6rem;">
    <span class="muted"><strong>Verify once to unlock sensitive actions (30 min)</strong></span>
    <div class="actions-row">
      {{if and .Passkeys .AllowedMethods.Passkey}}
      <button id="passkey-reauth-btn" class="btn-inline btn-primary-sm" type="button" data-begin="/.edge/webauthn-reauth-begin" data-finish="/.edge/webauthn-reauth-finish" data-csrf="{{.CSRFToken}}">Verify with passkey</button>
      {{end}}
      {{if and .DeviceApprovalEnabled .Links.DeviceURL}}
      <form method="post" action="{{.Links.DeviceURL}}">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        <input type="hidden" name="action" value="start">
        <input type="hidden" name="mode" value="reauth">
        <input type="hidden" name="next" value="{{.ActionURL}}?view={{.Admin.View}}">
        <button class="btn-inline" type="submit">Approve with another device</button>
      </form>
      {{end}}
    </div>
  </div>
  {{if and .Passkeys .AllowedMethods.Passkey}}<div id="passkey-reauth-err" class="alert alert-err" role="alert" style="margin-top:0.55rem;margin-bottom:0;" hidden></div>{{end}}
  {{if and .UserProfile .UserProfile.HasPassword (not .UserProfile.PasswordDisabled)}}
  <details class="adm-disclosure">
    <summary>Unlock with password</summary>
    <form method="post" action="{{.ActionURL}}?view={{.Admin.View}}{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}" class="actions-row" style="margin-top:0.35rem;">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="reauth_password">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
      <input type="password" name="current_password" autocomplete="current-password" placeholder="Current password" aria-label="Current password" required style="max-width:240px;padding:0.38rem 0.55rem;border-radius:3px;">
      <button class="btn-inline btn-primary-sm" type="submit">Unlock</button>
    </form>
  </details>
  {{end}}
</div>
{{end}}

{{if eq .Admin.View "users"}}
  {{if .Admin.EditUser}}
  <section class="panel" aria-label="Edit user">
    <div class="top-bar">
      <h2>Edit {{.Admin.EditUser.Username}}</h2>
      <a class="btn-inline" href="{{.ActionURL}}?view=users{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}">Close</a>
    </div>
    {{if .Admin.EditUser.IsSelf}}
    <div class="alert alert-info" role="note">You are editing your own account. Disabling yourself or lowering your access level will immediately end your access to this portal.</div>
    {{end}}
    <form method="post" action="{{.ActionURL}}?view=users{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="update_user">
      <input type="hidden" name="user_id" value="{{.Admin.EditUser.ID}}">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}

      <div class="adm-section">
        <p class="adm-section-title">Profile</p>
        <div class="grid-2">
          <div class="field">
            <label for="ed_display_name">Display name</label>
            <input id="ed_display_name" name="display_name" type="text" value="{{.Admin.EditUser.DisplayName}}">
          </div>
          <div class="field">
            <label for="ed_email">Email address</label>
            <input id="ed_email" name="email" type="email" value="{{.Admin.EditUser.Email}}">
          </div>
        </div>
        <label class="check-item"><input type="checkbox" name="disabled" value="1"{{if .Admin.EditUser.Disabled}} checked{{end}}> Account disabled</label>
      </div>

      <div class="adm-section">
        <p class="adm-section-title">App access</p>
        <div class="field">
          <label>Groups</label>
          <p class="adm-hint">Bundles of permissions — pick a group to grant all of its roles at once.</p>
          {{$eu := .Admin.EditUser}}
          {{if .Admin.Groups}}
          <div class="pick-grid">
            {{range .Admin.Groups}}
            {{$g := .}}
            <label class="pick-card">
              <input type="checkbox" name="groups" value="{{$g.Name}}"{{range $eu.Groups}}{{if eq . $g.Name}} checked{{end}}{{end}}>
              <span class="pick-body">
                <span class="pick-title">{{if $g.Label}}{{$g.Label}} <span class="pill pill-muted">@{{$g.Name}}</span>{{else}}@{{$g.Name}}{{end}}</span>
                {{if $g.EffectiveRoles}}<span class="pick-desc">Grants: {{range $i, $r := $g.EffectiveRoles}}{{if $i}}, {{end}}{{$r}}{{end}}</span>{{else if $g.Description}}<span class="pick-desc">{{$g.Description}}</span>{{end}}
              </span>
            </label>
            {{end}}
          </div>
          {{end}}
          <details class="adm-disclosure">
            <summary>+ Add new group</summary>
            <input type="text" name="new_group" placeholder="e.g. moderators, support" class="mono-input">
            <p class="adm-hint">Comma-separated IDs (lowercase letters, numbers, hyphens).</p>
          </details>
        </div>

        <div class="field" style="margin-bottom:0;">
          <label>Extra roles</label>
          <p class="adm-hint">Individual permissions passed to connected apps.</p>
          {{if .Admin.Roles}}
          <div class="pick-grid">
            {{range .Admin.Roles}}
            {{$r := .}}
            <label class="pick-card">
              <input type="checkbox" name="roles" value="{{$r.Name}}"{{range $eu.Roles}}{{if eq . $r.Name}} checked{{end}}{{end}}>
              <span class="pick-body">
                <span class="pick-title">{{if $r.Label}}{{$r.Label}} <span class="pill pill-muted">{{$r.Name}}</span>{{else}}{{$r.Name}}{{end}}</span>
                {{if $r.Description}}<span class="pick-desc">{{$r.Description}}</span>{{end}}
              </span>
            </label>
            {{end}}
          </div>
          {{end}}
          <details class="adm-disclosure">
            <summary>+ Add new role</summary>
            <input type="text" name="new_role" placeholder="e.g. moderator, reviewer" class="mono-input">
            <p class="adm-hint">Comma-separated IDs (lowercase letters, numbers, hyphens).</p>
          </details>
        </div>

        {{if or .Admin.EditUser.InheritedRoles .Admin.EditUser.InheritedGroups}}
        <p class="adm-hint" style="margin-top:0.65rem;margin-bottom:0;">From groups: {{range .Admin.EditUser.InheritedRoles}}<span class="pill pill-muted">{{.}}</span>{{end}}{{range .Admin.EditUser.InheritedGroups}}<span class="pill pill-muted">@{{.}}</span>{{end}}</p>
        {{end}}
      </div>

      <div class="adm-section">
        <fieldset class="tier-fieldset">
          <legend>Can they manage accounts here?</legend>
          <div class="tier-grid">
            <label class="tier-card">
              <input type="radio" name="realm_role" value=""{{if eq .Admin.EditUser.RealmRole ""}} checked{{end}}>
              <span><span class="tier-title">Member</span><span class="tier-desc">Uses connected apps only. Cannot open this admin portal.</span></span>
            </label>
            <label class="tier-card">
              <input type="radio" name="realm_role" value="admin"{{if eq .Admin.EditUser.RealmRole "admin"}} checked{{end}}>
              <span><span class="tier-title">Admin</span><span class="tier-desc">Can invite people and manage members and admins here.</span></span>
            </label>
            {{if .Admin.CallerIsOwner}}
            <label class="tier-card">
              <input type="radio" name="realm_role" value="owner"{{if eq .Admin.EditUser.RealmRole "owner"}} checked{{end}}>
              <span><span class="tier-title">Owner</span><span class="tier-desc">Full control here, including managing other owners.</span></span>
            </label>
            {{end}}
          </div>
        </fieldset>
      </div>

      <button type="submit" class="btn-inline btn-primary-sm">Save changes</button>
    </form>

    <div class="section">
      <h3>Account actions</h3>
      <div class="actions-row" style="margin-bottom:0.6rem;">
        <form method="post" action="{{.ActionURL}}?view=users{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}">
          <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
          <input type="hidden" name="action" value="revoke_sessions">
          <input type="hidden" name="user_id" value="{{.Admin.EditUser.ID}}">
          {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
          <button type="submit" class="btn-inline">Sign out everywhere</button>
        </form>
        <form method="post" action="{{.ActionURL}}?view=users{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}">
          <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
          <input type="hidden" name="action" value="reset_mfa">
          <input type="hidden" name="user_id" value="{{.Admin.EditUser.ID}}">
          {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
          <button type="submit" class="btn-inline">Reset 2FA &amp; passkeys</button>
        </form>
      </div>
      <details class="adm-disclosure">
        <summary>Create password reset link</summary>
        <form method="post" action="{{.ActionURL}}?view=users{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}" class="adm-section">
          <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
          <input type="hidden" name="action" value="mint_reset_link">
          <input type="hidden" name="user_id" value="{{.Admin.EditUser.ID}}">
          {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
          <div class="actions-row">
            <label for="rst_ttl" class="muted">Expires in (minutes):</label>
            <input id="rst_ttl" name="ttl_minutes" type="number" min="5" max="1440" value="30" class="adm-num-input">
            <label class="check-item"><input type="checkbox" name="clear_mfa" value="1"> Also clear 2FA &amp; passkeys</label>
            <button type="submit" class="btn-inline btn-primary-sm">Create reset link</button>
          </div>
        </form>
      </details>
      <details class="adm-disclosure adm-disclosure-danger">
        <summary>Delete account</summary>
        <form method="post" action="{{.ActionURL}}?view=users{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}" class="adm-section">
          <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
          <input type="hidden" name="action" value="delete_user">
          <input type="hidden" name="user_id" value="{{.Admin.EditUser.ID}}">
          {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
          <div class="actions-row">
            <label class="check-item"><input type="checkbox" name="confirm_delete" value="1" required> Confirm permanent deletion</label>
            <button type="submit" class="btn-inline btn-danger-sm">Delete account</button>
          </div>
        </form>
      </details>
    </div>
  </section>
  {{end}}

  <form method="get" action="{{.ActionURL}}" class="search-bar">
    <input type="hidden" name="view" value="users">
    {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
    <input type="text" name="q" value="{{.Admin.Query}}" placeholder="Filter by username, name, or email">
    <button type="submit" class="btn-inline">Filter</button>
  </form>
  <div class="table-wrap">
    <table class="adm-tbl">
      <thead><tr><th>User</th><th>Access</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody>
      {{range .Admin.Users}}
      <tr>
        <td>
          <strong>{{.Username}}</strong>{{if eq .EffectiveRealmRole "owner"}} <span class="pill pill-owner">Owner</span>{{else if eq .EffectiveRealmRole "admin"}} <span class="pill pill-admin">Admin</span>{{end}}
          {{if .DisplayName}}<div class="muted">{{.DisplayName}}</div>{{end}}
          {{if .Email}}<div class="muted">{{.Email}}{{if .EmailVerified}} (verified){{end}}</div>{{end}}
        </td>
        <td>
          {{range .Roles}}<span class="pill">{{.}}</span>{{end}}
          {{range .InheritedRoles}}<span class="pill pill-muted">{{.}}</span>{{end}}
          {{range .Groups}}<span class="pill">@{{.}}</span>{{end}}
          {{range .InheritedGroups}}<span class="pill pill-muted">@{{.}}</span>{{end}}
        </td>
        <td>{{if .Disabled}}<span class="pill pill-danger">Disabled</span>{{else}}<span class="pill pill-admin">Active</span>{{end}}</td>
        <td>
          {{if .ReadOnly}}<span class="muted">Owner (read-only)</span>{{else}}
          <div class="actions-row">
            <a class="btn-inline" href="{{$.ActionURL}}?view=users&amp;edit={{.ID}}{{if $.ReturnToParam}}&amp;return_to={{$.ReturnToParam}}{{end}}">Edit</a>
            <form method="post" action="{{$.ActionURL}}?view=users{{if $.ReturnToParam}}&amp;return_to={{$.ReturnToParam}}{{end}}">
              <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
              <input type="hidden" name="action" value="revoke_sessions">
              <input type="hidden" name="user_id" value="{{.ID}}">
              {{if $.ReturnToParam}}<input type="hidden" name="return_to" value="{{$.ReturnToParam}}">{{end}}
              <button type="submit" class="btn-inline">Sign out</button>
            </form>
          </div>
          {{end}}
        </td>
      </tr>
      {{else}}
      <tr><td colspan="4" class="muted">No matching users.</td></tr>
      {{end}}
      </tbody>
    </table>
  </div>

{{else if eq .Admin.View "invites"}}
  <details class="panel adm-details"{{if not .Admin.Invites}} open{{end}}>
    <summary>Create invite link</summary>
    <form method="post" action="{{.ActionURL}}?view=invites{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="create_invite">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}

      <div class="adm-section">
        <p class="adm-section-title">Recipient <span class="muted" style="font-weight:400;">(optional)</span></p>
        <div class="grid-2">
          <div class="field">
            <label for="inv_username">Username</label>
            <input id="inv_username" name="username" type="text" placeholder="alice">
          </div>
          <div class="field">
            <label for="inv_display_name">Display name</label>
            <input id="inv_display_name" name="display_name" type="text">
          </div>
        </div>
        <div class="field">
          <label for="inv_email">Email</label>
          <input id="inv_email" name="email" type="email" placeholder="alice@example.com">
        </div>
        <div class="actions-row" style="gap:1rem;">
          <label class="check-item"><input type="checkbox" name="lock_username" value="1"> Lock username so they can't change it</label>
          {{if .Admin.HasEmailProvider}}
          <label class="check-item"><input type="checkbox" name="send_email" value="1"> Email invite link automatically</label>
          {{end}}
        </div>
      </div>

      <div class="adm-section">
        <p class="adm-section-title">App access</p>
        <div class="field">
          <label>Groups</label>
          <p class="adm-hint">Bundles of permissions — pick a group to grant all of its roles at once.</p>
          {{if .Admin.Groups}}
          <div class="pick-grid">
            {{range .Admin.Groups}}
            <label class="pick-card">
              <input type="checkbox" name="groups" value="{{.Name}}">
              <span class="pick-body">
                <span class="pick-title">{{if .Label}}{{.Label}} <span class="pill pill-muted">@{{.Name}}</span>{{else}}@{{.Name}}{{end}}</span>
                {{if .EffectiveRoles}}<span class="pick-desc">Grants: {{range $i, $r := .EffectiveRoles}}{{if $i}}, {{end}}{{$r}}{{end}}</span>{{else if .Description}}<span class="pick-desc">{{.Description}}</span>{{end}}
              </span>
            </label>
            {{end}}
          </div>
          {{end}}
          <details class="adm-disclosure">
            <summary>+ Add new group</summary>
            <input type="text" name="new_group" placeholder="e.g. moderators, support" class="mono-input">
            <p class="adm-hint">Comma-separated IDs (lowercase letters, numbers, hyphens).</p>
          </details>
        </div>

        <div class="field" style="margin-bottom:0;">
          <label>Roles</label>
          <p class="adm-hint">Individual permissions passed to connected apps.</p>
          {{if .Admin.Roles}}
          <div class="pick-grid">
            {{range .Admin.Roles}}
            <label class="pick-card">
              <input type="checkbox" name="roles" value="{{.Name}}">
              <span class="pick-body">
                <span class="pick-title">{{if .Label}}{{.Label}} <span class="pill pill-muted">{{.Name}}</span>{{else}}{{.Name}}{{end}}</span>
                {{if .Description}}<span class="pick-desc">{{.Description}}</span>{{end}}
              </span>
            </label>
            {{end}}
          </div>
          {{end}}
          <details class="adm-disclosure">
            <summary>+ Add new role</summary>
            <input type="text" name="new_role" placeholder="e.g. moderator, reviewer" class="mono-input">
            <p class="adm-hint">Comma-separated IDs (lowercase letters, numbers, hyphens).</p>
          </details>
        </div>
      </div>

      <div class="adm-section">
        <fieldset class="tier-fieldset">
          <legend>Can they manage accounts here?</legend>
          <div class="tier-grid">
            <label class="tier-card">
              <input type="radio" name="realm_role" value="" checked>
              <span><span class="tier-title">Member</span><span class="tier-desc">Uses connected apps only. Cannot open this admin portal.</span></span>
            </label>
            <label class="tier-card">
              <input type="radio" name="realm_role" value="admin">
              <span><span class="tier-title">Admin</span><span class="tier-desc">Can invite people and manage members and admins here.</span></span>
            </label>
            {{if .Admin.CallerIsOwner}}
            <label class="tier-card">
              <input type="radio" name="realm_role" value="owner">
              <span><span class="tier-title">Owner</span><span class="tier-desc">Full control here, including managing other owners.</span></span>
            </label>
            {{end}}
          </div>
        </fieldset>
      </div>

      <details class="adm-disclosure" style="margin-bottom:0.85rem;">
        <summary>Link expiry (default: 72 hours)</summary>
        <div class="field" style="margin-bottom:0;">
          <label for="inv_ttl">Expires in (hours)</label>
          <input id="inv_ttl" name="ttl_hours" type="number" min="1" max="168" value="72" class="adm-num-input">
        </div>
      </details>

      <button type="submit" class="btn-inline btn-primary-sm">Create invite link</button>
    </form>
  </details>
  <div class="table-wrap">
    <table class="adm-tbl">
      <thead><tr><th>Recipient</th><th>Access</th><th>Created by</th><th>Expires</th><th>Actions</th></tr></thead>
      <tbody>
      {{range .Admin.Invites}}
      <tr>
        <td>
          <strong>{{if .Username}}{{.Username}}{{if .LockUsername}} (locked){{end}}{{else if .Email}}{{.Email}}{{else}}Open invite{{end}}</strong>
          {{if .DisplayName}}<div class="muted">{{.DisplayName}}</div>{{end}}
          {{if and .Username .Email}}<div class="muted">{{.Email}}</div>{{end}}
        </td>
        <td>
          {{if eq .RealmRole "owner"}}<span class="pill pill-owner">Owner</span>{{else if eq .RealmRole "admin"}}<span class="pill pill-admin">Admin</span>{{end}}
          {{range .Roles}}<span class="pill">{{.}}</span>{{end}}
          {{range .Groups}}<span class="pill">@{{.}}</span>{{end}}
        </td>
        <td class="muted">{{if .CreatedBy}}{{.CreatedBy}}{{else}}CDN Admin{{end}}</td>
        <td class="muted">{{.ExpiresAt}}</td>
        <td>
          {{if .ReadOnly}}<span class="muted">Owner (read-only)</span>{{else}}
          <form method="post" action="{{$.ActionURL}}?view=invites{{if $.ReturnToParam}}&amp;return_to={{$.ReturnToParam}}{{end}}">
            <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
            <input type="hidden" name="action" value="revoke_invite">
            <input type="hidden" name="token_hash" value="{{.TokenHash}}">
            {{if $.ReturnToParam}}<input type="hidden" name="return_to" value="{{$.ReturnToParam}}">{{end}}
            <button type="submit" class="btn-inline btn-danger-sm">Revoke</button>
          </form>
          {{end}}
        </td>
      </tr>
      {{else}}
      <tr><td colspan="5" class="muted">No pending invites.</td></tr>
      {{end}}
      </tbody>
    </table>
  </div>

{{else if eq .Admin.View "roles"}}
  <div class="alert alert-info" role="note">Roles are individual permissions sent to connected apps. Groups bundle roles together so you can grant a whole team's permissions at once.</div>

  <h2>Roles</h2>
  <div class="table-wrap">
    <table class="adm-tbl">
      <thead><tr><th>Role</th><th>Description</th><th>Members</th><th>Actions</th></tr></thead>
      <tbody>
      {{range .Admin.Roles}}
      <tr>
        <td><span class="pill">{{.Name}}</span>{{if .Label}} {{.Label}}{{end}}{{if eq .Delegation "owner"}} <span class="pill pill-owner">Owner</span>{{else if eq .Delegation "admin"}} <span class="pill pill-admin">Admin</span>{{end}}</td>
        <td class="muted">{{.Description}}</td>
        <td>{{.MemberCount}}</td>
        <td>
          {{if .ReadOnly}}<span class="muted">Owner (read-only)</span>{{else}}
          <a class="btn-inline" href="{{$.ActionURL}}?view=roles&amp;edit_role={{.Name}}{{if $.ReturnToParam}}&amp;return_to={{$.ReturnToParam}}{{end}}">Edit</a>
          {{end}}
        </td>
      </tr>
      {{else}}
      <tr><td colspan="4" class="muted">No roles defined yet.</td></tr>
      {{end}}
      </tbody>
    </table>
  </div>
  <details class="panel adm-details"{{if or .Admin.EditRole (not .Admin.Roles)}} open{{end}}>
    <summary>{{if .Admin.EditRole}}Edit role {{.Admin.EditRole.Name}}{{else}}Add role{{end}}</summary>
    <form method="post" action="{{.ActionURL}}?view=roles{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="upsert_role">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
      <div class="grid-2">
        <div class="field">
          <label for="rl_name">ID</label>
          <input id="rl_name" name="name" type="text" value="{{if .Admin.EditRole}}{{.Admin.EditRole.Name}}{{end}}"{{if .Admin.EditRole}} readonly{{end}} required placeholder="editor">
          <p class="adm-hint">Lowercase letters, numbers, hyphens</p>
        </div>
        <div class="field">
          <label for="rl_label">Display name</label>
          <input id="rl_label" name="label" type="text" value="{{if .Admin.EditRole}}{{.Admin.EditRole.Label}}{{end}}" placeholder="Content Editor">
        </div>
      </div>
      <div class="field"><label for="rl_desc">Description</label><input id="rl_desc" name="description" type="text" value="{{if .Admin.EditRole}}{{.Admin.EditRole.Description}}{{end}}"></div>
      <button type="submit" class="btn-inline btn-primary-sm">Save role</button>
    </form>
    {{if and .Admin.EditRole (not .Admin.EditRole.ReadOnly)}}
    <form method="post" action="{{.ActionURL}}?view=roles{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}" style="margin-top:0.75rem;">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="delete_role">
      <input type="hidden" name="name" value="{{.Admin.EditRole.Name}}">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
      <div class="actions-row">
        <label class="check-item"><input type="checkbox" name="confirm_delete" value="1" required> Confirm delete</label>
        <button type="submit" class="btn-inline btn-danger-sm">Delete role</button>
      </div>
    </form>
    {{end}}
  </details>

  <h2>Groups</h2>
  <div class="table-wrap">
    <table class="adm-tbl">
      <thead><tr><th>Group</th><th>Roles in this group</th><th>Also includes groups</th><th>Total permissions</th><th>Members</th><th>Actions</th></tr></thead>
      <tbody>
      {{range .Admin.Groups}}
      <tr>
        <td><span class="pill">@{{.Name}}</span>{{if .Label}} {{.Label}}{{end}}{{if .GrantsOwner}} <span class="pill pill-owner">Owner</span>{{end}}</td>
        <td>{{range .Roles}}<span class="pill">{{.}}</span>{{end}}</td>
        <td>{{range .IncludedGroups}}<span class="pill pill-muted">@{{.}}</span>{{end}}</td>
        <td>{{range .EffectiveRoles}}<span class="pill pill-muted">{{.}}</span>{{end}}</td>
        <td>{{.MemberCount}}</td>
        <td>
          {{if .ReadOnly}}<span class="muted">Owner (read-only)</span>{{else}}
          <a class="btn-inline" href="{{$.ActionURL}}?view=roles&amp;edit_group={{.Name}}{{if $.ReturnToParam}}&amp;return_to={{$.ReturnToParam}}{{end}}">Edit</a>
          {{end}}
        </td>
      </tr>
      {{else}}
      <tr><td colspan="6" class="muted">No groups defined yet.</td></tr>
      {{end}}
      </tbody>
    </table>
  </div>
  <details class="panel adm-details"{{if or .Admin.EditGroup (not .Admin.Groups)}} open{{end}}>
    <summary>{{if .Admin.EditGroup}}Edit group @{{.Admin.EditGroup.Name}}{{else}}Add group{{end}}</summary>
    <form method="post" action="{{.ActionURL}}?view=roles{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="upsert_group">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
      <div class="grid-2">
        <div class="field">
          <label for="gr_name">ID</label>
          <input id="gr_name" name="name" type="text" value="{{if .Admin.EditGroup}}{{.Admin.EditGroup.Name}}{{end}}"{{if .Admin.EditGroup}} readonly{{end}} required placeholder="engineering">
          <p class="adm-hint">Lowercase letters, numbers, hyphens</p>
        </div>
        <div class="field">
          <label for="gr_label">Display name</label>
          <input id="gr_label" name="label" type="text" value="{{if .Admin.EditGroup}}{{.Admin.EditGroup.Label}}{{end}}" placeholder="Engineering">
        </div>
      </div>
      <div class="field"><label for="gr_desc">Description</label><input id="gr_desc" name="description" type="text" value="{{if .Admin.EditGroup}}{{.Admin.EditGroup.Description}}{{end}}"></div>
      <div class="field">
        <label>Roles in this group</label>
        <div class="pick-grid">
          {{$eg := .Admin.EditGroup}}
          {{range .Admin.Roles}}
          {{$r := .}}
          <label class="pick-card">
            <input type="checkbox" name="roles" value="{{$r.Name}}"{{if $eg}}{{range $eg.Roles}}{{if eq . $r.Name}} checked{{end}}{{end}}{{end}}>
            <span class="pick-body">
              <span class="pick-title">{{if $r.Label}}{{$r.Label}} <span class="pill pill-muted">{{$r.Name}}</span>{{else}}{{$r.Name}}{{end}}</span>
              {{if $r.Description}}<span class="pick-desc">{{$r.Description}}</span>{{end}}
            </span>
          </label>
          {{end}}
        </div>
      </div>
      <div class="field">
        <label>Also includes groups</label>
        <div class="pick-grid">
          {{$eg := .Admin.EditGroup}}
          {{range .Admin.Groups}}
          {{$g := .}}
          {{if or (not $eg) (ne $eg.Name $g.Name)}}
          <label class="pick-card">
            <input type="checkbox" name="included_groups" value="{{$g.Name}}"{{if $eg}}{{range $eg.IncludedGroups}}{{if eq . $g.Name}} checked{{end}}{{end}}{{end}}>
            <span class="pick-body">
              <span class="pick-title">{{if $g.Label}}{{$g.Label}} <span class="pill pill-muted">@{{$g.Name}}</span>{{else}}@{{$g.Name}}{{end}}</span>
              {{if $g.EffectiveRoles}}<span class="pick-desc">Grants: {{range $i, $r := $g.EffectiveRoles}}{{if $i}}, {{end}}{{$r}}{{end}}</span>{{else if $g.Description}}<span class="pick-desc">{{$g.Description}}</span>{{end}}
            </span>
          </label>
          {{end}}
          {{end}}
        </div>
      </div>
      <button type="submit" class="btn-inline btn-primary-sm">Save group</button>
    </form>
    {{if and .Admin.EditGroup (not .Admin.EditGroup.ReadOnly)}}
    <form method="post" action="{{.ActionURL}}?view=roles{{if .ReturnToParam}}&amp;return_to={{.ReturnToParam}}{{end}}" style="margin-top:0.75rem;">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="action" value="delete_group">
      <input type="hidden" name="name" value="{{.Admin.EditGroup.Name}}">
      {{if .ReturnToParam}}<input type="hidden" name="return_to" value="{{.ReturnToParam}}">{{end}}
      <div class="actions-row">
        <label class="check-item"><input type="checkbox" name="confirm_delete" value="1" required> Confirm delete</label>
        <button type="submit" class="btn-inline btn-danger-sm">Delete group</button>
      </div>
    </form>
    {{end}}
  </details>
{{end}}
{{end}}
</main>
{{if .Admin.OneTimeLink}}
<script nonce="{{.CSPNonce}}">
(function(){var b=document.querySelector('[data-copy-target]');if(b&&navigator.clipboard){b.hidden=false;b.addEventListener('click',function(){var el=document.getElementById(b.dataset.copyTarget);if(el){navigator.clipboard.writeText(el.value).then(function(){b.textContent='Copied';});}});}})();
</script>
{{end}}
{{if and .Admin.PendingAction .Admin.PendingAction.ReadyToResume}}
<script nonce="{{.CSPNonce}}">
(function(){var f=document.getElementById("resume-pending-form");if(f){f.submit();}})();
</script>
{{end}}
{{if and .Passkeys .AllowedMethods.Passkey (or (not .ReAuthFresh) .Admin.PendingAction)}}
<script nonce="{{.CSPNonce}}">
(function(){
  var btn=document.getElementById("passkey-reauth-btn");
  var errBox=document.getElementById("passkey-reauth-err");
  if(!btn)return;
  function showErr(m){if(!errBox)return;errBox.textContent=m||"Passkey verification failed.";errBox.hidden=false;}
  function b64uToBuf(s){var p=s.replace(/-/g,"+").replace(/_/g,"/");while(p.length%4)p+="=";var b=atob(p),o=new Uint8Array(b.length);for(var i=0;i<b.length;i++)o[i]=b.charCodeAt(i);return o;}
  function bufToB64u(buf){var bs=new Uint8Array(buf),s="";for(var i=0;i<bs.length;i++)s+=String.fromCharCode(bs[i]);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");}
  if(!window.PublicKeyCredential||!navigator.credentials||!navigator.credentials.get){btn.disabled=true;return;}
  btn.addEventListener("click",function(){
    if(errBox){errBox.hidden=true;errBox.textContent="";}
    btn.disabled=true;
    var csrf=btn.dataset.csrf||"";
    fetch(btn.dataset.begin,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-Halo-CSRF":csrf},body:"{}"})
      .then(function(r){return r.json().catch(function(){return {};}).then(function(b){if(!r.ok)throw new Error((b&&b.error)||"Could not start verification.");return b;});})
      .then(function(o){var pk=o.publicKey;pk.challenge=b64uToBuf(pk.challenge);if(Array.isArray(pk.allowCredentials)){pk.allowCredentials=pk.allowCredentials.map(function(c){return Object.assign({},c,{id:b64uToBuf(c.id)});});}return navigator.credentials.get({publicKey:pk});})
      .then(function(cred){
        if(!cred||!cred.response)throw new Error("Verification cancelled.");
        var payload={id:cred.id,rawId:bufToB64u(cred.rawId),type:cred.type,response:{authenticatorData:bufToB64u(cred.response.authenticatorData),clientDataJSON:bufToB64u(cred.response.clientDataJSON),signature:bufToB64u(cred.response.signature)}};
        if(cred.response.userHandle&&cred.response.userHandle.byteLength){payload.response.userHandle=bufToB64u(cred.response.userHandle);}
        return fetch(btn.dataset.finish,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-Halo-CSRF":csrf},body:JSON.stringify(payload)});
      })
      .then(function(r){return r.json().catch(function(){return {};}).then(function(b){if(!r.ok)throw new Error((b&&b.error)||"Verification failed.");var rf=document.getElementById("resume-pending-form");if(rf){rf.submit();}else{window.location.reload();}});})
      .catch(function(e){showErr(e&&e.name==="NotAllowedError"?"Passkey verification was cancelled or timed out.":(e&&e.message));btn.disabled=false;});
  });
})();
</script>
{{end}}
{{end}}` + oidcPageShellEnd,
}

const emailShellStart = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px;background:#f8fafc;color:#0f172a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.5;">
<div style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:28px;">
{{if .LogoURL}}<div style="margin-bottom:16px;"><img src="{{.LogoURL}}" alt="{{.BrandName}}" style="height:28px;width:auto;"></div>{{end}}
<div style="font-size:15px;font-weight:600;margin-bottom:12px;">{{.BrandName}}</div>`

const emailShellEnd = `{{if .SupportURL}}<p style="margin-top:24px;font-size:12px;color:#64748b;">Need help? <a href="{{.SupportURL}}" style="color:{{.AccentColor}};">Contact support</a>.</p>{{end}}
</div></body></html>`

var defaultEmailSubjectTemplates = map[string]string{
	"invite":              `You're invited to {{.BrandName}}`,
	"verify":              `Verify your email for {{.BrandName}}`,
	"reset":               `Reset your {{.BrandName}} password`,
	"magic_link":          `Your sign-in link for {{.BrandName}}`,
	"email_change_verify": `Confirm your new email address for {{.BrandName}}`,
	"security_alert":      `Security notice for your {{.BrandName}} account`,
}

var defaultEmailHTMLTemplates = map[string]string{
	"invite": emailShellStart + `
<p>You have been invited to create an account on <strong>{{.BrandName}}</strong>.</p>
<p style="margin:24px 0;"><a href="{{.ActionURL}}" style="display:inline-block;padding:10px 18px;background:{{.AccentColor}};color:#ffffff;text-decoration:none;border-radius:8px;font-weight:500;">Accept invitation</a></p>
{{if .ExpiresIn}}<p style="font-size:13px;color:#475569;">This invitation expires in {{.ExpiresIn}}.</p>{{end}}
` + emailShellEnd,

	"verify": emailShellStart + `
<p>Confirm your email address to complete setting up your account on <strong>{{.BrandName}}</strong>.</p>
<p style="margin:24px 0;"><a href="{{.ActionURL}}" style="display:inline-block;padding:10px 18px;background:{{.AccentColor}};color:#ffffff;text-decoration:none;border-radius:8px;font-weight:500;">Verify email address</a></p>
{{if .ExpiresIn}}<p style="font-size:13px;color:#475569;">This link expires in {{.ExpiresIn}}.</p>{{end}}
` + emailShellEnd,

	"reset": emailShellStart + `
<p>We received a request to reset the password for your <strong>{{.BrandName}}</strong> account.</p>
<p style="margin:24px 0;"><a href="{{.ActionURL}}" style="display:inline-block;padding:10px 18px;background:{{.AccentColor}};color:#ffffff;text-decoration:none;border-radius:8px;font-weight:500;">Reset password</a></p>
{{if .ExpiresIn}}<p style="font-size:13px;color:#475569;">This link expires in {{.ExpiresIn}}. If you did not request this, you can safely ignore this email.</p>{{end}}
` + emailShellEnd,

	"magic_link": emailShellStart + `
<p>Use the one-time link below to sign in to <strong>{{.BrandName}}</strong>.</p>
<p style="margin:24px 0;"><a href="{{.ActionURL}}" style="display:inline-block;padding:10px 18px;background:{{.AccentColor}};color:#ffffff;text-decoration:none;border-radius:8px;font-weight:500;">Sign in</a></p>
{{if .ExpiresIn}}<p style="font-size:13px;color:#475569;">This link expires in {{.ExpiresIn}} and can only be used once.</p>{{end}}
` + emailShellEnd,

	"email_change_verify": emailShellStart + `
<p>Confirm this email address to finish updating your <strong>{{.BrandName}}</strong> account.</p>
<p style="margin:24px 0;"><a href="{{.ActionURL}}" style="display:inline-block;padding:10px 18px;background:{{.AccentColor}};color:#ffffff;text-decoration:none;border-radius:8px;font-weight:500;">Confirm email change</a></p>
{{if .ExpiresIn}}<p style="font-size:13px;color:#475569;">This link expires in {{.ExpiresIn}}.</p>{{end}}
` + emailShellEnd,

	"security_alert": emailShellStart + `
<p>A security-sensitive change occurred on your <strong>{{.BrandName}}</strong> account{{if .Username}} ({{.Username}}){{end}}.</p>
<ul style="font-size:14px;color:#334155;">
  {{if .OccurredAt}}<li>Time: {{.OccurredAt}}</li>{{end}}
  {{if .IPAddress}}<li>IP address: {{.IPAddress}}</li>{{end}}
  {{if .UserAgent}}<li>Device: {{.UserAgent}}</li>{{end}}
</ul>
<p style="font-size:13px;color:#475569;">If this was not you, sign out of all devices and change your password immediately.</p>
` + emailShellEnd,
}

var defaultEmailTextTemplates = map[string]string{
	"invite": `You have been invited to join {{.BrandName}}.

Accept your invitation:
{{.ActionURL}}
{{if .ExpiresIn}}
This invitation expires in {{.ExpiresIn}}.
{{end}}`,

	"verify": `Confirm your email address for {{.BrandName}}:
{{.ActionURL}}
{{if .ExpiresIn}}
This link expires in {{.ExpiresIn}}.
{{end}}`,

	"reset": `A password reset was requested for your {{.BrandName}} account.

Reset your password:
{{.ActionURL}}
{{if .ExpiresIn}}
This link expires in {{.ExpiresIn}}. If you did not request this, ignore this email.
{{end}}`,

	"magic_link": `Sign in to {{.BrandName}} using this one-time link:
{{.ActionURL}}
{{if .ExpiresIn}}
This link expires in {{.ExpiresIn}} and can only be used once.
{{end}}`,

	"email_change_verify": `Confirm your new email address for {{.BrandName}}:
{{.ActionURL}}
{{if .ExpiresIn}}
This link expires in {{.ExpiresIn}}.
{{end}}`,

	"security_alert": `Security notice for your {{.BrandName}} account{{if .Username}} ({{.Username}}){{end}}.
{{if .OccurredAt}}Time: {{.OccurredAt}}
{{end}}{{if .IPAddress}}IP address: {{.IPAddress}}
{{end}}{{if .UserAgent}}Device: {{.UserAgent}}
{{end}}
If this was not you, sign out of all devices and change your password immediately.`,
}
