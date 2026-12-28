package halo

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"unicode"

	"github.com/prometheus/client_golang/prometheus"
)

// Standard Halo AAA security and account audit event identifiers.
const (
	AuditEventLogin                = "halo.login"
	AuditEventLogout               = "halo.logout"
	AuditEventSignup               = "halo.signup"
	AuditEventReset                = "halo.password_reset"
	AuditEventMagic                = "halo.magic_link"
	AuditEventEmailChange          = "halo.email_change"
	AuditEventPasswordChange       = "halo.password_change"
	AuditEventProfileUpdate        = "halo.profile_update"
	AuditEventLoginMethods         = "halo.login_methods_update"
	AuditEventPasskeyRegister      = "halo.passkey_register"
	AuditEventPasskeyLogin         = "halo.passkey_login"
	AuditEventPasskeyRename        = "halo.passkey_rename"
	AuditEventPasskeyRemove        = "halo.passkey_remove"
	AuditEventPasskeyClone         = "halo.passkey_clone_alert"
	AuditEventTOTPEnroll           = "halo.totp_enroll"
	AuditEventTOTPDisable          = "halo.totp_disable"
	AuditEventRecoveryRegen        = "halo.recovery_codes_regenerated"
	AuditEventMFAVerify            = "halo.mfa_verify"
	AuditEventRevokeSessions       = "halo.sessions_revoked"
	AuditEventDeviceLoginApproved  = "halo.device_login_approved"
	AuditEventDeviceLoginClaimed   = "halo.device_login_claimed"
	AuditEventDeviceReAuthApproved = "halo.device_reauth_approved"
	AuditEventDeviceReAuthClaimed  = "halo.device_reauth_claimed"
	AuditEventDeviceApprovalDenied = "halo.device_approval_denied"
	AuditEventWebAuthnReAuth       = "halo.webauthn_reauth"
	AuditEventPasswordReAuth       = "halo.password_reauth"
)

const maxAuditDetailLen = 256

// Metrics holds Prometheus counters for Halo AAA and Shield v2 subsystems.
type Metrics struct {
	AuthTotal        *prometheus.CounterVec
	EmailTotal       *prometheus.CounterVec
	PrivacyPassTotal *prometheus.CounterVec
	FormGateTotal    *prometheus.CounterVec
}

// NewMetrics constructs and safely registers Halo AAA + Shield v2 Prometheus
// counters on reg (defaulting to prometheus.DefaultRegisterer). If any counter
// is already registered on reg, the existing collector is reused instead of panicking.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	return &Metrics{
		AuthTotal: registerOrReuseCounterVec(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "flaron_halo_auth_total",
			Help: "Total Halo AAA authentication attempts by realm, method, and outcome.",
		}, []string{"realm", "method", "outcome"})),
		EmailTotal: registerOrReuseCounterVec(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "flaron_halo_email_total",
			Help: "Total Halo transactional email sends by provider, template, and outcome.",
		}, []string{"provider", "template", "outcome"})),
		PrivacyPassTotal: registerOrReuseCounterVec(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "flaron_shield_privacypass_total",
			Help: "Total Shield Privacy Pass (RFC 9578) operations by role and outcome.",
		}, []string{"role", "outcome"})),
		FormGateTotal: registerOrReuseCounterVec(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "flaron_shield_formgate_total",
			Help: "Total Shield Form-Gate evaluations by mode and outcome.",
		}, []string{"mode", "outcome"})),
	}
}

func registerOrReuseCounterVec(reg prometheus.Registerer, cv *prometheus.CounterVec) *prometheus.CounterVec {
	if err := reg.Register(cv); err != nil {
		var are prometheus.AlreadyRegisteredError
		if errors.As(err, &are) {
			if existing, ok := are.ExistingCollector.(*prometheus.CounterVec); ok {
				return existing
			}
		}
	}
	return cv
}

var (
	defaultMetricsOnce sync.Once
	defaultMetricsInst *Metrics
)

// DefaultMetrics returns the process-wide Halo AAA & Shield v2 Prometheus counters.
func DefaultMetrics() *Metrics {
	defaultMetricsOnce.Do(func() {
		defaultMetricsInst = NewMetrics(prometheus.DefaultRegisterer)
	})
	return defaultMetricsInst
}

// RecordAuthMetric increments flaron_halo_auth_total{realm,method,outcome}.
func RecordAuthMetric(realm, method, outcome string) {
	m := DefaultMetrics()
	if m != nil && m.AuthTotal != nil {
		m.AuthTotal.WithLabelValues(
			sanitizeMetricLabel(realm),
			sanitizeMetricLabel(method),
			sanitizeMetricLabel(outcome),
		).Inc()
	}
}

// RecordEmailMetric increments flaron_halo_email_total{provider,template,outcome}.
func RecordEmailMetric(provider, template, outcome string) {
	m := DefaultMetrics()
	if m != nil && m.EmailTotal != nil {
		m.EmailTotal.WithLabelValues(
			sanitizeMetricLabel(provider),
			sanitizeMetricLabel(template),
			sanitizeMetricLabel(outcome),
		).Inc()
	}
}

// RecordPrivacyPassMetric increments flaron_shield_privacypass_total{role,outcome}.
func RecordPrivacyPassMetric(role, outcome string) {
	m := DefaultMetrics()
	if m != nil && m.PrivacyPassTotal != nil {
		m.PrivacyPassTotal.WithLabelValues(
			sanitizeMetricLabel(role),
			sanitizeMetricLabel(outcome),
		).Inc()
	}
}

// RecordFormGateMetric increments flaron_shield_formgate_total{mode,outcome}.
func RecordFormGateMetric(mode, outcome string) {
	m := DefaultMetrics()
	if m != nil && m.FormGateTotal != nil {
		m.FormGateTotal.WithLabelValues(
			sanitizeMetricLabel(mode),
			sanitizeMetricLabel(outcome),
		).Inc()
	}
}

func sanitizeMetricLabel(v string) string {
	v = sanitizeAuditField(v, 64)
	if v == "" {
		return "unknown"
	}
	return v
}

// EmitAudit records a sanitized Halo security/account audit event through m's
// configured AuditRecorderFunc. Raw secrets, tokens, and control characters are
// never emitted.
func EmitAudit(m *Middleware, r *http.Request, rc *RouteContext, event, outcome, detail string) {
	if m == nil {
		return
	}
	ev := AuditEvent{
		Timestamp: m.Now().UTC(),
		Event:     sanitizeAuditField(event, 128),
		Outcome:   sanitizeAuditField(outcome, 64),
		Detail:    sanitizeAuditField(detail, maxAuditDetailLen),
	}
	if rc != nil {
		ev.Domain = sanitizeAuditField(rc.Host, 255)
		if rc.Realm != nil {
			ev.RealmID = sanitizeAuditField(rc.Realm.Id, 128)
		} else if rc.Config != nil {
			ev.RealmID = sanitizeAuditField(rc.Config.RealmId, 128)
		}
		if rc.User != nil {
			ev.UserID = sanitizeAuditField(rc.User.Id, 128)
			ev.Username = sanitizeAuditField(rc.User.Username, 255)
			ev.Email = sanitizeAuditField(rc.User.Email, 255)
		} else if rc.LegacyUser != "" {
			ev.Username = sanitizeAuditField(rc.LegacyUser, 255)
		}
	}
	if r != nil {
		ev.IPAddress = sanitizeAuditField(loginClientIP(r), 64)
		ev.UserAgent = sanitizeAuditField(r.UserAgent(), maxAuditDetailLen)
	}
	m.RecordAudit(ev)
}

// NewSanitizingAuditRecorder wraps next to normalize timestamps and strip control
// characters, Unicode line separators, and oversized fields across every string field
// before persisting audit events.
func NewSanitizingAuditRecorder(next AuditRecorderFunc) AuditRecorderFunc {
	if next == nil {
		return nil
	}
	return func(ev AuditEvent) {
		ev.Event = sanitizeAuditField(ev.Event, 128)
		ev.RealmID = sanitizeAuditField(ev.RealmID, 128)
		ev.Domain = sanitizeAuditField(ev.Domain, 255)
		ev.UserID = sanitizeAuditField(ev.UserID, 128)
		ev.Username = sanitizeAuditField(ev.Username, 255)
		ev.Email = sanitizeAuditField(ev.Email, 255)
		ev.IPAddress = sanitizeAuditField(ev.IPAddress, 64)
		ev.UserAgent = sanitizeAuditField(ev.UserAgent, maxAuditDetailLen)
		ev.Outcome = sanitizeAuditField(ev.Outcome, 64)
		ev.Detail = sanitizeAuditField(ev.Detail, maxAuditDetailLen)
		next(ev)
	}
}

// sanitizeAuditField strips ASCII/C1 control characters and Unicode line/paragraph
// separators (U+2028/U+2029) and truncates safely on UTF-8 rune boundaries.
func sanitizeAuditField(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" || maxRunes <= 0 {
		return ""
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			break
		}
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
			count++
		case unicode.IsControl(r) || r == '\u2028' || r == '\u2029':
			continue
		default:
			b.WriteRune(r)
			count++
		}
	}
	return strings.TrimSpace(b.String())
}
