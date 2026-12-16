package analytics

import (
	"context"
	"net/http"
	"strings"
	"sync"
)

// ShieldSignal carries structured bot/shield telemetry recorded by internal/shield
// onto the request's SignalSink.
type ShieldSignal struct {
	Action          string // "drop", "ratelimit", "challenge", "pow_passed", "pow_failed", "auth_bypass", "pass"
	Reason          string
	RuleID          string
	HeadlessScore   int
	HeadlessSignals []string
	PoWSolveMs      int64
}

type signalSinkCtxKey struct{}

// SignalSink collects explicit security and geo signals from downstream
// middlewares (WAF, Shield, GeoIP) during a request without guessing from HTTP
// status codes.
type SignalSink struct {
	mu              sync.Mutex
	wafBlocked      bool
	wafRuleID       string
	shieldAction    string
	shieldReason    string
	shieldRuleID    string
	headlessScore   int
	headlessSignals []string
	powSolveMs      int64
	country         string
	asn             string
	asnOrg          string
}

// WithSignalSink attaches a SignalSink to r's context (reusing an existing one
// if already present) and returns the updated request and sink.
func WithSignalSink(r *http.Request) (*http.Request, *SignalSink) {
	if r == nil {
		return nil, &SignalSink{}
	}
	if existing, ok := r.Context().Value(signalSinkCtxKey{}).(*SignalSink); ok && existing != nil {
		return r, existing
	}
	sink := &SignalSink{}
	return r.WithContext(context.WithValue(r.Context(), signalSinkCtxKey{}, sink)), sink
}

func sinkFromRequest(r *http.Request) *SignalSink {
	if r == nil {
		return nil
	}
	s, _ := r.Context().Value(signalSinkCtxKey{}).(*SignalSink)
	return s
}

// MarkWAFBlocked records that the WAF explicitly blocked this request.
// Replaces the legacy statusCode == 403 heuristic.
func MarkWAFBlocked(r *http.Request) {
	s := sinkFromRequest(r)
	if s == nil {
		return
	}
	s.mu.Lock()
	s.wafBlocked = true
	s.mu.Unlock()
}

// MarkWAFBlockedWithRule records a WAF block along with the triggering rule ID.
func MarkWAFBlockedWithRule(r *http.Request, ruleID string) {
	s := sinkFromRequest(r)
	if s == nil {
		return
	}
	s.mu.Lock()
	s.wafBlocked = true
	if ruleID != "" {
		s.wafRuleID = ruleID
	}
	s.mu.Unlock()
}

// RecordShield records Shield decision & headless/PoW telemetry on the request.
func RecordShield(r *http.Request, sig ShieldSignal) {
	s := sinkFromRequest(r)
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sig.Action != "" {
		s.shieldAction = sig.Action
	}
	if sig.Reason != "" {
		s.shieldReason = sig.Reason
	}
	if sig.RuleID != "" {
		s.shieldRuleID = sig.RuleID
	}
	if sig.HeadlessScore > s.headlessScore {
		s.headlessScore = sig.HeadlessScore
	}
	if len(sig.HeadlessSignals) > 0 {
		s.headlessSignals = appendUniqueStrings(s.headlessSignals, sig.HeadlessSignals)
	}
	if sig.PoWSolveMs > 0 {
		s.powSolveMs = sig.PoWSolveMs
	}
}

// SetClientGeo records resolved country, ASN code (e.g. "AS13335"), and ASN org
// name on the request's SignalSink.
func SetClientGeo(r *http.Request, country, asn, org string) {
	s := sinkFromRequest(r)
	if s == nil {
		return
	}
	s.mu.Lock()
	if country != "" {
		s.country = strings.ToUpper(strings.TrimSpace(country))
	}
	if asn != "" {
		s.asn = strings.ToUpper(strings.TrimSpace(asn))
	}
	if org != "" {
		s.asnOrg = strings.TrimSpace(org)
	}
	s.mu.Unlock()
}

// ClientGeoFromRequest reads any previously attached geo/ASN metadata from r.
func ClientGeoFromRequest(r *http.Request) (country, asn, org string) {
	s := sinkFromRequest(r)
	if s == nil {
		return "", "", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.country, s.asn, s.asnOrg
}

type sinkSnapshot struct {
	wafBlocked      bool
	wafRuleID       string
	shieldAction    string
	shieldReason    string
	shieldRuleID    string
	headlessScore   int
	headlessSignals []string
	powSolveMs      int64
	country         string
	asn             string
	asnOrg          string
}

func (s *SignalSink) snapshot() sinkSnapshot {
	if s == nil {
		return sinkSnapshot{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var hs []string
	if len(s.headlessSignals) > 0 {
		hs = make([]string, len(s.headlessSignals))
		copy(hs, s.headlessSignals)
	}
	return sinkSnapshot{
		wafBlocked:      s.wafBlocked,
		wafRuleID:       s.wafRuleID,
		shieldAction:    s.shieldAction,
		shieldReason:    s.shieldReason,
		shieldRuleID:    s.shieldRuleID,
		headlessScore:   s.headlessScore,
		headlessSignals: hs,
		powSolveMs:      s.powSolveMs,
		country:         s.country,
		asn:             s.asn,
		asnOrg:          s.asnOrg,
	}
}

func appendUniqueStrings(dst, src []string) []string {
	for _, s := range src {
		if s == "" {
			continue
		}
		found := false
		for _, ex := range dst {
			if ex == s {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, s)
		}
	}
	return dst
}
