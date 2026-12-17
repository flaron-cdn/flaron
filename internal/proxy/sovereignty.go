package proxy

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"

	"github.com/flaron-cdn/flaron/internal/config"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
)

const headerSovereignty = "X-Flaron-Sovereignty"

// SovereigntyChecker evaluates effective edge sovereignty policies for domains
// and edge nodes. *config.Store satisfies this interface directly.
type SovereigntyChecker interface {
	ResolveEffectiveSovereignty(domainName string) config.EffectiveSovereignty
	IsNodeIDCompliantForDomain(domainName, nodeID string) (bool, config.EffectiveSovereignty)
}

// SovereigntyMiddleware is an outermost HTTP/HTTPS/WebSocket guard that blocks
// requests on excluded edge nodes BEFORE RAM cache, Comet, WAF, Shield, Aurora,
// or Origin proxying execute. Excluded nodes return the policy's configured
// BlockedHTTPStatus (default 451 Unavailable For Legal Reasons).
func SovereigntyMiddleware(checker SovereigntyChecker, localNodeID string, next http.Handler) http.Handler {
	if checker == nil || strings.TrimSpace(localNodeID) == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if enforceSovereigntyHTTP(w, r, checker, localNodeID) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func enforceSovereigntyHTTP(w http.ResponseWriter, r *http.Request, checker SovereigntyChecker, localNodeID string) bool {
	if checker == nil || strings.TrimSpace(localNodeID) == "" {
		return false
	}
	host := myhttp.NormalizeHost(r.Host)
	if host == "" || strings.EqualFold(host, healthEdgeInternalHost) {
		return false
	}
	eff := checker.ResolveEffectiveSovereignty(host)
	if !eff.IsRestricted() {
		return false
	}
	allowed, _ := checker.IsNodeIDCompliantForDomain(host, localNodeID)
	if allowed {
		return false
	}
	status := eff.BlockedHTTPStatus()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set(headerSovereignty, "excluded-edge")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(http.StatusText(status) + "\n"))
	return true
}

// SovereigntyCertProvider wraps a CertProvider to reject TLS handshakes on
// excluded PoPs with tls: unrecognized_name before searching certstore whenever
// strict_cert_residency is active for the SNI hostname.
func SovereigntyCertProvider(inner CertProvider, checker SovereigntyChecker, localNodeID string) CertProvider {
	if inner == nil || checker == nil || strings.TrimSpace(localNodeID) == "" {
		return inner
	}
	return &sovereigntyCertProvider{
		inner:       inner,
		checker:     checker,
		localNodeID: localNodeID,
	}
}

type sovereigntyCertProvider struct {
	inner       CertProvider
	checker     SovereigntyChecker
	localNodeID string
}

func (p *sovereigntyCertProvider) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello != nil {
		sni := myhttp.NormalizeHost(hello.ServerName)
		if sni != "" {
			eff := p.checker.ResolveEffectiveSovereignty(sni)
			if eff.StrictCertResidency() {
				if allowed, _ := p.checker.IsNodeIDCompliantForDomain(sni, p.localNodeID); !allowed {
					return nil, fmt.Errorf("tls: unrecognized_name (%s excluded by edge sovereignty policy)", sni)
				}
			}
		}
	}
	return p.inner.GetCertificate(hello)
}
