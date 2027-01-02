package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/aurora"
	"github.com/flaron-cdn/flaron/internal/cache"
	"github.com/flaron-cdn/flaron/internal/certimport"
	"github.com/flaron-cdn/flaron/internal/certstore"
	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/comet"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/corona"
	"github.com/flaron-cdn/flaron/internal/cors"
	"github.com/flaron-cdn/flaron/internal/dns"
	"github.com/flaron-cdn/flaron/internal/fetchproxy"
	"github.com/flaron-cdn/flaron/internal/health"
	myhttp "github.com/flaron-cdn/flaron/internal/httputil"
	"github.com/flaron-cdn/flaron/internal/probe"
	"github.com/flaron-cdn/flaron/internal/proxy"
	"github.com/flaron-cdn/flaron/internal/rum"
	"github.com/flaron-cdn/flaron/internal/shield"
	"github.com/flaron-cdn/flaron/internal/waf"
	"github.com/hashicorp/raft"
)

// proxyDomainStore adapts config.Store to proxy.DomainStore.
type proxyDomainStore struct {
	store                   *config.Store
	originTLSInsecureVerify bool
	ipv6EgressCapable       *atomic.Bool
}

func (s *proxyDomainStore) canUseIPv6() bool {
	if s.ipv6EgressCapable == nil {
		return true
	}
	return s.ipv6EgressCapable.Load()
}

// resolveOriginPreferIPv6 resolves effective IPv6 preference across the node
// capability gate, per-origin TriState override, and per-domain legacy boolean.
func resolveOriginPreferIPv6(originPref pb.TriState, domainPref bool, nodeCapable bool) bool {
	if !nodeCapable {
		return false
	}
	switch originPref {
	case pb.TriState_TRI_STATE_ENABLED:
		return true
	case pb.TriState_TRI_STATE_DISABLED:
		return false
	default:
		return domainPref
	}
}

func (s *proxyDomainStore) LookupDomain(host string) (*proxy.DomainInfo, bool) {
	dc, ok := s.store.GetDomain(host)
	if !ok {
		return nil, false
	}

	info := &proxy.DomainInfo{
		Domain:                      dc.Domain,
		MaxBodyBytes:                dc.MaxBodyBytes,
		IPv6Preferred:               dc.Ipv6Preferred,
		RedirectTo:                  dc.RedirectTo,
		RedirectStatus:              int(dc.RedirectStatus),
		Wildcard:                    dc.Wildcard,
		Websocket:                   dc.Websocket,
		OriginTLSInsecureSkipVerify: s.originTLSInsecureVerify,
		ProxyTimeout:                time.Duration(dc.ProxyTimeoutSeconds) * time.Second,
		SecurityHeaders:             dc.SecurityHeaders,
		OriginName:                  dc.Origin,
		ACMEHTTP01Passthrough:       dc.AcmeHttp01Passthrough,
		ACMEHTTP01Port:              dc.AcmeHttp01Port,
	}

	// Resolve the origin server address and per-origin transport settings from the store.
	origin, originOk := s.store.GetOrigin(dc.Origin)
	if originOk {
		preferV6 := resolveOriginPreferIPv6(origin.Ipv6Preferred, dc.Ipv6Preferred, s.canUseIPv6())
		info.IPv6Preferred = preferV6
		info.OriginAddr = selectOriginAddr(origin, preferV6)
		info.OriginPort = origin.Port
		info.OriginTLS = origin.Tls
		info.OriginSNI = origin.SniHostname
		info.OriginTLSVerifyMode = origin.TlsVerifyMode
		info.OriginCATrustPolicy = origin.CaTrustPolicy
		info.OriginTrustedCAIDs = append([]string(nil), origin.TrustedCaIds...)
		info.OriginDialTimeout = time.Duration(origin.DialTimeoutSeconds) * time.Second
		info.OriginTLSHandshakeTimeout = time.Duration(origin.TlsHandshakeTimeoutSeconds) * time.Second
		info.OriginResponseHeaderTimeout = time.Duration(origin.ResponseHeaderTimeoutSeconds) * time.Second
		info.OriginIdleConnTimeout = time.Duration(origin.IdleConnTimeoutSeconds) * time.Second
		info.OriginMaxIdleConnsPerHost = int(origin.MaxIdleConnsPerHost)
		info.OriginHTTPProtocol = origin.HttpProtocol
		info.OriginMaxBodyBytes = origin.MaxBodyBytes
		info.OriginName = origin.Name
		info.OriginMTLSMode = origin.MtlsMode
		info.OriginTunnelEnabled = origin.TunnelEnabled
		if origin.AcmeHttp01Passthrough {
			info.ACMEHTTP01Passthrough = true
		}
		if info.ACMEHTTP01Port <= 0 && origin.AcmeHttp01Port > 0 {
			info.ACMEHTTP01Port = origin.AcmeHttp01Port
		}
	} else if dc.Origin != "" {
		info.OriginAddr = dc.Origin
		info.OriginPort = 80
	}

	for _, ep := range dc.ExtraPorts {
		info.ExtraPorts = append(info.ExtraPorts, proxy.PortMapping{
			Port:       ep.Port,
			OriginPort: ep.OriginPort,
			Protocol:   ep.Protocol,
		})
	}

	return info, true
}

// LookupOrigin resolves a named origin server for Aurora's origin://<name>
// route target. Returns ok=false for unknown names so the proxy can 502
// instead of silently routing to the domain default.
func (s *proxyDomainStore) LookupOrigin(name string) (*proxy.OriginInfo, bool) {
	origin, ok := s.store.GetOrigin(name)
	if !ok {
		return nil, false
	}
	preferV6 := resolveOriginPreferIPv6(origin.Ipv6Preferred, false, s.canUseIPv6())
	return &proxy.OriginInfo{
		Addr:                  selectOriginAddr(origin, preferV6),
		Port:                  origin.Port,
		TLS:                   origin.Tls,
		SNI:                   origin.SniHostname,
		TLSInsecureSkipVerify: s.originTLSInsecureVerify,
		TLSVerifyMode:         origin.TlsVerifyMode,
		CATrustPolicy:         origin.CaTrustPolicy,
		TrustedCAIDs:          append([]string(nil), origin.TrustedCaIds...),
		DialTimeout:           time.Duration(origin.DialTimeoutSeconds) * time.Second,
		TLSHandshakeTimeout:   time.Duration(origin.TlsHandshakeTimeoutSeconds) * time.Second,
		ResponseHeaderTimeout: time.Duration(origin.ResponseHeaderTimeoutSeconds) * time.Second,
		IdleConnTimeout:       time.Duration(origin.IdleConnTimeoutSeconds) * time.Second,
		MaxIdleConnsPerHost:   int(origin.MaxIdleConnsPerHost),
		HTTPProtocol:          origin.HttpProtocol,
		MaxBodyBytes:          origin.MaxBodyBytes,
		Name:                  origin.Name,
		MTLSMode:              origin.MtlsMode,
		TunnelEnabled:         origin.TunnelEnabled,
	}, true
}

// selectOriginAddr picks the best address from an origin. When IPv6 is
// preferred and IPv6 addresses are available, the first IPv6 address is
// returned. Otherwise falls back to IPv4 addresses, then the legacy
// single-address field.
func selectOriginAddr(o *pb.OriginServer, preferIPv6 bool) string {
	if preferIPv6 && len(o.Ipv6Addresses) > 0 {
		return o.Ipv6Addresses[0]
	}
	if len(o.Ipv4Addresses) > 0 {
		return o.Ipv4Addresses[0]
	}
	if len(o.Ipv6Addresses) > 0 {
		return o.Ipv6Addresses[0]
	}
	return o.Address
}

// proxyCertProvider adapts certstore.Store to proxy.CertProvider and enforces
// strict TLS certificate residency at the TLS ClientHello SNI layer.
type proxyCertProvider struct {
	store       *certstore.Store
	cfgStore    *config.Store
	localNodeID string
}

func (p *proxyCertProvider) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if p.cfgStore != nil && p.localNodeID != "" && hello != nil && hello.ServerName != "" {
		if eff := p.cfgStore.ResolveEffectiveSovereignty(hello.ServerName); eff.StrictCertResidency() {
			if allowed, _ := p.cfgStore.IsNodeIDCompliantForDomain(hello.ServerName, p.localNodeID); !allowed {
				return nil, fmt.Errorf("tls: unrecognized_name")
			}
		}
	}
	return p.store.GetTLSCertificate(hello.ServerName)
}

// nodeRaftChecker adapts cluster.Node to health.RaftChecker.
type nodeRaftChecker struct {
	node *cluster.Node
}

func (n *nodeRaftChecker) RaftState() string { return n.node.RaftState() }
func (n *nodeRaftChecker) IsLeader() bool    { return n.node.IsLeader() }

// storeCertChecker adapts config.Store to health.CertChecker.
type storeCertChecker struct {
	store *config.Store
}

func (c *storeCertChecker) CertStatuses() []health.CertStatus {
	metas := c.store.ListCertMeta()
	statuses := make([]health.CertStatus, 0, len(metas))
	for _, m := range metas {
		if m.NotAfter == nil {
			continue
		}
		expiry := m.NotAfter.AsTime()
		days := int(math.Floor(time.Until(expiry).Hours() / 24))
		statuses = append(statuses, health.CertStatus{
			Domain:          m.Domain,
			ExpiresAt:       expiry,
			DaysUntilExpiry: days,
			Warning:         days <= 14,
		})
	}
	return statuses
}

// healthCheckerUpstream adapts proxy.HealthChecker to health.UpstreamChecker.
type healthCheckerUpstream struct {
	checker *proxy.HealthChecker
}

func (h *healthCheckerUpstream) UpstreamStatuses() map[string]bool {
	return h.checker.Statuses()
}

// dnsEdgeHealthAdapter adapts proxy.HealthChecker, store draining flags, and
// Plasma gossip peer liveness to dns.EdgeHealthProvider.
type dnsEdgeHealthAdapter struct {
	checker *proxy.HealthChecker
	enabled *atomic.Bool
	store   *config.Store
	gossip  *cluster.Gossip
}

func (d *dnsEdgeHealthAdapter) IsEdgeHealthy(ip string) bool {
	if d.store != nil {
		var live map[string]bool
		if d.gossip != nil {
			live = d.gossip.LiveNodeIDs()
		}
		for _, n := range d.store.ListEdgeNodes() {
			if n == nil {
				continue
			}
			if n.PublicIp == ip || n.PublicIpv6 == ip {
				if n.Draining {
					return false
				}
				if len(live) >= 2 && !live[n.Id] {
					return false
				}
				break
			}
		}
	}
	if d.enabled != nil && !d.enabled.Load() {
		return true
	}
	if d.checker == nil {
		return true
	}
	return d.checker.IsHealthy(ip)
}

// raftPeerLister derives peer addresses from the Raft configuration.
type raftPeerLister struct {
	node *cluster.Node
}

func (r *raftPeerLister) PeerAddresses() []string {
	return r.node.PeerAddresses()
}

func (r *raftPeerLister) PeerEndpoints() []acme.PeerEndpoint {
	peers := r.node.PeerInternalAddresses()
	out := make([]acme.PeerEndpoint, 0, len(peers))
	for id, addr := range peers {
		out = append(out, acme.PeerEndpoint{NodeID: id, Address: addr})
	}
	return out
}

// storeCertSovereigntyChecker adapts config.Store to acme.SovereigntyPolicyChecker.
type storeCertSovereigntyChecker struct {
	store *config.Store
}

func (c *storeCertSovereigntyChecker) StrictCertResidency(domain string) bool {
	if c == nil || c.store == nil {
		return false
	}
	return c.store.ResolveEffectiveSovereignty(domain).StrictCertResidency()
}

func (c *storeCertSovereigntyChecker) AllowsCertNode(domain, nodeID string) bool {
	if c == nil || c.store == nil {
		return true
	}
	allowed, _ := c.store.IsNodeIDCompliantForDomain(domain, nodeID)
	return allowed
}

// uiRaftReader adapts cluster.Node to admin.RaftReader for the dashboard UI.
type uiRaftReader struct {
	node *cluster.Node
}

func (u *uiRaftReader) LocalID() string   { return u.node.LocalID() }
func (u *uiRaftReader) RaftState() string { return u.node.RaftState() }
func (u *uiRaftReader) IsLeader() bool    { return u.node.IsLeader() }

func (u *uiRaftReader) LeaderID() string { return u.node.LeaderID() }
func (u *uiRaftReader) RaftTerm() uint64 { return u.node.RaftTerm() }
func (u *uiRaftReader) VoterCount() int  { return u.node.VoterCount() }

// storeDomainLister adapts config.Store to acme.DomainLister.
type storeDomainLister struct {
	store *config.Store
}

func (s *storeDomainLister) ListConfiguredDomains() []string {
	domains := s.store.ListDomains()
	result := make([]string, 0, len(domains))
	for _, dc := range domains {
		result = append(result, dc.Domain)
	}
	return result
}

// certMetadataLister adapts config.Store to certimport.MetadataLister.
type certMetadataLister struct {
	store *config.Store
}

func (c *certMetadataLister) ListCertMetaDomains() []string {
	metas := c.store.ListCertMeta()
	domains := make([]string, 0, len(metas))
	for _, m := range metas {
		domains = append(domains, m.Domain)
	}
	return domains
}

// Compile-time interface assertions.
var (
	_ proxy.DomainStore             = (*proxyDomainStore)(nil)
	_ proxy.OriginResolver          = (*proxyDomainStore)(nil)
	_ proxy.CertProvider            = (*proxyCertProvider)(nil)
	_ health.RaftChecker            = (*nodeRaftChecker)(nil)
	_ health.CertChecker            = (*storeCertChecker)(nil)
	_ health.UpstreamChecker        = (*healthCheckerUpstream)(nil)
	_ waf.DomainConfigProvider      = (*storeWAFConfig)(nil)
	_ waf.AuditLogger               = (*slogAuditLogger)(nil)
	_ cache.DomainCacheChecker      = (*storeCacheChecker)(nil)
	_ probe.ProbeConfig             = (*storeProbeConfig)(nil)
	_ admin.RaftReader              = (*uiRaftReader)(nil)
	_ admin.ClusterManager          = (*nodeClusterManager)(nil)
	_ admin.ClusterInfoProvider     = (*cluster.Node)(nil)
	_ admin.CertRenewer             = (*acme.Manager)(nil)
	_ admin.WAFReloader             = (*waf.Middleware)(nil)
	_ admin.AnalyticsQuerier        = (*analytics.Engine)(nil)
	_ proxy.GeoResolver             = (*proxyGeoAdapter)(nil)
	_ rum.GeoResolver               = (*rumGeoAdapter)(nil)
	_ rum.Recorder                  = (*rumRecorderAdapter)(nil)
	_ rum.PageRUMRecorder           = (*rumRecorderAdapter)(nil)
	_ fetchproxy.KeyValidator       = (*fetchProxyKeyValidator)(nil)
	_ fetchproxy.PolicyKeyValidator = (*fetchProxyKeyValidator)(nil)
	_ acme.DomainLister             = (*storeDomainLister)(nil)
	_ acme.ZoneResolver             = (*storeZoneResolver)(nil)
	_ acme.PeerLister               = (*raftPeerLister)(nil)
	_ acme.NamedPeerLister          = (*raftPeerLister)(nil)
	_ acme.SovereigntyPolicyChecker = (*storeCertSovereigntyChecker)(nil)
	_ shield.OriginResolver         = (*shieldOriginResolver)(nil)
	_ certimport.MetadataLister     = (*certMetadataLister)(nil)
	_ aurora.DomainResolver         = (*auroraDomainResolver)(nil)
	_ aurora.GeoResolver            = (*auroraGeoAdapter)(nil)
	_ corona.EdgeRegistry           = (*coronaEdgeRegistry)(nil)
	_ comet.PeerResolver            = (*cometPeerResolver)(nil)
	_ admin.DNSPoolHealthProvider   = (*dnsPoolHealthAdapter)(nil)
	_ admin.DNSSecondarySyncer      = (*dns.SecondarySyncer)(nil)
	_ dns.RecordMutator             = (*raftDNSRecordMutator)(nil)
)

// storeRenewalLockReader adapts config.Store to acme.RenewalLockReader.
type storeRenewalLockReader struct {
	store *config.Store
}

func (s *storeRenewalLockReader) GetRenewalLock(domain string) (*pb.CertRenewalLock, bool) {
	return s.store.GetRenewalLock(domain)
}

// storeCertMetaReader adapts config.Store to acme.CertMetaReader.
type storeCertMetaReader struct {
	store *config.Store
}

func (s *storeCertMetaReader) GetCertMeta(domain string) (*pb.CertMetadata, bool) {
	return s.store.GetCertMeta(domain)
}

func (s *storeCertMetaReader) ListCertMeta() []*pb.CertMetadata {
	return s.store.ListCertMeta()
}

// storeWAFConfig adapts config.Store to waf.DomainConfigProvider.
type storeWAFConfig struct {
	store *config.Store
}

func (s *storeWAFConfig) WAFConfigForDomain(domain string) (waf.DomainWAFConfig, bool) {
	dc, ok := s.store.LookupDomainWithWildcard(domain)
	if !ok {
		return waf.DomainWAFConfig{}, false
	}
	return waf.DomainWAFConfig{
		Enabled:            dc.WafEnabled,
		ParanoiaLevel:      int(dc.WafParanoiaLevel),
		DetectionOnly:      dc.WafDetectionOnly,
		MaxBodyBytes:       dc.WafMaxBodyBytes,
		BodyBypassPrefixes: dc.WafBodyBypassPrefixes,
		BodyLimitAction:    dc.WafBodyLimitAction,
	}, true
}

// slogAuditLogger implements waf.AuditLogger using structured logging.
type slogAuditLogger struct {
	logger *slog.Logger
}

func (l *slogAuditLogger) Log(entry waf.AuditEntry) {
	l.logger.Warn("waf match",
		"domain", entry.Domain,
		"client_ip", entry.ClientIP,
		"rule_id", entry.RuleID,
		"severity", entry.Severity,
		"action", entry.Action,
		"uri", entry.URI,
		"matched_data", entry.MatchedData,
	)
}

// storeCacheChecker adapts config.Store to cache.DomainCacheChecker.
type storeCacheChecker struct {
	store *config.Store
}

func (s *storeCacheChecker) IsCacheEnabled(host string) bool {
	dc, ok := s.store.LookupDomainWithWildcard(host)
	if !ok {
		return false
	}
	return dc.CacheEnabled
}

// storeCORSPolicyProvider adapts config.Store to cors.PolicyProvider.
type storeCORSPolicyProvider struct {
	store *config.Store
}

var _ cors.PolicyProvider = (*storeCORSPolicyProvider)(nil)

func (s *storeCORSPolicyProvider) LookupDomainCORSPolicy(host string) (string, *pb.DomainCORSPolicy, bool) {
	if s == nil || s.store == nil {
		return "", nil, false
	}
	dc, ok := s.store.LookupDomainWithWildcard(host)
	if !ok || dc == nil || dc.CorsPolicy == nil {
		return "", nil, false
	}
	return dc.Domain, dc.CorsPolicy, true
}

// storeProbeConfig adapts config.Store to probe.ProbeConfig.
type storeProbeConfig struct {
	store *config.Store
}

func (s *storeProbeConfig) ProbeInjectEnabled(domain string) bool {
	dc, ok := s.store.LookupDomainWithWildcard(domain)
	if !ok {
		return false
	}
	return dc.ProbeInject
}

func (s *storeProbeConfig) ProbeExcludePrefixes(domain string) []string {
	dc, ok := s.store.LookupDomainWithWildcard(domain)
	if !ok {
		return nil
	}
	return dc.ProbeInjectExcludePrefixes
}

// proxyGeoAdapter bridges dns.GeoLookup to proxy.GeoResolver.
type proxyGeoAdapter struct {
	geo dns.GeoLookup
}

func (a *proxyGeoAdapter) Lookup(ip net.IP) *proxy.GeoResult {
	result := a.geo.Lookup(ip)
	if result == nil {
		return nil
	}
	return &proxy.GeoResult{
		CountryCode: result.CountryCode,
		CityName:    result.CityName,
		Latitude:    result.Latitude,
		Longitude:   result.Longitude,
	}
}

// nodeClusterManager bridges cluster.Node to admin.ClusterManager.
type nodeClusterManager struct {
	node *cluster.Node
}

func (n *nodeClusterManager) LeadershipTransfer(targetID string) error {
	if targetID != "" {
		cfgFuture := n.node.Raft().GetConfiguration()
		if err := cfgFuture.Error(); err != nil {
			return err
		}
		for _, srv := range cfgFuture.Configuration().Servers {
			if string(srv.ID) == targetID {
				if srv.Suffrage != raft.Voter {
					return fmt.Errorf("%w: %q is not a voter", admin.ErrVoterNotFound, targetID)
				}
				return n.node.Raft().LeadershipTransferToServer(srv.ID, srv.Address).Error()
			}
		}
		return fmt.Errorf("%w: %q", admin.ErrVoterNotFound, targetID)
	}
	future := n.node.Raft().LeadershipTransfer()
	return future.Error()
}

func (n *nodeClusterManager) RemoveServer(id string) error {
	future := n.node.Raft().RemoveServer(raft.ServerID(id), 0, 10*time.Second)
	if err := future.Error(); err != nil {
		return err
	}
	// Deregister edge node so DNS stops routing to it.
	// Best-effort: log but don't fail the voter removal.
	if err := n.node.DeregisterEdgeNode(id); err != nil {
		slog.Warn("failed to deregister edge node after voter removal", "id", id, "error", err)
	}
	return nil
}

// rumGeoAdapter bridges dns.GeoLookup to rum.GeoResolver.
type rumGeoAdapter struct {
	geo dns.GeoLookup
}

func (a *rumGeoAdapter) Lookup(ip net.IP) (string, string) {
	result := a.geo.Lookup(ip)
	if result == nil {
		return "XX", ""
	}
	return result.CountryCode, result.CityName
}

// rumRecorderAdapter bridges rum.Handler to the per-node analytics.Engine.
// Legacy /probe/report calls stay Prometheus-only via RecordRUM (no-op), while
// same-origin /.edge/probe-report timings flow into analytics.Engine.RecordRUM.
type rumRecorderAdapter struct {
	engine *analytics.Engine
}

func (a *rumRecorderAdapter) RecordRUM(string, string, string, float64, float64) {}

func (a *rumRecorderAdapter) RecordPageRUM(domain, edge, country string, rttMs, ttfbMs, domLoadMs, pageLoadMs float64) {
	if a == nil || a.engine == nil {
		return
	}
	a.engine.RecordRUM(analytics.RUMEvent{
		Timestamp:  time.Now().UTC(),
		Domain:     domain,
		Edge:       edge,
		Country:    country,
		RTTMs:      rttMs,
		TTFBMs:     ttfbMs,
		DOMLoadMs:  domLoadMs,
		PageLoadMs: pageLoadMs,
	})
}

// fetchProxyKeyValidator bridges admin.Service + config.Store to fetchproxy.PolicyKeyValidator.
type fetchProxyKeyValidator struct {
	auth  *admin.Service
	store *config.Store
}

func (v *fetchProxyKeyValidator) ValidateKey(key string) bool {
	_, err := v.auth.VerifyAPIKey(key)
	return err == nil
}

func (v *fetchProxyKeyValidator) ValidateKeyWithPolicy(key string) (bool, fetchproxy.KeyPolicy) {
	info, err := v.auth.VerifyAPIKey(key)
	if err != nil {
		return false, fetchproxy.KeyPolicy{}
	}
	if v.store != nil && info.KeyID != "" {
		if apiKey, ok := v.store.GetAPIKey(info.KeyID); ok {
			return true, fetchproxy.KeyPolicy{
				AllowedHosts:     append([]string(nil), apiKey.FetchAllowedHosts...),
				MaxResponseBytes: apiKey.FetchMaxResponseBytes,
			}
		}
	}
	return true, fetchproxy.KeyPolicy{}
}

// dynamicProbeInjector allows hot-reloading GlobalSettings.ProbeInjectEnabled
// and GlobalSettings.ProbeHost without restarting the HTTPS pipeline.
type dynamicProbeInjector struct {
	cfg     probe.ProbeConfig
	enabled atomic.Bool
	current atomic.Pointer[probe.Injector]
}

func newDynamicProbeInjector(cfg probe.ProbeConfig, enabled bool, probeHost string) *dynamicProbeInjector {
	d := &dynamicProbeInjector{cfg: cfg}
	d.enabled.Store(enabled)
	d.current.Store(probe.NewInjector(cfg, probeHost))
	return d
}

func (d *dynamicProbeInjector) Set(enabled bool, probeHost string) {
	d.enabled.Store(enabled)
	d.current.Store(probe.NewInjector(d.cfg, probeHost))
}

func (d *dynamicProbeInjector) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !d.enabled.Load() {
			next.ServeHTTP(w, r)
			return
		}
		inj := d.current.Load()
		if inj == nil {
			next.ServeHTTP(w, r)
			return
		}
		inj.Wrap(next).ServeHTTP(w, r)
	})
}

// gatedHTTPHandler toggles an optional internal endpoint on/off live based on
// per-node Raft feature overrides without restarting listeners.
func gatedHTTPHandler(enabled *atomic.Bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if enabled != nil && !enabled.Load() {
			http.Error(w, "service disabled on this edge node", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// auroraDomainResolver adapts config.Store to aurora.DomainResolver.
// Normalizes hostnames (port, case, trailing dot) and falls back to single-label
// *.parent wildcards so Aurora rules cannot be bypassed via Host formatting.
type auroraDomainResolver struct {
	store *config.Store
}

func (a *auroraDomainResolver) ResolveDomain(host string) (string, bool) {
	norm := myhttp.NormalizeHost(host)
	if norm == "" {
		return "", false
	}
	if _, ok := a.store.GetDomain(norm); ok {
		return norm, true
	}
	if parts := strings.SplitN(norm, ".", 2); len(parts) == 2 && parts[0] != "*" {
		wildcard := "*." + parts[1]
		if _, ok := a.store.GetDomain(wildcard); ok {
			return wildcard, true
		}
	}
	return "", false
}

// sparkNodeValidator bridges cluster.Node to spark.NodeValidator.
type sparkNodeValidator struct {
	node *cluster.Node
}

func (v *sparkNodeValidator) IsNodeKnown(nodeID string) bool {
	_, ok := v.node.GetEdgeNode(nodeID)
	return ok
}

// coronaEdgeRegistry adapts cluster.Node to corona.EdgeRegistry. It is used by
// the spark_pull host function to discover the migrate endpoint of another
// edge node by ID. The migrate handler is mounted on the admin mux which is
// host-routed via FLARON_ADMIN_HOST on TLS port 443, so the address returned
// here is "<public-ip>:443". IPv4 is preferred; IPv6 is only used as a
// fallback when no IPv4 address is configured.
type coronaEdgeRegistry struct {
	store *config.Store
}

func (r *coronaEdgeRegistry) GetEdgeNodeAddr(id string) (string, bool) {
	node, ok := r.store.GetEdgeNode(id)
	if !ok {
		return "", false
	}
	if node.PublicIp != "" {
		return node.PublicIp + ":443", true
	}
	if node.PublicIpv6 != "" {
		return "[" + node.PublicIpv6 + "]:443", true
	}
	return "", false
}

// dnsPoolHealthAdapter adapts dns.PoolHealthMonitor to admin.DNSPoolHealthProvider.
type dnsPoolHealthAdapter struct {
	mon *dns.PoolHealthMonitor
}

func (a *dnsPoolHealthAdapter) PoolHealth(name string) admin.DNSPoolHealthDTO {
	if a == nil || a.mon == nil {
		return admin.DNSPoolHealthDTO{Endpoints: []admin.DNSPoolEndpointHealthDTO{}}
	}
	summary := a.mon.GetPoolHealth(name)
	if summary == nil {
		return admin.DNSPoolHealthDTO{Endpoints: []admin.DNSPoolEndpointHealthDTO{}}
	}
	out := admin.DNSPoolHealthDTO{
		HealthyCount: summary.HealthyCount,
		TotalCount:   summary.TotalCount,
		Endpoints:    make([]admin.DNSPoolEndpointHealthDTO, 0, len(summary.Endpoints)),
	}
	for _, ep := range summary.Endpoints {
		dto := admin.DNSPoolEndpointHealthDTO{
			ID:        ep.ID,
			Address:   ep.Address,
			Healthy:   ep.Healthy,
			LatencyMS: ep.LatencyMs,
			LastError: ep.LastError,
		}
		if !ep.LastChecked.IsZero() {
			dto.LastChecked = ep.LastChecked.UTC().Format(time.RFC3339)
		}
		out.Endpoints = append(out.Endpoints, dto)
	}
	return out
}

// raftDNSRecordMutator adapts cluster.Node to dns.RecordMutator for RFC 2136
// TSIG-authenticated UPDATE requests on port 53.
type raftDNSRecordMutator struct {
	node   *cluster.Node
	logger *slog.Logger
}

func (m *raftDNSRecordMutator) ApplyRecordUpsert(_ context.Context, rec *pb.DNSRecord) error {
	if m == nil || m.node == nil {
		return fmt.Errorf("cluster node not initialized")
	}
	payload, err := proto.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal dns record: %w", err)
	}
	return m.node.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_DNS_RECORD_CHANGE,
		Payload: payload,
	}, 10*time.Second)
}

func (m *raftDNSRecordMutator) ApplyRecordDelete(_ context.Context, rec *pb.DNSRecord) error {
	if m == nil || m.node == nil {
		return fmt.Errorf("cluster node not initialized")
	}
	entryType := pb.EntryType_DNS_RECORD_CHANGE
	if rec != nil && rec.Rdata != nil {
		entryType = pb.EntryType_DNS_RECORD_DELETE_EXACT
	}
	payload, err := proto.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal dns record delete: %w", err)
	}
	return m.node.Apply(&pb.RaftLogEntry{
		Type:    entryType,
		Payload: payload,
	}, 10*time.Second)
}

func (m *raftDNSRecordMutator) RecordTokenUsage(_ context.Context, tokenID, clientIP string) {
	if m == nil || m.node == nil || tokenID == "" {
		return
	}
	go func() {
		if !m.node.IsLeader() {
			return
		}
		tok, ok := m.node.Store().GetDNSToken(tokenID)
		if !ok || tok == nil {
			return
		}
		tok.LastUsedAt = time.Now().UTC().Unix()
		tok.LastIp = clientIP
		payload, err := proto.Marshal(tok)
		if err != nil {
			return
		}
		if err := m.node.Apply(&pb.RaftLogEntry{
			Type:    pb.EntryType_DNS_TOKEN_UPSERT,
			Payload: payload,
		}, 3*time.Second); err != nil && m.logger != nil {
			m.logger.Debug("dns token usage update skipped", "token_id", tokenID, "error", err)
		}
	}()
}

// cometPeerResolver adapts config.Store edge nodes to comet.PeerResolver for
// deterministic Rendezvous peer-shield pulls over the internal mTLS listener (:4648).
type cometPeerResolver struct {
	store  *config.Store
	scheme string
}

func (r *cometPeerResolver) ListPeers() []comet.PeerNode {
	if r == nil || r.store == nil {
		return nil
	}
	scheme := r.scheme
	if scheme == "" {
		scheme = "https"
	}
	nodes := r.store.ListEdgeNodes()
	out := make([]comet.PeerNode, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || n.Id == "" || n.RaftAddress == "" {
			continue
		}
		eligible := n.CometShieldEligible == pb.TriState_TRI_STATE_ENABLED ||
			(n.CometShieldEligible == pb.TriState_TRI_STATE_UNSPECIFIED && n.CometEnabled != pb.TriState_TRI_STATE_DISABLED)
		out = append(out, comet.PeerNode{
			ID:             n.Id,
			InternalAddr:   scheme + "://" + cluster.InternalAddrFromRaft(n.RaftAddress),
			ShieldEligible: eligible,
		})
	}
	return out
}

// auroraGeoAdapter bridges dns.GeoLookup to aurora.GeoResolver.
type auroraGeoAdapter struct {
	geo dns.GeoLookup
}

func (a *auroraGeoAdapter) Lookup(ip string) (country, continent string) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", ""
	}
	result := a.geo.Lookup(parsed)
	if result == nil {
		return "", ""
	}
	return result.CountryCode, result.Continent
}

// storeZoneResolver adapts config.Store to acme.ZoneResolver for exact
// authoritative zone matching during DNS-01 subdomain/wildcard challenges.
type storeZoneResolver struct {
	store *config.Store
}

func (r *storeZoneResolver) HasZone(zone string) bool {
	_, ok := r.store.GetDNSZone(zone)
	return ok
}

// HasPrimaryZone reports whether zone is hosted authoritatively on Flaron as a
// primary zone (not a secondary/AXFR-synced zone).
func (r *storeZoneResolver) HasPrimaryZone(zone string) bool {
	z, ok := r.store.GetDNSZone(zone)
	if !ok || z == nil {
		return false
	}
	return z.Secondary == nil || !z.Secondary.Enabled
}

// shieldOriginResolver resolves a request hostname to its configured origin
// server for Shield's declarative origin auth verification requests.
type shieldOriginResolver struct {
	store                   *config.Store
	originTLSInsecureVerify bool
	ipv6EgressCapable       *atomic.Bool
}

func (r *shieldOriginResolver) canUseIPv6() bool {
	if r.ipv6EgressCapable == nil {
		return true
	}
	return r.ipv6EgressCapable.Load()
}

func (r *shieldOriginResolver) ResolveOrigin(host string) (shield.OriginTarget, bool) {
	dc, ok := r.store.LookupDomainWithWildcard(host)
	if !ok || dc.Origin == "" {
		return shield.OriginTarget{}, false
	}

	reqHost := myhttp.NormalizeHost(host)
	fallbackSNI := strings.TrimPrefix(dc.Domain, "*.")
	if (dc.Wildcard || strings.HasPrefix(dc.Domain, "*.")) && reqHost != "" {
		base := strings.TrimPrefix(strings.ToLower(dc.Domain), "*.")
		if strings.HasSuffix(reqHost, "."+base) && !strings.Contains(strings.TrimSuffix(reqHost, "."+base), ".") {
			fallbackSNI = reqHost
		} else if base != "" {
			fallbackSNI = "wildcard." + base
		}
	}

	if origin, originOk := r.store.GetOrigin(dc.Origin); originOk {
		sni := origin.SniHostname
		if sni == "" {
			sni = fallbackSNI
		}
		preferV6 := resolveOriginPreferIPv6(origin.Ipv6Preferred, dc.Ipv6Preferred, r.canUseIPv6())
		return shield.OriginTarget{
			Addr:               selectOriginAddr(origin, preferV6),
			Port:               origin.Port,
			TLS:                origin.Tls,
			SNI:                sni,
			InsecureSkipVerify: r.originTLSInsecureVerify,
			TLSVerifyMode:      origin.TlsVerifyMode,
			CATrustPolicy:      origin.CaTrustPolicy,
			TrustedCAIDs:       append([]string(nil), origin.TrustedCaIds...),
		}, true
	}

	return shield.OriginTarget{
		Addr:               dc.Origin,
		Port:               80,
		TLS:                false,
		SNI:                fallbackSNI,
		InsecureSkipVerify: r.originTLSInsecureVerify,
	}, true
}

// cachePolicyFromProto converts a protobuf CachePolicyConfig (and optional
// ShieldConfig for custom auth cookie names) into a runtime cache.Policy while
// preserving generic default sensitive bypass prefixes.
func cachePolicyFromProto(cp *pb.CachePolicyConfig, sc *pb.ShieldConfig) *cache.Policy {
	authCookies := shieldAuthCookieNames(sc)
	if cp == nil && len(authCookies) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(cache.DefaultBypassPathPrefixes))
	bypasses := make([]string, 0, len(cache.DefaultBypassPathPrefixes))
	for _, p := range cache.DefaultBypassPathPrefixes {
		if _, exists := seen[p]; !exists {
			seen[p] = struct{}{}
			bypasses = append(bypasses, p)
		}
	}

	pol := &cache.Policy{
		BypassPathPrefixes: bypasses,
		AuthCookieNames:    authCookies,
	}
	if cp == nil {
		return pol
	}

	for _, p := range cp.BypassPathPrefixes {
		if p == "" {
			continue
		}
		if _, exists := seen[p]; !exists {
			seen[p] = struct{}{}
			pol.BypassPathPrefixes = append(pol.BypassPathPrefixes, p)
		}
	}

	rules := make([]cache.PathRule, 0, len(cp.PathRules))
	for _, pr := range cp.PathRules {
		if pr == nil || pr.PathPrefix == "" {
			continue
		}
		rules = append(rules, cache.PathRule{
			PathPrefix: pr.PathPrefix,
			TTL:        time.Duration(pr.TtlSeconds) * time.Second,
			Bypass:     pr.Bypass,
		})
	}

	pol.CacheUnauthHTML = cp.CacheUnauthHtml
	pol.CacheUnauthJSON = cp.CacheUnauthJson
	pol.DefaultUnauthTTL = time.Duration(cp.DefaultUnauthTtlSeconds) * time.Second
	pol.StaleWhileRevalidate = time.Duration(cp.StaleWhileRevalidateSeconds) * time.Second
	pol.PathRules = rules
	return pol
}

func shieldAuthCookieNames(sc *pb.ShieldConfig) []string {
	if sc == nil || sc.Auth == nil || !sc.Auth.Enabled {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(name string) {
		n := strings.TrimSpace(name)
		if n == "" {
			return
		}
		lower := strings.ToLower(n)
		if _, ok := seen[lower]; ok {
			return
		}
		seen[lower] = struct{}{}
		out = append(out, n)
	}
	add(sc.Auth.CookieName)
	for _, rule := range sc.Auth.Rules {
		if rule == nil {
			continue
		}
		for _, cname := range rule.CookieNames {
			add(cname)
		}
	}
	return out
}
