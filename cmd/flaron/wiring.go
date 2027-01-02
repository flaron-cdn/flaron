package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/audit"
	"github.com/flaron-cdn/flaron/internal/cache"
	"github.com/flaron-cdn/flaron/internal/certstore"
	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/comet"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/cors"
	"github.com/flaron-cdn/flaron/internal/dns"
	"github.com/flaron-cdn/flaron/internal/fetchproxy"
	"github.com/flaron-cdn/flaron/internal/halo"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
	"github.com/flaron-cdn/flaron/internal/plasma"
	speed "github.com/flaron-cdn/flaron/internal/probes/speed"
	"github.com/flaron-cdn/flaron/internal/proxy"
	quasarbackend "github.com/flaron-cdn/flaron/internal/quasar/backend"
	quasarcontrol "github.com/flaron-cdn/flaron/internal/quasar/control"
	quasarstore "github.com/flaron-cdn/flaron/internal/quasar/store"
	"github.com/flaron-cdn/flaron/internal/rum"
	"github.com/flaron-cdn/flaron/internal/secrets"
	"github.com/flaron-cdn/flaron/internal/shield"
	"github.com/flaron-cdn/flaron/internal/spark"
	"github.com/flaron-cdn/flaron/internal/tor"
	"github.com/flaron-cdn/flaron/internal/waf"
	webrtcpkg "github.com/flaron-cdn/flaron/internal/webrtc"
)

// Compile-time interface checks for the new admin & cluster adapters.
var (
	_ admin.CachePurgeFanout    = (*clusterAdminFanout)(nil)
	_ admin.NodeDrainController = (*clusterAdminFanout)(nil)
	_ halo.Proposer             = (*haloClusterProposer)(nil)
	_ admin.CertStoreManager    = (*certStoreManagerAdapter)(nil)
	_ admin.CometFanout         = (*cometFanoutAdapter)(nil)
	_ admin.DNSRRLFanout        = (*dnsRRLFanoutAdapter)(nil)
	_ admin.TorController       = (*torControllerAdapter)(nil)
	_ tor.PeerResolver          = (*torPeerResolver)(nil)
)

// resolveTriState resolves a protobuf TriState with a boolean fallback.
func resolveTriState(v pb.TriState, fallback bool) bool {
	switch v {
	case pb.TriState_TRI_STATE_ENABLED:
		return true
	case pb.TriState_TRI_STATE_DISABLED:
		return false
	default:
		return fallback
	}
}

// parseLogLevel parses a log level string into an slog.Level, returning
// fallback when raw is empty or unrecognized.
func parseLogLevel(raw string, fallback slog.Level) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "info":
		return slog.LevelInfo
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return fallback
	}
}

// effectiveDefaultOriginTLSMode computes the cluster default origin TLS
// verification mode: GlobalSettings > FLARON_ORIGIN_TLS_INSECURE > STRICT.
func effectiveDefaultOriginTLSMode(g *pb.GlobalSettings, envInsecure bool) pb.OriginTLSVerifyMode {
	if g != nil && g.DefaultOriginTlsVerifyMode != pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED {
		return g.DefaultOriginTlsVerifyMode
	}
	if envInsecure {
		return pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_PERMISSIVE_WARN
	}
	return pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT
}

// parseCSVHosts splits a comma-separated host list into trimmed non-empty items.
func parseCSVHosts(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, h := range strings.Split(raw, ",") {
		h = strings.TrimSpace(h)
		if h != "" {
			out = append(out, h)
		}
	}
	return out
}

// effectiveFetchAllowedHosts returns GlobalSettings.FetchProxyAllowedHosts when
// configured, falling back to FLARON_FETCH_PROXY_ALLOWED_HOSTS (default "*").
func effectiveFetchAllowedHosts(g *pb.GlobalSettings) []string {
	if g != nil && len(g.FetchProxyAllowedHosts) > 0 {
		return append([]string(nil), g.FetchProxyAllowedHosts...)
	}
	return parseCSVHosts(envOr("FLARON_FETCH_PROXY_ALLOWED_HOSTS", "*"))
}

// effectiveFetchMaxResponseBytes returns GlobalSettings.FetchProxyMaxResponseBytes
// when > 0, else 50 MiB.
func effectiveFetchMaxResponseBytes(g *pb.GlobalSettings) int64 {
	if g != nil && g.FetchProxyMaxResponseBytes > 0 {
		return g.FetchProxyMaxResponseBytes
	}
	return 50 << 20
}

// ensureAdminHostCert ensures a self-signed fallback certificate exists for the
// configured admin host so HTTPS handshakes succeed immediately.
func ensureAdminHostCert(cs *certstore.Store, adminHost string, logger *slog.Logger) {
	adminHost = strings.TrimSpace(adminHost)
	if cs == nil || adminHost == "" {
		return
	}
	if _, err := cs.Get(adminHost); err == nil {
		return
	}
	selfSigned := acme.NewSelfSignedIssuer(365 * 24 * time.Hour)
	bundle, issueErr := selfSigned.Issue(context.Background(), adminHost, nil)
	if issueErr != nil {
		if logger != nil {
			logger.Warn("failed to issue self-signed cert for admin host", "host", adminHost, "error", issueErr)
		}
		return
	}
	if _, putErr := cs.Put(adminHost, bundle); putErr != nil {
		if logger != nil {
			logger.Warn("failed to store admin host cert", "host", adminHost, "error", putErr)
		}
		return
	}
	if logger != nil {
		logger.Info("issued self-signed cert for admin host", "host", adminHost)
	}
}

// domainRoutingACMEIssuer routes certificate issuance to either a staging or
// production ACME Lego issuer and either DNS-01 or HTTP-01 validation based on
// DomainConfig.AcmeStaging (TriState) and DomainConfig.AcmeChallengeMode.
type acmeIssuerKey struct {
	staging       bool
	challengeMode string // "dns01" | "http01"
}

type domainRoutingACMEIssuer struct {
	node                  *cluster.Node
	dataDir               string
	email                 string
	defaultStaging        bool
	challengeSetter       acme.ChallengeSetter
	http01ChallengeSetter acme.HTTP01ChallengeSetter

	mu          sync.Mutex
	issuers     map[acmeIssuerKey]acme.Issuer
	accountKeys map[bool]*ecdsa.PrivateKey
}

func newDomainRoutingACMEIssuer(node *cluster.Node, dataDir, email string, defaultStaging bool, initialIssuer acme.Issuer, challengeSetter acme.ChallengeSetter, http01ChallengeSetter acme.HTTP01ChallengeSetter) *domainRoutingACMEIssuer {
	r := &domainRoutingACMEIssuer{
		node:                  node,
		dataDir:               dataDir,
		email:                 email,
		defaultStaging:        defaultStaging,
		challengeSetter:       challengeSetter,
		http01ChallengeSetter: http01ChallengeSetter,
		issuers:               make(map[acmeIssuerKey]acme.Issuer),
		accountKeys:           make(map[bool]*ecdsa.PrivateKey),
	}
	if initialIssuer != nil {
		r.issuers[acmeIssuerKey{staging: defaultStaging, challengeMode: acme.ChallengeModeDNS01}] = initialIssuer
	}
	return r
}

func acmeAccountKeyPath(dataDir string, staging, defaultStaging bool) string {
	keyPath := os.Getenv("FLARON_ACME_ACCOUNT_KEY_PATH")
	if keyPath == "" {
		if staging {
			return filepath.Join(dataDir, "acme-account-staging.key")
		}
		return filepath.Join(dataDir, "acme-account.key")
	}
	if staging != defaultStaging {
		// Avoid colliding staging/production ACME account keys when a per-domain
		// override differs from the cluster default.
		if staging {
			return keyPath + ".staging"
		}
		return keyPath + ".prod"
	}
	return keyPath
}

func (r *domainRoutingACMEIssuer) accountKeyForStagingLocked(staging bool) (*ecdsa.PrivateKey, string, error) {
	keyPath := acmeAccountKeyPath(r.dataDir, staging, r.defaultStaging)
	if k, ok := r.accountKeys[staging]; ok && k != nil {
		return k, keyPath, nil
	}
	k, _, err := acme.LoadOrCreateAccountKey(keyPath)
	if err != nil {
		return nil, keyPath, err
	}
	r.accountKeys[staging] = k
	return k, keyPath, nil
}

func (r *domainRoutingACMEIssuer) issuerForMode(staging bool, challengeMode string) (acme.Issuer, error) {
	if challengeMode == "" {
		challengeMode = acme.ChallengeModeDNS01
	}
	key := acmeIssuerKey{staging: staging, challengeMode: challengeMode}

	r.mu.Lock()
	defer r.mu.Unlock()

	if iss, ok := r.issuers[key]; ok && iss != nil {
		return iss, nil
	}

	acctKey, keyPath, err := r.accountKeyForStagingLocked(staging)
	if err != nil {
		return nil, err
	}
	cfg := acme.LegoIssuerConfig{
		Email:          r.email,
		Staging:        staging,
		AccountKeyPath: keyPath,
		AccountKey:     acctKey,
	}

	var iss acme.Issuer
	switch challengeMode {
	case acme.ChallengeModeHTTP01:
		hcp := r.http01ChallengeSetter
		if hcp == nil {
			hcp = acme.NewRaftHTTP01ChallengeProvider(r.node)
		}
		provider := acme.NewLegoHTTP01Provider(hcp)
		iss, err = acme.NewLegoHTTP01Issuer(cfg, provider)
	default:
		cp := r.challengeSetter
		if cp == nil {
			cp = acme.NewRaftChallengeProvider(
				r.node,
				acme.WithZoneResolver(&storeZoneResolver{store: r.node.Store()}),
			)
		}
		provider := acme.NewLegoDNSProvider(cp)
		iss, err = acme.NewLegoIssuer(cfg, provider)
	}
	if err != nil {
		return nil, err
	}
	r.issuers[key] = iss
	return iss, nil
}

func (r *domainRoutingACMEIssuer) Issue(ctx context.Context, domain string, sans []string) (*certstore.CertBundle, error) {
	staging := r.defaultStaging
	configuredMode := ""
	var hasPrimaryZone func(zone string) bool
	if r.node != nil {
		store := r.node.Store()
		hasPrimaryZone = (&storeZoneResolver{store: store}).HasPrimaryZone
		if dc, ok := store.GetDomain(domain); ok {
			staging = resolveTriState(dc.AcmeStaging, r.defaultStaging)
			configuredMode = dc.AcmeChallengeMode
		}
	}
	mode, err := acme.ResolveChallengeMode(configuredMode, domain, sans, hasPrimaryZone)
	if err != nil {
		return nil, err
	}
	iss, err := r.issuerForMode(staging, mode)
	if err != nil {
		return nil, err
	}
	return iss.Issue(ctx, domain, sans)
}

// wafGlobalFromProtoWithStore builds the complete waf.GlobalConfig including
// per-domain custom SecLang rules from store and env fallbacks when Raft WAF
// config is unset.
func wafGlobalFromProtoWithStore(cfg *pb.WAFConfig, store *config.Store, envEnabled bool, envMaxBodyBytes int64) waf.GlobalConfig {
	var domainCustom map[string][]string
	if store != nil {
		for _, dc := range store.ListDomains() {
			if dc != nil && len(dc.WafCustomRules) > 0 {
				if domainCustom == nil {
					domainCustom = make(map[string][]string)
				}
				domainCustom[strings.ToLower(strings.TrimSpace(dc.Domain))] = append([]string(nil), dc.WafCustomRules...)
			}
		}
	}

	if cfg == nil {
		return waf.GlobalConfig{
			GlobalEnabled:       envEnabled,
			DefaultMaxBodyBytes: envMaxBodyBytes,
			DomainCustomRules:   domainCustom,
		}
	}
	maxBody := cfg.DefaultMaxBodyBytes
	if maxBody <= 0 {
		maxBody = envMaxBodyBytes
	}
	out := waf.GlobalConfig{
		Configured:           true,
		GlobalEnabled:        cfg.GlobalEnabled,
		DefaultParanoiaLevel: int(cfg.DefaultParanoiaLevel),
		DefaultMaxBodyBytes:  maxBody,
		CustomRules:          append([]string(nil), cfg.CustomRules...),
		DomainCustomRules:    domainCustom,
	}
	if len(cfg.Exclusions) > 0 {
		out.Exclusions = make([]waf.Exclusion, 0, len(cfg.Exclusions))
		for _, ex := range cfg.Exclusions {
			ids := make([]int, 0, len(ex.RuleIds))
			for _, id := range ex.RuleIds {
				ids = append(ids, int(id))
			}
			out.Exclusions = append(out.Exclusions, waf.Exclusion{
				Domain:  ex.Domain,
				RuleIDs: ids,
				Reason:  ex.Reason,
			})
		}
	}
	return out
}

// syncWAFConfig applies the initial global WAFConfig + per-domain custom rules
// and hooks FSM updates so changes reload the Coraza engines live. Returns a
// reload function suitable for wiring into DomainConfig change callbacks.
func syncWAFConfig(node *cluster.Node, wafMW *waf.Middleware, logger *slog.Logger) func() {
	if wafMW == nil {
		return func() {}
	}
	envEnabled := envOr("ENABLE_WAF", "true") == "true"
	envBodyLimit := envInt64("FLARON_WAF_MAX_BODY_BYTES", waf.DefaultRequestBodyLimit)
	apply := func(cfg *pb.WAFConfig, reason string) {
		if err := wafMW.ApplyGlobalConfig(wafGlobalFromProtoWithStore(cfg, node.Store(), envEnabled, envBodyLimit)); err != nil {
			logger.Error("failed to apply WAF config", "reason", reason, "error", err)
			return
		}
		logger.Info("synced WAF config",
			"reason", reason,
			"global_enabled", cfg == nil && envEnabled || cfg != nil && cfg.GetGlobalEnabled(),
			"paranoia", cfg.GetDefaultParanoiaLevel(),
			"max_body_bytes", cfg.GetDefaultMaxBodyBytes(),
			"exclusions", len(cfg.GetExclusions()),
			"custom_rules", len(cfg.GetCustomRules()),
		)
	}
	apply(node.Store().GetWAFConfig(), "startup")
	node.FSM().SetWAFConfigChangeFunc(func(cfg *pb.WAFConfig) {
		apply(cfg, "waf_config_change")
	})
	return func() {
		apply(node.Store().GetWAFConfig(), "domain_config_change")
	}
}

// rebuildHealthChecker reconciles origin health checks from Raft state.
// Origin-level HealthCheckConfig takes precedence (keyed by origin.Name),
// avoiding multi-domain overwrite races. Legacy domain-level HealthCheckConfig
// is honored deterministically (sorted by domain) for origins without an
// origin-level health check.
func rebuildHealthChecker(store *config.Store, hc *proxy.HealthChecker, defaultTLSMode *atomic.Int32, ipv6Capable *atomic.Bool) {
	if store == nil || hc == nil {
		return
	}
	nodeIPv6 := true
	if ipv6Capable != nil {
		nodeIPv6 = ipv6Capable.Load()
	}
	defaultMode := pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT
	if defaultTLSMode != nil {
		if m := pb.OriginTLSVerifyMode(defaultTLSMode.Load()); m != pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED {
			defaultMode = m
		}
	}

	resolveTLSOpts := func(origin *pb.OriginServer) proxy.OriginTLSOptions {
		mode := origin.TlsVerifyMode
		if mode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED {
			mode = defaultMode
		}
		return proxy.OriginTLSOptions{
			VerifyMode:    mode,
			CATrustPolicy: origin.CaTrustPolicy,
			TrustedCAIDs:  append([]string(nil), origin.TrustedCaIds...),
		}
	}

	activeOrigins := make(map[string]struct{})
	originDefined := make(map[string]struct{})

	// 1. Origin-level health checks (canonical, race-free).
	for _, origin := range store.ListOrigins() {
		if origin == nil || origin.HealthCheck == nil || origin.HealthCheck.Path == "" {
			continue
		}
		scheme := "http"
		if origin.Tls {
			scheme = "https"
		}
		preferV6 := resolveOriginPreferIPv6(origin.Ipv6Preferred, false, nodeIPv6)
		addr := strings.Trim(selectOriginAddr(origin, preferV6), "[]")
		if addr == "" {
			continue
		}
		hostPort := net.JoinHostPort(addr, strconv.Itoa(int(origin.Port)))
		healthURL := fmt.Sprintf("%s://%s%s", scheme, hostPort, origin.HealthCheck.Path)
		hcCfg := proxy.HealthCheckConfig{
			Interval:         time.Duration(origin.HealthCheck.IntervalSeconds) * time.Second,
			Timeout:          time.Duration(origin.HealthCheck.TimeoutSeconds) * time.Second,
			FailureThreshold: int(origin.HealthCheck.FailureThreshold),
			HostHeader:       origin.SniHostname,
			TLSOpts:          resolveTLSOpts(origin),
		}
		hc.AddOriginWithConfig(origin.Name, healthURL, hcCfg)
		activeOrigins[origin.Name] = struct{}{}
		originDefined[origin.Name] = struct{}{}
	}

	// 2. Legacy per-domain health checks (deterministic order, only for origins
	// that did not configure an origin-level HealthCheck).
	domains := store.ListDomains()
	sort.Slice(domains, func(i, j int) bool {
		return domains[i].Domain < domains[j].Domain
	})
	for _, dc := range domains {
		if dc == nil || dc.HealthCheck == nil || dc.HealthCheck.Path == "" {
			continue
		}
		if _, already := originDefined[dc.Origin]; already {
			continue
		}
		origin, ok := store.GetOrigin(dc.Origin)
		if !ok {
			continue
		}
		scheme := "http"
		if origin.Tls {
			scheme = "https"
		}
		preferV6 := resolveOriginPreferIPv6(origin.Ipv6Preferred, dc.Ipv6Preferred, nodeIPv6)
		addr := strings.Trim(selectOriginAddr(origin, preferV6), "[]")
		if addr == "" {
			continue
		}
		hostHeader := origin.SniHostname
		if hostHeader == "" {
			if strings.HasPrefix(dc.Domain, "*.") {
				hostHeader = "wildcard." + strings.TrimPrefix(dc.Domain, "*.")
			} else {
				hostHeader = dc.Domain
			}
		}
		hostPort := net.JoinHostPort(addr, strconv.Itoa(int(origin.Port)))
		healthURL := fmt.Sprintf("%s://%s%s", scheme, hostPort, dc.HealthCheck.Path)
		hcCfg := proxy.HealthCheckConfig{
			Interval:         time.Duration(dc.HealthCheck.IntervalSeconds) * time.Second,
			Timeout:          time.Duration(dc.HealthCheck.TimeoutSeconds) * time.Second,
			FailureThreshold: int(dc.HealthCheck.FailureThreshold),
			HostHeader:       hostHeader,
			TLSOpts:          resolveTLSOpts(origin),
		}
		hc.AddOriginWithConfig(dc.Origin, healthURL, hcCfg)
		activeOrigins[dc.Origin] = struct{}{}
		originDefined[dc.Origin] = struct{}{}
	}

	for name := range hc.Statuses() {
		if _, keep := activeOrigins[name]; !keep {
			hc.RemoveOrigin(name)
		}
	}
}

// syncHealthChecker populates the origin health checker from all origins/domains
// and hooks domain config updates. Retained for tests and standalone wiring.
func syncHealthChecker(node *cluster.Node, hc *proxy.HealthChecker, logger *slog.Logger) {
	if hc == nil {
		return
	}
	rebuild := func() {
		rebuildHealthChecker(node.Store(), hc, nil, nil)
	}
	rebuild()
	node.FSM().SetDomainConfigChangeFunc(func(domain string, _ *pb.DomainConfig) {
		rebuild()
		logger.Debug("synced origin health checks after domain change", "domain", domain)
	})
}

// setupQuasar initializes the per-node bbolt Quasar metadata store, backend
// dispatcher, and Raft-backed control service for bucket & object administration.
func setupQuasar(node *cluster.Node, dataDir string, secretStore *secrets.Store, logger *slog.Logger) (*quasarcontrol.Service, *bolt.DB, error) {
	ctrl, _, db, err := setupQuasarWithDispatcher(node, dataDir, secretStore, logger)
	return ctrl, db, err
}

func setupQuasarWithDispatcher(node *cluster.Node, dataDir string, secretStore *secrets.Store, logger *slog.Logger) (*quasarcontrol.Service, *quasarbackend.Dispatcher, *bolt.DB, error) {
	quasarDir := filepath.Join(dataDir, "quasar")
	if err := os.MkdirAll(quasarDir, 0o700); err != nil {
		return nil, nil, nil, fmt.Errorf("create quasar dir: %w", err)
	}
	dbPath := filepath.Join(quasarDir, "quasar.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open quasar db: %w", err)
	}
	localStore, err := quasarstore.New(db, quasarDir, logger.With("component", "quasar-store"))
	if err != nil {
		_ = db.Close()
		return nil, nil, nil, fmt.Errorf("create quasar local store: %w", err)
	}
	dispatcher := quasarbackend.NewDispatcher(node.Store(), localStore, secretStore, logger.With("component", "quasar-backend"))
	ctrl := quasarcontrol.New(node.Store(), node, dispatcher, secretStore, logger.With("component", "quasar-control")).
		WithLocalStore(localStore)
	logger.Info("quasar control service enabled", "dir", quasarDir)
	return ctrl, dispatcher, db, nil
}

// clusterAdminFanout adapts cache.ClusterFanout to both admin.CachePurgeFanout
// and admin.NodeDrainController.
type clusterAdminFanout struct {
	fanout     *cache.ClusterFanout
	localPurge func(string)
	localGet   func() bool
	localSet   func(bool)
}

func (c *clusterAdminFanout) PurgeDomainCluster(ctx context.Context, domain string) (map[string]string, error) {
	if c == nil || c.fanout == nil {
		if c != nil && c.localPurge != nil {
			c.localPurge(domain)
		}
		return map[string]string{"local": "ok"}, nil
	}
	res := c.fanout.PurgeDomain(ctx, domain, c.localPurge)
	edges := make(map[string]string, len(res.Results))
	for _, r := range res.Results {
		if r.OK {
			edges[r.NodeID] = "ok"
		} else {
			edges[r.NodeID] = "error: " + r.Error
		}
	}
	return edges, nil
}

func (c *clusterAdminFanout) GetNodeDrain(ctx context.Context, nodeID string) (bool, error) {
	if c == nil || c.fanout == nil {
		if c != nil && c.localGet != nil {
			return c.localGet(), nil
		}
		return false, nil
	}
	st, err := c.fanout.GetNodeDrain(ctx, nodeID, c.localGet)
	if err != nil {
		return false, err
	}
	return st.Draining, nil
}

func (c *clusterAdminFanout) SetNodeDrain(ctx context.Context, nodeID string, draining bool) error {
	if c == nil || c.fanout == nil {
		if c != nil && c.localSet != nil {
			c.localSet(draining)
		}
		return nil
	}
	_, err := c.fanout.SetNodeDrain(ctx, nodeID, draining, c.localSet)
	return err
}

func buildClusterFanout(node *cluster.Node, nodeID string, httpClient *http.Client, clusterTLS *cluster.TLSConfig, logger *slog.Logger) *cache.ClusterFanout {
	scheme := "http"
	if clusterTLS != nil {
		scheme = "https"
	}
	peersFn := func() []cache.ClusterPeer {
		nodes := node.Store().ListEdgeNodes()
		out := make([]cache.ClusterPeer, 0, len(nodes))
		for _, n := range nodes {
			if n.Id == "" || n.RaftAddress == "" {
				continue
			}
			out = append(out, cache.ClusterPeer{
				NodeID:       n.Id,
				InternalAddr: cluster.InternalAddrFromRaft(n.RaftAddress),
			})
		}
		return out
	}
	return cache.NewClusterFanout(cache.FanoutConfig{
		LocalNodeID: nodeID,
		Peers:       peersFn,
		HTTPClient:  httpClient,
		Scheme:      scheme,
		Logger:      logger.With("component", "cluster-fanout"),
	})
}

// certStoreManagerAdapter implements admin.CertStoreManager for manual PEM
// certificate upload/import (with peer distribution) and certificate deletion.
type certStoreManagerAdapter struct {
	store   *certstore.Store
	node    *cluster.Node
	nodeID  string
	dist    acme.PeerTransport
	logger  *slog.Logger
	timeout time.Duration
}

func (c *certStoreManagerAdapter) ImportPEM(ctx context.Context, domain string, certPEM, keyPEM []byte) (*pb.CertMetadata, error) {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode certificate PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse x509 certificate: %w", err)
	}

	bundle := &certstore.CertBundle{
		CertPEM: append([]byte(nil), certPEM...),
		KeyPEM:  append([]byte(nil), keyPEM...),
	}

	eff := c.node.Store().ResolveEffectiveSovereignty(domain)
	strict := eff.StrictCertResidency()
	localID := c.nodeID
	if localID == "" && c.node != nil {
		localID = c.node.LocalID()
	}
	localAllowed := true
	if strict && localID != "" {
		localAllowed, _ = c.node.Store().IsNodeIDCompliantForDomain(domain, localID)
	}

	var fp []byte
	if localAllowed {
		var putErr error
		fp, putErr = c.store.Put(domain, bundle)
		if putErr != nil {
			return nil, fmt.Errorf("store certificate: %w", putErr)
		}
	} else {
		fp = bundle.Fingerprint()
	}
	if len(fp) == 0 {
		sum := sha256.Sum256(leaf.Raw)
		fp = sum[:]
	}

	sans := append([]string(nil), leaf.DNSNames...)
	if len(sans) == 0 && leaf.Subject.CommonName != "" {
		sans = []string{leaf.Subject.CommonName}
	}
	issuer := leaf.Issuer.CommonName
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}

	meta := &pb.CertMetadata{
		Domain:            domain,
		Sans:              sans,
		NotBefore:         timestamppb.New(leaf.NotBefore),
		NotAfter:          timestamppb.New(leaf.NotAfter),
		Sha256Fingerprint: fp,
		Issuer:            issuer,
	}

	// Push to peer edges over :4648 — strictly filtering to compliant peers when strict cert residency is active.
	var pushedCompliant int
	if c.dist != nil {
		if strict {
			for peerID, peerAddr := range c.node.PeerInternalAddresses() {
				if allowed, _ := c.node.Store().IsNodeIDCompliantForDomain(domain, peerID); !allowed {
					continue
				}
				if pushErr := c.dist.PushCert(ctx, peerAddr, domain, bundle); pushErr != nil {
					c.logger.Warn("failed to push uploaded cert to compliant peer", "domain", domain, "peer", peerID, "error", pushErr)
				} else {
					pushedCompliant++
				}
			}
		} else {
			for _, peerAddr := range c.node.PeerAddresses() {
				if pushErr := c.dist.PushCert(ctx, peerAddr, domain, bundle); pushErr != nil {
					c.logger.Warn("failed to push uploaded cert to peer", "domain", domain, "peer", peerAddr, "error", pushErr)
				}
			}
		}
	}

	if !localAllowed {
		for i := range bundle.KeyPEM {
			bundle.KeyPEM[i] = 0
		}
		if pushedCompliant == 0 {
			return nil, fmt.Errorf("strict cert residency excludes this node (%s) for %s and pushing to compliant peers failed", localID, domain)
		}
	}

	payload, err := proto.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal cert metadata: %w", err)
	}
	if err := c.node.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_CERT_METADATA,
		Payload: payload,
	}, c.timeout); err != nil {
		return nil, fmt.Errorf("propose cert metadata: %w", err)
	}

	return meta, nil
}

func (c *certStoreManagerAdapter) DeleteCert(_ context.Context, domain string) error {
	_ = c.store.Delete(domain)
	// Empty fingerprint + empty issuer signals CertMetadata deletion in FSM.
	payload, err := proto.Marshal(&pb.CertMetadata{Domain: domain})
	if err != nil {
		return fmt.Errorf("marshal cert metadata delete: %w", err)
	}
	if err := c.node.Apply(&pb.RaftLogEntry{
		Type:    pb.EntryType_CERT_METADATA,
		Payload: payload,
	}, c.timeout); err != nil {
		return fmt.Errorf("propose cert delete: %w", err)
	}
	return nil
}

// wireActivityHooks connects User.last_login and APIKey.last_used timestamps
// to asynchronous Raft proposals on the leader (so reads/logins never block).
func wireActivityHooks(node *cluster.Node, authSvc *admin.Service, logger *slog.Logger) {
	if node == nil || authSvc == nil {
		return
	}
	authSvc.SetLastLoginHook(func(username string, at time.Time) {
		go func() {
			if !node.IsLeader() {
				return
			}
			u, ok := node.Store().GetUser(username)
			if !ok {
				return
			}
			updated := proto.Clone(u).(*pb.User)
			updated.LastLogin = timestamppb.New(at.UTC())
			payload, err := proto.Marshal(updated)
			if err != nil {
				return
			}
			if err := node.Apply(&pb.RaftLogEntry{
				Type:    pb.EntryType_USER_UPDATE,
				Payload: payload,
			}, 3*time.Second); err != nil {
				logger.Debug("last_login update skipped", "user", username, "error", err)
			}
		}()
	})

	authSvc.SetLastUsedHook(func(keyID string, at time.Time) {
		go func() {
			if !node.IsLeader() {
				return
			}
			k, ok := node.Store().GetAPIKey(keyID)
			if !ok {
				return
			}
			updated := proto.Clone(k).(*pb.APIKey)
			updated.LastUsed = timestamppb.New(at.UTC())
			payload, err := proto.Marshal(updated)
			if err != nil {
				return
			}
			if err := node.Apply(&pb.RaftLogEntry{
				Type:    pb.EntryType_API_KEY_CHANGE,
				Payload: payload,
			}, 3*time.Second); err != nil {
				logger.Debug("last_used update skipped", "key_id", keyID, "error", err)
			}
		}()
	})
}

// optionalServices holds references to optional runtime services that support
// live GlobalSettings and per-EdgeNode hot-reload.
type optionalServices struct {
	speedRunner  *speed.Runner
	speedGate    *atomic.Bool
	webrtcSub    *webrtcpkg.Subsystem
	webrtcGate   *atomic.Bool
	rumGate      *atomic.Bool
	rumHandler   *rum.Handler
	fetchHandler *fetchproxy.Handler
}

// adminExtraDeps bundles all platform subsystem handles wired into setupAdmin.
type adminExtraDeps struct {
	nodeID                   string
	sparkStore               *spark.Store
	plasmaStore              *plasma.Store
	nebulaStore              *nebulastore.Store
	nebulaHinter             admin.NebulaHintQueuer
	quasarCtrl               *quasarcontrol.Service
	auditStore               *audit.Store
	certManager              admin.CertStoreManager
	fanoutAdapter            *clusterAdminFanout
	analyticsFanout          *analytics.ClusterAnalyticsFanout
	originCATrust            *proxy.OriginCATrustStore
	originCAFanout           admin.OriginCAFanout
	corsLearner              *cors.Learner
	corsFanout               admin.CORSFanout
	originTLSInsecure        bool
	cometMgr                 *comet.Manager
	cometFanout              admin.CometFanout
	dnsHandler               *dns.Handler
	dnsSecondarySyncer       admin.DNSSecondarySyncer
	dnsPoolHealth            admin.DNSPoolHealthProvider
	dnsRRLFanout             admin.DNSRRLFanout
	speedProbeFanout         admin.SpeedProbeFanout
	acmeLocalChallenge       *acme.RaftChallengeProvider
	acmeLocalHTTP01Challenge *acme.RaftHTTP01ChallengeProvider
	torMgr                   *tor.Manager
	torController            admin.TorController
	originPKISecret          string
	tunnelStatus             admin.TunnelStatusProvider
	haloMutator              halo.Mutator
	haloAdminMutator         halo.Mutator
	haloStore                *halo.Store
	haloDEKMgr               *halo.DEKManager
	haloWebhooks             *halo.WebhookDispatcher
	haloClusterSecret        []byte
	clusterRL                *shield.ClusterRateCoordinator
	isDraining               func() bool
	localPurge               func(string)
	localPurgeAll            func()
}

// runtimeReloader fans out GlobalSettings and local EdgeNode updates across
// every live runtime component without requiring a process restart.
type runtimeReloader struct {
	mu                        sync.Mutex
	node                      *cluster.Node
	nodeID                    string
	dataDir                   string
	defaultSigningKey         []byte
	certStore                 *certstore.Store
	hostRouter                *hostRouter
	proxySrv                  *proxy.Server
	wafMW                     *waf.Middleware
	healthChecker             *proxy.HealthChecker
	shieldVerifier            *shield.OriginVerifier
	responseCache             *cache.Cache
	cometMgr                  *comet.Manager
	torMgr                    *tor.Manager
	acmeChallengeSetter       acme.ChallengeSetter
	acmeHTTP01ChallengeSetter acme.HTTP01ChallengeSetter
	probeInjector             *dynamicProbeInjector
	analyticsEngine           *analytics.Engine
	acmeMgr                   *acme.Manager
	adminAuth                 *admin.Service
	adminSession              *admin.SessionManager
	adminMiddleware           *admin.Middleware
	optional                  *optionalServices
	geoDNSHealthEnabled       *atomic.Bool
	defaultOriginTLSMode      *atomic.Int32
	ipv6EgressCapable         *atomic.Bool
	logLevelVar               *slog.LevelVar
	envLogLevel               slog.Level
	envOriginTLSInsecure      bool
	envCacheEnabled           bool
	envCacheMaxBytes          int64
	envCacheMaxEntryBytes     int64
	envCometEnabled           bool
	envCometMaxBytes          int64
	envSpeedProbesEnabled     bool
	envWebrtcProbesEnabled    bool
	envRumCollectionEnabled   bool
	envFetchProxyEnabled      bool
	envProbeInjectEnabled     bool
	envGeoDNSHealthEnabled    bool
	rebuildHealthChecks       func()
	logger                    *slog.Logger
	lastGlobalSettings        *pb.GlobalSettings
	lastAcmeStagingSet        bool
	lastAcmeStaging           bool
	lastAcmeEmail             string
}

func (r *runtimeReloader) Apply(g *pb.GlobalSettings) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.lastGlobalSettings = g

	if r.proxySrv != nil && g != nil {
		r.proxySrv.SetDefaultMaxBodyBytes(g.DefaultMaxBodyBytes)
		if g.ProxyTimeoutSeconds > 0 {
			r.proxySrv.SetProxyTimeout(time.Duration(g.ProxyTimeoutSeconds) * time.Second)
		}
	}

	// Origin TLS default verification mode (GlobalSettings > FLARON_ORIGIN_TLS_INSECURE > STRICT).
	effTLSMode := effectiveDefaultOriginTLSMode(g, r.envOriginTLSInsecure)
	tlsModeChanged := false
	if r.defaultOriginTLSMode != nil {
		prev := pb.OriginTLSVerifyMode(r.defaultOriginTLSMode.Swap(int32(effTLSMode)))
		tlsModeChanged = prev != effTLSMode
	}
	if r.proxySrv != nil {
		r.proxySrv.SetDefaultOriginTLSVerifyMode(effTLSMode)
	}
	if tlsModeChanged {
		if r.shieldVerifier != nil {
			r.shieldVerifier.ClearTransports()
		}
		if r.healthChecker != nil {
			r.healthChecker.ClearTransports()
		}
		if r.rebuildHealthChecks != nil {
			r.rebuildHealthChecks()
		}
	}

	// Admin host hot-reload (GlobalSettings.AdminHost > FLARON_ADMIN_HOST).
	adminHost := strings.TrimSpace(os.Getenv("FLARON_ADMIN_HOST"))
	if g != nil && strings.TrimSpace(g.AdminHost) != "" {
		adminHost = strings.TrimSpace(g.AdminHost)
	}
	if r.hostRouter != nil {
		r.hostRouter.SetAdminHost(adminHost)
	}
	if r.proxySrv != nil {
		r.proxySrv.SetAdminHost(adminHost)
	}
	if adminHost != "" && r.certStore != nil {
		ensureAdminHostCert(r.certStore, adminHost, r.logger)
	}

	// Probe injection host & toggle (GlobalSettings > env).
	if r.probeInjector != nil {
		probeEnabled := r.envProbeInjectEnabled
		probeHost := strings.TrimSpace(os.Getenv("FLARON_PROBE_HOST"))
		if g != nil {
			probeEnabled = resolveTriState(g.ProbeInjectEnabled, probeEnabled)
			if strings.TrimSpace(g.ProbeHost) != "" {
				probeHost = strings.TrimSpace(g.ProbeHost)
			}
		}
		r.probeInjector.Set(probeEnabled, probeHost)
	}

	// GeoDNS health checking toggle (GlobalSettings > env).
	if r.geoDNSHealthEnabled != nil {
		geoHCEnabled := r.envGeoDNSHealthEnabled
		if g != nil {
			geoHCEnabled = resolveTriState(g.GeodnsHealthCheckEnabled, geoHCEnabled)
		}
		r.geoDNSHealthEnabled.Store(geoHCEnabled)
	}

	if g != nil {
		if r.adminSession != nil {
			key := g.SessionSigningKey
			if len(key) == 0 {
				key = r.defaultSigningKey
			}
			ttl := time.Duration(g.SessionTtlHours) * time.Hour
			r.adminSession.UpdateKeyAndTTL(key, ttl)
		}

		if r.adminMiddleware != nil {
			limit := int(g.AdminRateLimit)
			if limit <= 0 {
				limit = defaultAdminRateLimit
			}
			r.adminMiddleware.UpdateConfig(admin.MiddlewareConfig{
				RateLimit:       limit,
				RateLimitWindow: time.Minute,
			})
		}

		if r.adminAuth != nil && (g.AuthLockoutThreshold > 0 || g.AuthLockoutMinutes > 0) {
			threshold := int(g.AuthLockoutThreshold)
			if threshold <= 0 {
				threshold = 10
			}
			dur := time.Duration(g.AuthLockoutMinutes) * time.Minute
			if dur <= 0 {
				dur = 15 * time.Minute
			}
			r.adminAuth.UpdateConfig(admin.ServiceConfig{
				LockoutThreshold: threshold,
				LockoutDuration:  dur,
			})
		}

		if r.healthChecker != nil && g.HealthCheckIntervalSeconds > 0 {
			r.healthChecker.SetDefaultInterval(time.Duration(g.HealthCheckIntervalSeconds) * time.Second)
		}

		if r.analyticsEngine != nil && g.MetricsRollupIntervalSeconds > 0 {
			r.analyticsEngine.SetRollupInterval(time.Duration(g.MetricsRollupIntervalSeconds) * time.Second)
		}
	}

	if r.optional != nil {
		if g != nil {
			if r.optional.speedRunner != nil && g.SpeedProbeIntervalSeconds > 0 {
				r.optional.speedRunner.SetInterval(time.Duration(g.SpeedProbeIntervalSeconds) * time.Second)
			}
			if r.optional.webrtcSub != nil && g.WebrtcSessionTimeoutSeconds > 0 {
				r.optional.webrtcSub.SetConnectionTimeout(time.Duration(g.WebrtcSessionTimeoutSeconds) * time.Second)
			}
		}
		if r.optional.fetchHandler != nil {
			r.optional.fetchHandler.SetAllowedHosts(effectiveFetchAllowedHosts(g))
			r.optional.fetchHandler.SetMaxResponseBytes(effectiveFetchMaxResponseBytes(g))
		}
	}

	// Re-apply local EdgeNode settings so combined global+node settings (e.g. cache_enabled) stay consistent.
	if r.node != nil && r.nodeID != "" {
		localNode, _ := r.node.Store().GetEdgeNode(r.nodeID)
		r.applyLocalNodeLocked(localNode, false)
	}

	// Hot-reload ACME Lego issuer when acme_staging or email changes.
	// Precedence: Raft GlobalSettings.AdminEmail > FLARON_ACME_EMAIL.
	if r.acmeMgr != nil && g != nil {
		email := strings.TrimSpace(g.AdminEmail)
		if email == "" {
			email = strings.TrimSpace(os.Getenv("FLARON_ACME_EMAIL"))
		}
		stagingChanged := !r.lastAcmeStagingSet || r.lastAcmeStaging != g.AcmeStaging
		emailChanged := email != "" && email != r.lastAcmeEmail
		if email != "" && (stagingChanged || emailChanged) {
			cp := r.acmeChallengeSetter
			if cp == nil {
				cp = acme.NewRaftChallengeProvider(
					r.node,
					acme.WithZoneResolver(&storeZoneResolver{store: r.node.Store()}),
				)
			}
			provider := acme.NewLegoDNSProvider(cp)
			accountKeyPath := acmeAccountKeyPath(r.dataDir, g.AcmeStaging, g.AcmeStaging)
			acctKey, _, keyErr := acme.LoadOrCreateAccountKey(accountKeyPath)
			var (
				issuer acme.Issuer
				err    error
			)
			if keyErr != nil {
				err = keyErr
			} else {
				issuer, err = acme.NewLegoIssuer(acme.LegoIssuerConfig{
					Email:          email,
					Staging:        g.AcmeStaging,
					AccountKeyPath: accountKeyPath,
					AccountKey:     acctKey,
				}, provider)
			}
			if err != nil {
				r.logger.Warn("failed to hot-reload ACME issuer from global settings", "staging", g.AcmeStaging, "error", err)
			} else {
				hcp := r.acmeHTTP01ChallengeSetter
				if hcp == nil {
					hcp = acme.NewRaftHTTP01ChallengeProvider(r.node)
				}
				router := newDomainRoutingACMEIssuer(r.node, r.dataDir, email, g.AcmeStaging, issuer, cp, hcp)
				router.accountKeys[g.AcmeStaging] = acctKey
				r.acmeMgr.SetIssuer(router)
				r.lastAcmeStagingSet = true
				r.lastAcmeStaging = g.AcmeStaging
				r.lastAcmeEmail = email
				r.logger.Info("hot-reloaded ACME issuer", "email", email, "staging", g.AcmeStaging)
			}
		}
	}
	if r.torMgr != nil {
		r.torMgr.TriggerReconcile()
	}
}

// ApplyEdgeNode applies per-node Raft configuration overrides for the local
// edge node live without requiring a process restart.
func (r *runtimeReloader) ApplyEdgeNode(n *pb.EdgeNode) {
	if n == nil || (r.nodeID != "" && n.Id != r.nodeID) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.applyLocalNodeLocked(n, true)
	if r.torMgr != nil {
		r.torMgr.TriggerReconcile()
	}
}

func (r *runtimeReloader) applyLocalNodeLocked(n *pb.EdgeNode, applyDrain bool) {
	g := r.lastGlobalSettings
	if g == nil && r.node != nil {
		g = r.node.Store().GetGlobalSettings()
	}

	// 1. Drain state (only updated on explicit EdgeNode changes or startup seed,
	// so GlobalSettings changes do not clobber transient drain toggles).
	if applyDrain && n != nil && r.proxySrv != nil {
		r.proxySrv.SetDraining(n.Draining)
	}

	// 2. Live log level.
	if r.logLevelVar != nil {
		rawLevel := ""
		if n != nil {
			rawLevel = n.LogLevel
		}
		r.logLevelVar.Set(parseLogLevel(rawLevel, r.envLogLevel))
	}

	// 3. Edge cache global toggle + per-node memory budget.
	if r.responseCache != nil {
		clusterCacheEnabled := r.envCacheEnabled
		if g != nil {
			clusterCacheEnabled = resolveTriState(g.ProxyCacheEnabled, clusterCacheEnabled)
		}
		nodeCacheEnabled := clusterCacheEnabled
		if n != nil {
			nodeCacheEnabled = resolveTriState(n.CacheEnabled, clusterCacheEnabled)
		}
		r.responseCache.SetGlobalEnabled(nodeCacheEnabled)

		maxTotal := r.envCacheMaxBytes
		if maxTotal <= 0 {
			maxTotal = cache.DefaultConfig().MaxTotalSize
		}
		maxEntry := r.envCacheMaxEntryBytes
		if maxEntry <= 0 {
			maxEntry = cache.DefaultConfig().MaxEntrySize
		}
		if n != nil {
			if n.CacheMaxBytes > 0 {
				maxTotal = n.CacheMaxBytes
			}
			if n.CacheMaxEntryBytes > 0 {
				maxEntry = n.CacheMaxEntryBytes
			}
		}
		r.responseCache.SetLimits(maxTotal, maxEntry)
	}

	// 3b. Comet pull-through disk media cache toggle + per-node/cluster quota.
	if r.cometMgr != nil {
		cometEnabled := r.envCometEnabled
		if n != nil {
			cometEnabled = resolveTriState(n.CometEnabled, cometEnabled)
		}
		r.cometMgr.SetEnabled(cometEnabled)

		maxBytes := r.envCometMaxBytes
		if g != nil && g.DefaultCometCacheMaxBytes > 0 {
			maxBytes = g.DefaultCometCacheMaxBytes
		}
		var maxFiles int64
		if n != nil {
			if n.CometCacheMaxBytes > 0 {
				maxBytes = n.CometCacheMaxBytes
			}
			if n.CometCacheMaxFiles > 0 {
				maxFiles = n.CometCacheMaxFiles
			}
		}
		r.cometMgr.SetLimits(maxBytes, maxFiles)
	}

	// 4. IPv6 egress capability gate.
	if r.ipv6EgressCapable != nil {
		capable := true
		if n != nil && n.Ipv6EgressCapable == pb.TriState_TRI_STATE_DISABLED {
			capable = false
		}
		prev := r.ipv6EgressCapable.Swap(capable)
		if prev != capable {
			if r.proxySrv != nil {
				r.proxySrv.ClearTransports()
			}
			if r.shieldVerifier != nil {
				r.shieldVerifier.ClearTransports()
			}
			if r.healthChecker != nil {
				r.healthChecker.ClearTransports()
			}
			if r.rebuildHealthChecks != nil {
				r.rebuildHealthChecks()
			}
		}
	}

	// 5. Per-node optional capability gates.
	if r.optional != nil {
		if r.optional.speedGate != nil {
			en := r.envSpeedProbesEnabled
			if n != nil {
				en = resolveTriState(n.SpeedProbesEnabled, en)
			}
			r.optional.speedGate.Store(en)
		}
		if r.optional.webrtcGate != nil {
			en := r.envWebrtcProbesEnabled
			if n != nil {
				en = resolveTriState(n.WebrtcProbesEnabled, en)
			}
			r.optional.webrtcGate.Store(en)
		}
		if r.optional.rumGate != nil {
			en := r.envRumCollectionEnabled
			if n != nil {
				en = resolveTriState(n.RumCollectionEnabled, en)
			}
			r.optional.rumGate.Store(en)
		}
		if r.optional.fetchHandler != nil {
			en := r.envFetchProxyEnabled
			if n != nil {
				en = resolveTriState(n.FetchProxyEnabled, en)
			}
			r.optional.fetchHandler.SetEnabled(en)
		}
	}
}

// helper ensuring config package import is used if needed
var _ *config.Store

const (
	defaultAdminRateLimit         = 300
	internalRLDeltasPath          = "/internal/shield/rl-deltas"
	internalOriginCAsRejectedPath = "/internal/origin-cas/rejected"
	internalCORSLearnedPath       = "/internal/cors/learned"
	internalDNSRRLStatsPath       = "/internal/dns/rrl-stats"
	internalSpeedResultsPath      = "/speed/results.json"
	clusterRLSyncInterval         = 1500 * time.Millisecond
	maxInternalRLDeltaBytes       = 2 << 20 // 2 MiB
	clusterRLPushHTTPTimeout      = 2 * time.Second
	originCAFanoutHTTPTimeout     = 3 * time.Second
	corsFanoutHTTPTimeout         = 3 * time.Second
	cometFanoutHTTPTimeout        = 3 * time.Second
	speedProbeFanoutHTTPTimeout   = 5 * time.Second
	maxInternalOriginCABodyBytes  = 4 << 20 // 4 MiB
	maxInternalSpeedProbeBytes    = 4 << 20 // 4 MiB
)

// openASNReader loads the optional GeoLite2-ASN.mmdb database from
// FLARON_GEOIP_ASN_DB or as a sibling of FLARON_GEOIP_PATH. Missing files
// degrade gracefully (nil reader -> "AS0" fallback).
func openASNReader(logger *slog.Logger) *analytics.ASNReader {
	asnPath := strings.TrimSpace(os.Getenv("FLARON_GEOIP_ASN_DB"))
	if asnPath == "" {
		if geoPath := strings.TrimSpace(os.Getenv("FLARON_GEOIP_PATH")); geoPath != "" {
			candidate := filepath.Join(filepath.Dir(geoPath), "GeoLite2-ASN.mmdb")
			if _, err := os.Stat(candidate); err == nil {
				asnPath = candidate
			}
		}
	}
	if asnPath == "" {
		return nil
	}
	reader, err := analytics.NewASNReader(asnPath)
	if err != nil {
		logger.Warn("failed to load GeoIP ASN database, continuing with AS0 fallback", "path", asnPath, "error", err)
		return nil
	}
	logger.Info("loaded GeoIP ASN database", "path", asnPath)
	return reader
}

// buildShieldRequestMetaProvider resolves country, ASN, ASN org, and JA4
// fingerprint per request for Shield mitigations, cookie binding, and analytics.
func buildShieldRequestMetaProvider(geoReader *dns.GeoReader, asnReader *analytics.ASNReader) shield.RequestMetaProvider {
	return func(r *http.Request) shield.RequestMeta {
		meta := shield.RequestMeta{
			JA4: analytics.JA4FromRequest(r),
		}
		if country, asn, org := analytics.ClientGeoFromRequest(r); country != "" || asn != "" || org != "" {
			meta.Country = country
			meta.ASN = asn
			meta.ASNOrg = org
			return meta
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip := net.ParseIP(strings.TrimSpace(host))
		if ip != nil {
			if geoReader != nil {
				if res := geoReader.Lookup(ip); res != nil {
					meta.Country = res.CountryCode
				}
			}
			if asnReader != nil {
				asnInfo := asnReader.Lookup(ip)
				meta.ASN = asnInfo.Code
				meta.ASNOrg = asnInfo.Org
			}
		}
		return meta
	}
}

// injectClientGeoMiddleware populates analytics.SetClientGeo and stamps
// authoritative upstream attribution headers (X-Flaron-JA4, X-Flaron-UA-Class,
// X-Flaron-UA-Spoof, X-Geo-ASN, X-Geo-ASN-Org) early in the pipeline, right
// after ScrubIngressHeaders has stripped any client-forged headers.
func injectClientGeoMiddleware(geoReader *dns.GeoReader, asnReader *analytics.ASNReader, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var country, asn, org string
		if geoReader != nil || asnReader != nil {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
				if geoReader != nil {
					if res := geoReader.Lookup(ip); res != nil {
						country = res.CountryCode
					}
				}
				if asnReader != nil {
					info := asnReader.Lookup(ip)
					asn = info.Code
					org = info.Org
				}
				if country != "" || asn != "" || org != "" {
					analytics.SetClientGeo(r, country, asn, org)
				}
			}
		}

		if asn != "" && !strings.EqualFold(asn, "AS0") {
			r.Header.Set("X-Geo-ASN", asn)
		}
		if org != "" {
			r.Header.Set("X-Geo-ASN-Org", org)
		}

		ja4 := analytics.JA4FromRequest(r)
		if ja4 != "" {
			r.Header.Set("X-Flaron-JA4", ja4)
		}
		uaClass := analytics.ClassifyUA(r.UserAgent(), r.Header, r.Proto, ja4)
		if uaClass.Class != "" {
			r.Header.Set("X-Flaron-UA-Class", uaClass.Class)
		}
		if uaClass.SpoofMismatch && len(uaClass.MismatchFlags) > 0 {
			r.Header.Set("X-Flaron-UA-Spoof", strings.Join(uaClass.MismatchFlags, ","))
		}

		next.ServeHTTP(w, r)
	})
}

// mitigationRuleFromProto converts a Raft pb.MitigationRule to runtime shield.MitigationRule.
func mitigationRuleFromProto(m *pb.MitigationRule) shield.MitigationRule {
	var exp, created time.Time
	if m.ExpiresAt > 0 {
		exp = time.Unix(m.ExpiresAt, 0).UTC()
	}
	if m.CreatedAt > 0 {
		created = time.Unix(m.CreatedAt, 0).UTC()
	}
	bonus := uint8(0)
	if m.PowBonus > 0 {
		bonus = uint8(m.PowBonus)
	}
	return shield.MitigationRule{
		ID:         m.Id,
		Domain:     m.Domain,
		MatchType:  m.MatchType,
		MatchValue: m.MatchValue,
		Action:     m.Action,
		PoWBonus:   bonus,
		ExpiresAt:  exp,
		Reason:     m.Reason,
		CreatedBy:  m.CreatedBy,
		CreatedAt:  created,
	}
}

// syncMitigations populates shield.MitigationStore from Raft state and hooks
// FSM updates so dynamic mitigations take effect immediately across all edges.
func syncMitigations(node *cluster.Node, ms *shield.MitigationStore, logger *slog.Logger) {
	if ms == nil {
		return
	}
	reload := func() {
		raw := node.Store().ListMitigations()
		rules := make([]shield.MitigationRule, 0, len(raw))
		for _, r := range raw {
			if r != nil {
				rules = append(rules, mitigationRuleFromProto(r))
			}
		}
		ms.SetRules(rules)
	}
	reload()
	node.FSM().SetMitigationsChangeFunc(func() {
		reload()
		logger.Debug("mitigations store synced", "count", len(ms.List("")))
	})
	logger.Info("mitigations store synced", "count", len(ms.List("")))
}

// buildAnalyticsFanout constructs a ClusterAnalyticsFanout wired to live Raft EdgeNodes.
func buildAnalyticsFanout(node *cluster.Node, nodeID string, engine *analytics.Engine, httpClient *http.Client, clusterTLS *cluster.TLSConfig) *analytics.ClusterAnalyticsFanout {
	scheme := "http"
	if clusterTLS != nil {
		scheme = "https"
	}
	peersFn := func() []analytics.AnalyticsPeer {
		nodes := node.Store().ListEdgeNodes()
		out := make([]analytics.AnalyticsPeer, 0, len(nodes))
		for _, n := range nodes {
			if n.Id == "" || n.RaftAddress == "" {
				continue
			}
			out = append(out, analytics.AnalyticsPeer{
				NodeID:       n.Id,
				InternalAddr: cluster.InternalAddrFromRaft(n.RaftAddress),
				Location:     n.Location,
				Country:      n.Country,
				Continent:    n.Continent,
			})
		}
		return out
	}
	return analytics.NewClusterAnalyticsFanout(analytics.FanoutConfig{
		LocalNodeID: nodeID,
		Engine:      engine,
		Peers:       peersFn,
		HTTPClient:  httpClient,
		Scheme:      scheme,
	})
}

// newInternalRLDeltasHandler receives peer Shield rate-limit delta batches over mTLS :4648.
func newInternalRLDeltasHandler(coord *shield.ClusterRateCoordinator) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if coord == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxInternalRLDeltaBytes)
		var batch shield.RateDeltaBatch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if batch.NodeID == "" {
			http.Error(w, "node_id required", http.StatusBadRequest)
			return
		}
		// Prevent a compromised peer from spoofing another node's RL deltas (MED-06).
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peerID := cluster.StripFlaronCN(r.TLS.PeerCertificates[0].Subject.CommonName)
			if peerID != "" && peerID != batch.NodeID {
				http.Error(w, "node_id does not match peer certificate CN", http.StatusForbidden)
				return
			}
		}
		coord.MergePeerDeltas(batch.NodeID, batch)
		w.WriteHeader(http.StatusNoContent)
	})
}

// syncTrustedOriginCAs loads all Raft-replicated TrustedOriginCAs into the
// node's OriginCATrustStore and registers the FSM callback so additions/deletes
// take effect immediately across proxy and Shield origin dials.
func syncTrustedOriginCAs(node *cluster.Node, trustStore *proxy.OriginCATrustStore, logger *slog.Logger) {
	if node == nil || trustStore == nil {
		return
	}
	reload := func() {
		cas := node.Store().ListTrustedOriginCAs()
		trustStore.Reload(cas)
		if logger != nil {
			logger.Info("reloaded trusted private origin CAs", "count", len(cas))
		}
	}
	reload()
	node.FSM().SetTrustedOriginCAsChangeFunc(reload)
}

type internalRejectedOriginCAsPayload struct {
	Rejected []proxy.RejectedOriginCA `json:"rejected"`
}

// newInternalOriginCAsRejectedHandler serves GET /internal/origin-cas/rejected on mTLS :4648.
func newInternalOriginCAsRejectedHandler(trustStore *proxy.OriginCATrustStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var list []proxy.RejectedOriginCA
		if trustStore != nil {
			list = trustStore.ListRejected()
		}
		if list == nil {
			list = []proxy.RejectedOriginCA{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(internalRejectedOriginCAsPayload{Rejected: list})
	})
}

// newInternalOriginCAsClearHandler serves DELETE /internal/origin-cas/rejected/{fingerprint} on mTLS :4648.
func newInternalOriginCAsClearHandler(trustStore *proxy.OriginCATrustStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fp := strings.TrimSpace(r.PathValue("fingerprint"))
		if fp == "" {
			http.Error(w, "fingerprint required", http.StatusBadRequest)
			return
		}
		if trustStore != nil {
			trustStore.ClearRejected(fp)
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// originCAFanoutAdapter implements admin.OriginCAFanout by aggregating local
// and peer-edge observed untrusted origin issuers over mTLS :4648.
type originCAFanoutAdapter struct {
	node        *cluster.Node
	localNodeID string
	trustStore  *proxy.OriginCATrustStore
	httpClient  *http.Client
	scheme      string
}

var _ admin.OriginCAFanout = (*originCAFanoutAdapter)(nil)

func buildOriginCAFanout(node *cluster.Node, localNodeID string, trustStore *proxy.OriginCATrustStore, httpClient *http.Client, clusterTLS *cluster.TLSConfig) admin.OriginCAFanout {
	scheme := "http"
	if clusterTLS != nil {
		scheme = "https"
	}
	return &originCAFanoutAdapter{
		node:        node,
		localNodeID: localNodeID,
		trustStore:  trustStore,
		httpClient:  httpClient,
		scheme:      scheme,
	}
}

func (f *originCAFanoutAdapter) QueryRejectedOriginCAs(ctx context.Context) ([]admin.RejectedOriginCAEntry, []admin.OriginCAPeerError) {
	type mergedRec struct {
		entry     admin.RejectedOriginCAEntry
		firstTime time.Time
		lastTime  time.Time
		nodes     map[string]struct{}
	}

	var mu sync.Mutex
	merged := make(map[string]*mergedRec)
	var peerErrors []admin.OriginCAPeerError

	mergeOne := func(rec proxy.RejectedOriginCA, fallbackNodeID string) {
		fp := strings.ToLower(strings.TrimSpace(rec.SHA256Fingerprint))
		if fp == "" {
			return
		}
		nodeID := strings.TrimSpace(rec.NodeID)
		if nodeID == "" {
			nodeID = fallbackNodeID
		}

		mu.Lock()
		defer mu.Unlock()

		cur, ok := merged[fp]
		if !ok {
			cur = &mergedRec{
				entry: admin.RejectedOriginCAEntry{
					SHA256Fingerprint: fp,
					Subject:           rec.Subject,
					Issuer:            rec.Issuer,
					IsCA:              rec.IsCA,
					PEM:               rec.PEM,
					OriginHost:        rec.OriginHost,
					SNI:               rec.SNI,
					ErrorReason:       rec.ErrorReason,
					Mode:              rec.Mode,
					HitCount:          rec.HitCount,
				},
				firstTime: rec.FirstSeen,
				lastTime:  rec.LastSeen,
				nodes:     make(map[string]struct{}),
			}
			if !rec.NotBefore.IsZero() {
				cur.entry.NotBefore = rec.NotBefore.UTC().Format(time.RFC3339)
			}
			if !rec.NotAfter.IsZero() {
				cur.entry.NotAfter = rec.NotAfter.UTC().Format(time.RFC3339)
			}
			merged[fp] = cur
		} else {
			cur.entry.HitCount += rec.HitCount
			if !rec.FirstSeen.IsZero() && (cur.firstTime.IsZero() || rec.FirstSeen.Before(cur.firstTime)) {
				cur.firstTime = rec.FirstSeen
			}
			if !rec.LastSeen.IsZero() && (cur.lastTime.IsZero() || rec.LastSeen.After(cur.lastTime)) {
				cur.lastTime = rec.LastSeen
				if rec.OriginHost != "" {
					cur.entry.OriginHost = rec.OriginHost
				}
				if rec.SNI != "" {
					cur.entry.SNI = rec.SNI
				}
				if rec.ErrorReason != "" {
					cur.entry.ErrorReason = rec.ErrorReason
				}
			}
			if cur.entry.PEM == "" && rec.PEM != "" {
				cur.entry.PEM = rec.PEM
			}
			if rec.Mode == proxy.OriginCAModeRejected {
				cur.entry.Mode = proxy.OriginCAModeRejected
			}
		}
		if nodeID != "" {
			cur.nodes[nodeID] = struct{}{}
		}
	}

	if f.trustStore != nil {
		for _, rec := range f.trustStore.ListRejected() {
			mergeOne(rec, f.localNodeID)
		}
	}

	if f.node != nil && f.httpClient != nil {
		peers := f.node.Store().ListEdgeNodes()
		var wg sync.WaitGroup
		for _, peer := range peers {
			if peer.Id == "" || peer.Id == f.localNodeID || peer.RaftAddress == "" {
				continue
			}
			targetURL := fmt.Sprintf("%s://%s%s", f.scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), internalOriginCAsRejectedPath)
			wg.Add(1)
			go func(peerID, target string) {
				defer wg.Done()
				reqCtx, cancel := context.WithTimeout(ctx, originCAFanoutHTTPTimeout)
				defer cancel()
				req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.OriginCAPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				resp, err := f.httpClient.Do(req)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.OriginCAPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					mu.Lock()
					peerErrors = append(peerErrors, admin.OriginCAPeerError{NodeID: peerID, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)})
					mu.Unlock()
					return
				}
				var payload internalRejectedOriginCAsPayload
				if err := json.NewDecoder(io.LimitReader(resp.Body, maxInternalOriginCABodyBytes)).Decode(&payload); err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.OriginCAPeerError{NodeID: peerID, Error: "decode response: " + err.Error()})
					mu.Unlock()
					return
				}
				for _, rec := range payload.Rejected {
					mergeOne(rec, peerID)
				}
			}(peer.Id, targetURL)
		}
		wg.Wait()
	}

	out := make([]admin.RejectedOriginCAEntry, 0, len(merged))
	for _, rec := range merged {
		if !rec.firstTime.IsZero() {
			rec.entry.FirstSeen = rec.firstTime.UTC().Format(time.RFC3339)
		}
		if !rec.lastTime.IsZero() {
			rec.entry.LastSeen = rec.lastTime.UTC().Format(time.RFC3339)
		}
		if len(rec.nodes) > 0 {
			rec.entry.NodeIDs = make([]string, 0, len(rec.nodes))
			for id := range rec.nodes {
				rec.entry.NodeIDs = append(rec.entry.NodeIDs, id)
			}
			sort.Strings(rec.entry.NodeIDs)
		}
		out = append(out, rec.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].SHA256Fingerprint < out[j].SHA256Fingerprint
	})
	sort.Slice(peerErrors, func(i, j int) bool {
		return peerErrors[i].NodeID < peerErrors[j].NodeID
	})
	return out, peerErrors
}

func (f *originCAFanoutAdapter) ClearRejectedOriginCA(ctx context.Context, fingerprint string) {
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if fp == "" {
		return
	}
	if f.trustStore != nil {
		f.trustStore.ClearRejected(fp)
	}
	if f.node == nil || f.httpClient == nil {
		return
	}
	peers := f.node.Store().ListEdgeNodes()
	var wg sync.WaitGroup
	for _, peer := range peers {
		if peer.Id == "" || peer.Id == f.localNodeID || peer.RaftAddress == "" {
			continue
		}
		targetURL := fmt.Sprintf("%s://%s%s/%s", f.scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), internalOriginCAsRejectedPath, url.PathEscape(fp))
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, originCAFanoutHTTPTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodDelete, target, nil)
			if err != nil {
				return
			}
			resp, err := f.httpClient.Do(req)
			if err != nil {
				return
			}
			_ = resp.Body.Close()
		}(targetURL)
	}
	wg.Wait()
}

type internalCORSLearnedPayload struct {
	Observations []cors.LearnedObservation `json:"observations"`
}

// newInternalCORSLearnedHandler serves GET /internal/cors/learned?domain=<d> on mTLS :4648.
func newInternalCORSLearnedHandler(learner *cors.Learner) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain := strings.TrimSpace(r.URL.Query().Get("domain"))
		if domain == "" {
			http.Error(w, "domain required", http.StatusBadRequest)
			return
		}
		var list []cors.LearnedObservation
		if learner != nil {
			list = learner.List(domain)
		}
		if list == nil {
			list = []cors.LearnedObservation{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(internalCORSLearnedPayload{Observations: list})
	})
}

// newInternalCORSClearHandler serves DELETE /internal/cors/learned?domain=<d> on mTLS :4648.
func newInternalCORSClearHandler(learner *cors.Learner) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain := strings.TrimSpace(r.URL.Query().Get("domain"))
		if domain == "" {
			http.Error(w, "domain required", http.StatusBadRequest)
			return
		}
		if learner != nil {
			learner.Clear(domain)
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// corsFanoutAdapter implements admin.CORSFanout by aggregating local and peer
// edge learned CORS observations over mTLS :4648.
type corsFanoutAdapter struct {
	node        *cluster.Node
	localNodeID string
	learner     *cors.Learner
	httpClient  *http.Client
	scheme      string
}

var _ admin.CORSFanout = (*corsFanoutAdapter)(nil)

func buildCORSFanout(node *cluster.Node, localNodeID string, learner *cors.Learner, httpClient *http.Client, clusterTLS *cluster.TLSConfig) admin.CORSFanout {
	scheme := "http"
	if clusterTLS != nil {
		scheme = "https"
	}
	return &corsFanoutAdapter{
		node:        node,
		localNodeID: localNodeID,
		learner:     learner,
		httpClient:  httpClient,
		scheme:      scheme,
	}
}

func (f *corsFanoutAdapter) ListLearnedCORS(ctx context.Context, domain string) ([]cors.LearnedObservation, []admin.CORSPeerError) {
	dom := strings.TrimSpace(domain)
	if dom == "" {
		return nil, nil
	}

	var (
		mu         sync.Mutex
		lists      [][]cors.LearnedObservation
		peerErrors []admin.CORSPeerError
	)

	if f.learner != nil {
		if local := f.learner.List(dom); len(local) > 0 {
			lists = append(lists, local)
		}
	}

	if f.node != nil && f.httpClient != nil {
		peers := f.node.Store().ListEdgeNodes()
		var wg sync.WaitGroup
		for _, peer := range peers {
			if peer.Id == "" || peer.Id == f.localNodeID || peer.RaftAddress == "" {
				continue
			}
			targetURL := fmt.Sprintf("%s://%s%s?domain=%s", f.scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), internalCORSLearnedPath, url.QueryEscape(dom))
			wg.Add(1)
			go func(peerID, target string) {
				defer wg.Done()
				reqCtx, cancel := context.WithTimeout(ctx, corsFanoutHTTPTimeout)
				defer cancel()
				req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.CORSPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				resp, err := f.httpClient.Do(req)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.CORSPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					mu.Lock()
					peerErrors = append(peerErrors, admin.CORSPeerError{NodeID: peerID, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)})
					mu.Unlock()
					return
				}
				var payload internalCORSLearnedPayload
				if err := json.NewDecoder(io.LimitReader(resp.Body, maxInternalOriginCABodyBytes)).Decode(&payload); err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.CORSPeerError{NodeID: peerID, Error: "decode response: " + err.Error()})
					mu.Unlock()
					return
				}
				if len(payload.Observations) > 0 {
					for i := range payload.Observations {
						if len(payload.Observations[i].NodeIDs) == 0 && peerID != "" {
							payload.Observations[i].NodeIDs = []string{peerID}
						}
					}
					mu.Lock()
					lists = append(lists, payload.Observations)
					mu.Unlock()
				}
			}(peer.Id, targetURL)
		}
		wg.Wait()
	}

	sort.Slice(peerErrors, func(i, j int) bool {
		return peerErrors[i].NodeID < peerErrors[j].NodeID
	})
	return cors.MergeObservations(lists...), peerErrors
}

func (f *corsFanoutAdapter) ClearLearnedCORS(ctx context.Context, domain string) {
	dom := strings.TrimSpace(domain)
	if dom == "" {
		return
	}
	if f.learner != nil {
		f.learner.Clear(dom)
	}
	if f.node == nil || f.httpClient == nil {
		return
	}
	peers := f.node.Store().ListEdgeNodes()
	var wg sync.WaitGroup
	for _, peer := range peers {
		if peer.Id == "" || peer.Id == f.localNodeID || peer.RaftAddress == "" {
			continue
		}
		targetURL := fmt.Sprintf("%s://%s%s?domain=%s", f.scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), internalCORSLearnedPath, url.QueryEscape(dom))
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, corsFanoutHTTPTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodDelete, target, nil)
			if err != nil {
				return
			}
			resp, err := f.httpClient.Do(req)
			if err != nil {
				return
			}
			_ = resp.Body.Close()
		}(targetURL)
	}
	wg.Wait()
}

// speedProbeFanoutAdapter implements admin.SpeedProbeFanout by combining local
// speed.Runner results with peer /speed/results.json over internal mTLS :4648.
type speedProbeFanoutAdapter struct {
	node        *cluster.Node
	localNodeID string
	runner      atomic.Pointer[speed.Runner]
	gate        atomic.Pointer[atomic.Bool]
	httpClient  *http.Client
	scheme      string
}

var _ admin.SpeedProbeFanout = (*speedProbeFanoutAdapter)(nil)

func newSpeedProbeFanoutAdapter(node *cluster.Node, localNodeID string, httpClient *http.Client, clusterTLS *cluster.TLSConfig) *speedProbeFanoutAdapter {
	scheme := "http"
	if clusterTLS != nil {
		scheme = "https"
	}
	return &speedProbeFanoutAdapter{
		node:        node,
		localNodeID: localNodeID,
		httpClient:  httpClient,
		scheme:      scheme,
	}
}

func (f *speedProbeFanoutAdapter) SetRunner(r *speed.Runner, gate *atomic.Bool) {
	f.runner.Store(r)
	f.gate.Store(gate)
}

func (f *speedProbeFanoutAdapter) QuerySpeedProbes(ctx context.Context) ([]speed.ResultsOutput, []admin.SpeedProbePeerError) {
	var (
		mu         sync.Mutex
		outputs    []speed.ResultsOutput
		peerErrors []admin.SpeedProbePeerError
	)

	if r := f.runner.Load(); r != nil {
		g := f.gate.Load()
		if g == nil || g.Load() {
			if local := r.Results(); len(local) > 0 {
				outputs = append(outputs, speed.BuildResultsJSON(local, f.localNodeID))
			}
		}
	}

	if f.node != nil && f.httpClient != nil {
		peers := f.node.Store().ListEdgeNodes()
		var wg sync.WaitGroup
		for _, peer := range peers {
			if peer.Id == "" || peer.Id == f.localNodeID || peer.RaftAddress == "" {
				continue
			}
			targetURL := fmt.Sprintf("%s://%s%s", f.scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), internalSpeedResultsPath)
			wg.Add(1)
			go func(peerID, target string) {
				defer wg.Done()
				reqCtx, cancel := context.WithTimeout(ctx, speedProbeFanoutHTTPTimeout)
				defer cancel()
				req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.SpeedProbePeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				resp, err := f.httpClient.Do(req)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.SpeedProbePeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					mu.Lock()
					peerErrors = append(peerErrors, admin.SpeedProbePeerError{NodeID: peerID, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)})
					mu.Unlock()
					return
				}
				var out speed.ResultsOutput
				if err := json.NewDecoder(io.LimitReader(resp.Body, maxInternalSpeedProbeBytes)).Decode(&out); err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.SpeedProbePeerError{NodeID: peerID, Error: "decode response: " + err.Error()})
					mu.Unlock()
					return
				}
				if out.Edge == "" {
					out.Edge = peerID
				}
				if len(out.Countries) > 0 {
					mu.Lock()
					outputs = append(outputs, out)
					mu.Unlock()
				}
			}(peer.Id, targetURL)
		}
		wg.Wait()
	}

	sort.Slice(peerErrors, func(i, j int) bool {
		return peerErrors[i].NodeID < peerErrors[j].NodeID
	})
	return outputs, peerErrors
}

// syncCometStore loads all Raft-replicated Comet profiles and domain bindings
// into cometMgr and hooks FSM updates for live reload. Returns a domain-binding
// reload function suitable for chaining inside SetDomainConfigChangeFunc.
func syncCometStore(node *cluster.Node, mgr *comet.Manager, logger *slog.Logger) func() {
	if node == nil || mgr == nil {
		return func() {}
	}
	syncProfiles := func() {
		profiles := node.Store().ListCometProfiles()
		mgr.SetProfiles(profiles)
		if logger != nil {
			logger.Info("synced comet profiles", "count", len(profiles))
		}
	}
	syncDomains := func() {
		domains := node.Store().ListDomains()
		bindings := make([]comet.DomainBinding, 0)
		for _, dc := range domains {
			if dc == nil || strings.TrimSpace(dc.CometProfile) == "" {
				continue
			}
			bindings = append(bindings, comet.DomainBinding{
				Domain:       dc.Domain,
				Profile:      dc.CometProfile,
				PathPrefixes: append([]string(nil), dc.CometPathPrefixes...),
			})
		}
		mgr.SetDomainBindings(bindings)
		if logger != nil {
			logger.Debug("synced comet domain bindings", "count", len(bindings))
		}
	}
	syncProfiles()
	syncDomains()
	node.FSM().SetCometChangeFunc(syncProfiles)
	return syncDomains
}

// cometFanoutAdapter implements admin.CometFanout by querying local and peer
// Comet stats and fanning out scoped purges over internal mTLS :4648.
type cometFanoutAdapter struct {
	node        *cluster.Node
	localNodeID string
	mgr         *comet.Manager
	httpClient  *http.Client
	scheme      string
}

func buildCometFanout(node *cluster.Node, localNodeID string, mgr *comet.Manager, httpClient *http.Client, clusterTLS *cluster.TLSConfig) admin.CometFanout {
	scheme := "http"
	if clusterTLS != nil {
		scheme = "https"
	}
	return &cometFanoutAdapter{
		node:        node,
		localNodeID: localNodeID,
		mgr:         mgr,
		httpClient:  httpClient,
		scheme:      scheme,
	}
}

func cometStatsToAdminNode(nodeID string, s comet.Stats) admin.CometNodeStats {
	id := s.NodeID
	if id == "" {
		id = nodeID
	}
	return admin.CometNodeStats{
		NodeID:      id,
		Enabled:     s.Enabled,
		Hits:        s.Hits,
		PeerHits:    s.PeerHits,
		Misses:      s.Misses,
		NegHits:     s.NegHits,
		Errors:      s.Errors,
		BytesServed: s.BytesServed,
		BytesSaved:  s.BytesSaved,
		CachedFiles: s.CachedFiles,
		CachedBytes: s.CachedBytes,
		MaxBytes:    s.MaxBytes,
		MaxFiles:    s.MaxFiles,
		Evictions:   s.Evictions,
		HitRate:     s.HitRate,
	}
}

func (f *cometFanoutAdapter) QueryCometStats(ctx context.Context, targetNode string) ([]admin.CometNodeStats, []admin.CometPeerError) {
	targetNode = strings.TrimSpace(targetNode)
	queryAll := targetNode == "" || targetNode == "all"

	var (
		mu         sync.Mutex
		nodesOut   []admin.CometNodeStats
		peerErrors []admin.CometPeerError
	)

	if f.mgr != nil && (queryAll || targetNode == f.localNodeID) {
		nodesOut = append(nodesOut, cometStatsToAdminNode(f.localNodeID, f.mgr.Stats()))
	}

	if f.node != nil && f.httpClient != nil && (queryAll || targetNode != f.localNodeID) {
		peers := f.node.Store().ListEdgeNodes()
		var wg sync.WaitGroup
		for _, peer := range peers {
			if peer.Id == "" || peer.Id == f.localNodeID || peer.RaftAddress == "" {
				continue
			}
			if !queryAll && peer.Id != targetNode {
				continue
			}
			targetURL := fmt.Sprintf("%s://%s%s", f.scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), comet.InternalStatsPath)
			wg.Add(1)
			go func(peerID, target string) {
				defer wg.Done()
				reqCtx, cancel := context.WithTimeout(ctx, cometFanoutHTTPTimeout)
				defer cancel()
				req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.CometPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				resp, err := f.httpClient.Do(req)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.CometPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					mu.Lock()
					peerErrors = append(peerErrors, admin.CometPeerError{NodeID: peerID, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)})
					mu.Unlock()
					return
				}
				var st comet.Stats
				if err := json.NewDecoder(io.LimitReader(resp.Body, maxInternalOriginCABodyBytes)).Decode(&st); err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.CometPeerError{NodeID: peerID, Error: "decode response: " + err.Error()})
					mu.Unlock()
					return
				}
				mu.Lock()
				nodesOut = append(nodesOut, cometStatsToAdminNode(peerID, st))
				mu.Unlock()
			}(peer.Id, targetURL)
		}
		wg.Wait()
	}

	sort.Slice(nodesOut, func(i, j int) bool {
		return nodesOut[i].NodeID < nodesOut[j].NodeID
	})
	sort.Slice(peerErrors, func(i, j int) bool {
		return peerErrors[i].NodeID < peerErrors[j].NodeID
	})
	return nodesOut, peerErrors
}

func (f *cometFanoutAdapter) PurgeComet(ctx context.Context, profile, pathPrefix string) (int64, map[string]string, error) {
	var (
		mu          sync.Mutex
		totalPurged int64
		edges       = make(map[string]string)
	)

	if f.mgr != nil {
		n, err := f.mgr.Purge(profile, pathPrefix)
		if err != nil {
			edges[f.localNodeID] = "error: " + err.Error()
		} else {
			totalPurged += n
			edges[f.localNodeID] = fmt.Sprintf("ok (%d)", n)
		}
	}

	if f.node != nil && f.httpClient != nil {
		payload, err := json.Marshal(comet.InternalPurgeRequest{
			Profile:    profile,
			PathPrefix: pathPrefix,
		})
		if err != nil {
			return totalPurged, edges, fmt.Errorf("marshal comet purge: %w", err)
		}
		peers := f.node.Store().ListEdgeNodes()
		var wg sync.WaitGroup
		for _, peer := range peers {
			if peer.Id == "" || peer.Id == f.localNodeID || peer.RaftAddress == "" {
				continue
			}
			targetURL := fmt.Sprintf("%s://%s%s", f.scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), comet.InternalPurgePath)
			wg.Add(1)
			go func(peerID, target string) {
				defer wg.Done()
				reqCtx, cancel := context.WithTimeout(ctx, cometFanoutHTTPTimeout)
				defer cancel()
				req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, bytes.NewReader(payload))
				if err != nil {
					mu.Lock()
					edges[peerID] = "error: " + err.Error()
					mu.Unlock()
					return
				}
				req.Header.Set("Content-Type", "application/json")
				resp, err := f.httpClient.Do(req)
				if err != nil {
					mu.Lock()
					edges[peerID] = "error: " + err.Error()
					mu.Unlock()
					return
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					mu.Lock()
					edges[peerID] = fmt.Sprintf("error: HTTP %d", resp.StatusCode)
					mu.Unlock()
					return
				}
				var out comet.InternalPurgeResponse
				if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
					mu.Lock()
					edges[peerID] = "error: decode: " + err.Error()
					mu.Unlock()
					return
				}
				mu.Lock()
				totalPurged += out.PurgedEntries
				edges[peerID] = fmt.Sprintf("ok (%d)", out.PurgedEntries)
				mu.Unlock()
			}(peer.Id, targetURL)
		}
		wg.Wait()
	}

	return totalPurged, edges, nil
}

// raftZoneSyncApplier returns a dns.ZoneSyncApplier that commits inbound
// secondary AXFR/IXFR zone sync payloads atomically through Raft.
func raftZoneSyncApplier(node *cluster.Node) dns.ZoneSyncApplier {
	return func(_ context.Context, payload *pb.DNSZoneSyncPayload) error {
		if node == nil {
			return fmt.Errorf("cluster node not initialized")
		}
		if !node.IsLeader() {
			return fmt.Errorf("not raft leader")
		}
		raw, err := proto.Marshal(payload)
		if err != nil {
			return fmt.Errorf("marshal dns zone sync payload: %w", err)
		}
		return node.Apply(&pb.RaftLogEntry{
			Type:    pb.EntryType_DNS_ZONE_SYNC_RECORDS,
			Payload: raw,
		}, 15*time.Second)
	}
}

// newInternalDNSRRLStatsHandler serves GET /internal/dns/rrl-stats over mTLS :4648.
func newInternalDNSRRLStatsHandler(h *dns.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var stats dns.RRLStats
		if h != nil {
			stats = h.RRLStats()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(stats)
	})
}

// dnsRRLFanoutAdapter implements admin.DNSRRLFanout by querying local and peer
// DNS RRL telemetry over internal mTLS :4648.
type dnsRRLFanoutAdapter struct {
	node        *cluster.Node
	localNodeID string
	handler     *dns.Handler
	httpClient  *http.Client
	scheme      string
}

func buildDNSRRLFanout(node *cluster.Node, localNodeID string, handler *dns.Handler, httpClient *http.Client, clusterTLS *cluster.TLSConfig) admin.DNSRRLFanout {
	scheme := "http"
	if clusterTLS != nil {
		scheme = "https"
	}
	return &dnsRRLFanoutAdapter{
		node:        node,
		localNodeID: localNodeID,
		handler:     handler,
		httpClient:  httpClient,
		scheme:      scheme,
	}
}

func (f *dnsRRLFanoutAdapter) QueryDNSRRLStats(ctx context.Context, targetNode string) ([]admin.DNSRRLNodeStats, []admin.DNSRRLPeerError) {
	targetNode = strings.TrimSpace(targetNode)
	queryAll := targetNode == "" || targetNode == "all"

	var (
		mu         sync.Mutex
		nodesOut   []admin.DNSRRLNodeStats
		peerErrors []admin.DNSRRLPeerError
	)

	if f.handler != nil && (queryAll || targetNode == f.localNodeID) {
		st := f.handler.RRLStats()
		nodesOut = append(nodesOut, admin.DNSRRLNodeStats{
			NodeID:  f.localNodeID,
			Enabled: st.Enabled,
			Dropped: st.Dropped,
			Slipped: st.Slipped,
			Allowed: st.Allowed,
		})
	}

	if f.node != nil && f.httpClient != nil && (queryAll || targetNode != f.localNodeID) {
		peers := f.node.Store().ListEdgeNodes()
		var wg sync.WaitGroup
		for _, peer := range peers {
			if peer.Id == "" || peer.Id == f.localNodeID || peer.RaftAddress == "" {
				continue
			}
			if !queryAll && peer.Id != targetNode {
				continue
			}
			targetURL := fmt.Sprintf("%s://%s%s", f.scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), internalDNSRRLStatsPath)
			wg.Add(1)
			go func(peerID, target string) {
				defer wg.Done()
				reqCtx, cancel := context.WithTimeout(ctx, cometFanoutHTTPTimeout)
				defer cancel()
				req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.DNSRRLPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				resp, err := f.httpClient.Do(req)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.DNSRRLPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					mu.Lock()
					peerErrors = append(peerErrors, admin.DNSRRLPeerError{NodeID: peerID, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)})
					mu.Unlock()
					return
				}
				var st dns.RRLStats
				if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&st); err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.DNSRRLPeerError{NodeID: peerID, Error: "decode response: " + err.Error()})
					mu.Unlock()
					return
				}
				mu.Lock()
				nodesOut = append(nodesOut, admin.DNSRRLNodeStats{
					NodeID:  peerID,
					Enabled: st.Enabled,
					Dropped: st.Dropped,
					Slipped: st.Slipped,
					Allowed: st.Allowed,
				})
				mu.Unlock()
			}(peer.Id, targetURL)
		}
		wg.Wait()
	}

	sort.Slice(nodesOut, func(i, j int) bool {
		return nodesOut[i].NodeID < nodesOut[j].NodeID
	})
	sort.Slice(peerErrors, func(i, j int) bool {
		return peerErrors[i].NodeID < peerErrors[j].NodeID
	})
	return nodesOut, peerErrors
}

// startClusterRLSync periodically pushes local Shield rate-limit deltas to all
// peer edges over mTLS :4648 and prunes stale peer windows.
func startClusterRLSync(ctx context.Context, node *cluster.Node, localNodeID string, coord *shield.ClusterRateCoordinator, client *http.Client, clusterTLS *cluster.TLSConfig, logger *slog.Logger) {
	if coord == nil || client == nil {
		return
	}
	scheme := "http"
	if clusterTLS != nil {
		scheme = "https"
	}
	ticker := time.NewTicker(clusterRLSyncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			coord.Prune(time.Now())
			batch := coord.ExportDeltas()
			if len(batch.Counters) == 0 {
				continue
			}
			payload, err := json.Marshal(batch)
			if err != nil {
				continue
			}
			peers := node.Store().ListEdgeNodes()
			var wg sync.WaitGroup
			for _, peer := range peers {
				if peer.Id == "" || peer.Id == localNodeID || peer.RaftAddress == "" {
					continue
				}
				targetURL := fmt.Sprintf("%s://%s%s", scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), internalRLDeltasPath)
				wg.Add(1)
				go func(url, peerID string) {
					defer wg.Done()
					reqCtx, cancel := context.WithTimeout(ctx, clusterRLPushHTTPTimeout)
					defer cancel()
					req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(payload))
					if err != nil {
						return
					}
					req.Header.Set("Content-Type", "application/json")
					resp, err := client.Do(req)
					if err != nil {
						logger.Debug("cluster RL delta push failed", "peer", peerID, "error", err)
						return
					}
					_ = resp.Body.Close()
				}(targetURL, peer.Id)
			}
			wg.Wait()
		}
	}
}

// sovereigntyResidencyReconciler actively scrubs restricted TLS private keys and
// cached payloads (RAM edge cache & Comet disk cache) whenever sovereignty policies
// or edge node geography metadata change via Raft FSM.
type sovereigntyResidencyReconciler struct {
	store         *config.Store
	localNodeID   string
	certStore     *certstore.Store
	responseCache *cache.Cache
	cometMgr      *comet.Manager
	torMgr        *tor.Manager
	logger        *slog.Logger
	triggerCh     chan struct{}
}

func newSovereigntyResidencyReconciler(
	store *config.Store,
	localNodeID string,
	certStore *certstore.Store,
	responseCache *cache.Cache,
	cometMgr *comet.Manager,
	torMgr *tor.Manager,
	logger *slog.Logger,
) *sovereigntyResidencyReconciler {
	if logger == nil {
		logger = slog.Default()
	}
	return &sovereigntyResidencyReconciler{
		store:         store,
		localNodeID:   localNodeID,
		certStore:     certStore,
		responseCache: responseCache,
		cometMgr:      cometMgr,
		torMgr:        torMgr,
		logger:        logger,
		triggerCh:     make(chan struct{}, 1),
	}
}

// Trigger schedules a non-blocking residency reconciliation pass (coalesced).
func (r *sovereigntyResidencyReconciler) Trigger() {
	if r == nil {
		return
	}
	select {
	case r.triggerCh <- struct{}{}:
	default:
	}
}

// Run processes coalesced reconciliation triggers until ctx is cancelled.
func (r *sovereigntyResidencyReconciler) Run(ctx context.Context) {
	if r == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.triggerCh:
			r.Reconcile()
		}
	}
}

// Reconcile immediately scrubs any locally stored TLS private keys and cached
// responses/media for domains whose effective sovereignty policy excludes localNodeID.
func (r *sovereigntyResidencyReconciler) Reconcile() (certsPurged int, ramPurged int, cometPurged int) {
	if r == nil || r.store == nil || r.localNodeID == "" {
		return 0, 0, 0
	}

	// 1. Strict TLS Private Key Residency scrub.
	if r.certStore != nil {
		for _, dom := range r.certStore.ListDomains() {
			eff := r.store.ResolveEffectiveSovereignty(dom)
			if !eff.StrictCertResidency() {
				continue
			}
			allowed, _ := r.store.IsNodeIDCompliantForDomain(dom, r.localNodeID)
			if allowed {
				continue
			}
			existed, err := r.certStore.PurgeAndScrub(dom)
			if err != nil {
				r.logger.Warn("sovereignty cert purge failed", "domain", dom, "node_id", r.localNodeID, "error", err)
				continue
			}
			if existed {
				certsPurged++
				r.logger.Info("sovereignty_cert_purged",
					"domain", dom,
					"node_id", r.localNodeID,
					"policy_source", eff.SourceLabel,
				)
			}
		}
	}

	// 2. Strict RAM edge-cache residency purge.
	if r.responseCache != nil {
		ramPurged = r.responseCache.PurgeMatching(func(host string) bool {
			eff := r.store.ResolveEffectiveSovereignty(host)
			if !eff.StrictCacheResidency() {
				return false
			}
			allowed, _ := r.store.IsNodeIDCompliantForDomain(host, r.localNodeID)
			return !allowed
		})
		if ramPurged > 0 {
			r.logger.Info("sovereignty_ram_cache_purged", "entries", ramPurged, "node_id", r.localNodeID)
		}
	}

	// 3. Strict Comet disk-cache residency purge.
	if r.cometMgr != nil {
		cometPurged = int(r.cometMgr.PurgeExcludedDomains())
		if cometPurged > 0 {
			r.logger.Info("sovereignty_comet_cache_purged", "entries", cometPurged, "node_id", r.localNodeID)
		}
	}

	// 4. Strict Tor v3 .onion private key residency scrub & re-election.
	if r.torMgr != nil {
		if scrubbed := r.torMgr.ScrubExcludedKeys(); scrubbed > 0 {
			r.logger.Info("sovereignty_tor_keys_scrubbed", "count", scrubbed, "node_id", r.localNodeID)
		}
		r.torMgr.TriggerReconcile()
	}

	return certsPurged, ramPurged, cometPurged
}

// --- Tor Manager Adapters & Fleet Status Fan-Out ---

type torPeerResolver struct {
	store  *config.Store
	scheme string
}

func (r *torPeerResolver) ListPeers() []tor.PeerNode {
	if r == nil || r.store == nil {
		return nil
	}
	scheme := r.scheme
	if scheme == "" {
		scheme = "https"
	}
	nodes := r.store.ListEdgeNodes()
	out := make([]tor.PeerNode, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || n.Id == "" || n.RaftAddress == "" {
			continue
		}
		out = append(out, tor.PeerNode{
			ID:           n.Id,
			InternalAddr: fmt.Sprintf("%s://%s", scheme, cluster.InternalAddrFromRaft(n.RaftAddress)),
		})
	}
	return out
}

type torControllerAdapter struct {
	store       *config.Store
	localNodeID string
	mgr         *tor.Manager
	client      *http.Client
	scheme      string
}

type haloClusterProposer struct {
	node *cluster.Node
}

func (p *haloClusterProposer) Propose(entryType pb.EntryType, msg proto.Message) error {
	payload, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	return p.node.Apply(&pb.RaftLogEntry{Type: entryType, Payload: payload}, 5*time.Second)
}

func newTorControllerAdapter(store *config.Store, localNodeID string, mgr *tor.Manager, httpClient *http.Client, clusterTLS *cluster.TLSConfig) *torControllerAdapter {
	scheme := "http"
	if clusterTLS != nil {
		scheme = "https"
	}
	return &torControllerAdapter{
		store:       store,
		localNodeID: localNodeID,
		mgr:         mgr,
		client:      httpClient,
		scheme:      scheme,
	}
}

func (a *torControllerAdapter) GenerateAndStoreKey(ctx context.Context, svc *pb.OnionServiceConfig) (string, error) {
	if a.mgr == nil {
		return "", fmt.Errorf("tor manager not initialized")
	}
	if svc == nil || svc.Id == "" {
		return "", fmt.Errorf("onion service id required")
	}
	key, err := tor.GenerateV3Key()
	if err != nil {
		return "", err
	}
	defer key.Zero()
	if err := a.mgr.StoreKeyAndDistribute(ctx, svc, key); err != nil {
		return "", err
	}
	return key.OnionAddress, nil
}

func (a *torControllerAdapter) ImportAndStoreKey(ctx context.Context, svc *pb.OnionServiceConfig, rawOrB64 string) (string, error) {
	if a.mgr == nil {
		return "", fmt.Errorf("tor manager not initialized")
	}
	if svc == nil || svc.Id == "" {
		return "", fmt.Errorf("onion service id required")
	}
	key, err := tor.ParseV3Key(rawOrB64)
	if err != nil {
		return "", err
	}
	defer key.Zero()
	if err := a.mgr.StoreKeyAndDistribute(ctx, svc, key); err != nil {
		return "", err
	}
	return key.OnionAddress, nil
}

func (a *torControllerAdapter) HasKey(serviceID string) bool {
	if a.mgr == nil {
		return false
	}
	return a.mgr.HasKey(serviceID)
}

func (a *torControllerAdapter) ActiveNodeID(serviceID string) string {
	if a.mgr == nil || a.store == nil {
		return ""
	}
	svc, ok := a.store.GetOnionService(serviceID)
	if !ok || svc == nil {
		return ""
	}
	return a.mgr.ElectActiveNode(svc)
}

func (a *torControllerAdapter) ResolveOnionBalanceNodes(svc *pb.OnionServiceConfig) []string {
	if a.mgr == nil {
		return nil
	}
	return a.mgr.ResolveOnionBalanceNodes(svc)
}

func (a *torControllerAdapter) DeleteKey(ctx context.Context, serviceID string) error {
	if a.mgr == nil {
		return nil
	}
	a.mgr.DeleteKeyClusterWide(ctx, serviceID)
	return nil
}

func convertTorNodeStatus(st tor.NodeStatus) admin.TorNodeStatus {
	svcs := make([]admin.TorServiceStatus, 0, len(st.ActiveServices))
	for _, s := range st.ActiveServices {
		var ob *admin.TorOnionBalanceStatus
		if s.OnionBalance != nil {
			backends := make([]admin.TorOnionBalanceBackendStatus, 0, len(s.OnionBalance.Backends))
			for _, b := range s.OnionBalance.Backends {
				backends = append(backends, admin.TorOnionBalanceBackendStatus{
					NodeID:         b.NodeID,
					BackendAddress: b.BackendAddress,
					Healthy:        b.Healthy,
					IntroPoints:    b.IntroPoints,
					LastFetchedAt:  b.LastFetchedAt,
					Error:          b.Error,
				})
			}
			ob = &admin.TorOnionBalanceStatus{
				Mode:              s.OnionBalance.Mode,
				CoordinatorNodeID: s.OnionBalance.CoordinatorNodeID,
				BackendCount:      s.OnionBalance.BackendCount,
				HealthyBackends:   s.OnionBalance.HealthyBackends,
				IntroPointCount:   s.OnionBalance.IntroPointCount,
				LastPublishedAt:   s.OnionBalance.LastPublishedAt,
				Backends:          backends,
			}
		}
		svcs = append(svcs, admin.TorServiceStatus{
			ID:           s.ID,
			OnionAddress: s.OnionAddress,
			Active:       s.Active,
			Error:        s.Error,
			OnionBalance: ob,
		})
	}
	return admin.TorNodeStatus{
		NodeID:           st.NodeID,
		TorOnionEligible: st.TorOnionEligible,
		Connected:        st.Connected,
		TorVersion:       st.TorVersion,
		SingleOnionMode:  st.SingleOnionMode,
		OBBackendAddress: st.OBBackendAddress,
		ActiveServices:   svcs,
		ExitListCount:    st.ExitListCount,
		ExitListUpdated:  st.ExitListUpdatedAt,
		Error:            st.Error,
	}
}

func (a *torControllerAdapter) FleetStatus(ctx context.Context, node string) (admin.TorFleetStatus, error) {
	node = strings.TrimSpace(node)
	allNodes := node == "" || node == "all"

	exitEnabled := true
	if a.store != nil {
		if g := a.store.GetGlobalSettings(); g != nil && g.TorExitListEnabled == pb.TriState_TRI_STATE_DISABLED {
			exitEnabled = false
		}
	}

	var (
		mu         sync.Mutex
		nodesOut   []admin.TorNodeStatus
		peerErrors []admin.TorPeerError
	)

	if a.mgr != nil && (allNodes || node == a.localNodeID) {
		nodesOut = append(nodesOut, convertTorNodeStatus(a.mgr.Status()))
	}

	if a.store != nil && a.client != nil && (allNodes || node != a.localNodeID) {
		var wg sync.WaitGroup
		for _, peer := range a.store.ListEdgeNodes() {
			if peer == nil || peer.Id == "" || peer.Id == a.localNodeID || peer.RaftAddress == "" {
				continue
			}
			if !allNodes && peer.Id != node {
				continue
			}
			targetURL := fmt.Sprintf("%s://%s%s", a.scheme, cluster.InternalAddrFromRaft(peer.RaftAddress), tor.InternalStatusPath)
			wg.Add(1)
			go func(peerID, u string) {
				defer wg.Done()
				reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.TorPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				resp, err := a.client.Do(req)
				if err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.TorPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					mu.Lock()
					peerErrors = append(peerErrors, admin.TorPeerError{NodeID: peerID, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)})
					mu.Unlock()
					return
				}
				var st tor.NodeStatus
				if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&st); err != nil {
					mu.Lock()
					peerErrors = append(peerErrors, admin.TorPeerError{NodeID: peerID, Error: err.Error()})
					mu.Unlock()
					return
				}
				if st.NodeID == "" {
					st.NodeID = peerID
				}
				mu.Lock()
				nodesOut = append(nodesOut, convertTorNodeStatus(st))
				mu.Unlock()
			}(peer.Id, targetURL)
		}
		wg.Wait()
	}

	sort.Slice(nodesOut, func(i, j int) bool { return nodesOut[i].NodeID < nodesOut[j].NodeID })
	sort.Slice(peerErrors, func(i, j int) bool { return peerErrors[i].NodeID < peerErrors[j].NodeID })

	var connectedNodes, activeOnions, maxExitCount int
	var latestExitUpdated string
	for _, n := range nodesOut {
		if n.Connected {
			connectedNodes++
		}
		for _, svc := range n.ActiveServices {
			if svc.Active {
				activeOnions++
			}
		}
		if n.ExitListCount > maxExitCount {
			maxExitCount = n.ExitListCount
		}
		if n.ExitListUpdated > latestExitUpdated {
			latestExitUpdated = n.ExitListUpdated
		}
	}

	totalNodes := len(nodesOut) + len(peerErrors)
	if allNodes && a.store != nil {
		if reg := len(a.store.ListEdgeNodes()); reg > totalNodes {
			totalNodes = reg
		}
	}

	return admin.TorFleetStatus{
		ExitListEnabled:  exitEnabled,
		ExitListCount:    maxExitCount,
		ExitListUpdated:  latestExitUpdated,
		ConnectedNodes:   connectedNodes,
		TotalNodes:       totalNodes,
		ActiveOnionCount: activeOnions,
		Nodes:            nodesOut,
		PeerErrors:       peerErrors,
	}, nil
}
