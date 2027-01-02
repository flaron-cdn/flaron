package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/flaron-cdn/flaron/internal/aurora"
	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/halo"
	haloemail "github.com/flaron-cdn/flaron/internal/halo/email"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
	"github.com/flaron-cdn/flaron/internal/plasma"
	"github.com/flaron-cdn/flaron/internal/quasar/control"
	"github.com/flaron-cdn/flaron/internal/secrets"
	"github.com/flaron-cdn/flaron/internal/spark"
	"google.golang.org/protobuf/proto"
)

const raftTimeout = 5 * time.Second

// MaxAPIBodySize limits the request body for admin API endpoints (1 MB).
const MaxAPIBodySize = 1 << 20

// RaftProposer abstracts the Raft apply/leader interface for testing.
type RaftProposer interface {
	Apply(entry *pb.RaftLogEntry, timeout time.Duration) error
	IsLeader() bool
	LeaderAddress() string
}

// ClusterManager abstracts Raft cluster management operations.
type ClusterManager interface {
	LeadershipTransfer(targetID string) error
	RemoveServer(id string) error
}

// Handler serves the admin API endpoints for DNS and domain management.
type Handler struct {
	store               *config.Store
	proposer            RaftProposer
	cluster             ClusterManager
	clusterInfo         ClusterInfoProvider
	certRenewer         CertRenewer
	certManager         CertStoreManager
	wafReloader         WAFReloader
	analytics           AnalyticsQuerier
	analyticsFanout     AnalyticsFanout
	auroraStore         *aurora.Store
	secretStore         *secrets.Store
	sparkStore          *spark.Store
	plasmaStore         *plasma.Store
	nebulaStore         *nebulastore.Store
	nebulaHinter        NebulaHintQueuer
	quasarControl       *control.Service
	authSvc             *Service
	sessionManager      *SessionManager
	auditStore          AuditStore
	nodeDrainController NodeDrainController
	cachePurgeFanout    CachePurgeFanout
	originCAFanout      OriginCAFanout
	corsFanout          CORSFanout
	cometFanout         CometFanout
	dnsSecondarySyncer  DNSSecondarySyncer
	dnsPoolHealth       DNSPoolHealthProvider
	dnsRRLFanout        DNSRRLFanout
	speedProbeFanout    SpeedProbeFanout
	torController       TorController
	originPKISecret     string
	tunnelStatus        TunnelStatusProvider
	haloEmailSenderOpts []haloemail.Option
	haloDEKMgr          *halo.DEKManager
	haloWebhooks        *halo.WebhookDispatcher
	haloStore           *halo.Store
	haloMutator         halo.Mutator
	haloClusterSecret   []byte
	ddnsLimiter         *ddnsRateLimiter
	originTLSInsecure   bool
	nodeID              string
	defaultNSDomain     string
	certCheckTrigger    func()
	logger              *slog.Logger
	internalClient      *http.Client
	clusterTLS          bool
	drainFunc           func(bool)
	cachePurgeFunc      func(string)
}

// Option configures optional Handler behavior.
type Option func(*Handler)

// WithDefaultNSDomain sets the NS domain used to auto-populate zones
// created without explicit nameservers.
func WithDefaultNSDomain(domain string) Option {
	return func(h *Handler) { h.defaultNSDomain = domain }
}

// WithCertCheckTrigger sets a callback invoked after a domain is created
// so the ACME manager can issue a cert immediately.
func WithCertCheckTrigger(fn func()) Option {
	return func(h *Handler) { h.certCheckTrigger = fn }
}

// WithClusterManager sets the cluster management interface for
// leadership transfer and voter removal.
func WithClusterManager(cm ClusterManager) Option {
	return func(h *Handler) { h.cluster = cm }
}

// WithLogger sets the logger for the admin handler.
func WithLogger(l *slog.Logger) Option {
	return func(h *Handler) { h.logger = l }
}

func WithClusterInfo(ci ClusterInfoProvider) Option {
	return func(h *Handler) { h.clusterInfo = ci }
}

func WithCertRenewer(cr CertRenewer) Option {
	return func(h *Handler) { h.certRenewer = cr }
}

// WithCertManager sets the PEM upload and certificate deletion manager.
func WithCertManager(cm CertStoreManager) Option {
	return func(h *Handler) { h.certManager = cm }
}

func WithWAFReloader(wr WAFReloader) Option {
	return func(h *Handler) { h.wafReloader = wr }
}

func WithAnalytics(aq AnalyticsQuerier) Option {
	return func(h *Handler) { h.analytics = aq }
}

// WithAnalyticsFanout attaches a cluster-wide analytics & security fan-out client
// (typically *analytics.ClusterAnalyticsFanout).
func WithAnalyticsFanout(af AnalyticsFanout) Option {
	return func(h *Handler) { h.analyticsFanout = af }
}

func WithAuroraStore(s *aurora.Store) Option {
	return func(h *Handler) { h.auroraStore = s }
}

func WithSecretStore(s *secrets.Store) Option {
	return func(h *Handler) { h.secretStore = s }
}

func WithSparkStore(s *spark.Store) Option {
	return func(h *Handler) { h.sparkStore = s }
}

func WithPlasmaStore(s *plasma.Store) Option {
	return func(h *Handler) { h.plasmaStore = s }
}

func WithInternalClient(c *http.Client) Option {
	return func(h *Handler) { h.internalClient = c }
}

func WithClusterTLS(enabled bool) Option {
	return func(h *Handler) { h.clusterTLS = enabled }
}

// WithQuasarControl enables the Quasar bucket admin API routes.
func WithQuasarControl(s *control.Service) Option {
	return func(h *Handler) { h.quasarControl = s }
}

// WithAuthService attaches the auth Service for lockout inspection and unlock.
func WithAuthService(svc *Service) Option {
	return func(h *Handler) { h.authSvc = svc }
}

// WithSessionManager attaches the SessionManager for live signing-key rotation.
func WithSessionManager(sm *SessionManager) Option {
	return func(h *Handler) { h.sessionManager = sm }
}

// WithAuditStore attaches an AuditStore for logging CRUD mutations and serving GET /api/v1/audit.
func WithAuditStore(s AuditStore) Option {
	return func(h *Handler) { h.auditStore = s }
}

// WithDrainFunc injects a callback invoked by POST /api/v1/node/drain to toggle
// the local edge node's health drain state.
func WithDrainFunc(fn func(bool)) Option {
	return func(h *Handler) { h.drainFunc = fn }
}

// WithNodeDrainController enables per-node drain/undrain & drain status fan-out.
func WithNodeDrainController(c NodeDrainController) Option {
	return func(h *Handler) { h.nodeDrainController = c }
}

// WithCachePurgeFunc injects a callback invoked by POST /api/v1/domains/{domain}/cache/purge.
func WithCachePurgeFunc(fn func(string)) Option {
	return func(h *Handler) { h.cachePurgeFunc = fn }
}

// WithCachePurgeFanout enables cluster-wide cache purge fan-out over mTLS :4648.
func WithCachePurgeFanout(f CachePurgeFanout) Option {
	return func(h *Handler) { h.cachePurgeFanout = f }
}

// WithOriginCAFanout enables cluster-wide rejected/untrusted origin CA discovery
// and cache invalidation across the edge fleet.
func WithOriginCAFanout(f OriginCAFanout) Option {
	return func(h *Handler) { h.originCAFanout = f }
}

// WithCORSFanout enables cluster-wide learned CORS preflight aggregation and clearing.
func WithCORSFanout(f CORSFanout) Option {
	return func(h *Handler) { h.corsFanout = f }
}

// WithCometFanout enables cluster-wide Comet media cache stats and purge fan-out.
func WithCometFanout(f CometFanout) Option {
	return func(h *Handler) { h.cometFanout = f }
}

// WithDNSSecondarySyncer enables manual inbound AXFR/IXFR sync via POST /api/v1/dns/zones/{zone}/sync.
func WithDNSSecondarySyncer(s DNSSecondarySyncer) Option {
	return func(h *Handler) { h.dnsSecondarySyncer = s }
}

// WithDNSPoolHealthProvider attaches live endpoint health status to DNS Pool API responses.
func WithDNSPoolHealthProvider(p DNSPoolHealthProvider) Option {
	return func(h *Handler) { h.dnsPoolHealth = p }
}

// WithDNSRRLFanout enables cluster-wide DNS Response Rate Limiting telemetry fan-out.
func WithDNSRRLFanout(f DNSRRLFanout) Option {
	return func(h *Handler) { h.dnsRRLFanout = f }
}

// WithSpeedProbeFanout enables cluster-wide speed probe reachability aggregation.
func WithSpeedProbeFanout(f SpeedProbeFanout) Option {
	return func(h *Handler) { h.speedProbeFanout = f }
}

// WithTorController attaches the Tor manager for v3 .onion key lifecycle and fleet status.
func WithTorController(tc TorController) Option {
	return func(h *Handler) { h.torController = tc }
}

// SetTorController attaches or replaces the TorController after Handler construction.
func (h *Handler) SetTorController(tc TorController) {
	h.torController = tc
}

// WithHaloEmailSenderOptions configures optional halo/email.NewSender options (primarily for tests).
func WithHaloEmailSenderOptions(opts ...haloemail.Option) Option {
	return func(h *Handler) { h.haloEmailSenderOpts = append(h.haloEmailSenderOpts, opts...) }
}

// WithHaloDEKManager attaches the sovereignty-scoped Halo realm DEK manager.
func WithHaloDEKManager(dm *halo.DEKManager) Option {
	return func(h *Handler) { h.haloDEKMgr = dm }
}

// WithHaloWebhookDispatcher attaches the Halo lifecycle webhook dispatcher.
func WithHaloWebhookDispatcher(wd *halo.WebhookDispatcher) Option {
	return func(h *Handler) { h.haloWebhooks = wd }
}

// WithHaloStore attaches the decrypted in-memory Halo store for encrypted realms.
func WithHaloStore(hs *halo.Store) Option {
	return func(h *Handler) { h.haloStore = hs }
}

// WithHaloMutator attaches the Halo mutator so compliant followers can write encrypted realm users/tokens.
func WithHaloMutator(m halo.Mutator) Option {
	return func(h *Handler) { h.haloMutator = m }
}

// WithHaloClusterSecret sets the cluster secret used to encrypt webhook secrets for unencrypted realms.
func WithHaloClusterSecret(secret []byte) Option {
	return func(h *Handler) { h.haloClusterSecret = append([]byte(nil), secret...) }
}

// WithOriginTLSInsecure records whether FLARON_ORIGIN_TLS_INSECURE is enabled so
// the Origin CAs UI can guide operators through zero-downtime private CA migration.
func WithOriginTLSInsecure(insecure bool) Option {
	return func(h *Handler) { h.originTLSInsecure = insecure }
}

// WithOriginPKISecret sets the cluster secret used to encrypt managed origin CA
// private keys and ACME EAB HMAC keys at rest in Raft.
func WithOriginPKISecret(secret string) Option {
	return func(h *Handler) { h.originPKISecret = secret }
}

// WithTunnelStatusProvider attaches live cluster-wide tunnel connectivity reporting.
func WithTunnelStatusProvider(p TunnelStatusProvider) Option {
	return func(h *Handler) { h.tunnelStatus = p }
}

func NewHandler(store *config.Store, proposer RaftProposer, opts ...Option) *Handler {
	h := &Handler{
		store:       store,
		proposer:    proposer,
		logger:      slog.Default(),
		ddnsLimiter: newDDNSRateLimiter(),
	}
	for _, o := range opts {
		o(h)
	}
	return h
}

// Routes returns an http.Handler with all admin API routes registered and
// mutation audit logging enabled.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()

	// Identity & self-service
	mux.HandleFunc("GET /api/v1/me", h.requireAuth(h.handleGetMe))
	mux.HandleFunc("GET /api/v1/me/security", h.requireAuth(h.handleGetMeSecurity))
	mux.HandleFunc("PUT /api/v1/me/password", h.requireAuth(h.handleChangeOwnPassword))
	mux.HandleFunc("POST /api/v1/me/totp/begin", h.requireAuth(h.handleTOTPBegin))
	mux.HandleFunc("POST /api/v1/me/totp/confirm", h.requireAuth(h.handleTOTPConfirm))
	mux.HandleFunc("DELETE /api/v1/me/totp", h.requireAuth(h.handleTOTPDisable))
	mux.HandleFunc("POST /api/v1/me/recovery-codes/regenerate", h.requireAuth(h.handleRegenerateRecoveryCodes))
	mux.HandleFunc("POST /api/v1/me/passkeys/begin", h.requireAuth(h.handlePasskeyRegisterBegin))
	mux.HandleFunc("POST /api/v1/me/passkeys/finish", h.requireAuth(h.handlePasskeyRegisterFinish))
	mux.HandleFunc("PATCH /api/v1/me/passkeys/{id}", h.requireAuth(h.handlePasskeyRename))
	mux.HandleFunc("DELETE /api/v1/me/passkeys/{id}", h.requireAuth(h.handlePasskeyDelete))
	mux.HandleFunc("POST /api/v1/me/revoke-sessions", h.requireAuth(h.handleRevokeOwnSessions))

	// DNS Zones, Records, DNSSEC, Pools, Tokens & RRL
	mux.HandleFunc("GET /api/v1/dns/zones", h.requireAuth(h.handleListZones))
	mux.HandleFunc("POST /api/v1/dns/zones", h.requireAuth(h.handleCreateZone))
	mux.HandleFunc("GET /api/v1/dns/zones/{zone}", h.requireAuth(h.handleGetZone))
	mux.HandleFunc("PATCH /api/v1/dns/zones/{zone}", h.requireAuth(h.handlePatchZone))
	mux.HandleFunc("DELETE /api/v1/dns/zones/{zone}", h.requireAuth(h.requireAdmin(h.handleDeleteZone)))
	mux.HandleFunc("POST /api/v1/dns/zones/{zone}/sync", h.requireAuth(h.requireManage(h.handleSyncZone)))
	mux.HandleFunc("GET /api/v1/dns/zones/{zone}/records", h.requireAuth(h.handleListRecords))
	mux.HandleFunc("POST /api/v1/dns/zones/{zone}/records", h.requireAuth(h.handleCreateRecord))
	mux.HandleFunc("PUT /api/v1/dns/zones/{zone}/records/{name}/{type}", h.requireAuth(h.handleUpdateRecord))
	mux.HandleFunc("DELETE /api/v1/dns/zones/{zone}/records/{name}/{type}", h.requireAuth(h.handleDeleteRecord))

	mux.HandleFunc("GET /api/v1/dns/zones/{zone}/dnssec", h.requireAuth(h.handleGetZoneDNSSEC))
	mux.HandleFunc("PUT /api/v1/dns/zones/{zone}/dnssec", h.requireAuth(h.requireManage(h.handleUpdateZoneDNSSEC)))
	mux.HandleFunc("POST /api/v1/dns/zones/{zone}/dnssec/rollover", h.requireAuth(h.requireManage(h.handleRolloverZoneDNSSEC)))

	mux.HandleFunc("GET /api/v1/dns/zones/{zone}/tokens", h.requireAuth(h.handleListDNSTokens))
	mux.HandleFunc("POST /api/v1/dns/zones/{zone}/tokens", h.requireAuth(h.handleCreateDNSToken))
	mux.HandleFunc("PUT /api/v1/dns/zones/{zone}/tokens/{id}", h.requireAuth(h.handleUpdateDNSToken))
	mux.HandleFunc("DELETE /api/v1/dns/zones/{zone}/tokens/{id}", h.requireAuth(h.handleDeleteDNSToken))

	mux.HandleFunc("GET /api/v1/dns/pools", h.requireAuth(h.handleListDNSPools))
	mux.HandleFunc("POST /api/v1/dns/pools", h.requireAuth(h.requireManage(h.handleCreateDNSPool)))
	mux.HandleFunc("GET /api/v1/dns/pools/{name}", h.requireAuth(h.handleGetDNSPool))
	mux.HandleFunc("PUT /api/v1/dns/pools/{name}", h.requireAuth(h.requireManage(h.handleUpdateDNSPool)))
	mux.HandleFunc("DELETE /api/v1/dns/pools/{name}", h.requireAuth(h.requireManage(h.handleDeleteDNSPool)))
	mux.HandleFunc("GET /api/v1/dns/pools/{name}/health", h.requireAuth(h.handleGetDNSPoolHealth))

	mux.HandleFunc("GET /api/v1/dns/rrl/stats", h.requireAuth(h.requireManage(h.handleDNSRRLStats)))

	// Public Scoped Token DDNS & ACME DNS-01 Endpoints (token-auth + rate-limited)
	mux.HandleFunc("GET /api/v1/ddns/update", h.handleDDNSUpdate)
	mux.HandleFunc("POST /api/v1/ddns/update", h.handleDDNSUpdate)
	mux.HandleFunc("POST /api/v1/ddns/acme/present", h.handleDDNSACMEPresent)
	mux.HandleFunc("POST /api/v1/ddns/acme/cleanup", h.handleDDNSACMECleanup)

	// Origins
	mux.HandleFunc("GET /api/v1/origins", h.requireAuth(h.handleListOrigins))
	mux.HandleFunc("POST /api/v1/origins", h.requireAuth(h.requireManage(h.handleCreateOrigin)))
	mux.HandleFunc("GET /api/v1/origins/{name}", h.requireAuth(h.handleGetOrigin))
	mux.HandleFunc("PUT /api/v1/origins/{name}", h.requireAuth(h.requireManage(h.handleUpdateOrigin)))
	mux.HandleFunc("DELETE /api/v1/origins/{name}", h.requireAuth(h.requireManage(h.handleDeleteOrigin)))

	// Per-Origin Pinned CAs (manage-scoped), Origin Certs, mTLS, ACME EAB & Tunnels
	mux.HandleFunc("GET /api/v1/origins/{name}/pinned-cas", h.requireAuth(h.requireManage(h.handleListOriginPinnedCAs)))
	mux.HandleFunc("POST /api/v1/origins/{name}/pinned-cas", h.requireAuth(h.requireManage(h.handlePinOriginCA)))
	mux.HandleFunc("DELETE /api/v1/origins/{name}/pinned-cas/{id}", h.requireAuth(h.requireManage(h.handleUnpinOriginCA)))
	mux.HandleFunc("POST /api/v1/origins/{name}/rejected-cas/{fingerprint}/pin", h.requireAuth(h.requireManage(h.handlePinRejectedCAForOrigin)))
	mux.HandleFunc("POST /api/v1/origins/{name}/origin-cert", h.requireAuth(h.requireManage(h.handleMintOriginCert)))
	mux.HandleFunc("GET /api/v1/origins/{name}/mtls-ca.pem", h.requireAuth(h.requireManage(h.handleGetPerOriginMTLSCAPEM)))
	mux.HandleFunc("POST /api/v1/origins/{name}/mtls-ca/rotate", h.requireAuth(h.requireManage(h.handleRotatePerOriginMTLSCA)))
	mux.HandleFunc("GET /api/v1/origins/{name}/acme-eab", h.requireAuth(h.requireManage(h.handleListOriginACMEEABs)))
	mux.HandleFunc("POST /api/v1/origins/{name}/acme-eab", h.requireAuth(h.requireManage(h.handleCreateOriginACMEEAB)))
	mux.HandleFunc("DELETE /api/v1/origins/{name}/acme-eab/{kid}", h.requireAuth(h.requireManage(h.handleDeleteOriginACMEEAB)))
	mux.HandleFunc("GET /api/v1/origins/{name}/tunnel-tokens", h.requireAuth(h.requireManage(h.handleListOriginTunnelTokens)))
	mux.HandleFunc("POST /api/v1/origins/{name}/tunnel-tokens", h.requireAuth(h.requireManage(h.handleCreateOriginTunnelToken)))
	mux.HandleFunc("DELETE /api/v1/origins/{name}/tunnel-tokens/{id}", h.requireAuth(h.requireManage(h.handleDeleteOriginTunnelToken)))
	mux.HandleFunc("GET /api/v1/origins/{name}/tunnel-status", h.requireAuth(h.requireManage(h.handleGetOriginTunnelStatus)))

	// Nameserver groups
	mux.HandleFunc("GET /api/v1/nameservers", h.requireAuth(h.handleListNameserverGroups))
	mux.HandleFunc("POST /api/v1/nameservers", h.requireAuth(h.requireManage(h.handleCreateNameserverGroup)))
	mux.HandleFunc("GET /api/v1/nameservers/{name}", h.requireAuth(h.handleGetNameserverGroup))
	mux.HandleFunc("PUT /api/v1/nameservers/{name}", h.requireAuth(h.requireManage(h.handleUpdateNameserverGroup)))
	mux.HandleFunc("DELETE /api/v1/nameservers/{name}", h.requireAuth(h.requireManage(h.handleDeleteNameserverGroup)))

	// Proxy Domains & Bulk
	mux.HandleFunc("GET /api/v1/domains", h.requireAuth(h.handleListDomains))
	mux.HandleFunc("POST /api/v1/domains", h.requireAuth(h.handleCreateDomain))
	mux.HandleFunc("POST /api/v1/domains/bulk", h.requireAuth(h.handleBulkUpdateDomains))
	mux.HandleFunc("GET /api/v1/domains/{domain}", h.requireAuth(h.handleGetDomain))
	mux.HandleFunc("PUT /api/v1/domains/{domain}", h.requireAuth(h.handleUpdateDomain))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}", h.requireAuth(h.handleDeleteDomain))

	// Users & Lockouts
	mux.HandleFunc("GET /api/v1/users", h.requireAuth(h.requireAdmin(h.handleListUsers)))
	mux.HandleFunc("POST /api/v1/users", h.requireAuth(h.requireAdmin(h.handleCreateUser)))
	mux.HandleFunc("GET /api/v1/users/{username}", h.requireAuth(h.requireAdmin(h.handleGetUser)))
	mux.HandleFunc("PUT /api/v1/users/{username}", h.requireAuth(h.requireAdmin(h.handleUpdateUser)))
	mux.HandleFunc("DELETE /api/v1/users/{username}", h.requireAuth(h.requireAdmin(h.handleDeleteUser)))
	mux.HandleFunc("GET /api/v1/users/{username}/lockout", h.requireAuth(h.requireAdmin(h.handleGetUserLockout)))
	mux.HandleFunc("DELETE /api/v1/users/{username}/lockout", h.requireAuth(h.requireAdmin(h.handleUnlockUser)))
	mux.HandleFunc("POST /api/v1/users/{username}/reset-mfa", h.requireAuth(h.requireAdmin(h.handleAdminResetMFA)))
	mux.HandleFunc("POST /api/v1/users/{username}/revoke-sessions", h.requireAuth(h.requireAdmin(h.handleAdminRevokeSessions)))

	// API Keys
	mux.HandleFunc("GET /api/v1/keys", h.requireAuth(h.handleListKeys))
	mux.HandleFunc("POST /api/v1/keys", h.requireAuth(h.handleCreateKey))
	mux.HandleFunc("DELETE /api/v1/keys/{id}", h.requireAuth(h.handleDeleteKey))

	// TLS Certificates, Renewal Locks & Trusted Origin CAs
	mux.HandleFunc("GET /api/v1/certs", h.requireAuth(h.handleListCerts))
	mux.HandleFunc("POST /api/v1/certs", h.requireAuth(h.requireManage(h.handleUploadCert)))
	mux.HandleFunc("GET /api/v1/certs/locks", h.requireAuth(h.requireManage(h.handleListCertLocks)))
	mux.HandleFunc("POST /api/v1/certs/bulk-renew", h.requireAuth(h.requireManage(h.handleBulkRenewCerts)))
	mux.HandleFunc("GET /api/v1/certs/{domain}", h.requireAuth(h.handleGetCert))
	mux.HandleFunc("DELETE /api/v1/certs/{domain}", h.requireAuth(h.requireManage(h.handleDeleteCert)))
	mux.HandleFunc("POST /api/v1/certs/{domain}/renew", h.requireAuth(h.requireManage(h.handleRenewCert)))
	mux.HandleFunc("DELETE /api/v1/certs/{domain}/lock", h.requireAuth(h.requireManage(h.handleReleaseCertLock)))

	mux.HandleFunc("GET /api/v1/origin-cas", h.requireAuth(h.requireManage(h.handleListOriginCAs)))
	mux.HandleFunc("POST /api/v1/origin-cas", h.requireAuth(h.requireAdmin(h.handleCreateOriginCA)))
	mux.HandleFunc("DELETE /api/v1/origin-cas/{id}", h.requireAuth(h.requireAdmin(h.handleDeleteOriginCA)))
	mux.HandleFunc("GET /api/v1/origin-cas/rejected", h.requireAuth(h.requireManage(h.handleListRejectedOriginCAs)))
	mux.HandleFunc("POST /api/v1/origin-cas/rejected/{fingerprint}/trust", h.requireAuth(h.requireAdmin(h.handleTrustRejectedOriginCA)))

	// Flaron Managed Origin CA & Edge->Origin Cluster mTLS CA
	mux.HandleFunc("GET /api/v1/origin-ca/status", h.requireAuth(h.handleGetOriginCAStatus))
	mux.HandleFunc("GET /api/v1/origin-ca/root.pem", h.requireAuth(h.handleGetOriginCARootPEM))
	mux.HandleFunc("POST /api/v1/origin-ca/init", h.requireAuth(h.requireManage(h.handleInitOriginCA)))
	mux.HandleFunc("POST /api/v1/origin-ca/rotate", h.requireAuth(h.requireAdmin(h.handleRotateOriginCA)))
	mux.HandleFunc("GET /api/v1/origin-mtls/status", h.requireAuth(h.handleGetOriginMTLSStatus))
	mux.HandleFunc("GET /api/v1/origin-mtls/ca.pem", h.requireAuth(h.handleGetOriginMTLSClusterCAPEM))
	mux.HandleFunc("POST /api/v1/origin-mtls/ca/init", h.requireAuth(h.requireManage(h.handleInitOriginMTLSCA)))
	mux.HandleFunc("POST /api/v1/origin-mtls/ca/rotate", h.requireAuth(h.requireAdmin(h.handleRotateOriginMTLSCA)))

	// Comet Pull-Through Media Cache
	mux.HandleFunc("GET /api/v1/comet/profiles", h.requireAuth(h.handleListCometProfiles))
	mux.HandleFunc("POST /api/v1/comet/profiles", h.requireAuth(h.requireManage(h.handleCreateCometProfile)))
	mux.HandleFunc("GET /api/v1/comet/profiles/{name}", h.requireAuth(h.handleGetCometProfile))
	mux.HandleFunc("PUT /api/v1/comet/profiles/{name}", h.requireAuth(h.requireManage(h.handleUpdateCometProfile)))
	mux.HandleFunc("DELETE /api/v1/comet/profiles/{name}", h.requireAuth(h.requireManage(h.handleDeleteCometProfile)))
	mux.HandleFunc("GET /api/v1/comet/stats", h.requireAuth(h.requireManage(h.handleCometStats)))
	mux.HandleFunc("POST /api/v1/comet/purge", h.requireAuth(h.requireManage(h.handleCometPurge)))

	// Cluster, Nodes, Drain & Peer Allowlist
	mux.HandleFunc("GET /api/v1/cluster/status", h.requireAuth(h.handleClusterStatus))
	mux.HandleFunc("POST /api/v1/cluster/transfer-leadership", h.requireAuth(h.requireAdmin(h.handleTransferLeadership)))
	mux.HandleFunc("POST /api/v1/cluster/remove-voter", h.requireAuth(h.requireAdmin(h.handleRemoveVoter)))
	mux.HandleFunc("GET /api/v1/cluster/allowed-peers", h.requireAuth(h.requireAdmin(h.handleListAllowedPeers)))
	mux.HandleFunc("POST /api/v1/cluster/allowed-peers", h.requireAuth(h.requireAdmin(h.handleAddAllowedPeer)))
	mux.HandleFunc("PUT /api/v1/cluster/allowed-peers", h.requireAuth(h.requireAdmin(h.handleUpdateAllowedPeer)))
	mux.HandleFunc("DELETE /api/v1/cluster/allowed-peers", h.requireAuth(h.requireAdmin(h.handleDeleteAllowedPeer)))
	mux.HandleFunc("DELETE /api/v1/cluster/allowed-peers/{ip...}", h.requireAuth(h.requireAdmin(h.handleDeleteAllowedPeer)))

	mux.HandleFunc("GET /api/v1/edges/cidrs", h.requireAuth(h.handleGetEdgeCIDRs))
	mux.HandleFunc("GET /api/v1/edges", h.requireAuth(h.handleListEdges))
	mux.HandleFunc("GET /api/v1/edges/{id}", h.requireAuth(h.handleGetEdge))
	mux.HandleFunc("PUT /api/v1/edges/{id}", h.requireAuth(h.requireAdmin(h.handleUpdateEdge)))
	mux.HandleFunc("DELETE /api/v1/edges/{id}", h.requireAuth(h.requireAdmin(h.handleDeleteEdge)))
	mux.HandleFunc("GET /api/v1/nodes/{id}/drain", h.requireAuth(h.requireAdmin(h.handleGetNodeDrain)))
	mux.HandleFunc("POST /api/v1/nodes/{id}/drain", h.requireAuth(h.requireAdmin(h.handleSetNodeDrain)))
	mux.HandleFunc("POST /api/v1/node/drain", h.requireAuth(h.requireAdmin(h.handleNodeDrain)))

	// Global WAF
	mux.HandleFunc("GET /api/v1/waf", h.requireAuth(h.requireAdmin(h.handleGetWAFConfig)))
	mux.HandleFunc("PUT /api/v1/waf", h.requireAuth(h.requireAdmin(h.handleUpdateWAFConfig)))
	mux.HandleFunc("POST /api/v1/waf/reload", h.requireAuth(h.requireAdmin(h.handleWAFReload)))

	// Global Settings
	mux.HandleFunc("GET /api/v1/settings", h.requireAuth(h.requireAdmin(h.handleGetSettings)))
	mux.HandleFunc("PUT /api/v1/settings", h.requireAuth(h.requireAdmin(h.handleUpdateSettings)))
	mux.HandleFunc("POST /api/v1/settings/rotate-session-key", h.requireAuth(h.requireAdmin(h.handleRotateSessionKey)))

	// Geo-Routing & Edge Sovereignty
	mux.HandleFunc("GET /api/v1/georouting", h.requireAuth(h.requireAdmin(h.handleGetGeoRouting)))
	mux.HandleFunc("PUT /api/v1/georouting", h.requireAuth(h.requireAdmin(h.handleUpdateGeoRouting)))

	mux.HandleFunc("GET /api/v1/sovereignty/groups", h.requireAuth(h.handleListSovereigntyGroups))
	mux.HandleFunc("POST /api/v1/sovereignty/groups", h.requireAuth(h.requireManage(h.handleCreateSovereigntyGroup)))
	mux.HandleFunc("GET /api/v1/sovereignty/groups/{id}", h.requireAuth(h.handleGetSovereigntyGroup))
	mux.HandleFunc("PUT /api/v1/sovereignty/groups/{id}", h.requireAuth(h.requireManage(h.handleUpdateSovereigntyGroup)))
	mux.HandleFunc("DELETE /api/v1/sovereignty/groups/{id}", h.requireAuth(h.requireManage(h.handleDeleteSovereigntyGroup)))
	mux.HandleFunc("POST /api/v1/sovereignty/preview", h.requireAuth(h.handlePreviewSovereignty))

	// Tor v3 Onion Services & Exit-Node Fleet Status
	mux.HandleFunc("GET /api/v1/tor/services", h.requireAuth(h.handleListTorServices))
	mux.HandleFunc("POST /api/v1/tor/services", h.requireAuth(h.requireManage(h.handleCreateTorService)))
	mux.HandleFunc("GET /api/v1/tor/services/{id}", h.requireAuth(h.handleGetTorService))
	mux.HandleFunc("PUT /api/v1/tor/services/{id}", h.requireAuth(h.requireManage(h.handleUpdateTorService)))
	mux.HandleFunc("DELETE /api/v1/tor/services/{id}", h.requireAuth(h.requireManage(h.handleDeleteTorService)))
	mux.HandleFunc("GET /api/v1/tor/status", h.requireAuth(h.requireManage(h.handleTorStatus)))

	// Analytics, Reports, Security Telemetry, Dynamic Mitigations & Audit
	mux.HandleFunc("GET /api/v1/analytics", h.requireAuth(h.handleAnalytics))
	mux.HandleFunc("GET /api/v1/analytics/report", h.requireAuth(h.handleAnalyticsReport))
	mux.HandleFunc("GET /api/v1/analytics/export", h.requireAuth(h.handleAnalyticsExport))
	mux.HandleFunc("GET /api/v1/probes/speed", h.requireAuth(h.handleGetSpeedProbes))
	mux.HandleFunc("GET /api/v1/security/summary", h.requireAuth(h.handleSecuritySummary))
	mux.HandleFunc("GET /api/v1/security/events", h.requireAuth(h.handleSecurityEvents))
	mux.HandleFunc("GET /api/v1/security/mitigations", h.requireAuth(h.requireManage(h.handleListMitigations)))
	mux.HandleFunc("POST /api/v1/security/mitigations", h.requireAuth(h.requireManage(h.handleCreateMitigation)))
	mux.HandleFunc("DELETE /api/v1/security/mitigations/{id}", h.requireAuth(h.requireManage(h.handleDeleteMitigation)))
	mux.HandleFunc("GET /api/v1/audit", h.requireAuth(h.requireAdmin(h.handleListAudit)))

	// Aurora Rules & Maps
	mux.HandleFunc("GET /api/v1/domains/{domain}/auroras", h.requireAuth(h.handleListAuroras))
	mux.HandleFunc("POST /api/v1/domains/{domain}/auroras", h.requireAuth(h.handleCreateAurora))
	mux.HandleFunc("GET /api/v1/domains/{domain}/auroras/{id}", h.requireAuth(h.handleGetAurora))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/auroras/{id}", h.requireAuth(h.handleUpdateAurora))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/auroras/{id}", h.requireAuth(h.handleDeleteAurora))
	mux.HandleFunc("POST /api/v1/domains/{domain}/auroras/simulate", h.requireAuth(h.handleSimulateAurora))

	mux.HandleFunc("GET /api/v1/domains/{domain}/aurora-maps", h.requireAuth(h.handleListAuroraMaps))
	mux.HandleFunc("POST /api/v1/domains/{domain}/aurora-maps", h.requireAuth(h.handleCreateAuroraMap))
	mux.HandleFunc("GET /api/v1/domains/{domain}/aurora-maps/{name}", h.requireAuth(h.handleGetAuroraMap))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/aurora-maps/{name}", h.requireAuth(h.handleUpdateAuroraMap))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/aurora-maps/{name}", h.requireAuth(h.handleDeleteAuroraMap))

	// Domain Secrets
	mux.HandleFunc("GET /api/v1/domains/{domain}/secrets", h.requireAuth(h.requireAdmin(h.handleListSecrets)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/secrets", h.requireAuth(h.requireAdmin(h.handleCreateSecret)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/secrets/{key}", h.requireAuth(h.requireAdmin(h.handleUpdateSecret)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/secrets/{key}", h.requireAuth(h.requireAdmin(h.handleDeleteSecret)))

	// Flares (WASM Edge Functions)
	mux.HandleFunc("GET /api/v1/flares", h.requireAuth(h.handleListFlares))
	mux.HandleFunc("POST /api/v1/flares", h.requireAuth(h.requireAdmin(h.handleDeployFlare)))
	mux.HandleFunc("GET /api/v1/flares/{id}", h.requireAuth(h.handleGetFlare))
	mux.HandleFunc("PUT /api/v1/flares/{id}", h.requireAuth(h.requireAdmin(h.handleUpdateFlare)))
	mux.HandleFunc("DELETE /api/v1/flares/{id}", h.requireAuth(h.requireAdmin(h.handleDeleteFlare)))
	mux.HandleFunc("POST /api/v1/flares/{id}/enable", h.requireAuth(h.requireAdmin(h.handleEnableFlare)))
	mux.HandleFunc("POST /api/v1/flares/{id}/disable", h.requireAuth(h.requireAdmin(h.handleDisableFlare)))

	// Spark & Plasma KV (Read + Delete only)
	mux.HandleFunc("GET /api/v1/domains/{domain}/spark/keys", h.requireAuth(h.requireAdmin(h.handleListSparkKeys)))
	mux.HandleFunc("GET /api/v1/domains/{domain}/spark/keys/{key}", h.requireAuth(h.requireAdmin(h.handleGetSparkKey)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/spark/keys/{key}", h.requireAuth(h.requireAdmin(h.handleDeleteSparkKey)))

	mux.HandleFunc("GET /api/v1/domains/{domain}/plasma/keys", h.requireAuth(h.requireAdmin(h.handleListPlasmaKeys)))
	mux.HandleFunc("GET /api/v1/domains/{domain}/plasma/keys/{key}", h.requireAuth(h.requireAdmin(h.handleGetPlasmaKey)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/plasma/keys/{key}", h.requireAuth(h.requireAdmin(h.handleDeletePlasmaKey)))

	// Halo Gateway Auth & AAA (Realms, Users, Invites, Tokens, Email Providers, Templates, Keys, Audit)
	mux.HandleFunc("GET /api/v1/domains/{domain}/halo", h.requireAuth(h.requireManage(h.handleGetHaloConfig)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/halo", h.requireAuth(h.requireManage(h.handleUpdateHaloConfig)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/halo/users", h.requireAuth(h.requireManage(h.handleCreateHaloUser)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/halo/users/{username}", h.requireAuth(h.requireManage(h.handleDeleteHaloUser)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/halo/users/{username}/password", h.requireAuth(h.requireManage(h.handleUpdateHaloUserPassword)))

	mux.HandleFunc("GET /api/v1/halo/realms", h.requireHaloRealmListAuth(h.handleListHaloRealms))
	mux.HandleFunc("POST /api/v1/halo/realms", h.requireAuth(h.requireAdmin(h.handleCreateHaloRealm)))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}", h.requireHaloRealmRead(h.handleGetHaloRealm))
	mux.HandleFunc("PUT /api/v1/halo/realms/{id}", h.requireAuth(h.requireAdmin(h.handleUpdateHaloRealm)))
	mux.HandleFunc("DELETE /api/v1/halo/realms/{id}", h.requireAuth(h.requireAdmin(h.handleDeleteHaloRealm)))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/keys/rotate", h.requireAuth(h.requireAdmin(h.handleRotateHaloRealmKey)))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/dek/rotate", h.requireAuth(h.requireAdmin(h.handleRotateHaloRealmDEK)))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/jwks", h.requireHaloRealmRead(h.handleGetHaloRealmJWKS))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/templates/preview", h.requireAuth(h.requireManage(h.handlePreviewHaloTemplates)))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/users", h.requireHaloRealmRead(h.handleListHaloRealmUsers))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/users", h.requireHaloRealmWrite(h.handleCreateHaloRealmUser))
	mux.HandleFunc("PUT /api/v1/halo/realms/{id}/users/{userId}", h.requireHaloRealmWrite(h.handleUpdateHaloRealmUser))
	mux.HandleFunc("DELETE /api/v1/halo/realms/{id}/users/{userId}", h.requireHaloRealmWrite(h.handleDeleteHaloRealmUser))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/users/{userId}/revoke", h.requireHaloRealmWrite(h.handleRevokeHaloRealmUserSessions))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/users/{userId}/reset-mfa", h.requireHaloRealmWrite(h.handleResetHaloRealmUserMFA))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/users/{userId}/reset-link", h.requireHaloRealmWrite(h.handleMintHaloUserResetLink))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/invites", h.requireHaloRealmRead(h.handleListHaloInvites))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/invites", h.requireHaloRealmWrite(h.handleCreateHaloRealmInvite))
	mux.HandleFunc("DELETE /api/v1/halo/realms/{id}/invites/{tokenHash}", h.requireHaloRealmWrite(h.handleDeleteHaloRealmInvite))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/roles", h.requireHaloRealmRead(h.handleListHaloRoles))
	mux.HandleFunc("PUT /api/v1/halo/realms/{id}/roles/{name}", h.requireHaloRealmWrite(h.handleUpsertHaloRole))
	mux.HandleFunc("DELETE /api/v1/halo/realms/{id}/roles/{name}", h.requireHaloRealmWrite(h.handleDeleteHaloRole))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/groups", h.requireHaloRealmRead(h.handleListHaloGroups))
	mux.HandleFunc("PUT /api/v1/halo/realms/{id}/groups/{name}", h.requireHaloRealmWrite(h.handleUpsertHaloGroup))
	mux.HandleFunc("DELETE /api/v1/halo/realms/{id}/groups/{name}", h.requireHaloRealmWrite(h.handleDeleteHaloGroup))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/tokens", h.requireHaloRealmRead(h.handleListHaloRealmTokens))
	mux.HandleFunc("DELETE /api/v1/halo/realms/{id}/tokens/{tokenHash}", h.requireHaloRealmWrite(h.handleDeleteHaloRealmToken))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/oidc-clients", h.requireHaloRealmRead(h.handleListHaloOIDCClients))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/oidc-clients", h.requireAuth(h.requireAdmin(h.handleCreateHaloOIDCClient)))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/oidc-clients/{clientId}", h.requireHaloRealmRead(h.handleGetHaloOIDCClient))
	mux.HandleFunc("PUT /api/v1/halo/realms/{id}/oidc-clients/{clientId}", h.requireAuth(h.requireAdmin(h.handleUpdateHaloOIDCClient)))
	mux.HandleFunc("DELETE /api/v1/halo/realms/{id}/oidc-clients/{clientId}", h.requireAuth(h.requireAdmin(h.handleDeleteHaloOIDCClient)))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/oidc-clients/{clientId}/rotate-secret", h.requireAuth(h.requireAdmin(h.handleRotateHaloOIDCClientSecret)))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/oidc-clients/{clientId}/revoke", h.requireAuth(h.requireAdmin(h.handleRevokeHaloOIDCClient)))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/webhooks", h.requireHaloRealmRead(h.handleListHaloWebhooks))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/webhooks", h.requireAuth(h.requireAdmin(h.handleCreateHaloWebhook)))
	mux.HandleFunc("GET /api/v1/halo/realms/{id}/webhooks/{webhookId}", h.requireHaloRealmRead(h.handleGetHaloWebhook))
	mux.HandleFunc("PUT /api/v1/halo/realms/{id}/webhooks/{webhookId}", h.requireAuth(h.requireAdmin(h.handleUpdateHaloWebhook)))
	mux.HandleFunc("DELETE /api/v1/halo/realms/{id}/webhooks/{webhookId}", h.requireAuth(h.requireAdmin(h.handleDeleteHaloWebhook)))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/webhooks/{webhookId}/rotate-secret", h.requireAuth(h.requireAdmin(h.handleRotateHaloWebhookSecret)))
	mux.HandleFunc("POST /api/v1/halo/realms/{id}/webhooks/{webhookId}/test", h.requireAuth(h.requireAdmin(h.handleTestHaloWebhook)))

	mux.HandleFunc("GET /api/v1/halo/email-providers", h.requireAuth(h.requireAdmin(h.handleListHaloEmailProviders)))
	mux.HandleFunc("POST /api/v1/halo/email-providers", h.requireAuth(h.requireAdmin(h.handleCreateHaloEmailProvider)))
	mux.HandleFunc("GET /api/v1/halo/email-providers/{id}", h.requireAuth(h.requireAdmin(h.handleGetHaloEmailProvider)))
	mux.HandleFunc("PUT /api/v1/halo/email-providers/{id}", h.requireAuth(h.requireAdmin(h.handleUpdateHaloEmailProvider)))
	mux.HandleFunc("DELETE /api/v1/halo/email-providers/{id}", h.requireAuth(h.requireAdmin(h.handleDeleteHaloEmailProvider)))
	mux.HandleFunc("POST /api/v1/halo/email-providers/{id}/test", h.requireAuth(h.requireAdmin(h.handleTestHaloEmailProvider)))
	mux.HandleFunc("GET /api/v1/halo/audit", h.requireAuth(h.requireAdmin(h.handleListHaloAudit)))

	// Shield Bot Protection, Theme Preview, Form-Gate & Privacy Pass Issuer
	mux.HandleFunc("GET /api/v1/domains/{domain}/shield", h.requireAuth(h.requireManage(h.handleGetShieldConfig)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/shield", h.requireAuth(h.requireManage(h.handleUpdateShieldConfig)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/shield", h.requireAuth(h.requireManage(h.handleDeleteShieldConfig)))
	mux.HandleFunc("GET /api/v1/domains/{domain}/shield/assets/{name}", h.requireAuth(h.requireManage(h.handleGetShieldAsset)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/shield/assets/{name}", h.requireAuth(h.requireManage(h.handleUploadShieldAsset)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/shield/assets/{name}", h.requireAuth(h.requireManage(h.handleDeleteShieldAsset)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/shield/preview", h.requireAuth(h.requireManage(h.handlePreviewShield)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/shield/under-attack", h.requireAuth(h.requireManage(h.handleToggleShieldUnderAttack)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/shield/rotate-gate-secret", h.requireAuth(h.requireManage(h.handleRotateShieldGateSecret)))
	mux.HandleFunc("GET /api/v1/domains/{domain}/password-policy", h.requireAuth(h.requireManage(h.handleGetDomainPasswordPolicy)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/password-policy", h.requireAuth(h.requireManage(h.handleUpdateDomainPasswordPolicy)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/password-policy/rotate-secret", h.requireAuth(h.requireManage(h.handleRotateDomainPasswordSecret)))
	mux.HandleFunc("GET /api/v1/shield/profiles", h.requireAuth(h.handleListShieldProfiles))
	mux.HandleFunc("POST /api/v1/shield/profiles", h.requireAuth(h.requireManage(h.handleCreateShieldProfile)))
	mux.HandleFunc("GET /api/v1/shield/profiles/{id}", h.requireAuth(h.handleGetShieldProfile))
	mux.HandleFunc("PUT /api/v1/shield/profiles/{id}", h.requireAuth(h.requireManage(h.handleUpdateShieldProfile)))
	mux.HandleFunc("DELETE /api/v1/shield/profiles/{id}", h.requireAuth(h.requireManage(h.handleDeleteShieldProfile)))
	mux.HandleFunc("GET /api/v1/shield/privacypass", h.requireAuth(h.requireAdmin(h.handleGetShieldPrivacyPassIssuer)))
	mux.HandleFunc("POST /api/v1/shield/privacypass/rotate", h.requireAuth(h.requireAdmin(h.handleRotateShieldPrivacyPassIssuer)))

	// Cache Policy & Cluster Purge
	mux.HandleFunc("GET /api/v1/domains/{domain}/cache-policy", h.requireAuth(h.requireManage(h.handleGetCachePolicy)))
	mux.HandleFunc("GET /api/v1/domains/{domain}/cors", h.requireAuth(h.handleGetDomainCORS))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/cors", h.requireAuth(h.handleUpdateDomainCORS))
	mux.HandleFunc("GET /api/v1/domains/{domain}/cors/learned", h.requireAuth(h.handleListLearnedCORS))
	mux.HandleFunc("POST /api/v1/domains/{domain}/cors/bake", h.requireAuth(h.handleBakeDomainCORS))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/cors/learned", h.requireAuth(h.handleClearLearnedCORS))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/cache-policy", h.requireAuth(h.requireManage(h.handleUpdateCachePolicy)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/cache-policy", h.requireAuth(h.requireManage(h.handleDeleteCachePolicy)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/cache/purge", h.requireAuth(h.requireManage(h.handlePurgeDomainCache)))

	// Nebula Static Sites (mount both canonical CLI/test paths and SPA aliases)
	mux.HandleFunc("GET /api/v1/nebula/sites", h.requireAuth(h.handleListNebulaSites))
	mux.HandleFunc("POST /api/v1/sites/{site_id}/deployments", h.requireDeployAuth(h.handleCreateDeployment))
	mux.HandleFunc("POST /api/v1/sites/{site_id}/nebula/deploy", h.requireDeployAuth(h.handleCreateDeployment))
	mux.HandleFunc("GET /api/v1/sites/{site_id}/nebula", h.requireAuth(h.requireManage(h.handleGetNebulaStatus)))
	mux.HandleFunc("GET /api/v1/sites/{site_id}/nebula/status", h.requireAuth(h.requireManage(h.handleGetNebulaStatus)))
	mux.HandleFunc("GET /api/v1/sites/{site_id}/nebula/deployments/{deploy_id}", h.requireAuth(h.requireManage(h.handleGetDeployment)))
	mux.HandleFunc("DELETE /api/v1/sites/{site_id}/nebula/deployment", h.requireAuth(h.requireManage(h.handleDeleteNebulaDeployment)))
	mux.HandleFunc("GET /api/v1/sites/{site_id}/nebula/stats/hits", h.requireAuth(h.requireManage(h.handleGetNebulaHitStats)))
	mux.HandleFunc("GET /api/v1/sites/{site_id}/nebula/hits", h.requireAuth(h.requireManage(h.handleGetNebulaHitStats)))
	mux.HandleFunc("PUT /api/v1/sites/{site_id}/nebula/config", h.requireAuth(h.requireManage(h.handleUpdateNebulaConfig)))
	mux.HandleFunc("POST /api/v1/sites/{site_id}/nebula/purge", h.requireAuth(h.requireManage(h.handleNebulaPurge)))
	mux.HandleFunc("GET /api/v1/sites/{site_id}/nebula/retention", h.requireAuth(h.requireManage(h.handleGetNebulaRetention)))
	mux.HandleFunc("POST /api/v1/sites/{site_id}/nebula/retention/gc", h.requireAuth(h.requireManage(h.handleTriggerNebulaRetentionGC)))

	// Quasar Object Storage (Objects are Read + Delete only)
	if h.quasarControl != nil {
		requireQLeader := func(next http.HandlerFunc) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if !h.requireLeader(w, r) {
					return
				}
				next(w, r)
			}
		}
		mux.HandleFunc("GET /api/v1/quasar/buckets", h.requireAuth(h.requireAdmin(h.quasarControl.HandleListBuckets)))
		mux.HandleFunc("POST /api/v1/quasar/buckets", h.requireAuth(h.requireAdmin(requireQLeader(h.quasarControl.HandleCreateBucket))))
		mux.HandleFunc("GET /api/v1/quasar/buckets/{bucket_id}", h.requireAuth(h.requireAdmin(h.quasarControl.HandleGetBucket)))
		mux.HandleFunc("PUT /api/v1/quasar/buckets/{bucket_id}", h.requireAuth(h.requireAdmin(requireQLeader(h.quasarControl.HandleUpdateBucket))))
		mux.HandleFunc("DELETE /api/v1/quasar/buckets/{bucket_id}", h.requireAuth(h.requireAdmin(requireQLeader(h.quasarControl.HandleDeleteBucket))))
		mux.HandleFunc("GET /api/v1/quasar/buckets/{bucket_id}/objects", h.requireAuth(h.requireAdmin(h.quasarControl.HandleListObjects)))
		mux.HandleFunc("GET /api/v1/quasar/buckets/{bucket_id}/objects/{key...}", h.requireAuth(h.requireAdmin(h.quasarControl.HandleGetObject)))
		mux.HandleFunc("DELETE /api/v1/quasar/buckets/{bucket_id}/objects/{key...}", h.requireAuth(h.requireAdmin(requireQLeader(h.quasarControl.HandleDeleteObject))))
		mux.HandleFunc("GET /api/v1/quasar/config", h.requireAuth(h.requireAdmin(h.quasarControl.HandleGetClusterConfig)))
		mux.HandleFunc("PUT /api/v1/quasar/config", h.requireAuth(h.requireAdmin(requireQLeader(h.quasarControl.HandleUpdateClusterConfig))))
	}

	return h.auditMutationMiddleware(mux)
}

// hydrateKeyScopes populates Scopes and AllowedSites from the config store when
// an AuthInfo carries a KeyID without pre-populated scopes (e.g. unit test contexts).
func (h *Handler) hydrateKeyScopes(r *http.Request, info AuthInfo) (*http.Request, AuthInfo) {
	if info.KeyID != "" && len(info.Scopes) == 0 && h.store != nil {
		if k, ok := h.store.GetAPIKey(info.KeyID); ok {
			info.Scopes = k.Scopes
			if len(info.AllowedSites) == 0 {
				info.AllowedSites = k.AllowedSites
			}
			if len(info.AllowedHaloRealms) == 0 {
				info.AllowedHaloRealms = k.AllowedHaloRealms
			}
			r = r.WithContext(SetAuthInfo(r.Context(), info))
		}
	}
	return r, info
}

func (h *Handler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := GetAuthInfoFromRequest(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if info.EnrollmentOnly && !isMFAEnrollmentPath(r.Method, r.URL.Path) {
			writeError(w, http.StatusUnauthorized, "mfa enrollment required")
			return
		}
		r, info = h.hydrateKeyScopes(r, info)
		// Enforce API key scopes strictly (session cookies have KeyID == "").
		if info.KeyID != "" {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				if !info.CanRead() && !strings.HasPrefix(r.URL.Path, "/api/v1/me") {
					writeError(w, http.StatusForbidden, "api key lacks read scope")
					return
				}
			default:
				if !info.CanWrite() {
					writeError(w, http.StatusForbidden, "api key lacks write scope")
					return
				}
			}
		}
		next(w, r)
	}
}

// requireDeployAuth allows session users, general API keys with read/write/admin,
// AND scoped SCOPE_DEPLOY_SITES keys on Nebula deploy endpoints.
func (h *Handler) requireDeployAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := GetAuthInfoFromRequest(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if info.EnrollmentOnly && !isMFAEnrollmentPath(r.Method, r.URL.Path) {
			writeError(w, http.StatusUnauthorized, "mfa enrollment required")
			return
		}
		r, info = h.hydrateKeyScopes(r, info)
		if info.KeyID != "" {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				if !info.CanRead() && !info.HasScope(pb.APIKeyScope_SCOPE_DEPLOY_SITES) {
					writeError(w, http.StatusForbidden, "api key lacks read or deploy_sites scope")
					return
				}
			default:
				if !info.CanWrite() && !info.HasScope(pb.APIKeyScope_SCOPE_DEPLOY_SITES) {
					writeError(w, http.StatusForbidden, "api key lacks write or deploy_sites scope")
					return
				}
			}
		}
		next(w, r)
	}
}

func (h *Handler) requireHaloRealmListAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := GetAuthInfoFromRequest(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if info.EnrollmentOnly && !isMFAEnrollmentPath(r.Method, r.URL.Path) {
			writeError(w, http.StatusUnauthorized, "mfa enrollment required")
			return
		}
		r, info = h.hydrateKeyScopes(r, info)
		if info.Role != pb.UserRole_ADMIN {
			writeError(w, http.StatusForbidden, "admin role required")
			return
		}
		if !info.CanManage() && !info.HasScope(pb.APIKeyScope_SCOPE_HALO_READ) && !info.HasScope(pb.APIKeyScope_SCOPE_HALO_WRITE) {
			writeError(w, http.StatusForbidden, "halo_read, halo_write, manage, or admin scope required")
			return
		}
		// Prevent operator session users without API key from listing realms.
		if info.KeyID == "" && !info.CanManage() {
			writeError(w, http.StatusForbidden, "manage or admin scope required")
			return
		}
		next(w, r)
	}
}

func (h *Handler) requireHaloRealmRead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := GetAuthInfoFromRequest(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if info.EnrollmentOnly && !isMFAEnrollmentPath(r.Method, r.URL.Path) {
			writeError(w, http.StatusUnauthorized, "mfa enrollment required")
			return
		}
		r, info = h.hydrateKeyScopes(r, info)
		realmID := r.PathValue("id")
		if !info.CanReadHaloRealm(realmID) {
			writeError(w, http.StatusForbidden, "halo realm read access denied")
			return
		}
		next(w, r)
	}
}

func (h *Handler) requireHaloRealmWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := GetAuthInfoFromRequest(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if info.EnrollmentOnly && !isMFAEnrollmentPath(r.Method, r.URL.Path) {
			writeError(w, http.StatusUnauthorized, "mfa enrollment required")
			return
		}
		r, info = h.hydrateKeyScopes(r, info)
		realmID := r.PathValue("id")
		if !info.CanWriteHaloRealm(realmID) {
			writeError(w, http.StatusForbidden, "halo realm write access denied")
			return
		}
		next(w, r)
	}
}

func (h *Handler) requireManage(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, _ := GetAuthInfoFromRequest(r)
		if !info.CanManage() {
			writeError(w, http.StatusForbidden, "manage or admin scope required")
			return
		}
		next(w, r)
	}
}

func (h *Handler) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, _ := GetAuthInfoFromRequest(r)
		if !info.IsAdmin() {
			writeError(w, http.StatusForbidden, "admin role required")
			return
		}
		next(w, r)
	}
}

// requireLeader returns true if this node is the leader. If not, proxies
// the request to the leader (when an internal client is configured) or
// falls back to a 307 redirect.
func (h *Handler) requireLeader(w http.ResponseWriter, r *http.Request) bool {
	if h.proposer.IsLeader() {
		return true
	}
	leader := h.proposer.LeaderAddress()
	if leader == "" {
		writeError(w, http.StatusServiceUnavailable, "no leader available")
		return false
	}
	if h.internalClient != nil {
		h.proxyToLeader(w, r, leader)
		return false
	}
	adminAddr := cluster.InternalAddrFromRaft(leader)
	scheme := "http"
	if h.clusterTLS {
		scheme = "https"
	}
	loc := fmt.Sprintf("%s://%s%s", scheme, adminAddr, r.URL.RequestURI())
	http.Redirect(w, r, loc, http.StatusTemporaryRedirect)
	return false
}

const leaderProxyLoopHeader = "X-Flaron-Leader-Proxy"

var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

func isHopByHopHeader(k string) bool {
	return hopByHopHeaders[strings.ToLower(k)]
}

// proxyToLeader forwards the request to the Raft leader's internal HTTP
// port and copies the response back to the client. This avoids 307 redirects
// to internal addresses that are unreachable from the browser.
func (h *Handler) proxyToLeader(w http.ResponseWriter, r *http.Request, leaderRaft string) {
	if r.Header.Get(leaderProxyLoopHeader) != "" {
		writeError(w, http.StatusServiceUnavailable, "leader forwarding loop detected")
		return
	}

	adminAddr := cluster.InternalAddrFromRaft(leaderRaft)
	scheme := "http"
	if h.clusterTLS {
		scheme = "https"
	}
	targetURL := fmt.Sprintf("%s://%s%s", scheme, adminAddr, r.URL.RequestURI())

	maxBody := int64(MaxAPIBodySize)
	if strings.Contains(r.URL.Path, "/deployments") || strings.HasSuffix(r.URL.Path, "/nebula/deploy") {
		maxBody = MaxTarballSize
	} else if strings.HasPrefix(r.URL.Path, "/api/v1/flares") {
		maxBody = maxWasmSize + MaxAPIBodySize
	}
	var body io.Reader = r.Body
	if r.Body != nil && r.Body != http.NoBody {
		body = http.MaxBytesReader(w, r.Body, maxBody)
	}

	proxyReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create proxy request")
		return
	}
	for key, vals := range r.Header {
		if isHopByHopHeader(key) {
			continue
		}
		for _, v := range vals {
			proxyReq.Header.Add(key, v)
		}
	}
	proxyReq.Header.Set(leaderProxyLoopHeader, "1")

	// Never follow redirects while carrying Cookie / X-API-Key credentials (HIGH-07).
	clientCopy := *h.internalClient
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := clientCopy.Do(proxyReq)
	if err != nil {
		h.logger.Error("leader proxy failed", "leader", adminAddr, "error", err)
		writeError(w, http.StatusBadGateway, "leader unreachable")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	for key, vals := range resp.Header {
		if isHopByHopHeader(key) {
			continue
		}
		w.Header().Del(key)
		for _, v := range vals {
			w.Header().Add(key, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (h *Handler) propose(entryType pb.EntryType, msg proto.Message) error {
	payload, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	return h.proposer.Apply(&pb.RaftLogEntry{Type: entryType, Payload: payload}, raftTimeout)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
