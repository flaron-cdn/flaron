package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/flaron-cdn/flaron/internal/aurora"
	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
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
	LeadershipTransfer() error
	RemoveServer(id string) error
}

// Handler serves the admin API endpoints for DNS and domain management.
type Handler struct {
	store            *config.Store
	proposer         RaftProposer
	cluster          ClusterManager
	clusterInfo      ClusterInfoProvider
	certRenewer      CertRenewer
	wafReloader      WAFReloader
	analytics        AnalyticsQuerier
	auroraStore      *aurora.Store
	secretStore      *secrets.Store
	sparkStore       *spark.Store
	plasmaStore      *plasma.Store
	nebulaStore      *nebulastore.Store
	nebulaHinter     NebulaHintQueuer
	quasarControl    *control.Service
	nodeID           string
	defaultNSDomain  string
	certCheckTrigger func()
	logger           *slog.Logger
	internalClient   *http.Client
	clusterTLS       bool
	drainFunc        func(bool)
	cachePurgeFunc   func(string)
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

func WithWAFReloader(wr WAFReloader) Option {
	return func(h *Handler) { h.wafReloader = wr }
}

func WithAnalytics(aq AnalyticsQuerier) Option {
	return func(h *Handler) { h.analytics = aq }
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

// WithDrainFunc injects a callback invoked by POST /api/v1/node/drain to toggle
// the local edge node's health drain state.
func WithDrainFunc(fn func(bool)) Option {
	return func(h *Handler) { h.drainFunc = fn }
}

// WithCachePurgeFunc injects a callback invoked by POST /api/v1/domains/{domain}/cache/purge.
func WithCachePurgeFunc(fn func(string)) Option {
	return func(h *Handler) { h.cachePurgeFunc = fn }
}

func NewHandler(store *config.Store, proposer RaftProposer, opts ...Option) *Handler {
	h := &Handler{
		store:    store,
		proposer: proposer,
		logger:   slog.Default(),
	}
	for _, o := range opts {
		o(h)
	}
	return h
}

// Routes returns an http.ServeMux with all admin API routes registered.
func (h *Handler) Routes() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/dns/zones", h.requireAuth(h.handleListZones))
	mux.HandleFunc("POST /api/v1/dns/zones", h.requireAuth(h.handleCreateZone))
	mux.HandleFunc("PATCH /api/v1/dns/zones/{zone}", h.requireAuth(h.handlePatchZone))
	mux.HandleFunc("DELETE /api/v1/dns/zones/{zone}", h.requireAuth(h.requireAdmin(h.handleDeleteZone)))
	mux.HandleFunc("GET /api/v1/dns/zones/{zone}/records", h.requireAuth(h.handleListRecords))
	mux.HandleFunc("POST /api/v1/dns/zones/{zone}/records", h.requireAuth(h.handleCreateRecord))
	mux.HandleFunc("PUT /api/v1/dns/zones/{zone}/records/{name}/{type}", h.requireAuth(h.handleUpdateRecord))
	mux.HandleFunc("DELETE /api/v1/dns/zones/{zone}/records/{name}/{type}", h.requireAuth(h.handleDeleteRecord))

	mux.HandleFunc("GET /api/v1/origins", h.requireAuth(h.handleListOrigins))
	mux.HandleFunc("POST /api/v1/origins", h.requireAuth(h.requireAdmin(h.handleCreateOrigin)))
	mux.HandleFunc("GET /api/v1/origins/{name}", h.requireAuth(h.handleGetOrigin))
	mux.HandleFunc("PUT /api/v1/origins/{name}", h.requireAuth(h.requireAdmin(h.handleUpdateOrigin)))
	mux.HandleFunc("DELETE /api/v1/origins/{name}", h.requireAuth(h.requireAdmin(h.handleDeleteOrigin)))

	mux.HandleFunc("GET /api/v1/nameservers", h.requireAuth(h.handleListNameserverGroups))
	mux.HandleFunc("POST /api/v1/nameservers", h.requireAuth(h.requireAdmin(h.handleCreateNameserverGroup)))
	mux.HandleFunc("GET /api/v1/nameservers/{name}", h.requireAuth(h.handleGetNameserverGroup))
	mux.HandleFunc("PUT /api/v1/nameservers/{name}", h.requireAuth(h.requireAdmin(h.handleUpdateNameserverGroup)))
	mux.HandleFunc("DELETE /api/v1/nameservers/{name}", h.requireAuth(h.requireAdmin(h.handleDeleteNameserverGroup)))

	mux.HandleFunc("GET /api/v1/domains", h.requireAuth(h.handleListDomains))
	mux.HandleFunc("POST /api/v1/domains", h.requireAuth(h.handleCreateDomain))
	mux.HandleFunc("GET /api/v1/domains/{domain}", h.requireAuth(h.handleGetDomain))
	mux.HandleFunc("PUT /api/v1/domains/{domain}", h.requireAuth(h.handleUpdateDomain))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}", h.requireAuth(h.handleDeleteDomain))

	mux.HandleFunc("GET /api/v1/users", h.requireAuth(h.requireAdmin(h.handleListUsers)))
	mux.HandleFunc("POST /api/v1/users", h.requireAuth(h.requireAdmin(h.handleCreateUser)))
	mux.HandleFunc("PUT /api/v1/users/{username}", h.requireAuth(h.requireAdmin(h.handleUpdateUser)))
	mux.HandleFunc("DELETE /api/v1/users/{username}", h.requireAuth(h.requireAdmin(h.handleDeleteUser)))

	mux.HandleFunc("GET /api/v1/keys", h.requireAuth(h.handleListKeys))
	mux.HandleFunc("POST /api/v1/keys", h.requireAuth(h.handleCreateKey))
	mux.HandleFunc("DELETE /api/v1/keys/{id}", h.requireAuth(h.handleDeleteKey))

	mux.HandleFunc("GET /api/v1/certs", h.requireAuth(h.handleListCerts))
	mux.HandleFunc("POST /api/v1/certs/{domain}/renew", h.requireAuth(h.requireAdmin(h.handleRenewCert)))

	mux.HandleFunc("GET /api/v1/cluster/status", h.requireAuth(h.handleClusterStatus))
	mux.HandleFunc("POST /api/v1/cluster/transfer-leadership", h.requireAuth(h.requireAdmin(h.handleTransferLeadership)))
	mux.HandleFunc("POST /api/v1/cluster/remove-voter", h.requireAuth(h.requireAdmin(h.handleRemoveVoter)))
	mux.HandleFunc("GET /api/v1/cluster/allowed-peers", h.requireAuth(h.requireAdmin(h.handleListAllowedPeers)))
	mux.HandleFunc("POST /api/v1/cluster/allowed-peers", h.requireAuth(h.requireAdmin(h.handleAddAllowedPeer)))
	mux.HandleFunc("DELETE /api/v1/cluster/allowed-peers", h.requireAuth(h.requireAdmin(h.handleDeleteAllowedPeer)))
	mux.HandleFunc("DELETE /api/v1/cluster/allowed-peers/{ip...}", h.requireAuth(h.requireAdmin(h.handleDeleteAllowedPeer)))

	mux.HandleFunc("GET /api/v1/edges", h.requireAuth(h.handleListEdges))

	mux.HandleFunc("GET /api/v1/waf", h.requireAuth(h.requireAdmin(h.handleGetWAFConfig)))
	mux.HandleFunc("PUT /api/v1/waf", h.requireAuth(h.requireAdmin(h.handleUpdateWAFConfig)))
	mux.HandleFunc("POST /api/v1/waf/reload", h.requireAuth(h.requireAdmin(h.handleWAFReload)))

	mux.HandleFunc("GET /api/v1/settings", h.requireAuth(h.requireAdmin(h.handleGetSettings)))
	mux.HandleFunc("PUT /api/v1/settings", h.requireAuth(h.requireAdmin(h.handleUpdateSettings)))

	mux.HandleFunc("GET /api/v1/georouting", h.requireAuth(h.requireAdmin(h.handleGetGeoRouting)))
	mux.HandleFunc("PUT /api/v1/georouting", h.requireAuth(h.requireAdmin(h.handleUpdateGeoRouting)))

	mux.HandleFunc("GET /api/v1/analytics", h.requireAuth(h.handleAnalytics))

	mux.HandleFunc("GET /api/v1/domains/{domain}/auroras", h.requireAuth(h.handleListAuroras))
	mux.HandleFunc("POST /api/v1/domains/{domain}/auroras", h.requireAuth(h.handleCreateAurora))
	mux.HandleFunc("GET /api/v1/domains/{domain}/auroras/{id}", h.requireAuth(h.handleGetAurora))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/auroras/{id}", h.requireAuth(h.handleUpdateAurora))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/auroras/{id}", h.requireAuth(h.handleDeleteAurora))
	mux.HandleFunc("POST /api/v1/domains/{domain}/auroras/simulate", h.requireAuth(h.handleSimulateAurora))

	mux.HandleFunc("GET /api/v1/domains/{domain}/secrets", h.requireAuth(h.requireAdmin(h.handleListSecrets)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/secrets", h.requireAuth(h.requireAdmin(h.handleCreateSecret)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/secrets/{key}", h.requireAuth(h.requireAdmin(h.handleDeleteSecret)))

	mux.HandleFunc("GET /api/v1/flares", h.requireAuth(h.handleListFlares))
	mux.HandleFunc("POST /api/v1/flares", h.requireAuth(h.requireAdmin(h.handleDeployFlare)))
	mux.HandleFunc("GET /api/v1/flares/{id}", h.requireAuth(h.handleGetFlare))
	mux.HandleFunc("PUT /api/v1/flares/{id}", h.requireAuth(h.requireAdmin(h.handleUpdateFlare)))
	mux.HandleFunc("DELETE /api/v1/flares/{id}", h.requireAuth(h.requireAdmin(h.handleDeleteFlare)))
	mux.HandleFunc("POST /api/v1/flares/{id}/enable", h.requireAuth(h.requireAdmin(h.handleEnableFlare)))
	mux.HandleFunc("POST /api/v1/flares/{id}/disable", h.requireAuth(h.requireAdmin(h.handleDisableFlare)))

	mux.HandleFunc("GET /api/v1/domains/{domain}/spark/keys", h.requireAuth(h.requireAdmin(h.handleListSparkKeys)))
	mux.HandleFunc("GET /api/v1/domains/{domain}/spark/keys/{key}", h.requireAuth(h.requireAdmin(h.handleGetSparkKey)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/spark/keys/{key}", h.requireAuth(h.requireAdmin(h.handleDeleteSparkKey)))

	mux.HandleFunc("GET /api/v1/domains/{domain}/plasma/keys", h.requireAuth(h.requireAdmin(h.handleListPlasmaKeys)))
	mux.HandleFunc("GET /api/v1/domains/{domain}/plasma/keys/{key}", h.requireAuth(h.requireAdmin(h.handleGetPlasmaKey)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/plasma/keys/{key}", h.requireAuth(h.requireAdmin(h.handleDeletePlasmaKey)))

	mux.HandleFunc("GET /api/v1/domains/{domain}/halo", h.requireAuth(h.requireAdmin(h.handleGetHaloConfig)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/halo", h.requireAuth(h.requireAdmin(h.handleUpdateHaloConfig)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/halo/users", h.requireAuth(h.requireAdmin(h.handleCreateHaloUser)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/halo/users/{username}", h.requireAuth(h.requireAdmin(h.handleDeleteHaloUser)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/halo/users/{username}/password", h.requireAuth(h.requireAdmin(h.handleUpdateHaloUserPassword)))

	mux.HandleFunc("GET /api/v1/domains/{domain}/shield", h.requireAuth(h.requireAdmin(h.handleGetShieldConfig)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/shield", h.requireAuth(h.requireAdmin(h.handleUpdateShieldConfig)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/shield", h.requireAuth(h.requireAdmin(h.handleDeleteShieldConfig)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/shield/assets/{name}", h.requireAuth(h.requireAdmin(h.handleUploadShieldAsset)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/shield/assets/{name}", h.requireAuth(h.requireAdmin(h.handleDeleteShieldAsset)))

	mux.HandleFunc("GET /api/v1/domains/{domain}/cache-policy", h.requireAuth(h.requireAdmin(h.handleGetCachePolicy)))
	mux.HandleFunc("PUT /api/v1/domains/{domain}/cache-policy", h.requireAuth(h.requireAdmin(h.handleUpdateCachePolicy)))
	mux.HandleFunc("DELETE /api/v1/domains/{domain}/cache-policy", h.requireAuth(h.requireAdmin(h.handleDeleteCachePolicy)))
	mux.HandleFunc("POST /api/v1/domains/{domain}/cache/purge", h.requireAuth(h.requireAdmin(h.handlePurgeDomainCache)))

	mux.HandleFunc("POST /api/v1/node/drain", h.requireAuth(h.requireAdmin(h.handleNodeDrain)))

	mux.HandleFunc("POST /api/v1/sites/{site_id}/deployments", h.requireAuth(h.handleCreateDeployment))
	mux.HandleFunc("GET /api/v1/sites/{site_id}/nebula", h.requireAuth(h.requireAdmin(h.handleGetNebulaStatus)))
	mux.HandleFunc("GET /api/v1/sites/{site_id}/nebula/deployments/{deploy_id}", h.requireAuth(h.requireAdmin(h.handleGetDeployment)))
	mux.HandleFunc("GET /api/v1/sites/{site_id}/nebula/stats/hits", h.requireAuth(h.requireAdmin(h.handleGetNebulaHitStats)))
	mux.HandleFunc("PUT /api/v1/sites/{site_id}/nebula/config", h.requireAuth(h.requireAdmin(h.handleUpdateNebulaConfig)))
	mux.HandleFunc("POST /api/v1/sites/{site_id}/nebula/purge", h.requireAuth(h.requireAdmin(h.handleNebulaPurge)))

	if h.quasarControl != nil {
		requireQLeader := func(next http.HandlerFunc) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if !h.requireLeader(w, r) {
					return
				}
				next(w, r)
			}
		}
		mux.HandleFunc("POST /api/v1/quasar/buckets", h.requireAuth(h.requireAdmin(requireQLeader(h.quasarControl.HandleCreateBucket))))
		mux.HandleFunc("GET /api/v1/quasar/buckets/{bucket_id}", h.requireAuth(h.quasarControl.HandleGetBucket))
		mux.HandleFunc("DELETE /api/v1/quasar/buckets/{bucket_id}", h.requireAuth(h.requireAdmin(requireQLeader(h.quasarControl.HandleDeleteBucket))))
		mux.HandleFunc("GET /api/v1/quasar/buckets/{bucket_id}/objects", h.requireAuth(h.quasarControl.HandleListObjects))
		mux.HandleFunc("DELETE /api/v1/quasar/buckets/{bucket_id}/objects/{key...}", h.requireAuth(h.requireAdmin(h.quasarControl.HandleDeleteObject)))
	}

	return mux
}

func (h *Handler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := GetAuthInfoFromRequest(r); !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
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

// proxyToLeader forwards the request to the Raft leader's internal HTTP
// port and copies the response back to the client. This avoids 307 redirects
// to internal addresses that are unreachable from the browser.
func (h *Handler) proxyToLeader(w http.ResponseWriter, r *http.Request, leaderRaft string) {
	adminAddr := cluster.InternalAddrFromRaft(leaderRaft)
	scheme := "http"
	if h.clusterTLS {
		scheme = "https"
	}
	targetURL := fmt.Sprintf("%s://%s%s", scheme, adminAddr, r.URL.RequestURI())

	proxyReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create proxy request")
		return
	}
	for key, vals := range r.Header {
		for _, v := range vals {
			proxyReq.Header.Add(key, v)
		}
	}

	resp, err := h.internalClient.Do(proxyReq)
	if err != nil {
		h.logger.Error("leader proxy failed", "leader", adminAddr, "error", err)
		writeError(w, http.StatusBadGateway, "leader unreachable")
		return
	}
	defer resp.Body.Close()

	for key, vals := range resp.Header {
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
