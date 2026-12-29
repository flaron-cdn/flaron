package cluster

import (
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// AuroraChangeFunc is called by the FSM after an Aurora rule set is deployed or deleted.
// The FSM passes the entry type and the unmarshaled protobuf payload.
type AuroraChangeFunc func(entryType pb.EntryType, rs *pb.AuroraRuleSet)

// FlareChangeFunc is called by the FSM after a flare is deployed or deleted.
type FlareChangeFunc func(entryType pb.EntryType, fc *pb.FlareConfig)

// SecretChangeFunc is called by the FSM after a domain secret is set or deleted.
// The callback receives the domain, key, and encrypted value (nil for deletes).
type SecretChangeFunc func(domain, key string, encryptedValue []byte)

// HaloChangeFunc is called by the FSM after a domain config update that includes
// Halo configuration. The callback receives the domain and its HaloConfig (nil if removed).
type HaloChangeFunc func(domain string, halo *pb.HaloConfig)

// ShieldChangeFunc is called by the FSM after a domain config update or restore
// changes a domain's Shield configuration (nil clears it).
type ShieldChangeFunc func(domain string, shield *pb.ShieldConfig)

// CachePolicyChangeFunc is called by the FSM after a domain config update or restore
// changes a domain's CachePolicy configuration (nil clears it).
type CachePolicyChangeFunc func(domain string, policy *pb.CachePolicyConfig)

// DomainDeleteFunc is called by the FSM after a domain is deleted.
// The callback receives the deleted domain name for site-level cleanup.
type DomainDeleteFunc func(domain string)

// NebulaChangeFunc is called by the FSM after a Nebula deployment is applied.
// The callback receives the entry type and the deployment payload so the data
// plane can schedule peer pulls for any missing blobs.
type NebulaChangeFunc func(entryType pb.EntryType, deployment *pb.NebulaDeployment)

// NebulaGCFunc is called by the FSM after a NEBULA_RETENTION_GC entry is
// applied. The callback receives the site ID and the list of content hashes
// that were removed from the retention table so the caller can delete the
// corresponding blobs from the local disk store.
type NebulaGCFunc func(siteID string, hashes []string)

// QuasarChangeFunc is called by the FSM after a Quasar bucket is created,
// updated, or deleted. On delete the config carries only the bucket ID.
type QuasarChangeFunc func(entryType pb.EntryType, bc *pb.BucketConfig)

// PeerAllowlistChangeFunc is called by the FSM whenever the effective cluster
// peer allowlist changes (explicit allowed peer add/remove, edge node join/leave,
// or snapshot restore).
type PeerAllowlistChangeFunc func()

// AuroraMapChangeFunc is called by the FSM after an Aurora map is created/updated or deleted.
type AuroraMapChangeFunc func(entryType pb.EntryType, m *pb.AuroraMapEntry)

// WAFConfigChangeFunc is called by the FSM after the global WAFConfig changes or is restored.
type WAFConfigChangeFunc func(cfg *pb.WAFConfig)

// GlobalSettingsChangeFunc is called by the FSM after GlobalSettings changes or is restored.
type GlobalSettingsChangeFunc func(cfg *pb.GlobalSettings)

// DomainConfigChangeFunc is called by the FSM after any DomainConfig is created, updated,
// deleted (cfg == nil), or restored from a snapshot.
type DomainConfigChangeFunc func(domain string, cfg *pb.DomainConfig)

// QuasarClusterConfigChangeFunc is called by the FSM after QuasarClusterConfig changes or is restored.
type QuasarClusterConfigChangeFunc func(cfg *pb.QuasarClusterConfig)

// MitigationsChangeFunc is called by the FSM whenever dynamic security mitigation
// rules are added, updated, deleted, or restored from a snapshot.
type MitigationsChangeFunc func()

// TrustedOriginCAsChangeFunc is called by the FSM whenever trusted private
// origin CA issuers are added, deleted, or restored from a snapshot.
type TrustedOriginCAsChangeFunc func()

// OriginChangeFunc is called by the FSM whenever an OriginServer is created,
// updated, deleted (origin == nil), or restored from a snapshot.
type OriginChangeFunc func(name string, origin *pb.OriginServer)

// EdgeNodeChangeFunc is called by the FSM whenever an EdgeNode record is
// created, updated, or restored from a snapshot.
type EdgeNodeChangeFunc func(node *pb.EdgeNode)

// CometChangeFunc is called by the FSM whenever Comet pull-through media cache
// profiles are added, updated, deleted, or restored from a snapshot.
type CometChangeFunc func()

// DNSPoolChangeFunc is called by the FSM whenever DNS failover/weighted pools
// are created, updated, deleted, or restored from a snapshot.
type DNSPoolChangeFunc func()

// DNSTokenChangeFunc is called by the FSM whenever DDNS/ACME tokens change or restore.
type DNSTokenChangeFunc func()

// DNSZoneChangeFunc is called by the FSM whenever a DNS zone config or its synced
// secondary records change or are restored from a snapshot.
type DNSZoneChangeFunc func(zone string)

// SovereigntyChangeFunc is called by the FSM whenever any sovereignty group, domain,
// zone, global setting, or edge node changes or is restored from a snapshot.
type SovereigntyChangeFunc func()

// OnionServiceChangeFunc is called by the FSM whenever Tor v3 onion services are
// added, updated, deleted, or restored from a snapshot.
type OnionServiceChangeFunc func()

// HaloRealmChangeFunc is called by the FSM whenever Halo AAA realms change or restore.
type HaloRealmChangeFunc func()

// HaloUserChangeFunc is called by the FSM whenever Halo AAA user records change or restore.
type HaloUserChangeFunc func()

// HaloTokenChangeFunc is called by the FSM whenever Halo AAA token records change or restore.
type HaloTokenChangeFunc func()

// HaloEmailProviderChangeFunc is called by the FSM whenever Halo AAA email providers change or restore.
type HaloEmailProviderChangeFunc func()

// HaloOIDCClientChangeFunc is called by the FSM whenever Halo OIDC clients change or restore.
type HaloOIDCClientChangeFunc func()

// HaloWebhookChangeFunc is called by the FSM whenever Halo webhooks change or restore.
type HaloWebhookChangeFunc func()

// ShieldPPIssuerChangeFunc is called by the FSM whenever the Shield Privacy Pass issuer changes or restores.
type ShieldPPIssuerChangeFunc func()

// ShieldProfileChangeFunc is called by the FSM whenever reusable Shield profiles change or restore.
type ShieldProfileChangeFunc func()

// OriginPKIChangeFunc is called by the FSM whenever managed origin PKI CAs change or restore.
type OriginPKIChangeFunc func()

// OriginTunnelChangeFunc is called by the FSM whenever origin tunnel tokens change or restore.
type OriginTunnelChangeFunc func(deletedTokenID string)

type fsmCallbacks struct {
	onAuroraChange              AuroraChangeFunc
	onAuroraMapChange           AuroraMapChangeFunc
	onFlareChange               FlareChangeFunc
	onSecretChange              SecretChangeFunc
	onHaloChange                HaloChangeFunc
	onShieldChange              ShieldChangeFunc
	onCachePolicyChange         CachePolicyChangeFunc
	onDomainConfigChange        DomainConfigChangeFunc
	onDomainDelete              DomainDeleteFunc
	onNebulaChange              NebulaChangeFunc
	onNebulaGC                  NebulaGCFunc
	onQuasarChange              QuasarChangeFunc
	onQuasarClusterConfigChange QuasarClusterConfigChangeFunc
	onPeerAllowlistChange       PeerAllowlistChangeFunc
	onWAFConfigChange           WAFConfigChangeFunc
	onGlobalSettingsChange      GlobalSettingsChangeFunc
	onMitigationsChange         MitigationsChangeFunc
	onTrustedOriginCAsChange    TrustedOriginCAsChangeFunc
	onOriginChange              OriginChangeFunc
	onEdgeNodeChange            EdgeNodeChangeFunc
	onCometChange               CometChangeFunc
	onDNSPoolChange             DNSPoolChangeFunc
	onDNSTokenChange            DNSTokenChangeFunc
	onDNSZoneChange             DNSZoneChangeFunc
	onSovereigntyChange         SovereigntyChangeFunc
	onOnionServiceChange        OnionServiceChangeFunc
	onHaloRealmChange           HaloRealmChangeFunc
	onHaloUserChange            HaloUserChangeFunc
	onHaloTokenChange           HaloTokenChangeFunc
	onHaloEmailProviderChange   HaloEmailProviderChangeFunc
	onHaloOIDCClientChange      HaloOIDCClientChangeFunc
	onHaloWebhookChange         HaloWebhookChangeFunc
	onShieldPPIssuerChange      ShieldPPIssuerChangeFunc
	onShieldProfileChange       ShieldProfileChangeFunc
	onOriginPKIChange           OriginPKIChangeFunc
	onOriginTunnelChange        OriginTunnelChangeFunc
}

// FSM implements raft.FSM backed by a config.Store.
type FSM struct {
	store  *config.Store
	logger *slog.Logger
	cbMu   sync.RWMutex
	cbs    fsmCallbacks
}

func NewFSM(store *config.Store, logger *slog.Logger) *FSM {
	return &FSM{
		store:  store,
		logger: logger,
	}
}

func (f *FSM) callbacks() fsmCallbacks {
	f.cbMu.RLock()
	cbs := f.cbs
	f.cbMu.RUnlock()
	return cbs
}

// SetAuroraChangeFunc sets a callback invoked after Aurora rule changes are applied.
func (f *FSM) SetAuroraChangeFunc(fn AuroraChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onAuroraChange = fn
	f.cbMu.Unlock()
}

// SetFlareChangeFunc sets a callback invoked after flare deploy/delete.
func (f *FSM) SetFlareChangeFunc(fn FlareChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onFlareChange = fn
	f.cbMu.Unlock()
}

// SetSecretChangeFunc sets a callback invoked after domain secret changes.
func (f *FSM) SetSecretChangeFunc(fn SecretChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onSecretChange = fn
	f.cbMu.Unlock()
}

// SetHaloChangeFunc sets a callback invoked after domain config updates that include Halo config.
func (f *FSM) SetHaloChangeFunc(fn HaloChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onHaloChange = fn
	f.cbMu.Unlock()
}

// SetShieldChangeFunc sets a callback invoked after domain config updates or deletes affect Shield config.
func (f *FSM) SetShieldChangeFunc(fn ShieldChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onShieldChange = fn
	f.cbMu.Unlock()
}

// SetCachePolicyChangeFunc sets a callback invoked after domain config updates or deletes affect CachePolicy config.
func (f *FSM) SetCachePolicyChangeFunc(fn CachePolicyChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onCachePolicyChange = fn
	f.cbMu.Unlock()
}

// SetDomainDeleteFunc sets a callback invoked after a domain is deleted.
func (f *FSM) SetDomainDeleteFunc(fn DomainDeleteFunc) {
	f.cbMu.Lock()
	f.cbs.onDomainDelete = fn
	f.cbMu.Unlock()
}

// SetNebulaChangeFunc sets a callback invoked after a Nebula deployment is applied.
func (f *FSM) SetNebulaChangeFunc(fn NebulaChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onNebulaChange = fn
	f.cbMu.Unlock()
}

// SetNebulaGCFunc sets a callback invoked after a NEBULA_RETENTION_GC entry
// is applied. The callback receives the site ID and the hashes that were
// purged so the data plane can delete the corresponding blobs from disk.
func (f *FSM) SetNebulaGCFunc(fn NebulaGCFunc) {
	f.cbMu.Lock()
	f.cbs.onNebulaGC = fn
	f.cbMu.Unlock()
}

// SetQuasarChangeFunc sets a callback invoked after a Quasar bucket create,
// update, or delete entry is applied.
func (f *FSM) SetQuasarChangeFunc(fn QuasarChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onQuasarChange = fn
	f.cbMu.Unlock()
}

// SetPeerAllowlistChangeFunc sets a callback invoked whenever AllowedPeers or
// EdgeNodes change in the FSM (including snapshot restore).
func (f *FSM) SetPeerAllowlistChangeFunc(fn PeerAllowlistChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onPeerAllowlistChange = fn
	f.cbMu.Unlock()
}

// SetAuroraMapChangeFunc sets a callback invoked after Aurora map changes or restore.
func (f *FSM) SetAuroraMapChangeFunc(fn AuroraMapChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onAuroraMapChange = fn
	f.cbMu.Unlock()
}

// SetWAFConfigChangeFunc sets a callback invoked after Global WAFConfig changes or restore.
func (f *FSM) SetWAFConfigChangeFunc(fn WAFConfigChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onWAFConfigChange = fn
	f.cbMu.Unlock()
}

// SetGlobalSettingsChangeFunc sets a callback invoked after GlobalSettings changes or restore.
func (f *FSM) SetGlobalSettingsChangeFunc(fn GlobalSettingsChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onGlobalSettingsChange = fn
	f.cbMu.Unlock()
}

// SetDomainConfigChangeFunc sets a callback invoked after any domain config create/update/delete/restore.
func (f *FSM) SetDomainConfigChangeFunc(fn DomainConfigChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onDomainConfigChange = fn
	f.cbMu.Unlock()
}

// SetQuasarClusterConfigChangeFunc sets a callback invoked after QuasarClusterConfig changes or restore.
func (f *FSM) SetQuasarClusterConfigChangeFunc(fn QuasarClusterConfigChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onQuasarClusterConfigChange = fn
	f.cbMu.Unlock()
}

// SetMitigationsChangeFunc sets a callback invoked whenever MitigationRules change or restore.
func (f *FSM) SetMitigationsChangeFunc(fn MitigationsChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onMitigationsChange = fn
	f.cbMu.Unlock()
}

// SetTrustedOriginCAsChangeFunc sets a callback invoked whenever TrustedOriginCAs change or restore.
func (f *FSM) SetTrustedOriginCAsChangeFunc(fn TrustedOriginCAsChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onTrustedOriginCAsChange = fn
	f.cbMu.Unlock()
}

// SetOriginChangeFunc sets a callback invoked whenever OriginServers change or restore.
func (f *FSM) SetOriginChangeFunc(fn OriginChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onOriginChange = fn
	f.cbMu.Unlock()
}

// SetEdgeNodeChangeFunc sets a callback invoked whenever EdgeNode configs change or restore.
func (f *FSM) SetEdgeNodeChangeFunc(fn EdgeNodeChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onEdgeNodeChange = fn
	f.cbMu.Unlock()
}

// SetCometChangeFunc sets a callback invoked whenever Comet profiles change or restore.
func (f *FSM) SetCometChangeFunc(fn CometChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onCometChange = fn
	f.cbMu.Unlock()
}

// SetDNSPoolChangeFunc sets a callback invoked whenever DNS pools change or restore.
func (f *FSM) SetDNSPoolChangeFunc(fn DNSPoolChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onDNSPoolChange = fn
	f.cbMu.Unlock()
}

// SetDNSTokenChangeFunc sets a callback invoked whenever DNS tokens change or restore.
func (f *FSM) SetDNSTokenChangeFunc(fn DNSTokenChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onDNSTokenChange = fn
	f.cbMu.Unlock()
}

// SetDNSZoneChangeFunc sets a callback invoked whenever DNS zone configs or secondary syncs apply.
func (f *FSM) SetDNSZoneChangeFunc(fn DNSZoneChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onDNSZoneChange = fn
	f.cbMu.Unlock()
}

// SetSovereigntyChangeFunc sets a callback invoked whenever sovereignty policy state
// (groups, domains, zones, global defaults, or edge node geo metadata) changes or restores.
func (f *FSM) SetSovereigntyChangeFunc(fn SovereigntyChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onSovereigntyChange = fn
	f.cbMu.Unlock()
}

// SetOnionServiceChangeFunc sets a callback invoked whenever Tor onion services change or restore.
func (f *FSM) SetOnionServiceChangeFunc(fn OnionServiceChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onOnionServiceChange = fn
	f.cbMu.Unlock()
}

// SetHaloRealmChangeFunc sets a callback invoked whenever Halo AAA realms change or restore.
func (f *FSM) SetHaloRealmChangeFunc(fn HaloRealmChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onHaloRealmChange = fn
	f.cbMu.Unlock()
}

// SetHaloUserChangeFunc sets a callback invoked whenever Halo AAA user records change or restore.
func (f *FSM) SetHaloUserChangeFunc(fn HaloUserChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onHaloUserChange = fn
	f.cbMu.Unlock()
}

// SetHaloTokenChangeFunc sets a callback invoked whenever Halo AAA token records change or restore.
func (f *FSM) SetHaloTokenChangeFunc(fn HaloTokenChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onHaloTokenChange = fn
	f.cbMu.Unlock()
}

// SetHaloEmailProviderChangeFunc sets a callback invoked whenever Halo AAA email providers change or restore.
func (f *FSM) SetHaloEmailProviderChangeFunc(fn HaloEmailProviderChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onHaloEmailProviderChange = fn
	f.cbMu.Unlock()
}

// SetHaloOIDCClientChangeFunc sets a callback invoked whenever Halo OIDC clients change or restore.
func (f *FSM) SetHaloOIDCClientChangeFunc(fn HaloOIDCClientChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onHaloOIDCClientChange = fn
	f.cbMu.Unlock()
}

// SetHaloWebhookChangeFunc sets a callback invoked whenever Halo webhooks change or restore.
func (f *FSM) SetHaloWebhookChangeFunc(fn HaloWebhookChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onHaloWebhookChange = fn
	f.cbMu.Unlock()
}

// SetShieldPPIssuerChangeFunc sets a callback invoked whenever the Shield Privacy Pass issuer changes or restores.
func (f *FSM) SetShieldPPIssuerChangeFunc(fn ShieldPPIssuerChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onShieldPPIssuerChange = fn
	f.cbMu.Unlock()
}

// SetShieldProfileChangeFunc sets a callback invoked whenever reusable Shield profiles change or restore.
func (f *FSM) SetShieldProfileChangeFunc(fn ShieldProfileChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onShieldProfileChange = fn
	f.cbMu.Unlock()
}

// SetOriginPKIChangeFunc sets a callback invoked whenever managed origin PKI CAs change or restore.
func (f *FSM) SetOriginPKIChangeFunc(fn OriginPKIChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onOriginPKIChange = fn
	f.cbMu.Unlock()
}

// SetOriginTunnelChangeFunc sets a callback invoked whenever origin tunnel tokens change or restore.
func (f *FSM) SetOriginTunnelChangeFunc(fn OriginTunnelChangeFunc) {
	f.cbMu.Lock()
	f.cbs.onOriginTunnelChange = fn
	f.cbMu.Unlock()
}

func (f *FSM) Store() *config.Store {
	return f.store
}

func (f *FSM) Apply(log *raft.Log) interface{} {
	var entry pb.RaftLogEntry
	if err := proto.Unmarshal(log.Data, &entry); err != nil {
		f.logger.Error("failed to unmarshal raft log entry", "error", err, "index", log.Index)
		return fmt.Errorf("unmarshal log entry: %w", err)
	}

	var err error
	switch entry.Type {
	case pb.EntryType_CONFIG_UPDATE:
		err = f.applyConfigUpdate(entry.Payload)
	case pb.EntryType_CERT_METADATA:
		err = f.applyCertMetadata(entry.Payload)
	case pb.EntryType_CERT_RENEWAL_LOCK:
		err = f.applyCertRenewalLock(entry.Payload)
	case pb.EntryType_CERT_RENEWAL_RELEASE:
		err = f.applyCertRenewalRelease(entry.Payload)
	case pb.EntryType_DNS_RECORD_CHANGE:
		err = f.applyDNSRecordChange(entry.Payload)
	case pb.EntryType_DNS_ZONE_CHANGE:
		err = f.applyDNSZoneChange(entry.Payload)
	case pb.EntryType_DOMAIN_DELETE:
		err = f.applyDomainDelete(entry.Payload)
	case pb.EntryType_NODE_JOIN:
		err = f.applyNodeJoin(entry.Payload)
	case pb.EntryType_NODE_LEAVE:
		err = f.applyNodeLeave(entry.Payload)
	case pb.EntryType_WAF_RULE_UPDATE:
		err = f.applyWAFRuleUpdate(entry.Payload)
	case pb.EntryType_USER_CREATE, pb.EntryType_USER_UPDATE:
		err = f.applyUserCreateOrUpdate(entry.Payload)
	case pb.EntryType_USER_DELETE:
		err = f.applyUserDelete(entry.Payload)
	case pb.EntryType_API_KEY_CHANGE:
		err = f.applyAPIKeyChange(entry.Payload)
	case pb.EntryType_GLOBAL_SETTINGS_UPDATE:
		err = f.applyGlobalSettingsUpdate(entry.Payload)
	case pb.EntryType_ORIGIN_UPDATE:
		err = f.applyOriginUpdate(entry.Payload)
	case pb.EntryType_NAMESERVER_GROUP_CHANGE:
		err = f.applyNameserverGroupChange(entry.Payload)
	case pb.EntryType_AURORA_DEPLOY:
		err = f.applyAuroraDeploy(entry.Payload)
	case pb.EntryType_AURORA_DELETE:
		err = f.applyAuroraDelete(entry.Payload)
	case pb.EntryType_FLARE_DEPLOY:
		err = f.applyFlareDeploy(entry.Payload)
	case pb.EntryType_FLARE_DELETE:
		err = f.applyFlareDelete(entry.Payload)
	case pb.EntryType_DOMAIN_SECRET_CHANGE:
		err = f.applyDomainSecretChange(entry.Payload)
	case pb.EntryType_GEO_ROUTING_UPDATE:
		err = f.applyGeoRoutingUpdate(entry.Payload)
	case pb.EntryType_NEBULA_DEPLOY:
		err = f.applyNebulaDeploy(entry.Payload)
	case pb.EntryType_NEBULA_RETENTION_GC:
		err = f.applyNebulaRetentionGC(entry.Payload)
	case pb.EntryType_NEBULA_PROMOTE:
		err = f.applyNebulaPromote(entry.Payload)
	case pb.EntryType_QUASAR_BUCKET_CREATE:
		err = f.applyQuasarBucketCreate(entry.Payload)
	case pb.EntryType_QUASAR_BUCKET_UPDATE:
		err = f.applyQuasarBucketUpdate(entry.Payload)
	case pb.EntryType_QUASAR_BUCKET_DELETE:
		err = f.applyQuasarBucketDelete(entry.Payload)
	case pb.EntryType_ALLOWED_PEER_ADD:
		err = f.applyAllowedPeerAdd(entry.Payload)
	case pb.EntryType_ALLOWED_PEER_REMOVE:
		err = f.applyAllowedPeerRemove(entry.Payload)
	case pb.EntryType_AURORA_MAP_SET:
		err = f.applyAuroraMapSet(entry.Payload)
	case pb.EntryType_AURORA_MAP_DELETE:
		err = f.applyAuroraMapDelete(entry.Payload)
	case pb.EntryType_QUASAR_CLUSTER_CONFIG_SET:
		err = f.applyQuasarClusterConfigSet(entry.Payload)
	case pb.EntryType_DNS_RECORD_DELETE_EXACT:
		err = f.applyDNSRecordDeleteExact(entry.Payload)
	case pb.EntryType_DNS_RECORD_UPDATE_EXACT:
		err = f.applyDNSRecordUpdateExact(entry.Payload)
	case pb.EntryType_MITIGATION_SET:
		err = f.applyMitigationSet(entry.Payload)
	case pb.EntryType_MITIGATION_DELETE:
		err = f.applyMitigationDelete(entry.Payload)
	case pb.EntryType_TRUSTED_CA_ADD:
		err = f.applyTrustedCAAdd(entry.Payload)
	case pb.EntryType_TRUSTED_CA_DELETE:
		err = f.applyTrustedCADelete(entry.Payload)
	case pb.EntryType_COMET_PROFILE_ADD, pb.EntryType_COMET_PROFILE_UPDATE:
		err = f.applyCometProfileUpsert(entry.Payload)
	case pb.EntryType_COMET_PROFILE_DELETE:
		err = f.applyCometProfileDelete(entry.Payload)
	case pb.EntryType_DNS_POOL_UPSERT:
		err = f.applyDNSPoolUpsert(entry.Payload)
	case pb.EntryType_DNS_POOL_DELETE:
		err = f.applyDNSPoolDelete(entry.Payload)
	case pb.EntryType_DNS_TOKEN_UPSERT:
		err = f.applyDNSTokenUpsert(entry.Payload)
	case pb.EntryType_DNS_TOKEN_DELETE:
		err = f.applyDNSTokenDelete(entry.Payload)
	case pb.EntryType_DNS_ZONE_SYNC_RECORDS:
		err = f.applyDNSZoneSyncRecords(entry.Payload)
	case pb.EntryType_SOVEREIGNTY_GROUP_UPSERT:
		err = f.applySovereigntyGroupUpsert(entry.Payload)
	case pb.EntryType_SOVEREIGNTY_GROUP_DELETE:
		err = f.applySovereigntyGroupDelete(entry.Payload)
	case pb.EntryType_ONION_SERVICE_UPSERT:
		err = f.applyOnionServiceUpsert(entry.Payload)
	case pb.EntryType_ONION_SERVICE_DELETE:
		err = f.applyOnionServiceDelete(entry.Payload)
	case pb.EntryType_HALO_REALM_UPSERT:
		err = f.applyHaloRealmUpsert(entry.Payload)
	case pb.EntryType_HALO_REALM_DELETE:
		err = f.applyHaloRealmDelete(entry.Payload)
	case pb.EntryType_HALO_USER_UPSERT:
		err = f.applyHaloUserUpsert(entry.Payload)
	case pb.EntryType_HALO_USER_DELETE:
		err = f.applyHaloUserDelete(entry.Payload)
	case pb.EntryType_HALO_TOKEN_UPSERT:
		err = f.applyHaloTokenUpsert(entry.Payload)
	case pb.EntryType_HALO_TOKEN_DELETE:
		err = f.applyHaloTokenDelete(entry.Payload)
	case pb.EntryType_HALO_EMAIL_PROVIDER_UPSERT:
		err = f.applyHaloEmailProviderUpsert(entry.Payload)
	case pb.EntryType_HALO_EMAIL_PROVIDER_DELETE:
		err = f.applyHaloEmailProviderDelete(entry.Payload)
	case pb.EntryType_SHIELD_PP_ISSUER_UPSERT:
		err = f.applyShieldPPIssuerUpsert(entry.Payload)
	case pb.EntryType_ORIGIN_PKI_UPSERT:
		err = f.applyOriginPKIUpsert(entry.Payload)
	case pb.EntryType_ORIGIN_PKI_DELETE:
		err = f.applyOriginPKIDelete(entry.Payload)
	case pb.EntryType_ORIGIN_ACME_EAB_UPSERT:
		err = f.applyOriginACMEEABUpsert(entry.Payload)
	case pb.EntryType_ORIGIN_ACME_EAB_DELETE:
		err = f.applyOriginACMEEABDelete(entry.Payload)
	case pb.EntryType_ORIGIN_TUNNEL_TOKEN_UPSERT:
		err = f.applyOriginTunnelTokenUpsert(entry.Payload)
	case pb.EntryType_ORIGIN_TUNNEL_TOKEN_DELETE:
		err = f.applyOriginTunnelTokenDelete(entry.Payload)
	case pb.EntryType_SHIELD_PROFILE_UPSERT:
		err = f.applyShieldProfileUpsert(entry.Payload)
	case pb.EntryType_SHIELD_PROFILE_DELETE:
		err = f.applyShieldProfileDelete(entry.Payload)
	case pb.EntryType_HALO_OIDC_CLIENT_UPSERT:
		err = f.applyHaloOIDCClientUpsert(entry.Payload)
	case pb.EntryType_HALO_OIDC_CLIENT_DELETE:
		err = f.applyHaloOIDCClientDelete(entry.Payload)
	case pb.EntryType_HALO_WEBHOOK_UPSERT:
		err = f.applyHaloWebhookUpsert(entry.Payload)
	case pb.EntryType_HALO_WEBHOOK_DELETE:
		err = f.applyHaloWebhookDelete(entry.Payload)
	case pb.EntryType_ACME_HTTP01_CHALLENGE_SET:
		err = f.applyACMEHTTP01ChallengeSet(entry.Payload)
	case pb.EntryType_ACME_HTTP01_CHALLENGE_DELETE:
		err = f.applyACMEHTTP01ChallengeDelete(entry.Payload)
	default:
		// Rolling upgrade safety: an old binary must skip entry types introduced
		// in a newer binary rather than wedge the FSM.
		f.logger.Warn("skipping unknown entry type", "type", entry.Type, "index", log.Index)
		f.store.SetRaftIndex(log.Index)
		return nil
	}

	if err != nil {
		f.logger.Error("failed to apply entry", "type", entry.Type, "error", err, "index", log.Index)
		return err
	}

	f.store.SetRaftIndex(log.Index)
	f.logger.Debug("applied entry", "type", entry.Type, "index", log.Index)
	return nil
}

func (f *FSM) Snapshot() (raft.FSMSnapshot, error) {
	snap := f.store.Snapshot()
	data, err := proto.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("marshal snapshot: %w", err)
	}
	data, err = f.store.AppendQuasarSnapshotBytes(data)
	if err != nil {
		return nil, fmt.Errorf("append quasar snapshot: %w", err)
	}
	return &fsmSnapshot{data: data}, nil
}

func (f *FSM) Restore(rc io.ReadCloser) error {
	cbs := f.callbacks()
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		return fmt.Errorf("read snapshot: %w", err)
	}

	var snap pb.Snapshot
	if err := proto.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("unmarshal snapshot: %w", err)
	}

	f.store.Restore(&snap)
	if err := f.store.RestoreQuasarState(snap.ProtoReflect().GetUnknown()); err != nil {
		return fmt.Errorf("restore quasar state: %w", err)
	}
	if cbs.onAuroraChange != nil {
		for _, rs := range snap.AuroraRuleSets {
			cbs.onAuroraChange(pb.EntryType_AURORA_DEPLOY, rs)
		}
	}
	if cbs.onAuroraMapChange != nil {
		for _, am := range snap.AuroraMaps {
			cbs.onAuroraMapChange(pb.EntryType_AURORA_MAP_SET, am)
		}
	}
	if cbs.onFlareChange != nil {
		for _, fc := range snap.Flares {
			cbs.onFlareChange(pb.EntryType_FLARE_DEPLOY, fc)
		}
	}
	if cbs.onDomainConfigChange != nil {
		for _, dc := range snap.Domains {
			cbs.onDomainConfigChange(dc.Domain, dc)
		}
	}
	if cbs.onHaloChange != nil {
		for _, dc := range snap.Domains {
			if dc.Halo != nil {
				cbs.onHaloChange(dc.Domain, dc.Halo)
			}
		}
	}
	if cbs.onShieldChange != nil {
		for _, dc := range snap.Domains {
			if dc.Shield != nil {
				cbs.onShieldChange(dc.Domain, dc.Shield)
			}
		}
	}
	if cbs.onCachePolicyChange != nil {
		for _, dc := range snap.Domains {
			if dc.CachePolicy != nil {
				cbs.onCachePolicyChange(dc.Domain, dc.CachePolicy)
			}
		}
	}
	if cbs.onNebulaChange != nil {
		for _, d := range snap.NebulaDeployments {
			cbs.onNebulaChange(pb.EntryType_NEBULA_DEPLOY, d)
		}
	}
	if cbs.onQuasarChange != nil {
		for _, bc := range f.store.ListBuckets() {
			cbs.onQuasarChange(pb.EntryType_QUASAR_BUCKET_CREATE, bc)
		}
	}
	if cbs.onQuasarClusterConfigChange != nil && f.store.GetQuasarClusterConfig() != nil {
		cbs.onQuasarClusterConfigChange(f.store.GetQuasarClusterConfig())
	}
	if cbs.onPeerAllowlistChange != nil {
		cbs.onPeerAllowlistChange()
	}
	if cbs.onWAFConfigChange != nil && snap.WafConfig != nil {
		cbs.onWAFConfigChange(snap.WafConfig)
	}
	if cbs.onGlobalSettingsChange != nil && snap.GlobalSettings != nil {
		cbs.onGlobalSettingsChange(snap.GlobalSettings)
	}
	if cbs.onMitigationsChange != nil {
		cbs.onMitigationsChange()
	}
	if cbs.onTrustedOriginCAsChange != nil {
		cbs.onTrustedOriginCAsChange()
	}
	if cbs.onOriginChange != nil {
		for _, o := range snap.Origins {
			cbs.onOriginChange(o.Name, o)
		}
	}
	if cbs.onEdgeNodeChange != nil {
		for _, n := range snap.EdgeNodes {
			cbs.onEdgeNodeChange(n)
		}
	}
	if cbs.onCometChange != nil {
		cbs.onCometChange()
	}
	if cbs.onDNSPoolChange != nil {
		cbs.onDNSPoolChange()
	}
	if cbs.onDNSTokenChange != nil {
		cbs.onDNSTokenChange()
	}
	if cbs.onDNSZoneChange != nil {
		for z := range snap.DnsZones {
			cbs.onDNSZoneChange(z)
		}
	}
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	if cbs.onOnionServiceChange != nil {
		cbs.onOnionServiceChange()
	}
	if cbs.onHaloRealmChange != nil {
		cbs.onHaloRealmChange()
	}
	if cbs.onHaloUserChange != nil {
		cbs.onHaloUserChange()
	}
	if cbs.onHaloTokenChange != nil {
		cbs.onHaloTokenChange()
	}
	if cbs.onHaloEmailProviderChange != nil {
		cbs.onHaloEmailProviderChange()
	}
	if cbs.onHaloOIDCClientChange != nil {
		cbs.onHaloOIDCClientChange()
	}
	if cbs.onHaloWebhookChange != nil {
		cbs.onHaloWebhookChange()
	}
	if cbs.onShieldPPIssuerChange != nil {
		cbs.onShieldPPIssuerChange()
	}
	if cbs.onShieldProfileChange != nil {
		cbs.onShieldProfileChange()
	}
	if cbs.onOriginPKIChange != nil {
		cbs.onOriginPKIChange()
	}
	if cbs.onOriginTunnelChange != nil {
		cbs.onOriginTunnelChange("")
	}
	f.logger.Info("restored snapshot", "raft_index", snap.RaftIndex, "domains", len(snap.Domains), "quasar_buckets", len(f.store.ListBuckets()))
	return nil
}

// --- Apply handlers ---

func (f *FSM) applyConfigUpdate(payload []byte) error {
	cbs := f.callbacks()
	var d pb.DomainConfig
	if err := proto.Unmarshal(payload, &d); err != nil {
		return fmt.Errorf("unmarshal domain config: %w", err)
	}
	now := timestamppb.Now()
	var oldHadHalo, oldHadShield, oldHadCachePolicy bool
	if old, ok := f.store.GetDomain(d.Domain); ok {
		oldHadHalo = old.Halo != nil
		oldHadShield = old.Shield != nil
		oldHadCachePolicy = old.CachePolicy != nil
		if d.CreatedAt == nil && old.CreatedAt != nil {
			d.CreatedAt = old.CreatedAt
		}
	}
	if d.CreatedAt == nil {
		d.CreatedAt = now
	}
	if d.UpdatedAt == nil {
		d.UpdatedAt = now
	}
	f.store.SetDomain(&d)
	if cbs.onDomainConfigChange != nil {
		cbs.onDomainConfigChange(d.Domain, &d)
	}
	if cbs.onHaloChange != nil {
		if d.Halo != nil {
			cbs.onHaloChange(d.Domain, d.Halo)
		} else if oldHadHalo {
			cbs.onHaloChange(d.Domain, nil)
		}
	}
	if cbs.onShieldChange != nil {
		if d.Shield != nil {
			cbs.onShieldChange(d.Domain, d.Shield)
		} else if oldHadShield {
			cbs.onShieldChange(d.Domain, nil)
		}
	}
	if cbs.onCachePolicyChange != nil {
		if d.CachePolicy != nil {
			cbs.onCachePolicyChange(d.Domain, d.CachePolicy)
		} else if oldHadCachePolicy {
			cbs.onCachePolicyChange(d.Domain, nil)
		}
	}
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("domain updated", "domain", d.Domain)
	return nil
}

func (f *FSM) applyOriginUpdate(payload []byte) error {
	cbs := f.callbacks()
	var o pb.OriginServer
	if err := proto.Unmarshal(payload, &o); err != nil {
		return fmt.Errorf("unmarshal origin server: %w", err)
	}
	if o.Address == "" && len(o.Ipv4Addresses) == 0 && len(o.Ipv6Addresses) == 0 {
		f.store.DeleteOrigin(o.Name)
		if cbs.onOriginChange != nil {
			cbs.onOriginChange(o.Name, nil)
		}
		f.logger.Info("origin deleted", "name", o.Name)
		return nil
	}
	f.store.SetOrigin(&o)
	if cbs.onOriginChange != nil {
		cbs.onOriginChange(o.Name, &o)
	}
	f.logger.Info("origin updated", "name", o.Name, "address", o.Address)
	return nil
}

func (f *FSM) applyCertMetadata(payload []byte) error {
	var c pb.CertMetadata
	if err := proto.Unmarshal(payload, &c); err != nil {
		return fmt.Errorf("unmarshal cert metadata: %w", err)
	}
	if len(c.Sha256Fingerprint) == 0 && c.Issuer == "" {
		f.store.DeleteCertMeta(c.Domain)
		f.logger.Info("cert metadata deleted", "domain", c.Domain)
		return nil
	}
	f.store.SetCertMeta(&c)
	f.logger.Info("cert metadata updated", "domain", c.Domain)
	return nil
}

func (f *FSM) applyCertRenewalLock(payload []byte) error {
	var lock pb.CertRenewalLock
	if err := proto.Unmarshal(payload, &lock); err != nil {
		return fmt.Errorf("unmarshal cert renewal lock: %w", err)
	}
	f.store.SetRenewalLock(&lock)
	f.logger.Info("cert renewal locked", "domain", lock.Domain, "by", lock.LockedByNode, "expires", lock.ExpiresAt.AsTime())
	return nil
}

func (f *FSM) applyCertRenewalRelease(payload []byte) error {
	var lock pb.CertRenewalLock
	if err := proto.Unmarshal(payload, &lock); err != nil {
		return fmt.Errorf("unmarshal cert renewal release: %w", err)
	}
	f.store.DeleteRenewalLock(lock.Domain)
	f.logger.Info("cert renewal released", "domain", lock.Domain)
	return nil
}

func (f *FSM) applyDNSZoneChange(payload []byte) error {
	cbs := f.callbacks()
	var z pb.ZoneConfig
	if err := proto.Unmarshal(payload, &z); err != nil {
		return fmt.Errorf("unmarshal dns zone: %w", err)
	}

	// Empty SOA fields signal zone deletion (Serial is always >=1 for real zones).
	if z.PrimaryNs == "" && z.Serial == 0 && len(z.Nameservers) == 0 {
		f.store.DeleteDNSRecordsForZone(z.Zone)
		f.store.DeleteDNSZone(z.Zone)
		if cbs.onDNSZoneChange != nil {
			cbs.onDNSZoneChange(z.Zone)
		}
		if cbs.onSovereigntyChange != nil {
			cbs.onSovereigntyChange()
		}
		f.logger.Info("dns zone deleted", "zone", z.Zone)
		return nil
	}

	f.store.SetDNSZone(&z)
	if cbs.onDNSZoneChange != nil {
		cbs.onDNSZoneChange(z.Zone)
	}
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("dns zone updated", "zone", z.Zone)
	return nil
}

func (f *FSM) applyDomainDelete(payload []byte) error {
	cbs := f.callbacks()
	var d pb.DomainConfig
	if err := proto.Unmarshal(payload, &d); err != nil {
		return fmt.Errorf("unmarshal domain delete: %w", err)
	}
	if cbs.onHaloChange != nil {
		if existing, ok := f.store.GetDomain(d.Domain); ok && existing.Halo != nil {
			cbs.onHaloChange(d.Domain, nil)
		}
	}
	if cbs.onShieldChange != nil {
		if existing, ok := f.store.GetDomain(d.Domain); ok && existing.Shield != nil {
			cbs.onShieldChange(d.Domain, nil)
		}
	}
	if cbs.onCachePolicyChange != nil {
		if existing, ok := f.store.GetDomain(d.Domain); ok && existing.CachePolicy != nil {
			cbs.onCachePolicyChange(d.Domain, nil)
		}
	}
	f.store.DeleteDomain(d.Domain)
	f.nebulaCleanupForSite(d.Domain)
	if cbs.onDomainConfigChange != nil {
		cbs.onDomainConfigChange(d.Domain, nil)
	}
	if cbs.onDomainDelete != nil {
		cbs.onDomainDelete(d.Domain)
	}
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("domain deleted", "domain", d.Domain)
	return nil
}

// nebulaCleanupForSite drops the active deployment for a deleted site and
// flips every retention entry to DEPRECATED so blobs age out via the normal
// reaper path. Per design section 10 (site delete failure mode).
func (f *FSM) nebulaCleanupForSite(siteID string) {
	prevRetention, hasRetention := f.store.GetNebulaSiteRetention(siteID)
	_, hasDeployment := f.store.GetNebulaDeployment(siteID)
	if !hasRetention && !hasDeployment {
		return
	}

	if hasDeployment {
		f.store.DeleteNebulaDeployment(siteID)
	}

	if !hasRetention {
		return
	}

	now := timestamppb.Now()
	entries := make(map[string]*pb.NebulaRetentionEntry, len(prevRetention.Entries))
	var totalDeprecated int64
	for hash, entry := range prevRetention.Entries {
		clone := cloneRetentionEntry(entry)
		if clone.State == pb.RetentionState_ACTIVE {
			clone.State = pb.RetentionState_DEPRECATED
			clone.DeprecatedAt = now
		}
		entries[hash] = clone
		if clone.State == pb.RetentionState_DEPRECATED {
			totalDeprecated += clone.Size
		}
	}

	f.store.SetNebulaSiteRetention(&pb.NebulaSiteRetention{
		SiteId:               siteID,
		Entries:              entries,
		TotalActiveBytes:     0,
		TotalDeprecatedBytes: totalDeprecated,
	})
}

func dnsRecordHasEmptyRdata(r *pb.DNSRecord) bool {
	if r == nil || r.Rdata == nil {
		return true
	}
	switch v := r.Rdata.(type) {
	case *pb.DNSRecord_Value:
		return v.Value == ""
	case *pb.DNSRecord_Mx:
		return v.Mx == nil
	case *pb.DNSRecord_Srv:
		return v.Srv == nil
	case *pb.DNSRecord_Dyna:
		return v.Dyna == nil
	case *pb.DNSRecord_Caa:
		return v.Caa == nil
	case *pb.DNSRecord_Svcb:
		return v.Svcb == nil
	case *pb.DNSRecord_Tlsa:
		return v.Tlsa == nil
	case *pb.DNSRecord_Sshfp:
		return v.Sshfp == nil
	default:
		return false
	}
}

func (f *FSM) applyDNSRecordChange(payload []byte) error {
	var r pb.DNSRecord
	if err := proto.Unmarshal(payload, &r); err != nil {
		return fmt.Errorf("unmarshal dns record: %w", err)
	}

	// Empty Rdata signals record deletion (used by ACME challenge cleanup).
	if dnsRecordHasEmptyRdata(&r) {
		f.store.DeleteDNSRecord(r.Zone, r.Name, r.Type)
		f.logger.Info("dns record deleted", "zone", r.Zone, "name", r.Name, "type", r.Type)
		return nil
	}

	f.store.SetDNSRecord(&r)
	f.logger.Info("dns record updated", "zone", r.Zone, "name", r.Name, "type", r.Type)
	return nil
}

func (f *FSM) applyNodeJoin(payload []byte) error {
	cbs := f.callbacks()
	var n pb.EdgeNode
	if err := proto.Unmarshal(payload, &n); err != nil {
		return fmt.Errorf("unmarshal edge node: %w", err)
	}
	f.store.SetEdgeNode(&n)
	if cbs.onPeerAllowlistChange != nil {
		cbs.onPeerAllowlistChange()
	}
	if cbs.onEdgeNodeChange != nil {
		cbs.onEdgeNodeChange(&n)
	}
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("node joined", "id", n.Id, "location", n.Location)
	return nil
}

func (f *FSM) applyNodeLeave(payload []byte) error {
	cbs := f.callbacks()
	var n pb.EdgeNode
	if err := proto.Unmarshal(payload, &n); err != nil {
		return fmt.Errorf("unmarshal edge node: %w", err)
	}
	f.store.DeleteEdgeNode(n.Id)
	if cbs.onPeerAllowlistChange != nil {
		cbs.onPeerAllowlistChange()
	}
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("node left", "id", n.Id)
	return nil
}

func (f *FSM) applyWAFRuleUpdate(payload []byte) error {
	cbs := f.callbacks()
	var w pb.WAFConfig
	if err := proto.Unmarshal(payload, &w); err != nil {
		return fmt.Errorf("unmarshal waf config: %w", err)
	}
	f.store.SetWAFConfig(&w)
	if cbs.onWAFConfigChange != nil {
		cbs.onWAFConfigChange(&w)
	}
	f.logger.Info("waf config updated")
	return nil
}

func (f *FSM) applyUserCreateOrUpdate(payload []byte) error {
	var u pb.User
	if err := proto.Unmarshal(payload, &u); err != nil {
		return fmt.Errorf("unmarshal user: %w", err)
	}
	f.store.SetUser(&u)
	f.logger.Info("user updated", "username", u.Username)
	return nil
}

func (f *FSM) applyUserDelete(payload []byte) error {
	var u pb.User
	if err := proto.Unmarshal(payload, &u); err != nil {
		return fmt.Errorf("unmarshal user: %w", err)
	}
	f.store.DeleteUser(u.Username)
	// Atomically revoke all API keys owned by the deleted user so recreating
	// the username later never inherits orphaned keys (HIGH-03).
	for _, k := range f.store.ListAPIKeys() {
		if k.Owner == u.Username {
			f.store.DeleteAPIKey(k.KeyId)
		}
	}
	f.logger.Info("user deleted", "username", u.Username)
	return nil
}

func (f *FSM) applyAPIKeyChange(payload []byte) error {
	var k pb.APIKey
	if err := proto.Unmarshal(payload, &k); err != nil {
		return fmt.Errorf("unmarshal api key: %w", err)
	}
	if k.Owner == "" && len(k.KeyHash) == 0 {
		f.store.DeleteAPIKey(k.KeyId)
		f.logger.Info("api key deleted", "key_id", k.KeyId)
		return nil
	}
	f.store.SetAPIKey(&k)
	f.logger.Info("api key updated", "key_id", k.KeyId, "owner", k.Owner)
	return nil
}

func (f *FSM) applyGlobalSettingsUpdate(payload []byte) error {
	cbs := f.callbacks()
	var g pb.GlobalSettings
	if err := proto.Unmarshal(payload, &g); err != nil {
		return fmt.Errorf("unmarshal global settings: %w", err)
	}
	f.store.SetGlobalSettings(&g)
	if cbs.onGlobalSettingsChange != nil {
		cbs.onGlobalSettingsChange(&g)
	}
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("global settings updated")
	return nil
}

func (f *FSM) applyNameserverGroupChange(payload []byte) error {
	var g pb.NameserverGroup
	if err := proto.Unmarshal(payload, &g); err != nil {
		return fmt.Errorf("unmarshal nameserver group: %w", err)
	}
	if len(g.Nameservers) == 0 {
		f.store.DeleteNameserverGroup(g.Name)
		f.logger.Info("nameserver group deleted", "name", g.Name)
		return nil
	}
	f.store.SetNameserverGroup(&g)
	f.logger.Info("nameserver group updated", "name", g.Name, "count", len(g.Nameservers))
	return nil
}

func (f *FSM) applyAuroraDeploy(payload []byte) error {
	cbs := f.callbacks()
	var rs pb.AuroraRuleSet
	if err := proto.Unmarshal(payload, &rs); err != nil {
		return fmt.Errorf("unmarshal aurora rule set: %w", err)
	}
	f.store.SetAuroraRuleSet(&rs)
	if cbs.onAuroraChange != nil {
		cbs.onAuroraChange(pb.EntryType_AURORA_DEPLOY, &rs)
	}
	f.logger.Info("aurora rules deployed", "domain", rs.Domain, "rules", len(rs.Rules))
	return nil
}

func (f *FSM) applyAuroraDelete(payload []byte) error {
	cbs := f.callbacks()
	var rs pb.AuroraRuleSet
	if err := proto.Unmarshal(payload, &rs); err != nil {
		return fmt.Errorf("unmarshal aurora delete: %w", err)
	}
	f.store.DeleteAuroraRuleSet(rs.Domain)
	if cbs.onAuroraChange != nil {
		cbs.onAuroraChange(pb.EntryType_AURORA_DELETE, &rs)
	}
	f.logger.Info("aurora rules deleted", "domain", rs.Domain)
	return nil
}

func (f *FSM) applyFlareDeploy(payload []byte) error {
	cbs := f.callbacks()
	var fc pb.FlareConfig
	if err := proto.Unmarshal(payload, &fc); err != nil {
		return fmt.Errorf("unmarshal flare config: %w", err)
	}
	f.store.SetFlare(&fc)
	if cbs.onFlareChange != nil {
		cbs.onFlareChange(pb.EntryType_FLARE_DEPLOY, &fc)
	}
	f.logger.Info("flare deployed", "id", fc.Id, "domain", fc.Domain)
	return nil
}

func (f *FSM) applyFlareDelete(payload []byte) error {
	cbs := f.callbacks()
	var fc pb.FlareConfig
	if err := proto.Unmarshal(payload, &fc); err != nil {
		return fmt.Errorf("unmarshal flare delete: %w", err)
	}
	f.store.DeleteFlare(fc.Id)
	if cbs.onFlareChange != nil {
		cbs.onFlareChange(pb.EntryType_FLARE_DELETE, &fc)
	}
	f.logger.Info("flare deleted", "id", fc.Id)
	return nil
}

func (f *FSM) applyDomainSecretChange(payload []byte) error {
	cbs := f.callbacks()
	var s pb.DomainSecret
	if err := proto.Unmarshal(payload, &s); err != nil {
		return fmt.Errorf("unmarshal domain secret: %w", err)
	}
	if len(s.EncryptedValue) == 0 {
		f.store.DeleteDomainSecret(s.Domain, s.Key)
		if cbs.onSecretChange != nil {
			cbs.onSecretChange(s.Domain, s.Key, nil)
		}
		f.logger.Info("domain secret deleted", "domain", s.Domain, "key", s.Key)
		return nil
	}
	f.store.SetDomainSecret(s.Domain, s.Key, s.EncryptedValue)
	if cbs.onSecretChange != nil {
		cbs.onSecretChange(s.Domain, s.Key, s.EncryptedValue)
	}
	f.logger.Info("domain secret updated", "domain", s.Domain, "key", s.Key)
	return nil
}

func (f *FSM) applyGeoRoutingUpdate(payload []byte) error {
	var g pb.GeoRoutingConfig
	if err := proto.Unmarshal(payload, &g); err != nil {
		return fmt.Errorf("unmarshal geo routing config: %w", err)
	}
	f.store.SetGeoRouting(&g)
	f.logger.Info("geo routing config updated", "rules", len(g.Rules))
	return nil
}

// applyNebulaDeploy diffs the incoming deployment against any prior deployment
// for the site, updates the per-site retention table to reflect ACTIVE additions
// and DEPRECATED removals, persists the new deployment, and points the domain's
// NebulaConfig at the new manifest hash. All steps happen under a single FSM
// apply call so external readers never observe an intermediate state.
func (f *FSM) applyNebulaDeploy(payload []byte) error {
	cbs := f.callbacks()
	var d pb.NebulaDeployment
	if err := proto.Unmarshal(payload, &d); err != nil {
		return fmt.Errorf("unmarshal nebula deployment: %w", err)
	}
	if d.SiteId == "" {
		return fmt.Errorf("nebula deployment missing site_id")
	}
	if d.ManifestHash == "" {
		return fmt.Errorf("nebula deployment missing manifest_hash")
	}

	deployedAt := d.DeployedAt
	if deployedAt == nil {
		deployedAt = timestamppb.Now()
	}

	newHashes := make(map[string]*pb.NebulaFile, len(d.Files))
	for _, f := range d.Files {
		if f.ContentHash == "" {
			return fmt.Errorf("nebula deployment file %q missing content_hash", f.RequestPath)
		}
		newHashes[f.ContentHash] = f
	}

	oldHashes := make(map[string]struct{})
	if prev, ok := f.store.GetNebulaDeployment(d.SiteId); ok {
		for _, file := range prev.Files {
			oldHashes[file.ContentHash] = struct{}{}
		}
	}

	prevRetention, _ := f.store.GetNebulaSiteRetention(d.SiteId)
	entries := make(map[string]*pb.NebulaRetentionEntry)
	if prevRetention != nil {
		for k, v := range prevRetention.Entries {
			entries[k] = cloneRetentionEntry(v)
		}
	}

	for hash, file := range newHashes {
		if entry, exists := entries[hash]; exists {
			entry.State = pb.RetentionState_ACTIVE
			entry.DeprecatedAt = nil
			if entry.Size == 0 {
				entry.Size = file.Size
			}
			continue
		}
		entries[hash] = &pb.NebulaRetentionEntry{
			ContentHash: hash,
			Size:        file.Size,
			State:       pb.RetentionState_ACTIVE,
			FirstSeenAt: deployedAt,
		}
	}

	for hash := range oldHashes {
		if _, stillActive := newHashes[hash]; stillActive {
			continue
		}
		entry, exists := entries[hash]
		if !exists {
			continue
		}
		entry.State = pb.RetentionState_DEPRECATED
		entry.DeprecatedAt = deployedAt
	}

	var totalActive, totalDeprecated int64
	for _, entry := range entries {
		switch entry.State {
		case pb.RetentionState_ACTIVE:
			totalActive += entry.Size
		case pb.RetentionState_DEPRECATED:
			totalDeprecated += entry.Size
		}
	}

	siteRetention := &pb.NebulaSiteRetention{
		SiteId:               d.SiteId,
		Entries:              entries,
		TotalActiveBytes:     totalActive,
		TotalDeprecatedBytes: totalDeprecated,
	}

	f.store.SetNebulaDeployment(&d)
	f.store.SetNebulaSiteRetention(siteRetention)

	if dom, ok := f.store.GetDomain(d.SiteId); ok {
		updated := proto.Clone(dom).(*pb.DomainConfig)
		if updated.Nebula == nil {
			updated.Nebula = &pb.NebulaConfig{}
		}
		updated.Nebula.CurrentManifest = d.ManifestHash
		f.store.SetDomain(updated)
	}

	if cbs.onNebulaChange != nil {
		cbs.onNebulaChange(pb.EntryType_NEBULA_DEPLOY, &d)
	}

	f.logger.Info("nebula deployment applied",
		"site", d.SiteId,
		"manifest", d.ManifestHash,
		"files", len(d.Files),
		"total_bytes", d.TotalBytes,
		"active_bytes", totalActive,
		"deprecated_bytes", totalDeprecated,
	)
	return nil
}

// applyNebulaRetentionGC removes expired entries from the per-site retention
// table and notifies the data plane to delete the corresponding blobs from
// disk. The payload is a NebulaSiteRetention carrying only the hashes to purge.
func (f *FSM) applyNebulaRetentionGC(payload []byte) error {
	cbs := f.callbacks()
	var gcPayload pb.NebulaSiteRetention
	if err := proto.Unmarshal(payload, &gcPayload); err != nil {
		return fmt.Errorf("unmarshal nebula retention gc: %w", err)
	}
	if gcPayload.SiteId == "" {
		return fmt.Errorf("nebula retention gc: missing site_id")
	}

	existing, ok := f.store.GetNebulaSiteRetention(gcPayload.SiteId)
	if !ok {
		f.logger.Warn("nebula gc: no retention table for site, skipping",
			"site", gcPayload.SiteId)
		return nil
	}

	updated := make(map[string]*pb.NebulaRetentionEntry, len(existing.Entries))
	for k, v := range existing.Entries {
		updated[k] = cloneRetentionEntry(v)
	}

	purged := make([]string, 0, len(gcPayload.Entries))
	var reclaimedBytes int64
	for hash := range gcPayload.Entries {
		entry, exists := updated[hash]
		if !exists {
			continue
		}
		reclaimedBytes += entry.Size
		delete(updated, hash)
		purged = append(purged, hash)
	}

	var totalActive, totalDeprecated int64
	for _, entry := range updated {
		switch entry.State {
		case pb.RetentionState_ACTIVE:
			totalActive += entry.Size
		case pb.RetentionState_DEPRECATED:
			totalDeprecated += entry.Size
		}
	}

	if len(updated) == 0 {
		f.store.DeleteNebulaSiteRetention(gcPayload.SiteId)
	} else {
		f.store.SetNebulaSiteRetention(&pb.NebulaSiteRetention{
			SiteId:               gcPayload.SiteId,
			Entries:              updated,
			TotalActiveBytes:     totalActive,
			TotalDeprecatedBytes: totalDeprecated,
		})
	}

	if cbs.onNebulaGC != nil && len(purged) > 0 {
		cbs.onNebulaGC(gcPayload.SiteId, purged)
	}

	f.logger.Info("nebula gc: applied retention gc",
		"site", gcPayload.SiteId,
		"deleted", len(purged),
		"reclaimed_bytes", reclaimedBytes,
	)
	return nil
}

// applyNebulaPromote is the second phase of a two-phase nebula deployment.
// The payload carries only SiteId and ManifestHash — the full deployment was
// committed by NEBULA_DEPLOY. This entry fires onNebulaChange so the data
// plane can activate the deployment (e.g. invalidate file-index caches).
// A manifest hash mismatch means a newer deployment superseded this one; the
// function skips silently rather than returning an error to avoid wedging the FSM.
func (f *FSM) applyNebulaPromote(payload []byte) error {
	cbs := f.callbacks()
	var d pb.NebulaDeployment
	if err := proto.Unmarshal(payload, &d); err != nil {
		return fmt.Errorf("unmarshal nebula promote: %w", err)
	}
	if d.SiteId == "" {
		return fmt.Errorf("nebula promote missing site_id")
	}
	if d.ManifestHash == "" {
		return fmt.Errorf("nebula promote missing manifest_hash")
	}

	dep, ok := f.store.GetNebulaDeployment(d.SiteId)
	if !ok {
		return fmt.Errorf("nebula promote: no deployment found for site %q", d.SiteId)
	}
	if dep.ManifestHash != d.ManifestHash {
		f.logger.Warn("nebula promote: manifest hash mismatch — superseded by newer deploy",
			"site", d.SiteId,
			"promote_hash", d.ManifestHash,
			"current_hash", dep.ManifestHash,
		)
		return nil
	}

	if cbs.onNebulaChange != nil {
		cbs.onNebulaChange(pb.EntryType_NEBULA_PROMOTE, dep)
	}

	f.logger.Info("nebula deployment promoted", "site", d.SiteId, "manifest", d.ManifestHash)
	return nil
}

func (f *FSM) applyQuasarBucketCreate(payload []byte) error {
	cbs := f.callbacks()
	bc, err := pb.UnmarshalBucketConfig(payload)
	if err != nil {
		return fmt.Errorf("unmarshal quasar bucket create: %w", err)
	}
	if bc.Id == "" {
		return fmt.Errorf("quasar bucket create: missing id")
	}
	now := timestamppb.Now()
	if bc.CreatedAt == nil {
		bc.CreatedAt = now
	}
	if bc.UpdatedAt == nil {
		bc.UpdatedAt = bc.CreatedAt
	}
	f.store.SetBucket(bc)
	if cbs.onQuasarChange != nil {
		cbs.onQuasarChange(pb.EntryType_QUASAR_BUCKET_CREATE, bc)
	}
	f.logger.Info("quasar bucket created", "id", bc.Id, "name", bc.Name)
	return nil
}

func (f *FSM) applyQuasarBucketUpdate(payload []byte) error {
	cbs := f.callbacks()
	bc, err := pb.UnmarshalBucketConfig(payload)
	if err != nil {
		return fmt.Errorf("unmarshal quasar bucket update: %w", err)
	}
	if bc.Id == "" {
		return fmt.Errorf("quasar bucket update: missing id")
	}
	if existing, ok := f.store.GetBucket(bc.Id); ok && bc.CreatedAt == nil && existing.CreatedAt != nil {
		bc.CreatedAt = existing.CreatedAt
	}
	if bc.UpdatedAt == nil {
		bc.UpdatedAt = timestamppb.Now()
	}
	f.store.SetBucket(bc)
	if cbs.onQuasarChange != nil {
		cbs.onQuasarChange(pb.EntryType_QUASAR_BUCKET_UPDATE, bc)
	}
	f.logger.Info("quasar bucket updated", "id", bc.Id, "name", bc.Name)
	return nil
}

func (f *FSM) applyQuasarBucketDelete(payload []byte) error {
	cbs := f.callbacks()
	bc, err := pb.UnmarshalBucketConfig(payload)
	if err != nil {
		return fmt.Errorf("unmarshal quasar bucket delete: %w", err)
	}
	if bc.Id == "" {
		return fmt.Errorf("quasar bucket delete: missing id")
	}
	f.store.DeleteBucket(bc.Id)
	if cbs.onQuasarChange != nil {
		cbs.onQuasarChange(pb.EntryType_QUASAR_BUCKET_DELETE, bc)
	}
	f.logger.Info("quasar bucket deleted", "id", bc.Id)
	return nil
}

func (f *FSM) applyAllowedPeerAdd(payload []byte) error {
	cbs := f.callbacks()
	var p pb.AllowedPeer
	if err := proto.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("unmarshal allowed peer: %w", err)
	}
	canonical, _, err := config.NormalizePeerIP(p.Ip)
	if err != nil {
		return fmt.Errorf("invalid allowed peer ip: %w", err)
	}
	p.Ip = canonical
	if existing, ok := f.store.GetAllowedPeer(canonical); ok {
		if p.AddedAt == 0 && existing.AddedAt > 0 {
			p.AddedAt = existing.AddedAt
		}
		if p.AddedBy == "" && existing.AddedBy != "" {
			p.AddedBy = existing.AddedBy
		}
	}
	f.store.SetAllowedPeer(&p)
	if cbs.onPeerAllowlistChange != nil {
		cbs.onPeerAllowlistChange()
	}
	f.logger.Info("allowed peer added", "ip", p.Ip, "label", p.Label, "added_by", p.AddedBy)
	return nil
}

func (f *FSM) applyAllowedPeerRemove(payload []byte) error {
	cbs := f.callbacks()
	var p pb.AllowedPeer
	if err := proto.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("unmarshal allowed peer remove: %w", err)
	}
	canonical, _, err := config.NormalizePeerIP(p.Ip)
	if err != nil {
		return fmt.Errorf("invalid allowed peer ip: %w", err)
	}
	f.store.DeleteAllowedPeer(canonical)
	if cbs.onPeerAllowlistChange != nil {
		cbs.onPeerAllowlistChange()
	}
	f.logger.Info("allowed peer removed", "ip", canonical)
	return nil
}

func (f *FSM) applyAuroraMapSet(payload []byte) error {
	cbs := f.callbacks()
	var m pb.AuroraMapEntry
	if err := proto.Unmarshal(payload, &m); err != nil {
		return fmt.Errorf("unmarshal aurora map: %w", err)
	}
	if m.Domain == "" || m.Name == "" {
		return fmt.Errorf("aurora map missing domain or name")
	}
	f.store.SetAuroraMap(&m)
	if cbs.onAuroraMapChange != nil {
		cbs.onAuroraMapChange(pb.EntryType_AURORA_MAP_SET, &m)
	}
	f.logger.Info("aurora map updated", "domain", m.Domain, "name", m.Name, "entries", len(m.Entries))
	return nil
}

func (f *FSM) applyAuroraMapDelete(payload []byte) error {
	cbs := f.callbacks()
	var m pb.AuroraMapEntry
	if err := proto.Unmarshal(payload, &m); err != nil {
		return fmt.Errorf("unmarshal aurora map delete: %w", err)
	}
	if m.Domain == "" || m.Name == "" {
		return fmt.Errorf("aurora map delete missing domain or name")
	}
	f.store.DeleteAuroraMap(m.Domain, m.Name)
	if cbs.onAuroraMapChange != nil {
		cbs.onAuroraMapChange(pb.EntryType_AURORA_MAP_DELETE, &m)
	}
	f.logger.Info("aurora map deleted", "domain", m.Domain, "name", m.Name)
	return nil
}

func (f *FSM) applyQuasarClusterConfigSet(payload []byte) error {
	cbs := f.callbacks()
	var cfg pb.QuasarClusterConfig
	if err := proto.Unmarshal(payload, &cfg); err != nil {
		return fmt.Errorf("unmarshal quasar cluster config: %w", err)
	}
	f.store.SetQuasarClusterConfig(&cfg)
	if cbs.onQuasarClusterConfigChange != nil {
		cbs.onQuasarClusterConfigChange(&cfg)
	}
	f.logger.Info("quasar cluster config updated", "level", cfg.DefaultReplicationLevel.String(), "max_upload_bytes", cfg.MaxUploadBytes)
	return nil
}

func (f *FSM) applyDNSRecordDeleteExact(payload []byte) error {
	var r pb.DNSRecord
	if err := proto.Unmarshal(payload, &r); err != nil {
		return fmt.Errorf("unmarshal dns record exact delete: %w", err)
	}
	f.store.DeleteDNSRecordExact(&r)
	f.logger.Info("dns record deleted (exact)", "zone", r.Zone, "name", r.Name, "type", r.Type)
	return nil
}

func (f *FSM) applyDNSRecordUpdateExact(payload []byte) error {
	var u pb.DNSRecordUpdate
	if err := proto.Unmarshal(payload, &u); err != nil {
		return fmt.Errorf("unmarshal dns record exact update: %w", err)
	}
	if u.NewRecord == nil {
		return fmt.Errorf("dns record exact update missing new_record")
	}
	f.store.UpdateDNSRecordExact(u.OldRecord, u.NewRecord)
	f.logger.Info("dns record updated (exact)", "zone", u.NewRecord.Zone, "name", u.NewRecord.Name, "type", u.NewRecord.Type)
	return nil
}

func (f *FSM) applyMitigationSet(payload []byte) error {
	cbs := f.callbacks()
	var m pb.MitigationRule
	if err := proto.Unmarshal(payload, &m); err != nil {
		return fmt.Errorf("unmarshal mitigation rule: %w", err)
	}
	if m.Id == "" {
		return fmt.Errorf("mitigation rule missing id")
	}
	if existing, ok := f.store.GetMitigation(m.Id); ok {
		if m.CreatedAt == 0 && existing.CreatedAt > 0 {
			m.CreatedAt = existing.CreatedAt
		}
		if m.CreatedBy == "" && existing.CreatedBy != "" {
			m.CreatedBy = existing.CreatedBy
		}
	}
	if m.CreatedAt == 0 {
		m.CreatedAt = timestamppb.Now().AsTime().Unix()
	}
	f.store.SetMitigation(&m)
	if cbs.onMitigationsChange != nil {
		cbs.onMitigationsChange()
	}
	f.logger.Info("mitigation rule applied", "id", m.Id, "domain", m.Domain, "match_type", m.MatchType, "action", m.Action)
	return nil
}

func (f *FSM) applyMitigationDelete(payload []byte) error {
	cbs := f.callbacks()
	var m pb.MitigationRule
	if err := proto.Unmarshal(payload, &m); err != nil {
		return fmt.Errorf("unmarshal mitigation rule delete: %w", err)
	}
	if m.Id == "" {
		return fmt.Errorf("mitigation rule delete missing id")
	}
	f.store.DeleteMitigation(m.Id)
	if cbs.onMitigationsChange != nil {
		cbs.onMitigationsChange()
	}
	f.logger.Info("mitigation rule deleted", "id", m.Id)
	return nil
}

func (f *FSM) applyTrustedCAAdd(payload []byte) error {
	cbs := f.callbacks()
	var ca pb.TrustedOriginCA
	if err := proto.Unmarshal(payload, &ca); err != nil {
		return fmt.Errorf("unmarshal trusted origin ca: %w", err)
	}
	if ca.Id == "" {
		return fmt.Errorf("trusted origin ca missing id")
	}
	if existing, ok := f.store.GetTrustedOriginCA(ca.Id); ok {
		if ca.AddedAt == 0 && existing.AddedAt > 0 {
			ca.AddedAt = existing.AddedAt
		}
		if ca.AddedBy == "" && existing.AddedBy != "" {
			ca.AddedBy = existing.AddedBy
		}
	}
	if ca.AddedAt == 0 {
		ca.AddedAt = timestamppb.Now().AsTime().Unix()
	}
	f.store.SetTrustedOriginCA(&ca)
	if cbs.onTrustedOriginCAsChange != nil {
		cbs.onTrustedOriginCAsChange()
	}
	f.logger.Info("trusted origin ca added", "id", ca.Id, "name", ca.Name, "fingerprint", ca.Sha256Fingerprint)
	return nil
}

func (f *FSM) applyTrustedCADelete(payload []byte) error {
	cbs := f.callbacks()
	var ca pb.TrustedOriginCA
	if err := proto.Unmarshal(payload, &ca); err != nil {
		return fmt.Errorf("unmarshal trusted origin ca delete: %w", err)
	}
	if ca.Id == "" {
		return fmt.Errorf("trusted origin ca delete missing id")
	}
	f.store.DeleteTrustedOriginCA(ca.Id)
	if cbs.onTrustedOriginCAsChange != nil {
		cbs.onTrustedOriginCAsChange()
	}
	f.logger.Info("trusted origin ca deleted", "id", ca.Id)
	return nil
}

func (f *FSM) applyCometProfileUpsert(payload []byte) error {
	cbs := f.callbacks()
	var profile pb.CometProfile
	if err := proto.Unmarshal(payload, &profile); err != nil {
		return fmt.Errorf("unmarshal comet profile: %w", err)
	}
	if profile.Name == "" {
		return fmt.Errorf("comet profile missing name")
	}
	now := timestamppb.Now().AsTime().Unix()
	if existing, ok := f.store.GetCometProfile(profile.Name); ok {
		if profile.CreatedAt == 0 && existing.CreatedAt > 0 {
			profile.CreatedAt = existing.CreatedAt
		}
	}
	if profile.CreatedAt == 0 {
		profile.CreatedAt = now
	}
	if profile.UpdatedAt == 0 {
		profile.UpdatedAt = now
	}
	f.store.SetCometProfile(&profile)
	if cbs.onCometChange != nil {
		cbs.onCometChange()
	}
	f.logger.Info("comet profile updated", "name", profile.Name, "enabled", profile.Enabled, "upstreams", len(profile.UpstreamUrls))
	return nil
}

func (f *FSM) applyCometProfileDelete(payload []byte) error {
	cbs := f.callbacks()
	var profile pb.CometProfile
	if err := proto.Unmarshal(payload, &profile); err != nil {
		return fmt.Errorf("unmarshal comet profile delete: %w", err)
	}
	if profile.Name == "" {
		return fmt.Errorf("comet profile delete missing name")
	}
	f.store.DeleteCometProfile(profile.Name)
	if cbs.onCometChange != nil {
		cbs.onCometChange()
	}
	f.logger.Info("comet profile deleted", "name", profile.Name)
	return nil
}

func (f *FSM) applyDNSPoolUpsert(payload []byte) error {
	cbs := f.callbacks()
	var pool pb.DNSPool
	if err := proto.Unmarshal(payload, &pool); err != nil {
		return fmt.Errorf("unmarshal dns pool: %w", err)
	}
	if pool.Name == "" {
		return fmt.Errorf("dns pool missing name")
	}
	now := timestamppb.Now().AsTime().Unix()
	if existing, ok := f.store.GetDNSPool(pool.Name); ok {
		if pool.CreatedAt == 0 && existing.CreatedAt > 0 {
			pool.CreatedAt = existing.CreatedAt
		}
	}
	if pool.CreatedAt == 0 {
		pool.CreatedAt = now
	}
	if pool.UpdatedAt == 0 {
		pool.UpdatedAt = now
	}
	f.store.SetDNSPool(&pool)
	if cbs.onDNSPoolChange != nil {
		cbs.onDNSPoolChange()
	}
	f.logger.Info("dns pool updated", "name", pool.Name, "strategy", pool.Strategy.String(), "endpoints", len(pool.Endpoints))
	return nil
}

func (f *FSM) applyDNSPoolDelete(payload []byte) error {
	cbs := f.callbacks()
	var pool pb.DNSPool
	if err := proto.Unmarshal(payload, &pool); err != nil {
		return fmt.Errorf("unmarshal dns pool delete: %w", err)
	}
	if pool.Name == "" {
		return fmt.Errorf("dns pool delete missing name")
	}
	f.store.DeleteDNSPool(pool.Name)
	if cbs.onDNSPoolChange != nil {
		cbs.onDNSPoolChange()
	}
	f.logger.Info("dns pool deleted", "name", pool.Name)
	return nil
}

func (f *FSM) applyDNSTokenUpsert(payload []byte) error {
	cbs := f.callbacks()
	var tok pb.DNSToken
	if err := proto.Unmarshal(payload, &tok); err != nil {
		return fmt.Errorf("unmarshal dns token: %w", err)
	}
	if tok.Id == "" {
		return fmt.Errorf("dns token missing id")
	}
	now := timestamppb.Now().AsTime().Unix()
	if existing, ok := f.store.GetDNSToken(tok.Id); ok {
		if tok.CreatedAt == 0 && existing.CreatedAt > 0 {
			tok.CreatedAt = existing.CreatedAt
		}
		if tok.TokenHash == "" && existing.TokenHash != "" {
			tok.TokenHash = existing.TokenHash
		}
		if tok.TsigSecret == "" && existing.TsigSecret != "" && tok.TsigKeyName == existing.TsigKeyName {
			tok.TsigSecret = existing.TsigSecret
		}
	}
	if tok.CreatedAt == 0 {
		tok.CreatedAt = now
	}
	f.store.SetDNSToken(&tok)
	if cbs.onDNSTokenChange != nil {
		cbs.onDNSTokenChange()
	}
	f.logger.Info("dns token updated", "id", tok.Id, "zone", tok.Zone, "enabled", tok.Enabled)
	return nil
}

func (f *FSM) applyDNSTokenDelete(payload []byte) error {
	cbs := f.callbacks()
	var tok pb.DNSToken
	if err := proto.Unmarshal(payload, &tok); err != nil {
		return fmt.Errorf("unmarshal dns token delete: %w", err)
	}
	if tok.Id == "" {
		return fmt.Errorf("dns token delete missing id")
	}
	f.store.DeleteDNSToken(tok.Id)
	if cbs.onDNSTokenChange != nil {
		cbs.onDNSTokenChange()
	}
	f.logger.Info("dns token deleted", "id", tok.Id)
	return nil
}

func (f *FSM) applyDNSZoneSyncRecords(payload []byte) error {
	cbs := f.callbacks()
	var syncPayload pb.DNSZoneSyncPayload
	if err := proto.Unmarshal(payload, &syncPayload); err != nil {
		return fmt.Errorf("unmarshal dns zone sync payload: %w", err)
	}
	if syncPayload.Zone == "" {
		return fmt.Errorf("dns zone sync payload missing zone")
	}
	if syncPayload.SyncError == "" {
		f.store.ReplaceDNSRecordsForZone(syncPayload.Zone, syncPayload.Records)
	}
	if existing, ok := f.store.GetDNSZone(syncPayload.Zone); ok {
		updated := proto.Clone(existing).(*pb.ZoneConfig)
		if updated.Secondary == nil {
			updated.Secondary = &pb.ZoneSecondaryConfig{}
		}
		if syncPayload.SyncedAt > 0 {
			updated.Secondary.LastSyncAt = syncPayload.SyncedAt
		} else {
			updated.Secondary.LastSyncAt = timestamppb.Now().AsTime().Unix()
		}
		updated.Secondary.LastSyncError = syncPayload.SyncError
		if syncPayload.SyncError == "" && syncPayload.Serial > 0 {
			updated.Serial = syncPayload.Serial
			updated.Secondary.LastSyncSerial = syncPayload.Serial
		}
		f.store.SetDNSZone(updated)
	}
	if cbs.onDNSZoneChange != nil {
		cbs.onDNSZoneChange(syncPayload.Zone)
	}
	f.logger.Info("dns secondary zone synced",
		"zone", syncPayload.Zone,
		"serial", syncPayload.Serial,
		"records", len(syncPayload.Records),
		"error", syncPayload.SyncError,
	)
	return nil
}

func (f *FSM) applySovereigntyGroupUpsert(payload []byte) error {
	cbs := f.callbacks()
	var g pb.SovereigntyPolicyGroup
	if err := proto.Unmarshal(payload, &g); err != nil {
		return fmt.Errorf("unmarshal sovereignty group: %w", err)
	}
	if g.Id == "" {
		return fmt.Errorf("sovereignty group missing id")
	}
	now := timestamppb.Now()
	if existing, ok := f.store.GetSovereigntyGroup(g.Id); ok && existing.CreatedAt != nil && g.CreatedAt == nil {
		g.CreatedAt = existing.CreatedAt
	}
	if g.CreatedAt == nil {
		g.CreatedAt = now
	}
	if g.UpdatedAt == nil {
		g.UpdatedAt = now
	}
	if g.Policy != nil {
		g.Policy = config.NormalizeSovereigntyPolicy(g.Policy)
	}
	f.store.SetSovereigntyGroup(&g)
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("sovereignty group updated", "id", g.Id, "name", g.Name)
	return nil
}

func (f *FSM) applySovereigntyGroupDelete(payload []byte) error {
	cbs := f.callbacks()
	var g pb.SovereigntyPolicyGroup
	if err := proto.Unmarshal(payload, &g); err != nil {
		return fmt.Errorf("unmarshal sovereignty group delete: %w", err)
	}
	if g.Id == "" {
		return fmt.Errorf("sovereignty group delete missing id")
	}
	f.store.DeleteSovereigntyGroup(g.Id)
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("sovereignty group deleted", "id", g.Id)
	return nil
}

func (f *FSM) applyOnionServiceUpsert(payload []byte) error {
	cbs := f.callbacks()
	var svc pb.OnionServiceConfig
	if err := proto.Unmarshal(payload, &svc); err != nil {
		return fmt.Errorf("unmarshal onion service: %w", err)
	}
	if svc.Id == "" {
		return fmt.Errorf("onion service missing id")
	}
	now := timestamppb.Now()
	if existing, ok := f.store.GetOnionService(svc.Id); ok && existing.CreatedAt != nil && svc.CreatedAt == nil {
		svc.CreatedAt = existing.CreatedAt
	}
	if svc.CreatedAt == nil {
		svc.CreatedAt = now
	}
	if svc.UpdatedAt == nil {
		svc.UpdatedAt = now
	}
	if svc.Sovereignty != nil {
		svc.Sovereignty = config.NormalizeSovereigntyPolicy(svc.Sovereignty)
	}
	f.store.SetOnionService(&svc)
	if cbs.onOnionServiceChange != nil {
		cbs.onOnionServiceChange()
	}
	if cbs.onHaloRealmChange != nil {
		cbs.onHaloRealmChange()
	}
	if cbs.onHaloUserChange != nil {
		cbs.onHaloUserChange()
	}
	if cbs.onHaloTokenChange != nil {
		cbs.onHaloTokenChange()
	}
	if cbs.onHaloEmailProviderChange != nil {
		cbs.onHaloEmailProviderChange()
	}
	if cbs.onHaloOIDCClientChange != nil {
		cbs.onHaloOIDCClientChange()
	}
	if cbs.onHaloWebhookChange != nil {
		cbs.onHaloWebhookChange()
	}
	if cbs.onShieldPPIssuerChange != nil {
		cbs.onShieldPPIssuerChange()
	}
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("onion service updated", "id", svc.Id, "onion_address", svc.OnionAddress, "enabled", svc.Enabled)
	return nil
}

func (f *FSM) applyOnionServiceDelete(payload []byte) error {
	cbs := f.callbacks()
	var svc pb.OnionServiceConfig
	if err := proto.Unmarshal(payload, &svc); err != nil {
		return fmt.Errorf("unmarshal onion service delete: %w", err)
	}
	if svc.Id == "" {
		return fmt.Errorf("onion service delete missing id")
	}
	f.store.DeleteOnionService(svc.Id)
	if cbs.onOnionServiceChange != nil {
		cbs.onOnionServiceChange()
	}
	if cbs.onHaloRealmChange != nil {
		cbs.onHaloRealmChange()
	}
	if cbs.onHaloUserChange != nil {
		cbs.onHaloUserChange()
	}
	if cbs.onHaloTokenChange != nil {
		cbs.onHaloTokenChange()
	}
	if cbs.onHaloEmailProviderChange != nil {
		cbs.onHaloEmailProviderChange()
	}
	if cbs.onHaloOIDCClientChange != nil {
		cbs.onHaloOIDCClientChange()
	}
	if cbs.onHaloWebhookChange != nil {
		cbs.onHaloWebhookChange()
	}
	if cbs.onShieldPPIssuerChange != nil {
		cbs.onShieldPPIssuerChange()
	}
	if cbs.onSovereigntyChange != nil {
		cbs.onSovereigntyChange()
	}
	f.logger.Info("onion service deleted", "id", svc.Id)
	return nil
}

func (f *FSM) applyHaloRealmUpsert(payload []byte) error {
	cbs := f.callbacks()
	var realm pb.HaloRealm
	if err := proto.Unmarshal(payload, &realm); err != nil {
		return fmt.Errorf("unmarshal halo realm: %w", err)
	}
	if realm.Id == "" {
		return fmt.Errorf("halo realm missing id")
	}
	now := time.Now().Unix()
	if existing, ok := f.store.GetHaloRealm(realm.Id); ok && existing.CreatedAtUnix > 0 && realm.CreatedAtUnix == 0 {
		realm.CreatedAtUnix = existing.CreatedAtUnix
	}
	if realm.CreatedAtUnix == 0 {
		realm.CreatedAtUnix = now
	}
	if realm.UpdatedAtUnix == 0 {
		realm.UpdatedAtUnix = now
	}
	f.store.SetHaloRealm(&realm)
	if cbs.onHaloRealmChange != nil {
		cbs.onHaloRealmChange()
	}
	f.logger.Info("halo realm updated", "id", realm.Id)
	return nil
}

func (f *FSM) applyHaloRealmDelete(payload []byte) error {
	cbs := f.callbacks()
	var realm pb.HaloRealm
	if err := proto.Unmarshal(payload, &realm); err != nil {
		return fmt.Errorf("unmarshal halo realm delete: %w", err)
	}
	if realm.Id == "" {
		return fmt.Errorf("halo realm delete missing id")
	}
	f.store.DeleteHaloRealm(realm.Id)
	if cbs.onHaloRealmChange != nil {
		cbs.onHaloRealmChange()
	}
	if cbs.onHaloOIDCClientChange != nil {
		cbs.onHaloOIDCClientChange()
	}
	if cbs.onHaloWebhookChange != nil {
		cbs.onHaloWebhookChange()
	}
	f.logger.Info("halo realm deleted", "id", realm.Id)
	return nil
}

func (f *FSM) applyHaloUserUpsert(payload []byte) error {
	cbs := f.callbacks()
	var user pb.HaloUserRecord
	if err := proto.Unmarshal(payload, &user); err != nil {
		return fmt.Errorf("unmarshal halo user: %w", err)
	}
	if user.RealmId == "" || user.Id == "" {
		return fmt.Errorf("halo user missing realm_id or id")
	}
	now := time.Now().Unix()
	if existing, ok := f.store.GetHaloUserRecord(user.RealmId, user.Id); ok && existing.CreatedAtUnix > 0 && user.CreatedAtUnix == 0 {
		user.CreatedAtUnix = existing.CreatedAtUnix
	}
	if user.CreatedAtUnix == 0 {
		user.CreatedAtUnix = now
	}
	if user.UpdatedAtUnix == 0 {
		user.UpdatedAtUnix = now
	}
	f.store.SetHaloUserRecord(&user)
	if cbs.onHaloUserChange != nil {
		cbs.onHaloUserChange()
	}
	f.logger.Debug("halo user updated", "realm_id", user.RealmId, "user_id", user.Id)
	return nil
}

func (f *FSM) applyHaloUserDelete(payload []byte) error {
	cbs := f.callbacks()
	var user pb.HaloUserRecord
	if err := proto.Unmarshal(payload, &user); err != nil {
		return fmt.Errorf("unmarshal halo user delete: %w", err)
	}
	if user.RealmId == "" || user.Id == "" {
		return fmt.Errorf("halo user delete missing realm_id or id")
	}
	f.store.DeleteHaloUserRecord(user.RealmId, user.Id)
	if cbs.onHaloUserChange != nil {
		cbs.onHaloUserChange()
	}
	f.logger.Debug("halo user deleted", "realm_id", user.RealmId, "user_id", user.Id)
	return nil
}

func (f *FSM) applyHaloTokenUpsert(payload []byte) error {
	cbs := f.callbacks()
	var tok pb.HaloTokenRecord
	if err := proto.Unmarshal(payload, &tok); err != nil {
		return fmt.Errorf("unmarshal halo token: %w", err)
	}
	if tok.RealmId == "" || tok.TokenHash == "" {
		return fmt.Errorf("halo token missing realm_id or token_hash")
	}
	if tok.CreatedAtUnix == 0 {
		tok.CreatedAtUnix = time.Now().Unix()
	}
	f.store.SetHaloToken(&tok)
	if cbs.onHaloTokenChange != nil {
		cbs.onHaloTokenChange()
	}
	return nil
}

func (f *FSM) applyHaloTokenDelete(payload []byte) error {
	cbs := f.callbacks()
	var tok pb.HaloTokenRecord
	if err := proto.Unmarshal(payload, &tok); err != nil {
		return fmt.Errorf("unmarshal halo token delete: %w", err)
	}
	if tok.RealmId == "" || tok.TokenHash == "" {
		return fmt.Errorf("halo token delete missing realm_id or token_hash")
	}
	f.store.DeleteHaloToken(tok.RealmId, tok.TokenHash)
	if cbs.onHaloTokenChange != nil {
		cbs.onHaloTokenChange()
	}
	return nil
}

func (f *FSM) applyHaloEmailProviderUpsert(payload []byte) error {
	cbs := f.callbacks()
	var prov pb.HaloEmailProvider
	if err := proto.Unmarshal(payload, &prov); err != nil {
		return fmt.Errorf("unmarshal halo email provider: %w", err)
	}
	if prov.Id == "" {
		return fmt.Errorf("halo email provider missing id")
	}
	now := time.Now().Unix()
	if existing, ok := f.store.GetHaloEmailProvider(prov.Id); ok && existing.CreatedAtUnix > 0 && prov.CreatedAtUnix == 0 {
		prov.CreatedAtUnix = existing.CreatedAtUnix
	}
	if prov.CreatedAtUnix == 0 {
		prov.CreatedAtUnix = now
	}
	if prov.UpdatedAtUnix == 0 {
		prov.UpdatedAtUnix = now
	}
	f.store.SetHaloEmailProvider(&prov)
	if cbs.onHaloEmailProviderChange != nil {
		cbs.onHaloEmailProviderChange()
	}
	f.logger.Info("halo email provider updated", "id", prov.Id, "type", prov.ProviderType)
	return nil
}

func (f *FSM) applyHaloEmailProviderDelete(payload []byte) error {
	cbs := f.callbacks()
	var prov pb.HaloEmailProvider
	if err := proto.Unmarshal(payload, &prov); err != nil {
		return fmt.Errorf("unmarshal halo email provider delete: %w", err)
	}
	if prov.Id == "" {
		return fmt.Errorf("halo email provider delete missing id")
	}
	f.store.DeleteHaloEmailProvider(prov.Id)
	if cbs.onHaloEmailProviderChange != nil {
		cbs.onHaloEmailProviderChange()
	}
	f.logger.Info("halo email provider deleted", "id", prov.Id)
	return nil
}

func (f *FSM) applyHaloOIDCClientUpsert(payload []byte) error {
	cbs := f.callbacks()
	var client pb.HaloOIDCClient
	if err := proto.Unmarshal(payload, &client); err != nil {
		return fmt.Errorf("unmarshal halo oidc client: %w", err)
	}
	if client.RealmId == "" || client.ClientId == "" {
		return fmt.Errorf("halo oidc client missing realm_id or client_id")
	}
	now := time.Now().Unix()
	if existing, ok := f.store.GetHaloOIDCClient(client.RealmId, client.ClientId); ok && existing.CreatedAtUnix > 0 {
		client.CreatedAtUnix = existing.CreatedAtUnix
	}
	if client.CreatedAtUnix == 0 {
		client.CreatedAtUnix = now
	}
	client.UpdatedAtUnix = now
	f.store.SetHaloOIDCClient(&client)
	if cbs.onHaloOIDCClientChange != nil {
		cbs.onHaloOIDCClientChange()
	}
	f.logger.Info("halo oidc client updated", "realm_id", client.RealmId, "client_id", client.ClientId)
	return nil
}

func (f *FSM) applyHaloOIDCClientDelete(payload []byte) error {
	cbs := f.callbacks()
	var client pb.HaloOIDCClient
	if err := proto.Unmarshal(payload, &client); err != nil {
		return fmt.Errorf("unmarshal halo oidc client delete: %w", err)
	}
	if client.RealmId == "" || client.ClientId == "" {
		return fmt.Errorf("halo oidc client delete missing realm_id or client_id")
	}
	f.store.DeleteHaloOIDCClient(client.RealmId, client.ClientId)
	if cbs.onHaloOIDCClientChange != nil {
		cbs.onHaloOIDCClientChange()
	}
	f.logger.Info("halo oidc client deleted", "realm_id", client.RealmId, "client_id", client.ClientId)
	return nil
}

func (f *FSM) applyHaloWebhookUpsert(payload []byte) error {
	cbs := f.callbacks()
	var wh pb.HaloWebhook
	if err := proto.Unmarshal(payload, &wh); err != nil {
		return fmt.Errorf("unmarshal halo webhook: %w", err)
	}
	if wh.RealmId == "" || wh.Id == "" {
		return fmt.Errorf("halo webhook missing realm_id or id")
	}
	now := time.Now().Unix()
	if existing, ok := f.store.GetHaloWebhook(wh.RealmId, wh.Id); ok && existing.CreatedAtUnix > 0 && wh.CreatedAtUnix == 0 {
		wh.CreatedAtUnix = existing.CreatedAtUnix
	}
	if wh.CreatedAtUnix == 0 {
		wh.CreatedAtUnix = now
	}
	if wh.UpdatedAtUnix == 0 {
		wh.UpdatedAtUnix = now
	}
	f.store.SetHaloWebhook(&wh)
	if cbs.onHaloWebhookChange != nil {
		cbs.onHaloWebhookChange()
	}
	f.logger.Info("halo webhook updated", "realm_id", wh.RealmId, "id", wh.Id)
	return nil
}

func (f *FSM) applyHaloWebhookDelete(payload []byte) error {
	cbs := f.callbacks()
	var wh pb.HaloWebhook
	if err := proto.Unmarshal(payload, &wh); err != nil {
		return fmt.Errorf("unmarshal halo webhook delete: %w", err)
	}
	if wh.RealmId == "" || wh.Id == "" {
		return fmt.Errorf("halo webhook delete missing realm_id or id")
	}
	f.store.DeleteHaloWebhook(wh.RealmId, wh.Id)
	if cbs.onHaloWebhookChange != nil {
		cbs.onHaloWebhookChange()
	}
	f.logger.Info("halo webhook deleted", "realm_id", wh.RealmId, "id", wh.Id)
	return nil
}

func (f *FSM) applyShieldPPIssuerUpsert(payload []byte) error {
	cbs := f.callbacks()
	var issuer pb.ShieldPrivacyPassIssuer
	if err := proto.Unmarshal(payload, &issuer); err != nil {
		return fmt.Errorf("unmarshal shield privacy pass issuer: %w", err)
	}
	if issuer.KeyId == "" {
		return fmt.Errorf("shield privacy pass issuer missing key_id")
	}
	if issuer.CreatedAtUnix == 0 {
		issuer.CreatedAtUnix = time.Now().Unix()
	}
	f.store.SetShieldPPIssuer(&issuer)
	if cbs.onShieldPPIssuerChange != nil {
		cbs.onShieldPPIssuerChange()
	}
	f.logger.Info("shield privacy pass issuer updated", "key_id", issuer.KeyId, "retiring_keys", len(issuer.RetiringKeys))
	return nil
}

func (f *FSM) applyOriginPKIUpsert(payload []byte) error {
	cbs := f.callbacks()
	var ca pb.ManagedCA
	if err := proto.Unmarshal(payload, &ca); err != nil {
		return fmt.Errorf("unmarshal origin pki upsert: %w", err)
	}
	if ca.Id == "" {
		return fmt.Errorf("origin pki upsert missing id")
	}
	if ca.CreatedAt == 0 {
		ca.CreatedAt = time.Now().Unix()
	}
	f.store.SetManagedCA(&ca)
	if cbs.onOriginPKIChange != nil {
		cbs.onOriginPKIChange()
	}
	f.logger.Info("origin pki ca updated", "id", ca.Id, "kind", ca.Kind, "origin", ca.OriginName)
	return nil
}

func (f *FSM) applyOriginPKIDelete(payload []byte) error {
	cbs := f.callbacks()
	var ca pb.ManagedCA
	if err := proto.Unmarshal(payload, &ca); err != nil {
		return fmt.Errorf("unmarshal origin pki delete: %w", err)
	}
	if ca.Id == "" {
		return fmt.Errorf("origin pki delete missing id")
	}
	f.store.DeleteManagedCA(ca.Id)
	if cbs.onOriginPKIChange != nil {
		cbs.onOriginPKIChange()
	}
	f.logger.Info("origin pki ca deleted", "id", ca.Id)
	return nil
}

func (f *FSM) applyOriginACMEEABUpsert(payload []byte) error {
	var eab pb.OriginACMEEAB
	if err := proto.Unmarshal(payload, &eab); err != nil {
		return fmt.Errorf("unmarshal origin acme eab upsert: %w", err)
	}
	if eab.Kid == "" {
		return fmt.Errorf("origin acme eab upsert missing kid")
	}
	if eab.CreatedAt == 0 {
		eab.CreatedAt = time.Now().Unix()
	}
	f.store.SetOriginACMEEAB(&eab)
	f.logger.Info("origin acme eab updated", "kid", eab.Kid, "origin", eab.OriginName)
	return nil
}

func (f *FSM) applyOriginACMEEABDelete(payload []byte) error {
	var eab pb.OriginACMEEAB
	if err := proto.Unmarshal(payload, &eab); err != nil {
		return fmt.Errorf("unmarshal origin acme eab delete: %w", err)
	}
	if eab.Kid == "" {
		return fmt.Errorf("origin acme eab delete missing kid")
	}
	f.store.DeleteOriginACMEEAB(eab.Kid)
	f.logger.Info("origin acme eab deleted", "kid", eab.Kid)
	return nil
}

func (f *FSM) applyOriginTunnelTokenUpsert(payload []byte) error {
	cbs := f.callbacks()
	var tok pb.OriginTunnelToken
	if err := proto.Unmarshal(payload, &tok); err != nil {
		return fmt.Errorf("unmarshal origin tunnel token upsert: %w", err)
	}
	if tok.Id == "" {
		return fmt.Errorf("origin tunnel token upsert missing id")
	}
	if tok.CreatedAt == 0 {
		tok.CreatedAt = time.Now().Unix()
	}
	f.store.SetOriginTunnelToken(&tok)
	if cbs.onOriginTunnelChange != nil {
		cbs.onOriginTunnelChange("")
	}
	f.logger.Info("origin tunnel token updated", "id", tok.Id, "origin", tok.OriginName)
	return nil
}

func (f *FSM) applyOriginTunnelTokenDelete(payload []byte) error {
	cbs := f.callbacks()
	var tok pb.OriginTunnelToken
	if err := proto.Unmarshal(payload, &tok); err != nil {
		return fmt.Errorf("unmarshal origin tunnel token delete: %w", err)
	}
	if tok.Id == "" {
		return fmt.Errorf("origin tunnel token delete missing id")
	}
	f.store.DeleteOriginTunnelToken(tok.Id)
	if cbs.onOriginTunnelChange != nil {
		cbs.onOriginTunnelChange(tok.Id)
	}
	f.logger.Info("origin tunnel token deleted", "id", tok.Id)
	return nil
}

func (f *FSM) applyShieldProfileUpsert(payload []byte) error {
	cbs := f.callbacks()
	var p pb.ShieldProfile
	if err := proto.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("unmarshal shield profile upsert: %w", err)
	}
	if p.Id == "" {
		return fmt.Errorf("shield profile upsert missing id")
	}
	now := timestamppb.Now()
	if existing, ok := f.store.GetShieldProfile(p.Id); ok && existing.CreatedAt != nil {
		p.CreatedAt = existing.CreatedAt
	}
	if p.CreatedAt == nil {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	f.store.SetShieldProfile(&p)
	if cbs.onShieldProfileChange != nil {
		cbs.onShieldProfileChange()
	}
	f.logger.Info("shield profile updated", "id", p.Id, "name", p.Name)
	return nil
}

func (f *FSM) applyShieldProfileDelete(payload []byte) error {
	cbs := f.callbacks()
	var p pb.ShieldProfile
	if err := proto.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("unmarshal shield profile delete: %w", err)
	}
	if p.Id == "" {
		return fmt.Errorf("shield profile delete missing id")
	}
	f.store.DeleteShieldProfile(p.Id)
	if cbs.onShieldProfileChange != nil {
		cbs.onShieldProfileChange()
	}
	f.logger.Info("shield profile deleted", "id", p.Id)
	return nil
}

var (
	fsmACMETokenRe      = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	fsmACMEThumbprintRe = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)
)

func isACMEDomainLabelChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func normalizeACMEChallengeDomain(raw string) (string, bool) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if d == "" || len(d) > 253 || strings.HasPrefix(d, "*.") || !strings.Contains(d, ".") {
		return "", false
	}
	for _, label := range strings.Split(d, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			if !isACMEDomainLabelChar(label[i]) {
				return "", false
			}
		}
	}
	return d, true
}

func isValidACMEKeyAuth(token, keyAuth string) bool {
	prefix := token + "."
	if !strings.HasPrefix(keyAuth, prefix) {
		return false
	}
	return fsmACMEThumbprintRe.MatchString(strings.TrimPrefix(keyAuth, prefix))
}

func (f *FSM) applyACMEHTTP01ChallengeSet(payload []byte) error {
	var c pb.ACMEHTTP01Challenge
	if err := proto.Unmarshal(payload, &c); err != nil {
		return fmt.Errorf("unmarshal acme http01 challenge set: %w", err)
	}
	domain, ok := normalizeACMEChallengeDomain(c.Domain)
	if !ok {
		return fmt.Errorf("acme http01 challenge set invalid domain")
	}
	if !fsmACMETokenRe.MatchString(c.Token) {
		return fmt.Errorf("acme http01 challenge set invalid token")
	}
	if !isValidACMEKeyAuth(c.Token, c.KeyAuth) {
		return fmt.Errorf("acme http01 challenge set invalid key_auth")
	}
	c.Domain = domain
	nowUnix := time.Now().Unix()
	if c.ExpiresAt <= 0 {
		c.ExpiresAt = nowUnix + int64(10*time.Minute/time.Second)
	}
	maxExp := nowUnix + int64(15*time.Minute/time.Second)
	if c.ExpiresAt > maxExp {
		c.ExpiresAt = maxExp
	}
	if c.ExpiresAt <= nowUnix {
		// Already expired on apply — drop cleanly without rejecting log replay.
		return nil
	}
	f.store.SetACMEHTTP01Challenge(&c)
	return nil
}

func (f *FSM) applyACMEHTTP01ChallengeDelete(payload []byte) error {
	var c pb.ACMEHTTP01Challenge
	if err := proto.Unmarshal(payload, &c); err != nil {
		return fmt.Errorf("unmarshal acme http01 challenge delete: %w", err)
	}
	domain, ok := normalizeACMEChallengeDomain(c.Domain)
	if !ok {
		return fmt.Errorf("acme http01 challenge delete invalid domain")
	}
	if !fsmACMETokenRe.MatchString(c.Token) {
		return fmt.Errorf("acme http01 challenge delete invalid token")
	}
	f.store.DeleteACMEHTTP01Challenge(domain, c.Token)
	return nil
}

func cloneRetentionEntry(e *pb.NebulaRetentionEntry) *pb.NebulaRetentionEntry {
	if e == nil {
		return nil
	}
	out := &pb.NebulaRetentionEntry{
		ContentHash:  e.ContentHash,
		Size:         e.Size,
		State:        e.State,
		FirstSeenAt:  e.FirstSeenAt,
		DeprecatedAt: e.DeprecatedAt,
	}
	return out
}

// --- FSM Snapshot ---

type fsmSnapshot struct {
	data []byte
}

func (s *fsmSnapshot) Persist(sink raft.SnapshotSink) error {
	if _, err := sink.Write(s.data); err != nil {
		_ = sink.Cancel()
		return fmt.Errorf("write snapshot: %w", err)
	}
	return sink.Close()
}

func (s *fsmSnapshot) Release() {}
