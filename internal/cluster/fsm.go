package cluster

import (
	"fmt"
	"io"
	"log/slog"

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

// FSM implements raft.FSM backed by a config.Store.
type FSM struct {
	store                 *config.Store
	logger                *slog.Logger
	onAuroraChange        AuroraChangeFunc
	onFlareChange         FlareChangeFunc
	onSecretChange        SecretChangeFunc
	onHaloChange          HaloChangeFunc
	onShieldChange        ShieldChangeFunc
	onCachePolicyChange   CachePolicyChangeFunc
	onDomainDelete        DomainDeleteFunc
	onNebulaChange        NebulaChangeFunc
	onNebulaGC            NebulaGCFunc
	onQuasarChange        QuasarChangeFunc
	onPeerAllowlistChange PeerAllowlistChangeFunc
}

func NewFSM(store *config.Store, logger *slog.Logger) *FSM {
	return &FSM{
		store:  store,
		logger: logger,
	}
}

// SetAuroraChangeFunc sets a callback invoked after Aurora rule changes are applied.
func (f *FSM) SetAuroraChangeFunc(fn AuroraChangeFunc) {
	f.onAuroraChange = fn
}

// SetFlareChangeFunc sets a callback invoked after flare deploy/delete.
func (f *FSM) SetFlareChangeFunc(fn FlareChangeFunc) {
	f.onFlareChange = fn
}

// SetSecretChangeFunc sets a callback invoked after domain secret changes.
func (f *FSM) SetSecretChangeFunc(fn SecretChangeFunc) {
	f.onSecretChange = fn
}

// SetHaloChangeFunc sets a callback invoked after domain config updates that include Halo config.
func (f *FSM) SetHaloChangeFunc(fn HaloChangeFunc) {
	f.onHaloChange = fn
}

// SetShieldChangeFunc sets a callback invoked after domain config updates or deletes affect Shield config.
func (f *FSM) SetShieldChangeFunc(fn ShieldChangeFunc) {
	f.onShieldChange = fn
}

// SetCachePolicyChangeFunc sets a callback invoked after domain config updates or deletes affect CachePolicy config.
func (f *FSM) SetCachePolicyChangeFunc(fn CachePolicyChangeFunc) {
	f.onCachePolicyChange = fn
}

// SetDomainDeleteFunc sets a callback invoked after a domain is deleted.
func (f *FSM) SetDomainDeleteFunc(fn DomainDeleteFunc) {
	f.onDomainDelete = fn
}

// SetNebulaChangeFunc sets a callback invoked after a Nebula deployment is applied.
func (f *FSM) SetNebulaChangeFunc(fn NebulaChangeFunc) {
	f.onNebulaChange = fn
}

// SetNebulaGCFunc sets a callback invoked after a NEBULA_RETENTION_GC entry
// is applied. The callback receives the site ID and the hashes that were
// purged so the data plane can delete the corresponding blobs from disk.
func (f *FSM) SetNebulaGCFunc(fn NebulaGCFunc) {
	f.onNebulaGC = fn
}

// SetQuasarChangeFunc sets a callback invoked after a Quasar bucket create,
// update, or delete entry is applied.
func (f *FSM) SetQuasarChangeFunc(fn QuasarChangeFunc) {
	f.onQuasarChange = fn
}

// SetPeerAllowlistChangeFunc sets a callback invoked whenever AllowedPeers or
// EdgeNodes change in the FSM (including snapshot restore).
func (f *FSM) SetPeerAllowlistChangeFunc(fn PeerAllowlistChangeFunc) {
	f.onPeerAllowlistChange = fn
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
	defer rc.Close()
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
	if f.onAuroraChange != nil {
		for _, rs := range snap.AuroraRuleSets {
			f.onAuroraChange(pb.EntryType_AURORA_DEPLOY, rs)
		}
	}
	if f.onFlareChange != nil {
		for _, fc := range snap.Flares {
			f.onFlareChange(pb.EntryType_FLARE_DEPLOY, fc)
		}
	}
	if f.onHaloChange != nil {
		for _, dc := range snap.Domains {
			if dc.Halo != nil {
				f.onHaloChange(dc.Domain, dc.Halo)
			}
		}
	}
	if f.onShieldChange != nil {
		for _, dc := range snap.Domains {
			if dc.Shield != nil {
				f.onShieldChange(dc.Domain, dc.Shield)
			}
		}
	}
	if f.onCachePolicyChange != nil {
		for _, dc := range snap.Domains {
			if dc.CachePolicy != nil {
				f.onCachePolicyChange(dc.Domain, dc.CachePolicy)
			}
		}
	}
	if f.onNebulaChange != nil {
		for _, d := range snap.NebulaDeployments {
			f.onNebulaChange(pb.EntryType_NEBULA_DEPLOY, d)
		}
	}
	if f.onQuasarChange != nil {
		for _, bc := range f.store.ListBuckets() {
			f.onQuasarChange(pb.EntryType_QUASAR_BUCKET_CREATE, bc)
		}
	}
	if f.onPeerAllowlistChange != nil {
		f.onPeerAllowlistChange()
	}
	f.logger.Info("restored snapshot", "raft_index", snap.RaftIndex, "domains", len(snap.Domains), "quasar_buckets", len(f.store.ListBuckets()))
	return nil
}

// --- Apply handlers ---

func (f *FSM) applyConfigUpdate(payload []byte) error {
	var d pb.DomainConfig
	if err := proto.Unmarshal(payload, &d); err != nil {
		return fmt.Errorf("unmarshal domain config: %w", err)
	}
	var oldHadHalo, oldHadShield, oldHadCachePolicy bool
	if old, ok := f.store.GetDomain(d.Domain); ok {
		oldHadHalo = old.Halo != nil
		oldHadShield = old.Shield != nil
		oldHadCachePolicy = old.CachePolicy != nil
	}
	f.store.SetDomain(&d)
	if f.onHaloChange != nil {
		if d.Halo != nil {
			f.onHaloChange(d.Domain, d.Halo)
		} else if oldHadHalo {
			f.onHaloChange(d.Domain, nil)
		}
	}
	if f.onShieldChange != nil {
		if d.Shield != nil {
			f.onShieldChange(d.Domain, d.Shield)
		} else if oldHadShield {
			f.onShieldChange(d.Domain, nil)
		}
	}
	if f.onCachePolicyChange != nil {
		if d.CachePolicy != nil {
			f.onCachePolicyChange(d.Domain, d.CachePolicy)
		} else if oldHadCachePolicy {
			f.onCachePolicyChange(d.Domain, nil)
		}
	}
	f.logger.Info("domain updated", "domain", d.Domain)
	return nil
}

func (f *FSM) applyOriginUpdate(payload []byte) error {
	var o pb.OriginServer
	if err := proto.Unmarshal(payload, &o); err != nil {
		return fmt.Errorf("unmarshal origin server: %w", err)
	}
	if o.Address == "" {
		f.store.DeleteOrigin(o.Name)
		f.logger.Info("origin deleted", "name", o.Name)
		return nil
	}
	f.store.SetOrigin(&o)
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
	var z pb.ZoneConfig
	if err := proto.Unmarshal(payload, &z); err != nil {
		return fmt.Errorf("unmarshal dns zone: %w", err)
	}

	// Empty SOA fields signal zone deletion (Serial is always >=1 for real zones).
	if z.PrimaryNs == "" && z.Serial == 0 && len(z.Nameservers) == 0 {
		f.store.DeleteDNSRecordsForZone(z.Zone)
		f.store.DeleteDNSZone(z.Zone)
		f.logger.Info("dns zone deleted", "zone", z.Zone)
		return nil
	}

	f.store.SetDNSZone(&z)
	f.logger.Info("dns zone updated", "zone", z.Zone)
	return nil
}

func (f *FSM) applyDomainDelete(payload []byte) error {
	var d pb.DomainConfig
	if err := proto.Unmarshal(payload, &d); err != nil {
		return fmt.Errorf("unmarshal domain delete: %w", err)
	}
	if f.onHaloChange != nil {
		if existing, ok := f.store.GetDomain(d.Domain); ok && existing.Halo != nil {
			f.onHaloChange(d.Domain, nil)
		}
	}
	if f.onShieldChange != nil {
		if existing, ok := f.store.GetDomain(d.Domain); ok && existing.Shield != nil {
			f.onShieldChange(d.Domain, nil)
		}
	}
	if f.onCachePolicyChange != nil {
		if existing, ok := f.store.GetDomain(d.Domain); ok && existing.CachePolicy != nil {
			f.onCachePolicyChange(d.Domain, nil)
		}
	}
	f.store.DeleteDomain(d.Domain)
	f.nebulaCleanupForSite(d.Domain)
	if f.onDomainDelete != nil {
		f.onDomainDelete(d.Domain)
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

func (f *FSM) applyDNSRecordChange(payload []byte) error {
	var r pb.DNSRecord
	if err := proto.Unmarshal(payload, &r); err != nil {
		return fmt.Errorf("unmarshal dns record: %w", err)
	}

	// Empty Rdata signals record deletion (used by ACME challenge cleanup).
	if r.GetValue() == "" && r.GetMx() == nil && r.GetSrv() == nil && r.GetDyna() == nil {
		f.store.DeleteDNSRecord(r.Zone, r.Name, r.Type)
		f.logger.Info("dns record deleted", "zone", r.Zone, "name", r.Name, "type", r.Type)
		return nil
	}

	f.store.SetDNSRecord(&r)
	f.logger.Info("dns record updated", "zone", r.Zone, "name", r.Name, "type", r.Type)
	return nil
}

func (f *FSM) applyNodeJoin(payload []byte) error {
	var n pb.EdgeNode
	if err := proto.Unmarshal(payload, &n); err != nil {
		return fmt.Errorf("unmarshal edge node: %w", err)
	}
	f.store.SetEdgeNode(&n)
	if f.onPeerAllowlistChange != nil {
		f.onPeerAllowlistChange()
	}
	f.logger.Info("node joined", "id", n.Id, "location", n.Location)
	return nil
}

func (f *FSM) applyNodeLeave(payload []byte) error {
	var n pb.EdgeNode
	if err := proto.Unmarshal(payload, &n); err != nil {
		return fmt.Errorf("unmarshal edge node: %w", err)
	}
	f.store.DeleteEdgeNode(n.Id)
	if f.onPeerAllowlistChange != nil {
		f.onPeerAllowlistChange()
	}
	f.logger.Info("node left", "id", n.Id)
	return nil
}

func (f *FSM) applyWAFRuleUpdate(payload []byte) error {
	var w pb.WAFConfig
	if err := proto.Unmarshal(payload, &w); err != nil {
		return fmt.Errorf("unmarshal waf config: %w", err)
	}
	f.store.SetWAFConfig(&w)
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
	var g pb.GlobalSettings
	if err := proto.Unmarshal(payload, &g); err != nil {
		return fmt.Errorf("unmarshal global settings: %w", err)
	}
	f.store.SetGlobalSettings(&g)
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
	var rs pb.AuroraRuleSet
	if err := proto.Unmarshal(payload, &rs); err != nil {
		return fmt.Errorf("unmarshal aurora rule set: %w", err)
	}
	f.store.SetAuroraRuleSet(&rs)
	if f.onAuroraChange != nil {
		f.onAuroraChange(pb.EntryType_AURORA_DEPLOY, &rs)
	}
	f.logger.Info("aurora rules deployed", "domain", rs.Domain, "rules", len(rs.Rules))
	return nil
}

func (f *FSM) applyAuroraDelete(payload []byte) error {
	var rs pb.AuroraRuleSet
	if err := proto.Unmarshal(payload, &rs); err != nil {
		return fmt.Errorf("unmarshal aurora delete: %w", err)
	}
	f.store.DeleteAuroraRuleSet(rs.Domain)
	if f.onAuroraChange != nil {
		f.onAuroraChange(pb.EntryType_AURORA_DELETE, &rs)
	}
	f.logger.Info("aurora rules deleted", "domain", rs.Domain)
	return nil
}

func (f *FSM) applyFlareDeploy(payload []byte) error {
	var fc pb.FlareConfig
	if err := proto.Unmarshal(payload, &fc); err != nil {
		return fmt.Errorf("unmarshal flare config: %w", err)
	}
	f.store.SetFlare(&fc)
	if f.onFlareChange != nil {
		f.onFlareChange(pb.EntryType_FLARE_DEPLOY, &fc)
	}
	f.logger.Info("flare deployed", "id", fc.Id, "domain", fc.Domain)
	return nil
}

func (f *FSM) applyFlareDelete(payload []byte) error {
	var fc pb.FlareConfig
	if err := proto.Unmarshal(payload, &fc); err != nil {
		return fmt.Errorf("unmarshal flare delete: %w", err)
	}
	f.store.DeleteFlare(fc.Id)
	if f.onFlareChange != nil {
		f.onFlareChange(pb.EntryType_FLARE_DELETE, &fc)
	}
	f.logger.Info("flare deleted", "id", fc.Id)
	return nil
}

func (f *FSM) applyDomainSecretChange(payload []byte) error {
	var s pb.DomainSecret
	if err := proto.Unmarshal(payload, &s); err != nil {
		return fmt.Errorf("unmarshal domain secret: %w", err)
	}
	if len(s.EncryptedValue) == 0 {
		f.store.DeleteDomainSecret(s.Domain, s.Key)
		if f.onSecretChange != nil {
			f.onSecretChange(s.Domain, s.Key, nil)
		}
		f.logger.Info("domain secret deleted", "domain", s.Domain, "key", s.Key)
		return nil
	}
	f.store.SetDomainSecret(s.Domain, s.Key, s.EncryptedValue)
	if f.onSecretChange != nil {
		f.onSecretChange(s.Domain, s.Key, s.EncryptedValue)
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

	if f.onNebulaChange != nil {
		f.onNebulaChange(pb.EntryType_NEBULA_DEPLOY, &d)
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

	if f.onNebulaGC != nil && len(purged) > 0 {
		f.onNebulaGC(gcPayload.SiteId, purged)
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

	if f.onNebulaChange != nil {
		f.onNebulaChange(pb.EntryType_NEBULA_PROMOTE, dep)
	}

	f.logger.Info("nebula deployment promoted", "site", d.SiteId, "manifest", d.ManifestHash)
	return nil
}

func (f *FSM) applyQuasarBucketCreate(payload []byte) error {
	bc, err := pb.UnmarshalBucketConfig(payload)
	if err != nil {
		return fmt.Errorf("unmarshal quasar bucket create: %w", err)
	}
	if bc.Id == "" {
		return fmt.Errorf("quasar bucket create: missing id")
	}
	f.store.SetBucket(bc)
	if f.onQuasarChange != nil {
		f.onQuasarChange(pb.EntryType_QUASAR_BUCKET_CREATE, bc)
	}
	f.logger.Info("quasar bucket created", "id", bc.Id, "name", bc.Name)
	return nil
}

func (f *FSM) applyQuasarBucketUpdate(payload []byte) error {
	bc, err := pb.UnmarshalBucketConfig(payload)
	if err != nil {
		return fmt.Errorf("unmarshal quasar bucket update: %w", err)
	}
	if bc.Id == "" {
		return fmt.Errorf("quasar bucket update: missing id")
	}
	f.store.SetBucket(bc)
	if f.onQuasarChange != nil {
		f.onQuasarChange(pb.EntryType_QUASAR_BUCKET_UPDATE, bc)
	}
	f.logger.Info("quasar bucket updated", "id", bc.Id, "name", bc.Name)
	return nil
}

func (f *FSM) applyQuasarBucketDelete(payload []byte) error {
	bc, err := pb.UnmarshalBucketConfig(payload)
	if err != nil {
		return fmt.Errorf("unmarshal quasar bucket delete: %w", err)
	}
	if bc.Id == "" {
		return fmt.Errorf("quasar bucket delete: missing id")
	}
	f.store.DeleteBucket(bc.Id)
	if f.onQuasarChange != nil {
		f.onQuasarChange(pb.EntryType_QUASAR_BUCKET_DELETE, bc)
	}
	f.logger.Info("quasar bucket deleted", "id", bc.Id)
	return nil
}

func (f *FSM) applyAllowedPeerAdd(payload []byte) error {
	var p pb.AllowedPeer
	if err := proto.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("unmarshal allowed peer: %w", err)
	}
	canonical, _, err := config.NormalizePeerIP(p.Ip)
	if err != nil {
		return fmt.Errorf("invalid allowed peer ip: %w", err)
	}
	p.Ip = canonical
	f.store.SetAllowedPeer(&p)
	if f.onPeerAllowlistChange != nil {
		f.onPeerAllowlistChange()
	}
	f.logger.Info("allowed peer added", "ip", p.Ip, "label", p.Label, "added_by", p.AddedBy)
	return nil
}

func (f *FSM) applyAllowedPeerRemove(payload []byte) error {
	var p pb.AllowedPeer
	if err := proto.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("unmarshal allowed peer remove: %w", err)
	}
	canonical, _, err := config.NormalizePeerIP(p.Ip)
	if err != nil {
		return fmt.Errorf("invalid allowed peer ip: %w", err)
	}
	f.store.DeleteAllowedPeer(canonical)
	if f.onPeerAllowlistChange != nil {
		f.onPeerAllowlistChange()
	}
	f.logger.Info("allowed peer removed", "ip", canonical)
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
