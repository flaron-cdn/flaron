package config

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"google.golang.org/protobuf/proto"
)

// Store provides thread-safe read access to the in-memory config state.
// Writes happen only through Raft FSM Apply — never directly.
type Store struct {
	mu sync.RWMutex

	domains              map[string]*pb.DomainConfig
	origins              map[string]*pb.OriginServer
	dnsZones             map[string]*pb.ZoneConfig
	dnsRecords           map[string][]*pb.DNSRecord // keyed by "zone:name:type"
	dnsZoneOwners        map[string]map[string]struct{}
	dnsZoneENTs          map[string]map[string]struct{}
	edgeNodes            map[string]*pb.EdgeNode
	geoRouting           *pb.GeoRoutingConfig
	certMeta             map[string]*pb.CertMetadata
	renewalLocks         map[string]*pb.CertRenewalLock
	wafConfig            *pb.WAFConfig
	users                map[string]*pb.User
	apiKeys              map[string]*pb.APIKey
	global               *pb.GlobalSettings
	nameserverGroups     map[string]*pb.NameserverGroup
	auroraRuleSets       map[string]*pb.AuroraRuleSet
	auroraMaps           map[string]*pb.AuroraMapEntry // keyed by "domain:name"
	flares               map[string]*pb.FlareConfig
	domainSecrets        map[string]map[string][]byte // domain → key → encrypted_value
	nebulaDeployments    map[string]*pb.NebulaDeployment
	nebulaRetention      map[string]*pb.NebulaSiteRetention
	quasarBuckets        map[string]*pb.BucketConfig
	quasarClusterConfig  *pb.QuasarClusterConfig
	allowedPeers         map[string]*pb.AllowedPeer
	mitigations          map[string]*pb.MitigationRule
	trustedOriginCAs     map[string]*pb.TrustedOriginCA
	cometProfiles        map[string]*pb.CometProfile
	dnsPools             map[string]*pb.DNSPool
	dnsTokens            map[string]*pb.DNSToken
	sovereigntyGroups    map[string]*pb.SovereigntyPolicyGroup
	onionServices        map[string]*pb.OnionServiceConfig
	haloRealms           map[string]*pb.HaloRealm
	haloUsers            map[string]*pb.HaloUserRecord  // keyed by "realm_id/user_id"
	haloTokens           map[string]*pb.HaloTokenRecord // keyed by "realm_id/token_hash"
	haloEmailProviders   map[string]*pb.HaloEmailProvider
	haloOIDCClients      map[string]*pb.HaloOIDCClient // keyed by "realm_id/client_id"
	haloWebhooks         map[string]*pb.HaloWebhook    // keyed by "realm_id/webhook_id"
	shieldPPIssuer       *pb.ShieldPrivacyPassIssuer
	managedCAs           map[string]*pb.ManagedCA
	originACMEEABs       map[string]*pb.OriginACMEEAB
	originTunnelTokens   map[string]*pb.OriginTunnelToken
	shieldProfiles       map[string]*pb.ShieldProfile
	acmeHTTP01Challenges map[string]*pb.ACMEHTTP01Challenge // keyed by "domain/token"
	raftIndex            uint64
}

func NewStore() *Store {
	return &Store{
		domains:              make(map[string]*pb.DomainConfig),
		origins:              make(map[string]*pb.OriginServer),
		dnsZones:             make(map[string]*pb.ZoneConfig),
		dnsRecords:           make(map[string][]*pb.DNSRecord),
		dnsZoneOwners:        make(map[string]map[string]struct{}),
		dnsZoneENTs:          make(map[string]map[string]struct{}),
		edgeNodes:            make(map[string]*pb.EdgeNode),
		certMeta:             make(map[string]*pb.CertMetadata),
		renewalLocks:         make(map[string]*pb.CertRenewalLock),
		users:                make(map[string]*pb.User),
		apiKeys:              make(map[string]*pb.APIKey),
		nameserverGroups:     make(map[string]*pb.NameserverGroup),
		auroraRuleSets:       make(map[string]*pb.AuroraRuleSet),
		auroraMaps:           make(map[string]*pb.AuroraMapEntry),
		flares:               make(map[string]*pb.FlareConfig),
		domainSecrets:        make(map[string]map[string][]byte),
		nebulaDeployments:    make(map[string]*pb.NebulaDeployment),
		nebulaRetention:      make(map[string]*pb.NebulaSiteRetention),
		quasarBuckets:        make(map[string]*pb.BucketConfig),
		allowedPeers:         make(map[string]*pb.AllowedPeer),
		mitigations:          make(map[string]*pb.MitigationRule),
		trustedOriginCAs:     make(map[string]*pb.TrustedOriginCA),
		cometProfiles:        make(map[string]*pb.CometProfile),
		dnsPools:             make(map[string]*pb.DNSPool),
		dnsTokens:            make(map[string]*pb.DNSToken),
		sovereigntyGroups:    make(map[string]*pb.SovereigntyPolicyGroup),
		onionServices:        make(map[string]*pb.OnionServiceConfig),
		haloRealms:           make(map[string]*pb.HaloRealm),
		haloUsers:            make(map[string]*pb.HaloUserRecord),
		haloTokens:           make(map[string]*pb.HaloTokenRecord),
		haloEmailProviders:   make(map[string]*pb.HaloEmailProvider),
		haloOIDCClients:      make(map[string]*pb.HaloOIDCClient),
		haloWebhooks:         make(map[string]*pb.HaloWebhook),
		managedCAs:           make(map[string]*pb.ManagedCA),
		originACMEEABs:       make(map[string]*pb.OriginACMEEAB),
		originTunnelTokens:   make(map[string]*pb.OriginTunnelToken),
		shieldProfiles:       make(map[string]*pb.ShieldProfile),
		acmeHTTP01Challenges: make(map[string]*pb.ACMEHTTP01Challenge),
	}
}

// --- Read methods (RLock) ---

func (s *Store) GetDomain(domain string) (*pb.DomainConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.domains[domain]
	return d, ok
}

// LookupDomainWithWildcard returns the exact DomainConfig for host if present,
// falling back to a single-label RFC 6125 wildcard ("*.parent") when no exact
// match exists. Exact matches always take priority over wildcards.
func (s *Store) LookupDomainWithWildcard(host string) (*pb.DomainConfig, bool) {
	norm := strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(norm); err == nil {
		norm = h
	}
	norm = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(norm)), ".")
	if norm == "" {
		return nil, false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if d, ok := s.domains[norm]; ok {
		return d, true
	}
	if !strings.HasPrefix(norm, "*.") {
		if idx := strings.IndexByte(norm, '.'); idx > 0 && idx+1 < len(norm) {
			parent := norm[idx+1:]
			if strings.Contains(parent, ".") {
				if d, ok := s.domains["*."+parent]; ok {
					return d, true
				}
			}
		}
	}
	return nil, false
}

func (s *Store) ListDomains() []*pb.DomainConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.DomainConfig, 0, len(s.domains))
	for _, d := range s.domains {
		result = append(result, d)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Domain < result[j].Domain })
	return result
}

func (s *Store) GetOrigin(name string) (*pb.OriginServer, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.origins[name]
	return o, ok
}

func (s *Store) GetDNSZone(zone string) (*pb.ZoneConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	z, ok := s.dnsZones[zone]
	return z, ok
}

func (s *Store) ListDNSZones() []*pb.ZoneConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.ZoneConfig, 0, len(s.dnsZones))
	for _, z := range s.dnsZones {
		result = append(result, z)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Zone < result[j].Zone })
	return result
}

func (s *Store) GetDNSRecords(zone, name string, rtype pb.DNSRecordType) []*pb.DNSRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key := dnsRecordKey(zone, name, rtype)
	return s.dnsRecords[key]
}

// HasDNSOwner reports whether owner name exists in zone either as an exact
// record owner (exact=true) or as an RFC 4592 Empty Non-Terminal ancestor of
// one or more records in zone (ent=true). The zone apex ("@") is always an
// exact owner when the zone exists.
func (s *Store) HasDNSOwner(zone, name string) (exact bool, ent bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	z := strings.ToLower(zone)
	n := strings.ToLower(name)
	if n == "@" {
		_, ok := s.dnsZones[z]
		return ok, false
	}
	if owners := s.dnsZoneOwners[z]; owners != nil {
		_, exact = owners[n]
	}
	if ents := s.dnsZoneENTs[z]; ents != nil {
		_, ent = ents[n]
	}
	return exact, ent
}

func (s *Store) GetAllDNSRecordsForZone(zone string) []*pb.DNSRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []*pb.DNSRecord
	for _, records := range s.dnsRecords {
		for _, r := range records {
			if r.Zone == zone {
				result = append(result, r)
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name != result[j].Name {
			return result[i].Name < result[j].Name
		}
		if result[i].Type != result[j].Type {
			return result[i].Type < result[j].Type
		}
		return dnsRecordRdataKey(result[i]) < dnsRecordRdataKey(result[j])
	})
	return result
}

func (s *Store) GetEdgeNode(id string) (*pb.EdgeNode, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.edgeNodes[id]
	return n, ok
}

func (s *Store) ListEdgeNodes() []*pb.EdgeNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.EdgeNode, 0, len(s.edgeNodes))
	for _, n := range s.edgeNodes {
		result = append(result, n)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Id < result[j].Id })
	return result
}

func (s *Store) GetGeoRouting() *pb.GeoRoutingConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.geoRouting
}

func (s *Store) GetCertMeta(domain string) (*pb.CertMetadata, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.certMeta[domain]
	return c, ok
}

func (s *Store) ListCertMeta() []*pb.CertMetadata {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.CertMetadata, 0, len(s.certMeta))
	for _, c := range s.certMeta {
		result = append(result, c)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Domain < result[j].Domain })
	return result
}

func (s *Store) GetRenewalLock(domain string) (*pb.CertRenewalLock, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	l, ok := s.renewalLocks[domain]
	return l, ok
}

func (s *Store) GetWAFConfig() *pb.WAFConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.wafConfig
}

func (s *Store) GetUser(username string) (*pb.User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[username]
	return u, ok
}

func (s *Store) ListUsers() []*pb.User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.User, 0, len(s.users))
	for _, u := range s.users {
		result = append(result, u)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Username < result[j].Username })
	return result
}

func (s *Store) GetAPIKey(keyID string) (*pb.APIKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.apiKeys[keyID]
	return k, ok
}

func (s *Store) ListAPIKeys() []*pb.APIKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.APIKey, 0, len(s.apiKeys))
	for _, k := range s.apiKeys {
		result = append(result, k)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].KeyId < result[j].KeyId })
	return result
}

func (s *Store) GetNameserverGroup(name string) (*pb.NameserverGroup, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.nameserverGroups[name]
	return g, ok
}

func (s *Store) ListNameserverGroups() []*pb.NameserverGroup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.NameserverGroup, 0, len(s.nameserverGroups))
	for _, g := range s.nameserverGroups {
		result = append(result, g)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

func (s *Store) GetGlobalSettings() *pb.GlobalSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.global
}

func (s *Store) GetAuroraRuleSet(domain string) (*pb.AuroraRuleSet, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rs, ok := s.auroraRuleSets[domain]
	return rs, ok
}

func (s *Store) ListAuroraRuleSets() []*pb.AuroraRuleSet {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.AuroraRuleSet, 0, len(s.auroraRuleSets))
	for _, rs := range s.auroraRuleSets {
		result = append(result, rs)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Domain < result[j].Domain })
	return result
}

func (s *Store) GetAuroraMap(domain, name string) (*pb.AuroraMapEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.auroraMaps[domain+":"+name]
	return m, ok
}

func (s *Store) ListAuroraMaps() []*pb.AuroraMapEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.AuroraMapEntry, 0, len(s.auroraMaps))
	for _, m := range s.auroraMaps {
		result = append(result, m)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Domain != result[j].Domain {
			return result[i].Domain < result[j].Domain
		}
		return result[i].Name < result[j].Name
	})
	return result
}

func (s *Store) ListAuroraMapsForDomain(domain string) []*pb.AuroraMapEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []*pb.AuroraMapEntry
	for _, m := range s.auroraMaps {
		if m.Domain == domain {
			result = append(result, m)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})
	return result
}

func (s *Store) GetFlare(id string) (*pb.FlareConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.flares[id]
	return f, ok
}

func (s *Store) ListFlares() []*pb.FlareConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.FlareConfig, 0, len(s.flares))
	for _, f := range s.flares {
		result = append(result, f)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Id < result[j].Id })
	return result
}

func (s *Store) ListFlaresForDomain(domain string) []*pb.FlareConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []*pb.FlareConfig
	for _, f := range s.flares {
		if f.Domain == domain {
			result = append(result, f)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Id < result[j].Id })
	return result
}

// GetNebulaDeployment returns the active deployment for a site, or nil if none.
func (s *Store) GetNebulaDeployment(siteID string) (*pb.NebulaDeployment, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.nebulaDeployments[siteID]
	return d, ok
}

// ListNebulaDeployments returns all active deployments across sites.
func (s *Store) ListNebulaDeployments() []*pb.NebulaDeployment {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.NebulaDeployment, 0, len(s.nebulaDeployments))
	for _, d := range s.nebulaDeployments {
		result = append(result, d)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].SiteId < result[j].SiteId })
	return result
}

// GetNebulaSiteRetention returns the retention table for a site, or nil if none.
func (s *Store) GetNebulaSiteRetention(siteID string) (*pb.NebulaSiteRetention, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.nebulaRetention[siteID]
	return r, ok
}

// ListNebulaSiteRetentions returns all per-site retention tables.
func (s *Store) ListNebulaSiteRetentions() []*pb.NebulaSiteRetention {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.NebulaSiteRetention, 0, len(s.nebulaRetention))
	for _, r := range s.nebulaRetention {
		result = append(result, r)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].SiteId < result[j].SiteId })
	return result
}

// HashesInUse returns the set of every content hash referenced by any site
// in the ACTIVE state. The reaper uses this for the cross-site safety check
// before unlinking a blob from disk.
func (s *Store) HashesInUse() map[string]struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]struct{})
	for _, sr := range s.nebulaRetention {
		for hash, entry := range sr.Entries {
			if entry.State == pb.RetentionState_ACTIVE {
				out[hash] = struct{}{}
			}
		}
	}
	return out
}

func (s *Store) RaftIndex() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.raftIndex
}

// --- Write methods (called only from FSM Apply, under full Lock) ---

func (s *Store) SetDomain(d *pb.DomainConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.domains[d.Domain] = d
}

func (s *Store) DeleteDomain(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.domains, domain)
}

func (s *Store) SetOrigin(o *pb.OriginServer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.origins[o.Name] = o
}

func (s *Store) ListOrigins() []*pb.OriginServer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.OriginServer, 0, len(s.origins))
	for _, o := range s.origins {
		result = append(result, o)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

func (s *Store) DeleteOrigin(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.origins, name)
}

func (s *Store) SetDNSZone(z *pb.ZoneConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dnsZones[z.Zone] = z
}

func (s *Store) DeleteDNSZone(zone string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.dnsZones, zone)
}

func (s *Store) DeleteDNSRecordsForZone(zone string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := strings.ToLower(zone)
	for key, records := range s.dnsRecords {
		if len(records) > 0 && strings.EqualFold(records[0].Zone, zone) {
			delete(s.dnsRecords, key)
		}
	}
	delete(s.dnsZoneOwners, z)
	delete(s.dnsZoneENTs, z)
}

// ReplaceDNSRecordsForZone atomically replaces all DNS records in a zone
// (used for inbound secondary AXFR/IXFR syncs) and rebuilds its owner/ENT index.
func (s *Store) ReplaceDNSRecordsForZone(zone string, records []*pb.DNSRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := strings.ToLower(zone)
	for key, recs := range s.dnsRecords {
		if len(recs) > 0 && strings.EqualFold(recs[0].Zone, zone) {
			delete(s.dnsRecords, key)
		}
	}
	delete(s.dnsZoneOwners, z)
	delete(s.dnsZoneENTs, z)

	for _, raw := range records {
		if raw == nil {
			continue
		}
		r := proto.Clone(raw).(*pb.DNSRecord)
		if r.Zone == "" {
			r.Zone = zone
		}
		key := dnsRecordKey(r.Zone, r.Name, r.Type)
		switch r.Type {
		case pb.DNSRecordType_CNAME, pb.DNSRecordType_DYNA, pb.DNSRecordType_POOL:
			s.dnsRecords[key] = []*pb.DNSRecord{r}
		default:
			existing := s.dnsRecords[key]
			rdataKey := dnsRecordRdataKey(r)
			replaced := false
			for i, cur := range existing {
				if dnsRecordRdataKey(cur) == rdataKey {
					existing[i] = r
					replaced = true
					break
				}
			}
			if !replaced {
				s.dnsRecords[key] = append(existing, r)
			}
		}
		s.indexDNSOwnerLocked(r.Zone, r.Name)
	}
}

func (s *Store) indexDNSOwnerLocked(zone, name string) {
	z := strings.ToLower(zone)
	n := strings.ToLower(name)
	if z == "" || n == "" {
		return
	}
	owners := s.dnsZoneOwners[z]
	if owners == nil {
		owners = make(map[string]struct{})
		s.dnsZoneOwners[z] = owners
	}
	owners[n] = struct{}{}
	if n == "@" {
		return
	}
	// Record every proper ancestor label suffix as an Empty Non-Terminal (RFC 4592).
	cur := n
	for {
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
		if cur == "" {
			break
		}
		ents := s.dnsZoneENTs[z]
		if ents == nil {
			ents = make(map[string]struct{})
			s.dnsZoneENTs[z] = ents
		}
		ents[cur] = struct{}{}
	}
}

func (s *Store) rebuildZoneOwnerIndexLocked(zone string) {
	z := strings.ToLower(zone)
	delete(s.dnsZoneOwners, z)
	delete(s.dnsZoneENTs, z)
	for _, recs := range s.dnsRecords {
		if len(recs) > 0 && strings.ToLower(recs[0].Zone) == z {
			s.indexDNSOwnerLocked(recs[0].Zone, recs[0].Name)
		}
	}
}

func (s *Store) SetDNSRecord(r *pb.DNSRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := dnsRecordKey(r.Zone, r.Name, r.Type)

	// Single-valued RRsets always replace the existing entry.
	switch r.Type {
	case pb.DNSRecordType_CNAME, pb.DNSRecordType_DYNA, pb.DNSRecordType_POOL:
		s.dnsRecords[key] = []*pb.DNSRecord{r}
		s.indexDNSOwnerLocked(r.Zone, r.Name)
		return
	}

	// Multi-valued RRsets (A, AAAA, MX, TXT, SRV, NS, CAA) accumulate distinct
	// rdata values under the same (zone, name, type) key while deduplicating
	// updates to the same rdata (copy-on-write so concurrent readers never race).
	existing := s.dnsRecords[key]
	rdataKey := dnsRecordRdataKey(r)
	updated := make([]*pb.DNSRecord, len(existing), len(existing)+1)
	copy(updated, existing)
	for i, cur := range updated {
		if dnsRecordRdataKey(cur) == rdataKey {
			updated[i] = r
			s.dnsRecords[key] = updated
			s.indexDNSOwnerLocked(r.Zone, r.Name)
			return
		}
	}
	s.dnsRecords[key] = append(updated, r)
	s.indexDNSOwnerLocked(r.Zone, r.Name)
}

func (s *Store) DeleteDNSRecord(zone, name string, rtype pb.DNSRecordType) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := dnsRecordKey(zone, name, rtype)
	delete(s.dnsRecords, key)
	s.rebuildZoneOwnerIndexLocked(zone)
}

// DeleteDNSRecordExact removes only the single record in (zone, name, type)
// whose rdata matches r, preserving all sibling records in the RRset.
// For single-valued types (CNAME, DYNA), removes the record if present.
// Returns true if a matching record was removed.
func (s *Store) DeleteDNSRecordExact(r *pb.DNSRecord) bool {
	if r == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := dnsRecordKey(r.Zone, r.Name, r.Type)
	existing := s.dnsRecords[key]
	if len(existing) == 0 {
		return false
	}

	if r.Type == pb.DNSRecordType_CNAME || r.Type == pb.DNSRecordType_DYNA || r.Type == pb.DNSRecordType_POOL {
		delete(s.dnsRecords, key)
		s.rebuildZoneOwnerIndexLocked(r.Zone)
		return true
	}

	target := dnsRecordRdataKey(r)
	updated := make([]*pb.DNSRecord, 0, len(existing))
	removed := false
	for _, cur := range existing {
		if !removed && dnsRecordRdataKey(cur) == target {
			removed = true
			continue
		}
		updated = append(updated, cur)
	}
	if !removed {
		return false
	}
	if len(updated) == 0 {
		delete(s.dnsRecords, key)
		s.rebuildZoneOwnerIndexLocked(r.Zone)
	} else {
		s.dnsRecords[key] = updated
	}
	return true
}

// UpdateDNSRecordExact atomically replaces the single record matching oldRec
// with newRec without disturbing sibling records in the RRset. If oldRec is not
// found, newRec is inserted via SetDNSRecord semantics and returns false.
func (s *Store) UpdateDNSRecordExact(oldRec, newRec *pb.DNSRecord) bool {
	if newRec == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	found := false
	if oldRec != nil {
		oldKey := dnsRecordKey(oldRec.Zone, oldRec.Name, oldRec.Type)
		existing := s.dnsRecords[oldKey]
		if len(existing) > 0 {
			if oldRec.Type == pb.DNSRecordType_CNAME || oldRec.Type == pb.DNSRecordType_DYNA || oldRec.Type == pb.DNSRecordType_POOL {
				delete(s.dnsRecords, oldKey)
				found = true
			} else {
				target := dnsRecordRdataKey(oldRec)
				kept := make([]*pb.DNSRecord, 0, len(existing))
				for _, cur := range existing {
					if !found && dnsRecordRdataKey(cur) == target {
						found = true
						continue
					}
					kept = append(kept, cur)
				}
				if found {
					if len(kept) == 0 {
						delete(s.dnsRecords, oldKey)
					} else {
						s.dnsRecords[oldKey] = kept
					}
				}
			}
		}
	}

	newKey := dnsRecordKey(newRec.Zone, newRec.Name, newRec.Type)
	switch newRec.Type {
	case pb.DNSRecordType_CNAME, pb.DNSRecordType_DYNA, pb.DNSRecordType_POOL:
		s.dnsRecords[newKey] = []*pb.DNSRecord{newRec}
		if oldRec != nil {
			s.rebuildZoneOwnerIndexLocked(oldRec.Zone)
		}
		s.indexDNSOwnerLocked(newRec.Zone, newRec.Name)
		return found
	}

	existing := s.dnsRecords[newKey]
	rdataKey := dnsRecordRdataKey(newRec)
	updated := make([]*pb.DNSRecord, len(existing), len(existing)+1)
	copy(updated, existing)
	for i, cur := range updated {
		if dnsRecordRdataKey(cur) == rdataKey {
			updated[i] = newRec
			s.dnsRecords[newKey] = updated
			if oldRec != nil {
				s.rebuildZoneOwnerIndexLocked(oldRec.Zone)
			}
			s.indexDNSOwnerLocked(newRec.Zone, newRec.Name)
			return found
		}
	}
	s.dnsRecords[newKey] = append(updated, newRec)
	if oldRec != nil {
		s.rebuildZoneOwnerIndexLocked(oldRec.Zone)
	}
	s.indexDNSOwnerLocked(newRec.Zone, newRec.Name)
	return found
}

func (s *Store) SetEdgeNode(n *pb.EdgeNode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.edgeNodes[n.Id] = n
}

func (s *Store) DeleteEdgeNode(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.edgeNodes, id)
}

func (s *Store) SetGeoRouting(g *pb.GeoRoutingConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.geoRouting = g
}

func (s *Store) SetCertMeta(c *pb.CertMetadata) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certMeta[c.Domain] = c
}

func (s *Store) DeleteCertMeta(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.certMeta, domain)
}

func (s *Store) SetRenewalLock(l *pb.CertRenewalLock) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renewalLocks[l.Domain] = l
}

func (s *Store) DeleteRenewalLock(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.renewalLocks, domain)
}

func (s *Store) SetWAFConfig(w *pb.WAFConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wafConfig = w
}

func (s *Store) SetUser(u *pb.User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[u.Username] = u
}

func (s *Store) DeleteUser(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.users, username)
	for id, k := range s.apiKeys {
		if k.Owner == username {
			delete(s.apiKeys, id)
		}
	}
}

func (s *Store) SetAPIKey(k *pb.APIKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiKeys[k.KeyId] = k
}

func (s *Store) DeleteAPIKey(keyID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.apiKeys, keyID)
}

func (s *Store) SetNameserverGroup(g *pb.NameserverGroup) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nameserverGroups[g.Name] = g
}

func (s *Store) DeleteNameserverGroup(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nameserverGroups, name)
}

func (s *Store) SetGlobalSettings(g *pb.GlobalSettings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.global = g
}

func (s *Store) SetAuroraRuleSet(rs *pb.AuroraRuleSet) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auroraRuleSets[rs.Domain] = rs
}

func (s *Store) DeleteAuroraRuleSet(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.auroraRuleSets, domain)
}

func (s *Store) SetAuroraMap(m *pb.AuroraMapEntry) {
	if m == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := m.Domain + ":" + m.Name
	s.auroraMaps[key] = m
}

func (s *Store) DeleteAuroraMap(domain, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.auroraMaps, domain+":"+name)
}

func (s *Store) SetFlare(f *pb.FlareConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flares[f.Id] = f
}

func (s *Store) DeleteFlare(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.flares, id)
}

// SetNebulaDeployment stores the active deployment for a site, replacing any
// previous entry. Called only from FSM Apply under full Lock.
func (s *Store) SetNebulaDeployment(d *pb.NebulaDeployment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nebulaDeployments[d.SiteId] = d
}

// DeleteNebulaDeployment removes the active deployment for a site.
func (s *Store) DeleteNebulaDeployment(siteID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nebulaDeployments, siteID)
}

// SetNebulaSiteRetention stores the per-site retention table.
func (s *Store) SetNebulaSiteRetention(r *pb.NebulaSiteRetention) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nebulaRetention[r.SiteId] = r
}

// DeleteNebulaSiteRetention removes the per-site retention table.
func (s *Store) DeleteNebulaSiteRetention(siteID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nebulaRetention, siteID)
}

// --- Quasar bucket methods ---

func (s *Store) GetBucket(id string) (*pb.BucketConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	bc, ok := s.quasarBuckets[id]
	return bc, ok
}

func (s *Store) SetBucket(bc *pb.BucketConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quasarBuckets[bc.Id] = bc
}

func (s *Store) DeleteBucket(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.quasarBuckets, id)
}

func (s *Store) ListBuckets() []*pb.BucketConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.BucketConfig, 0, len(s.quasarBuckets))
	for _, bc := range s.quasarBuckets {
		result = append(result, bc)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Id < result[j].Id })
	return result
}

func (s *Store) GetQuasarClusterConfig() *pb.QuasarClusterConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.quasarClusterConfig
}

func (s *Store) SetQuasarClusterConfig(cfg *pb.QuasarClusterConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quasarClusterConfig = cfg
}

// AppendQuasarSnapshotBytes appends quasar state (fields 22/23) to the given
// snapshot bytes produced by proto.Marshal. Returns the extended byte slice.
func (s *Store) AppendQuasarSnapshotBytes(base []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return pb.AppendQuasarSnapshotBytes(base, s.quasarBuckets, s.quasarClusterConfig)
}

// RestoreQuasarState parses quasar state from the unknown fields of a
// deserialized pb.Snapshot. unknown should be snap.ProtoReflect().GetUnknown().
func (s *Store) RestoreQuasarState(unknown []byte) error {
	if len(unknown) == 0 {
		return nil
	}
	buckets, clusterCfg, err := pb.ParseQuasarSnapshotBytes(unknown)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(buckets) > 0 {
		s.quasarBuckets = buckets
	}
	if clusterCfg != nil {
		s.quasarClusterConfig = clusterCfg
	}
	return nil
}

func (s *Store) SetDomainSecret(domain, key string, encryptedValue []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dm, ok := s.domainSecrets[domain]
	if !ok {
		dm = make(map[string][]byte)
		s.domainSecrets[domain] = dm
	}
	dm[key] = encryptedValue
}

func (s *Store) DeleteDomainSecret(domain, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dm, ok := s.domainSecrets[domain]
	if !ok {
		return
	}
	delete(dm, key)
	if len(dm) == 0 {
		delete(s.domainSecrets, domain)
	}
}

func (s *Store) GetDomainSecret(domain, key string) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	dm, ok := s.domainSecrets[domain]
	if !ok {
		return nil, false
	}
	v, ok := dm[key]
	return v, ok
}

func (s *Store) ListDomainSecretKeys(domain string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	dm, ok := s.domainSecrets[domain]
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(dm))
	for k := range dm {
		keys = append(keys, k)
	}
	return keys
}

func (s *Store) GetDomainSecrets() map[string]map[string][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[string]map[string][]byte, len(s.domainSecrets))
	for d, dm := range s.domainSecrets {
		cp := make(map[string][]byte, len(dm))
		for k, v := range dm {
			cp[k] = v
		}
		result[d] = cp
	}
	return result
}

func (s *Store) GetHaloConfig(domain string) (*pb.HaloConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.domains[domain]
	if !ok || d.Halo == nil {
		return nil, false
	}
	return d.Halo, true
}

func (s *Store) IsHaloEnabled(domain string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.domains[domain]
	if !ok || d.Halo == nil {
		return false
	}
	return d.Halo.Enabled
}

func (s *Store) GetHaloUser(domain, username string) (*pb.HaloUser, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.domains[domain]
	if !ok || d.Halo == nil {
		return nil, false
	}
	for _, u := range d.Halo.Users {
		if u.Username == username {
			return u, true
		}
	}
	return nil, false
}

func (s *Store) SetRaftIndex(idx uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.raftIndex = idx
}

// Snapshot returns a protobuf Snapshot of the full store state.
func (s *Store) Snapshot() *pb.Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := &pb.Snapshot{
		Domains:              make(map[string]*pb.DomainConfig, len(s.domains)),
		Origins:              make(map[string]*pb.OriginServer, len(s.origins)),
		DnsZones:             make(map[string]*pb.ZoneConfig, len(s.dnsZones)),
		EdgeNodes:            make(map[string]*pb.EdgeNode, len(s.edgeNodes)),
		GeoRouting:           s.geoRouting,
		CertMetadata:         make(map[string]*pb.CertMetadata, len(s.certMeta)),
		RenewalLocks:         make(map[string]*pb.CertRenewalLock, len(s.renewalLocks)),
		WafConfig:            s.wafConfig,
		Users:                make(map[string]*pb.User, len(s.users)),
		ApiKeys:              make(map[string]*pb.APIKey, len(s.apiKeys)),
		NameserverGroups:     make(map[string]*pb.NameserverGroup, len(s.nameserverGroups)),
		AuroraRuleSets:       make(map[string]*pb.AuroraRuleSet, len(s.auroraRuleSets)),
		Flares:               make(map[string]*pb.FlareConfig, len(s.flares)),
		NebulaDeployments:    make(map[string]*pb.NebulaDeployment, len(s.nebulaDeployments)),
		NebulaRetention:      make(map[string]*pb.NebulaSiteRetention, len(s.nebulaRetention)),
		QuasarBuckets:        make(map[string]*pb.BucketConfig, len(s.quasarBuckets)),
		QuasarClusterConfig:  s.quasarClusterConfig,
		AllowedPeers:         make(map[string]*pb.AllowedPeer, len(s.allowedPeers)),
		Mitigations:          make(map[string]*pb.MitigationRule, len(s.mitigations)),
		TrustedOriginCas:     make(map[string]*pb.TrustedOriginCA, len(s.trustedOriginCAs)),
		CometProfiles:        make(map[string]*pb.CometProfile, len(s.cometProfiles)),
		DnsPools:             make(map[string]*pb.DNSPool, len(s.dnsPools)),
		DnsTokens:            make(map[string]*pb.DNSToken, len(s.dnsTokens)),
		SovereigntyGroups:    make(map[string]*pb.SovereigntyPolicyGroup, len(s.sovereigntyGroups)),
		OnionServices:        make(map[string]*pb.OnionServiceConfig, len(s.onionServices)),
		HaloRealms:           make(map[string]*pb.HaloRealm, len(s.haloRealms)),
		HaloUsers:            make(map[string]*pb.HaloUserRecord, len(s.haloUsers)),
		HaloTokens:           make(map[string]*pb.HaloTokenRecord, len(s.haloTokens)),
		HaloEmailProviders:   make(map[string]*pb.HaloEmailProvider, len(s.haloEmailProviders)),
		HaloOidcClients:      make(map[string]*pb.HaloOIDCClient, len(s.haloOIDCClients)),
		HaloWebhooks:         make(map[string]*pb.HaloWebhook, len(s.haloWebhooks)),
		ManagedCas:           make(map[string]*pb.ManagedCA, len(s.managedCAs)),
		OriginAcmeEabs:       make(map[string]*pb.OriginACMEEAB, len(s.originACMEEABs)),
		OriginTunnelTokens:   make(map[string]*pb.OriginTunnelToken, len(s.originTunnelTokens)),
		ShieldProfiles:       make(map[string]*pb.ShieldProfile, len(s.shieldProfiles)),
		AcmeHttp01Challenges: make(map[string]*pb.ACMEHTTP01Challenge, len(s.acmeHTTP01Challenges)),
		GlobalSettings:       s.global,
		RaftIndex:            s.raftIndex,
		SchemaVersion:        1,
	}

	for k, v := range s.domains {
		snap.Domains[k] = v
	}
	for k, v := range s.origins {
		snap.Origins[k] = v
	}
	for k, v := range s.dnsZones {
		snap.DnsZones[k] = v
	}
	for _, records := range s.dnsRecords {
		snap.DnsRecords = append(snap.DnsRecords, records...)
	}
	for k, v := range s.edgeNodes {
		snap.EdgeNodes[k] = v
	}
	for k, v := range s.certMeta {
		snap.CertMetadata[k] = v
	}
	for k, v := range s.users {
		snap.Users[k] = v
	}
	for k, v := range s.apiKeys {
		snap.ApiKeys[k] = v
	}
	for k, v := range s.renewalLocks {
		snap.RenewalLocks[k] = v
	}
	for k, v := range s.nameserverGroups {
		snap.NameserverGroups[k] = v
	}
	for k, v := range s.auroraRuleSets {
		snap.AuroraRuleSets[k] = v
	}
	for _, v := range s.auroraMaps {
		snap.AuroraMaps = append(snap.AuroraMaps, v)
	}
	for k, v := range s.flares {
		snap.Flares[k] = v
	}
	for k, v := range s.nebulaDeployments {
		snap.NebulaDeployments[k] = v
	}
	for k, v := range s.nebulaRetention {
		snap.NebulaRetention[k] = v
	}
	for k, v := range s.quasarBuckets {
		snap.QuasarBuckets[k] = v
	}
	for k, v := range s.allowedPeers {
		snap.AllowedPeers[k] = v
	}
	for k, v := range s.mitigations {
		snap.Mitigations[k] = v
	}
	for k, v := range s.trustedOriginCAs {
		snap.TrustedOriginCas[k] = v
	}
	for k, v := range s.cometProfiles {
		snap.CometProfiles[k] = v
	}
	for k, v := range s.dnsPools {
		snap.DnsPools[k] = v
	}
	for k, v := range s.dnsTokens {
		snap.DnsTokens[k] = v
	}
	for k, v := range s.sovereigntyGroups {
		snap.SovereigntyGroups[k] = v
	}
	for k, v := range s.onionServices {
		snap.OnionServices[k] = v
	}
	for k, v := range s.haloRealms {
		snap.HaloRealms[k] = proto.Clone(v).(*pb.HaloRealm)
	}
	for k, v := range s.haloUsers {
		snap.HaloUsers[k] = proto.Clone(v).(*pb.HaloUserRecord)
	}
	for k, v := range s.haloTokens {
		snap.HaloTokens[k] = proto.Clone(v).(*pb.HaloTokenRecord)
	}
	for k, v := range s.haloEmailProviders {
		snap.HaloEmailProviders[k] = proto.Clone(v).(*pb.HaloEmailProvider)
	}
	for k, v := range s.haloOIDCClients {
		snap.HaloOidcClients[k] = proto.Clone(v).(*pb.HaloOIDCClient)
	}
	for k, v := range s.haloWebhooks {
		snap.HaloWebhooks[k] = proto.Clone(v).(*pb.HaloWebhook)
	}
	if s.shieldPPIssuer != nil {
		snap.ShieldPpIssuer = proto.Clone(s.shieldPPIssuer).(*pb.ShieldPrivacyPassIssuer)
	}
	for k, v := range s.managedCAs {
		snap.ManagedCas[k] = proto.Clone(v).(*pb.ManagedCA)
	}
	for k, v := range s.originACMEEABs {
		snap.OriginAcmeEabs[k] = proto.Clone(v).(*pb.OriginACMEEAB)
	}
	for k, v := range s.originTunnelTokens {
		snap.OriginTunnelTokens[k] = proto.Clone(v).(*pb.OriginTunnelToken)
	}
	for k, v := range s.shieldProfiles {
		snap.ShieldProfiles[k] = proto.Clone(v).(*pb.ShieldProfile)
	}
	nowUnix := time.Now().Unix()
	for k, v := range s.acmeHTTP01Challenges {
		if v == nil || v.ExpiresAt <= 0 || v.ExpiresAt <= nowUnix {
			continue
		}
		snap.AcmeHttp01Challenges[k] = proto.Clone(v).(*pb.ACMEHTTP01Challenge)
	}
	if len(s.domainSecrets) > 0 {
		snap.DomainSecrets = make(map[string]*pb.DomainSecretMap, len(s.domainSecrets))
		for domain, dm := range s.domainSecrets {
			secretMap := &pb.DomainSecretMap{
				Secrets: make(map[string][]byte, len(dm)),
			}
			for k, v := range dm {
				secretMap.Secrets[k] = v
			}
			snap.DomainSecrets[domain] = secretMap
		}
	}

	return snap
}

// Restore replaces the entire store state from a protobuf Snapshot.
func (s *Store) Restore(snap *pb.Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.domains = snap.Domains
	if s.domains == nil {
		s.domains = make(map[string]*pb.DomainConfig)
	}

	s.origins = snap.Origins
	if s.origins == nil {
		s.origins = make(map[string]*pb.OriginServer)
	}

	s.dnsZones = snap.DnsZones
	if s.dnsZones == nil {
		s.dnsZones = make(map[string]*pb.ZoneConfig)
	}

	s.dnsRecords = make(map[string][]*pb.DNSRecord)
	s.dnsZoneOwners = make(map[string]map[string]struct{})
	s.dnsZoneENTs = make(map[string]map[string]struct{})
	for _, r := range snap.DnsRecords {
		key := dnsRecordKey(r.Zone, r.Name, r.Type)
		s.dnsRecords[key] = append(s.dnsRecords[key], r)
		s.indexDNSOwnerLocked(r.Zone, r.Name)
	}

	s.edgeNodes = snap.EdgeNodes
	if s.edgeNodes == nil {
		s.edgeNodes = make(map[string]*pb.EdgeNode)
	}

	s.geoRouting = snap.GeoRouting

	s.certMeta = snap.CertMetadata
	if s.certMeta == nil {
		s.certMeta = make(map[string]*pb.CertMetadata)
	}

	s.renewalLocks = snap.RenewalLocks
	if s.renewalLocks == nil {
		s.renewalLocks = make(map[string]*pb.CertRenewalLock)
	}

	s.wafConfig = snap.WafConfig

	s.users = snap.Users
	if s.users == nil {
		s.users = make(map[string]*pb.User)
	}

	s.apiKeys = snap.ApiKeys
	if s.apiKeys == nil {
		s.apiKeys = make(map[string]*pb.APIKey)
	}

	s.nameserverGroups = snap.NameserverGroups
	if s.nameserverGroups == nil {
		s.nameserverGroups = make(map[string]*pb.NameserverGroup)
	}

	s.auroraRuleSets = snap.AuroraRuleSets
	if s.auroraRuleSets == nil {
		s.auroraRuleSets = make(map[string]*pb.AuroraRuleSet)
	}

	s.auroraMaps = make(map[string]*pb.AuroraMapEntry)
	for _, m := range snap.AuroraMaps {
		s.auroraMaps[m.Domain+":"+m.Name] = m
	}

	s.flares = snap.Flares
	if s.flares == nil {
		s.flares = make(map[string]*pb.FlareConfig)
	}

	s.nebulaDeployments = snap.NebulaDeployments
	if s.nebulaDeployments == nil {
		s.nebulaDeployments = make(map[string]*pb.NebulaDeployment)
	}

	s.nebulaRetention = snap.NebulaRetention
	if s.nebulaRetention == nil {
		s.nebulaRetention = make(map[string]*pb.NebulaSiteRetention)
	}

	s.domainSecrets = make(map[string]map[string][]byte)
	for domain, secretMap := range snap.DomainSecrets {
		dm := make(map[string][]byte, len(secretMap.Secrets))
		for k, v := range secretMap.Secrets {
			dm[k] = v
		}
		s.domainSecrets[domain] = dm
	}

	s.quasarBuckets = snap.QuasarBuckets
	if s.quasarBuckets == nil {
		s.quasarBuckets = make(map[string]*pb.BucketConfig)
	}
	s.quasarClusterConfig = snap.QuasarClusterConfig

	s.allowedPeers = make(map[string]*pb.AllowedPeer, len(snap.AllowedPeers))
	for k, v := range snap.AllowedPeers {
		if v == nil {
			continue
		}
		if canonical, _, err := NormalizePeerIP(v.Ip); err == nil {
			s.allowedPeers[canonical] = &pb.AllowedPeer{
				Ip:      canonical,
				Label:   v.Label,
				AddedAt: v.AddedAt,
				AddedBy: v.AddedBy,
			}
		} else if canonical, _, err := NormalizePeerIP(k); err == nil {
			s.allowedPeers[canonical] = &pb.AllowedPeer{
				Ip:      canonical,
				Label:   v.Label,
				AddedAt: v.AddedAt,
				AddedBy: v.AddedBy,
			}
		}
	}

	s.mitigations = make(map[string]*pb.MitigationRule, len(snap.Mitigations))
	for k, v := range snap.Mitigations {
		if v == nil {
			continue
		}
		id := v.Id
		if id == "" {
			id = k
		}
		if id == "" {
			continue
		}
		s.mitigations[id] = &pb.MitigationRule{
			Id:         id,
			Domain:     v.Domain,
			MatchType:  v.MatchType,
			MatchValue: v.MatchValue,
			Action:     v.Action,
			PowBonus:   v.PowBonus,
			ExpiresAt:  v.ExpiresAt,
			Reason:     v.Reason,
			CreatedBy:  v.CreatedBy,
			CreatedAt:  v.CreatedAt,
		}
	}

	s.trustedOriginCAs = make(map[string]*pb.TrustedOriginCA, len(snap.TrustedOriginCas))
	for k, v := range snap.TrustedOriginCas {
		if v == nil {
			continue
		}
		id := v.Id
		if id == "" {
			id = k
		}
		if id == "" {
			continue
		}
		s.trustedOriginCAs[id] = &pb.TrustedOriginCA{
			Id:                id,
			Name:              v.Name,
			Pem:               v.Pem,
			Subject:           v.Subject,
			Issuer:            v.Issuer,
			Sha256Fingerprint: v.Sha256Fingerprint,
			NotBefore:         v.NotBefore,
			NotAfter:          v.NotAfter,
			AddedAt:           v.AddedAt,
			AddedBy:           v.AddedBy,
			ScopedOrigin:      v.ScopedOrigin,
		}
	}

	s.cometProfiles = make(map[string]*pb.CometProfile, len(snap.CometProfiles))
	for k, v := range snap.CometProfiles {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.CometProfile)
		if cp.Name == "" {
			cp.Name = k
		}
		if cp.Name == "" {
			continue
		}
		s.cometProfiles[cp.Name] = cp
	}

	s.dnsPools = make(map[string]*pb.DNSPool, len(snap.DnsPools))
	for k, v := range snap.DnsPools {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.DNSPool)
		if cp.Name == "" {
			cp.Name = k
		}
		if cp.Name == "" {
			continue
		}
		s.dnsPools[cp.Name] = cp
	}

	s.dnsTokens = make(map[string]*pb.DNSToken, len(snap.DnsTokens))
	for k, v := range snap.DnsTokens {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.DNSToken)
		if cp.Id == "" {
			cp.Id = k
		}
		if cp.Id == "" {
			continue
		}
		s.dnsTokens[cp.Id] = cp
	}

	s.sovereigntyGroups = make(map[string]*pb.SovereigntyPolicyGroup, len(snap.SovereigntyGroups))
	for k, v := range snap.SovereigntyGroups {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.SovereigntyPolicyGroup)
		if cp.Id == "" {
			cp.Id = k
		}
		if cp.Id == "" {
			continue
		}
		s.sovereigntyGroups[cp.Id] = cp
	}

	s.onionServices = make(map[string]*pb.OnionServiceConfig, len(snap.OnionServices))
	for k, v := range snap.OnionServices {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.OnionServiceConfig)
		if cp.Id == "" {
			cp.Id = k
		}
		if cp.Id == "" {
			continue
		}
		s.onionServices[cp.Id] = cp
	}

	s.haloRealms = make(map[string]*pb.HaloRealm, len(snap.HaloRealms))
	for k, v := range snap.HaloRealms {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.HaloRealm)
		if cp.Id == "" {
			cp.Id = k
		}
		if cp.Id == "" {
			continue
		}
		s.haloRealms[cp.Id] = cp
	}

	s.haloUsers = make(map[string]*pb.HaloUserRecord, len(snap.HaloUsers))
	for k, v := range snap.HaloUsers {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.HaloUserRecord)
		if cp.RealmId == "" || cp.Id == "" {
			if rID, uID, ok := strings.Cut(k, "/"); ok {
				if cp.RealmId == "" {
					cp.RealmId = rID
				}
				if cp.Id == "" {
					cp.Id = uID
				}
			}
		}
		if cp.RealmId == "" || cp.Id == "" {
			continue
		}
		s.haloUsers[haloUserKey(cp.RealmId, cp.Id)] = cp
	}

	s.haloTokens = make(map[string]*pb.HaloTokenRecord, len(snap.HaloTokens))
	for k, v := range snap.HaloTokens {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.HaloTokenRecord)
		if cp.RealmId == "" || cp.TokenHash == "" {
			if rID, th, ok := strings.Cut(k, "/"); ok {
				if cp.RealmId == "" {
					cp.RealmId = rID
				}
				if cp.TokenHash == "" {
					cp.TokenHash = th
				}
			}
		}
		if cp.RealmId == "" || cp.TokenHash == "" {
			continue
		}
		s.haloTokens[haloTokenKey(cp.RealmId, cp.TokenHash)] = cp
	}

	s.haloEmailProviders = make(map[string]*pb.HaloEmailProvider, len(snap.HaloEmailProviders))
	for k, v := range snap.HaloEmailProviders {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.HaloEmailProvider)
		if cp.Id == "" {
			cp.Id = k
		}
		if cp.Id == "" {
			continue
		}
		s.haloEmailProviders[cp.Id] = cp
	}

	s.haloOIDCClients = make(map[string]*pb.HaloOIDCClient, len(snap.HaloOidcClients))
	for k, v := range snap.HaloOidcClients {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.HaloOIDCClient)
		if cp.RealmId == "" || cp.ClientId == "" {
			if rID, cID, ok := strings.Cut(k, "/"); ok {
				if cp.RealmId == "" {
					cp.RealmId = rID
				}
				if cp.ClientId == "" {
					cp.ClientId = cID
				}
			}
		}
		if cp.RealmId == "" || cp.ClientId == "" {
			continue
		}
		s.haloOIDCClients[haloOIDCClientKey(cp.RealmId, cp.ClientId)] = cp
	}

	s.haloWebhooks = make(map[string]*pb.HaloWebhook, len(snap.HaloWebhooks))
	for k, v := range snap.HaloWebhooks {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.HaloWebhook)
		if cp.RealmId == "" || cp.Id == "" {
			if rID, wID, ok := strings.Cut(k, "/"); ok {
				if cp.RealmId == "" {
					cp.RealmId = rID
				}
				if cp.Id == "" {
					cp.Id = wID
				}
			}
		}
		if cp.RealmId == "" || cp.Id == "" {
			continue
		}
		s.haloWebhooks[haloWebhookKey(cp.RealmId, cp.Id)] = cp
	}

	if snap.ShieldPpIssuer != nil {
		s.shieldPPIssuer = proto.Clone(snap.ShieldPpIssuer).(*pb.ShieldPrivacyPassIssuer)
	} else {
		s.shieldPPIssuer = nil
	}

	s.managedCAs = make(map[string]*pb.ManagedCA, len(snap.ManagedCas))
	for k, v := range snap.ManagedCas {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.ManagedCA)
		if cp.Id == "" {
			cp.Id = k
		}
		if cp.Id == "" {
			continue
		}
		s.managedCAs[cp.Id] = cp
	}

	s.originACMEEABs = make(map[string]*pb.OriginACMEEAB, len(snap.OriginAcmeEabs))
	for k, v := range snap.OriginAcmeEabs {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.OriginACMEEAB)
		if cp.Kid == "" {
			cp.Kid = k
		}
		if cp.Kid == "" {
			continue
		}
		s.originACMEEABs[cp.Kid] = cp
	}

	s.originTunnelTokens = make(map[string]*pb.OriginTunnelToken, len(snap.OriginTunnelTokens))
	for k, v := range snap.OriginTunnelTokens {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.OriginTunnelToken)
		if cp.Id == "" {
			cp.Id = k
		}
		if cp.Id == "" {
			continue
		}
		s.originTunnelTokens[cp.Id] = cp
	}

	s.shieldProfiles = make(map[string]*pb.ShieldProfile, len(snap.ShieldProfiles))
	for k, v := range snap.ShieldProfiles {
		if v == nil {
			continue
		}
		cp := proto.Clone(v).(*pb.ShieldProfile)
		if cp.Id == "" {
			cp.Id = k
		}
		if cp.Id == "" {
			continue
		}
		s.shieldProfiles[cp.Id] = cp
	}

	nowUnix := time.Now().Unix()
	s.acmeHTTP01Challenges = make(map[string]*pb.ACMEHTTP01Challenge)
	for k, v := range snap.AcmeHttp01Challenges {
		if v == nil || v.ExpiresAt <= 0 || v.ExpiresAt <= nowUnix {
			continue
		}
		cp := proto.Clone(v).(*pb.ACMEHTTP01Challenge)
		if cp.Domain == "" || cp.Token == "" {
			if d, tok, ok := strings.Cut(k, "/"); ok {
				if cp.Domain == "" {
					cp.Domain = d
				}
				if cp.Token == "" {
					cp.Token = tok
				}
			}
		}
		cp.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cp.Domain), "."))
		if cp.Domain == "" || strings.HasPrefix(cp.Domain, "*.") || !isValidStoreACMEHTTP01Token(cp.Token) || !isValidStoreACMEHTTP01KeyAuth(cp.Token, cp.KeyAuth) {
			continue
		}
		cp.ExpiresAt = clampACMEHTTP01Expiry(cp.ExpiresAt, nowUnix)
		key := acmeHTTP01Key(cp.Domain, cp.Token)
		if _, exists := s.acmeHTTP01Challenges[key]; !exists {
			for s.countACMEHTTP01ForDomainLocked(cp.Domain) >= maxACMEHTTP01PerDomain {
				s.evictEarliestACMEHTTP01Locked(cp.Domain)
			}
			for len(s.acmeHTTP01Challenges) >= maxACMEHTTP01Challenges {
				s.evictEarliestACMEHTTP01Locked("")
			}
		}
		s.acmeHTTP01Challenges[key] = cp
	}

	s.global = snap.GlobalSettings
	s.raftIndex = snap.RaftIndex
}

func dnsRecordKey(zone, name string, rtype pb.DNSRecordType) string {
	return strings.ToLower(zone) + ":" + strings.ToLower(name) + ":" + rtype.String()
}

// DNSRecordRdataKey returns a canonical identity string for a record's rdata
// within a (zone, name, type) RRset.
func DNSRecordRdataKey(r *pb.DNSRecord) string {
	return dnsRecordRdataKey(r)
}

func dnsRecordRdataKey(r *pb.DNSRecord) string {
	switch {
	case r.GetMx() != nil:
		mx := r.GetMx()
		return fmt.Sprintf("mx:%d:%s", mx.Priority, strings.ToLower(strings.TrimSuffix(mx.Exchange, ".")))
	case r.GetSrv() != nil:
		srv := r.GetSrv()
		return fmt.Sprintf("srv:%d:%d:%d:%s", srv.Priority, srv.Weight, srv.Port, strings.ToLower(strings.TrimSuffix(srv.Target, ".")))
	case r.GetDyna() != nil:
		return "dyna"
	case r.GetCaa() != nil:
		caa := r.GetCaa()
		return fmt.Sprintf("caa:%d:%s:%s", caa.Flags, strings.ToLower(caa.Tag), caa.Value)
	case r.GetSvcb() != nil:
		svcb := r.GetSvcb()
		var paramParts []string
		if len(svcb.Params) > 0 {
			keys := make([]string, 0, len(svcb.Params))
			for k := range svcb.Params {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			paramParts = make([]string, 0, len(keys))
			for _, k := range keys {
				paramParts = append(paramParts, strings.ToLower(k)+"="+svcb.Params[k])
			}
		}
		return fmt.Sprintf("svcb:%d:%s:%s", svcb.Priority, strings.ToLower(strings.TrimSuffix(svcb.Target, ".")), strings.Join(paramParts, ","))
	case r.GetTlsa() != nil:
		tlsa := r.GetTlsa()
		return fmt.Sprintf("tlsa:%d:%d:%d:%s", tlsa.Usage, tlsa.Selector, tlsa.MatchingType, strings.ToLower(tlsa.Certificate))
	case r.GetSshfp() != nil:
		sshfp := r.GetSshfp()
		return fmt.Sprintf("sshfp:%d:%d:%s", sshfp.Algorithm, sshfp.FpType, strings.ToLower(sshfp.Fingerprint))
	default:
		return "v:" + r.GetValue()
	}
}

// GetShieldConfig returns the ShieldConfig for a domain, if configured.
func (s *Store) GetShieldConfig(domain string) (*pb.ShieldConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.domains[domain]
	if !ok || d.Shield == nil {
		return nil, false
	}
	return d.Shield, true
}

// IsShieldEnabled reports whether Shield protection is enabled for a domain.
func (s *Store) IsShieldEnabled(domain string) bool {
	sc, ok := s.GetShieldConfig(domain)
	return ok && sc.Enabled
}

// GetCachePolicyConfig returns the CachePolicyConfig for a domain, if configured.
func (s *Store) GetCachePolicyConfig(domain string) (*pb.CachePolicyConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.domains[domain]
	if !ok || d.CachePolicy == nil {
		return nil, false
	}
	return d.CachePolicy, true
}

// NormalizePeerIP validates and canonicalizes an IPv4, IPv6, or CIDR string
// so IPv6 representations and IPv4-mapped IPv6 addresses match reliably.
// Single-host CIDRs (/32 for IPv4, /128 for IPv6) normalize to bare IP form.
func NormalizePeerIP(raw string) (string, netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if s == "" {
		return "", netip.Prefix{}, fmt.Errorf("empty peer IP")
	}

	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", netip.Prefix{}, fmt.Errorf("invalid peer CIDR %q: %w", raw, err)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return "", netip.Prefix{}, fmt.Errorf("invalid IPv4-mapped IPv6 CIDR %q: prefix length must be >= 96", raw)
			}
			bits := p.Bits() - 96
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		if p.Bits() == 0 {
			return "", netip.Prefix{}, fmt.Errorf("invalid peer CIDR %q: /0 catch-all prefix is not allowed", raw)
		}
		p = p.Masked()
		if p.IsSingleIP() {
			return p.Addr().String(), p, nil
		}
		return p.String(), p, nil
	}

	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", netip.Prefix{}, fmt.Errorf("invalid peer IP %q: %w", raw, err)
	}
	addr = addr.Unmap()
	p := netip.PrefixFrom(addr, addr.BitLen())
	return addr.String(), p, nil
}

// GetAllowedPeer returns an explicitly authorized peer IP/CIDR entry, if present.
func (s *Store) GetAllowedPeer(ip string) (*pb.AllowedPeer, bool) {
	canonical, _, err := NormalizePeerIP(ip)
	if err != nil {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.allowedPeers[canonical]
	return p, ok
}

// ListAllowedPeers returns all explicitly authorized peer IP/CIDR entries sorted by IP.
func (s *Store) ListAllowedPeers() []*pb.AllowedPeer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.AllowedPeer, 0, len(s.allowedPeers))
	for _, p := range s.allowedPeers {
		result = append(result, p)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Ip < result[j].Ip
	})
	return result
}

// SetAllowedPeer stores or updates an explicitly authorized peer IP/CIDR entry.
func (s *Store) SetAllowedPeer(p *pb.AllowedPeer) {
	if p == nil {
		return
	}
	canonical, _, err := NormalizePeerIP(p.Ip)
	if err != nil {
		return
	}
	cp := &pb.AllowedPeer{
		Ip:      canonical,
		Label:   p.Label,
		AddedAt: p.AddedAt,
		AddedBy: p.AddedBy,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allowedPeers[canonical] = cp
}

// DeleteAllowedPeer removes an explicitly authorized peer IP/CIDR entry.
func (s *Store) DeleteAllowedPeer(ip string) {
	canonical, _, err := NormalizePeerIP(ip)
	if err != nil {
		canonical = strings.TrimSpace(ip)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.allowedPeers, canonical)
}

// GetMitigation returns a dynamic security mitigation rule by ID.
func (s *Store) GetMitigation(id string) (*pb.MitigationRule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.mitigations[id]
	return m, ok
}

// ListMitigations returns all stored dynamic mitigation rules sorted by CreatedAt desc, then ID.
func (s *Store) ListMitigations() []*pb.MitigationRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.MitigationRule, 0, len(s.mitigations))
	for _, m := range s.mitigations {
		result = append(result, m)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].CreatedAt != result[j].CreatedAt {
			return result[i].CreatedAt > result[j].CreatedAt
		}
		return result[i].Id < result[j].Id
	})
	return result
}

// SetMitigation stores or updates a dynamic mitigation rule.
func (s *Store) SetMitigation(m *pb.MitigationRule) {
	if m == nil || m.Id == "" {
		return
	}
	cp := &pb.MitigationRule{
		Id:         m.Id,
		Domain:     m.Domain,
		MatchType:  m.MatchType,
		MatchValue: m.MatchValue,
		Action:     m.Action,
		PowBonus:   m.PowBonus,
		ExpiresAt:  m.ExpiresAt,
		Reason:     m.Reason,
		CreatedBy:  m.CreatedBy,
		CreatedAt:  m.CreatedAt,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mitigations[cp.Id] = cp
}

// DeleteMitigation removes a dynamic mitigation rule by ID.
func (s *Store) DeleteMitigation(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.mitigations, id)
}

// GetTrustedOriginCA returns a trusted private origin CA by ID.
func (s *Store) GetTrustedOriginCA(id string) (*pb.TrustedOriginCA, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ca, ok := s.trustedOriginCAs[id]
	return ca, ok
}

// ListTrustedOriginCAs returns all trusted private origin CAs sorted by Name, then ID.
func (s *Store) ListTrustedOriginCAs() []*pb.TrustedOriginCA {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.TrustedOriginCA, 0, len(s.trustedOriginCAs))
	for _, ca := range s.trustedOriginCAs {
		result = append(result, ca)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name != result[j].Name {
			return result[i].Name < result[j].Name
		}
		return result[i].Id < result[j].Id
	})
	return result
}

// SetTrustedOriginCA stores or updates a trusted private origin CA.
func (s *Store) SetTrustedOriginCA(ca *pb.TrustedOriginCA) {
	if ca == nil || ca.Id == "" {
		return
	}
	cp := &pb.TrustedOriginCA{
		Id:                ca.Id,
		Name:              ca.Name,
		Pem:               ca.Pem,
		Subject:           ca.Subject,
		Issuer:            ca.Issuer,
		Sha256Fingerprint: ca.Sha256Fingerprint,
		NotBefore:         ca.NotBefore,
		NotAfter:          ca.NotAfter,
		AddedAt:           ca.AddedAt,
		AddedBy:           ca.AddedBy,
		ScopedOrigin:      ca.ScopedOrigin,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trustedOriginCAs[cp.Id] = cp
}

// DeleteTrustedOriginCA removes a trusted private origin CA by ID.
func (s *Store) DeleteTrustedOriginCA(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.trustedOriginCAs, id)
}

// GetCometProfile returns a Comet pull-through media cache profile by name.
func (s *Store) GetCometProfile(name string) (*pb.CometProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.cometProfiles[name]
	if !ok || p == nil {
		return nil, false
	}
	return proto.Clone(p).(*pb.CometProfile), true
}

// ListCometProfiles returns all Comet profiles deterministically sorted by Name.
func (s *Store) ListCometProfiles() []*pb.CometProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.CometProfile, 0, len(s.cometProfiles))
	for _, p := range s.cometProfiles {
		if p != nil {
			result = append(result, proto.Clone(p).(*pb.CometProfile))
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})
	return result
}

// SetCometProfile stores or updates a Comet profile.
func (s *Store) SetCometProfile(p *pb.CometProfile) {
	if p == nil || p.Name == "" {
		return
	}
	cp := proto.Clone(p).(*pb.CometProfile)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cometProfiles[cp.Name] = cp
}

// DeleteCometProfile removes a Comet profile by name.
func (s *Store) DeleteCometProfile(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.cometProfiles, name)
}

// GetDNSPool returns a DNS failover/weighted pool by name.
func (s *Store) GetDNSPool(name string) (*pb.DNSPool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.dnsPools[name]
	if !ok || p == nil {
		return nil, false
	}
	return proto.Clone(p).(*pb.DNSPool), true
}

// ListDNSPools returns all DNS pools sorted deterministically by Name.
func (s *Store) ListDNSPools() []*pb.DNSPool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.DNSPool, 0, len(s.dnsPools))
	for _, p := range s.dnsPools {
		if p != nil {
			result = append(result, proto.Clone(p).(*pb.DNSPool))
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})
	return result
}

// SetDNSPool stores or updates a DNS pool.
func (s *Store) SetDNSPool(p *pb.DNSPool) {
	if p == nil || p.Name == "" {
		return
	}
	cp := proto.Clone(p).(*pb.DNSPool)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dnsPools[cp.Name] = cp
}

// DeleteDNSPool removes a DNS pool by name.
func (s *Store) DeleteDNSPool(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.dnsPools, name)
}

// GetDNSToken returns a scoped DDNS/ACME token by ID.
func (s *Store) GetDNSToken(id string) (*pb.DNSToken, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.dnsTokens[id]
	if !ok || t == nil {
		return nil, false
	}
	return proto.Clone(t).(*pb.DNSToken), true
}

// GetDNSTokenByHash looks up a DNSToken by its SHA-256 hex token hash.
func (s *Store) GetDNSTokenByHash(tokenHash string) (*pb.DNSToken, bool) {
	if tokenHash == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.dnsTokens {
		if t != nil && t.TokenHash == tokenHash {
			return proto.Clone(t).(*pb.DNSToken), true
		}
	}
	return nil, false
}

// GetDNSTokenByTSIGName looks up a DNSToken by its RFC 2136 TSIG key name
// (case-insensitive, ignoring trailing dot).
func (s *Store) GetDNSTokenByTSIGName(keyName string) (*pb.DNSToken, bool) {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(keyName), "."))
	if norm == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.dnsTokens {
		if t != nil && t.TsigKeyName != "" &&
			strings.ToLower(strings.TrimSuffix(strings.TrimSpace(t.TsigKeyName), ".")) == norm {
			return proto.Clone(t).(*pb.DNSToken), true
		}
	}
	return nil, false
}

// ListDNSTokens returns all DNSTokens sorted by Zone, Name, ID.
func (s *Store) ListDNSTokens() []*pb.DNSToken {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.DNSToken, 0, len(s.dnsTokens))
	for _, t := range s.dnsTokens {
		if t != nil {
			result = append(result, proto.Clone(t).(*pb.DNSToken))
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Zone != result[j].Zone {
			return result[i].Zone < result[j].Zone
		}
		if result[i].Name != result[j].Name {
			return result[i].Name < result[j].Name
		}
		return result[i].Id < result[j].Id
	})
	return result
}

// ListDNSTokensForZone returns all DNSTokens belonging to zone, sorted by Name, ID.
func (s *Store) ListDNSTokensForZone(zone string) []*pb.DNSToken {
	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.DNSToken, 0)
	for _, t := range s.dnsTokens {
		if t != nil && strings.ToLower(strings.TrimSuffix(strings.TrimSpace(t.Zone), ".")) == normZone {
			result = append(result, proto.Clone(t).(*pb.DNSToken))
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name != result[j].Name {
			return result[i].Name < result[j].Name
		}
		return result[i].Id < result[j].Id
	})
	return result
}

// SetDNSToken stores or updates a DNSToken.
func (s *Store) SetDNSToken(t *pb.DNSToken) {
	if t == nil || t.Id == "" {
		return
	}
	cp := proto.Clone(t).(*pb.DNSToken)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dnsTokens[cp.Id] = cp
}

// DeleteDNSToken removes a DNSToken by ID.
func (s *Store) DeleteDNSToken(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.dnsTokens, id)
}

// --- SovereigntyPolicyGroup CRUD ---

// GetSovereigntyGroup returns a cloned SovereigntyPolicyGroup by ID.
func (s *Store) GetSovereigntyGroup(id string) (*pb.SovereigntyPolicyGroup, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.sovereigntyGroups[id]
	if !ok || g == nil {
		return nil, false
	}
	return proto.Clone(g).(*pb.SovereigntyPolicyGroup), true
}

// ListSovereigntyGroups returns all SovereigntyPolicyGroups sorted by ID.
func (s *Store) ListSovereigntyGroups() []*pb.SovereigntyPolicyGroup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.SovereigntyPolicyGroup, 0, len(s.sovereigntyGroups))
	for _, g := range s.sovereigntyGroups {
		if g != nil {
			result = append(result, proto.Clone(g).(*pb.SovereigntyPolicyGroup))
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Id < result[j].Id
	})
	return result
}

// SetSovereigntyGroup stores or updates a SovereigntyPolicyGroup.
func (s *Store) SetSovereigntyGroup(g *pb.SovereigntyPolicyGroup) {
	if g == nil || g.Id == "" {
		return
	}
	cp := proto.Clone(g).(*pb.SovereigntyPolicyGroup)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sovereigntyGroups[cp.Id] = cp
}

// DeleteSovereigntyGroup removes a SovereigntyPolicyGroup by ID.
func (s *Store) DeleteSovereigntyGroup(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sovereigntyGroups, id)
}

// --- OnionServiceConfig CRUD ---

// GetOnionService returns a cloned OnionServiceConfig by ID.
func (s *Store) GetOnionService(id string) (*pb.OnionServiceConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	svc, ok := s.onionServices[id]
	if !ok || svc == nil {
		return nil, false
	}
	return proto.Clone(svc).(*pb.OnionServiceConfig), true
}

// GetOnionServiceByAddress returns a cloned OnionServiceConfig matching onionAddress (case-insensitive).
func (s *Store) GetOnionServiceByAddress(addr string) (*pb.OnionServiceConfig, bool) {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(addr), "."))
	if norm == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, svc := range s.onionServices {
		if svc != nil && strings.ToLower(strings.TrimSuffix(strings.TrimSpace(svc.OnionAddress), ".")) == norm {
			return proto.Clone(svc).(*pb.OnionServiceConfig), true
		}
	}
	return nil, false
}

// ListOnionServices returns all OnionServiceConfigs sorted by ID.
func (s *Store) ListOnionServices() []*pb.OnionServiceConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.OnionServiceConfig, 0, len(s.onionServices))
	for _, svc := range s.onionServices {
		if svc != nil {
			result = append(result, proto.Clone(svc).(*pb.OnionServiceConfig))
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Id < result[j].Id
	})
	return result
}

// SetOnionService stores or updates an OnionServiceConfig.
func (s *Store) SetOnionService(svc *pb.OnionServiceConfig) {
	if svc == nil || svc.Id == "" {
		return
	}
	cp := proto.Clone(svc).(*pb.OnionServiceConfig)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onionServices[cp.Id] = cp
}

// DeleteOnionService removes an OnionServiceConfig by ID.
func (s *Store) DeleteOnionService(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.onionServices, id)
}

func haloUserKey(realmID, userID string) string {
	return realmID + "/" + userID
}

func haloTokenKey(realmID, tokenHash string) string {
	return realmID + "/" + tokenHash
}

func haloOIDCClientKey(realmID, clientID string) string {
	return realmID + "/" + clientID
}

func haloWebhookKey(realmID, webhookID string) string {
	return realmID + "/" + webhookID
}

// --- HaloRealm CRUD ---

// GetHaloRealm returns a cloned HaloRealm by ID.
func (s *Store) GetHaloRealm(id string) (*pb.HaloRealm, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.haloRealms[id]
	if !ok || r == nil {
		return nil, false
	}
	return proto.Clone(r).(*pb.HaloRealm), true
}

// ListHaloRealms returns all HaloRealms sorted by ID.
func (s *Store) ListHaloRealms() []*pb.HaloRealm {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.HaloRealm, 0, len(s.haloRealms))
	for _, r := range s.haloRealms {
		if r != nil {
			result = append(result, proto.Clone(r).(*pb.HaloRealm))
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Id < result[j].Id
	})
	return result
}

// SetHaloRealm stores or updates a HaloRealm.
func (s *Store) SetHaloRealm(realm *pb.HaloRealm) {
	if realm == nil || realm.Id == "" {
		return
	}
	cp := proto.Clone(realm).(*pb.HaloRealm)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haloRealms[cp.Id] = cp
}

// DeleteHaloRealm removes a HaloRealm by ID and cascades deletion of its OIDC clients and webhooks.
func (s *Store) DeleteHaloRealm(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.haloRealms, id)
	s.deleteHaloOIDCClientsForRealmLocked(id)
	s.deleteHaloWebhooksForRealmLocked(id)
}

// --- HaloOIDCClient CRUD ---

// GetHaloOIDCClient returns a cloned HaloOIDCClient by (realmID, clientID).
func (s *Store) GetHaloOIDCClient(realmID, clientID string) (*pb.HaloOIDCClient, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.haloOIDCClients[haloOIDCClientKey(realmID, clientID)]
	if !ok || c == nil {
		return nil, false
	}
	return proto.Clone(c).(*pb.HaloOIDCClient), true
}

// ListHaloOIDCClients returns cloned HaloOIDCClients for realmID (or all realms if realmID is empty),
// sorted by RealmId then ClientId.
func (s *Store) ListHaloOIDCClients(realmID string) []*pb.HaloOIDCClient {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.HaloOIDCClient, 0, len(s.haloOIDCClients))
	for _, c := range s.haloOIDCClients {
		if c == nil {
			continue
		}
		if realmID != "" && c.RealmId != realmID {
			continue
		}
		result = append(result, proto.Clone(c).(*pb.HaloOIDCClient))
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].RealmId != result[j].RealmId {
			return result[i].RealmId < result[j].RealmId
		}
		return result[i].ClientId < result[j].ClientId
	})
	return result
}

// SetHaloOIDCClient stores or updates a HaloOIDCClient keyed by realm_id/client_id.
func (s *Store) SetHaloOIDCClient(c *pb.HaloOIDCClient) {
	if c == nil || c.RealmId == "" || c.ClientId == "" {
		return
	}
	cp := proto.Clone(c).(*pb.HaloOIDCClient)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haloOIDCClients[haloOIDCClientKey(cp.RealmId, cp.ClientId)] = cp
}

// DeleteHaloOIDCClient removes a HaloOIDCClient by (realmID, clientID).
func (s *Store) DeleteHaloOIDCClient(realmID, clientID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.haloOIDCClients, haloOIDCClientKey(realmID, clientID))
}

// DeleteHaloOIDCClientsForRealm removes all HaloOIDCClients belonging to realmID.
func (s *Store) DeleteHaloOIDCClientsForRealm(realmID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteHaloOIDCClientsForRealmLocked(realmID)
}

func (s *Store) deleteHaloOIDCClientsForRealmLocked(realmID string) {
	if realmID == "" {
		return
	}
	for k, c := range s.haloOIDCClients {
		if c == nil || c.RealmId == realmID {
			delete(s.haloOIDCClients, k)
		}
	}
}

// --- HaloWebhook CRUD ---

// GetHaloWebhook returns a cloned HaloWebhook by (realmID, webhookID).
func (s *Store) GetHaloWebhook(realmID, webhookID string) (*pb.HaloWebhook, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	w, ok := s.haloWebhooks[haloWebhookKey(realmID, webhookID)]
	if !ok || w == nil {
		return nil, false
	}
	return proto.Clone(w).(*pb.HaloWebhook), true
}

// ListHaloWebhooks returns cloned HaloWebhooks for realmID (or all realms if realmID is empty),
// sorted by RealmId then Id.
func (s *Store) ListHaloWebhooks(realmID string) []*pb.HaloWebhook {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.HaloWebhook, 0, len(s.haloWebhooks))
	for _, w := range s.haloWebhooks {
		if w == nil {
			continue
		}
		if realmID != "" && w.RealmId != realmID {
			continue
		}
		result = append(result, proto.Clone(w).(*pb.HaloWebhook))
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].RealmId != result[j].RealmId {
			return result[i].RealmId < result[j].RealmId
		}
		return result[i].Id < result[j].Id
	})
	return result
}

// SetHaloWebhook stores or updates a HaloWebhook keyed by realm_id/id.
func (s *Store) SetHaloWebhook(w *pb.HaloWebhook) {
	if w == nil || w.RealmId == "" || w.Id == "" {
		return
	}
	cp := proto.Clone(w).(*pb.HaloWebhook)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haloWebhooks[haloWebhookKey(cp.RealmId, cp.Id)] = cp
}

// DeleteHaloWebhook removes a HaloWebhook by (realmID, webhookID).
func (s *Store) DeleteHaloWebhook(realmID, webhookID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.haloWebhooks, haloWebhookKey(realmID, webhookID))
}

func (s *Store) deleteHaloWebhooksForRealmLocked(realmID string) {
	if realmID == "" {
		return
	}
	for k, w := range s.haloWebhooks {
		if w == nil || w.RealmId == realmID {
			delete(s.haloWebhooks, k)
		}
	}
}

// --- HaloUserRecord CRUD ---

// GetHaloUserRecord returns a cloned HaloUserRecord by (realmID, userID).
func (s *Store) GetHaloUserRecord(realmID, userID string) (*pb.HaloUserRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.haloUsers[haloUserKey(realmID, userID)]
	if !ok || u == nil {
		return nil, false
	}
	return proto.Clone(u).(*pb.HaloUserRecord), true
}

// GetHaloUserRecordByUsername returns a cloned HaloUserRecord matching username (case-insensitive) within realmID.
func (s *Store) GetHaloUserRecordByUsername(realmID, username string) (*pb.HaloUserRecord, bool) {
	norm := strings.ToLower(strings.TrimSpace(username))
	if realmID == "" || norm == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.haloUsers {
		if u != nil && u.RealmId == realmID && strings.ToLower(strings.TrimSpace(u.Username)) == norm {
			return proto.Clone(u).(*pb.HaloUserRecord), true
		}
	}
	return nil, false
}

// GetHaloUserRecordByEmail returns a cloned HaloUserRecord matching email (case-insensitive) within realmID.
func (s *Store) GetHaloUserRecordByEmail(realmID, email string) (*pb.HaloUserRecord, bool) {
	norm := strings.ToLower(strings.TrimSpace(email))
	if realmID == "" || norm == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.haloUsers {
		if u != nil && u.RealmId == realmID && strings.ToLower(strings.TrimSpace(u.Email)) == norm {
			return proto.Clone(u).(*pb.HaloUserRecord), true
		}
	}
	return nil, false
}

// GetHaloUserRecordByPasskeyID returns a cloned HaloUserRecord within realmID owning passkey credID.
func (s *Store) GetHaloUserRecordByPasskeyID(realmID, credID string) (*pb.HaloUserRecord, bool) {
	if realmID == "" || credID == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.haloUsers {
		if u == nil || u.RealmId != realmID {
			continue
		}
		for _, pk := range u.Passkeys {
			if pk != nil && pk.Id == credID {
				return proto.Clone(u).(*pb.HaloUserRecord), true
			}
		}
	}
	return nil, false
}

// ListHaloUserRecords returns cloned HaloUserRecords for realmID (or all realms if realmID is empty),
// sorted by realm_id then user id.
func (s *Store) ListHaloUserRecords(realmID string) []*pb.HaloUserRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.HaloUserRecord, 0, len(s.haloUsers))
	for _, u := range s.haloUsers {
		if u == nil {
			continue
		}
		if realmID != "" && u.RealmId != realmID {
			continue
		}
		result = append(result, proto.Clone(u).(*pb.HaloUserRecord))
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].RealmId != result[j].RealmId {
			return result[i].RealmId < result[j].RealmId
		}
		return result[i].Id < result[j].Id
	})
	return result
}

// SetHaloUserRecord stores or updates a HaloUserRecord keyed by realm_id/id.
func (s *Store) SetHaloUserRecord(u *pb.HaloUserRecord) {
	if u == nil || u.RealmId == "" || u.Id == "" {
		return
	}
	cp := proto.Clone(u).(*pb.HaloUserRecord)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haloUsers[haloUserKey(cp.RealmId, cp.Id)] = cp
}

// DeleteHaloUserRecord removes a HaloUserRecord by (realmID, userID).
func (s *Store) DeleteHaloUserRecord(realmID, userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.haloUsers, haloUserKey(realmID, userID))
}

// --- HaloTokenRecord CRUD ---

// GetHaloToken returns a cloned HaloTokenRecord by (realmID, tokenHash).
func (s *Store) GetHaloToken(realmID, tokenHash string) (*pb.HaloTokenRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tok, ok := s.haloTokens[haloTokenKey(realmID, tokenHash)]
	if !ok || tok == nil {
		return nil, false
	}
	return proto.Clone(tok).(*pb.HaloTokenRecord), true
}

// ListHaloTokens returns cloned HaloTokenRecords for realmID (or all realms if realmID is empty),
// sorted by realm_id, created_at_unix, then token_hash.
func (s *Store) ListHaloTokens(realmID string) []*pb.HaloTokenRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.HaloTokenRecord, 0, len(s.haloTokens))
	for _, tok := range s.haloTokens {
		if tok == nil {
			continue
		}
		if realmID != "" && tok.RealmId != realmID {
			continue
		}
		result = append(result, proto.Clone(tok).(*pb.HaloTokenRecord))
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].RealmId != result[j].RealmId {
			return result[i].RealmId < result[j].RealmId
		}
		if result[i].CreatedAtUnix != result[j].CreatedAtUnix {
			return result[i].CreatedAtUnix < result[j].CreatedAtUnix
		}
		return result[i].TokenHash < result[j].TokenHash
	})
	return result
}

// SetHaloToken stores or updates a HaloTokenRecord keyed by realm_id/token_hash.
func (s *Store) SetHaloToken(tok *pb.HaloTokenRecord) {
	if tok == nil || tok.RealmId == "" || tok.TokenHash == "" {
		return
	}
	cp := proto.Clone(tok).(*pb.HaloTokenRecord)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haloTokens[haloTokenKey(cp.RealmId, cp.TokenHash)] = cp
}

// DeleteHaloToken removes a HaloTokenRecord by (realmID, tokenHash).
func (s *Store) DeleteHaloToken(realmID, tokenHash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.haloTokens, haloTokenKey(realmID, tokenHash))
}

// DeleteExpiredHaloTokens removes all HaloTokenRecords with ExpiresAtUnix > 0 and <= nowUnix.
func (s *Store) DeleteExpiredHaloTokens(nowUnix int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for k, tok := range s.haloTokens {
		if tok == nil || (tok.ExpiresAtUnix > 0 && tok.ExpiresAtUnix <= nowUnix) {
			delete(s.haloTokens, k)
			removed++
		}
	}
	return removed
}

// --- HaloEmailProvider CRUD ---

// GetHaloEmailProvider returns a cloned HaloEmailProvider by ID.
func (s *Store) GetHaloEmailProvider(id string) (*pb.HaloEmailProvider, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.haloEmailProviders[id]
	if !ok || p == nil {
		return nil, false
	}
	return proto.Clone(p).(*pb.HaloEmailProvider), true
}

// ListHaloEmailProviders returns all HaloEmailProviders sorted by ID.
func (s *Store) ListHaloEmailProviders() []*pb.HaloEmailProvider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*pb.HaloEmailProvider, 0, len(s.haloEmailProviders))
	for _, p := range s.haloEmailProviders {
		if p != nil {
			result = append(result, proto.Clone(p).(*pb.HaloEmailProvider))
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Id < result[j].Id
	})
	return result
}

// SetHaloEmailProvider stores or updates a HaloEmailProvider.
func (s *Store) SetHaloEmailProvider(p *pb.HaloEmailProvider) {
	if p == nil || p.Id == "" {
		return
	}
	cp := proto.Clone(p).(*pb.HaloEmailProvider)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haloEmailProviders[cp.Id] = cp
}

// DeleteHaloEmailProvider removes a HaloEmailProvider by ID.
func (s *Store) DeleteHaloEmailProvider(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.haloEmailProviders, id)
}

// --- ShieldPrivacyPassIssuer CRUD ---

// GetShieldPPIssuer returns a cloned ShieldPrivacyPassIssuer, or nil if unset.
func (s *Store) GetShieldPPIssuer() *pb.ShieldPrivacyPassIssuer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.shieldPPIssuer == nil {
		return nil
	}
	return proto.Clone(s.shieldPPIssuer).(*pb.ShieldPrivacyPassIssuer)
}

// SetShieldPPIssuer stores or clears the cluster ShieldPrivacyPassIssuer.
func (s *Store) SetShieldPPIssuer(issuer *pb.ShieldPrivacyPassIssuer) {
	var cp *pb.ShieldPrivacyPassIssuer
	if issuer != nil {
		cp = proto.Clone(issuer).(*pb.ShieldPrivacyPassIssuer)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shieldPPIssuer = cp
}

// --- ManagedCA CRUD (Flaron Origin CA & Edge->Origin mTLS CAs) ---

// GetManagedCA returns a cloned ManagedCA by ID ("origin_ca", "mtls_cluster", or "mtls_origin:<name>").
func (s *Store) GetManagedCA(id string) (*pb.ManagedCA, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ca, ok := s.managedCAs[id]
	if !ok || ca == nil {
		return nil, false
	}
	return proto.Clone(ca).(*pb.ManagedCA), true
}

// ListManagedCAs returns all ManagedCA records sorted by ID.
func (s *Store) ListManagedCAs() []*pb.ManagedCA {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*pb.ManagedCA, 0, len(s.managedCAs))
	for _, ca := range s.managedCAs {
		if ca != nil {
			out = append(out, proto.Clone(ca).(*pb.ManagedCA))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

// SetManagedCA stores or updates a ManagedCA.
func (s *Store) SetManagedCA(ca *pb.ManagedCA) {
	if ca == nil || ca.Id == "" {
		return
	}
	cp := proto.Clone(ca).(*pb.ManagedCA)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.managedCAs[cp.Id] = cp
}

// DeleteManagedCA deletes a ManagedCA by ID.
func (s *Store) DeleteManagedCA(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.managedCAs, id)
}

// --- OriginACMEEAB CRUD ---

// GetOriginACMEEAB returns a cloned OriginACMEEAB by key ID (kid).
func (s *Store) GetOriginACMEEAB(kid string) (*pb.OriginACMEEAB, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	eab, ok := s.originACMEEABs[kid]
	if !ok || eab == nil {
		return nil, false
	}
	return proto.Clone(eab).(*pb.OriginACMEEAB), true
}

// ListOriginACMEEABs returns all EAB records (optionally filtered by originName), sorted by kid.
func (s *Store) ListOriginACMEEABs(originName string) []*pb.OriginACMEEAB {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*pb.OriginACMEEAB, 0, len(s.originACMEEABs))
	for _, eab := range s.originACMEEABs {
		if eab == nil {
			continue
		}
		if originName != "" && eab.OriginName != originName {
			continue
		}
		out = append(out, proto.Clone(eab).(*pb.OriginACMEEAB))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kid < out[j].Kid })
	return out
}

// SetOriginACMEEAB stores or updates an OriginACMEEAB.
func (s *Store) SetOriginACMEEAB(eab *pb.OriginACMEEAB) {
	if eab == nil || eab.Kid == "" {
		return
	}
	cp := proto.Clone(eab).(*pb.OriginACMEEAB)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.originACMEEABs[cp.Kid] = cp
}

// DeleteOriginACMEEAB removes an OriginACMEEAB by kid.
func (s *Store) DeleteOriginACMEEAB(kid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.originACMEEABs, kid)
}

// --- OriginTunnelToken CRUD ---

// GetOriginTunnelToken returns a cloned OriginTunnelToken by ID.
func (s *Store) GetOriginTunnelToken(id string) (*pb.OriginTunnelToken, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tok, ok := s.originTunnelTokens[id]
	if !ok || tok == nil {
		return nil, false
	}
	return proto.Clone(tok).(*pb.OriginTunnelToken), true
}

// ListOriginTunnelTokens returns all tunnel tokens (optionally filtered by originName), sorted by ID.
func (s *Store) ListOriginTunnelTokens(originName string) []*pb.OriginTunnelToken {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*pb.OriginTunnelToken, 0, len(s.originTunnelTokens))
	for _, tok := range s.originTunnelTokens {
		if tok == nil {
			continue
		}
		if originName != "" && tok.OriginName != originName {
			continue
		}
		out = append(out, proto.Clone(tok).(*pb.OriginTunnelToken))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

// SetOriginTunnelToken stores or updates an OriginTunnelToken.
func (s *Store) SetOriginTunnelToken(tok *pb.OriginTunnelToken) {
	if tok == nil || tok.Id == "" {
		return
	}
	cp := proto.Clone(tok).(*pb.OriginTunnelToken)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.originTunnelTokens[cp.Id] = cp
}

// DeleteOriginTunnelToken removes an OriginTunnelToken by ID.
func (s *Store) DeleteOriginTunnelToken(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.originTunnelTokens, id)
}

// --- ShieldProfile CRUD ---

// GetShieldProfile returns a cloned ShieldProfile by ID.
func (s *Store) GetShieldProfile(id string) (*pb.ShieldProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.shieldProfiles[id]
	if !ok || p == nil {
		return nil, false
	}
	return proto.Clone(p).(*pb.ShieldProfile), true
}

// ListShieldProfiles returns all ShieldProfiles sorted by ID.
func (s *Store) ListShieldProfiles() []*pb.ShieldProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*pb.ShieldProfile, 0, len(s.shieldProfiles))
	for _, p := range s.shieldProfiles {
		if p == nil {
			continue
		}
		out = append(out, proto.Clone(p).(*pb.ShieldProfile))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

// SetShieldProfile stores or updates a ShieldProfile.
func (s *Store) SetShieldProfile(p *pb.ShieldProfile) {
	if p == nil || p.Id == "" {
		return
	}
	cp := proto.Clone(p).(*pb.ShieldProfile)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shieldProfiles[cp.Id] = cp
}

// DeleteShieldProfile removes a ShieldProfile by ID.
func (s *Store) DeleteShieldProfile(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.shieldProfiles, id)
}

// --- ACME HTTP-01 Edge Challenges ---

const (
	maxACMEHTTP01Challenges    = 1024
	maxACMEHTTP01PerDomain     = 8
	defaultACMEHTTP01TTLSecond = int64(10 * 60)
	maxACMEHTTP01TTLSecond     = int64(15 * 60)
)

func acmeHTTP01Key(domain, token string) string {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	return d + "/" + token
}

func isValidStoreACMEHTTP01Token(tok string) bool {
	if len(tok) < 16 || len(tok) > 128 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isValidStoreACMEHTTP01KeyAuth(token, keyAuth string) bool {
	prefix := token + "."
	if !strings.HasPrefix(keyAuth, prefix) {
		return false
	}
	thumb := strings.TrimPrefix(keyAuth, prefix)
	if len(thumb) < 32 || len(thumb) > 128 {
		return false
	}
	for i := 0; i < len(thumb); i++ {
		c := thumb[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func clampACMEHTTP01Expiry(expiresAt, nowUnix int64) int64 {
	if expiresAt <= 0 {
		return nowUnix + defaultACMEHTTP01TTLSecond
	}
	maxExp := nowUnix + maxACMEHTTP01TTLSecond
	if expiresAt > maxExp {
		return maxExp
	}
	return expiresAt
}

func (s *Store) pruneExpiredACMEHTTP01Locked(nowUnix int64) {
	for k, v := range s.acmeHTTP01Challenges {
		if v == nil || v.ExpiresAt <= 0 || v.ExpiresAt <= nowUnix {
			delete(s.acmeHTTP01Challenges, k)
		}
	}
}

func (s *Store) evictEarliestACMEHTTP01Locked(domainFilter string) {
	var evictKey string
	var evictExp int64
	for k, v := range s.acmeHTTP01Challenges {
		if domainFilter != "" && (v == nil || v.Domain != domainFilter) {
			continue
		}
		exp := int64(0)
		if v != nil {
			exp = v.ExpiresAt
		}
		if evictKey == "" || exp < evictExp || (exp == evictExp && k < evictKey) {
			evictKey = k
			evictExp = exp
		}
	}
	if evictKey != "" {
		delete(s.acmeHTTP01Challenges, evictKey)
	}
}

func (s *Store) countACMEHTTP01ForDomainLocked(domain string) int {
	n := 0
	for _, v := range s.acmeHTTP01Challenges {
		if v != nil && v.Domain == domain {
			n++
		}
	}
	return n
}

// SetACMEHTTP01Challenge stores an active edge ACME HTTP-01 challenge, pruning
// expired entries, clamping TTL to at most 15 minutes, and bounding both
// per-domain (8) and total (1024) entries by evicting the earliest-expiring entry.
func (s *Store) SetACMEHTTP01Challenge(c *pb.ACMEHTTP01Challenge) {
	if c == nil {
		return
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Domain), "."))
	if domain == "" || strings.HasPrefix(domain, "*.") || !isValidStoreACMEHTTP01Token(c.Token) || !isValidStoreACMEHTTP01KeyAuth(c.Token, c.KeyAuth) {
		return
	}
	nowUnix := time.Now().Unix()
	if c.ExpiresAt > 0 && c.ExpiresAt <= nowUnix {
		return
	}
	cp := proto.Clone(c).(*pb.ACMEHTTP01Challenge)
	cp.Domain = domain
	cp.ExpiresAt = clampACMEHTTP01Expiry(cp.ExpiresAt, nowUnix)

	key := acmeHTTP01Key(domain, cp.Token)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.acmeHTTP01Challenges == nil {
		s.acmeHTTP01Challenges = make(map[string]*pb.ACMEHTTP01Challenge)
	}
	s.pruneExpiredACMEHTTP01Locked(nowUnix)
	if _, exists := s.acmeHTTP01Challenges[key]; !exists {
		for s.countACMEHTTP01ForDomainLocked(domain) >= maxACMEHTTP01PerDomain {
			s.evictEarliestACMEHTTP01Locked(domain)
		}
		for len(s.acmeHTTP01Challenges) >= maxACMEHTTP01Challenges {
			s.evictEarliestACMEHTTP01Locked("")
		}
	}
	s.acmeHTTP01Challenges[key] = cp
}

// DeleteACMEHTTP01Challenge removes an edge ACME HTTP-01 challenge and prunes expired entries.
func (s *Store) DeleteACMEHTTP01Challenge(domain, token string) {
	key := acmeHTTP01Key(domain, token)
	nowUnix := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.acmeHTTP01Challenges, key)
	s.pruneExpiredACMEHTTP01Locked(nowUnix)
}

// GetACMEHTTP01Challenge returns the key authorization for an active, non-expired
// edge ACME HTTP-01 challenge.
func (s *Store) GetACMEHTTP01Challenge(domain, token string) (string, bool) {
	if domain == "" || token == "" {
		return "", false
	}
	key := acmeHTTP01Key(domain, token)
	nowUnix := time.Now().Unix()
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.acmeHTTP01Challenges[key]
	if !ok || c == nil {
		return "", false
	}
	if c.ExpiresAt <= 0 || nowUnix >= c.ExpiresAt {
		return "", false
	}
	return c.KeyAuth, true
}
