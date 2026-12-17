package admin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"
)

var (
	dnsPoolNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// DNSSecondarySyncer triggers an immediate inbound AXFR/IXFR sync for a secondary zone.
type DNSSecondarySyncer interface {
	SyncZone(ctx context.Context, zone string) (serial uint32, recordCount int, err error)
}

// DNSPoolEndpointHealthDTO reports live health status of a single pool endpoint.
type DNSPoolEndpointHealthDTO struct {
	ID          string `json:"id"`
	Address     string `json:"address"`
	Healthy     bool   `json:"healthy"`
	LatencyMS   int64  `json:"latency_ms,omitempty"`
	LastChecked string `json:"last_checked,omitempty"`
	LastError   string `json:"last_error,omitempty"`
}

// DNSPoolHealthDTO summarizes live endpoint health for a DNS pool.
type DNSPoolHealthDTO struct {
	HealthyCount int                        `json:"healthy_count"`
	TotalCount   int                        `json:"total_count"`
	Endpoints    []DNSPoolEndpointHealthDTO `json:"endpoints"`
}

// DNSPoolHealthProvider reads live health-check status for DNS pools.
type DNSPoolHealthProvider interface {
	PoolHealth(name string) DNSPoolHealthDTO
}

// DNSRRLStats holds aggregated or per-node DNS Response Rate Limiting counters.
type DNSRRLStats struct {
	Dropped int64 `json:"dropped"`
	Slipped int64 `json:"slipped"`
	Allowed int64 `json:"allowed"`
}

// DNSRRLNodeStats holds DNS RRL stats reported by a single edge node.
type DNSRRLNodeStats struct {
	NodeID  string `json:"node_id"`
	Enabled bool   `json:"enabled"`
	Dropped int64  `json:"dropped"`
	Slipped int64  `json:"slipped"`
	Allowed int64  `json:"allowed"`
	Error   string `json:"error,omitempty"`
}

// DNSRRLPeerError reports a non-fatal per-node failure during RRL stats fan-out.
type DNSRRLPeerError struct {
	NodeID string `json:"node_id"`
	Error  string `json:"error"`
}

// DNSRRLStatsResponse is the JSON output for GET /api/v1/dns/rrl/stats.
type DNSRRLStatsResponse struct {
	Node       string            `json:"node"`
	Totals     DNSRRLStats       `json:"totals"`
	Nodes      []DNSRRLNodeStats `json:"nodes,omitempty"`
	PeerErrors []DNSRRLPeerError `json:"peer_errors,omitempty"`
}

// DNSRRLFanout queries DNS RRL counters across the local node and cluster peers.
type DNSRRLFanout interface {
	QueryDNSRRLStats(ctx context.Context, node string) ([]DNSRRLNodeStats, []DNSRRLPeerError)
}

// --- Manual Inbound Secondary Sync ---

func (h *Handler) handleSyncZone(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	zoneName := r.PathValue("zone")
	z, ok := h.store.GetDNSZone(zoneName)
	if !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}
	if z.Secondary == nil || !z.Secondary.Enabled {
		writeError(w, http.StatusBadRequest, "zone is not configured as an inbound secondary")
		return
	}
	if h.dnsSecondarySyncer == nil {
		writeError(w, http.StatusNotImplemented, "secondary zone syncer is not configured")
		return
	}
	serial, count, err := h.dnsSecondarySyncer.SyncZone(r.Context(), zoneName)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("zone sync failed: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "synced",
		"zone":         zoneName,
		"serial":       serial,
		"record_count": count,
	})
}

// --- Online DNSSEC ---

type DNSSECDSRecordDTO struct {
	KeyTag     uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
	RR         string `json:"rr"`
}

type ZoneDNSSECResponse struct {
	Zone         string              `json:"zone"`
	Enabled      bool                `json:"enabled"`
	Algorithm    string              `json:"algorithm"`
	NSEC3Enabled bool                `json:"nsec3_enabled"`
	KSKKeyTag    uint32              `json:"ksk_key_tag,omitempty"`
	ZSKKeyTag    uint32              `json:"zsk_key_tag,omitempty"`
	KSKDNSKEY    string              `json:"ksk_dnskey,omitempty"`
	ZSKDNSKEY    string              `json:"zsk_dnskey,omitempty"`
	DSRecords    []DNSSECDSRecordDTO `json:"ds_records,omitempty"`
	RotatedAt    string              `json:"rotated_at,omitempty"`
}

type UpdateZoneDNSSECRequest struct {
	Enabled      bool   `json:"enabled"`
	Algorithm    string `json:"algorithm,omitempty"`
	NSEC3Enabled *bool  `json:"nsec3_enabled,omitempty"`
}

type RolloverZoneDNSSECRequest struct {
	KeyType   string `json:"key_type,omitempty"` // "zsk" | "ksk" | "both"
	Algorithm string `json:"algorithm,omitempty"`
}

func normalizeDNSSECAlgorithm(alg string) (string, uint8, error) {
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "", "ECDSAP256SHA256", "13":
		return "ECDSAP256SHA256", dns.ECDSAP256SHA256, nil
	case "ED25519", "15":
		return "ED25519", dns.ED25519, nil
	default:
		return "", 0, fmt.Errorf("algorithm must be ECDSAP256SHA256 or ED25519 (got %q)", alg)
	}
}

func generateDNSSECKeyPair(zoneName string, algCode uint8, isKSK bool) (dnskeyRR string, keyTag uint32, privPEM []byte, err error) {
	flags := uint16(256)
	if isKSK {
		flags = 257
	}
	rr := &dns.DNSKEY{
		Hdr: dns.RR_Header{
			Name:   dns.Fqdn(zoneName),
			Rrtype: dns.TypeDNSKEY,
			Class:  dns.ClassINET,
			Ttl:    3600,
		},
		Flags:     flags,
		Protocol:  3,
		Algorithm: algCode,
	}

	var priv crypto.Signer
	switch algCode {
	case dns.ECDSAP256SHA256:
		key, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return "", 0, nil, genErr
		}
		priv = key
		pubBytes := make([]byte, 64)
		key.X.FillBytes(pubBytes[:32])
		key.Y.FillBytes(pubBytes[32:])
		rr.PublicKey = base64.StdEncoding.EncodeToString(pubBytes)
	case dns.ED25519:
		pub, key, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return "", 0, nil, genErr
		}
		priv = key
		rr.PublicKey = base64.StdEncoding.EncodeToString(pub)
	default:
		return "", 0, nil, fmt.Errorf("unsupported DNSSEC algorithm %d", algCode)
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", 0, nil, fmt.Errorf("marshal private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return rr.String(), uint32(rr.KeyTag()), pemBytes, nil
}

func generateNSEC3Salt() []byte {
	salt := make([]byte, 8)
	_, _ = rand.Read(salt)
	return salt
}

func computeDSRecords(kskDNSKEY string) []DNSSECDSRecordDTO {
	if strings.TrimSpace(kskDNSKEY) == "" {
		return nil
	}
	parsed, err := dns.NewRR(kskDNSKEY)
	if err != nil {
		return nil
	}
	dk, ok := parsed.(*dns.DNSKEY)
	if !ok {
		return nil
	}
	ds := dk.ToDS(dns.SHA256)
	if ds == nil {
		return nil
	}
	return []DNSSECDSRecordDTO{
		{
			KeyTag:     ds.KeyTag,
			Algorithm:  ds.Algorithm,
			DigestType: ds.DigestType,
			Digest:     strings.ToUpper(ds.Digest),
			RR:         ds.String(),
		},
	}
}

func zoneDNSSECToResponse(zoneName string, cfg *pb.ZoneDNSSECConfig) ZoneDNSSECResponse {
	if cfg == nil {
		return ZoneDNSSECResponse{
			Zone:         zoneName,
			Enabled:      false,
			Algorithm:    "ECDSAP256SHA256",
			NSEC3Enabled: true,
		}
	}
	alg := cfg.Algorithm
	if alg == "" {
		alg = "ECDSAP256SHA256"
	}
	resp := ZoneDNSSECResponse{
		Zone:         zoneName,
		Enabled:      cfg.Enabled,
		Algorithm:    alg,
		NSEC3Enabled: cfg.Nsec3Enabled,
		KSKKeyTag:    cfg.KskKeyTag,
		ZSKKeyTag:    cfg.ZskKeyTag,
		KSKDNSKEY:    cfg.KskDnskey,
		ZSKDNSKEY:    cfg.ZskDnskey,
		DSRecords:    computeDSRecords(cfg.KskDnskey),
	}
	if cfg.RotatedAt > 0 {
		resp.RotatedAt = time.Unix(cfg.RotatedAt, 0).UTC().Format(time.RFC3339)
	}
	return resp
}

func (h *Handler) handleGetZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	zoneName := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zoneName) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}
	z, ok := h.store.GetDNSZone(zoneName)
	if !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}
	writeJSON(w, http.StatusOK, zoneDNSSECToResponse(zoneName, z.Dnssec))
}

func (h *Handler) handleUpdateZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	zoneName := r.PathValue("zone")
	existing, ok := h.store.GetDNSZone(zoneName)
	if !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}

	var req UpdateZoneDNSSECRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	algName, algCode, err := normalizeDNSSECAlgorithm(req.Algorithm)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated := proto.Clone(existing).(*pb.ZoneConfig)
	var sec *pb.ZoneDNSSECConfig
	if existing.Dnssec != nil {
		sec = proto.Clone(existing.Dnssec).(*pb.ZoneDNSSECConfig)
	} else {
		sec = &pb.ZoneDNSSECConfig{Nsec3Enabled: true}
	}

	if req.Algorithm == "" && sec.Algorithm != "" {
		algName, algCode, _ = normalizeDNSSECAlgorithm(sec.Algorithm)
	}
	algChanged := sec.Algorithm != "" && sec.Algorithm != algName

	sec.Enabled = req.Enabled
	sec.Algorithm = algName
	if req.NSEC3Enabled != nil {
		sec.Nsec3Enabled = *req.NSEC3Enabled
	}

	if sec.Enabled && (len(sec.KskPrivatePem) == 0 || len(sec.ZskPrivatePem) == 0 || algChanged) {
		kskRR, kskTag, kskPEM, err := generateDNSSECKeyPair(zoneName, algCode, true)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("generate KSK: %v", err))
			return
		}
		zskRR, zskTag, zskPEM, err := generateDNSSECKeyPair(zoneName, algCode, false)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("generate ZSK: %v", err))
			return
		}
		sec.KskDnskey = kskRR
		sec.KskKeyTag = kskTag
		sec.KskPrivatePem = kskPEM
		sec.ZskDnskey = zskRR
		sec.ZskKeyTag = zskTag
		sec.ZskPrivatePem = zskPEM
		sec.Nsec3Salt = generateNSEC3Salt()
		sec.RotatedAt = time.Now().UTC().Unix()
	}

	updated.Dnssec = sec
	updated.Serial = existing.Serial + 1
	if err := h.propose(pb.EntryType_DNS_ZONE_CHANGE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, zoneDNSSECToResponse(zoneName, sec))
}

func (h *Handler) handleRolloverZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	zoneName := r.PathValue("zone")
	existing, ok := h.store.GetDNSZone(zoneName)
	if !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}
	if existing.Dnssec == nil || !existing.Dnssec.Enabled {
		writeError(w, http.StatusBadRequest, "DNSSEC is not enabled for this zone")
		return
	}

	var req RolloverZoneDNSSECRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}

	keyType := strings.ToLower(strings.TrimSpace(req.KeyType))
	if keyType == "" {
		keyType = "zsk"
	}
	if keyType != "zsk" && keyType != "ksk" && keyType != "both" {
		writeError(w, http.StatusBadRequest, "key_type must be 'zsk', 'ksk', or 'both'")
		return
	}

	algInput := req.Algorithm
	if algInput == "" {
		algInput = existing.Dnssec.Algorithm
	}
	algName, algCode, err := normalizeDNSSECAlgorithm(algInput)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if algName != existing.Dnssec.Algorithm && keyType != "both" {
		keyType = "both"
	}

	updated := proto.Clone(existing).(*pb.ZoneConfig)
	sec := proto.Clone(existing.Dnssec).(*pb.ZoneDNSSECConfig)
	sec.Algorithm = algName

	if keyType == "ksk" || keyType == "both" {
		kskRR, kskTag, kskPEM, err := generateDNSSECKeyPair(zoneName, algCode, true)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("rollover KSK: %v", err))
			return
		}
		sec.KskDnskey = kskRR
		sec.KskKeyTag = kskTag
		sec.KskPrivatePem = kskPEM
	}
	if keyType == "zsk" || keyType == "both" {
		zskRR, zskTag, zskPEM, err := generateDNSSECKeyPair(zoneName, algCode, false)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("rollover ZSK: %v", err))
			return
		}
		sec.ZskDnskey = zskRR
		sec.ZskKeyTag = zskTag
		sec.ZskPrivatePem = zskPEM
	}
	sec.Nsec3Salt = generateNSEC3Salt()
	sec.RotatedAt = time.Now().UTC().Unix()

	updated.Dnssec = sec
	updated.Serial = existing.Serial + 1
	if err := h.propose(pb.EntryType_DNS_ZONE_CHANGE, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, zoneDNSSECToResponse(zoneName, sec))
}

// --- Failover & Weighted DNS Pools ---

type DNSPoolEndpointDTO struct {
	ID       string  `json:"id"`
	Address  string  `json:"address"`
	Weight   uint32  `json:"weight,omitempty"`
	Priority uint32  `json:"priority,omitempty"`
	Region   string  `json:"region,omitempty"`
	Lat      float64 `json:"lat,omitempty"`
	Lon      float64 `json:"lon,omitempty"`
	Enabled  bool    `json:"enabled"`
}

type DNSPoolHealthCheckDTO struct {
	Protocol         string `json:"protocol,omitempty"`
	Path             string `json:"path,omitempty"`
	Port             uint32 `json:"port,omitempty"`
	HostHeader       string `json:"host_header,omitempty"`
	ExpectedStatus   uint32 `json:"expected_status,omitempty"`
	IntervalSeconds  uint32 `json:"interval_seconds,omitempty"`
	TimeoutSeconds   uint32 `json:"timeout_seconds,omitempty"`
	FailureThreshold uint32 `json:"failure_threshold,omitempty"`
	TLSVerifyMode    string `json:"tls_verify_mode,omitempty"`
}

type DNSPoolResponse struct {
	Name              string                 `json:"name"`
	Description       string                 `json:"description,omitempty"`
	Strategy          string                 `json:"strategy"`
	Endpoints         []DNSPoolEndpointDTO   `json:"endpoints"`
	HealthCheck       *DNSPoolHealthCheckDTO `json:"health_check,omitempty"`
	FallbackAddresses []string               `json:"fallback_addresses,omitempty"`
	UsedBy            []string               `json:"used_by,omitempty"`
	Health            *DNSPoolHealthDTO      `json:"health,omitempty"`
	CreatedAt         string                 `json:"created_at,omitempty"`
	UpdatedAt         string                 `json:"updated_at,omitempty"`
}

type DNSPoolRequest struct {
	Name              string                 `json:"name"`
	Description       string                 `json:"description,omitempty"`
	Strategy          string                 `json:"strategy"`
	Endpoints         []DNSPoolEndpointDTO   `json:"endpoints"`
	HealthCheck       *DNSPoolHealthCheckDTO `json:"health_check,omitempty"`
	FallbackAddresses []string               `json:"fallback_addresses,omitempty"`
}

func formatDNSPoolStrategy(s pb.DNSPoolStrategy) string {
	switch s {
	case pb.DNSPoolStrategy_DNS_POOL_FAILOVER:
		return "FAILOVER"
	case pb.DNSPoolStrategy_DNS_POOL_GEO_PROXIMITY:
		return "GEO_PROXIMITY"
	default:
		return "WEIGHTED"
	}
}

func parseDNSPoolStrategy(s string) (pb.DNSPoolStrategy, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "WEIGHTED", "DNS_POOL_WEIGHTED":
		return pb.DNSPoolStrategy_DNS_POOL_WEIGHTED, nil
	case "FAILOVER", "DNS_POOL_FAILOVER":
		return pb.DNSPoolStrategy_DNS_POOL_FAILOVER, nil
	case "GEO_PROXIMITY", "DNS_POOL_GEO_PROXIMITY":
		return pb.DNSPoolStrategy_DNS_POOL_GEO_PROXIMITY, nil
	default:
		return pb.DNSPoolStrategy_DNS_POOL_STRATEGY_UNSPECIFIED, fmt.Errorf("strategy must be WEIGHTED, FAILOVER, or GEO_PROXIMITY (got %q)", s)
	}
}

func (h *Handler) recordsUsingDNSPool(poolName string) []string {
	var used []string
	for _, z := range h.store.ListDNSZones() {
		for _, rec := range h.store.GetAllDNSRecordsForZone(z.Zone) {
			if rec.Type == pb.DNSRecordType_POOL && rec.GetValue() == poolName {
				used = append(used, z.Zone+":"+rec.Name)
			}
		}
	}
	sort.Strings(used)
	return used
}

func (h *Handler) dnsPoolToResponse(p *pb.DNSPool, usedBy []string) DNSPoolResponse {
	eps := make([]DNSPoolEndpointDTO, 0, len(p.Endpoints))
	for _, ep := range p.Endpoints {
		eps = append(eps, DNSPoolEndpointDTO{
			ID:       ep.Id,
			Address:  ep.Address,
			Weight:   ep.Weight,
			Priority: ep.Priority,
			Region:   ep.Region,
			Lat:      ep.Lat,
			Lon:      ep.Lon,
			Enabled:  ep.Enabled,
		})
	}
	resp := DNSPoolResponse{
		Name:              p.Name,
		Description:       p.Description,
		Strategy:          formatDNSPoolStrategy(p.Strategy),
		Endpoints:         eps,
		FallbackAddresses: p.FallbackAddresses,
		UsedBy:            usedBy,
	}
	if p.HealthCheck != nil && p.HealthCheck.Protocol != "" {
		resp.HealthCheck = &DNSPoolHealthCheckDTO{
			Protocol:         p.HealthCheck.Protocol,
			Path:             p.HealthCheck.Path,
			Port:             p.HealthCheck.Port,
			HostHeader:       p.HealthCheck.HostHeader,
			ExpectedStatus:   p.HealthCheck.ExpectedStatus,
			IntervalSeconds:  p.HealthCheck.IntervalSeconds,
			TimeoutSeconds:   p.HealthCheck.TimeoutSeconds,
			FailureThreshold: p.HealthCheck.FailureThreshold,
			TLSVerifyMode:    formatOriginTLSVerifyMode(p.HealthCheck.TlsVerifyMode),
		}
	}
	if h != nil && h.dnsPoolHealth != nil {
		health := h.dnsPoolHealth.PoolHealth(p.Name)
		resp.Health = &health
	}
	if p.CreatedAt > 0 {
		resp.CreatedAt = time.Unix(p.CreatedAt, 0).UTC().Format(time.RFC3339)
	}
	if p.UpdatedAt > 0 {
		resp.UpdatedAt = time.Unix(p.UpdatedAt, 0).UTC().Format(time.RFC3339)
	}
	return resp
}

func dnsPoolFromRequest(name string, req *DNSPoolRequest) (*pb.DNSPool, error) {
	normName := strings.ToLower(strings.TrimSpace(name))
	if !dnsPoolNameRe.MatchString(normName) {
		return nil, fmt.Errorf("name must match ^[a-z0-9][a-z0-9._-]{0,63}$ (got %q)", name)
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 256 {
		return nil, errors.New("description exceeds 256 characters")
	}
	strategy, err := parseDNSPoolStrategy(req.Strategy)
	if err != nil {
		return nil, err
	}
	if len(req.Endpoints) == 0 {
		return nil, errors.New("at least one endpoint is required")
	}
	if len(req.Endpoints) > 64 {
		return nil, errors.New("endpoints cannot exceed 64 entries")
	}

	seenID := make(map[string]struct{}, len(req.Endpoints))
	eps := make([]*pb.DNSPoolEndpoint, 0, len(req.Endpoints))
	for i, ep := range req.Endpoints {
		addr := strings.TrimSpace(ep.Address)
		if ip := net.ParseIP(addr); ip == nil {
			return nil, fmt.Errorf("endpoints[%d].address %q must be a valid IPv4 or IPv6 address", i, ep.Address)
		} else {
			addr = ip.String()
		}
		id := strings.TrimSpace(ep.ID)
		if id == "" {
			id = fmt.Sprintf("ep-%d", i+1)
		}
		if _, dup := seenID[id]; dup {
			return nil, fmt.Errorf("endpoints[%d].id %q is duplicated", i, id)
		}
		seenID[id] = struct{}{}
		if ep.Lat < -90 || ep.Lat > 90 || ep.Lon < -180 || ep.Lon > 180 {
			return nil, fmt.Errorf("endpoints[%d] has out-of-range coordinates", i)
		}
		eps = append(eps, &pb.DNSPoolEndpoint{
			Id:       id,
			Address:  addr,
			Weight:   ep.Weight,
			Priority: ep.Priority,
			Region:   strings.TrimSpace(ep.Region),
			Lat:      ep.Lat,
			Lon:      ep.Lon,
			Enabled:  ep.Enabled,
		})
	}

	var fallbacks []string
	for i, raw := range req.FallbackAddresses {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		ip := net.ParseIP(addr)
		if ip == nil {
			return nil, fmt.Errorf("fallback_addresses[%d] %q must be a valid IP address", i, raw)
		}
		fallbacks = append(fallbacks, ip.String())
	}

	var hc *pb.DNSPoolHealthCheck
	if req.HealthCheck != nil {
		protoStr := strings.ToLower(strings.TrimSpace(req.HealthCheck.Protocol))
		switch protoStr {
		case "":
		case "http", "https", "tcp":
			if req.HealthCheck.Port > 65535 {
				return nil, errors.New("health_check.port must be between 0 and 65535")
			}
			path := strings.TrimSpace(req.HealthCheck.Path)
			if (protoStr == "http" || protoStr == "https") && path != "" && !strings.HasPrefix(path, "/") {
				return nil, errors.New("health_check.path must start with '/'")
			}
			tlsMode, err := parseOriginTLSVerifyMode(req.HealthCheck.TLSVerifyMode)
			if err != nil {
				return nil, fmt.Errorf("health_check.tls_verify_mode: %w", err)
			}
			hc = &pb.DNSPoolHealthCheck{
				Protocol:         protoStr,
				Path:             path,
				Port:             req.HealthCheck.Port,
				HostHeader:       strings.TrimSpace(req.HealthCheck.HostHeader),
				ExpectedStatus:   req.HealthCheck.ExpectedStatus,
				IntervalSeconds:  req.HealthCheck.IntervalSeconds,
				TimeoutSeconds:   req.HealthCheck.TimeoutSeconds,
				FailureThreshold: req.HealthCheck.FailureThreshold,
				TlsVerifyMode:    tlsMode,
			}
		default:
			return nil, fmt.Errorf("health_check.protocol must be '', 'http', 'https', or 'tcp' (got %q)", req.HealthCheck.Protocol)
		}
	}

	return &pb.DNSPool{
		Name:              normName,
		Description:       desc,
		Strategy:          strategy,
		Endpoints:         eps,
		HealthCheck:       hc,
		FallbackAddresses: fallbacks,
	}, nil
}

func (h *Handler) handleListDNSPools(w http.ResponseWriter, r *http.Request) {
	pools := h.store.ListDNSPools()
	usage := make(map[string][]string)
	for _, z := range h.store.ListDNSZones() {
		for _, rec := range h.store.GetAllDNSRecordsForZone(z.Zone) {
			if rec.Type == pb.DNSRecordType_POOL {
				usage[rec.GetValue()] = append(usage[rec.GetValue()], z.Zone+":"+rec.Name)
			}
		}
	}
	res := make([]DNSPoolResponse, 0, len(pools))
	for _, p := range pools {
		used := usage[p.Name]
		sort.Strings(used)
		res = append(res, h.dnsPoolToResponse(p, used))
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleGetDNSPool(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, ok := h.store.GetDNSPool(name)
	if !ok {
		writeError(w, http.StatusNotFound, "dns pool not found")
		return
	}
	writeJSON(w, http.StatusOK, h.dnsPoolToResponse(p, h.recordsUsingDNSPool(name)))
}

func (h *Handler) handleGetDNSPoolHealth(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, ok := h.store.GetDNSPool(name)
	if !ok {
		writeError(w, http.StatusNotFound, "dns pool not found")
		return
	}
	if h.dnsPoolHealth != nil {
		writeJSON(w, http.StatusOK, h.dnsPoolHealth.PoolHealth(name))
		return
	}
	eps := make([]DNSPoolEndpointHealthDTO, 0, len(p.Endpoints))
	healthy := 0
	for _, ep := range p.Endpoints {
		if ep.Enabled {
			healthy++
		}
		eps = append(eps, DNSPoolEndpointHealthDTO{
			ID:      ep.Id,
			Address: ep.Address,
			Healthy: ep.Enabled,
		})
	}
	writeJSON(w, http.StatusOK, DNSPoolHealthDTO{
		HealthyCount: healthy,
		TotalCount:   len(eps),
		Endpoints:    eps,
	})
}

func (h *Handler) handleCreateDNSPool(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	var req DNSPoolRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	pool, err := dnsPoolFromRequest(req.Name, &req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, exists := h.store.GetDNSPool(pool.Name); exists {
		writeError(w, http.StatusConflict, "dns pool already exists")
		return
	}
	now := time.Now().UTC().Unix()
	pool.CreatedAt = now
	pool.UpdatedAt = now
	if err := h.propose(pb.EntryType_DNS_POOL_UPSERT, pool); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, h.dnsPoolToResponse(pool, nil))
}

func (h *Handler) handleUpdateDNSPool(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	name := r.PathValue("name")
	existing, ok := h.store.GetDNSPool(name)
	if !ok {
		writeError(w, http.StatusNotFound, "dns pool not found")
		return
	}
	var req DNSPoolRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	pool, err := dnsPoolFromRequest(name, &req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := time.Now().UTC().Unix()
	pool.CreatedAt = existing.CreatedAt
	if pool.CreatedAt == 0 {
		pool.CreatedAt = now
	}
	pool.UpdatedAt = now
	if err := h.propose(pb.EntryType_DNS_POOL_UPSERT, pool); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, h.dnsPoolToResponse(pool, h.recordsUsingDNSPool(name)))
}

func (h *Handler) handleDeleteDNSPool(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	name := r.PathValue("name")
	if _, ok := h.store.GetDNSPool(name); !ok {
		writeError(w, http.StatusNotFound, "dns pool not found")
		return
	}
	if records := h.recordsUsingDNSPool(name); len(records) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "dns pool is referenced by POOL records",
			"records": records,
		})
		return
	}
	if err := h.propose(pb.EntryType_DNS_POOL_DELETE, &pb.DNSPool{Name: name}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "name": name})
}

// --- Scoped DNS Tokens (DDNS + ACME DNS-01 + RFC 2136 TSIG) ---

type DNSTokenResponse struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Zone          string   `json:"zone"`
	AllowedNames  []string `json:"allowed_names"`
	AllowedTypes  []string `json:"allowed_types"`
	HasTSIG       bool     `json:"has_tsig"`
	TSIGKeyName   string   `json:"tsig_key_name,omitempty"`
	TSIGAlgorithm string   `json:"tsig_algorithm,omitempty"`
	Enabled       bool     `json:"enabled"`
	CreatedAt     string   `json:"created_at,omitempty"`
	LastUsedAt    string   `json:"last_used_at,omitempty"`
	LastIP        string   `json:"last_ip,omitempty"`
}

type CreateDNSTokenResponse struct {
	DNSTokenResponse
	PlaintextToken      string `json:"plaintext_token"`
	PlaintextTSIGSecret string `json:"plaintext_tsig_secret,omitempty"`
}

type CreateDNSTokenRequest struct {
	Name          string   `json:"name"`
	AllowedNames  []string `json:"allowed_names"`
	AllowedTypes  []string `json:"allowed_types"`
	EnableTSIG    bool     `json:"enable_tsig,omitempty"`
	TSIGAlgorithm string   `json:"tsig_algorithm,omitempty"`
	Enabled       *bool    `json:"enabled,omitempty"`
}

type UpdateDNSTokenRequest struct {
	Name         *string  `json:"name,omitempty"`
	AllowedNames []string `json:"allowed_names,omitempty"`
	AllowedTypes []string `json:"allowed_types,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
}

func dnsTokenToResponse(t *pb.DNSToken) DNSTokenResponse {
	resp := DNSTokenResponse{
		ID:            t.Id,
		Name:          t.Name,
		Zone:          t.Zone,
		AllowedNames:  nonNilStrings(t.AllowedNames),
		AllowedTypes:  nonNilStrings(t.AllowedTypes),
		HasTSIG:       t.TsigSecret != "",
		TSIGKeyName:   t.TsigKeyName,
		TSIGAlgorithm: t.TsigAlgorithm,
		Enabled:       t.Enabled,
		LastIP:        t.LastIp,
	}
	if t.CreatedAt > 0 {
		resp.CreatedAt = time.Unix(t.CreatedAt, 0).UTC().Format(time.RFC3339)
	}
	if t.LastUsedAt > 0 {
		resp.LastUsedAt = time.Unix(t.LastUsedAt, 0).UTC().Format(time.RFC3339)
	}
	return resp
}

func validateDNSTokenScopes(names, types []string) ([]string, []string, error) {
	if len(names) == 0 {
		return nil, nil, errors.New("at least one allowed_names entry is required")
	}
	if len(types) == 0 {
		return nil, nil, errors.New("at least one allowed_types entry is required")
	}
	seenName := make(map[string]struct{}, len(names))
	normNames := make([]string, 0, len(names))
	for _, raw := range names {
		n := strings.ToLower(strings.TrimSpace(raw))
		if n == "" {
			continue
		}
		if _, dup := seenName[n]; dup {
			continue
		}
		seenName[n] = struct{}{}
		normNames = append(normNames, n)
	}
	if len(normNames) == 0 {
		return nil, nil, errors.New("at least one non-empty allowed_names entry is required")
	}

	seenType := make(map[string]struct{}, len(types))
	normTypes := make([]string, 0, len(types))
	for _, raw := range types {
		rt := strings.ToUpper(strings.TrimSpace(raw))
		if rt == "" {
			continue
		}
		if _, ok := parseDNSRecordType(rt); !ok {
			return nil, nil, fmt.Errorf("unknown allowed_types entry %q", raw)
		}
		if _, dup := seenType[rt]; dup {
			continue
		}
		seenType[rt] = struct{}{}
		normTypes = append(normTypes, rt)
	}
	if len(normTypes) == 0 {
		return nil, nil, errors.New("at least one valid allowed_types entry is required")
	}
	return normNames, normTypes, nil
}

func hashDNSToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (h *Handler) handleListDNSTokens(w http.ResponseWriter, r *http.Request) {
	zoneName := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zoneName) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}
	if _, ok := h.store.GetDNSZone(zoneName); !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}
	tokens := h.store.ListDNSTokensForZone(zoneName)
	res := make([]DNSTokenResponse, 0, len(tokens))
	for _, t := range tokens {
		res = append(res, dnsTokenToResponse(t))
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleCreateDNSToken(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	zoneName := r.PathValue("zone")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zoneName) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}
	if _, ok := h.store.GetDNSZone(zoneName); !ok {
		writeError(w, http.StatusNotFound, "zone not found")
		return
	}

	var req CreateDNSTokenRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		writeError(w, http.StatusBadRequest, "name is required (1-128 chars)")
		return
	}
	allowedNames, allowedTypes, err := validateDNSTokenScopes(req.AllowedNames, req.AllowedTypes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	idBytes := make([]byte, 8)
	_, _ = rand.Read(idBytes)
	tokID := "dtok_" + hex.EncodeToString(idBytes)

	secretBytes := make([]byte, 32)
	_, _ = rand.Read(secretBytes)
	plaintext := "flaron_dns_" + hex.EncodeToString(secretBytes)

	var tsigKeyName, tsigAlg, tsigSecret string
	if req.EnableTSIG {
		tsigAlg = strings.ToLower(strings.TrimSpace(req.TSIGAlgorithm))
		if tsigAlg == "" {
			tsigAlg = "hmac-sha256"
		}
		if !validTSIGAlgorithms[tsigAlg] {
			writeError(w, http.StatusBadRequest, "invalid tsig_algorithm")
			return
		}
		tsigKeyName = fmt.Sprintf("%s.%s.", tokID, strings.TrimSuffix(zoneName, "."))
		tsigRaw := make([]byte, 32)
		_, _ = rand.Read(tsigRaw)
		tsigSecret = base64.StdEncoding.EncodeToString(tsigRaw)
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	tok := &pb.DNSToken{
		Id:            tokID,
		Name:          name,
		Zone:          zoneName,
		AllowedNames:  allowedNames,
		AllowedTypes:  allowedTypes,
		TokenHash:     hashDNSToken(plaintext),
		TsigKeyName:   tsigKeyName,
		TsigAlgorithm: tsigAlg,
		TsigSecret:    tsigSecret,
		Enabled:       enabled,
		CreatedAt:     time.Now().UTC().Unix(),
	}
	if err := h.propose(pb.EntryType_DNS_TOKEN_UPSERT, tok); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, CreateDNSTokenResponse{
		DNSTokenResponse:    dnsTokenToResponse(tok),
		PlaintextToken:      plaintext,
		PlaintextTSIGSecret: tsigSecret,
	})
}

func (h *Handler) handleUpdateDNSToken(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	zoneName := r.PathValue("zone")
	tokID := r.PathValue("id")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zoneName) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}
	existing, ok := h.store.GetDNSToken(tokID)
	if !ok || existing.Zone != zoneName {
		writeError(w, http.StatusNotFound, "dns token not found")
		return
	}

	var req UpdateDNSTokenRequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	updated := proto.Clone(existing).(*pb.DNSToken)
	if req.Name != nil {
		n := strings.TrimSpace(*req.Name)
		if n == "" || len(n) > 128 {
			writeError(w, http.StatusBadRequest, "name must be 1-128 chars")
			return
		}
		updated.Name = n
	}
	names := existing.AllowedNames
	types := existing.AllowedTypes
	if req.AllowedNames != nil {
		names = req.AllowedNames
	}
	if req.AllowedTypes != nil {
		types = req.AllowedTypes
	}
	normNames, normTypes, err := validateDNSTokenScopes(names, types)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated.AllowedNames = normNames
	updated.AllowedTypes = normTypes
	if req.Enabled != nil {
		updated.Enabled = *req.Enabled
	}

	if err := h.propose(pb.EntryType_DNS_TOKEN_UPSERT, updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dnsTokenToResponse(updated))
}

func (h *Handler) handleDeleteDNSToken(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	zoneName := r.PathValue("zone")
	tokID := r.PathValue("id")
	info, _ := GetAuthInfoFromRequest(r)
	if !info.CanAccessDomain(zoneName) {
		writeError(w, http.StatusForbidden, "access denied for zone")
		return
	}
	existing, ok := h.store.GetDNSToken(tokID)
	if !ok || existing.Zone != zoneName {
		writeError(w, http.StatusNotFound, "dns token not found")
		return
	}
	if err := h.propose(pb.EntryType_DNS_TOKEN_DELETE, &pb.DNSToken{Id: tokID}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": tokID})
}

// --- Public Token-Auth DDNS & ACME DNS-01 Endpoints ---

type ddnsRateBucket struct {
	tokens float64
	last   time.Time
}

type ddnsRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*ddnsRateBucket
}

func newDDNSRateLimiter() *ddnsRateLimiter {
	return &ddnsRateLimiter{buckets: make(map[string]*ddnsRateBucket)}
}

func (l *ddnsRateLimiter) allow(key string) bool {
	if l == nil {
		return true
	}
	const (
		ratePerSec = 1.0
		burst      = 20.0
	)
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > 4096 {
		for k, b := range l.buckets {
			if now.Sub(b.last) > 10*time.Minute {
				delete(l.buckets, k)
			}
		}
	}
	b, ok := l.buckets[key]
	if !ok {
		l.buckets[key] = &ddnsRateBucket{tokens: burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * ratePerSec
	if b.tokens > burst {
		b.tokens = burst
	}
	b.last = now
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func extractDDNSClientIP(r *http.Request) string {
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip := net.ParseIP(xri); ip != nil {
			return ip.String()
		}
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if ip := net.ParseIP(first); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
	}
	if ip := net.ParseIP(r.RemoteAddr); ip != nil {
		return ip.String()
	}
	return ""
}

func extractBearerOrQueryToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	if _, pass, ok := r.BasicAuth(); ok && pass != "" {
		return strings.TrimSpace(pass)
	}
	if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
		return q
	}
	return ""
}

func (h *Handler) authenticateDDNSToken(w http.ResponseWriter, r *http.Request) (*pb.DNSToken, string, bool) {
	clientIP := extractDDNSClientIP(r)
	if h.ddnsLimiter != nil && clientIP != "" && !h.ddnsLimiter.allow("ip:"+clientIP) {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return nil, clientIP, false
	}
	raw := extractBearerOrQueryToken(r)
	if raw == "" {
		writeError(w, http.StatusUnauthorized, "dns token required")
		return nil, clientIP, false
	}
	tok, ok := h.store.GetDNSTokenByHash(hashDNSToken(raw))
	if !ok || !tok.Enabled {
		writeError(w, http.StatusUnauthorized, "invalid or disabled dns token")
		return nil, clientIP, false
	}
	if h.ddnsLimiter != nil && !h.ddnsLimiter.allow("tok:"+tok.Id) {
		writeError(w, http.StatusTooManyRequests, "token rate limit exceeded")
		return nil, clientIP, false
	}
	return tok, clientIP, true
}

func relativeOwnerForZone(fqdn, zone string) (string, bool) {
	f := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if f == "" || z == "" {
		return "", false
	}
	if f == z {
		return "@", true
	}
	suffix := "." + z
	if !strings.HasSuffix(f, suffix) {
		return "", false
	}
	return strings.TrimSuffix(f, suffix), true
}

func dnsTokenAllowsName(tok *pb.DNSToken, relName string) bool {
	rel := strings.ToLower(strings.TrimSpace(relName))
	for _, pat := range tok.AllowedNames {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "*" || p == rel {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := strings.TrimPrefix(p, "*") // ".sub"
			if strings.HasSuffix(rel, suffix) && len(rel) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func dnsTokenAllowsType(tok *pb.DNSToken, rtype string) bool {
	want := strings.ToUpper(strings.TrimSpace(rtype))
	for _, allowed := range tok.AllowedTypes {
		if strings.ToUpper(strings.TrimSpace(allowed)) == want {
			return true
		}
	}
	return false
}

func (h *Handler) touchDNSTokenUsage(tok *pb.DNSToken, clientIP string) {
	updated := proto.Clone(tok).(*pb.DNSToken)
	updated.LastUsedAt = time.Now().UTC().Unix()
	if clientIP != "" {
		updated.LastIp = clientIP
	}
	_ = h.propose(pb.EntryType_DNS_TOKEN_UPSERT, updated)
}

type ddnsUpdateRequest struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip,omitempty"`
	IPv6     string `json:"ipv6,omitempty"`
	TTL      uint32 `json:"ttl,omitempty"`
}

func (h *Handler) handleDDNSUpdate(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	tok, clientIP, ok := h.authenticateDDNSToken(w, r)
	if !ok {
		return
	}

	req := ddnsUpdateRequest{
		Hostname: strings.TrimSpace(r.URL.Query().Get("hostname")),
		IP:       strings.TrimSpace(r.URL.Query().Get("ip")),
		IPv6:     strings.TrimSpace(r.URL.Query().Get("ipv6")),
	}
	if ttlStr := strings.TrimSpace(r.URL.Query().Get("ttl")); ttlStr != "" {
		if v, err := strconv.ParseUint(ttlStr, 10, 32); err == nil {
			req.TTL = uint32(v)
		}
	}
	if r.Method == http.MethodPost && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
		var bodyReq ddnsUpdateRequest
		if err := json.NewDecoder(r.Body).Decode(&bodyReq); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		if bodyReq.Hostname != "" {
			req.Hostname = strings.TrimSpace(bodyReq.Hostname)
		}
		if bodyReq.IP != "" {
			req.IP = strings.TrimSpace(bodyReq.IP)
		}
		if bodyReq.IPv6 != "" {
			req.IPv6 = strings.TrimSpace(bodyReq.IPv6)
		}
		if bodyReq.TTL > 0 {
			req.TTL = bodyReq.TTL
		}
	}

	if req.Hostname == "" {
		writeError(w, http.StatusBadRequest, "hostname is required")
		return
	}
	relName, inZone := relativeOwnerForZone(req.Hostname, tok.Zone)
	if !inZone {
		writeError(w, http.StatusForbidden, "hostname is outside token zone")
		return
	}
	if !dnsTokenAllowsName(tok, relName) {
		writeError(w, http.StatusForbidden, "hostname is not permitted by token")
		return
	}

	if req.IP == "" && req.IPv6 == "" {
		req.IP = "auto"
	}
	if strings.EqualFold(req.IP, "auto") {
		if clientIP == "" {
			writeError(w, http.StatusBadRequest, "unable to determine client IP for ip=auto")
			return
		}
		req.IP = clientIP
	}

	type targetUpdate struct {
		rtype pb.DNSRecordType
		value string
	}
	var updates []targetUpdate
	if req.IP != "" {
		ip := net.ParseIP(req.IP)
		if ip == nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid ip %q", req.IP))
			return
		}
		if ip.To4() != nil {
			updates = append(updates, targetUpdate{rtype: pb.DNSRecordType_A, value: ip.To4().String()})
		} else {
			updates = append(updates, targetUpdate{rtype: pb.DNSRecordType_AAAA, value: ip.String()})
		}
	}
	if req.IPv6 != "" {
		ip6 := net.ParseIP(req.IPv6)
		if ip6 == nil || ip6.To4() != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid ipv6 %q", req.IPv6))
			return
		}
		updates = append(updates, targetUpdate{rtype: pb.DNSRecordType_AAAA, value: ip6.String()})
	}

	for _, u := range updates {
		if !dnsTokenAllowsType(tok, u.rtype.String()) {
			writeError(w, http.StatusForbidden, fmt.Sprintf("record type %s is not permitted by token", u.rtype.String()))
			return
		}
	}

	ttl := req.TTL
	if ttl == 0 {
		ttl = 60
	}

	changed := false
	respRecs := make([]map[string]any, 0, len(updates))
	for _, u := range updates {
		existing := h.store.GetDNSRecords(tok.Zone, relName, u.rtype)
		newRec := &pb.DNSRecord{
			Zone:  tok.Zone,
			Name:  relName,
			Type:  u.rtype,
			Ttl:   ttl,
			Rdata: &pb.DNSRecord_Value{Value: u.value},
		}
		if len(existing) == 1 && existing[0].GetValue() == u.value && existing[0].Ttl == ttl {
			respRecs = append(respRecs, map[string]any{"type": u.rtype.String(), "value": u.value, "ttl": ttl})
			continue
		}
		if len(existing) == 1 {
			if err := h.propose(pb.EntryType_DNS_RECORD_UPDATE_EXACT, &pb.DNSRecordUpdate{OldRecord: existing[0], NewRecord: newRec}); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		} else {
			if len(existing) > 1 {
				// Clear multi-value RRset before replacing with single DDNS IP.
				if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, &pb.DNSRecord{Zone: tok.Zone, Name: relName, Type: u.rtype}); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
			}
			if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, newRec); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		changed = true
		respRecs = append(respRecs, map[string]any{"type": u.rtype.String(), "value": u.value, "ttl": ttl})
	}

	h.touchDNSTokenUsage(tok, clientIP)

	status := "nochg"
	if changed {
		status = "updated"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   status,
		"hostname": req.Hostname,
		"zone":     tok.Zone,
		"name":     relName,
		"records":  respRecs,
	})
}

type ddnsACMERequest struct {
	FQDN   string `json:"fqdn"`
	Domain string `json:"domain,omitempty"`
	Value  string `json:"value"`
	TTL    uint32 `json:"ttl,omitempty"`
}

func (h *Handler) handleDDNSACMEPresent(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	tok, clientIP, ok := h.authenticateDDNSToken(w, r)
	if !ok {
		return
	}
	if !dnsTokenAllowsType(tok, "TXT") {
		writeError(w, http.StatusForbidden, "token is not permitted to manage TXT records")
		return
	}

	var req ddnsACMERequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	fqdn := strings.TrimSpace(req.FQDN)
	if fqdn == "" {
		fqdn = strings.TrimSpace(req.Domain)
	}
	if fqdn == "" || strings.TrimSpace(req.Value) == "" {
		writeError(w, http.StatusBadRequest, "fqdn and value are required")
		return
	}
	relName, inZone := relativeOwnerForZone(fqdn, tok.Zone)
	if !inZone || !dnsTokenAllowsName(tok, relName) {
		writeError(w, http.StatusForbidden, "fqdn is not permitted by token")
		return
	}

	ttl := req.TTL
	if ttl == 0 {
		ttl = 60
	}
	rec := &pb.DNSRecord{
		Zone:  tok.Zone,
		Name:  relName,
		Type:  pb.DNSRecordType_TXT,
		Ttl:   ttl,
		Rdata: &pb.DNSRecord_Value{Value: req.Value},
	}
	if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, rec); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.touchDNSTokenUsage(tok, clientIP)
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "presented",
		"fqdn":   fqdn,
		"value":  req.Value,
	})
}

func (h *Handler) handleDDNSACMECleanup(w http.ResponseWriter, r *http.Request) {
	if !h.requireLeader(w, r) {
		return
	}
	tok, clientIP, ok := h.authenticateDDNSToken(w, r)
	if !ok {
		return
	}
	if !dnsTokenAllowsType(tok, "TXT") {
		writeError(w, http.StatusForbidden, "token is not permitted to manage TXT records")
		return
	}

	var req ddnsACMERequest
	r.Body = http.MaxBytesReader(w, r.Body, MaxAPIBodySize)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	fqdn := strings.TrimSpace(req.FQDN)
	if fqdn == "" {
		fqdn = strings.TrimSpace(req.Domain)
	}
	if fqdn == "" {
		writeError(w, http.StatusBadRequest, "fqdn is required")
		return
	}
	relName, inZone := relativeOwnerForZone(fqdn, tok.Zone)
	if !inZone || !dnsTokenAllowsName(tok, relName) {
		writeError(w, http.StatusForbidden, "fqdn is not permitted by token")
		return
	}

	if req.Value != "" {
		cand := &pb.DNSRecord{
			Zone:  tok.Zone,
			Name:  relName,
			Type:  pb.DNSRecordType_TXT,
			Rdata: &pb.DNSRecord_Value{Value: req.Value},
		}
		targetKey := config.DNSRecordRdataKey(cand)
		for _, cur := range h.store.GetDNSRecords(tok.Zone, relName, pb.DNSRecordType_TXT) {
			if config.DNSRecordRdataKey(cur) == targetKey {
				if err := h.propose(pb.EntryType_DNS_RECORD_DELETE_EXACT, cur); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
				break
			}
		}
	} else {
		if err := h.propose(pb.EntryType_DNS_RECORD_CHANGE, &pb.DNSRecord{
			Zone: tok.Zone,
			Name: relName,
			Type: pb.DNSRecordType_TXT,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	h.touchDNSTokenUsage(tok, clientIP)
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "cleaned",
		"fqdn":   fqdn,
	})
}

// --- DNS RRL Fleet Stats ---

func (h *Handler) handleDNSRRLStats(w http.ResponseWriter, r *http.Request) {
	node := strings.TrimSpace(r.URL.Query().Get("node"))
	if node == "" {
		if h.nodeID != "" {
			node = h.nodeID
		} else {
			node = "local"
		}
	}
	resp := DNSRRLStatsResponse{
		Node:  node,
		Nodes: []DNSRRLNodeStats{},
	}
	if h.dnsRRLFanout == nil {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	nodes, peerErrs := h.dnsRRLFanout.QueryDNSRRLStats(r.Context(), node)
	var totals DNSRRLStats
	out := make([]DNSRRLNodeStats, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n)
		if n.Error != "" {
			continue
		}
		totals.Dropped += n.Dropped
		totals.Slipped += n.Slipped
		totals.Allowed += n.Allowed
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	resp.Totals = totals
	resp.Nodes = out
	if len(peerErrs) > 0 {
		resp.PeerErrors = peerErrs
	}
	writeJSON(w, http.StatusOK, resp)
}
