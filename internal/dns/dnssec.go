package dns

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/miekg/dns"
)

const (
	DNSSECAlgoECDSAP256 = "ECDSAP256SHA256"
	DNSSECAlgoED25519   = "ED25519"

	dnssecDefaultValidity = 24 * time.Hour
	dnssecInceptionSkew   = 5 * time.Minute
)

// DSRecordInfo represents a registrar-ready DS record derived from a zone's KSK.
type DSRecordInfo struct {
	KeyTag     uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
	RR         string `json:"rr"`
}

// NormalizeDNSSECAlgorithm validates and normalizes a DNSSEC algorithm name.
func NormalizeDNSSECAlgorithm(algo string) (string, uint8, error) {
	switch strings.ToUpper(strings.TrimSpace(algo)) {
	case "", DNSSECAlgoECDSAP256, "ECDSAP256", "13":
		return DNSSECAlgoECDSAP256, dns.ECDSAP256SHA256, nil
	case DNSSECAlgoED25519, "15":
		return DNSSECAlgoED25519, dns.ED25519, nil
	default:
		return "", 0, fmt.Errorf("unsupported DNSSEC algorithm %q (supported: %s, %s)", algo, DNSSECAlgoECDSAP256, DNSSECAlgoED25519)
	}
}

// GenerateDNSSECKeys generates a fresh KSK (flags=257) and ZSK (flags=256) pair
// plus an 8-byte NSEC3 salt for zone. Private keys are encoded as PKCS#8 PEM.
func GenerateDNSSECKeys(zone, algorithm string, nsec3Enabled bool) (*pb.ZoneDNSSECConfig, error) {
	normAlgo, algNum, err := NormalizeDNSSECAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	zoneFQDN := dns.Fqdn(strings.ToLower(strings.TrimSpace(zone)))
	if zoneFQDN == "." {
		return nil, errors.New("dnssec: empty zone name")
	}

	kskKey, kskPEM, err := generateSingleDNSSECKey(zoneFQDN, algNum, 257)
	if err != nil {
		return nil, fmt.Errorf("generate KSK: %w", err)
	}
	zskKey, zskPEM, err := generateSingleDNSSECKey(zoneFQDN, algNum, 256)
	if err != nil {
		return nil, fmt.Errorf("generate ZSK: %w", err)
	}

	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate NSEC3 salt: %w", err)
	}

	return &pb.ZoneDNSSECConfig{
		Enabled:       true,
		Algorithm:     normAlgo,
		Nsec3Enabled:  nsec3Enabled,
		KskKeyTag:     uint32(kskKey.KeyTag()),
		ZskKeyTag:     uint32(zskKey.KeyTag()),
		KskDnskey:     kskKey.String(),
		ZskDnskey:     zskKey.String(),
		KskPrivatePem: kskPEM,
		ZskPrivatePem: zskPEM,
		Nsec3Salt:     salt,
		RotatedAt:     time.Now().Unix(),
	}, nil
}

// RolloverDNSSECKeys rotates the ZSK, KSK, or both for an existing zone DNSSEC
// config while preserving any unrotated key and NSEC3 settings.
func RolloverDNSSECKeys(zone string, existing *pb.ZoneDNSSECConfig, keyType, algorithm string) (*pb.ZoneDNSSECConfig, error) {
	algo := algorithm
	if strings.TrimSpace(algo) == "" && existing != nil {
		algo = existing.Algorithm
	}
	normAlgo, algNum, err := NormalizeDNSSECAlgorithm(algo)
	if err != nil {
		return nil, err
	}

	kt := strings.ToLower(strings.TrimSpace(keyType))
	if kt == "" {
		kt = "zsk"
	}
	if kt != "zsk" && kt != "ksk" && kt != "both" {
		return nil, fmt.Errorf("invalid key_type %q (expected zsk, ksk, or both)", keyType)
	}

	// Changing algorithms requires rolling both KSK and ZSK.
	if existing == nil || len(existing.KskPrivatePem) == 0 || len(existing.ZskPrivatePem) == 0 ||
		(existing.Algorithm != "" && !strings.EqualFold(existing.Algorithm, normAlgo)) {
		nsec3 := true
		if existing != nil {
			nsec3 = existing.Nsec3Enabled
		}
		out, err := GenerateDNSSECKeys(zone, normAlgo, nsec3)
		if err != nil {
			return nil, err
		}
		if existing != nil {
			out.Enabled = existing.Enabled
		}
		return out, nil
	}

	zoneFQDN := dns.Fqdn(strings.ToLower(strings.TrimSpace(zone)))
	out := &pb.ZoneDNSSECConfig{
		Enabled:       existing.Enabled,
		Algorithm:     normAlgo,
		Nsec3Enabled:  existing.Nsec3Enabled,
		KskKeyTag:     existing.KskKeyTag,
		ZskKeyTag:     existing.ZskKeyTag,
		KskDnskey:     existing.KskDnskey,
		ZskDnskey:     existing.ZskDnskey,
		KskPrivatePem: append([]byte(nil), existing.KskPrivatePem...),
		ZskPrivatePem: append([]byte(nil), existing.ZskPrivatePem...),
		Nsec3Salt:     append([]byte(nil), existing.Nsec3Salt...),
		RotatedAt:     time.Now().Unix(),
	}

	if kt == "ksk" || kt == "both" {
		kskKey, kskPEM, err := generateSingleDNSSECKey(zoneFQDN, algNum, 257)
		if err != nil {
			return nil, fmt.Errorf("rollover KSK: %w", err)
		}
		out.KskKeyTag = uint32(kskKey.KeyTag())
		out.KskDnskey = kskKey.String()
		out.KskPrivatePem = kskPEM
	}
	if kt == "zsk" || kt == "both" {
		zskKey, zskPEM, err := generateSingleDNSSECKey(zoneFQDN, algNum, 256)
		if err != nil {
			return nil, fmt.Errorf("rollover ZSK: %w", err)
		}
		out.ZskKeyTag = uint32(zskKey.KeyTag())
		out.ZskDnskey = zskKey.String()
		out.ZskPrivatePem = zskPEM
	}
	if len(out.Nsec3Salt) == 0 {
		salt := make([]byte, 8)
		if _, err := rand.Read(salt); err == nil {
			out.Nsec3Salt = salt
		}
	}
	return out, nil
}

// ComputeDSRecords returns SHA-256 (digest type 2) and SHA-384 (digest type 4)
// DS records derived from cfg.KskDnskey.
func ComputeDSRecords(zone string, cfg *pb.ZoneDNSSECConfig) ([]DSRecordInfo, error) {
	if cfg == nil || strings.TrimSpace(cfg.KskDnskey) == "" {
		return nil, nil
	}
	rr, err := dns.NewRR(cfg.KskDnskey)
	if err != nil {
		return nil, fmt.Errorf("parse KSK DNSKEY: %w", err)
	}
	ksk, ok := rr.(*dns.DNSKEY)
	if !ok {
		return nil, errors.New("dnssec: KSK record is not a DNSKEY")
	}
	if zone != "" {
		ksk.Hdr.Name = dns.Fqdn(strings.ToLower(strings.TrimSpace(zone)))
	}
	out := make([]DSRecordInfo, 0, 2)
	for _, digestType := range []uint8{dns.SHA256, dns.SHA384} {
		ds := ksk.ToDS(digestType)
		if ds == nil {
			continue
		}
		out = append(out, DSRecordInfo{
			KeyTag:     ds.KeyTag,
			Algorithm:  ds.Algorithm,
			DigestType: ds.DigestType,
			Digest:     strings.ToUpper(ds.Digest),
			RR:         ds.String(),
		})
	}
	return out, nil
}

func generateSingleDNSSECKey(zoneFQDN string, alg uint8, flags uint16) (*dns.DNSKEY, []byte, error) {
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: zoneFQDN, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: alg,
	}

	var priv crypto.Signer
	switch alg {
	case dns.ECDSAP256SHA256:
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		priv = ecKey
		key.PublicKey = encodeECDSAP256PubKey(ecKey)
	case dns.ED25519:
		pub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		priv = edPriv
		key.PublicKey = encodeRawPubKey(pub)
	default:
		return nil, nil, fmt.Errorf("unsupported algorithm %d", alg)
	}

	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return key, pemBytes, nil
}

func encodeECDSAP256PubKey(k *ecdsa.PrivateKey) string {
	buf := make([]byte, 64)
	k.X.FillBytes(buf[:32])
	k.Y.FillBytes(buf[32:64])
	return encodeRawPubKey(buf)
}

func encodeRawPubKey(raw []byte) string {
	// DNSKEY PublicKey field in miekg/dns is standard base64.
	const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := make([]byte, 0, ((len(raw)+2)/3)*4)
	for i := 0; i < len(raw); i += 3 {
		var n uint32
		rem := len(raw) - i
		n |= uint32(raw[i]) << 16
		if rem > 1 {
			n |= uint32(raw[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(raw[i+2])
		}
		out = append(out, b64[(n>>18)&0x3f], b64[(n>>12)&0x3f])
		if rem > 1 {
			out = append(out, b64[(n>>6)&0x3f])
		} else {
			out = append(out, '=')
		}
		if rem > 2 {
			out = append(out, b64[n&0x3f])
		} else {
			out = append(out, '=')
		}
	}
	return string(out)
}

// --- Online Signer Cache & Runtime Signing ---

type parsedDNSSECZone struct {
	rotatedAt int64
	kskTag    uint32
	zskTag    uint32
	ksk       *dns.DNSKEY
	zsk       *dns.DNSKEY
	kskSigner crypto.Signer
	zskSigner crypto.Signer
	saltHex   string
	nsec3     bool
}

type dnssecSignerCache struct {
	mu    sync.RWMutex
	zones map[string]*parsedDNSSECZone
}

func newDNSSECSignerCache() *dnssecSignerCache {
	return &dnssecSignerCache{zones: make(map[string]*parsedDNSSECZone)}
}

func (c *dnssecSignerCache) get(zoneClean string, cfg *pb.ZoneDNSSECConfig) (*parsedDNSSECZone, error) {
	if cfg == nil || !cfg.Enabled || len(cfg.ZskPrivatePem) == 0 || cfg.ZskDnskey == "" {
		return nil, nil
	}

	c.mu.RLock()
	cached := c.zones[zoneClean]
	c.mu.RUnlock()
	if cached != nil && cached.rotatedAt == cfg.RotatedAt && cached.kskTag == cfg.KskKeyTag && cached.zskTag == cfg.ZskKeyTag && cached.nsec3 == cfg.Nsec3Enabled {
		return cached, nil
	}

	zskRR, err := dns.NewRR(cfg.ZskDnskey)
	if err != nil {
		return nil, err
	}
	zsk, ok := zskRR.(*dns.DNSKEY)
	if !ok {
		return nil, errors.New("dnssec: invalid ZSK DNSKEY")
	}
	zskSigner, err := parsePKCS8Signer(cfg.ZskPrivatePem)
	if err != nil {
		return nil, err
	}

	var ksk *dns.DNSKEY
	var kskSigner crypto.Signer
	if cfg.KskDnskey != "" && len(cfg.KskPrivatePem) > 0 {
		if kskRR, err := dns.NewRR(cfg.KskDnskey); err == nil {
			if k, ok := kskRR.(*dns.DNSKEY); ok {
				if ks, err := parsePKCS8Signer(cfg.KskPrivatePem); err == nil {
					ksk = k
					kskSigner = ks
				}
			}
		}
	}

	saltHex := "-"
	if len(cfg.Nsec3Salt) > 0 {
		saltHex = strings.ToUpper(hex.EncodeToString(cfg.Nsec3Salt))
	}

	parsed := &parsedDNSSECZone{
		rotatedAt: cfg.RotatedAt,
		kskTag:    cfg.KskKeyTag,
		zskTag:    cfg.ZskKeyTag,
		ksk:       ksk,
		zsk:       zsk,
		kskSigner: kskSigner,
		zskSigner: zskSigner,
		saltHex:   saltHex,
		nsec3:     cfg.Nsec3Enabled,
	}

	c.mu.Lock()
	c.zones[zoneClean] = parsed
	c.mu.Unlock()
	return parsed, nil
}

func parsePKCS8Signer(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("dnssec: invalid private key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("dnssec: private key does not implement crypto.Signer")
	}
	return signer, nil
}

func (h *Handler) handleDNSKEY(m *dns.Msg, zoneClean, rrName string) {
	z, ok := h.store.GetDNSZone(zoneClean)
	if !ok || z == nil || z.Dnssec == nil || !z.Dnssec.Enabled {
		return
	}
	parsed, err := h.dnssec.get(zoneClean, z.Dnssec)
	if err != nil || parsed == nil {
		return
	}
	if parsed.ksk != nil {
		k := dns.Copy(parsed.ksk).(*dns.DNSKEY)
		k.Hdr.Name = rrName
		m.Answer = append(m.Answer, k)
	}
	if parsed.zsk != nil {
		zkey := dns.Copy(parsed.zsk).(*dns.DNSKEY)
		zkey.Hdr.Name = rrName
		m.Answer = append(m.Answer, zkey)
	}
}

// signResponse performs online DNSSEC signing (RRSIG + compact NSEC3 white lies)
// when the zone has DNSSEC enabled and the client requested DO=1 via EDNS0.
func (h *Handler) signResponse(r, m *dns.Msg, zoneClean, origQname string, qtype uint16, isNXDOMAIN, isNODATA bool) {
	if h.dnssec == nil || r == nil || m == nil || zoneClean == "" || !m.Authoritative {
		return
	}
	reqOpt := r.IsEdns0()
	if reqOpt == nil || !reqOpt.Do() {
		return
	}
	z, ok := h.store.GetDNSZone(zoneClean)
	if !ok || z == nil || z.Dnssec == nil || !z.Dnssec.Enabled {
		return
	}
	parsed, err := h.dnssec.get(zoneClean, z.Dnssec)
	if err != nil || parsed == nil || parsed.zsk == nil || parsed.zskSigner == nil {
		return
	}

	// Ensure response OPT advertises DO=1.
	if opt := m.IsEdns0(); opt != nil {
		opt.SetDo(true)
	} else {
		m.SetEdns0(1232, true)
	}

	now := time.Now().UTC()
	incep := uint32(now.Add(-dnssecInceptionSkew).Unix())
	expir := uint32(now.Add(dnssecDefaultValidity).Unix())
	zoneFQDN := dns.Fqdn(zoneClean)

	// Compact NSEC3 White Lies (RFC 7129) for authenticated denial of existence.
	if parsed.nsec3 && (isNXDOMAIN || isNODATA) {
		if nsec3 := buildWhiteLieNSEC3(zoneFQDN, origQname, qtype, parsed.saltHex, isNXDOMAIN, h.effectiveTTLForZone(zoneClean, z.MinTtl)); nsec3 != nil {
			m.Ns = append(m.Ns, nsec3)
		}
	}

	m.Answer = signSectionRRSets(m.Answer, zoneFQDN, parsed, incep, expir)
	m.Ns = signSectionRRSets(m.Ns, zoneFQDN, parsed, incep, expir)
}

func signSectionRRSets(rrs []dns.RR, zoneFQDN string, parsed *parsedDNSSECZone, incep, expir uint32) []dns.RR {
	if len(rrs) == 0 {
		return rrs
	}
	type rrsetKey struct {
		owner  string
		rrtype uint16
	}
	var order []rrsetKey
	groups := make(map[rrsetKey][]dns.RR)
	for _, rr := range rrs {
		if rr == nil || rr.Header().Rrtype == dns.TypeRRSIG || rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		k := rrsetKey{owner: strings.ToLower(rr.Header().Name), rrtype: rr.Header().Rrtype}
		if _, exists := groups[k]; !exists {
			order = append(order, k)
		}
		groups[k] = append(groups[k], rr)
	}

	out := make([]dns.RR, 0, len(rrs)+len(order))
	out = append(out, rrs...)
	for _, k := range order {
		set := groups[k]
		if len(set) == 0 {
			continue
		}
		signKey := parsed.zsk
		signer := parsed.zskSigner
		if k.rrtype == dns.TypeDNSKEY && parsed.ksk != nil && parsed.kskSigner != nil {
			signKey = parsed.ksk
			signer = parsed.kskSigner
		}
		sig := &dns.RRSIG{
			Hdr: dns.RR_Header{
				Name:   set[0].Header().Name,
				Rrtype: dns.TypeRRSIG,
				Class:  dns.ClassINET,
				Ttl:    set[0].Header().Ttl,
			},
			TypeCovered: k.rrtype,
			Algorithm:   signKey.Algorithm,
			Labels:      uint8(dns.CountLabel(set[0].Header().Name)),
			OrigTtl:     set[0].Header().Ttl,
			Expiration:  expir,
			Inception:   incep,
			KeyTag:      signKey.KeyTag(),
			SignerName:  zoneFQDN,
		}
		if err := sig.Sign(signer, set); err == nil {
			out = append(out, sig)
		}
	}
	return out
}

// buildWhiteLieNSEC3 synthesizes a minimally covering NSEC3 RR proving either
// NXDOMAIN (covering hash(qname) between prevHash and nextHash) or NODATA
// (matching hash(qname) with empty type bitmap excluding qtype).
func buildWhiteLieNSEC3(zoneFQDN, qname string, qtype uint16, saltHex string, isNXDOMAIN bool, ttl uint32) *dns.NSEC3 {
	salt := saltHex
	if salt == "-" {
		salt = ""
	}
	hashed := dns.HashName(dns.Fqdn(strings.ToLower(qname)), dns.SHA1, 0, salt)
	if hashed == "" {
		return nil
	}
	if !isNXDOMAIN {
		// NODATA proof: exact hash match with bitmap excluding qtype.
		bitmap := []uint16{dns.TypeRRSIG}
		if qtype != dns.TypeRRSIG {
			bitmap = []uint16{dns.TypeRRSIG}
		}
		return &dns.NSEC3{
			Hdr:        dns.RR_Header{Name: strings.ToLower(hashed) + "." + zoneFQDN, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: ttl},
			Hash:       dns.SHA1,
			Flags:      0,
			Iterations: 0,
			SaltLength: uint8(len(salt) / 2),
			Salt:       saltHex,
			HashLength: 20,
			NextDomain: incrementBase32Hex(hashed),
			TypeBitMap: bitmap,
		}
	}

	// NXDOMAIN white-lie: owner = hash - 1, NextDomain = hash + 1 strictly covering hash(qname).
	prevHash := decrementBase32Hex(hashed)
	nextHash := incrementBase32Hex(hashed)
	return &dns.NSEC3{
		Hdr:        dns.RR_Header{Name: strings.ToLower(prevHash) + "." + zoneFQDN, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: ttl},
		Hash:       dns.SHA1,
		Flags:      0,
		Iterations: 0,
		SaltLength: uint8(len(salt) / 2),
		Salt:       saltHex,
		HashLength: 20,
		NextDomain: nextHash,
		TypeBitMap: []uint16{dns.TypeRRSIG},
	}
}

const base32HexAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV"

func incrementBase32Hex(s string) string {
	b := []byte(strings.ToUpper(s))
	for i := len(b) - 1; i >= 0; i-- {
		idx := strings.IndexByte(base32HexAlphabet, b[i])
		if idx < 0 {
			continue
		}
		if idx < len(base32HexAlphabet)-1 {
			b[i] = base32HexAlphabet[idx+1]
			return string(b)
		}
		b[i] = base32HexAlphabet[0]
	}
	return string(b)
}

func decrementBase32Hex(s string) string {
	b := []byte(strings.ToUpper(s))
	for i := len(b) - 1; i >= 0; i-- {
		idx := strings.IndexByte(base32HexAlphabet, b[i])
		if idx < 0 {
			continue
		}
		if idx > 0 {
			b[i] = base32HexAlphabet[idx-1]
			return string(b)
		}
		b[i] = base32HexAlphabet[len(base32HexAlphabet)-1]
	}
	return string(b)
}
