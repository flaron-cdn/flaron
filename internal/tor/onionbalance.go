package tor

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/sha3"
)

const (
	// DefaultTimePeriodLength is the standard Tor v3 HSDir time period length (1440 min = 24h).
	DefaultTimePeriodLength uint64 = 1440
	// timePeriodRotationOffsetMin is the 12-hour (720 min) offset from Unix epoch per rend-spec-v3 §2.2.1.
	timePeriodRotationOffsetMin uint64 = 720

	// MaxDescriptorIntroPoints is the Tor v3 descriptor cap (rend-spec-v3 §2.5.4).
	MaxDescriptorIntroPoints = 20

	superencryptedPadMultiple   = 10000
	descriptorLifetimeMinutes   = 180
	descriptorCertLifetimeHours = 54
	dummyAuthClientCount        = 16

	torCertVersion              byte = 0x01
	certTypeDescSigningKey      byte = 0x08
	certTypeIntroAuthKey        byte = 0x09
	certTypeIntroEncKey         byte = 0x0B
	certKeyTypeEd25519          byte = 0x01
	certKeyTypeEncCross         byte = 0x03
	certExtSignedWithEd25519Key byte = 0x04

	blindString          = "Derive temporary signing key\x00"
	blindHashInputPrefix = "Derive temporary signing key hash input"
	ed25519BasepointSpec = "(15112221349535400772501151409588531511454012693041857206046113283949847762202, 46316835694926478169428394003475163141307993866256225615783033603165251855960)"
	descSigPrefix        = "Tor onion service descriptor sig v3"

	encConstSuperencrypted = "hsdir-superencrypted-data"
	encConstEncrypted      = "hsdir-encrypted-data"
)

var (
	edOrderOnce sync.Once
	edL         *big.Int // Ed25519 prime group order L = 2^252 + 27742317777372353535851937790883648493
	edSqrtM1    *big.Int // sqrt(-1) mod p = 2^((p-1)/4) mod p
)

func initEdwardsOrder() {
	initEdwards25519Constants()
	edOrderOnce.Do(func() {
		edL = new(big.Int).Lsh(big.NewInt(1), 252)
		tail, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
		edL.Add(edL, tail)

		// sqrt(-1) mod p for p = 2^255 - 19 (p ≡ 5 mod 8).
		exp := new(big.Int).Sub(edP, big.NewInt(1))
		exp.Rsh(exp, 2)
		edSqrtM1 = new(big.Int).Exp(big.NewInt(2), exp, edP)
	})
}

func leBytesToBigInt(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

func bigIntToLE32(v *big.Int) [32]byte {
	var out [32]byte
	if v == nil {
		return out
	}
	be := v.Bytes()
	for i := 0; i < len(be) && i < 32; i++ {
		out[i] = be[len(be)-1-i]
	}
	return out
}

func edPointScalarMul(p edPoint, scalarLE []byte) edPoint {
	initEdwards25519Constants()
	k := leBytesToBigInt(scalarLE)
	res := edPointIdentity()
	addend := p
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			res = edPointAdd(res, addend)
		}
		addend = edPointAdd(addend, addend)
	}
	return res
}

func edPointCompress(p edPoint) [ed25519.PublicKeySize]byte {
	initEdwards25519Constants()
	zInv := new(big.Int).ModInverse(p.z, edP)
	ax := new(big.Int).Mod(new(big.Int).Mul(p.x, zInv), edP)
	ay := new(big.Int).Mod(new(big.Int).Mul(p.y, zInv), edP)

	out := bigIntToLE32(ay)
	if ax.Bit(0) == 1 {
		out[31] |= 0x80
	}
	return out
}

// edPointDecompress decodes a 32-byte compressed Ed25519 point per RFC 8032 §5.1.3.
func edPointDecompress(enc [ed25519.PublicKeySize]byte) (edPoint, error) {
	initEdwardsOrder()
	sign := (enc[31] >> 7) & 1
	var yLE [32]byte
	copy(yLE[:], enc[:])
	yLE[31] &= 0x7f
	y := leBytesToBigInt(yLE[:])
	if y.Cmp(edP) >= 0 {
		return edPoint{}, errors.New("tor: ed25519 y coordinate >= p")
	}

	// x^2 = (y^2 - 1) / (d*y^2 + 1) mod p
	y2 := new(big.Int).Mod(new(big.Int).Mul(y, y), edP)
	u := new(big.Int).Sub(y2, big.NewInt(1))
	u.Mod(u, edP)
	v := new(big.Int).Mul(edD, y2)
	v.Add(v, big.NewInt(1))
	v.Mod(v, edP)

	// RFC 8032 §5.1.3 candidate root x = u * v^3 * (u * v^7)^((p-5)/8) mod p
	v3 := new(big.Int).Exp(v, big.NewInt(3), edP)
	v7 := new(big.Int).Exp(v, big.NewInt(7), edP)
	uv7 := new(big.Int).Mod(new(big.Int).Mul(u, v7), edP)
	pMinus5Div8 := new(big.Int).Sub(edP, big.NewInt(5))
	pMinus5Div8.Rsh(pMinus5Div8, 3)

	x := new(big.Int).Mul(u, v3)
	x.Mod(x, edP)
	x.Mul(x, new(big.Int).Exp(uv7, pMinus5Div8, edP))
	x.Mod(x, edP)

	// Verify v * x^2 == u (mod p), else multiply by sqrt(-1) mod p.
	vx2 := new(big.Int).Mod(new(big.Int).Mul(v, new(big.Int).Mod(new(big.Int).Mul(x, x), edP)), edP)
	if vx2.Cmp(u) != 0 {
		negU := new(big.Int).Sub(edP, u)
		negU.Mod(negU, edP)
		if vx2.Cmp(negU) != 0 {
			return edPoint{}, errors.New("tor: invalid ed25519 point encoding")
		}
		x.Mul(x, edSqrtM1)
		x.Mod(x, edP)
	}
	if x.Sign() == 0 && sign == 1 {
		return edPoint{}, errors.New("tor: non-canonical zero x with sign bit set")
	}
	if uint8(x.Bit(0)) != sign {
		x.Sub(edP, x)
		x.Mod(x, edP)
	}

	t := new(big.Int).Mod(new(big.Int).Mul(x, y), edP)
	return edPoint{x: x, y: y, z: big.NewInt(1), t: t}, nil
}

// ed25519SignExpanded signs msg with an expanded Ed25519 key (scalarLE, hashPrefix, pub)
// per RFC 8032 §5.1.6. Works for both standard and blinded scalars a' = (a * h) mod L.
func ed25519SignExpanded(scalarLE, hashPrefix, pub [32]byte, msg []byte) [ed25519.SignatureSize]byte {
	initEdwardsOrder()

	rDigest := sha512.New()
	_, _ = rDigest.Write(hashPrefix[:])
	_, _ = rDigest.Write(msg)
	r := new(big.Int).Mod(leBytesToBigInt(rDigest.Sum(nil)), edL)
	rLE := bigIntToLE32(r)
	R := ed25519PublicKeyFromScalar(rLE[:])

	kDigest := sha512.New()
	_, _ = kDigest.Write(R[:])
	_, _ = kDigest.Write(pub[:])
	_, _ = kDigest.Write(msg)
	k := new(big.Int).Mod(leBytesToBigInt(kDigest.Sum(nil)), edL)

	a := leBytesToBigInt(scalarLE[:])
	s := new(big.Int).Mul(k, a)
	s.Add(s, r)
	s.Mod(s, edL)
	sLE := bigIntToLE32(s)

	var sig [ed25519.SignatureSize]byte
	copy(sig[:32], R[:])
	copy(sig[32:], sLE[:])
	return sig
}

// BlindedV3Key holds a Tor v3 period-blinded Ed25519 signing keypair (a', RH', A').
type BlindedV3Key struct {
	Scalar     [32]byte
	HashPrefix [32]byte
	PublicKey  [ed25519.PublicKeySize]byte
	PeriodNum  uint64
	PeriodLen  uint64
}

// Zero wipes the blinded private scalar and hash prefix from memory.
func (bk *BlindedV3Key) Zero() {
	if bk == nil {
		return
	}
	clear(bk.Scalar[:])
	clear(bk.HashPrefix[:])
}

// Sign creates a standard Ed25519 signature over msg verifiable under bk.PublicKey.
func (bk *BlindedV3Key) Sign(msg []byte) [ed25519.SignatureSize]byte {
	return ed25519SignExpanded(bk.Scalar, bk.HashPrefix, bk.PublicKey, msg)
}

// ComputeBlindingFactor computes the clamped Tor v3 blinding factor h per rend-spec-v3 §A.2:
//
//	h = SHA3-256("Derive temporary signing key\x00" || A || ED25519_BASEPOINT || "key-blind" || BE64(periodNum) || BE64(periodLen))
func ComputeBlindingFactor(masterPub [ed25519.PublicKeySize]byte, periodNum, periodLen uint64) [32]byte {
	if periodLen == 0 {
		periodLen = DefaultTimePeriodLength
	}
	var nonce [9 + 8 + 8]byte
	copy(nonce[:9], "key-blind")
	binary.BigEndian.PutUint64(nonce[9:17], periodNum)
	binary.BigEndian.PutUint64(nonce[17:25], periodLen)

	h := sha3.New256()
	_, _ = h.Write([]byte(blindString))
	_, _ = h.Write(masterPub[:])
	_, _ = h.Write([]byte(ed25519BasepointSpec))
	_, _ = h.Write(nonce[:])

	var factor [32]byte
	copy(factor[:], h.Sum(nil))
	factor[0] &= 248
	factor[31] &= 63
	factor[31] |= 64
	return factor
}

// BlindV3Key derives the Tor v3 blinded signing keypair for (periodNum, periodLen)
// per rend-spec-v3 §A.2.
func BlindV3Key(key *V3Key, periodNum, periodLen uint64) (*BlindedV3Key, error) {
	if key == nil {
		return nil, ErrInvalidV3Key
	}
	if periodLen == 0 {
		periodLen = DefaultTimePeriodLength
	}
	initEdwardsOrder()

	hClamped := ComputeBlindingFactor(key.PublicKey, periodNum, periodLen)
	a := leBytesToBigInt(key.ExpandedSecret[:32])
	hInt := leBytesToBigInt(hClamped[:])

	// a' = (a * h) mod L (MUST NOT be re-clamped after mod L).
	aPrime := new(big.Int).Mul(a, hInt)
	aPrime.Mod(aPrime, edL)

	bk := &BlindedV3Key{
		Scalar:    bigIntToLE32(aPrime),
		PeriodNum: periodNum,
		PeriodLen: periodLen,
	}

	// RH' = SHA3-256("Derive temporary signing key hash input" || RH || h_clamped)[:32]
	rhHash := sha3.New256()
	_, _ = rhHash.Write([]byte(blindHashInputPrefix))
	_, _ = rhHash.Write(key.ExpandedSecret[32:64])
	_, _ = rhHash.Write(hClamped[:])
	copy(bk.HashPrefix[:], rhHash.Sum(nil))

	bk.PublicKey = ed25519PublicKeyFromScalar(bk.Scalar[:])
	return bk, nil
}

// BlindV3PublicKey derives the blinded public key A' = h * A from only the
// master 32-byte Ed25519 public key A.
func BlindV3PublicKey(masterPub [ed25519.PublicKeySize]byte, periodNum, periodLen uint64) ([ed25519.PublicKeySize]byte, error) {
	if periodLen == 0 {
		periodLen = DefaultTimePeriodLength
	}
	pt, err := edPointDecompress(masterPub)
	if err != nil {
		return [32]byte{}, err
	}
	hClamped := ComputeBlindingFactor(masterPub, periodNum, periodLen)
	blindedPt := edPointScalarMul(pt, hClamped[:])
	return edPointCompress(blindedPt), nil
}

// DecodeOnionAddress validates and extracts the 32-byte Ed25519 master public
// key from a canonical 56-char Tor v3 onion address (with or without ".onion").
func DecodeOnionAddress(onionAddr string) ([ed25519.PublicKeySize]byte, error) {
	var pub [ed25519.PublicKeySize]byte
	id := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(onionAddr)), ".onion")
	if len(id) != 56 {
		return pub, fmt.Errorf("tor: invalid v3 onion address %q (len=%d)", onionAddr, len(id))
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(id))
	if err != nil || len(raw) != 35 {
		return pub, fmt.Errorf("tor: invalid v3 onion base32 %q", onionAddr)
	}
	if raw[34] != onionV3Version {
		return pub, fmt.Errorf("tor: unsupported onion version 0x%02x", raw[34])
	}
	copy(pub[:], raw[:32])
	h := sha3.New256()
	_, _ = h.Write([]byte(onionChecksumPrefix))
	_, _ = h.Write(pub[:])
	_, _ = h.Write([]byte{onionV3Version})
	sum := h.Sum(nil)
	if raw[32] != sum[0] || raw[33] != sum[1] {
		return [32]byte{}, fmt.Errorf("tor: invalid v3 onion checksum for %q", onionAddr)
	}
	return pub, nil
}

// DeriveSubcredential computes N_hs_subcred per rend-spec-v3 §2.1:
//
//	N_hs_cred    = SHA3-256("credential" || masterPub)
//	N_hs_subcred = SHA3-256("subcredential" || N_hs_cred || blindedPub)
func DeriveSubcredential(masterPub, blindedPub [ed25519.PublicKeySize]byte) [32]byte {
	credH := sha3.New256()
	_, _ = credH.Write([]byte("credential"))
	_, _ = credH.Write(masterPub[:])
	cred := credH.Sum(nil)

	subH := sha3.New256()
	_, _ = subH.Write([]byte("subcredential"))
	_, _ = subH.Write(cred)
	_, _ = subH.Write(blindedPub[:])
	var out [32]byte
	copy(out[:], subH.Sum(nil))
	return out
}

// TPTarget pairs an active Tor v3 HSDir time period with the Shared Random
// Value (SRV) used to compute that period's responsible HSDir hash ring.
type TPTarget struct {
	PeriodNum uint64
	SRV       [32]byte
	HasSRV    bool
}

func timePeriodForTime(t time.Time) uint64 {
	minutes := t.UTC().Unix() / 60
	if minutes <= int64(timePeriodRotationOffsetMin) {
		return 0
	}
	return uint64(minutes-int64(timePeriodRotationOffsetMin)) / DefaultTimePeriodLength
}

// ActiveTimePeriods computes the active HSDir time period numbers for validAfter
// (periodLen = 1440 min, rotation offset = 720 min / 12:00 UTC).
// During the 00:00–12:00 UTC overlap window, returns [curTP, curTP+1]; during
// 12:00–24:00 UTC, returns [curTP].
func ActiveTimePeriods(validAfter time.Time) []uint64 {
	utc := validAfter.UTC()
	curTP := timePeriodForTime(utc)
	if utc.Hour() < 12 {
		return []uint64{curTP, curTP + 1}
	}
	return []uint64{curTP}
}

// ActiveTimePeriodTargets returns the active time period + SRV targets for
// validAfter per rend-spec-v3 §2.2.1:
//   - 00:00–11:59 UTC (overlap): {curTP, prevSRV} and {curTP+1, curSRV}
//   - 12:00–13:59 UTC (post-rotation grace): {curTP, curSRV} and {curTP-1, prevSRV} (when hasPrev)
//   - 14:00–23:59 UTC (steady-state): {curTP, curSRV}
func ActiveTimePeriodTargets(validAfter time.Time, curSRV, prevSRV [32]byte, hasCur, hasPrev bool) []TPTarget {
	utc := validAfter.UTC()
	curTP := timePeriodForTime(utc)
	if utc.Hour() < 12 {
		return []TPTarget{
			{PeriodNum: curTP, SRV: prevSRV, HasSRV: hasPrev},
			{PeriodNum: curTP + 1, SRV: curSRV, HasSRV: hasCur},
		}
	}
	targets := []TPTarget{
		{PeriodNum: curTP, SRV: curSRV, HasSRV: hasCur},
	}
	if utc.Hour() < 14 && hasPrev && curTP > 0 {
		targets = append(targets, TPTarget{
			PeriodNum: curTP - 1,
			SRV:       prevSRV,
			HasSRV:    true,
		})
	}
	return targets
}

// ComputeResponsibleHSDirs computes the responsible Tor v3 HSDir fingerprints
// for (blindedPub, srv, periodNum, periodLen) per rend-spec-v3 §2.2.3 and
// Tor's hs_common.c:
//   - nodeIdx = SHA3-256("node-idx" || node.Ed25519ID || srv || BE64(periodNum) || BE64(periodLen))
//   - hsIdx   = SHA3-256("store-at-idx" || blindedPub || BE64(replica) || BE64(periodLen) || BE64(periodNum))
func ComputeResponsibleHSDirs(hsdirs []HSDirNode, blindedPub, srv [32]byte, periodNum, periodLen uint64, nReplicas, spreadStore int) []string {
	if len(hsdirs) == 0 {
		return nil
	}
	if periodLen == 0 {
		periodLen = DefaultTimePeriodLength
	}
	if nReplicas <= 0 {
		nReplicas = 2
	}
	if spreadStore <= 0 {
		spreadStore = 4
	}

	type ringEntry struct {
		fp  string
		idx [32]byte
	}
	ring := make([]ringEntry, 0, len(hsdirs))
	var tail [16]byte
	binary.BigEndian.PutUint64(tail[0:8], periodNum)
	binary.BigEndian.PutUint64(tail[8:16], periodLen)

	for _, node := range hsdirs {
		fp := normalizeHexFingerprint(node.Fingerprint)
		if fp == "" {
			continue
		}
		h := sha3.New256()
		_, _ = h.Write([]byte("node-idx"))
		_, _ = h.Write(node.Ed25519ID[:])
		_, _ = h.Write(srv[:])
		_, _ = h.Write(tail[:])
		var idx [32]byte
		copy(idx[:], h.Sum(nil))
		ring = append(ring, ringEntry{fp: fp, idx: idx})
	}
	if len(ring) == 0 {
		return nil
	}

	sort.Slice(ring, func(i, j int) bool {
		if cmp := bytes.Compare(ring[i].idx[:], ring[j].idx[:]); cmp != 0 {
			return cmp < 0
		}
		return ring[i].fp < ring[j].fp
	})

	selected := make([]string, 0, nReplicas*spreadStore)
	seen := make(map[string]struct{}, nReplicas*spreadStore)
	var hsTail [24]byte
	binary.BigEndian.PutUint64(hsTail[8:16], periodLen)
	binary.BigEndian.PutUint64(hsTail[16:24], periodNum)

	for replica := uint64(1); replica <= uint64(nReplicas); replica++ {
		binary.BigEndian.PutUint64(hsTail[0:8], replica)
		h := sha3.New256()
		_, _ = h.Write([]byte("store-at-idx"))
		_, _ = h.Write(blindedPub[:])
		_, _ = h.Write(hsTail[:])
		var hsIdx [32]byte
		copy(hsIdx[:], h.Sum(nil))

		start := sort.Search(len(ring), func(i int) bool {
			return bytes.Compare(ring[i].idx[:], hsIdx[:]) >= 0
		})
		if start == len(ring) {
			start = 0
		}

		added := 0
		for step := 0; step < len(ring) && added < spreadStore; step++ {
			entry := ring[(start+step)%len(ring)]
			if _, dup := seen[entry.fp]; dup {
				continue
			}
			seen[entry.fp] = struct{}{}
			selected = append(selected, entry.fp)
			added++
		}
	}
	return selected
}

// --- Tor Ed25519 Certificates (cert-spec.txt §2.1) ---

// TorEd25519Cert represents a parsed Tor binary Ed25519 certificate (proposal 220).
type TorEd25519Cert struct {
	Version         byte
	CertType        byte
	ExpirationHours uint32
	CertKeyType     byte
	CertifiedKey    [ed25519.PublicKeySize]byte
	SigningKey      [ed25519.PublicKeySize]byte
	HasSigningKey   bool
	Signature       [ed25519.SignatureSize]byte
	Raw             []byte
}

// BuildTorEd25519Cert constructs and signs a 140-byte Tor Ed25519 certificate
// carrying a single SignedWithEd25519Key (0x04) extension.
func BuildTorEd25519Cert(certType, certKeyType byte, certifiedKey, signingPub [32]byte, expHours uint32, signFn func([]byte) [64]byte) ([]byte, error) {
	if signFn == nil {
		return nil, errors.New("tor cert: nil sign function")
	}
	// 1 (ver) + 1 (type) + 4 (exp) + 1 (keyType) + 32 (certifiedKey) + 1 (nExt)
	// + 2 (extLen=32) + 1 (extType=0x04) + 1 (extFlags=0x00) + 32 (signingPub)
	// + 64 (signature) = 140 bytes.
	buf := make([]byte, 140)
	buf[0] = torCertVersion
	buf[1] = certType
	binary.BigEndian.PutUint32(buf[2:6], expHours)
	buf[6] = certKeyType
	copy(buf[7:39], certifiedKey[:])
	buf[39] = 0x01 // 1 extension
	binary.BigEndian.PutUint16(buf[40:42], 32)
	buf[42] = certExtSignedWithEd25519Key
	buf[43] = 0x00
	copy(buf[44:76], signingPub[:])

	sig := signFn(buf[:76])
	copy(buf[76:140], sig[:])
	return buf, nil
}

// ParseTorEd25519Cert decodes and verifies a Tor binary Ed25519 certificate.
// If the SignedWithEd25519Key (0x04) extension is present, its signature is
// verified immediately via stdlib ed25519.Verify.
func ParseTorEd25519Cert(raw []byte) (*TorEd25519Cert, error) {
	// Minimum size: 40 header bytes + 64 signature bytes.
	if len(raw) < 40+ed25519.SignatureSize {
		return nil, fmt.Errorf("tor cert: too short (%d bytes)", len(raw))
	}
	if raw[0] != torCertVersion {
		return nil, fmt.Errorf("tor cert: unsupported version 0x%02x", raw[0])
	}
	cert := &TorEd25519Cert{
		Version:         raw[0],
		CertType:        raw[1],
		ExpirationHours: binary.BigEndian.Uint32(raw[2:6]),
		CertKeyType:     raw[6],
		Raw:             append([]byte(nil), raw...),
	}
	copy(cert.CertifiedKey[:], raw[7:39])

	nExt := int(raw[39])
	pos := 40
	sigStart := len(raw) - ed25519.SignatureSize
	for i := 0; i < nExt; i++ {
		if pos+4 > sigStart {
			return nil, errors.New("tor cert: truncated extension header")
		}
		extLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		extType := raw[pos+2]
		extFlags := raw[pos+3]
		pos += 4
		if pos+extLen > sigStart {
			return nil, errors.New("tor cert: extension extends past signature")
		}
		extData := raw[pos : pos+extLen]
		pos += extLen
		if extType == certExtSignedWithEd25519Key {
			if extLen != ed25519.PublicKeySize {
				return nil, fmt.Errorf("tor cert: invalid signing-key extension len %d", extLen)
			}
			copy(cert.SigningKey[:], extData)
			cert.HasSigningKey = true
		} else if extFlags&0x01 != 0 {
			return nil, fmt.Errorf("tor cert: unrecognized critical extension 0x%02x", extType)
		}
	}
	if pos != sigStart {
		return nil, fmt.Errorf("tor cert: unexpected trailing bytes before signature (pos=%d sigStart=%d)", pos, sigStart)
	}
	copy(cert.Signature[:], raw[sigStart:])

	if cert.HasSigningKey {
		if !ed25519.Verify(cert.SigningKey[:], raw[:sigStart], cert.Signature[:]) {
			return nil, errors.New("tor cert: ed25519 signature verification failed")
		}
	}
	return cert, nil
}

func encodePEMBlock(label string, raw []byte) string {
	b64 := base64.StdEncoding.EncodeToString(raw)
	var sb strings.Builder
	sb.WriteString("-----BEGIN ")
	sb.WriteString(label)
	sb.WriteString("-----\n")
	for i := 0; i < len(b64); i += 64 {
		end := i + 64
		if end > len(b64) {
			end = len(b64)
		}
		sb.WriteString(b64[i:end])
		sb.WriteByte('\n')
	}
	sb.WriteString("-----END ")
	sb.WriteString(label)
	sb.WriteString("-----")
	return sb.String()
}

// --- Descriptor Encryption / Decryption (rend-spec-v3 §2.5.1) ---

func deriveLayerKeys(blindedPub, subcred [32]byte, revisionCounter uint64, salt []byte, isSuperencrypted bool) (key [32]byte, iv [16]byte, macKey [32]byte) {
	var revBE [8]byte
	binary.BigEndian.PutUint64(revBE[:], revisionCounter)

	xof := sha3.NewShake256()
	_, _ = xof.Write(blindedPub[:])
	_, _ = xof.Write(subcred[:])
	_, _ = xof.Write(revBE[:])
	_, _ = xof.Write(salt)
	if isSuperencrypted {
		_, _ = xof.Write([]byte(encConstSuperencrypted))
	} else {
		_, _ = xof.Write([]byte(encConstEncrypted))
	}

	var out [80]byte
	_, _ = io.ReadFull(xof, out[:])
	copy(key[:], out[0:32])
	copy(iv[:], out[32:48])
	copy(macKey[:], out[48:80])
	clear(out[:])
	return key, iv, macKey
}

func computeLayerMAC(macKey []byte, salt, ciphertext []byte) [32]byte {
	var macKeyLenBE, saltLenBE [8]byte
	binary.BigEndian.PutUint64(macKeyLenBE[:], uint64(len(macKey)))
	binary.BigEndian.PutUint64(saltLenBE[:], uint64(len(salt)))

	h := sha3.New256()
	_, _ = h.Write(macKeyLenBE[:])
	_, _ = h.Write(macKey)
	_, _ = h.Write(saltLenBE[:])
	_, _ = h.Write(salt)
	_, _ = h.Write(ciphertext)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func encryptDescriptorLayer(plaintext []byte, blindedPub, subcred [32]byte, revisionCounter uint64, isSuperencrypted bool) ([]byte, error) {
	var salt [16]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, fmt.Errorf("tor desc: rand salt: %w", err)
	}

	buf := plaintext
	if isSuperencrypted {
		paddedLen := superencryptedPadMultiple
		if len(plaintext) > 0 {
			paddedLen = ((len(plaintext) + superencryptedPadMultiple - 1) / superencryptedPadMultiple) * superencryptedPadMultiple
		}
		padded := make([]byte, paddedLen)
		copy(padded, plaintext)
		buf = padded
	}

	key, iv, macKey := deriveLayerKeys(blindedPub, subcred, revisionCounter, salt[:], isSuperencrypted)
	defer clear(key[:])
	defer clear(iv[:])
	defer clear(macKey[:])

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	ciphertext := make([]byte, len(buf))
	cipher.NewCTR(block, iv[:]).XORKeyStream(ciphertext, buf)

	mac := computeLayerMAC(macKey[:], salt[:], ciphertext)

	blob := make([]byte, 0, len(salt)+len(ciphertext)+len(mac))
	blob = append(blob, salt[:]...)
	blob = append(blob, ciphertext...)
	blob = append(blob, mac[:]...)
	return blob, nil
}

func decryptDescriptorLayer(blob []byte, blindedPub, subcred [32]byte, revisionCounter uint64, isSuperencrypted bool) ([]byte, error) {
	if len(blob) < 16+32 {
		return nil, fmt.Errorf("tor desc: encrypted blob too short (%d bytes)", len(blob))
	}
	salt := blob[:16]
	ciphertext := blob[16 : len(blob)-32]
	wantMAC := blob[len(blob)-32:]

	key, iv, macKey := deriveLayerKeys(blindedPub, subcred, revisionCounter, salt, isSuperencrypted)
	defer clear(key[:])
	defer clear(iv[:])
	defer clear(macKey[:])

	gotMAC := computeLayerMAC(macKey[:], salt, ciphertext)
	if !hmac.Equal(gotMAC[:], wantMAC) {
		layer := "encrypted"
		if isSuperencrypted {
			layer = "superencrypted"
		}
		return nil, fmt.Errorf("tor desc: %s layer MAC verification failed", layer)
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCTR(block, iv[:]).XORKeyStream(plain, ciphertext)
	return bytes.TrimRight(plain, "\x00"), nil
}

// --- Descriptor Data Structures, Parsing, and Building ---

// IntroPoint holds the parsed and recertifiable fields of a Tor v3 introduction point.
type IntroPoint struct {
	LinkSpecifiers string
	OnionKeyNtor   string
	AuthPub        [ed25519.PublicKeySize]byte
	EncKeyNtor     string
	EncKeyType     byte
	EncCrossPub    [ed25519.PublicKeySize]byte
	BackendID      string
}

// ParsedV3Descriptor holds the verified and decrypted contents of a v3 HS descriptor.
type ParsedV3Descriptor struct {
	OnionAddress       string
	DescriptorLifetime uint32
	RevisionCounter    uint64
	BlindedPub         [ed25519.PublicKeySize]byte
	DescSigningPub     [ed25519.PublicKeySize]byte
	SingleOnion        bool
	IntroPoints        []IntroPoint
}

// ParseAndDecryptV3Descriptor verifies outer/cert signatures, decrypts both
// superencrypted and encrypted layers (verifying both SHA3-256 MACs), and
// parses all modern (non-legacy) v3 introduction points.
func ParseAndDecryptV3Descriptor(rawDesc, onionAddr string) (*ParsedV3Descriptor, error) {
	masterPub, err := DecodeOnionAddress(onionAddr)
	if err != nil {
		return nil, err
	}

	norm := strings.ReplaceAll(rawDesc, "\r\n", "\n")
	sigIdx := strings.LastIndex(norm, "\nsignature ")
	if sigIdx < 0 {
		return nil, errors.New("tor desc: missing signature line")
	}
	signedPortion := norm[:sigIdx+1] // includes trailing '\n' right before "signature "
	sigLine := strings.TrimSpace(norm[sigIdx+1:])
	sigFields := strings.Fields(sigLine)
	if len(sigFields) < 2 || sigFields[0] != "signature" {
		return nil, errors.New("tor desc: malformed signature line")
	}
	sigBytes, err := decodeFlexibleBase64(sigFields[1])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("tor desc: invalid signature base64")
	}

	lines := strings.Split(strings.TrimRight(signedPortion, "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "hs-descriptor 3" {
		return nil, errors.New("tor desc: missing 'hs-descriptor 3' header")
	}

	var (
		lifetime        uint32
		revCounter      uint64
		hasRev          bool
		signingCertRaw  []byte
		superencBlobRaw []byte
	)

	for i := 1; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		switch {
		case strings.HasPrefix(line, "descriptor-lifetime "):
			v, perr := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "descriptor-lifetime ")), 10, 32)
			if perr != nil {
				return nil, fmt.Errorf("tor desc: invalid descriptor-lifetime: %w", perr)
			}
			lifetime = uint32(v)
		case strings.HasPrefix(line, "revision-counter "):
			v, perr := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "revision-counter ")), 10, 64)
			if perr != nil {
				return nil, fmt.Errorf("tor desc: invalid revision-counter: %w", perr)
			}
			revCounter = v
			hasRev = true
		case line == "descriptor-signing-key-cert":
			raw, nextIdx, perr := readPEMFromLines(lines, i+1, "ED25519 CERT")
			if perr != nil {
				return nil, fmt.Errorf("tor desc: descriptor-signing-key-cert: %w", perr)
			}
			signingCertRaw = raw
			i = nextIdx
		case line == "superencrypted":
			raw, nextIdx, perr := readPEMFromLines(lines, i+1, "MESSAGE")
			if perr != nil {
				return nil, fmt.Errorf("tor desc: superencrypted: %w", perr)
			}
			superencBlobRaw = raw
			i = nextIdx
		}
	}

	if !hasRev || len(signingCertRaw) == 0 || len(superencBlobRaw) == 0 {
		return nil, errors.New("tor desc: missing required outer descriptor fields")
	}

	signingCert, err := ParseTorEd25519Cert(signingCertRaw)
	if err != nil {
		return nil, fmt.Errorf("tor desc: invalid descriptor-signing-key-cert: %w", err)
	}
	if signingCert.CertType != certTypeDescSigningKey || !signingCert.HasSigningKey {
		return nil, fmt.Errorf("tor desc: unexpected signing cert type 0x%02x (hasSigningKey=%v)", signingCert.CertType, signingCert.HasSigningKey)
	}

	// Verify outer descriptor signature with certified descriptor signing key.
	prefixedMsg := make([]byte, 0, len(descSigPrefix)+len(signedPortion))
	prefixedMsg = append(prefixedMsg, descSigPrefix...)
	prefixedMsg = append(prefixedMsg, signedPortion...)
	if !ed25519.Verify(signingCert.CertifiedKey[:], prefixedMsg, sigBytes) {
		return nil, errors.New("tor desc: outer descriptor signature verification failed")
	}

	subcred := DeriveSubcredential(masterPub, signingCert.SigningKey)

	// Decrypt layer 1 (superencrypted).
	layer1Plain, err := decryptDescriptorLayer(superencBlobRaw, signingCert.SigningKey, subcred, revCounter, true)
	if err != nil {
		return nil, err
	}
	encBlobRaw, err := extractEncryptedBlob(string(layer1Plain))
	if err != nil {
		return nil, err
	}

	// Decrypt layer 2 (encrypted).
	layer2Plain, err := decryptDescriptorLayer(encBlobRaw, signingCert.SigningKey, subcred, revCounter, false)
	if err != nil {
		return nil, err
	}

	singleOnion, intros, err := parseInnerDescriptorLayer(string(layer2Plain), signingCert.CertifiedKey)
	if err != nil {
		return nil, err
	}

	return &ParsedV3Descriptor{
		OnionAddress:       DeriveOnionAddress(masterPub),
		DescriptorLifetime: lifetime,
		RevisionCounter:    revCounter,
		BlindedPub:         signingCert.SigningKey,
		DescSigningPub:     signingCert.CertifiedKey,
		SingleOnion:        singleOnion,
		IntroPoints:        intros,
	}, nil
}

func readPEMFromLines(lines []string, startIdx int, expectedLabel string) ([]byte, int, error) {
	beginMarker := "-----BEGIN " + expectedLabel + "-----"
	endMarker := "-----END " + expectedLabel + "-----"
	if startIdx >= len(lines) || strings.TrimSpace(lines[startIdx]) != beginMarker {
		return nil, startIdx, fmt.Errorf("expected %q", beginMarker)
	}
	var b64 strings.Builder
	for i := startIdx + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == endMarker {
			raw, err := decodeFlexibleBase64(b64.String())
			if err != nil {
				return nil, i, err
			}
			return raw, i, nil
		}
		b64.WriteString(trimmed)
	}
	return nil, len(lines) - 1, fmt.Errorf("unterminated %q block", expectedLabel)
}

func extractEncryptedBlob(layer1 string) ([]byte, error) {
	lines := strings.Split(strings.ReplaceAll(layer1, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "encrypted" {
			raw, _, err := readPEMFromLines(lines, i+1, "MESSAGE")
			if err != nil {
				return nil, fmt.Errorf("tor desc: encrypted block: %w", err)
			}
			return raw, nil
		}
	}
	return nil, errors.New("tor desc: missing encrypted section in superencrypted layer")
}

func parseInnerDescriptorLayer(layer2 string, expectedDescSigningPub [32]byte) (bool, []IntroPoint, error) {
	lines := strings.Split(strings.ReplaceAll(layer2, "\r\n", "\n"), "\n")
	var (
		singleOnion bool
		intros      []IntroPoint
		cur         *IntroPoint
		curLegacy   bool
		curHasAuth  bool
		curHasEnc   bool
	)

	flushCur := func() {
		if cur == nil {
			return
		}
		if !curLegacy && cur.LinkSpecifiers != "" && cur.OnionKeyNtor != "" && cur.EncKeyNtor != "" && curHasAuth && curHasEnc {
			intros = append(intros, *cur)
		}
		cur = nil
		curLegacy = false
		curHasAuth = false
		curHasEnc = false
	}

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		switch {
		case line == "single-onion-service":
			singleOnion = true
		case strings.HasPrefix(line, "introduction-point "):
			flushCur()
			cur = &IntroPoint{
				LinkSpecifiers: strings.TrimSpace(strings.TrimPrefix(line, "introduction-point ")),
			}
		case cur != nil && strings.HasPrefix(line, "onion-key ntor "):
			cur.OnionKeyNtor = strings.TrimSpace(strings.TrimPrefix(line, "onion-key ntor "))
		case cur != nil && line == "auth-key":
			raw, nextIdx, err := readPEMFromLines(lines, i+1, "ED25519 CERT")
			if err != nil {
				return false, nil, fmt.Errorf("tor desc: intro auth-key cert: %w", err)
			}
			i = nextIdx
			cert, err := ParseTorEd25519Cert(raw)
			if err != nil {
				return false, nil, fmt.Errorf("tor desc: invalid intro auth-key cert: %w", err)
			}
			if cert.CertType != certTypeIntroAuthKey {
				return false, nil, fmt.Errorf("tor desc: unexpected auth-key cert type 0x%02x", cert.CertType)
			}
			if cert.HasSigningKey && cert.SigningKey != expectedDescSigningPub {
				return false, nil, errors.New("tor desc: auth-key cert signer mismatch")
			}
			cur.AuthPub = cert.CertifiedKey
			curHasAuth = true
		case cur != nil && strings.HasPrefix(line, "enc-key ntor "):
			cur.EncKeyNtor = strings.TrimSpace(strings.TrimPrefix(line, "enc-key ntor "))
		case cur != nil && line == "enc-key-cert":
			raw, nextIdx, err := readPEMFromLines(lines, i+1, "ED25519 CERT")
			if err != nil {
				return false, nil, fmt.Errorf("tor desc: intro enc-key-cert: %w", err)
			}
			i = nextIdx
			cert, err := ParseTorEd25519Cert(raw)
			if err != nil {
				return false, nil, fmt.Errorf("tor desc: invalid intro enc-key-cert: %w", err)
			}
			if cert.CertType != certTypeIntroEncKey {
				return false, nil, fmt.Errorf("tor desc: unexpected enc-key-cert type 0x%02x", cert.CertType)
			}
			if cert.HasSigningKey && cert.SigningKey != expectedDescSigningPub {
				return false, nil, errors.New("tor desc: enc-key-cert signer mismatch")
			}
			cur.EncKeyType = cert.CertKeyType
			cur.EncCrossPub = cert.CertifiedKey
			curHasEnc = true
		case cur != nil && (line == "legacy-key" || line == "legacy-key-cert"):
			curLegacy = true
		}
	}
	flushCur()
	return singleOnion, intros, nil
}

// SelectBalancedIntroPoints selects up to maxCount introduction points via fair
// round-robin across BackendID groups, then cryptographically shuffles the
// result so Tor clients distribute load uniformly across healthy backends.
func SelectBalancedIntroPoints(intros []IntroPoint, maxCount int) []IntroPoint {
	if maxCount <= 0 {
		maxCount = MaxDescriptorIntroPoints
	}
	if len(intros) == 0 {
		return nil
	}

	groups := make(map[string][]IntroPoint)
	var keys []string
	for _, ip := range intros {
		if _, exists := groups[ip.BackendID]; !exists {
			keys = append(keys, ip.BackendID)
		}
		groups[ip.BackendID] = append(groups[ip.BackendID], ip)
	}

	// Shuffle group order and each group's intro points using crypto/rand.
	cryptoShuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
	for _, k := range keys {
		g := groups[k]
		cryptoShuffle(len(g), func(i, j int) { g[i], g[j] = g[j], g[i] })
		groups[k] = g
	}

	selected := make([]IntroPoint, 0, min(len(intros), maxCount))
	idx := make(map[string]int, len(keys))
	for len(selected) < maxCount {
		progressed := false
		for _, k := range keys {
			if len(selected) >= maxCount {
				break
			}
			g := groups[k]
			pos := idx[k]
			if pos < len(g) {
				selected = append(selected, g[pos])
				idx[k] = pos + 1
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}

	cryptoShuffle(len(selected), func(i, j int) { selected[i], selected[j] = selected[j], selected[i] })
	return selected
}

func cryptoShuffle(n int, swap func(i, j int)) {
	for i := n - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			continue
		}
		swap(i, int(jBig.Int64()))
	}
}

// BuildMasterV3Descriptor builds, recertifies, encrypts, and signs a complete
// Tor v3 master superdescriptor (hs-descriptor 3) for masterKey at the given
// (periodNum, periodLen, revisionCounter).
func BuildMasterV3Descriptor(masterKey *V3Key, periodNum, periodLen, revisionCounter uint64, intros []IntroPoint, singleOnion bool) (string, error) {
	if masterKey == nil {
		return "", ErrInvalidV3Key
	}
	if periodLen == 0 {
		periodLen = DefaultTimePeriodLength
	}

	blindedKey, err := BlindV3Key(masterKey, periodNum, periodLen)
	if err != nil {
		return "", err
	}
	defer blindedKey.Zero()

	descSignPubSlice, descSignPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("tor desc: generate descriptor signing key: %w", err)
	}
	defer clear(descSignPriv)
	var descSignPub [32]byte
	copy(descSignPub[:], descSignPubSlice)

	signWithDescKey := func(msg []byte) [64]byte {
		var sig [64]byte
		copy(sig[:], ed25519.Sign(descSignPriv, msg))
		return sig
	}

	expHours := uint32((time.Now().UTC().Unix() + descriptorCertLifetimeHours*3600 + 3599) / 3600)

	// 1. Build inner encrypted layer plaintext (layer 2).
	selected := SelectBalancedIntroPoints(intros, MaxDescriptorIntroPoints)
	var inner strings.Builder
	inner.WriteString("create2-formats 2\n")
	if singleOnion {
		inner.WriteString("single-onion-service\n")
	}
	for _, ip := range selected {
		authCertRaw, cerr := BuildTorEd25519Cert(certTypeIntroAuthKey, certKeyTypeEd25519, ip.AuthPub, descSignPub, expHours, signWithDescKey)
		if cerr != nil {
			return "", fmt.Errorf("tor desc: build auth-key cert: %w", cerr)
		}
		encKeyType := ip.EncKeyType
		if encKeyType == 0 {
			encKeyType = certKeyTypeEncCross
		}
		encCertRaw, cerr := BuildTorEd25519Cert(certTypeIntroEncKey, encKeyType, ip.EncCrossPub, descSignPub, expHours, signWithDescKey)
		if cerr != nil {
			return "", fmt.Errorf("tor desc: build enc-key-cert: %w", cerr)
		}

		inner.WriteString("introduction-point ")
		inner.WriteString(ip.LinkSpecifiers)
		inner.WriteByte('\n')
		inner.WriteString("onion-key ntor ")
		inner.WriteString(ip.OnionKeyNtor)
		inner.WriteByte('\n')
		inner.WriteString("auth-key\n")
		inner.WriteString(encodePEMBlock("ED25519 CERT", authCertRaw))
		inner.WriteByte('\n')
		inner.WriteString("enc-key ntor ")
		inner.WriteString(ip.EncKeyNtor)
		inner.WriteByte('\n')
		inner.WriteString("enc-key-cert\n")
		inner.WriteString(encodePEMBlock("ED25519 CERT", encCertRaw))
		inner.WriteByte('\n')
	}

	subcred := DeriveSubcredential(masterKey.PublicKey, blindedKey.PublicKey)

	// 2. Encrypt inner layer (layer 2 -> "encrypted").
	layer2Blob, err := encryptDescriptorLayer([]byte(inner.String()), blindedKey.PublicKey, subcred, revisionCounter, false)
	if err != nil {
		return "", err
	}

	// 3. Build middle layer plaintext (layer 1: x25519 dummy client auth + encrypted block).
	ephemKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("tor desc: generate ephemeral x25519 key: %w", err)
	}
	var middle strings.Builder
	middle.WriteString("desc-auth-type x25519\n")
	middle.WriteString("desc-auth-ephemeral-key ")
	middle.WriteString(base64.StdEncoding.EncodeToString(ephemKey.PublicKey().Bytes()))
	middle.WriteByte('\n')

	for i := 0; i < dummyAuthClientCount; i++ {
		var cid [8]byte
		var iv [16]byte
		var ec [16]byte
		if _, err := io.ReadFull(rand.Reader, cid[:]); err != nil {
			return "", err
		}
		if _, err := io.ReadFull(rand.Reader, iv[:]); err != nil {
			return "", err
		}
		if _, err := io.ReadFull(rand.Reader, ec[:]); err != nil {
			return "", err
		}
		// Ensure non-zero dummy fields matching C Tor assertions.
		cid[0] |= 1
		iv[0] |= 1
		ec[0] |= 1
		middle.WriteString("auth-client ")
		middle.WriteString(base64.RawStdEncoding.EncodeToString(cid[:]))
		middle.WriteByte(' ')
		middle.WriteString(base64.RawStdEncoding.EncodeToString(iv[:]))
		middle.WriteByte(' ')
		middle.WriteString(base64.RawStdEncoding.EncodeToString(ec[:]))
		middle.WriteByte('\n')
	}
	middle.WriteString("encrypted\n")
	middle.WriteString(encodePEMBlock("MESSAGE", layer2Blob))

	// 4. Superencrypt middle layer (10,000-byte NUL padding applied inside encryptDescriptorLayer).
	layer1Blob, err := encryptDescriptorLayer([]byte(middle.String()), blindedKey.PublicKey, subcred, revisionCounter, true)
	if err != nil {
		return "", err
	}

	// 5. Build outer descriptor signing cert (0x08) signed by blinded master key.
	descSignCertRaw, err := BuildTorEd25519Cert(certTypeDescSigningKey, certKeyTypeEd25519, descSignPub, blindedKey.PublicKey, expHours, blindedKey.Sign)
	if err != nil {
		return "", fmt.Errorf("tor desc: build descriptor-signing-key-cert: %w", err)
	}

	var outer strings.Builder
	outer.WriteString("hs-descriptor 3\n")
	outer.WriteString("descriptor-lifetime ")
	outer.WriteString(strconv.Itoa(descriptorLifetimeMinutes))
	outer.WriteByte('\n')
	outer.WriteString("descriptor-signing-key-cert\n")
	outer.WriteString(encodePEMBlock("ED25519 CERT", descSignCertRaw))
	outer.WriteByte('\n')
	outer.WriteString("revision-counter ")
	outer.WriteString(strconv.FormatUint(revisionCounter, 10))
	outer.WriteByte('\n')
	outer.WriteString("superencrypted\n")
	outer.WriteString(encodePEMBlock("MESSAGE", layer1Blob))
	outer.WriteByte('\n')

	// 6. Sign all outer fields prefixed with "Tor onion service descriptor sig v3".
	bodyToSign := outer.String()
	prefixed := make([]byte, 0, len(descSigPrefix)+len(bodyToSign))
	prefixed = append(prefixed, descSigPrefix...)
	prefixed = append(prefixed, bodyToSign...)
	outerSig := ed25519.Sign(descSignPriv, prefixed)

	outer.WriteString("signature ")
	outer.WriteString(base64.RawStdEncoding.EncodeToString(outerSig))
	outer.WriteByte('\n')
	return outer.String(), nil
}
