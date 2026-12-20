package shield

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"golang.org/x/sync/singleflight"
)

// Privacy Pass (RFC 9576 / RFC 9577 / RFC 9578 / RFC 9474) wire constants for
// Blind RSA (2048-bit) Token Type 0x0002.
const (
	PrivacyPassTokenTypeBlindRSA uint16 = 0x0002

	ppRSAKeyBits            = 2048
	ppRSAKeyBytes           = ppRSAKeyBits / 8 // 256
	ppHashLen               = sha512.Size384   // 48 (SHA-384)
	ppSaltLen               = sha512.Size384   // 48 (RFC 9578 §6.3)
	ppNonceLen              = 32
	ppChallengeDigestLen    = 32
	ppTokenKeyIDLen         = 32
	ppTokenRequestLen       = 2 + 1 + ppRSAKeyBytes                                                   // 259
	ppTokenLen              = 2 + ppNonceLen + ppChallengeDigestLen + ppTokenKeyIDLen + ppRSAKeyBytes // 354
	ppMaxIssuerReqBodyBytes = 1024
	ppMaxDirectoryBodyBytes = 64 * 1024
	ppDefaultReplayTTL      = time.Hour
	ppDefaultMaxReplay      = 100_000
	ppExternalCacheTTL      = 5 * time.Minute
	ppExternalNegCacheTTL   = 60 * time.Second
	ppUnknownKeyNegCacheTTL = 60 * time.Second
	ppMaxCachedExternal     = 64
	ppMaxUnknownKeyNegCache = 4096

	MediaTypePrivateTokenDirectory = "application/private-token-issuer-directory"
	MediaTypePrivateTokenRequest   = "application/private-token-request"
	MediaTypePrivateTokenResponse  = "application/private-token-response"
)

var (
	oidRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidSHA384    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}

	ErrPPInvalidKey            = errors.New("shield: invalid privacy pass RSA-2048 key")
	ErrPPInvalidRequest        = errors.New("shield: invalid privacy pass token request")
	ErrPPUnknownKeyID          = errors.New("shield: unknown privacy pass token key id")
	ErrPPInvalidToken          = errors.New("shield: invalid privacy pass token")
	ErrPPChallengeMismatch     = errors.New("shield: privacy pass challenge digest mismatch")
	ErrPPVerificationFailed    = errors.New("shield: privacy pass signature verification failed")
	ErrPPReplayed              = errors.New("shield: privacy pass token already redeemed")
	ErrPPExternalIssuerBlocked = errors.New("shield: external privacy pass issuer URL blocked by SSRF policy")
)

// PrivacyPassKeyPair holds an RSA-2048 issuer keypair and its RFC 9578 metadata.
type PrivacyPassKeyPair struct {
	PrivateKey  *rsa.PrivateKey
	PublicKey   *rsa.PublicKey
	TokenKeyDER []byte // RFC 9578 §6.4 RSASSA-PSS SubjectPublicKeyInfo DER
	TokenKeyB64 string // unpadded base64url of TokenKeyDER
	TokenKeyID  [ppTokenKeyIDLen]byte
	NotBefore   time.Time
}

// PrivacyPassPublicKey holds a parsed public key (self-hosted or external issuer).
type PrivacyPassPublicKey struct {
	PublicKey   *rsa.PublicKey
	TokenKeyDER []byte
	TokenKeyB64 string
	TokenKeyID  [ppTokenKeyIDLen]byte
	IssuerName  string
}

// TokenChallenge models an RFC 9577 §2.1 Privacy Pass TokenChallenge.
type TokenChallenge struct {
	TokenType         uint16
	IssuerName        string
	RedemptionContext []byte // empty (0 bytes) or 32 bytes
	OriginInfo        string // comma-separated origin hostnames or empty
}

// MarshalBinary encodes the TokenChallenge per RFC 9577 §2.1.
func (tc TokenChallenge) MarshalBinary() ([]byte, error) {
	if len(tc.IssuerName) > 65535 || len(tc.OriginInfo) > 65535 {
		return nil, ErrPPInvalidToken
	}
	if len(tc.RedemptionContext) != 0 && len(tc.RedemptionContext) != 32 {
		return nil, ErrPPInvalidToken
	}
	tt := tc.TokenType
	if tt == 0 {
		tt = PrivacyPassTokenTypeBlindRSA
	}
	buf := make([]byte, 0, 2+2+len(tc.IssuerName)+1+len(tc.RedemptionContext)+2+len(tc.OriginInfo))
	buf = binary.BigEndian.AppendUint16(buf, tt)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(tc.IssuerName)))
	buf = append(buf, tc.IssuerName...)
	buf = append(buf, byte(len(tc.RedemptionContext)))
	buf = append(buf, tc.RedemptionContext...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(tc.OriginInfo)))
	buf = append(buf, tc.OriginInfo...)
	return buf, nil
}

// Digest returns the SHA-256 challenge_digest of the serialized TokenChallenge.
func (tc TokenChallenge) Digest() ([ppChallengeDigestLen]byte, error) {
	raw, err := tc.MarshalBinary()
	if err != nil {
		return [ppChallengeDigestLen]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

// PrivacyPassToken is a decoded RFC 9578 §2.2 Type 0x0002 Privacy Pass token.
type PrivacyPassToken struct {
	TokenType       uint16
	Nonce           [ppNonceLen]byte
	ChallengeDigest [ppChallengeDigestLen]byte
	TokenKeyID      [ppTokenKeyIDLen]byte
	Authenticator   [ppRSAKeyBytes]byte
	rawPrefix       [2 + ppNonceLen + ppChallengeDigestLen + ppTokenKeyIDLen]byte
}

// MarshalBinary serializes a PrivacyPassToken into its 354-byte wire format.
func (t PrivacyPassToken) MarshalBinary() []byte {
	out := make([]byte, ppTokenLen)
	binary.BigEndian.PutUint16(out[0:2], t.TokenType)
	copy(out[2:34], t.Nonce[:])
	copy(out[34:66], t.ChallengeDigest[:])
	copy(out[66:98], t.TokenKeyID[:])
	copy(out[98:354], t.Authenticator[:])
	return out
}

// AuthenticatorInput returns the 98-byte signed prefix (token_type || nonce || challenge_digest || token_key_id).
func (t PrivacyPassToken) AuthenticatorInput() []byte {
	out := make([]byte, 2+ppNonceLen+ppChallengeDigestLen+ppTokenKeyIDLen)
	binary.BigEndian.PutUint16(out[0:2], t.TokenType)
	copy(out[2:34], t.Nonce[:])
	copy(out[34:66], t.ChallengeDigest[:])
	copy(out[66:98], t.TokenKeyID[:])
	return out
}

// ParsePrivacyPassToken decodes a 354-byte RFC 9578 Type 0x0002 wire token.
func ParsePrivacyPassToken(raw []byte) (PrivacyPassToken, error) {
	if len(raw) != ppTokenLen {
		return PrivacyPassToken{}, ErrPPInvalidToken
	}
	var tok PrivacyPassToken
	tok.TokenType = binary.BigEndian.Uint16(raw[0:2])
	if tok.TokenType != PrivacyPassTokenTypeBlindRSA {
		return PrivacyPassToken{}, ErrPPInvalidToken
	}
	copy(tok.Nonce[:], raw[2:34])
	copy(tok.ChallengeDigest[:], raw[34:66])
	copy(tok.TokenKeyID[:], raw[66:98])
	copy(tok.Authenticator[:], raw[98:354])
	copy(tok.rawPrefix[:], raw[0:98])
	return tok, nil
}

// --- ASN.1 RSASSA-PSS SubjectPublicKeyInfo (RFC 4055 / RFC 9578 §6.4) ---

type rsaPSSParamsASN1 struct {
	HashAlgorithm    pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
	MaskGenAlgorithm pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
	SaltLength       int                      `asn1:"explicit,tag:2"`
}

type subjectPublicKeyInfoASN1 struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// MarshalRSAPSSPublicKeyDER encodes an RSA-2048 public key as an RFC 9578 §6.4
// RSASSA-PSS SubjectPublicKeyInfo (SHA-384, MGF1-SHA384, saltLength=48).
func MarshalRSAPSSPublicKeyDER(pub *rsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.N == nil || pub.N.BitLen() != ppRSAKeyBits || pub.E != 65537 {
		return nil, ErrPPInvalidKey
	}
	sha384Alg := pkix.AlgorithmIdentifier{
		Algorithm: oidSHA384,
	}
	sha384AlgDER, err := asn1.Marshal(sha384Alg)
	if err != nil {
		return nil, err
	}
	params := rsaPSSParamsASN1{
		HashAlgorithm: sha384Alg,
		MaskGenAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: oidMGF1,
			Parameters: asn1.RawValue{
				FullBytes: sha384AlgDER,
			},
		},
		SaltLength: ppSaltLen,
	}
	paramsDER, err := asn1.Marshal(params)
	if err != nil {
		return nil, err
	}
	pkcs1 := x509.MarshalPKCS1PublicKey(pub)
	spki := subjectPublicKeyInfoASN1{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: oidRSASSAPSS,
			Parameters: asn1.RawValue{
				FullBytes: paramsDER,
			},
		},
		SubjectPublicKey: asn1.BitString{
			Bytes:     pkcs1,
			BitLength: len(pkcs1) * 8,
		},
	}
	return asn1.Marshal(spki)
}

// ParsePrivacyPassPublicKeyDER parses either an RFC 9578 RSASSA-PSS SPKI or a
// standard PKIX rsaEncryption SPKI into an RSA-2048 *rsa.PublicKey.
func ParsePrivacyPassPublicKeyDER(der []byte) (*rsa.PublicKey, error) {
	if len(der) == 0 || len(der) > 4096 {
		return nil, ErrPPInvalidKey
	}
	// Try standard PKIX first (handles rsaEncryption SPKI).
	if pubAny, err := x509.ParsePKIXPublicKey(der); err == nil {
		pub, ok := pubAny.(*rsa.PublicKey)
		if !ok || pub.N == nil || pub.N.BitLen() != ppRSAKeyBits || pub.E != 65537 {
			return nil, ErrPPInvalidKey
		}
		return pub, nil
	}
	// Parse RSASSA-PSS SPKI (RFC 9578 §6.4).
	var spki subjectPublicKeyInfoASN1
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil || len(rest) != 0 {
		return nil, ErrPPInvalidKey
	}
	if !spki.Algorithm.Algorithm.Equal(oidRSASSAPSS) {
		return nil, ErrPPInvalidKey
	}
	pub, err := x509.ParsePKCS1PublicKey(spki.SubjectPublicKey.RightAlign())
	if err != nil || pub.N == nil || pub.N.BitLen() != ppRSAKeyBits || pub.E != 65537 {
		return nil, ErrPPInvalidKey
	}
	return pub, nil
}

// GeneratePrivacyPassKeyPair creates a fresh RSA-2048 Privacy Pass issuer keypair.
func GeneratePrivacyPassKeyPair(notBefore time.Time) (*PrivacyPassKeyPair, error) {
	priv, err := rsa.GenerateKey(rand.Reader, ppRSAKeyBits)
	if err != nil {
		return nil, err
	}
	return newPrivacyPassKeyPair(priv, notBefore)
}

// LoadPrivacyPassKeyPair parses a PEM-encoded PKCS#8 or PKCS#1 RSA-2048 private key
// (e.g. replicated via Raft) into a PrivacyPassKeyPair.
func LoadPrivacyPassKeyPair(pemBytes []byte, notBefore time.Time) (*PrivacyPassKeyPair, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, ErrPPInvalidKey
	}
	var priv *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		var ok bool
		priv, ok = k.(*rsa.PrivateKey)
		if !ok {
			return nil, ErrPPInvalidKey
		}
	} else if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		priv = k
	} else {
		return nil, ErrPPInvalidKey
	}
	return newPrivacyPassKeyPair(priv, notBefore)
}

// LoadPrivacyPassKeyPairDER parses raw PKCS#8 or PKCS#1 DER RSA-2048 private key bytes
// (as stored in pb.ShieldPrivacyPassIssuer / pb.ShieldPPKey via Raft).
func LoadPrivacyPassKeyPairDER(derBytes []byte, notBefore time.Time) (*PrivacyPassKeyPair, error) {
	if len(derBytes) == 0 {
		return nil, ErrPPInvalidKey
	}
	var priv *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(derBytes); err == nil {
		var ok bool
		priv, ok = k.(*rsa.PrivateKey)
		if !ok {
			return nil, ErrPPInvalidKey
		}
	} else if k, err := x509.ParsePKCS1PrivateKey(derBytes); err == nil {
		priv = k
	} else {
		return nil, ErrPPInvalidKey
	}
	return newPrivacyPassKeyPair(priv, notBefore)
}

// SyncIssuerProto loads active + retiring RSA-2048 issuer keys from a Raft-replicated
// pb.ShieldPrivacyPassIssuer record. Passing nil clears the keys.
func (m *PrivacyPassManager) SyncIssuerProto(iss *pb.ShieldPrivacyPassIssuer) error {
	if iss == nil || len(iss.GetRsaPrivateKeyDer()) == 0 {
		m.SetIssuerKeys(nil, nil)
		return nil
	}
	notBefore := time.Unix(iss.GetCreatedAtUnix(), 0).UTC()
	active, err := LoadPrivacyPassKeyPairDER(iss.GetRsaPrivateKeyDer(), notBefore)
	if err != nil {
		return err
	}
	var retiring *PrivacyPassKeyPair
	nowUnix := m.now().Unix()
	for _, rk := range iss.GetRetiringKeys() {
		if rk == nil || len(rk.GetRsaPrivateKeyDer()) == 0 {
			continue
		}
		if rk.GetRetireAtUnix() > 0 && nowUnix > rk.GetRetireAtUnix() {
			continue
		}
		if kp, rkErr := LoadPrivacyPassKeyPairDER(rk.GetRsaPrivateKeyDer(), time.Unix(rk.GetCreatedAtUnix(), 0).UTC()); rkErr == nil {
			retiring = kp
			break
		}
	}
	m.SetIssuerKeys(active, retiring)
	return nil
}

// MarshalPrivateKeyPEM serializes the keypair's private key as PKCS#8 PEM for Raft storage.
func (kp *PrivacyPassKeyPair) MarshalPrivateKeyPEM() ([]byte, error) {
	if kp == nil || kp.PrivateKey == nil {
		return nil, ErrPPInvalidKey
	}
	der, err := x509.MarshalPKCS8PrivateKey(kp.PrivateKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func newPrivacyPassKeyPair(priv *rsa.PrivateKey, notBefore time.Time) (*PrivacyPassKeyPair, error) {
	if priv == nil || priv.N == nil || priv.N.BitLen() != ppRSAKeyBits || priv.E != 65537 {
		return nil, ErrPPInvalidKey
	}
	priv.Precompute()
	spkiDER, err := MarshalRSAPSSPublicKeyDER(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	keyID := sha256.Sum256(spkiDER)
	return &PrivacyPassKeyPair{
		PrivateKey:  priv,
		PublicKey:   &priv.PublicKey,
		TokenKeyDER: spkiDER,
		TokenKeyB64: base64.RawURLEncoding.EncodeToString(spkiDER),
		TokenKeyID:  keyID,
		NotBefore:   notBefore,
	}, nil
}

// --- Pure-Go RFC 9474 RSABSSA-SHA384-PSS-Deterministic (Type 0x0002) ---

// BlindState holds the client-side blinding state needed by BlindRSAClientFinalize.
type BlindState struct {
	Message []byte
	Inv     *big.Int
}

// BlindRSAClientBlind implements RFC 9474 §4.3.1 Blind for RSABSSA-SHA384-PSS-Deterministic.
// Used by Privacy Pass clients and tests to generate blinded_msg for POST /.edge/pp-issue.
func BlindRSAClientBlind(pub *rsa.PublicKey, msg []byte) (blindedMsg []byte, state BlindState, err error) {
	if pub == nil || pub.N == nil || pub.N.BitLen() != ppRSAKeyBits {
		return nil, BlindState{}, ErrPPInvalidKey
	}
	salt := make([]byte, ppSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, BlindState{}, err
	}
	em, err := emsaPSSEncodeSHA384(msg, pub.N.BitLen()-1, salt)
	if err != nil {
		return nil, BlindState{}, err
	}
	m := new(big.Int).SetBytes(em)
	if !isCoprime(m, pub.N) {
		return nil, BlindState{}, ErrPPInvalidRequest
	}

	r, rInv, err := randomCoprimeAndInverse(pub.N)
	if err != nil {
		return nil, BlindState{}, err
	}
	// blinded = m * r^e mod N
	e := big.NewInt(int64(pub.E))
	rPowE := new(big.Int).Exp(r, e, pub.N)
	blinded := new(big.Int).Mul(m, rPowE)
	blinded.Mod(blinded, pub.N)

	blindedBytes := make([]byte, ppRSAKeyBytes)
	blinded.FillBytes(blindedBytes)

	msgCopy := append([]byte(nil), msg...)
	return blindedBytes, BlindState{Message: msgCopy, Inv: rInv}, nil
}

// BlindRSABlindSign implements RFC 9474 §4.3.2 BlindSign using CRT with RSA blinding
// (mitigating timing side-channels) and a verification check against fault attacks.
func BlindRSABlindSign(priv *rsa.PrivateKey, blindedMsg []byte) ([]byte, error) {
	if priv == nil || priv.N == nil || priv.N.BitLen() != ppRSAKeyBits {
		return nil, ErrPPInvalidKey
	}
	if len(blindedMsg) != ppRSAKeyBytes {
		return nil, ErrPPInvalidRequest
	}
	z := new(big.Int).SetBytes(blindedMsg)
	if z.Sign() <= 0 || z.Cmp(priv.N) >= 0 || !isCoprime(z, priv.N) {
		return nil, ErrPPInvalidRequest
	}

	// Timing-attack blinding: pick random b coprime to N, compute s = ((z * b^e)^d) * b^-1 mod N.
	b, bInv, err := randomCoprimeAndInverse(priv.N)
	if err != nil {
		return nil, err
	}
	e := big.NewInt(int64(priv.E))
	bPowE := new(big.Int).Exp(b, e, priv.N)
	zBlinded := new(big.Int).Mul(z, bPowE)
	zBlinded.Mod(zBlinded, priv.N)

	sBlinded := rsaPrivateExp(priv, zBlinded)
	s := new(big.Int).Mul(sBlinded, bInv)
	s.Mod(s, priv.N)

	// RFC 9474 §4.3.2 fault check: verify s^e mod N == z.
	check := new(big.Int).Exp(s, e, priv.N)
	if check.Cmp(z) != 0 {
		return nil, ErrPPVerificationFailed
	}

	out := make([]byte, ppRSAKeyBytes)
	s.FillBytes(out)
	return out, nil
}

// BlindRSAClientFinalize implements RFC 9474 §4.3.3 Finalize, unblinding blindSig
// and verifying the resulting RSASSA-PSS-SHA384 signature against pub.
func BlindRSAClientFinalize(pub *rsa.PublicKey, state BlindState, blindSig []byte) ([]byte, error) {
	if pub == nil || pub.N == nil || pub.N.BitLen() != ppRSAKeyBits {
		return nil, ErrPPInvalidKey
	}
	if len(blindSig) != ppRSAKeyBytes || state.Inv == nil {
		return nil, ErrPPInvalidToken
	}
	sBlind := new(big.Int).SetBytes(blindSig)
	if sBlind.Cmp(pub.N) >= 0 {
		return nil, ErrPPInvalidToken
	}
	sigInt := new(big.Int).Mul(sBlind, state.Inv)
	sigInt.Mod(sigInt, pub.N)

	sig := make([]byte, ppRSAKeyBytes)
	sigInt.FillBytes(sig)

	if err := VerifyBlindRSASignature(pub, state.Message, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

// VerifyBlindRSASignature verifies an RSASSA-PSS (SHA-384, MGF1-SHA384, saltLen=48)
// signature over msg against an RSA-2048 public key.
func VerifyBlindRSASignature(pub *rsa.PublicKey, msg, sig []byte) error {
	if pub == nil || pub.N == nil || pub.N.BitLen() != ppRSAKeyBits {
		return ErrPPInvalidKey
	}
	if len(sig) != ppRSAKeyBytes {
		return ErrPPInvalidToken
	}
	digest := sha512.Sum384(msg)
	err := rsa.VerifyPSS(pub, crypto.SHA384, digest[:], sig, &rsa.PSSOptions{
		SaltLength: ppSaltLen,
		Hash:       crypto.SHA384,
	})
	if err != nil {
		return ErrPPVerificationFailed
	}
	return nil
}

// rsaPrivateExp computes c^d mod N using CRT when precomputed parameters are present.
func rsaPrivateExp(priv *rsa.PrivateKey, c *big.Int) *big.Int {
	if len(priv.Primes) == 2 && priv.Precomputed.Dp != nil && priv.Precomputed.Dq != nil && priv.Precomputed.Qinv != nil {
		p := priv.Primes[0]
		q := priv.Primes[1]
		m1 := new(big.Int).Exp(c, priv.Precomputed.Dp, p)
		m2 := new(big.Int).Exp(c, priv.Precomputed.Dq, q)
		m1.Sub(m1, m2)
		if m1.Sign() < 0 {
			m1.Add(m1, p)
		}
		h := new(big.Int).Mul(m1, priv.Precomputed.Qinv)
		h.Mod(h, p)
		h.Mul(h, q)
		h.Add(h, m2)
		return h
	}
	return new(big.Int).Exp(c, priv.D, priv.N)
}

func isCoprime(a, n *big.Int) bool {
	if a.Sign() <= 0 || n.Sign() <= 0 {
		return false
	}
	return new(big.Int).GCD(nil, nil, a, n).Cmp(big.NewInt(1)) == 0
}

func randomCoprimeAndInverse(n *big.Int) (*big.Int, *big.Int, error) {
	one := big.NewInt(1)
	maxVal := new(big.Int).Sub(n, one)
	for i := 0; i < 64; i++ {
		r, err := rand.Int(rand.Reader, maxVal)
		if err != nil {
			return nil, nil, err
		}
		r.Add(r, one)
		inv := new(big.Int).ModInverse(r, n)
		if inv != nil {
			return r, inv, nil
		}
	}
	return nil, nil, errors.New("shield: failed to generate coprime blinding factor")
}

// emsaPSSEncodeSHA384 implements RFC 8017 §9.1.1 EMSA-PSS-ENCODE with SHA-384 and MGF1-SHA384.
func emsaPSSEncodeSHA384(msg []byte, emBits int, salt []byte) ([]byte, error) {
	hLen := ppHashLen
	sLen := len(salt)
	emLen := (emBits + 7) / 8
	if emLen < hLen+sLen+2 {
		return nil, ErrPPInvalidKey
	}

	mHash := sha512.Sum384(msg)

	// M' = 0x00*8 || mHash || salt
	h := sha512.New384()
	var prefix [8]byte
	h.Write(prefix[:])
	h.Write(mHash[:])
	h.Write(salt)
	digestH := h.Sum(nil) // 48 bytes

	dbLen := emLen - hLen - 1
	db := make([]byte, dbLen)
	db[dbLen-sLen-1] = 0x01
	copy(db[dbLen-sLen:], salt)

	dbMask := mgf1SHA384(digestH, dbLen)
	for i := range db {
		db[i] ^= dbMask[i]
	}

	// Clear leftmost 8*emLen - emBits bits.
	unusedBits := uint(8*emLen - emBits)
	if unusedBits > 0 && unusedBits < 8 {
		db[0] &= 0xff >> unusedBits
	}

	em := make([]byte, emLen)
	copy(em, db)
	copy(em[dbLen:], digestH)
	em[emLen-1] = 0xbc
	return em, nil
}

func mgf1SHA384(seed []byte, outLen int) []byte {
	out := make([]byte, 0, outLen+ppHashLen)
	var counter [4]byte
	h := sha512.New384()
	for c := uint32(0); len(out) < outLen; c++ {
		binary.BigEndian.PutUint32(counter[:], c)
		h.Reset()
		h.Write(seed)
		h.Write(counter[:])
		out = h.Sum(out)
	}
	return out[:outLen]
}

// --- RFC 9578 Issuer Directory & Manager ---

type ppDirectoryDocument struct {
	IssuerRequestURI string               `json:"issuer-request-uri"`
	TokenKeys        []ppDirectoryKeyItem `json:"token-keys"`
}

type ppDirectoryKeyItem struct {
	TokenType uint16 `json:"token-type"`
	TokenKey  string `json:"token-key"`
	NotBefore int64  `json:"not-before,omitempty"`
}

type externalIssuerCacheEntry struct {
	keys      []*PrivacyPassPublicKey
	err       error
	fetchedAt time.Time
	expiresAt time.Time
}

// PrivacyPassManager manages self-hosted RFC 9578 Blind RSA (Type 0x0002) token
// issuance, key rotation (active + retiring), single-use nonce replay defense,
// and SSRF-safe external issuer directory verification.
type PrivacyPassManager struct {
	now              func() time.Time
	maxReplayEntries int

	keyMu    sync.RWMutex
	active   *PrivacyPassKeyPair
	retiring *PrivacyPassKeyPair

	replayMu  sync.Mutex
	used      map[[ppNonceLen]byte]int64
	lastSweep int64

	extMu            sync.Mutex
	extCache         map[string]*externalIssuerCacheEntry
	extUnknownNeg    map[[ppTokenKeyIDLen]byte]time.Time
	extSF            singleflight.Group
	extHTTPClient    *http.Client
	allowInsecureURL bool // test-only override
}

// NewPrivacyPassManager creates a PrivacyPassManager. Keys may be set later via
// SetIssuerKeys (e.g. from Raft) or lazily auto-generated when self-issuance runs.
func NewPrivacyPassManager(nowFn func() time.Time) *PrivacyPassManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &PrivacyPassManager{
		now:              nowFn,
		maxReplayEntries: ppDefaultMaxReplay,
		used:             make(map[[ppNonceLen]byte]int64),
		extCache:         make(map[string]*externalIssuerCacheEntry),
		extUnknownNeg:    make(map[[ppTokenKeyIDLen]byte]time.Time),
		extHTTPClient:    newSSRFSafePPClient(),
	}
}

// SetIssuerKeys atomically replaces the active and optional retiring RSA-2048
// issuer keys (used for zero-downtime Raft key rotation).
func (m *PrivacyPassManager) SetIssuerKeys(active, retiring *PrivacyPassKeyPair) {
	m.keyMu.Lock()
	m.active = active
	m.retiring = retiring
	m.keyMu.Unlock()
}

// IssuerKeys returns the current active and retiring issuer keypairs.
func (m *PrivacyPassManager) IssuerKeys() (active, retiring *PrivacyPassKeyPair) {
	m.keyMu.RLock()
	active, retiring = m.active, m.retiring
	m.keyMu.RUnlock()
	return active, retiring
}

// EnsureActiveKey returns the active issuer keypair, lazily generating an
// ephemeral RSA-2048 keypair if none has been configured via Raft yet.
func (m *PrivacyPassManager) EnsureActiveKey() (*PrivacyPassKeyPair, error) {
	m.keyMu.RLock()
	if m.active != nil {
		k := m.active
		m.keyMu.RUnlock()
		return k, nil
	}
	m.keyMu.RUnlock()

	kp, err := GeneratePrivacyPassKeyPair(m.now().UTC())
	if err != nil {
		return nil, err
	}
	m.keyMu.Lock()
	if m.active == nil {
		m.active = kp
	}
	k := m.active
	m.keyMu.Unlock()
	return k, nil
}

// ServeDirectory serves GET /.well-known/private-token-issuer-directory per RFC 9578 §4.
func (m *PrivacyPassManager) ServeDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	active, retiring := m.IssuerKeys()
	if active == nil {
		var err error
		active, err = m.EnsureActiveKey()
		if err != nil {
			http.Error(w, "issuer unavailable", http.StatusServiceUnavailable)
			return
		}
	}

	keys := make([]ppDirectoryKeyItem, 0, 2)
	keys = append(keys, ppDirectoryKeyItem{
		TokenType: PrivacyPassTokenTypeBlindRSA,
		TokenKey:  active.TokenKeyB64,
		NotBefore: active.NotBefore.Unix(),
	})
	if retiring != nil && retiring.TokenKeyB64 != active.TokenKeyB64 {
		keys = append(keys, ppDirectoryKeyItem{
			TokenType: PrivacyPassTokenTypeBlindRSA,
			TokenKey:  retiring.TokenKeyB64,
			NotBefore: retiring.NotBefore.Unix(),
		})
	}

	doc := ppDirectoryDocument{
		IssuerRequestURI: EndpointPPIssue,
		TokenKeys:        keys,
	}
	body, err := json.Marshal(doc)
	if err != nil {
		http.Error(w, "marshal directory", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", MediaTypePrivateTokenDirectory)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// ServeIssue serves POST /.edge/pp-issue (RFC 9578 §6.1–6.2).
// Callers MUST gate this endpoint behind verified clearance/auth/Halo session before calling,
// or pass verified == false to emit a 401 Unauthorized response.
func (m *PrivacyPassManager) ServeIssue(w http.ResponseWriter, r *http.Request, verified bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !verified {
		http.Error(w, "client verification required", http.StatusUnauthorized)
		return
	}

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	if ct != MediaTypePrivateTokenRequest {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, ppMaxIssuerReqBodyBytes+1))
	if err != nil || len(raw) != ppTokenRequestLen {
		http.Error(w, "invalid token request", http.StatusBadRequest)
		return
	}

	tokenType := binary.BigEndian.Uint16(raw[0:2])
	if tokenType != PrivacyPassTokenTypeBlindRSA {
		http.Error(w, "unsupported token type", http.StatusUnprocessableEntity)
		return
	}
	truncatedKeyID := raw[2]
	blindedMsg := raw[3:]

	active, retiring := m.IssuerKeys()
	if active == nil {
		active, err = m.EnsureActiveKey()
		if err != nil {
			http.Error(w, "issuer unavailable", http.StatusServiceUnavailable)
			return
		}
	}

	var chosen *PrivacyPassKeyPair
	if active != nil && active.TokenKeyID[0] == truncatedKeyID {
		chosen = active
	} else if retiring != nil && retiring.TokenKeyID[0] == truncatedKeyID {
		chosen = retiring
	}
	if chosen == nil {
		http.Error(w, "unknown token key", http.StatusUnprocessableEntity)
		return
	}

	blindSig, err := BlindRSABlindSign(chosen.PrivateKey, blindedMsg)
	if err != nil {
		http.Error(w, "invalid blinded message", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", MediaTypePrivateTokenResponse)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(blindSig)
}

// WWWAuthenticateHeader builds the RFC 9577 §2.1 WWW-Authenticate header value
// advertised on challenge responses when Privacy Pass is enabled for domain.
func (m *PrivacyPassManager) WWWAuthenticateHeader(domain string, cfg PrivacyPassConfig) string {
	if !cfg.Enabled {
		return ""
	}
	active, _ := m.IssuerKeys()
	if active == nil && cfg.SelfIssuer {
		var err error
		active, err = m.EnsureActiveKey()
		if err != nil {
			return ""
		}
	}
	if active == nil {
		return ""
	}
	issuerName := effectivePPIssuerName(domain, cfg)
	tc := TokenChallenge{
		TokenType:  PrivacyPassTokenTypeBlindRSA,
		IssuerName: issuerName,
		OriginInfo: normalizeDomain(domain),
	}
	rawChallenge, err := tc.MarshalBinary()
	if err != nil {
		return ""
	}
	return fmt.Sprintf("PrivateToken challenge=%s, token-key=%s",
		base64.URLEncoding.EncodeToString(rawChallenge),
		base64.URLEncoding.EncodeToString(active.TokenKeyDER),
	)
}

// VerifyAuthorizationHeader parses and validates an RFC 9577 `Authorization: PrivateToken token=...`
// header against self-hosted keys (active + retiring) and optionally configured external issuers,
// enforcing single-use nonce replay protection.
func (m *PrivacyPassManager) VerifyAuthorizationHeader(ctx context.Context, authHeader, domain string, cfg PrivacyPassConfig) (PrivacyPassToken, error) {
	if !cfg.Enabled {
		return PrivacyPassToken{}, ErrPPInvalidToken
	}
	rawTok, ok := extractPrivateTokenFromHeader(authHeader)
	if !ok {
		return PrivacyPassToken{}, ErrPPInvalidToken
	}
	tok, err := ParsePrivacyPassToken(rawTok)
	if err != nil {
		return PrivacyPassToken{}, err
	}

	// Collect candidate public keys matching tok.TokenKeyID.
	pubKey, issuerName := m.findMatchingKey(ctx, tok.TokenKeyID, domain, cfg)
	if pubKey == nil {
		return PrivacyPassToken{}, ErrPPUnknownKeyID
	}

	// Validate challenge_digest against expected TokenChallenges for this domain/issuer.
	if !matchesExpectedChallenge(tok.ChallengeDigest, domain, issuerName) {
		return PrivacyPassToken{}, ErrPPChallengeMismatch
	}

	// Verify RSASSA-PSS-SHA384 signature over the 98-byte authenticator_input.
	if err := VerifyBlindRSASignature(pubKey, tok.rawPrefix[:], tok.Authenticator[:]); err != nil {
		return PrivacyPassToken{}, err
	}

	// Enforce single-use nonce replay protection.
	ttl := cfg.TokenTTL
	if ttl <= 0 {
		ttl = ppDefaultReplayTTL
	}
	now := m.now().Unix()
	exp := now + int64(ttl.Seconds())
	if exp <= now {
		exp = now + 60
	}
	if !m.markNonceUsed(tok.Nonce, exp, now) {
		return PrivacyPassToken{}, ErrPPReplayed
	}

	return tok, nil
}

// HasPrivateTokenHeader reports whether the request carries an Authorization: PrivateToken header.
func HasPrivateTokenHeader(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, h := range r.Header.Values("Authorization") {
		if _, ok := extractPrivateTokenFromHeader(h); ok {
			return true
		}
	}
	return false
}

// extractPrivateTokenFromHeader parses `PrivateToken token=<b64url>` (quoted or unquoted).
func extractPrivateTokenFromHeader(header string) ([]byte, bool) {
	h := strings.TrimSpace(header)
	if len(h) < len("PrivateToken ") {
		return nil, false
	}
	if !strings.EqualFold(h[:len("PrivateToken")], "PrivateToken") {
		return nil, false
	}
	rest := strings.TrimSpace(h[len("PrivateToken"):])
	if rest == "" {
		return nil, false
	}
	// Parse comma-separated auth params (typically just token="...").
	for _, part := range strings.Split(rest, ",") {
		p := strings.TrimSpace(part)
		eq := strings.IndexByte(p, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(p[:eq]))
		if k != "token" {
			continue
		}
		v := strings.TrimSpace(p[eq+1:])
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		if v == "" || len(v) > 2048 {
			return nil, false
		}
		if b, err := base64.URLEncoding.DecodeString(v); err == nil {
			return b, true
		}
		if b, err := base64.RawURLEncoding.DecodeString(v); err == nil {
			return b, true
		}
		return nil, false
	}
	return nil, false
}

func effectivePPIssuerName(domain string, cfg PrivacyPassConfig) string {
	if n := normalizeDomain(cfg.IssuerName); n != "" {
		return n
	}
	return normalizeDomain(domain)
}

func matchesExpectedChallenge(digest [ppChallengeDigestLen]byte, domain, issuerName string) bool {
	normDom := normalizeDomain(domain)
	normIssuer := normalizeDomain(issuerName)
	if normDom == "" || normIssuer == "" {
		return false
	}
	// Strictly require origin-bound TokenChallenge matching OriginInfo == domain
	// so tokens minted for another site cannot be redeemed cross-origin.
	tc := TokenChallenge{
		TokenType:  PrivacyPassTokenTypeBlindRSA,
		IssuerName: normIssuer,
		OriginInfo: normDom,
	}
	d, err := tc.Digest()
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(d[:], digest[:]) == 1
}

func (m *PrivacyPassManager) findMatchingKey(ctx context.Context, keyID [ppTokenKeyIDLen]byte, domain string, cfg PrivacyPassConfig) (*rsa.PublicKey, string) {
	active, retiring := m.IssuerKeys()
	selfIssuer := effectivePPIssuerName(domain, cfg)
	if active != nil && subtle.ConstantTimeCompare(active.TokenKeyID[:], keyID[:]) == 1 {
		return active.PublicKey, selfIssuer
	}
	if retiring != nil && subtle.ConstantTimeCompare(retiring.TokenKeyID[:], keyID[:]) == 1 {
		return retiring.PublicKey, selfIssuer
	}
	if !cfg.AllowExternalIssuers || len(cfg.TrustedIssuerURLs) == 0 {
		return nil, ""
	}

	now := m.now()
	m.extMu.Lock()
	if exp, neg := m.extUnknownNeg[keyID]; neg && now.Before(exp) {
		m.extMu.Unlock()
		return nil, ""
	}
	m.extMu.Unlock()

	for _, rawURL := range cfg.TrustedIssuerURLs {
		keys, err := m.fetchExternalIssuerKeys(ctx, rawURL)
		if err != nil {
			continue
		}
		for _, k := range keys {
			if subtle.ConstantTimeCompare(k.TokenKeyID[:], keyID[:]) == 1 {
				return k.PublicKey, k.IssuerName
			}
		}
	}

	// Negative-cache unknown token_key_id for 60s to prevent external-fetch storms.
	m.extMu.Lock()
	if len(m.extUnknownNeg) >= ppMaxUnknownKeyNegCache {
		for k, exp := range m.extUnknownNeg {
			if now.After(exp) {
				delete(m.extUnknownNeg, k)
			}
		}
		if len(m.extUnknownNeg) >= ppMaxUnknownKeyNegCache {
			for k := range m.extUnknownNeg {
				delete(m.extUnknownNeg, k)
				break
			}
		}
	}
	m.extUnknownNeg[keyID] = now.Add(ppUnknownKeyNegCacheTTL)
	m.extMu.Unlock()
	return nil, ""
}

func (m *PrivacyPassManager) markNonceUsed(nonce [ppNonceLen]byte, expiresAt, now int64) bool {
	m.replayMu.Lock()
	defer m.replayMu.Unlock()

	if exp, ok := m.used[nonce]; ok && exp >= now {
		return false
	}

	if now-m.lastSweep >= 30 || len(m.used) >= m.maxReplayEntries {
		for k, exp := range m.used {
			if exp < now {
				delete(m.used, k)
			}
		}
		m.lastSweep = now
	}

	if len(m.used) >= m.maxReplayEntries {
		evictTarget := m.maxReplayEntries / 10
		if evictTarget < 1 {
			evictTarget = 1
		}
		type item struct {
			k   [ppNonceLen]byte
			exp int64
		}
		all := make([]item, 0, len(m.used))
		for k, exp := range m.used {
			all = append(all, item{k: k, exp: exp})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].exp < all[j].exp })
		if evictTarget > len(all) {
			evictTarget = len(all)
		}
		for i := 0; i < evictTarget; i++ {
			delete(m.used, all[i].k)
		}
	}

	m.used[nonce] = expiresAt
	return true
}

// --- SSRF-Safe External Issuer Directory Fetcher ---

func (m *PrivacyPassManager) fetchExternalIssuerKeys(ctx context.Context, rawURL string) ([]*PrivacyPassPublicKey, error) {
	u, err := m.validateExternalIssuerURL(rawURL)
	if err != nil {
		return nil, err
	}
	cacheKey := u.String()
	now := m.now()

	m.extMu.Lock()
	if entry, ok := m.extCache[cacheKey]; ok && now.Before(entry.expiresAt) {
		keys, cachedErr := entry.keys, entry.err
		m.extMu.Unlock()
		return keys, cachedErr
	}
	m.extMu.Unlock()

	val, sfErr, _ := m.extSF.Do(cacheKey, func() (any, error) {
		parsed, fetchErr := m.fetchExternalIssuerKeysUncached(ctx, u)
		nowFetch := m.now()
		ttl := ppExternalCacheTTL
		if fetchErr != nil {
			ttl = ppExternalNegCacheTTL
		}
		m.extMu.Lock()
		if len(m.extCache) >= ppMaxCachedExternal {
			for k, e := range m.extCache {
				if nowFetch.After(e.expiresAt) {
					delete(m.extCache, k)
				}
			}
			if len(m.extCache) >= ppMaxCachedExternal {
				for k := range m.extCache {
					delete(m.extCache, k)
					break
				}
			}
		}
		m.extCache[cacheKey] = &externalIssuerCacheEntry{
			keys:      parsed,
			err:       fetchErr,
			fetchedAt: nowFetch,
			expiresAt: nowFetch.Add(ttl),
		}
		m.extMu.Unlock()
		return parsed, fetchErr
	})
	if sfErr != nil {
		return nil, sfErr
	}
	keys, _ := val.([]*PrivacyPassPublicKey)
	return keys, nil
}

func (m *PrivacyPassManager) fetchExternalIssuerKeysUncached(ctx context.Context, u *url.URL) ([]*PrivacyPassPublicKey, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", MediaTypePrivateTokenDirectory+", application/json")

	resp, err := m.extHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("shield: external issuer directory status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, ppMaxDirectoryBodyBytes+1))
	if err != nil || len(body) > ppMaxDirectoryBodyBytes {
		return nil, ErrPPInvalidKey
	}

	var doc ppDirectoryDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}

	issuerHost := normalizeDomain(u.Hostname())
	parsed := make([]*PrivacyPassPublicKey, 0, len(doc.TokenKeys))
	for _, item := range doc.TokenKeys {
		if item.TokenType != PrivacyPassTokenTypeBlindRSA || item.TokenKey == "" {
			continue
		}
		der, decErr := base64.RawURLEncoding.DecodeString(item.TokenKey)
		if decErr != nil {
			der, decErr = base64.URLEncoding.DecodeString(item.TokenKey)
			if decErr != nil {
				continue
			}
		}
		pub, pubErr := ParsePrivacyPassPublicKeyDER(der)
		if pubErr != nil {
			continue
		}
		keyID := sha256.Sum256(der)
		parsed = append(parsed, &PrivacyPassPublicKey{
			PublicKey:   pub,
			TokenKeyDER: der,
			TokenKeyB64: base64.RawURLEncoding.EncodeToString(der),
			TokenKeyID:  keyID,
			IssuerName:  issuerHost,
		})
	}
	return parsed, nil
}

func (m *PrivacyPassManager) validateExternalIssuerURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, ErrPPExternalIssuerBlocked
	}
	if !m.allowInsecureURL && !strings.EqualFold(u.Scheme, "https") {
		return nil, ErrPPExternalIssuerBlocked
	}
	if m.allowInsecureURL && !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return nil, ErrPPExternalIssuerBlocked
	}
	if u.User != nil {
		return nil, ErrPPExternalIssuerBlocked
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return nil, ErrPPExternalIssuerBlocked
	}
	if !m.allowInsecureURL {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return nil, ErrPPExternalIssuerBlocked
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if isBlockedSSRFAddr(addr) {
				return nil, ErrPPExternalIssuerBlocked
			}
		}
	}
	return u, nil
}

func isBlockedSSRFAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	// Block CGNAT 100.64.0.0/10, benchmark 198.18.0.0/15, and reserved IPv4.
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
		if b[0] == 198 && (b[1] == 18 || b[1] == 19) {
			return true
		}
		if b[0] == 0 || b[0] >= 240 {
			return true
		}
	}
	// Block IPv6 NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48.
	if addr.Is6() {
		b := addr.As16()
		if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b {
			if (b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0) ||
				(b[4] == 0 && b[5] == 1) {
				return true
			}
		}
	}
	return false
}

func newSSRFSafePPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return ErrPPExternalIssuerBlocked
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || isBlockedSSRFAddr(addr) {
				return ErrPPExternalIssuerBlocked
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: 3 * time.Second,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return ErrPPExternalIssuerBlocked
		},
	}
}
