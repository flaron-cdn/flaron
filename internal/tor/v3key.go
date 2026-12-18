// Package tor implements Flaron's pure-Go Tor Exit awareness and native v3
// .onion Single Onion Service engine.
package tor

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/sha3"
)

const (
	// hsEd25519SecretHeader is the 32-byte header prefix of Tor / mkp224o
	// hs_ed25519_secret_key files (29 ASCII bytes + 3 NUL bytes).
	hsEd25519SecretHeader = "== ed25519v1-secret: type0 ==\x00\x00\x00"
	hsSecretFileLen       = 96
	expandedSecretLen     = 64
	onionV3Version        = 0x03
	onionChecksumPrefix   = ".onion checksum"
)

var (
	ErrInvalidV3Key = errors.New("tor: invalid v3 onion private key")
	ErrKeyNotFound  = errors.New("tor: onion service key not found")
	ErrInvalidKeyID = errors.New("tor: invalid onion service id")
)

// V3Key holds a Tor v3 Onion Service Ed25519 expanded private key (64 bytes:
// clamped scalar || hash prefix), its derived 32-byte Ed25519 public key, and
// canonical lowercase 56-char + ".onion" address.
type V3Key struct {
	ExpandedSecret [expandedSecretLen]byte
	PublicKey      [ed25519.PublicKeySize]byte
	OnionAddress   string
}

// ControlBlob returns the Tor ControlPort ADD_ONION key blob ("ED25519-V3:<b64>").
func (k *V3Key) ControlBlob() string {
	return "ED25519-V3:" + base64.StdEncoding.EncodeToString(k.ExpandedSecret[:])
}

// ServiceID returns the 56-character base32 onion hostname without the ".onion" suffix.
func (k *V3Key) ServiceID() string {
	return strings.TrimSuffix(k.OnionAddress, ".onion")
}

// Zero overwrites the in-memory expanded private key bytes with zeros.
func (k *V3Key) Zero() {
	if k == nil {
		return
	}
	clear(k.ExpandedSecret[:])
}

// Clone returns a deep copy of the V3Key.
func (k *V3Key) Clone() *V3Key {
	if k == nil {
		return nil
	}
	cp := *k
	return &cp
}

// GenerateV3Key creates a fresh cryptographic Ed25519 v3 onion keypair.
func GenerateV3Key() (*V3Key, error) {
	var seed [ed25519.SeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, fmt.Errorf("tor: generate seed: %w", err)
	}
	defer clear(seed[:])
	return v3KeyFromSeed(seed[:]), nil
}

func v3KeyFromSeed(seed []byte) *V3Key {
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 63
	h[31] |= 64

	k := &V3Key{}
	copy(k.ExpandedSecret[:], h[:])
	clear(h[:])

	k.PublicKey = ed25519PublicKeyFromScalar(k.ExpandedSecret[:32])
	k.OnionAddress = DeriveOnionAddress(k.PublicKey)
	return k
}

// ParseV3Key parses a Tor v3 onion private key in any of the following formats:
//  1. "ED25519-V3:<base64(64B expanded key)>" (plain or base64-wrapped)
//  2. 96-byte Tor/mkp224o hs_ed25519_secret_key file (raw bytes or base64)
//  3. 64-byte expanded Ed25519 secret key (base64)
//  4. 32-byte Ed25519 seed (base64)
func ParseV3Key(input string) (*V3Key, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty input", ErrInvalidV3Key)
	}

	// Case 1: Plain "ED25519-V3:<base64>" string.
	if blob, ok := stripED25519V3Prefix(trimmed); ok {
		raw, err := decodeFlexibleBase64(blob)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ED25519-V3 base64: %v", ErrInvalidV3Key, err)
		}
		return v3KeyFromExpandedBytes(raw)
	}

	// Case 2: Raw 96-byte hs_ed25519_secret_key passed directly as string.
	if len(input) == hsSecretFileLen && strings.HasPrefix(input, hsEd25519SecretHeader) {
		return v3KeyFromExpandedBytes([]byte(input[32:]))
	}

	// Case 3: Base64-encoded payload (could decode to "ED25519-V3:...", 96-byte
	// hs_ed25519_secret_key, 64-byte expanded key, or 32-byte seed).
	raw, err := decodeFlexibleBase64(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: unrecognized format or invalid base64", ErrInvalidV3Key)
	}

	rawTrimmed := strings.TrimSpace(string(raw))
	if blob, ok := stripED25519V3Prefix(rawTrimmed); ok {
		inner, err := decodeFlexibleBase64(blob)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid nested ED25519-V3 base64: %v", ErrInvalidV3Key, err)
		}
		return v3KeyFromExpandedBytes(inner)
	}

	switch len(raw) {
	case hsSecretFileLen:
		if !bytes.Equal(raw[:32], []byte(hsEd25519SecretHeader)) {
			return nil, fmt.Errorf("%w: 96-byte payload missing hs_ed25519_secret_key header", ErrInvalidV3Key)
		}
		return v3KeyFromExpandedBytes(raw[32:])
	case expandedSecretLen:
		return v3KeyFromExpandedBytes(raw)
	case ed25519.SeedSize:
		return v3KeyFromSeed(raw), nil
	default:
		return nil, fmt.Errorf("%w: unexpected decoded key length %d (expected 32, 64, or 96)", ErrInvalidV3Key, len(raw))
	}
}

func v3KeyFromExpandedBytes(raw []byte) (*V3Key, error) {
	if len(raw) != expandedSecretLen {
		return nil, fmt.Errorf("%w: expanded key must be 64 bytes, got %d", ErrInvalidV3Key, len(raw))
	}
	allZero := true
	for _, b := range raw[:32] {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil, fmt.Errorf("%w: scalar is all zeros", ErrInvalidV3Key)
	}

	k := &V3Key{}
	copy(k.ExpandedSecret[:], raw)
	// Enforce RFC 8032 / Tor clamping bits on the 32-byte scalar.
	k.ExpandedSecret[0] &= 248
	k.ExpandedSecret[31] &= 63
	k.ExpandedSecret[31] |= 64

	k.PublicKey = ed25519PublicKeyFromScalar(k.ExpandedSecret[:32])
	k.OnionAddress = DeriveOnionAddress(k.PublicKey)
	return k, nil
}

func stripED25519V3Prefix(s string) (string, bool) {
	const prefix = "ED25519-V3:"
	if len(s) > len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return strings.TrimSpace(s[len(prefix):]), true
	}
	return "", false
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if raw, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return raw, nil
	}
	if raw, err := base64.RawStdEncoding.DecodeString(cleaned); err == nil {
		return raw, nil
	}
	if raw, err := base64.URLEncoding.DecodeString(cleaned); err == nil {
		return raw, nil
	}
	return base64.RawURLEncoding.DecodeString(cleaned)
}

// DeriveOnionAddress derives the canonical 56-char + ".onion" Tor v3 address
// from a 32-byte Ed25519 public key per rend-spec-v3 section 6:
//
//	CHECKSUM = H(".onion checksum" | PUBKEY | VERSION)[:2]
//	onion_address = base32(PUBKEY | CHECKSUM | VERSION) + ".onion"
func DeriveOnionAddress(pub [ed25519.PublicKeySize]byte) string {
	h := sha3.New256()
	_, _ = h.Write([]byte(onionChecksumPrefix))
	_, _ = h.Write(pub[:])
	_, _ = h.Write([]byte{onionV3Version})
	sum := h.Sum(nil)

	var addrBytes [35]byte
	copy(addrBytes[:32], pub[:])
	addrBytes[32] = sum[0]
	addrBytes[33] = sum[1]
	addrBytes[34] = onionV3Version

	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(addrBytes[:])
	return strings.ToLower(enc) + ".onion"
}

// --- Pure-Go Edwards25519 Scalar Base Multiplication (RFC 8032 §5.1) ---
// Used strictly during key generation/import (never on hot request paths) to
// derive the 32-byte Ed25519 public key from a 32-byte clamped expanded scalar
// without adding external dependencies.

var (
	edOnce sync.Once
	edP    *big.Int
	edD    *big.Int
	edBx   *big.Int
	edBy   *big.Int
)

func initEdwards25519Constants() {
	edOnce.Do(func() {
		// p = 2^255 - 19
		edP = new(big.Int).Lsh(big.NewInt(1), 255)
		edP.Sub(edP, big.NewInt(19))

		// d = -121665 * inv(121666) mod p
		inv121666 := new(big.Int).ModInverse(big.NewInt(121666), edP)
		edD = new(big.Int).Mul(big.NewInt(-121665), inv121666)
		edD.Mod(edD, edP)

		// Standard Ed25519 base point B = (Bx, By) from RFC 8032 §5.1.
		edBx, _ = new(big.Int).SetString("15112221349535400772501151409588531511454012693041857206046113283949847762202", 10)
		edBy, _ = new(big.Int).SetString("46316835694926478169428394003475163141307993866256225615783033603165251855960", 10)
	})
}

type edPoint struct {
	x, y, z, t *big.Int
}

func edPointIdentity() edPoint {
	return edPoint{
		x: big.NewInt(0),
		y: big.NewInt(1),
		z: big.NewInt(1),
		t: big.NewInt(0),
	}
}

func edPointAdd(p1, p2 edPoint) edPoint {
	// RFC 8032 §5.1.4 unified extended twisted Edwards addition (a = -1).
	y1mX1 := new(big.Int).Sub(p1.y, p1.x)
	y2mX2 := new(big.Int).Sub(p2.y, p2.x)
	A := new(big.Int).Mul(y1mX1, y2mX2)
	A.Mod(A, edP)

	y1pX1 := new(big.Int).Add(p1.y, p1.x)
	y2pX2 := new(big.Int).Add(p2.y, p2.x)
	B := new(big.Int).Mul(y1pX1, y2pX2)
	B.Mod(B, edP)

	C := new(big.Int).Mul(p1.t, p2.t)
	C.Mod(C, edP)
	C.Mul(C, big.NewInt(2))
	C.Mul(C, edD)
	C.Mod(C, edP)

	D := new(big.Int).Mul(p1.z, p2.z)
	D.Mul(D, big.NewInt(2))
	D.Mod(D, edP)

	E := new(big.Int).Sub(B, A)
	E.Mod(E, edP)
	F := new(big.Int).Sub(D, C)
	F.Mod(F, edP)
	G := new(big.Int).Add(D, C)
	G.Mod(G, edP)
	H := new(big.Int).Add(B, A)
	H.Mod(H, edP)

	x3 := new(big.Int).Mul(E, F)
	x3.Mod(x3, edP)
	y3 := new(big.Int).Mul(G, H)
	y3.Mod(y3, edP)
	t3 := new(big.Int).Mul(E, H)
	t3.Mod(t3, edP)
	z3 := new(big.Int).Mul(F, G)
	z3.Mod(z3, edP)

	return edPoint{x: x3, y: y3, z: z3, t: t3}
}

func ed25519PublicKeyFromScalar(scalarLE []byte) [ed25519.PublicKeySize]byte {
	initEdwards25519Constants()

	// Convert 32-byte little-endian scalar to big-endian for big.Int.
	var be [32]byte
	for i := 0; i < 32; i++ {
		be[i] = scalarLE[31-i]
	}
	k := new(big.Int).SetBytes(be[:])

	base := edPoint{
		x: new(big.Int).Set(edBx),
		y: new(big.Int).Set(edBy),
		z: big.NewInt(1),
		t: new(big.Int).Mod(new(big.Int).Mul(edBx, edBy), edP),
	}

	res := edPointIdentity()
	addend := base
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			res = edPointAdd(res, addend)
		}
		addend = edPointAdd(addend, addend)
	}

	// Convert back to affine (x = X/Z, y = Y/Z) and compress per RFC 8032 §5.1.2.
	zInv := new(big.Int).ModInverse(res.z, edP)
	ax := new(big.Int).Mod(new(big.Int).Mul(res.x, zInv), edP)
	ay := new(big.Int).Mod(new(big.Int).Mul(res.y, zInv), edP)

	var out [32]byte
	yBytes := ay.Bytes() // big-endian
	for i := 0; i < len(yBytes) && i < 32; i++ {
		out[i] = yBytes[len(yBytes)-1-i]
	}
	if ax.Bit(0) == 1 {
		out[31] |= 0x80
	}
	return out
}

// --- Encrypted Per-Node V3 KeyStore (<dataDir>/tor/keys/<id>.key.enc) ---

// KeyStore manages AES-256-GCM encrypted Tor v3 onion private keys on local
// disk and in RAM, with active zero-overwrite scrubbing on deletion/exclusion.
type KeyStore struct {
	dir string
	gcm cipher.AEAD

	mu   sync.RWMutex
	keys map[string]*V3Key
}

// NewKeyStore opens or creates an encrypted Tor v3 key store at dir using an
// AES-256-GCM key derived from clusterSecret.
func NewKeyStore(dir string, clusterSecret []byte) (*KeyStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("tor keystore: dir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tor keystore: mkdir %q: %w", dir, err)
	}

	encKey := deriveKeyStoreAESKey(clusterSecret)
	block, err := aes.NewCipher(encKey[:])
	if err != nil {
		return nil, fmt.Errorf("tor keystore: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("tor keystore: aes-gcm: %w", err)
	}

	ks := &KeyStore{
		dir:  dir,
		gcm:  gcm,
		keys: make(map[string]*V3Key),
	}
	if err := ks.loadAll(); err != nil {
		return nil, err
	}
	return ks, nil
}

func deriveKeyStoreAESKey(secret []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("flaron-tor-keystore-v1:"))
	_, _ = h.Write(secret)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func validateServiceIDForFile(id string) error {
	if id == "" || len(id) > 64 {
		return ErrInvalidKeyID
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return ErrInvalidKeyID
		}
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return ErrInvalidKeyID
	}
	return nil
}

func (ks *KeyStore) keyPath(id string) string {
	return filepath.Join(ks.dir, id+".key.enc")
}

func (ks *KeyStore) loadAll() error {
	entries, err := os.ReadDir(ks.dir)
	if err != nil {
		return fmt.Errorf("tor keystore: readdir: %w", err)
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".key.enc") {
			continue
		}
		id := strings.TrimSuffix(ent.Name(), ".key.enc")
		if validateServiceIDForFile(id) != nil {
			continue
		}
		ct, err := os.ReadFile(filepath.Join(ks.dir, ent.Name()))
		if err != nil {
			continue
		}
		plain, err := ks.decrypt(ct, id)
		if err != nil {
			continue
		}
		key, err := v3KeyFromExpandedBytes(plain)
		clear(plain)
		if err != nil {
			continue
		}
		ks.keys[id] = key
	}
	return nil
}

func (ks *KeyStore) encrypt(plain []byte, id string) ([]byte, error) {
	nonce := make([]byte, ks.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return ks.gcm.Seal(nonce, nonce, plain, []byte(id)), nil
}

func (ks *KeyStore) decrypt(ciphertext []byte, id string) ([]byte, error) {
	ns := ks.gcm.NonceSize()
	if len(ciphertext) < ns+ks.gcm.Overhead() {
		return nil, errors.New("tor keystore: truncated ciphertext")
	}
	return ks.gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], []byte(id))
}

// Put encrypts and atomically persists key for service id on disk and in RAM.
func (ks *KeyStore) Put(id string, key *V3Key) error {
	if err := validateServiceIDForFile(id); err != nil {
		return err
	}
	if key == nil {
		return ErrInvalidV3Key
	}
	ct, err := ks.encrypt(key.ExpandedSecret[:], id)
	if err != nil {
		return fmt.Errorf("tor keystore: encrypt: %w", err)
	}

	tmp, err := os.CreateTemp(ks.dir, ".tmp-key-*")
	if err != nil {
		return fmt.Errorf("tor keystore: create temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(ct); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, ks.keyPath(id)); err != nil {
		return err
	}
	cleanup = false

	cp := key.Clone()
	ks.mu.Lock()
	if old := ks.keys[id]; old != nil {
		old.Zero()
	}
	ks.keys[id] = cp
	ks.mu.Unlock()
	return nil
}

// Get returns a clone of the stored V3Key for id, or ErrKeyNotFound.
func (ks *KeyStore) Get(id string) (*V3Key, error) {
	if err := validateServiceIDForFile(id); err != nil {
		return nil, err
	}
	ks.mu.RLock()
	k := ks.keys[id]
	ks.mu.RUnlock()
	if k == nil {
		return nil, ErrKeyNotFound
	}
	return k.Clone(), nil
}

// Has reports whether a local encrypted key exists for id.
func (ks *KeyStore) Has(id string) bool {
	if validateServiceIDForFile(id) != nil {
		return false
	}
	ks.mu.RLock()
	_, ok := ks.keys[id]
	ks.mu.RUnlock()
	return ok
}

// ListIDs returns all service IDs currently stored locally, sorted alphabetically.
func (ks *KeyStore) ListIDs() []string {
	ks.mu.RLock()
	out := make([]string, 0, len(ks.keys))
	for id := range ks.keys {
		out = append(out, id)
	}
	ks.mu.RUnlock()
	sort.Strings(out)
	return out
}

// PurgeAndScrub removes id from RAM (zeroing key material) and best-effort
// zero-overwrites and unlinks the on-disk .key.enc file. Returns true if a key
// was present and scrubbed.
func (ks *KeyStore) PurgeAndScrub(id string) bool {
	if validateServiceIDForFile(id) != nil {
		return false
	}
	ks.mu.Lock()
	old, existed := ks.keys[id]
	if old != nil {
		old.Zero()
		delete(ks.keys, id)
	}
	ks.mu.Unlock()

	p := ks.keyPath(id)
	if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
		existed = true
		if f, err := os.OpenFile(p, os.O_WRONLY, 0o600); err == nil {
			zeros := make([]byte, fi.Size())
			_, _ = f.WriteAt(zeros, 0)
			_ = f.Sync()
			_ = f.Close()
		}
		_ = os.Remove(p)
	}
	return existed
}
