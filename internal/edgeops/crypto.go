package edgeops

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrUnsupportedAlgorithm = errors.New("edgeops: unsupported algorithm")
	ErrInvalidKey           = errors.New("edgeops: invalid key")
	ErrDecryptFailed        = errors.New("edgeops: decryption failed")
)

// Hash computes a hex-encoded hash of the input.
// Supported algorithms: sha256, sha1, md5, sha384, sha512.
func Hash(algorithm string, data []byte) (string, error) {
	var h hash.Hash
	switch algorithm {
	case "sha256", "":
		h = sha256.New()
	case "sha1":
		h = sha1.New()
	case "md5":
		h = md5.New()
	case "sha384":
		h = sha512.New384()
	case "sha512":
		h = sha512.New()
	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, algorithm)
	}
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeHMAC computes an HMAC-SHA256 of the data using the given key,
// returning the hex-encoded result.
func ComputeHMAC(key, data []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// SignJWT creates a signed JWT with the given claims and signing key.
// Supported algorithms: HS256, HS384, HS512 (symmetric), RS256 (PEM key).
func SignJWT(algorithm string, signingKey []byte, claims map[string]string) (string, error) {
	var method jwt.SigningMethod
	var key any

	switch algorithm {
	case "HS256", "":
		method = jwt.SigningMethodHS256
		key = signingKey
	case "HS384":
		method = jwt.SigningMethodHS384
		key = signingKey
	case "HS512":
		method = jwt.SigningMethodHS512
		key = signingKey
	case "RS256":
		parsedKey, err := parseRSAPrivateKey(signingKey)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		method = jwt.SigningMethodRS256
		key = parsedKey
	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, algorithm)
	}

	mapClaims := jwt.MapClaims{}
	for k, v := range claims {
		mapClaims[k] = v
	}

	token := jwt.NewWithClaims(method, mapClaims)
	signed, err := token.SignedString(key)
	if err != nil {
		return "", fmt.Errorf("sign jwt: %w", err)
	}
	return signed, nil
}

func parseRSAPrivateKey(keyPEM []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}

	// Try PKCS8 first, then PKCS1
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rsaKey, ok := key.(*rsa.PrivateKey); ok {
			return rsaKey, nil
		}
		return nil, errors.New("PKCS8 key is not RSA")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// EncryptAES encrypts data using AES-256-GCM with a 32-byte key.
// Returns nonce + ciphertext.
func EncryptAES(key, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: AES-256 requires 32-byte key, got %d", ErrInvalidKey, len(key))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

// DecryptAES decrypts AES-256-GCM data (nonce + ciphertext) with a 32-byte key.
func DecryptAES(key, data []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: AES-256 requires 32-byte key, got %d", ErrInvalidKey, len(key))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, ErrDecryptFailed
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

// RandomBytes generates n cryptographically random bytes and returns
// them as a hex-encoded string.
func RandomBytes(n int) (string, error) {
	if n <= 0 || n > 1024 {
		return "", errors.New("edgeops: byte count must be 1-1024")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// Ensure crypto.SHA256 is registered for RS256 JWT verification.
var _ = crypto.SHA256
